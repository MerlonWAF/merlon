// SPDX-License-Identifier: Apache-2.0

//! The request inspection pipeline: normalise, Tier 1, emit the decision event.
//!
//! After Tier 1 the policy engine turns the signals into an action. The pipeline returns
//! that action as a [`Verdict`]; whether it is applied depends on the route's mode.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use merlon_config::{Config, FailureMode, Mode};
use merlon_events::{
    DecisionEvent, EventBus, FlagsEvent, PolicyEvent, RateEvent, ReputationEvent, Tier1Event,
    Tier2Event, now_rfc3339,
};
use merlon_normalize::{NormalizeOptions, RawRequest, build_context};
use merlon_policy::{
    Action, Decision, HardRuleKind, PolicyInput, PolicySet, RouteIn, T1In, T2In, T2Status,
};
use merlon_tier1::{Band, HardRule, SigInput, Tier1};

use crate::metrics::Metrics;
use crate::tier2::{T2Outcome, Tier2};

/// Everything about a request that must outlive `request_filter`, so inspection can
/// happen later, once the body has been buffered.
#[derive(Debug, Clone)]
pub struct Pending {
    /// Request id, also the reference id on blocks.
    pub request_id: String,
    /// HTTP method.
    pub method: String,
    /// Raw request target (path and query).
    pub target: String,
    /// HTTP version, e.g. `1.1`.
    pub version: &'static str,
    /// Headers as received.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The client address after trusted-proxy handling.
    pub client_ip: IpAddr,
    /// Matched route pattern.
    pub route: Option<Arc<str>>,
    /// Profile of the matched route.
    pub profile: Option<String>,
    /// Whether the route is sensitive.
    pub sensitive: bool,
    /// Effective mode for the route.
    pub mode: Mode,
    /// Tier 2 answers are logged but the policy does not see them (route override or global).
    pub judge_shadow: bool,
    /// Bytes of body to inspect.
    pub body_limit: usize,
    /// Bytes of query and body text that may go into the model state (`judge.max_tokens`).
    pub value_budget: usize,
    /// What the route does when Tier 2 fails.
    pub failure_mode: FailureMode,
    /// Requests per minute from one IP above which the rate counts as anomalous.
    pub rate_soft_per_min: u32,
    /// The highest difficulty of a valid proof-of-work pass the client holds (ADR 0028).
    pub challenge_pass: Option<u8>,
    /// The config snapshot the request runs under (judge settings, quotas).
    pub cfg: Arc<Config>,
}

/// The outcome of inspecting one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// What the policy decided.
    pub action: Action,
    /// The rule that decided.
    pub rule_id: String,
    /// Whether the proxy should apply the action (mode is `enforce`).
    pub enforced: bool,
    /// How risky the request looked (0-100): the higher of the Tier 1 risk and, when Tier 2
    /// answered and is not in shadow, its p(malicious) as a percentage. Sets the
    /// proof-of-work difficulty (ADR 0028).
    pub risk: u8,
}

/// Whether an enforced `action` turns the request away.
fn decision_rejects(action: Action) -> bool {
    matches!(
        action,
        Action::Challenge | Action::RateLimit | Action::Block
    )
}

/// Whether a reviewer allowlist entry may lift a rejection that came with `hard`.
///
/// Only a CRS match can be overridden: that is where false positives on a customer's own
/// traffic come from. A blocklist hit or a hard rate limit is never lifted (ADR 0013).
fn allowlist_may_override(hard: HardRuleKind) -> bool {
    matches!(hard, HardRuleKind::None | HardRuleKind::CrsCritical)
}

/// Whether a proof-of-work pass that solved `pass` bits lifts a challenge that would cost
/// `needed` bits. A challenge that came with a Tier 1 hard rule is never lifted: invariant I1
/// lets a table answer a hard rule with `challenge`, and a pass must not turn that into `log`.
fn pass_lifts(pass: Option<u8>, hard: HardRuleKind, needed: u8) -> bool {
    hard == HardRuleKind::None && pass.is_some_and(|bits| bits >= needed)
}

/// The request's overall risk for `Verdict::risk`.
fn overall_risk(t1_risk: u8, t2: &T2In) -> u8 {
    if t2.status != T2Status::Ok {
        return t1_risk;
    }
    // Clamped to 0..=100 first, so the cast can't truncate.
    let t2_risk = (t2.p_malicious * 100.0).round().clamp(0.0, 100.0) as u8;
    t1_risk.max(t2_risk)
}

impl Verdict {
    /// Whether the request should be turned away rather than forwarded.
    pub fn rejects(&self) -> bool {
        self.enforced && decision_rejects(self.action)
    }
}

/// Runs the inspection steps.
#[derive(Debug)]
pub struct Pipeline {
    tier1: Tier1,
    policy: Arc<PolicySet>,
    tier2: Tier2,
    events: EventBus,
    metrics: Arc<Metrics>,
    boot: u64,
    counter: AtomicU64,
}

fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}
use std::time::Duration;

impl Pipeline {
    /// Creates the pipeline.
    pub fn new(
        tier1: Tier1,
        policy: Arc<PolicySet>,
        tier2: Tier2,
        events: EventBus,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            tier1,
            policy,
            tier2,
            events,
            metrics,
            boot: u64::try_from(unix_now().as_nanos() & u128::from(u64::MAX)).unwrap_or(0),
            counter: AtomicU64::new(0),
        }
    }

    /// A unique request id: boot time plus a counter. Not secret and not guessable
    /// enough to matter; it only needs to be unique and short enough to quote.
    pub fn next_request_id(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{:x}-{n:x}", self.boot & 0xffff_ffff_ffff)
    }

    /// The Tier 1 services (the proxy records failed logins and blocks through them).
    pub fn tier1(&self) -> &Tier1 {
        &self.tier1
    }

    /// Inspects a request whose (possibly empty, possibly truncated) body is `body`.
    pub async fn inspect(&self, p: &Pending, body: &[u8]) -> Verdict {
        let started = Instant::now();
        let inspected = &body[..body.len().min(p.body_limit)];

        let raw_headers: Vec<(&str, &[u8])> = p
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let mut ctx = build_context(
            &RawRequest {
                request_id: &p.request_id,
                method: &p.method,
                target: &p.target,
                headers: &raw_headers,
                body: inspected,
                client_ip: p.client_ip,
                route_template: p.route.as_deref(),
            },
            &NormalizeOptions {
                sensitive: p.sensitive,
                body_inspect_limit: p.body_limit,
                request_value_budget: p.value_budget,
                ..NormalizeOptions::default()
            },
        );
        if body.len() > p.body_limit {
            ctx.flags.oversize = true;
        }

        let sig_input = SigInput {
            method: p.method.clone(),
            uri: p.target.clone(),
            http_version: p.version.to_owned(),
            client_ip: p.client_ip.to_string(),
            headers: p
                .headers
                .iter()
                .map(|(k, v)| (k.clone().into_bytes(), v.clone()))
                .collect(),
            body: inspected.to_vec(),
        };
        let route_label = p.route.as_deref().unwrap_or(crate::metrics::DEFAULT_ROUTE);
        let outcome = self
            .tier1
            .evaluate(sig_input, &mut ctx, route_label, unix_now().as_secs())
            .await;

        let band = match outcome.band {
            Band::Clear => "clear",
            Band::Grey => "grey",
            Band::Hot => "hot",
        };
        let hard = outcome.hard_rule.map(|h| h.as_str());
        self.metrics.observe_tier1(
            outcome.risk,
            band,
            hard,
            outcome.degraded,
            outcome.sig_error,
            started.elapsed(),
        );

        let hard_kind = match outcome.hard_rule {
            None => HardRuleKind::None,
            Some(HardRule::CrsCritical) => HardRuleKind::CrsCritical,
            Some(HardRule::Blocklist) => HardRuleKind::Blocklist,
            Some(HardRule::RateLimit) => HardRuleKind::RateLimit,
        };
        // A signal that doesn't come from the model: a CRS match, a rate anomaly or a
        // reputation hit. Tier 2 can't block without one.
        let second_signal = ctx.crs.anomaly_score > 0
            || ctx.rate.ip_per_min >= p.rate_soft_per_min
            || ctx.reputation.ip_list_hit
            || ctx.reputation.tor_exit
            || ctx.reputation.prior_blocks_24h > 0;
        // Tier 2: only for what Tier 1 couldn't settle, under a deadline and a quota.
        let profile_name = p.profile.as_deref().unwrap_or("default");
        let shadow = p.judge_shadow;
        let mut t2_event: Option<Tier2Event> = None;
        let mut context: Option<String> = None;
        let mut t2_in = T2In::skipped();
        let routed = self.tier2.route(
            &p.cfg,
            outcome.band,
            outcome.hard_rule.is_some(),
            p.sensitive,
            outcome.risk,
            p.client_ip,
            unix_now().as_secs(),
        );
        match routed {
            Err(reason) => {
                self.metrics.observe_t2_shed(reason);
                t2_event = Some(Tier2Event {
                    status: "shed".to_owned(),
                    shadow,
                    p_malicious: None,
                    category: None,
                    severity: None,
                    model: String::new(),
                    cal: String::new(),
                    ms: 0.0,
                });
            }
            Ok(false) => {}
            Ok(true) => {
                let profile = self.policy.profile(profile_name);
                let state = merlon_normalize::serialise(&ctx);
                if p.cfg.events.include_context {
                    context = Some(state.clone());
                }
                let out = self
                    .tier2
                    .call(&p.cfg, profile_name, profile.as_deref(), state)
                    .await;
                match out {
                    T2Outcome::Answered(a) => {
                        self.metrics.observe_t2(
                            "ok",
                            shadow,
                            f64::from(a.ms) / 1000.0,
                            Some(a.p_malicious),
                        );
                        if !shadow {
                            t2_in = T2In {
                                status: T2Status::Ok,
                                p_malicious: f64::from(a.p_malicious),
                                category: a.category.clone(),
                                severity: a.severity,
                                confidence: f64::from(a.confidence),
                            };
                        }
                        t2_event = Some(Tier2Event {
                            status: "ok".to_owned(),
                            shadow,
                            p_malicious: Some(a.p_malicious),
                            category: Some(a.category),
                            severity: Some(a.severity),
                            model: a.model,
                            cal: a.cal,
                            ms: a.ms,
                        });
                    }
                    T2Outcome::Failed { label, ms } => {
                        self.metrics
                            .observe_t2(label, shadow, f64::from(ms) / 1000.0, None);
                        if !shadow {
                            t2_in = T2In::failed();
                        }
                        t2_event = Some(Tier2Event {
                            status: label.to_owned(),
                            shadow,
                            p_malicious: None,
                            category: None,
                            severity: None,
                            model: String::new(),
                            cal: String::new(),
                            ms,
                        });
                    }
                    T2Outcome::NotNeeded | T2Outcome::Shed(_) => {}
                }
            }
        }

        let risk = overall_risk(outcome.risk, &t2_in);
        // The request's own risk: a client's earlier challenges raise the risk of its next
        // request, and must not make the puzzle it just solved count as too easy.
        let own_risk = overall_risk(outcome.own_risk, &t2_in);
        let input = PolicyInput {
            t1: T1In {
                risk: outcome.risk,
                crs_score: ctx.crs.anomaly_score,
                hard_rule: hard_kind,
            },
            t2: t2_in,
            route: RouteIn {
                sensitive: p.sensitive,
                failure_mode: format!("{:?}", p.failure_mode).to_lowercase(),
            },
            second_signal,
        };
        let (mut decision, version) = self.policy.decide(profile_name, &input).await;
        let enforced = p.mode == Mode::Enforce;
        let route_name = p.route.as_deref().unwrap_or(crate::metrics::DEFAULT_ROUTE);
        let client = p.client_ip.to_string();
        let rejecting = enforced && decision_rejects(decision.action);
        if rejecting
            && allowlist_may_override(hard_kind)
            && self
                .tier1
                .rates()
                .is_allowlisted(&client, route_name, unix_now().as_secs())
                .await
        {
            // A reviewer cleared this client on this route after a false positive. This is
            // an explicit, time-limited operator override applied after the policy, and it
            // is visible in the decision log (rule `AL`) and counted. See ADR 0013.
            self.metrics.observe_allowlist_override(route_name);
            decision = Decision {
                action: Action::Allow,
                rule_id: "AL".to_owned(),
                reason: format!(
                    "allowlisted by a reviewer (policy said {})",
                    decision.action.as_str()
                ),
            };
        }
        if decision.action == Action::Challenge
            && pass_lifts(
                p.challenge_pass,
                hard_kind,
                p.cfg.policy.challenge.difficulty_for(own_risk),
            )
        {
            // The client already solved a proof-of-work challenge at least as hard as this one
            // would be, and its pass is still valid: don't challenge it again. Only
            // `challenge` is lifted, never a block, a rate limit or a Tier 1 hard rule; the
            // decision log shows rule `CP` (ADR 0028).
            self.metrics.observe_challenge("passed");
            decision = Decision {
                action: Action::Log,
                rule_id: "CP".to_owned(),
                reason: format!(
                    "challenge passed (policy said challenge, rule {})",
                    decision.rule_id
                ),
            };
        }
        self.metrics
            .observe_action(route_name, decision.action.as_str(), enforced);
        let verdict = Verdict {
            action: decision.action,
            rule_id: decision.rule_id.clone(),
            enforced,
            risk,
        };
        if verdict.rejects() {
            // So a reviewer can resolve the reference id a blocked client reports.
            self.tier1
                .rates()
                .remember_reference(&p.request_id, &client, route_name)
                .await;
            if decision.action != Action::RateLimit {
                // Escalation memory: challenges and blocks raise this client's future risk.
                self.tier1
                    .rates()
                    .record_block(&client, unix_now().as_secs())
                    .await;
            }
        }

        self.events.emit(DecisionEvent {
            ts: now_rfc3339(),
            request_id: p.request_id.clone(),
            route: p
                .route
                .as_deref()
                .map_or_else(|| ctx.path_norm.clone(), str::to_owned),
            profile: p.profile.clone(),
            mode: match p.mode {
                Mode::Monitor => "monitor",
                Mode::Enforce => "enforce",
            }
            .to_owned(),
            t1: Tier1Event {
                risk: outcome.risk,
                crs_score: ctx.crs.anomaly_score,
                crs_rules: ctx.crs.matched_rule_ids.clone(),
                rate: RateEvent {
                    ip_per_min: ctx.rate.ip_per_min,
                    route_per_min: ctx.rate.route_per_min,
                    failed_auth_15m: ctx.rate.failed_auth_15m,
                },
                reputation: ReputationEvent {
                    ip_list_hit: ctx.reputation.ip_list_hit,
                    tor_exit: ctx.reputation.tor_exit,
                    prior_blocks_24h: ctx.reputation.prior_blocks_24h,
                },
                flags: FlagsEvent {
                    decode_passes: ctx.flags.decode_passes,
                    null_bytes: ctx.flags.null_bytes,
                    oversize: ctx.flags.oversize,
                },
                hard_rule: hard.map(str::to_owned),
                degraded: outcome.degraded,
                sig_error: outcome.sig_error,
            },
            t2: t2_event,
            policy: Some(PolicyEvent {
                version,
                rule: decision.rule_id,
                action: decision.action.as_str().to_owned(),
                enforced,
            }),
            context,
        });
        verdict
    }

    /// Records a failed authentication (an upstream 401) for the client.
    pub async fn record_failed_auth(&self, ip: IpAddr) {
        self.tier1
            .rates()
            .record_failed_auth(&ip.to_string(), unix_now().as_secs())
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_crs_matches_can_be_lifted_by_the_allowlist() {
        assert!(allowlist_may_override(HardRuleKind::None));
        assert!(allowlist_may_override(HardRuleKind::CrsCritical));
        assert!(!allowlist_may_override(HardRuleKind::Blocklist));
        assert!(!allowlist_may_override(HardRuleKind::RateLimit));
    }

    #[test]
    fn a_pass_lifts_only_challenges_it_paid_for() {
        assert!(pass_lifts(Some(16), HardRuleKind::None, 16));
        assert!(pass_lifts(Some(20), HardRuleKind::None, 16));
        // A pass for an easier puzzle doesn't cover a harder one.
        assert!(!pass_lifts(Some(16), HardRuleKind::None, 20));
        assert!(!pass_lifts(None, HardRuleKind::None, 8));
        // Never over a hard rule, whatever the pass.
        for hard in [
            HardRuleKind::CrsCritical,
            HardRuleKind::Blocklist,
            HardRuleKind::RateLimit,
        ] {
            assert!(!pass_lifts(Some(24), hard, 8), "{hard:?}");
        }
    }

    #[test]
    fn overall_risk_is_the_higher_of_the_tiers() {
        let answered = |p: f64| T2In {
            status: T2Status::Ok,
            p_malicious: p,
            ..T2In::skipped()
        };
        assert_eq!(overall_risk(42, &T2In::skipped()), 42);
        assert_eq!(overall_risk(42, &T2In::failed()), 42);
        assert_eq!(overall_risk(42, &answered(0.874)), 87);
        assert_eq!(overall_risk(95, &answered(0.5)), 95);
        // Out-of-range probabilities can't overflow the scale.
        assert_eq!(overall_risk(0, &answered(1.7)), 100);
        assert_eq!(overall_risk(10, &answered(-0.2)), 10);
    }
}
