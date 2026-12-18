// SPDX-License-Identifier: Apache-2.0

//! The Tier 1 pipeline: reputation, signatures and rate counters in, `t1Risk` out.

use std::sync::Arc;

use merlon_config::Tier1Config;
use merlon_normalize::{AsnType, RequestContext};

use crate::rates::RateCounters;
use crate::reputation::Reputation;
use crate::risk::{Band, HardRule, band, hard_rule, t1_risk, t1_risk_without_escalation};
use crate::signature::{SigInput, SignatureEngine};

/// The outcome of Tier 1 for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tier1Outcome {
    /// `t1Risk`, 0 to 100.
    pub risk: u8,
    /// `t1Risk` without the points for this client's earlier challenges and blocks.
    pub own_risk: u8,
    /// The band the risk falls in.
    pub band: Band,
    /// A hard rule that decides regardless of the risk, if one applies.
    pub hard_rule: Option<HardRule>,
    /// Counters came from per-node memory because Redis was unavailable.
    pub degraded: bool,
    /// The signature check failed, timed out or was skipped under load.
    pub sig_error: bool,
}

/// Tier 1 services, built once at startup and shared.
#[derive(Debug)]
pub struct Tier1 {
    cfg: Tier1Config,
    sig: Arc<dyn SignatureEngine>,
    rates: Arc<RateCounters>,
    reputation: Arc<Reputation>,
}

impl Tier1 {
    /// Wires the Tier 1 parts together.
    pub fn new(
        cfg: Tier1Config,
        sig: Arc<dyn SignatureEngine>,
        rates: Arc<RateCounters>,
        reputation: Arc<Reputation>,
    ) -> Self {
        Self {
            cfg,
            sig,
            rates,
            reputation,
        }
    }

    /// The rate counters (the proxy records failed logins and blocks through them).
    pub fn rates(&self) -> &Arc<RateCounters> {
        &self.rates
    }

    /// Runs all Tier 1 checks and fills the context's `rate`, `crs`, `reputation` and
    /// `asn_type`. `route` labels the route counter; `now` is Unix seconds.
    pub async fn evaluate(
        &self,
        sig_input: SigInput,
        ctx: &mut RequestContext,
        route: &str,
        now: u64,
    ) -> Tier1Outcome {
        let ip = ctx.ip.to_string();
        let verdict = self.reputation.check(ctx.ip);

        // Signatures and counters are independent, so they run concurrently.
        let (sig, rate) = tokio::join!(
            self.sig.inspect(sig_input),
            self.rates.record_request(&ip, route, now)
        );

        let (has_critical, sig_error) = match sig {
            Ok(r) => {
                ctx.crs.anomaly_score = r.anomaly_score();
                ctx.crs.matched_rule_ids = r.matches.iter().map(|m| m.id).collect();
                (r.has_critical(), false)
            }
            Err(e) => {
                tracing::warn!(error = %e, "signature check unavailable for a request");
                (false, true)
            }
        };

        ctx.rate.ip_per_min = rate.ip_per_min;
        ctx.rate.route_per_min = rate.route_per_min;
        ctx.rate.failed_auth_15m = rate.failed_auth_15m;
        ctx.reputation.ip_list_hit = verdict.blocklisted;
        ctx.reputation.tor_exit = verdict.tor_exit;
        ctx.reputation.prior_blocks_24h = rate.prior_blocks_24h;
        if verdict.cloud {
            ctx.asn_type = AsnType::Cloud;
        }

        let risk = t1_risk(ctx, &self.cfg.weights, &self.cfg.rate);
        Tier1Outcome {
            risk,
            own_risk: t1_risk_without_escalation(ctx, &self.cfg.weights, &self.cfg.rate),
            band: band(risk, self.cfg.clear_below, self.cfg.hot_above),
            hard_rule: hard_rule(ctx, has_critical, &self.cfg.rate),
            degraded: rate.degraded,
            sig_error,
        }
    }
}

#[cfg(test)]
mod tests;
