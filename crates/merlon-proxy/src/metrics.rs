// SPDX-License-Identifier: Apache-2.0

//! Prometheus metrics for the proxy.
//!
//! Labels are bounded: `route` is a configured route pattern or `default`, never a raw
//! request path, so a client cannot inflate cardinality.

use std::time::Duration;

use prometheus::{
    Encoder, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGaugeVec, Opts,
    Registry, TextEncoder,
};

/// Label used for requests that match no configured route.
pub const DEFAULT_ROUTE: &str = "default";

/// Proxy metrics, registered in a private registry.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    requests: IntCounterVec,
    errors: IntCounterVec,
    duration: HistogramVec,
    t1_risk: Histogram,
    t1_duration: Histogram,
    t1_bands: IntCounterVec,
    t1_hard: IntCounterVec,
    t1_sig_errors: IntCounter,
    t1_degraded: IntCounter,
    undecided: IntCounter,
    actions: IntCounterVec,
    reloads: IntCounterVec,
    t2_calls: IntCounterVec,
    t2_latency: Histogram,
    t2_p_malicious: Histogram,
    t2_shed: IntCounterVec,
    allowlisted: IntCounterVec,
    challenges: IntCounterVec,
}

impl Metrics {
    /// Creates and registers all metrics.
    pub fn new() -> prometheus::Result<Self> {
        let registry = Registry::new();

        let requests = IntCounterVec::new(
            Opts::new(
                "merlon_http_requests_total",
                "Requests handled, by route and status class.",
            ),
            &["route", "status"],
        )?;
        let errors = IntCounterVec::new(
            Opts::new(
                "merlon_proxy_errors_total",
                "Requests that ended in a proxy error (upstream unreachable, client reset, ...).",
            ),
            &["route"],
        )?;
        let duration = HistogramVec::new(
            HistogramOpts::new(
                "merlon_request_duration_seconds",
                "Time from request start to the end of the response, including the upstream.",
            )
            .buckets(vec![
                0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ]),
            &["route"],
        )?;
        let build_info = IntGaugeVec::new(
            Opts::new("merlon_build_info", "Build information; always 1."),
            &["version"],
        )?;
        build_info
            .with_label_values(&[env!("CARGO_PKG_VERSION")])
            .set(1);

        let t1_risk = Histogram::with_opts(
            HistogramOpts::new(
                "merlon_t1_risk",
                "Distribution of the Tier 1 risk score (0-100); watch it for drift.",
            )
            .buckets(vec![
                0.0, 5.0, 10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0,
            ]),
        )?;
        let t1_duration = Histogram::with_opts(
            HistogramOpts::new(
                "merlon_t1_duration_seconds",
                "Time spent in normalisation and Tier 1 per request.",
            )
            .buckets(vec![
                0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05,
            ]),
        )?;
        let t1_bands = IntCounterVec::new(
            Opts::new("merlon_t1_band_total", "Requests by Tier 1 risk band."),
            &["band"],
        )?;
        let t1_hard = IntCounterVec::new(
            Opts::new(
                "merlon_t1_hard_rule_total",
                "Requests that hit a Tier 1 hard rule.",
            ),
            &["rule"],
        )?;
        let t1_sig_errors = IntCounter::with_opts(Opts::new(
            "merlon_t1_signature_errors_total",
            "Requests whose signature check failed, timed out or was skipped under load.",
        ))?;
        let t1_degraded = IntCounter::with_opts(Opts::new(
            "merlon_t1_degraded_total",
            "Requests counted in per-node memory because Redis was unavailable.",
        ))?;
        let undecided = IntCounter::with_opts(Opts::new(
            "merlon_requests_undecided_total",
            "Requests that ended (for example a client disconnect) before they were inspected.",
        ))?;
        let actions = IntCounterVec::new(
            Opts::new(
                "merlon_policy_actions_total",
                "Policy decisions by route, action and whether they were enforced.",
            ),
            &["route", "action", "enforced"],
        )?;
        let reloads = IntCounterVec::new(
            Opts::new(
                "merlon_reload_total",
                "Config and policy reload attempts, by what was reloaded and the result.",
            ),
            &["what", "result"],
        )?;
        let t2_calls = IntCounterVec::new(
            Opts::new(
                "merlon_t2_calls_total",
                "Tier 2 calls by result (ok, timeout, expired, unavailable, bad_response) and shadow flag.",
            ),
            &["result", "shadow"],
        )?;
        let t2_latency = Histogram::with_opts(
            HistogramOpts::new("merlon_t2_duration_seconds", "Wall time of Tier 2 calls.").buckets(
                vec![
                    0.001, 0.002_5, 0.005, 0.01, 0.015, 0.02, 0.03, 0.05, 0.1, 0.25,
                ],
            ),
        )?;
        let t2_p_malicious = Histogram::with_opts(
            HistogramOpts::new(
                "merlon_t2_p_malicious",
                "Distribution of Tier 2 P(malicious); watch it for drift.",
            )
            .buckets(vec![0.01, 0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 0.9, 0.97, 0.99]),
        )?;
        let t2_shed = IntCounterVec::new(
            Opts::new(
                "merlon_t2_shed_total",
                "Requests that skipped Tier 2 because of a quota (global, key, load).",
            ),
            &["reason"],
        )?;
        let allowlisted = IntCounterVec::new(
            Opts::new(
                "merlon_allowlist_overrides_total",
                "Rejections lifted by a reviewer allowlist entry (ADR 0013), by route.",
            ),
            &["route"],
        )?;
        let challenges = IntCounterVec::new(
            Opts::new(
                "merlon_challenge_total",
                "Proof-of-work challenges (ADR 0028) by result: issued, solved, failed, and \
                 passed (a challenge skipped because the client holds a valid pass).",
            ),
            &["result"],
        )?;
        registry.register(Box::new(challenges.clone()))?;
        registry.register(Box::new(allowlisted.clone()))?;
        registry.register(Box::new(t2_calls.clone()))?;
        registry.register(Box::new(t2_latency.clone()))?;
        registry.register(Box::new(t2_p_malicious.clone()))?;
        registry.register(Box::new(t2_shed.clone()))?;
        registry.register(Box::new(actions.clone()))?;
        registry.register(Box::new(reloads.clone()))?;
        for c in [
            Box::new(t1_risk.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(t1_duration.clone()),
            Box::new(t1_bands.clone()),
            Box::new(t1_hard.clone()),
            Box::new(t1_sig_errors.clone()),
            Box::new(t1_degraded.clone()),
            Box::new(undecided.clone()),
        ] {
            registry.register(c)?;
        }
        registry.register(Box::new(requests.clone()))?;
        registry.register(Box::new(errors.clone()))?;
        registry.register(Box::new(duration.clone()))?;
        registry.register(Box::new(build_info))?;

        Ok(Self {
            registry,
            requests,
            errors,
            duration,
            t1_risk,
            t1_duration,
            t1_bands,
            t1_hard,
            t1_sig_errors,
            t1_degraded,
            undecided,
            actions,
            reloads,
            t2_calls,
            t2_latency,
            t2_p_malicious,
            t2_shed,
            allowlisted,
            challenges,
        })
    }

    /// The registry, so other components can register their own metrics.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Records one Tier 1 evaluation.
    pub fn observe_tier1(
        &self,
        risk: u8,
        band: &str,
        hard_rule: Option<&str>,
        degraded: bool,
        sig_error: bool,
        elapsed: Duration,
    ) {
        self.t1_risk.observe(f64::from(risk));
        self.t1_duration.observe(elapsed.as_secs_f64());
        self.t1_bands.with_label_values(&[band]).inc();
        if let Some(rule) = hard_rule {
            self.t1_hard.with_label_values(&[rule]).inc();
        }
        if degraded {
            self.t1_degraded.inc();
        }
        if sig_error {
            self.t1_sig_errors.inc();
        }
    }

    /// Records one policy decision.
    pub fn observe_action(&self, route: &str, action: &str, enforced: bool) {
        self.actions
            .with_label_values(&[route, action, if enforced { "true" } else { "false" }])
            .inc();
    }

    /// Records a Tier 2 call. `p_malicious` is set for answered calls.
    pub fn observe_t2(&self, result: &str, shadow: bool, secs: f64, p_malicious: Option<f32>) {
        self.t2_calls
            .with_label_values(&[result, if shadow { "true" } else { "false" }])
            .inc();
        self.t2_latency.observe(secs);
        if let Some(p) = p_malicious {
            self.t2_p_malicious.observe(f64::from(p));
        }
    }

    /// Records a rejection lifted by a reviewer allowlist entry.
    pub fn observe_allowlist_override(&self, route: &str) {
        self.allowlisted.with_label_values(&[route]).inc();
    }

    /// Records a proof-of-work challenge event: `issued`, `solved`, `failed` or `passed`.
    pub fn observe_challenge(&self, result: &str) {
        self.challenges.with_label_values(&[result]).inc();
    }

    /// Records a request that skipped Tier 2 because of a quota.
    pub fn observe_t2_shed(&self, reason: &str) {
        self.t2_shed.with_label_values(&[reason]).inc();
    }

    /// Records a reload attempt. `what` is `config` or `policy`.
    pub fn observe_reload(&self, what: &str, ok: bool) {
        self.reloads
            .with_label_values(&[what, if ok { "ok" } else { "error" }])
            .inc();
    }

    /// Counts a request that ended before it could be inspected.
    pub fn observe_undecided(&self) {
        self.undecided.inc();
    }

    /// Records one finished request. `status` is 0 if no response was sent.
    pub fn observe(&self, route: &str, status: u16, elapsed: Duration, failed: bool) {
        self.requests
            .with_label_values(&[route, status_class(status)])
            .inc();
        self.duration
            .with_label_values(&[route])
            .observe(elapsed.as_secs_f64());
        if failed {
            self.errors.with_label_values(&[route]).inc();
        }
    }

    /// Renders all metrics in the Prometheus text format.
    pub fn render(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4096);
        if let Err(e) = TextEncoder::new().encode(&self.registry.gather(), &mut buf) {
            tracing::warn!(error = %e, "failed to encode metrics");
        }
        buf
    }
}

fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "none",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_and_render() {
        let m = Metrics::new().unwrap();
        m.observe("/api/login", 200, Duration::from_millis(3), false);
        m.observe(DEFAULT_ROUTE, 502, Duration::from_millis(1), true);
        m.observe(DEFAULT_ROUTE, 0, Duration::from_millis(1), true);
        let text = String::from_utf8(m.render()).unwrap();
        assert!(text.contains(r#"merlon_http_requests_total{route="/api/login",status="2xx"} 1"#));
        assert!(text.contains(r#"merlon_http_requests_total{route="default",status="5xx"} 1"#));
        assert!(text.contains(r#"merlon_http_requests_total{route="default",status="none"} 1"#));
        assert!(text.contains(r#"merlon_proxy_errors_total{route="default"} 2"#));
        assert!(text.contains("merlon_request_duration_seconds_bucket"));
        assert!(text.contains("merlon_build_info{version="));
    }

    #[test]
    fn status_classes() {
        assert_eq!(status_class(101), "1xx");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(302), "3xx");
        assert_eq!(status_class(429), "4xx");
        assert_eq!(status_class(503), "5xx");
        assert_eq!(status_class(0), "none");
        assert_eq!(status_class(600), "none");
    }
}
