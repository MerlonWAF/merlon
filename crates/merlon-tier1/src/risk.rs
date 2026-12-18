// SPDX-License-Identifier: Apache-2.0

//! The `t1Risk` score, its bands and the hard rules.

use merlon_config::{RateConfig, RiskWeights};
use merlon_normalize::RequestContext;

/// Where a risk score falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    /// Below `clear_below`: skip Tier 2 on non-sensitive routes.
    Clear,
    /// Ambiguous: Tier 2 decides.
    Grey,
    /// Above `hot_above`.
    Hot,
}

/// A Tier 1 rule that decides on its own, before any model runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardRule {
    /// A critical CRS rule matched.
    CrsCritical,
    /// The address is on the operator's blocklist.
    Blocklist,
    /// The IP exceeded the hard rate limit.
    RateLimit,
}

impl HardRule {
    /// Name used in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CrsCritical => "crs_critical",
            Self::Blocklist => "blocklist",
            Self::RateLimit => "rate_limit",
        }
    }
}

/// Computes `t1Risk` (0 to 100) from a context whose `rate`, `crs`, `reputation`,
/// `asn_type` and `flags` are filled in. `cloud` says the address is in a cloud range.
pub fn t1_risk(ctx: &RequestContext, w: &RiskWeights, rate: &RateConfig) -> u8 {
    clamp(own_points(ctx, w, rate).saturating_add(escalation_points(ctx, w)))
}

/// `t1Risk` without escalation memory (the points for this client's earlier challenges and
/// blocks): how risky this request is on its own. A proof-of-work pass is checked against
/// this, so being challenged doesn't by itself make the solved puzzle too easy (ADR 0028).
pub fn t1_risk_without_escalation(ctx: &RequestContext, w: &RiskWeights, rate: &RateConfig) -> u8 {
    clamp(own_points(ctx, w, rate))
}

fn clamp(points: u32) -> u8 {
    u8::try_from(points.min(100)).unwrap_or(100)
}

/// Points for this client's challenges and blocks in the last 24 hours.
fn escalation_points(ctx: &RequestContext, w: &RiskWeights) -> u32 {
    ctx.reputation
        .prior_blocks_24h
        .saturating_mul(w.per_prior_block)
        .min(w.prior_block_cap)
}

/// Every risk point except escalation memory.
fn own_points(ctx: &RequestContext, w: &RiskWeights, rate: &RateConfig) -> u32 {
    let mut risk: u32 = 0;

    risk += (ctx.crs.anomaly_score.saturating_mul(w.crs_per_point)).min(w.crs_cap);

    let ip = ctx.rate.ip_per_min;
    if ip > rate.soft_per_min.saturating_mul(2) {
        risk += w.rate_over_double;
    } else if ip > rate.soft_per_min {
        risk += w.rate_over_soft;
    }
    let fa = ctx.rate.failed_auth_15m;
    if fa >= 10 {
        risk += w.failed_auth_10;
    } else if fa >= 5 {
        risk += w.failed_auth_5;
    }

    if ctx.reputation.tor_exit {
        risk += w.tor_exit;
    }
    if ctx.asn_type == merlon_normalize::AsnType::Cloud {
        risk += w.cloud_asn;
    }

    match ctx.flags.decode_passes {
        0 | 1 => {}
        2 => risk += w.decode_double,
        _ => risk += w.decode_deep,
    }
    if ctx.flags.null_bytes {
        risk += w.null_bytes;
    }
    if ctx.flags.control_chars {
        risk += w.control_chars;
    }
    if ctx.flags.oversize {
        risk += w.oversize;
    }
    risk
}

/// Classifies a score.
pub fn band(risk: u8, clear_below: u8, hot_above: u8) -> Band {
    if risk < clear_below {
        Band::Clear
    } else if risk > hot_above {
        Band::Hot
    } else {
        Band::Grey
    }
}

/// The first hard rule that applies, if any.
pub fn hard_rule(ctx: &RequestContext, has_critical: bool, rate: &RateConfig) -> Option<HardRule> {
    if ctx.reputation.ip_list_hit {
        Some(HardRule::Blocklist)
    } else if has_critical {
        Some(HardRule::CrsCritical)
    } else if ctx.rate.ip_per_min >= rate.hard_per_min {
        Some(HardRule::RateLimit)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use merlon_normalize::{NormalizeOptions, RawRequest, build_context};

    use super::*;

    fn ctx() -> RequestContext {
        build_context(
            &RawRequest {
                request_id: "r",
                method: "GET",
                target: "/",
                headers: &[],
                body: b"",
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                route_template: None,
            },
            &NormalizeOptions::default(),
        )
    }

    fn risk(c: &RequestContext) -> u8 {
        t1_risk(c, &RiskWeights::default(), &RateConfig::default())
    }

    #[test]
    fn clean_request_is_zero() {
        assert_eq!(risk(&ctx()), 0);
    }

    #[test]
    fn crs_points_scale_and_cap() {
        let mut c = ctx();
        c.crs.anomaly_score = 5;
        assert_eq!(risk(&c), 30);
        c.crs.anomaly_score = 100;
        assert_eq!(risk(&c), 60);
    }

    #[test]
    fn signals_add_up_and_clamp_to_100() {
        let mut c = ctx();
        c.crs.anomaly_score = 100;
        c.rate.ip_per_min = 1000;
        c.rate.failed_auth_15m = 20;
        c.reputation.tor_exit = true;
        c.reputation.prior_blocks_24h = 5;
        c.flags.decode_passes = 3;
        c.flags.null_bytes = true;
        assert_eq!(risk(&c), 100);
    }

    #[test]
    fn own_risk_leaves_out_escalation_memory() {
        let own = |c: &RequestContext| {
            t1_risk_without_escalation(c, &RiskWeights::default(), &RateConfig::default())
        };
        let mut c = ctx();
        c.flags.decode_passes = 3;
        c.reputation.prior_blocks_24h = 1;
        assert_eq!((risk(&c), own(&c)), (25, 15));
        // Escalation is capped (20 by default); the own risk is unchanged.
        c.reputation.prior_blocks_24h = 9;
        assert_eq!((risk(&c), own(&c)), (35, 15));
    }

    #[test]
    fn rate_thresholds() {
        let mut c = ctx();
        c.rate.ip_per_min = 120;
        assert_eq!(risk(&c), 0);
        c.rate.ip_per_min = 121;
        assert_eq!(risk(&c), 10);
        c.rate.ip_per_min = 241;
        assert_eq!(risk(&c), 20);
        c.rate.failed_auth_15m = 5;
        assert_eq!(risk(&c), 30);
    }

    #[test]
    fn bands() {
        assert_eq!(band(19, 20, 70), Band::Clear);
        assert_eq!(band(20, 20, 70), Band::Grey);
        assert_eq!(band(70, 20, 70), Band::Grey);
        assert_eq!(band(71, 20, 70), Band::Hot);
    }

    #[test]
    fn hard_rules_in_priority_order() {
        let rate = RateConfig::default();
        let mut c = ctx();
        assert_eq!(hard_rule(&c, false, &rate), None);
        c.rate.ip_per_min = 600;
        assert_eq!(hard_rule(&c, false, &rate), Some(HardRule::RateLimit));
        assert_eq!(hard_rule(&c, true, &rate), Some(HardRule::CrsCritical));
        c.reputation.ip_list_hit = true;
        assert_eq!(hard_rule(&c, true, &rate), Some(HardRule::Blocklist));
    }
}
