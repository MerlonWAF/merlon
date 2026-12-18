// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The current time as an RFC 3339 UTC string.
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// One decision, as written to the sinks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionEvent {
    /// When the decision was made (UTC).
    pub ts: String,
    /// Request id, also shown to blocked clients as the reference id.
    pub request_id: String,
    /// Route pattern, or the masked canonical path when no route matched.
    pub route: String,
    /// Profile name, when the route has one.
    pub profile: Option<String>,
    /// `monitor` or `enforce`.
    pub mode: String,
    /// Tier 1 results.
    pub t1: Tier1Event,
    /// Tier 2 results, when the judge ran (from M3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t2: Option<Tier2Event>,
    /// The policy decision (from M2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyEvent>,
    /// The masked model state (section 7), present only when `events.include_context` is on and
    /// Tier 2 ran. For the review UI; never raw request content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Tier 1 signals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tier1Event {
    /// `t1Risk`, 0 to 100.
    pub risk: u8,
    /// CRS anomaly score.
    pub crs_score: u32,
    /// Matched CRS rule ids.
    pub crs_rules: Vec<u32>,
    /// Request rates.
    pub rate: RateEvent,
    /// Reputation hits.
    pub reputation: ReputationEvent,
    /// Normalisation flags.
    pub flags: FlagsEvent,
    /// Which hard rule fired (`crs_critical`, `blocklist`, `rate_limit`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard_rule: Option<String>,
    /// Counters fell back to per-node memory because Redis was unavailable.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub degraded: bool,
    /// The signature engine failed or timed out for this request.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub sig_error: bool,
}

/// Request rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateEvent {
    /// Requests from the IP in the last minute.
    pub ip_per_min: u32,
    /// Requests to the route in the last minute.
    pub route_per_min: u32,
    /// Failed authentications from the IP in the last 15 minutes.
    pub failed_auth_15m: u32,
}

/// Reputation hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationEvent {
    /// On a blocklist.
    pub ip_list_hit: bool,
    /// A Tor exit.
    pub tor_exit: bool,
    /// Prior challenges and blocks in the last 24 hours.
    pub prior_blocks_24h: u32,
}

/// Normalisation flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagsEvent {
    /// Most decode passes any field needed.
    pub decode_passes: u8,
    /// A NUL byte was present.
    pub null_bytes: bool,
    /// Parts of the request were truncated or dropped.
    pub oversize: bool,
}

/// Tier 2 result, or why there isn't one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tier2Event {
    /// `ok`, or why there is no answer: `timeout`, `unavailable`, `bad_response`, or
    /// `shed` (skipped because of a quota).
    pub status: String,
    /// Shadow mode: the answer was logged but not given to the policy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub shadow: bool,
    /// Calibrated probability that the request is malicious.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p_malicious: Option<f32>,
    /// Most likely attack category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Severity, 1 to 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<u8>,
    /// Model version.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    /// Calibration version.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cal: String,
    /// Judge latency in milliseconds (wall time of the call, including the network).
    pub ms: f32,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvent {
    /// Decision table version.
    pub version: String,
    /// Rule that matched, e.g. `P4`.
    pub rule: String,
    /// The action decided.
    pub action: String,
    /// Whether the action was applied (false in monitor mode).
    pub enforced: bool,
}

/// A sample event for tests in this crate.
#[cfg(test)]
pub(crate) fn tests_sample() -> DecisionEvent {
    tests::sample()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> DecisionEvent {
        DecisionEvent {
            ts: "2026-12-10T09:00:00Z".to_owned(),
            request_id: "req-1".to_owned(),
            route: "/api/login".to_owned(),
            profile: Some("login".to_owned()),
            mode: "monitor".to_owned(),
            t1: Tier1Event {
                risk: 42,
                crs_score: 5,
                crs_rules: vec![942_100],
                rate: RateEvent {
                    ip_per_min: 61,
                    route_per_min: 90,
                    failed_auth_15m: 0,
                },
                reputation: ReputationEvent {
                    ip_list_hit: false,
                    tor_exit: false,
                    prior_blocks_24h: 0,
                },
                flags: FlagsEvent {
                    decode_passes: 1,
                    null_bytes: false,
                    oversize: false,
                },
                hard_rule: None,
                degraded: false,
                sig_error: false,
            },
            t2: None,
            policy: None,
            context: None,
        }
    }

    #[test]
    fn serialises_with_camel_case_and_omits_empty_parts() {
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&sample()).unwrap()).unwrap();
        assert_eq!(v["requestId"], "req-1");
        assert_eq!(v["t1"]["crsScore"], 5);
        assert_eq!(v["t1"]["rate"]["ipPerMin"], 61);
        assert!(v.get("t2").is_none() && v.get("policy").is_none());
        assert!(
            v.get("context").is_none(),
            "no context unless one is attached"
        );
        assert!(v["t1"].get("degraded").is_none() && v["t1"].get("hardRule").is_none());
    }

    #[test]
    fn context_is_written_when_present() {
        let mut e = sample();
        e.context = Some("METHOD GET".to_owned());
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(v["context"], "METHOD GET");
    }

    #[test]
    fn timestamp_is_rfc3339_utc() {
        let t = now_rfc3339();
        assert!(t.ends_with('Z') && t.len() >= 20, "{t}");
    }
}
