// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::input::{HardRuleKind, RouteIn, T1In, T2In, T2Status};

const TABLE: &str = include_str!("../../../../config/policies/default.json");

fn engine(allow_model_block: bool) -> PolicyEngine {
    PolicyEngine::from_json(TABLE.as_bytes(), allow_model_block).expect("table parses")
}

fn input(hard: HardRuleKind, t2: T2In, sensitive: bool, second: bool) -> PolicyInput {
    PolicyInput {
        t1: T1In {
            risk: 30,
            crs_score: 0,
            hard_rule: hard,
        },
        t2,
        route: RouteIn {
            sensitive,
            failure_mode: "challenge".to_owned(),
        },
        second_signal: second,
    }
}

fn ok(p: f64, cat: &str, sev: u8, conf: f64) -> T2In {
    T2In {
        status: T2Status::Ok,
        p_malicious: p,
        category: cat.to_owned(),
        severity: sev,
        confidence: conf,
    }
}

#[tokio::test]
async fn hard_rules_map_to_actions() {
    let e = engine(false);
    let d = e
        .evaluate(&input(
            HardRuleKind::CrsCritical,
            T2In::skipped(),
            false,
            true,
        ))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Block, "P1"));
    let d = e
        .evaluate(&input(
            HardRuleKind::RateLimit,
            T2In::skipped(),
            false,
            true,
        ))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::RateLimit, "P1"));
}

#[tokio::test]
async fn model_rules() {
    let e = engine(false);
    let n = HardRuleKind::None;
    let d = e
        .evaluate(&input(n, ok(0.98, "sqli", 4, 0.9), false, true))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Block, "P2"));
    let d = e
        .evaluate(&input(n, ok(0.95, "scraping", 2, 0.9), false, false))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::RateLimit, "P3"));
    let d = e
        .evaluate(&input(n, ok(0.85, "xss", 2, 0.9), true, false))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Challenge, "P4"));
    let d = e
        .evaluate(&input(n, ok(0.70, "xss", 2, 0.9), false, false))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Log, "P5"));
    let d = e
        .evaluate(&input(n, ok(0.10, "none", 1, 0.3), false, false))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Log, "P5"));
    let d = e.evaluate(&input(n, T2In::skipped(), false, false)).await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Allow, "P99"));
}

#[tokio::test]
async fn tier2_failure_uses_route_failure_mode() {
    let e = engine(false);
    let d = e
        .evaluate(&input(HardRuleKind::None, T2In::failed(), true, false))
        .await;
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Challenge, "P6"));
}

#[tokio::test]
async fn invariant_model_alone_never_blocks() {
    let i = input(HardRuleKind::None, ok(0.99, "sqli", 5, 0.99), false, false);
    // P2 needs a second signal, so the table already refuses; the invariant is the backstop
    // for a table that doesn't. Test it directly.
    let d = apply_invariants(
        &i,
        Decision {
            action: Action::Block,
            rule_id: "X".into(),
            reason: String::new(),
        },
        false,
    );
    assert_eq!((d.action, d.rule_id.as_str()), (Action::Challenge, "I2"));
    let d = apply_invariants(
        &i,
        Decision {
            action: Action::Block,
            rule_id: "X".into(),
            reason: String::new(),
        },
        true,
    );
    assert_eq!(d.action, Action::Block);
    let with_signal = input(HardRuleKind::None, ok(0.99, "sqli", 5, 0.99), false, true);
    let d = apply_invariants(
        &with_signal,
        Decision {
            action: Action::Block,
            rule_id: "X".into(),
            reason: String::new(),
        },
        false,
    );
    assert_eq!(d.action, Action::Block);
}

#[tokio::test]
async fn invariant_hard_rule_never_downgraded() {
    for hard in [
        HardRuleKind::CrsCritical,
        HardRuleKind::Blocklist,
        HardRuleKind::RateLimit,
    ] {
        for bad in [Action::Allow, Action::Log] {
            let i = input(hard, T2In::skipped(), false, true);
            let d = apply_invariants(
                &i,
                Decision {
                    action: bad,
                    rule_id: "X".into(),
                    reason: String::new(),
                },
                false,
            );
            assert_eq!(Some(d.action), hard.action());
            assert_eq!(d.rule_id, "I1");
        }
    }
}

#[tokio::test]
async fn bad_table_is_rejected_or_degrades_safely() {
    assert!(PolicyEngine::from_json(b"not json", false).is_err());
    // An empty-but-valid graph yields no action: evaluate() must still answer, never panic.
    let empty = br#"{"nodes":[],"edges":[]}"#;
    if let Ok(e) = PolicyEngine::from_json(empty, false) {
        let d = e
            .evaluate(&input(
                HardRuleKind::Blocklist,
                T2In::skipped(),
                false,
                false,
            ))
            .await;
        assert_eq!(d.action, Action::Block);
    }
}

#[test]
fn tarpit_is_no_longer_an_action() {
    // ADR 0018: a table naming it is a configuration error, not a silent block.
    assert_eq!(Action::parse("tarpit"), None);
    for a in ["allow", "log", "challenge", "rate_limit", "block"] {
        assert!(Action::parse(a).is_some(), "{a}");
    }
}
