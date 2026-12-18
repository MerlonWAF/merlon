// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;

use super::*;
use crate::{HardRuleKind, RouteIn, T1In, T2In};

const TABLE: &str = include_str!("../../../../config/policies/default.json");

fn setup(tag: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("merlon-policy-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (p, t) = (root.join("profiles"), root.join("policies"));
    fs::create_dir_all(&p).unwrap();
    fs::create_dir_all(&t).unwrap();
    fs::write(p.join("default.toml"), "policy = \"default.json\"\n").unwrap();
    fs::write(t.join("default.json"), TABLE).unwrap();
    (p, t)
}

fn sample() -> PolicyInput {
    PolicyInput {
        t1: T1In {
            risk: 80,
            crs_score: 10,
            hard_rule: HardRuleKind::None,
        },
        t2: T2In::skipped(),
        route: RouteIn {
            sensitive: false,
            failure_mode: "allow".to_owned(),
        },
        second_signal: false,
    }
}

#[tokio::test]
async fn loads_shipped_config() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config");
    let set = PolicySet::load(
        format!("{root}/profiles"),
        format!("{root}/policies"),
        false,
        2,
    )
    .await
    .unwrap();
    for name in ["default", "login", "admin"] {
        assert!(set.has_profile(name), "{name}");
    }
}

#[tokio::test]
async fn unknown_profile_falls_back_to_default() {
    let (p, t) = setup("fallback");
    let set = PolicySet::load(&p, &t, false, 2).await.unwrap();
    let (d, v) = set.decide("nope", &sample()).await;
    assert_eq!(d.action, Action::Allow);
    assert!(v.starts_with("default@"));
}

#[tokio::test]
async fn reload_picks_up_changes_and_keeps_old_on_failure() {
    let (p, t) = setup("reload");
    let set = PolicySet::load(&p, &t, false, 2).await.unwrap();
    let v1 = set.version("default").unwrap();

    // Change the table: version changes after reload.
    fs::write(t.join("default.json"), TABLE.replace("P99", "P99x")).unwrap();
    set.reload().await.unwrap();
    let v2 = set.version("default").unwrap();
    assert_ne!(v1, v2);
    assert_eq!(set.decide("default", &sample()).await.0.rule_id, "P99x");

    // Break it: reload fails, previous table stays.
    fs::write(t.join("default.json"), "{ broken").unwrap();
    assert!(set.reload().await.is_err());
    assert_eq!(set.version("default").unwrap(), v2);
    assert_eq!(set.decide("default", &sample()).await.0.rule_id, "P99x");
}

#[tokio::test]
async fn rejects_bad_profiles() {
    let (p, t) = setup("bad");
    fs::write(p.join("evil.toml"), "policy = \"../secret.json\"\n").unwrap();
    assert!(PolicySet::load(&p, &t, false, 2).await.is_err());
    fs::write(p.join("evil.toml"), "policy = \"missing.json\"\n").unwrap();
    assert!(PolicySet::load(&p, &t, false, 2).await.is_err());
    fs::write(p.join("evil.toml"), "bogus = 1\n").unwrap();
    assert!(PolicySet::load(&p, &t, false, 2).await.is_err());
}
