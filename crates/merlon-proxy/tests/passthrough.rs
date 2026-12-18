// SPDX-License-Identifier: Apache-2.0

//! End-to-end check of the `merlon` binary: start it against a throwaway upstream and
//! confirm requests pass through, are inspected, and produce decision events.
//!
//! Needs the OWASP CRS (`scripts/fetch-crs.sh`). Skipped without it unless
//! `MERLON_REQUIRE_CRS` is set, as in CI.

// Test-only crate: helpers outside #[test] fns may panic on setup failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;

#[test]
fn proxies_inspects_and_emits_events() {
    let Some(crs) = crs_dir() else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());

    let dir = std::env::temp_dir().join(format!("merlon-passthrough-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("merlon.toml");
    let events_path = dir.join("events.jsonl");
    let (crs, events) = (crs.display().to_string(), events_path.display().to_string());
    let (profiles, policies) = policy_dirs();
    std::fs::write(
        &cfg,
        format!(
            r#"
mode = "monitor"
default_upstream = "app"
[server]
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
threads = 1
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{upstream}"
[tier1]
crs_dir = "{crs}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
[events]
sinks = ["file"]
file = "{events}"
[upstreams.dead]
url = "http://merlon-test.invalid:80"
[routes."/api/login"]
profile = "login"
sensitive = true
[routes."/broken/*"]
profile = "default"
upstream = "dead"
"#
        ),
    )
    .unwrap();

    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(r) = get(admin, "/readyz")
            && r.starts_with("HTTP/1.1 200")
        {
            break;
        }
        assert!(Instant::now() < deadline, "merlon did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }

    assert!(get(admin, "/healthz").unwrap().starts_with("HTTP/1.1 200"));

    let r = get(listen, "/api/login?x=1").unwrap();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("x-upstream: toy"), "{r}");
    assert!(
        r.ends_with("upstream saw: GET /api/login?x=1 HTTP/1.1"),
        "{r}"
    );

    let r = get(listen, "/other").unwrap();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");

    // An upstream that can't be resolved gives a 502, not a crash.
    let r = get(listen, "/broken/thing").unwrap();
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
    assert!(get(listen, "/other").unwrap().starts_with("HTTP/1.1 200"));

    let metrics = get(admin, "/metrics").unwrap();
    assert!(
        metrics.contains(r#"merlon_http_requests_total{route="/api/login",status="2xx"} 1"#),
        "{metrics}"
    );
    assert!(metrics.contains(r#"merlon_http_requests_total{route="default",status="2xx"} 2"#));
    assert!(metrics.contains(r#"merlon_proxy_errors_total{route="/broken/*"} 1"#));

    // Attacks are forwarded (this milestone observes only) and leave an event.
    let r = get(
        listen,
        "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
    )
    .unwrap();
    assert!(
        r.starts_with("HTTP/1.1 200"),
        "monitor mode must not block: {r}"
    );

    // A POST body reaches the upstream intact after being inspected.
    let secret = "Zq9SuperSecretPw1234";
    let form = format!("user=bob&password={secret}&note=hello");
    let r = post(
        listen,
        "/api/login",
        "application/x-www-form-urlencoded",
        &form,
    )
    .unwrap();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(
        r.ends_with(&format!("body={form}")),
        "upstream got the original body: {r}"
    );

    let events = wait_for_events(&events_path, 6);
    let by_uri = |needle: &str| {
        events
            .iter()
            .find(|e| e["route"].as_str().is_some_and(|r| r.contains(needle)))
            .cloned()
    };
    let attack = by_uri("/search").expect("event for the attack");
    assert!(attack["t1"]["crsScore"].as_u64().unwrap() >= 5, "{attack}");
    let rules: Vec<u64> = attack["t1"]["crsRules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();
    assert!(
        rules.iter().any(|r| (942_000..943_000).contains(r)),
        "{attack}"
    );
    assert_eq!(attack["t1"]["hardRule"], "crs_critical");
    assert_eq!(attack["mode"], "monitor");

    let login = by_uri("/api/login").expect("event for the login");
    assert_eq!(login["profile"], "login");
    assert_eq!(login["t1"]["crsScore"], 0, "{login}");
    assert!(
        events.len() >= 6,
        "an event per request, got {}",
        events.len()
    );

    // Privacy: nothing from the request body or query reaches the event log.
    let raw = std::fs::read_to_string(&events_path).unwrap();
    assert!(!raw.contains(secret), "secret leaked into events");
    assert!(!raw.contains("UNION"), "request content leaked into events");

    let metrics = get(admin, "/metrics").unwrap();
    assert!(metrics.contains("merlon_t1_band_total"), "{metrics}");
    assert!(
        metrics.contains(r#"merlon_t1_hard_rule_total{rule="crs_critical"} 1"#),
        "{metrics}"
    );
    assert!(metrics.contains("merlon_events_emitted_total"));

    std::fs::remove_dir_all(&dir).unwrap();
}
