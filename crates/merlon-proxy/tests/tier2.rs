// SPDX-License-Identifier: Apache-2.0

//! Tier 2 behaviour end to end: shadow mode, live mode, failure modes, deadlines, quotas
//! and a dead remote judge. Uses the stub backend (and a closed port for "judge down").
//!
//! Needs the OWASP CRS; skipped without it unless `MERLON_REQUIRE_CRS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;

struct Harness {
    _child: KillOnDrop,
    listen: u16,
    admin: u16,
    cfg_path: std::path::PathBuf,
    events_path: std::path::PathBuf,
    crs: String,
    upstream: u16,
    context: bool,
}

fn config(h: &Harness, judge: &str) -> String {
    let (profiles, policies) = policy_dirs();
    format!(
        r#"
mode = "enforce"
default_upstream = "app"
[server]
listen = "127.0.0.1:{}"
admin_listen = "127.0.0.1:{}"
threads = 1
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{}"
[tier1]
crs_dir = "{}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
watch_secs = 1
[events]
sinks = ["file"]
file = "{}"
include_context = {}
[routes."/api/login"]
profile = "login"
sensitive = true
failure_mode = "challenge"
[routes."/api/soft"]
profile = "default"
sensitive = true
failure_mode = "allow"
{judge}
"#,
        h.listen,
        h.admin,
        h.upstream,
        h.crs,
        h.events_path.display(),
        h.context
    )
}

fn start(tag: &str, judge: &str) -> Option<Harness> {
    start_with(tag, judge, false)
}

fn start_with(tag: &str, judge: &str, context: bool) -> Option<Harness> {
    let crs = crs_dir()?;
    let upstream = spawn_upstream();
    let dir = std::env::temp_dir().join(format!("merlon-t2-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut h = Harness {
        _child: KillOnDrop(Command::new("true").spawn().unwrap()),
        listen: free_port(),
        admin: free_port(),
        cfg_path: dir.join("merlon.toml"),
        events_path: dir.join("events.jsonl"),
        crs: crs.display().to_string(),
        upstream,
        context,
    };
    std::fs::write(&h.cfg_path, config(&h, judge)).unwrap();
    h._child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&h.cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("ready", || {
        get(h.admin, "/readyz").is_ok_and(|r| r.starts_with("HTTP/1.1 200"))
    });
    Some(h)
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Harness {
    fn rewrite(&self, judge: &str) {
        std::fs::write(&self.cfg_path, config(self, judge)).unwrap();
    }

    fn status(&self, path: &str) -> u16 {
        let r = get(self.listen, path).unwrap();
        r.split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// The most recent event for a request path (matched by a marker in `route`/profile).
    fn events(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.events_path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Sends `path` and returns (status, the event it produced).
    fn send(&self, path: &str) -> (u16, Value) {
        let before = self.events().len();
        let status = self.status(path);
        wait_until("an event", || self.events().len() > before);
        (status, self.events().pop().unwrap())
    }
}

const STUB: &str = "[judge]\nenabled = true\ndefault_backend = \"stub\"\ndeadline_ms = 40\n";

fn judge(extra: &str, shadow: bool) -> String {
    format!("{STUB}shadow = {shadow}\n{extra}")
}

#[test]
fn shadow_logs_tier2_but_changes_nothing() {
    let Some(h) = start("shadow", &judge("", true)) else {
        return;
    };
    let (status, ev) = h.send("/api/login?x=STUB_MALICIOUS");
    assert_eq!(status, 200, "shadow mode must not change the decision");
    assert_eq!(ev["t2"]["status"], "ok");
    assert_eq!(ev["t2"]["shadow"], true);
    assert!(ev["t2"]["pMalicious"].as_f64().unwrap() > 0.9);
    assert_eq!(ev["t2"]["category"], "sqli");
    assert_eq!(ev["t2"]["model"], "stub-1");
    assert_eq!(ev["policy"]["rule"], "P99");
    assert_eq!(ev["policy"]["action"], "allow");

    // Failures are logged, but don't change the decision either.
    let (status, ev) = h.send("/api/login?x=STUB_ERROR");
    assert_eq!(status, 200);
    assert_eq!(ev["t2"]["status"], "unavailable");
    let (status, ev) = h.send("/api/login?x=STUB_TIMEOUT");
    assert_eq!(status, 200);
    assert_eq!(ev["t2"]["status"], "timeout");
    assert!(ev["t2"]["ms"].as_f64().unwrap() >= 30.0);

    // A clear, non-sensitive request never reaches Tier 2.
    let (_, ev) = h.send("/hello?x=STUB_MALICIOUS");
    assert!(ev.get("t2").is_none(), "{ev}");
}

#[test]
fn live_mode_lets_the_model_act_through_the_policy() {
    let Some(h) = start("live", &judge("", false)) else {
        return;
    };
    // P4: high P(malicious) on a sensitive route is challenged, not blocked (I2 and P2 need
    // an independent signal).
    let (status, ev) = h.send("/api/login?x=STUB_MALICIOUS");
    assert_eq!(status, 401);
    assert_eq!(ev["policy"]["rule"], "P4");
    assert_eq!(ev["policy"]["action"], "challenge");
    assert_eq!(ev["t2"]["shadow"], serde_json::Value::Null);
    // A benign sensitive request: model says fine, so allow.
    let (status, ev) = h.send("/api/login?x=hello");
    assert_eq!(status, 200);
    assert_eq!(ev["policy"]["rule"], "P99");
    // P6: Tier 2 fails, so the route's failure mode applies. login says challenge.
    let (status, ev) = h.send("/api/login?x=STUB_ERROR");
    assert_eq!(status, 401);
    assert_eq!(ev["policy"]["rule"], "P6");
    assert_eq!(ev["t2"]["status"], "unavailable");
    let (status, _) = h.send("/api/login?x=STUB_TIMEOUT");
    assert_eq!(status, 401);
    // ... and a route whose failure mode is allow lets it through.
    let (status, ev) = h.send("/api/soft?x=STUB_ERROR");
    assert_eq!(status, 200);
    assert_eq!(ev["policy"]["rule"], "P6");
    assert_eq!(ev["policy"]["action"], "allow");
}

#[test]
fn flipping_shadow_off_takes_effect_on_reload() {
    let Some(h) = start("flip", &judge("", true)) else {
        return;
    };
    assert_eq!(h.status("/api/login?x=STUB_MALICIOUS"), 200);
    h.rewrite(&judge("", false));
    wait_until("shadow off", || {
        h.status("/api/login?x=STUB_MALICIOUS") == 401
    });
}

#[test]
fn quota_sheds_instead_of_calling() {
    let Some(h) = start(
        "quota",
        &judge("[judge.quota]\nper_key_per_min = 2\n", true),
    ) else {
        return;
    };
    let statuses: Vec<String> = (0..4)
        .map(|_| {
            h.send("/api/login?x=a").1["t2"]["status"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(statuses, ["ok", "ok", "shed", "shed"]);
    assert!(
        get(h.admin, "/metrics")
            .unwrap()
            .contains(r#"merlon_t2_shed_total{reason="key"} 2"#)
    );
}

#[test]
fn a_dead_remote_judge_degrades_cleanly() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let remote = format!(
        "[judge]\nenabled = true\ndefault_backend = \"remote\"\ndeadline_ms = 40\nshadow = false\n[judge.remote]\nurl = \"{dead}\"\n"
    );
    let Some(h) = start("dead", &remote) else {
        return;
    };
    let started = Instant::now();
    let (status, ev) = h.send("/api/login?x=1");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "must not hang on a dead judge"
    );
    assert_eq!(status, 401, "login's failure mode is challenge");
    assert_eq!(ev["t2"]["status"], "unavailable");
    assert_eq!(ev["policy"]["rule"], "P6");
    // Tier 1 still works with the judge down: hard rules block, clean traffic passes.
    assert_eq!(
        h.status("/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"),
        403
    );
    assert_eq!(h.status("/hello"), 200);
    assert_eq!(h.status("/api/soft?x=1"), 200, "failure mode allow");
    let metrics = get(h.admin, "/metrics").unwrap();
    assert!(metrics.contains(r#"merlon_t2_calls_total{result="unavailable",shadow="false"}"#));
}

/// With `events.include_context`, an event carries the masked model state for the review UI:
/// the structure of the attack is there, a secret and an email are not.
#[test]
fn context_is_attached_only_when_asked_and_is_masked() {
    let secret = "hunter2-s3cr3t-value";
    let path = format!("/api/login?x=STUB_MALICIOUS&password={secret}&email=alice.k@example.com");

    let Some(on) = start_with("ctx-on", &judge("", true), true) else {
        return;
    };
    let (_, ev) = on.send(&path);
    let context = ev["context"]
        .as_str()
        .expect("context present when enabled");
    assert!(
        context.contains("STUB_MALICIOUS"),
        "payload structure kept: {context}"
    );
    assert!(
        !context.contains(secret),
        "a password reached the event: {context}"
    );
    assert!(
        !context.contains("alice.k@example.com"),
        "an email reached the event"
    );
    assert!(!ev.to_string().contains(secret));
    // A request that never reached Tier 2 has no state, so no context.
    let (_, ev) = on.send("/hello?x=1");
    assert!(ev.get("context").is_none(), "{ev}");

    let Some(off) = start("ctx-off", &judge("", true)) else {
        return;
    };
    let (_, ev) = off.send(&path);
    assert!(ev.get("context").is_none(), "off by default: {ev}");
}
