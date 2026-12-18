// SPDX-License-Identifier: Apache-2.0

//! Replays the attack and benign corpora through the real binary in enforce mode and
//! asserts the action for every case: the default policy blocks exactly the requests that
//! trip a critical CRS rule, and allows everything else (there is no Tier 2 yet).
//!
//! The expectation comes from running the same request through the signature engine
//! directly, so this checks that the whole proxy path (header handling, body buffering,
//! normalisation, policy, response) agrees with the engine on every case.
//!
//! Needs the OWASP CRS; skipped without it unless `MERLON_REQUIRE_CRS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use merlon_modsec_sys::{EngineConfig, ModSecEngine, SigRequest};
use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load(name: &str) -> Vec<Value> {
    std::fs::read_to_string(root().join("tests/corpora").join(name))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// The headers sent for a case: a browser-like baseline plus the case's own.
fn headers(c: &Value, body: &str) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> = vec![
        ("Host".into(), "shop.example".into()),
        (
            "User-Agent".into(),
            "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0".into(),
        ),
        ("Accept".into(), "text/html,application/xhtml+xml".into()),
    ];
    if let Some(ct) = s(c, "content_type") {
        h.push(("Content-Type".into(), ct.to_owned()));
        h.push(("Content-Length".into(), body.len().to_string()));
    }
    if let Some(extra) = c.get("headers").and_then(Value::as_object) {
        for (k, v) in extra {
            h.retain(|(hk, _)| !hk.eq_ignore_ascii_case(k));
            h.push((k.clone(), v.as_str().unwrap_or_default().to_owned()));
        }
    }
    h
}

fn send(port: u16, method: &str, target: &str, hs: &[(String, String)], body: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\n");
    for (k, v) in hs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    // A reset after the response is fine; we only need the status line.
    let _ = stream.read_to_string(&mut out);
    out.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[test]
fn corpus_actions_match_the_policy() {
    let Some(crs) = crs_dir() else { return };
    let engine = ModSecEngine::new(&EngineConfig {
        rules_dir: crs.clone(),
        paranoia: 1,
        body_limit: 1 << 20,
    })
    .unwrap();

    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-corpus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("merlon.toml");
    let (profiles, policies) = policy_dirs();
    std::fs::write(
        &cfg,
        format!(
            r#"
mode = "enforce"
default_upstream = "app"
[server]
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
threads = 2
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{upstream}"
[tier1]
crs_dir = "{crs}"
[tier1.rate]
soft_per_min = 100000
hard_per_min = 100000
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
[events]
sinks = []
"#,
            crs = crs.display()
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
    while !get(admin, "/readyz").is_ok_and(|r| r.starts_with("HTTP/1.1 200")) {
        assert!(Instant::now() < deadline, "merlon did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }

    let (mut blocked, mut allowed, mut parser_rejected, mut mismatches) = (0, 0, 0, Vec::new());
    for file in ["attacks.jsonl", "benign.jsonl"] {
        for c in load(file) {
            let id = s(&c, "id").unwrap();
            let method = s(&c, "method").unwrap();
            let target = s(&c, "target").unwrap();
            let body = s(&c, "body").unwrap_or_default();
            let hs = headers(&c, body);

            let hs_bytes: Vec<(&[u8], &[u8])> = hs
                .iter()
                .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
                .collect();
            let critical = engine
                .inspect(&SigRequest {
                    method,
                    uri: target,
                    http_version: "1.1",
                    client_ip: "127.0.0.1",
                    headers: &hs_bytes,
                    body: body.as_bytes(),
                })
                .unwrap()
                .has_critical();

            let got = send(listen, method, target, &hs, body);
            let want = if critical { 403 } else { 200 };
            if critical {
                blocked += 1;
            } else {
                allowed += 1;
            }
            // A target with raw `<`/`>` is refused by the HTTP parser with 400 before Merlon
            // sees it. It's still rejected and never forwarded, so it counts as blocked.
            let parser_400 = critical && got == 400;
            if parser_400 {
                parser_rejected += 1;
            }
            if got != want && !parser_400 {
                mismatches.push(format!("{id}: want {want}, got {got}"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "action mismatches:\n{}",
        mismatches.join("\n")
    );
    assert!(
        parser_rejected <= 2,
        "{parser_rejected} cases rejected by the HTTP parser"
    );
    // Sanity: the corpus exercises both outcomes in volume.
    assert!(blocked >= 40, "only {blocked} blocked");
    assert!(allowed >= 30, "only {allowed} allowed");
}
