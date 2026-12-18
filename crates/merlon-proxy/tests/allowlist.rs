// SPDX-License-Identifier: Apache-2.0

//! The false-positive allowlist (ADR 0013), against the real binary and a real Redis.
//!
//! Needs the OWASP CRS and `MERLON_TEST_REDIS`; skipped without them unless
//! `MERLON_REQUIRE_CRS` / `MERLON_REQUIRE_REDIS` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;

const ATTACK: &str = "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--";

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn reference(resp: &str) -> String {
    resp.split("Reference: ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .expect("a reference id")
        .to_owned()
}

#[test]
fn reviewer_allowlist_overrides_a_block_for_that_client_and_route_only() {
    let Some(crs) = crs_dir() else { return };
    let redis_url = std::env::var("MERLON_TEST_REDIS").ok();
    assert!(
        redis_url.is_some() || std::env::var_os("MERLON_REQUIRE_REDIS").is_none(),
        "MERLON_TEST_REDIS is required"
    );
    let Some(redis_url) = redis_url else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-allowlist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events_path = dir.join("events.jsonl");
    let (profiles, policies) = policy_dirs();
    let cfg_path = dir.join("merlon.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
mode = "enforce"
default_upstream = "app"
[server]
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
threads = 1
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{upstream}"
[redis]
url = "{redis_url}"
[tier1]
crs_dir = "{crs}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
[routes."/search"]
profile = "default"
[routes."/other"]
profile = "default"
[events]
sinks = ["file"]
file = "{events}"
"#,
            crs = crs.display(),
            events = events_path.display(),
        ),
    )
    .unwrap();
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg_path)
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

    let mut redis = redis::Client::open(redis_url.as_str())
        .unwrap()
        .get_connection()
        .unwrap();

    // 1. A block carries a reference id, and the proxy remembers who it was for.
    // The record is written after the response is sent (the response never waits on it), so
    // poll for it instead of reading it the instant the 403 arrives. It is also best effort:
    // if a Redis call on a slow runner times out, the proxy falls back to memory for a short
    // cool-down and skips the write, so a block inside that window is retried until one is
    // recorded.
    let record = (0..6)
        .find_map(|_| {
            let resp = get(listen, ATTACK).unwrap();
            assert_eq!(status(&resp), 403, "{resp}");
            let id = reference(&resp);
            for _ in 0..20 {
                let record: Option<String> = redis::cmd("GET")
                    .arg(format!("merlon:ref:{id}"))
                    .query(&mut redis)
                    .unwrap();
                if let Some(record) = record {
                    return Some(record);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            None
        })
        .expect("the block record was never written");
    let record: serde_json::Value = serde_json::from_str(&record).unwrap();
    let (ip, route) = (
        record["ip"].as_str().unwrap().to_owned(),
        record["route"].as_str().unwrap().to_owned(),
    );
    assert_eq!(ip, "127.0.0.1");
    assert_eq!(route, "/search");

    // 2. A reviewer allowlists that client and route, as the review UI does.
    let member = format!("{ip}|{route}");
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    let _guard = Cleanup {
        client: redis::Client::open(redis_url.as_str()).unwrap(),
        member: member.clone(),
    };
    let _: () = redis::cmd("ZADD")
        .arg("merlon:allowlist")
        .arg(expires)
        .arg(&member)
        .query(&mut redis)
        .unwrap();

    // 3. The same request now passes, and the decision log says why.
    let resp = get(listen, ATTACK).unwrap();
    assert_eq!(status(&resp), 200, "allowlisted: {resp}");
    let evs = wait_for_events(&events_path, 2);
    let last = &evs[evs.len() - 1]["policy"];
    assert_eq!(last["rule"], "AL");
    assert_eq!(last["action"], "allow");

    // 4. It is scoped: the same client is still blocked on another route.
    let other = get(
        listen,
        "/other?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
    )
    .unwrap();
    assert_eq!(status(&other), 403, "{other}");

    // 5. Removing the entry restores the block.
    let _: () = redis::cmd("ZREM")
        .arg("merlon:allowlist")
        .arg(&member)
        .query(&mut redis)
        .unwrap();
    let resp = get(listen, ATTACK).unwrap();
    assert_eq!(status(&resp), 403, "{resp}");
}

#[test]
fn reviewer_allowlist_cannot_lift_a_blocklist_hit() {
    // ADR 0013: only CRS matches can be overridden. The operator's own blocklist is absolute.
    let Some(crs) = crs_dir() else { return };
    let redis_url = std::env::var("MERLON_TEST_REDIS").ok();
    assert!(
        redis_url.is_some() || std::env::var_os("MERLON_REQUIRE_REDIS").is_none(),
        "MERLON_TEST_REDIS is required"
    );
    let Some(redis_url) = redis_url else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-allowlist-bl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events_path = dir.join("events.jsonl");
    let blocklist = dir.join("blocklist.txt");
    std::fs::write(&blocklist, "# the test client\n127.0.0.1\n").unwrap();
    let (profiles, policies) = policy_dirs();
    let cfg_path = dir.join("merlon.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
mode = "enforce"
default_upstream = "app"
[server]
listen = "127.0.0.1:{listen}"
admin_listen = "127.0.0.1:{admin}"
threads = 1
grace_period_secs = 0
[upstreams.app]
url = "http://127.0.0.1:{upstream}"
[redis]
url = "{redis_url}"
[tier1]
crs_dir = "{crs}"
[tier1.reputation]
blocklist = "{blocklist}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
[routes."/lists"]
profile = "default"
[events]
sinks = ["file"]
file = "{events}"
"#,
            crs = crs.display(),
            blocklist = blocklist.display(),
            events = events_path.display(),
        ),
    )
    .unwrap();
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg_path)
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
    let mut redis = redis::Client::open(redis_url.as_str())
        .unwrap()
        .get_connection()
        .unwrap();

    // A perfectly ordinary request from a blocklisted address is rejected...
    let resp = get(listen, "/lists?q=shoes").unwrap();
    assert_eq!(status(&resp), 403, "{resp}");

    // ...and a reviewer entry for that client and route does not lift it.
    let member = "127.0.0.1|/lists".to_owned();
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    let _guard = Cleanup {
        client: redis::Client::open(redis_url.as_str()).unwrap(),
        member: member.clone(),
    };
    let _: () = redis::cmd("ZADD")
        .arg("merlon:allowlist")
        .arg(expires)
        .arg(&member)
        .query(&mut redis)
        .unwrap();
    let resp = get(listen, "/lists?q=shoes").unwrap();
    assert_eq!(
        status(&resp),
        403,
        "blocklist must win over the allowlist: {resp}"
    );
    let evs = wait_for_events(&events_path, 2);
    assert_ne!(evs[evs.len() - 1]["policy"]["rule"], "AL");
}

/// Removes the allowlist entry even if an assertion fails, so other runs are not affected.
struct Cleanup {
    client: redis::Client,
    member: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Ok(mut c) = self.client.get_connection() {
            let _: Result<(), _> = redis::cmd("ZREM")
                .arg("merlon:allowlist")
                .arg(&self.member)
                .query(&mut c);
        }
    }
}
