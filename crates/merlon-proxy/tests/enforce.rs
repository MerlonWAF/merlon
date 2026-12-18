// SPDX-License-Identifier: Apache-2.0

//! Enforcement and hot reload, against the real binary.
//!
//! Needs the OWASP CRS (`scripts/fetch-crs.sh`); skipped without it unless
//! `MERLON_REQUIRE_CRS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;

const ATTACK: &str = "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--";

fn config(
    mode: &str,
    listen: u16,
    admin: u16,
    upstream: u16,
    crs: &str,
    events: &str,
    extra: &str,
) -> String {
    let (profiles, policies) = policy_dirs();
    format!(
        r#"
mode = "{mode}"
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
[tier1.rate]
soft_per_min = 5
hard_per_min = 20
[policy]
profiles_dir = "{profiles}"
policies_dir = "{policies}"
watch_secs = 1
[events]
sinks = ["file"]
file = "{events}"
[routes."/api/login"]
profile = "login"
sensitive = true
[routes."/monitor-only/*"]
profile = "default"
mode = "monitor"
{extra}
"#
    )
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn wait_ready(admin: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !get(admin, "/readyz").is_ok_and(|r| r.starts_with("HTTP/1.1 200")) {
        assert!(Instant::now() < deadline, "merlon did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn enforces_policy_and_reloads_without_restart() {
    let Some(crs) = crs_dir() else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-enforce-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("merlon.toml");
    let events_path = dir.join("events.jsonl");
    let (crs, events) = (crs.display().to_string(), events_path.display().to_string());
    let write = |mode: &str, extra: &str| {
        std::fs::write(
            &cfg_path,
            config(mode, listen, admin, upstream, &crs, &events, extra),
        )
        .unwrap();
    };

    // Start in monitor mode: everything is forwarded, but decisions are still made.
    write("monitor", "");
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(admin);

    let resp = get(listen, ATTACK).unwrap();
    assert_eq!(status(&resp), 200, "monitor mode never enforces: {resp}");
    let evs = wait_for_events(&events_path, 1);
    let policy = &evs[0]["policy"];
    assert_eq!(policy["action"], "block");
    assert_eq!(policy["enforced"], false);

    // Flip to enforce through a file change: no restart.
    write("enforce", "");
    eventually("enforce mode to take effect", || {
        status(&get(listen, ATTACK).unwrap()) == 403
    });
    let resp = get(listen, ATTACK).unwrap();
    assert!(
        resp.contains("Reference: "),
        "block carries a reference id: {resp}"
    );
    assert!(
        !resp.to_lowercase().contains("sql"),
        "block reveals nothing about why: {resp}"
    );
    assert!(resp.to_lowercase().contains("x-merlon-reference"));

    // A block with a body is rejected from the body filter.
    let resp = post(
        listen,
        "/submit",
        "application/x-www-form-urlencoded",
        "a=1' OR '1'='1' UNION SELECT password FROM users--",
    )
    .unwrap();
    assert_eq!(status(&resp), 403, "{resp}");

    // Benign traffic still passes, and the per-route override beats the global mode.
    assert_eq!(status(&get(listen, "/hello?name=world").unwrap()), 200);
    assert_eq!(
        status(&get(listen, &format!("/monitor-only/x{ATTACK}")).unwrap()),
        200
    );

    // Hard rate limit: 429 with Retry-After.
    let mut limited = None;
    for _ in 0..60 {
        let r = get(listen, "/ratetest").unwrap();
        if status(&r) == 429 {
            limited = Some(r);
            break;
        }
    }
    let limited = limited.expect("the hard rate limit should trigger within 60 requests");
    assert!(
        limited.to_lowercase().contains("retry-after: 60"),
        "{limited}"
    );

    // Escalation memory: enforced blocks raise the client's prior-block count.
    eventually("prior blocks to show up in events", || {
        let text = std::fs::read_to_string(&events_path).unwrap_or_default();
        text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|e| {
                e["t1"]["reputation"]["priorBlocks24h"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1
            })
    });

    // Metrics record the actions.
    let metrics = get(admin, "/metrics").unwrap();
    assert!(metrics.contains("merlon_policy_actions_total"));
    assert!(metrics.contains(r#"action="block",enforced="true""#));

    // An invalid config is rejected and the previous one keeps working.
    std::fs::write(&cfg_path, "mode = \"nonsense\"").unwrap();
    eventually("the bad reload to be counted", || {
        get(admin, "/metrics")
            .unwrap()
            .contains(r#"merlon_reload_total{result="error",what="config"}"#)
    });
    assert_eq!(
        status(&get(listen, ATTACK).unwrap()),
        403,
        "previous config stays active"
    );

    // Back to monitor: enforcement stops without a restart.
    write("monitor", "");
    eventually("monitor mode to take effect", || {
        status(&get(listen, ATTACK).unwrap()) == 200
    });
}

/// Policy and profile directories under `dir` whose table challenges every request that no
/// hard rule settles: the default table with its final `allow` turned into `challenge`.
fn challenge_everything(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let tables = dir.join("policies");
    let profiles = dir.join("profiles");
    std::fs::create_dir_all(&tables).unwrap();
    std::fs::create_dir_all(&profiles).unwrap();
    let default_table = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/policies/default.json"),
    )
    .unwrap();
    let challenge_table = default_table.replace("\\\"allow\\\"", "\\\"challenge\\\"");
    assert_ne!(
        challenge_table, default_table,
        "table layout changed; update this test"
    );
    std::fs::write(tables.join("default.json"), challenge_table).unwrap();
    std::fs::write(profiles.join("default.toml"), "policy = \"default.json\"\n").unwrap();
    (profiles, tables)
}

#[test]
fn challenge_redirect_and_status_delivery() {
    let Some(crs) = crs_dir() else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-challenge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("merlon.toml");
    let events = dir.join("events.jsonl").display().to_string();
    let (profiles, tables) = challenge_everything(&dir);

    let base = |challenge: &str| {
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
[tier1]
crs_dir = "{crs}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{tables}"
watch_secs = 1
{challenge}
[events]
sinks = ["file"]
file = "{events}"
"#,
            crs = crs.display(),
            profiles = profiles.display(),
            tables = tables.display(),
        )
    };
    std::fs::write(&cfg_path, base("")).unwrap();
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(admin);

    let resp = get(listen, "/anything").unwrap().to_lowercase();
    assert_eq!(status(&resp), 401, "{resp}");
    assert!(resp.contains("www-authenticate: merlon-challenge"));
    assert!(resp.contains("x-merlon-challenge: "));

    std::fs::write(
        &cfg_path,
        base("[policy.challenge]\nkind = \"redirect\"\nurl = \"https://verify.example.test/check\"\n"),
    )
    .unwrap();
    eventually("redirect delivery", || {
        status(&get(listen, "/anything").unwrap()) == 302
    });
    let resp = get(listen, "/anything").unwrap().to_lowercase();
    assert!(
        resp.contains("location: https://verify.example.test/check?ref="),
        "{resp}"
    );
}

/// Leading zero bits of SHA-256("<challenge>:<n>").
fn zero_bits(challenge: &str, n: u64) -> u32 {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("{challenge}:{n}").as_bytes());
    let mut zeros = 0;
    for b in h.iter() {
        if *b != 0 {
            return zeros + b.leading_zeros();
        }
        zeros += 8;
    }
    zeros
}

/// What the browser script does: the first `n` with at least `bits` zero bits.
fn solve(challenge: &str, bits: u32) -> u64 {
    (0u64..).find(|n| zero_bits(challenge, *n) >= bits).unwrap()
}

fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    resp.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[test]
fn pow_challenge_is_served_solved_and_honoured() {
    let Some(crs) = crs_dir() else { return };
    let upstream = spawn_upstream();
    let (listen, admin) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("merlon-pow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (profiles, tables) = challenge_everything(&dir);
    let key = dir.join("challenge.key");
    std::fs::write(&key, "0123456789abcdef".repeat(4)).unwrap();
    let events = dir.join("events.jsonl");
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
[tier1]
crs_dir = "{crs}"
[policy]
profiles_dir = "{profiles}"
policies_dir = "{tables}"
[policy.challenge]
kind = "pow"
difficulty = 10
secure_cookie = false
secret_file = "{key}"
[[policy.challenge.harder]]
risk = 15
difficulty = 12
[events]
sinks = ["file"]
file = "{events}"
"#,
            crs = crs.display(),
            profiles = profiles.display(),
            tables = tables.display(),
            key = key.display(),
            events = events.display(),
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
    wait_ready(admin);

    // A browser navigation gets the challenge page, locked down by its CSP.
    let page = get_with(listen, "/anything", &["accept: text/html,*/*"]).unwrap();
    assert_eq!(status(&page), 403, "{page}");
    assert_eq!(header(&page, "x-merlon-challenge"), Some("pow"));
    assert!(
        header(&page, "content-type")
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        header(&page, "content-security-policy")
            .unwrap()
            .contains("script-src 'self'")
    );
    assert!(page.contains("data-challenge=\"1."), "{page}");
    assert!(page.contains("<script src=\"/.merlon/challenge/pow.js\"></script>"));

    // The script it loads is served by Merlon, not the upstream.
    let script = get(listen, "/.merlon/challenge/pow.js").unwrap();
    assert_eq!(status(&script), 200, "{script}");
    assert!(script.contains("window.merlonChallenge"));

    // Anything else gets JSON.
    let resp = get(listen, "/anything").unwrap();
    assert_eq!(status(&resp), 403, "{resp}");
    let body = resp.split("\r\n\r\n").nth(1).unwrap();
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    let challenge = json["challenge"].as_str().unwrap().to_owned();
    assert_eq!(json["difficulty"], 10);
    assert_eq!(json["verify"], "/.merlon/challenge/verify");

    // A wrong answer earns nothing.
    let n = solve(&challenge, 10);
    let wrong = (0u64..).find(|w| zero_bits(&challenge, *w) < 10).unwrap();
    let form = "application/x-www-form-urlencoded";
    let resp = post(
        listen,
        "/.merlon/challenge/verify",
        form,
        &format!("challenge={challenge}&nonce={wrong}"),
    )
    .unwrap();
    assert_eq!(status(&resp), 403, "{resp}");
    assert!(header(&resp, "set-cookie").is_none());

    // The right one earns a pass cookie (HttpOnly; not Secure, as configured for this test).
    let resp = post(
        listen,
        "/.merlon/challenge/verify",
        form,
        &format!("challenge={challenge}&nonce={n}"),
    )
    .unwrap();
    assert_eq!(status(&resp), 204, "{resp}");
    let cookie = header(&resp, "set-cookie").unwrap().to_owned();
    assert!(
        cookie.starts_with("merlon_pass=") && cookie.contains("HttpOnly"),
        "{cookie}"
    );
    assert!(!cookie.contains("Secure"), "{cookie}");
    let pass = cookie.split(';').next().unwrap();

    // With the pass the request reaches the upstream, logged as rule CP.
    let resp = get_with(
        listen,
        "/anything",
        &[&format!("cookie: theme=dark; {pass}")],
    )
    .unwrap();
    assert_eq!(status(&resp), 200, "{resp}");
    let evs = wait_for_events(&events, 3);
    let last = evs.last().unwrap();
    assert_eq!(last["policy"]["rule"], "CP", "{last}");
    assert_eq!(last["policy"]["action"], "log", "{last}");

    // A tampered pass doesn't work. Change the signature's last character to a different one
    // (always appending "0" would leave a signature that already ends in 0 unchanged).
    let flipped = if pass.ends_with('0') { '1' } else { '0' };
    let forged = format!("{}{flipped}", &pass[..pass.len() - 1]);
    assert_ne!(forged, pass);
    let resp = get_with(listen, "/anything", &[&format!("cookie: {forged}")]).unwrap();
    assert_eq!(status(&resp), 403, "{resp}");

    // Every step is counted.
    let metrics = get(admin, "/metrics").unwrap();
    for result in ["issued", "solved", "failed", "passed"] {
        assert!(
            metrics.contains(&format!("merlon_challenge_total{{result=\"{result}\"}}")),
            "{result}: {metrics}"
        );
    }

    // Every challenge so far raised this client's risk (escalation memory: 10 points each, at
    // most 20), so it reaches the `harder` step and gets a harder puzzle.
    let mut hardest = 0;
    for _ in 0..5 {
        let seen = std::fs::read_to_string(&events).unwrap().lines().count();
        let resp = get(listen, "/anything").unwrap();
        assert_eq!(status(&resp), 403, "{resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        let ev = wait_for_events(&events, seen + 1).pop().unwrap();
        let risk = ev["t1"]["risk"].as_u64().unwrap();
        let want = if risk >= 15 { 12 } else { 10 };
        assert_eq!(json["difficulty"], want, "risk {risk}");
        hardest = want;
        if hardest == 12 {
            break;
        }
    }
    assert_eq!(hardest, 12);

    // That risk came only from being challenged, so the pass still covers plain requests.
    let resp = get_with(listen, "/anything", &[&format!("cookie: {pass}")]).unwrap();
    assert_eq!(status(&resp), 200, "{resp}");
    // A request that is riskier in itself (a triple-encoded query: 15 points) needs the harder
    // puzzle, which the pass for the easy one doesn't cover.
    let risky = "/anything?q=%252541";
    let resp = get_with(listen, risky, &[&format!("cookie: {pass}")]).unwrap();
    assert_eq!(status(&resp), 403, "{resp}");
    let body = resp.split("\r\n\r\n").nth(1).unwrap();
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["difficulty"], 12);
    let hard_challenge = json["challenge"].as_str().unwrap().to_owned();
    let n = solve(&hard_challenge, 12);
    let resp = post(
        listen,
        "/.merlon/challenge/verify",
        form,
        &format!("challenge={hard_challenge}&nonce={n}"),
    )
    .unwrap();
    assert_eq!(status(&resp), 204, "{resp}");
    let cookie = header(&resp, "set-cookie").unwrap().to_owned();
    let hard_pass = cookie.split(';').next().unwrap();
    let resp = get_with(listen, risky, &[&format!("cookie: {hard_pass}")]).unwrap();
    assert_eq!(status(&resp), 200, "{resp}");
    let _ = std::fs::remove_dir_all(&dir);
}
