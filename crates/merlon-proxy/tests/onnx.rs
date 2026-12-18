// SPDX-License-Identifier: Apache-2.0

//! The in-process ONNX judge end to end (M5): canary routes where the model's answers are
//! enforced next to routes where they are only logged, and a hot swap of the model while the
//! proxy runs. Uses tiny fixture models (`tests/corpora/onnx/`, see
//! `scripts/make-tiny-onnx.py`): `tiny-cold` always answers "benign", `tiny-hot` always
//! "malicious".
//!
//! Needs the OWASP CRS and the ONNX Runtime library (`ORT_DYLIB_PATH`); skipped without them
//! unless `MERLON_REQUIRE_CRS` / `MERLON_REQUIRE_ORT` are set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpora/onnx")
}

fn install(version: &str, registry: &Path) {
    std::fs::create_dir_all(registry).unwrap();
    for entry in std::fs::read_dir(fixtures().join(version)).unwrap() {
        let entry = entry.unwrap();
        let target = registry.join(entry.file_name());
        // Write a new file and rename it into place, as a deployment would, so a reader never
        // sees half a file.
        let tmp = registry.join(format!(".{}.tmp", entry.file_name().to_string_lossy()));
        std::fs::copy(entry.path(), &tmp).unwrap();
        std::fs::rename(&tmp, &target).unwrap();
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Proxy {
    _child: KillOnDrop,
    listen: u16,
    admin: u16,
    events: PathBuf,
}

impl Proxy {
    fn events(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.events)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Sends `path`; returns the status and the decision event it produced.
    fn send(&self, path: &str) -> (u16, Value) {
        let before = self.events().len();
        let resp = get(self.listen, path).unwrap();
        let status = resp
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        wait_until("an event", || self.events().len() > before);
        (status, self.events().pop().unwrap())
    }
}

/// Whether the ONNX Runtime library is available (required when `MERLON_REQUIRE_ORT` is set).
fn ort_available() -> bool {
    let ort = std::env::var_os("ORT_DYLIB_PATH").is_some();
    assert!(
        ort || std::env::var_os("MERLON_REQUIRE_ORT").is_none(),
        "ORT_DYLIB_PATH is required"
    );
    ort
}

/// A fresh scratch directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("merlon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Starts the proxy with the in-process judge reading `registry` (which may not exist yet)
/// and waits until it is ready. `judge_on` sets `judge.enabled`.
fn start(dir: &Path, registry: &Path, crs: &Path, judge_on: bool) -> Proxy {
    let events = dir.join("events.jsonl");
    let (listen, admin, upstream) = (free_port(), free_port(), spawn_upstream());
    let (profiles, policies) = policy_dirs();
    std::fs::write(
        dir.join("merlon.toml"),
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
policies_dir = "{policies}"
[events]
sinks = ["file"]
file = "{events}"
[judge]
enabled = {judge_on}
default_backend = "onnx"
registry = "{registry}"
deadline_ms = 1000
# The tiny test models read 16 tokens.
max_tokens = 16
shadow = true
[judge.onnx]
provider = "cpu"
warmup = 1
watch_secs = 1
[routes."/api/canary"]
profile = "login"
sensitive = true
judge = "live"
[routes."/api/shadowed"]
profile = "login"
sensitive = true
"#,
            crs = crs.display(),
            events = events.display(),
            registry = registry.display(),
        ),
    )
    .unwrap();
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_merlon"))
            .arg("--config")
            .arg(dir.join("merlon.toml"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let proxy = Proxy {
        _child,
        listen,
        admin,
        events,
    };
    wait_until("ready", || {
        get(proxy.admin, "/readyz").is_ok_and(|r| r.starts_with("HTTP/1.1 200"))
    });
    proxy
}

#[test]
fn canary_route_enforces_the_model_and_a_hot_swap_changes_it_live() {
    let Some(crs) = crs_dir() else { return };
    if !ort_available() {
        return;
    }
    let dir = scratch("onnx-e2e");
    let registry = dir.join("registry");
    install("tiny-cold", &registry);
    let proxy = start(&dir, &registry, &crs, true);

    // A benign model: nothing is acted on, on either route, and Tier 2 ran in-process.
    let (status, ev) = proxy.send("/api/canary?q=hello");
    assert_eq!(status, 200, "{ev}");
    assert_eq!(ev["t2"]["status"], "ok", "{ev}");
    assert_eq!(ev["t2"]["model"], "tiny-cold");
    assert_eq!(ev["policy"]["action"], "allow");

    // A new model version appears in the registry. No restart, no reload signal.
    install("tiny-hot", &registry);
    wait_until("the hot model to be picked up", || {
        let (_, ev) = proxy.send("/api/canary?q=hello");
        ev["t2"]["model"] == "tiny-hot"
    });

    // Live canary route: a confident answer on a sensitive route is challenged (rule P4).
    let (status, ev) = proxy.send("/api/canary?q=hello");
    assert_eq!(status, 401, "challenge on the live route: {ev}");
    assert_eq!(ev["policy"]["rule"], "P4");
    assert_eq!(ev["policy"]["action"], "challenge");
    assert_eq!(ev["policy"]["enforced"], true);
    assert!(!ev["t2"]["shadow"].as_bool().unwrap_or(false));
    assert!(ev["t2"]["pMalicious"].as_f64().unwrap() > 0.99);

    // Shadow route: same model, same answer in the log, but no effect on the decision.
    let (status, ev) = proxy.send("/api/shadowed?q=hello");
    assert_eq!(status, 200, "shadow route is not enforced: {ev}");
    assert_eq!(ev["t2"]["shadow"], true);
    assert!(ev["t2"]["pMalicious"].as_f64().unwrap() > 0.99);
    assert_eq!(ev["policy"]["action"], "allow");

    // Back to a benign model: the live route stops challenging, again without a restart.
    install("tiny-cold", &registry);
    wait_until("the cold model to be picked up", || {
        let (_, ev) = proxy.send("/api/canary?q=hello");
        ev["t2"]["model"] == "tiny-cold"
    });
    assert_eq!(proxy.send("/api/canary?q=hello").0, 200);

    // A broken version is refused: the current model keeps serving and the failure is counted.
    std::fs::write(registry.join("tokenizer.json"), "not json").unwrap();
    wait_until("the failed reload to be counted", || {
        get(proxy.admin, "/metrics")
            .unwrap()
            .contains("merlon_reload_total{result=\"error\",what=\"onnx_model\"}")
    });
    let (status, ev) = proxy.send("/api/canary?q=hello");
    assert_eq!(status, 200);
    assert_eq!(ev["t2"]["model"], "tiny-cold");
    let metrics = get(proxy.admin, "/metrics").unwrap();
    assert!(metrics.contains("merlon_reload_total{result=\"ok\",what=\"onnx_model\"}"));
    let _ = std::fs::remove_dir_all(dir);
}

/// The registry is still empty when the proxy starts (the model-pull Job has not finished):
/// the proxy starts anyway, clean traffic flows with Tier 2 reported as unavailable, and the
/// model is loaded as soon as it appears, without a restart.
#[test]
fn starts_without_a_model_and_loads_it_when_it_appears() {
    let Some(crs) = crs_dir() else { return };
    if !ort_available() {
        return;
    }
    let dir = scratch("onnx-late");
    let registry = dir.join("registry");
    let proxy = start(&dir, &registry, &crs, true);

    let (status, ev) = proxy.send("/api/shadowed?q=hello");
    assert_eq!(status, 200, "{ev}");
    assert_eq!(ev["t2"]["status"], "unavailable", "{ev}");

    // `install` copies the files one at a time, so the watcher may first see half a model.
    // That load fails and is retried on the next poll.
    install("tiny-cold", &registry);
    wait_until("the model to be loaded", || {
        let (_, ev) = proxy.send("/api/shadowed?q=hello");
        ev["t2"]["model"] == "tiny-cold"
    });
    let (status, ev) = proxy.send("/api/shadowed?q=hello");
    assert_eq!(status, 200, "{ev}");
    assert_eq!(ev["t2"]["status"], "ok", "{ev}");
    let metrics = get(proxy.admin, "/metrics").unwrap();
    assert!(metrics.contains("merlon_reload_total{result=\"ok\",what=\"onnx_model\"}"));
    let _ = std::fs::remove_dir_all(dir);
}

/// How many times the watcher has loaded a model (a first load or a new version).
fn model_loads(admin: u16) -> u32 {
    let metrics = get(admin, "/metrics").unwrap();
    metrics
        .lines()
        .find_map(|l| l.strip_prefix("merlon_reload_total{result=\"ok\",what=\"onnx_model\"} "))
        .map_or(0, |n| n.trim().parse().unwrap())
}

/// Rewrites `judge.enabled` in the running proxy's config; the config watcher reloads it.
fn switch_tier2(dir: &Path, on: bool) {
    let path = dir.join("merlon.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let (from, to) = if on {
        ("enabled = false", "enabled = true")
    } else {
        ("enabled = true", "enabled = false")
    };
    assert!(text.contains(from));
    std::fs::write(&path, text.replacen(from, to, 1)).unwrap();
}

#[test]
fn the_model_is_only_held_while_tier2_is_on() {
    let Some(crs) = crs_dir() else { return };
    if !ort_available() {
        return;
    }
    let dir = scratch("onnx-off");
    let registry = dir.join("registry");
    install("tiny-cold", &registry);
    let proxy = start(&dir, &registry, &crs, false);

    // Off at startup: the model is in the registry but not loaded, and the watcher leaves it.
    let (status, ev) = proxy.send("/api/shadowed?q=hello");
    assert_eq!(status, 200, "{ev}");
    assert!(ev["t2"]["model"].is_null(), "{ev}");
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(model_loads(proxy.admin), 0);

    // Switched on by a reload: the watcher loads it (a model loaded at startup would not be
    // counted again, so the count also shows it was not loaded before).
    // Until it is loaded, Tier 2 is skipped as if still off, never "unavailable".
    switch_tier2(&dir, true);
    wait_until("the model to be loaded", || {
        let (_, ev) = proxy.send("/api/shadowed?q=hello");
        assert_ne!(ev["t2"]["status"], "unavailable", "{ev}");
        ev["t2"]["model"] == "tiny-cold"
    });
    assert_eq!(model_loads(proxy.admin), 1);

    // Off again: the model is dropped. On again: it is loaded afresh.
    switch_tier2(&dir, false);
    wait_until("Tier 2 to be off", || {
        proxy.send("/api/shadowed?q=hello").1["t2"]["model"].is_null()
    });
    std::thread::sleep(Duration::from_millis(2500));
    switch_tier2(&dir, true);
    wait_until("the model to be loaded again", || {
        model_loads(proxy.admin) == 2
    });
    let (_, ev) = proxy.send("/api/shadowed?q=hello");
    assert_eq!(ev["t2"]["status"], "ok", "{ev}");
    let _ = std::fs::remove_dir_all(dir);
}
