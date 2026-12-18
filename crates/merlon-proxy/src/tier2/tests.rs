// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::*;

const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

fn q(global: u32, key: u32) -> QuotaConfig {
    QuotaConfig {
        global_per_min: global,
        per_key_per_min: key,
    }
}

#[test]
fn per_key_cap_and_window_reset() {
    let quota = Quota::default();
    let c = q(1000, 3);
    for _ in 0..3 {
        assert!(quota.admit(600, IP, 50, false, &c, 20, 70).is_ok());
    }
    assert_eq!(quota.admit(600, IP, 50, false, &c, 20, 70), Err("key"));
    // Another client is unaffected.
    let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
    assert!(quota.admit(600, other, 50, false, &c, 20, 70).is_ok());
    // A new minute starts fresh.
    assert!(quota.admit(660, IP, 50, false, &c, 20, 70).is_ok());
}

#[test]
fn global_cap_holds_even_for_sensitive_routes() {
    let quota = Quota::default();
    let c = q(4, 100);
    for i in 0..4u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
        assert!(quota.admit(0, ip, 90, true, &c, 20, 70).is_ok());
    }
    assert_eq!(quota.admit(0, IP, 99, true, &c, 20, 70), Err("global"));
}

#[test]
fn lowest_risk_grey_traffic_is_shed_first_as_load_rises() {
    let quota = Quota::default();
    let c = q(100, 1000);
    // Fill to 80% load with high-risk requests.
    for i in 0..80u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, i));
        assert!(quota.admit(0, ip, 95, false, &c, 20, 70).is_ok());
    }
    // At 80% load the minimum risk is 20 + 50 * 0.6 = 50.
    assert_eq!(quota.admit(0, IP, 25, false, &c, 20, 70), Err("load"));
    assert_eq!(quota.admit(0, IP, 49, false, &c, 20, 70), Err("load"));
    assert!(quota.admit(0, IP, 55, false, &c, 20, 70).is_ok());
    // Sensitive routes are not shed for load.
    assert!(quota.admit(0, IP, 25, true, &c, 20, 70).is_ok());
}

#[test]
fn below_half_load_nothing_is_shed_for_load() {
    let quota = Quota::default();
    let c = q(100, 1000);
    for i in 0..50u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, i));
        assert!(quota.admit(0, ip, 21, false, &c, 20, 70).is_ok());
    }
}

fn config(extra: &str) -> Config {
    Config::from_toml_str(&format!(
        "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n[judge]\nenabled = true\ndefault_backend = \"stub\"\ndeadline_ms = 30\n{extra}"
    ))
    .unwrap()
}

#[test]
fn routing_rules() {
    let cfg = config("");
    let t2 = Tier2::new(&cfg).unwrap();
    let go = |band, hard, sens| t2.route(&cfg, band, hard, sens, 40, IP, 0);
    assert_eq!(
        go(Band::Clear, false, false),
        Ok(false),
        "clear and not sensitive skips"
    );
    assert_eq!(
        go(Band::Clear, false, true),
        Ok(true),
        "sensitive always goes"
    );
    assert_eq!(go(Band::Grey, false, false), Ok(true));
    assert_eq!(go(Band::Hot, false, false), Ok(true));
    assert_eq!(
        go(Band::Hot, true, true),
        Ok(false),
        "a hard rule decides without Tier 2"
    );
    let off =
        Config::from_toml_str("mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n").unwrap();
    assert_eq!(
        t2.route(&off, Band::Hot, false, true, 90, IP, 0),
        Ok(false),
        "disabled"
    );
}

#[tokio::test]
async fn stub_answers_and_failures_are_classified() {
    let cfg = config("");
    let t2 = Tier2::new(&cfg).unwrap();
    match t2
        .call(&cfg, "login", None, "GET /s?q=1 union select x".to_owned())
        .await
    {
        T2Outcome::Answered(a) => {
            assert!(a.p_malicious > 0.9);
            assert_eq!(a.category, "sqli");
            assert!(a.severity >= 3);
            assert_eq!(a.model, "stub-1");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        t2.call(&cfg, "login", None, "STUB_ERROR".to_owned()).await,
        T2Outcome::Failed {
            label: "unavailable",
            ..
        }
    ));
    assert!(matches!(
        t2.call(&cfg, "login", None, "STUB_TIMEOUT".to_owned())
            .await,
        T2Outcome::Failed {
            label: "timeout",
            ..
        }
    ));
}

#[tokio::test]
async fn unreachable_remote_fails_fast_not_hangs() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let cfg = Config::from_toml_str(&format!(
        "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n[judge]\nenabled = true\ndefault_backend = \"remote\"\ndeadline_ms = 30\n[judge.remote]\nurl = \"{url}\"\n"
    ))
    .unwrap();
    let t2 = Tier2::new(&cfg).unwrap();
    let started = Instant::now();
    let out = t2.call(&cfg, "login", None, "GET /".to_owned()).await;
    assert!(matches!(out, T2Outcome::Failed { .. }), "{out:?}");
    assert!(started.elapsed() < Duration::from_millis(200));
}

#[test]
fn summarise_reads_the_three_answers() {
    use merlon_judge::Answer;
    use std::collections::BTreeMap;
    let ans = |pairs: &[(&str, f32)], expected| {
        let dist: BTreeMap<String, f32> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect();
        let confidence = dist.values().copied().fold(0.0, f32::max);
        Answer {
            dist,
            confidence,
            expected,
        }
    };
    let resp = JudgeResponse {
        answers: BTreeMap::from([
            (
                "malicious".to_owned(),
                ans(&[("true", 0.8), ("false", 0.2)], None),
            ),
            (
                "category".to_owned(),
                ans(&[("xss", 0.7), ("none", 0.3)], None),
            ),
            (
                "severity".to_owned(),
                ans(&[("3", 0.5), ("4", 0.5)], Some(3.5)),
            ),
        ]),
        model: "m".into(),
        calibration: "c".into(),
        latency_ms: 1.0,
    };
    let a = summarise(&resp, 2.0).unwrap();
    assert!((a.p_malicious - 0.8).abs() < 1e-6);
    assert_eq!((a.category.as_str(), a.severity), ("xss", 4));
    assert!((a.confidence - 0.8).abs() < 1e-6);
    let mut partial = resp;
    partial.answers.remove("malicious");
    assert!(summarise(&partial, 0.0).is_none());
}

fn onnx_config(registry: &std::path::Path, watch_secs: u64) -> Config {
    Config::from_toml_str(&format!(
        "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n[judge]\nenabled = true\n\
         default_backend = \"onnx\"\ndeadline_ms = 30\nregistry = \"{}\"\n\
         [judge.onnx]\nwatch_secs = {watch_secs}\n",
        registry.display()
    ))
    .unwrap()
}

#[tokio::test]
async fn starts_without_a_model_while_the_registry_is_empty() {
    let missing = std::env::temp_dir().join(format!("merlon-no-model-{}", std::process::id()));
    let cfg = onnx_config(&missing, 5);
    let t2 = Tier2::new(&cfg).unwrap();
    assert!(t2.onnx().is_none());
    // The watcher still gets the slot, so the model is loaded once it appears.
    assert!(t2.onnx_watch().is_some());
    let out = t2.call(&cfg, "p", None, "state".into()).await;
    assert_eq!(
        out,
        T2Outcome::Failed {
            label: "unavailable",
            ms: 0.0
        }
    );
}

#[test]
fn an_empty_registry_without_watching_is_a_startup_error() {
    let missing = std::env::temp_dir().join(format!("merlon-no-model-nw-{}", std::process::id()));
    let err = Tier2::new(&onnx_config(&missing, 0)).unwrap_err();
    assert!(err.contains("watch_secs is 0"), "{err}");
}

/// A registry directory whose model cannot load, so a test can tell whether a load was tried.
fn broken_registry(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("merlon-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("model.onnx"), b"not a model").unwrap();
    dir
}

fn disabled(mut cfg: Config) -> Config {
    cfg.judge.enabled = false;
    cfg
}

#[test]
fn the_model_is_not_loaded_while_tier2_is_off() {
    let registry = broken_registry("off-no-load");
    // Switched on, the load is tried (and fails here).
    assert!(Tier2::new(&onnx_config(&registry, 5)).is_err());
    // Switched off, it is not tried; the watcher still gets the slot for a later reload.
    let t2 = Tier2::new(&disabled(onnx_config(&registry, 5))).unwrap();
    assert!(t2.onnx().is_none());
    assert!(t2.onnx_watch().is_some());
    let _ = std::fs::remove_dir_all(registry);
}

#[tokio::test]
async fn while_the_model_warms_up_tier2_is_skipped_not_failed() {
    let registry = broken_registry("warming");
    let t2 = Tier2::new(&disabled(onnx_config(&registry, 5))).unwrap();
    // Switched on by a reload before the watcher has loaded the model: skipped, as if off.
    let on = onnx_config(&registry, 5);
    assert_eq!(
        t2.call(&on, "p", None, "state".into()).await,
        T2Outcome::NotNeeded
    );
    // Once the watcher has settled without a model, the route's failure mode applies.
    let (_, source) = t2.onnx_watch().unwrap();
    source.set_warming(false);
    assert_eq!(
        t2.call(&on, "p", None, "state".into()).await,
        T2Outcome::Failed {
            label: "unavailable",
            ms: 0.0
        }
    );
    let _ = std::fs::remove_dir_all(registry);
}

#[test]
fn without_a_watcher_the_model_is_loaded_even_while_tier2_is_off() {
    // Nothing could load it after a reload, so it is loaded at startup as before.
    let registry = broken_registry("off-no-watch");
    assert!(Tier2::new(&disabled(onnx_config(&registry, 0))).is_err());
    let _ = std::fs::remove_dir_all(registry);
}
