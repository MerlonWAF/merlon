// SPDX-License-Identifier: Apache-2.0

use super::*;

const EXAMPLE: &str = include_str!("../../../config/merlon.toml");

fn parse(s: &str) -> Result<Config, ConfigError> {
    Config::from_toml_str(s)
}

fn invalid_messages(s: &str) -> Vec<String> {
    match parse(s) {
        Err(ConfigError::Invalid(ValidationErrors(v))) => v,
        other => panic!("expected validation errors, got {other:?}"),
    }
}

#[test]
fn example_config_is_valid() {
    let cfg = parse(EXAMPLE).unwrap();
    assert_eq!(cfg.mode, Mode::Monitor);
    let app = cfg.upstream_for(None).unwrap();
    assert_eq!((app.host.as_str(), app.port), ("app", 8080));
    assert_eq!(cfg.judge.deadline_ms, 25);
    assert!(cfg.routes.lookup("/api/login").unwrap().config.sensitive);
}

#[test]
fn minimal_config_gets_defaults() {
    let cfg = parse("mode = \"enforce\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n").unwrap();
    assert_eq!(cfg.mode, Mode::Enforce);
    assert_eq!(&*cfg.default_upstream, "a");
    assert_eq!(cfg.upstreams["a"].port, 80);
    assert_eq!(cfg.tier1.clear_below, 20);
    assert_eq!(cfg.tier1.hot_above, 70);
    assert_eq!(cfg.server.admin_listen.port(), 9090);
    assert!(cfg.routes.is_empty());
}

#[test]
fn unknown_keys_are_rejected() {
    let err = parse("mode = \"monitor\"\nmdoe = 1\n[upstreams.a]\nurl = \"http://a\"\n");
    assert!(matches!(err, Err(ConfigError::Parse(_))));
}

#[test]
fn bad_mode_is_rejected() {
    let err = parse("mode = \"off\"\n[upstreams.a]\nurl = \"http://a\"\n");
    assert!(matches!(err, Err(ConfigError::Parse(_))));
}

#[test]
fn all_semantic_errors_are_reported_together() {
    let msgs = invalid_messages(
        r#"
mode = "monitor"
default_upstream = "missing"
[upstreams.a]
url = "https://a"
[tier1]
paranoia = 4
clear_below = 80
hot_above = 70
[judge]
deadline_ms = 0
default_backend = "remote"
[routes."/x*"]
profile = "p"
[routes."/y"]
profile = ""
upstream = "nope"
"#,
    );
    let all = msgs.join("\n");
    for needle in [
        "default_upstream \"missing\"",
        "https upstreams are not supported",
        "paranoia",
        "clear_below",
        "deadline_ms",
        "[judge.remote]",
        "\"/x*\"",
        "profile must not be empty",
        "upstream \"nope\"",
    ] {
        assert!(all.contains(needle), "missing {needle:?} in:\n{all}");
    }
}

#[test]
fn several_upstreams_need_a_default() {
    let msgs = invalid_messages(
        "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://a\"\n[upstreams.b]\nurl = \"http://b\"\n",
    );
    assert!(msgs[0].contains("default_upstream is required"));
}

#[test]
fn upstream_urls_are_checked() {
    for (url, needle) in [
        ("ftp://a", "must start with http://"),
        ("http://a/path", "must not have a path"),
        ("a:80", "must start with http://"),
    ] {
        let msgs = invalid_messages(&format!(
            "mode = \"monitor\"\n[upstreams.a]\nurl = \"{url}\"\n"
        ));
        assert!(msgs[0].contains(needle), "{url}: {msgs:?}");
    }
    let cfg = parse("mode = \"monitor\"\n[upstreams.a]\nurl = \"http://[::1]:81/\"\n").unwrap();
    assert_eq!(cfg.upstreams["a"].host, "::1");
    assert_eq!(cfg.upstreams["a"].port, 81);
}

#[test]
fn route_lookup_prefers_exact_then_longest_prefix() {
    let cfg = parse(
        r#"
mode = "monitor"
default_upstream = "a"
[upstreams.a]
url = "http://a"
[upstreams.b]
url = "http://b"
[routes."/admin/*"]
profile = "admin"
upstream = "b"
mode = "enforce"
[routes."/admin/users/*"]
profile = "users"
[routes."/admin/login"]
profile = "login"
"#,
    )
    .unwrap();
    let t = &cfg.routes;
    assert_eq!(&**t.lookup("/admin/login").unwrap().pattern, "/admin/login");
    assert_eq!(
        &**t.lookup("/admin/users/7").unwrap().pattern,
        "/admin/users/*"
    );
    assert_eq!(&**t.lookup("/admin/x").unwrap().pattern, "/admin/*");
    assert_eq!(&**t.lookup("/admin").unwrap().pattern, "/admin/*");
    assert!(t.lookup("/administrator").is_none());
    assert!(t.lookup("/").is_none());

    let admin = t.lookup("/admin/x").unwrap().config;
    assert_eq!(cfg.upstream_for(Some(admin)).unwrap().host, "b");
    assert_eq!(cfg.mode_for(Some(admin)), Mode::Enforce);
    let users = t.lookup("/admin/users/1").unwrap().config;
    assert_eq!(cfg.upstream_for(Some(users)).unwrap().host, "a");
    assert_eq!(cfg.mode_for(Some(users)), Mode::Monitor);
}

#[test]
fn reload_keeps_previous_config_on_error() {
    let dir = std::env::temp_dir().join(format!("merlon-config-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("merlon.toml");
    std::fs::write(
        &path,
        "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://a\"\n",
    )
    .unwrap();

    let store = ConfigStore::load(&path).unwrap();
    assert_eq!(store.current().mode, Mode::Monitor);

    std::fs::write(
        &path,
        "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n",
    )
    .unwrap();
    assert_eq!(store.reload().unwrap().mode, Mode::Enforce);
    assert_eq!(store.current().mode, Mode::Enforce);

    std::fs::write(&path, "mode = \"enforce\"\n").unwrap();
    assert!(store.reload().is_err());
    assert_eq!(
        store.current().mode,
        Mode::Enforce,
        "previous config must survive"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn missing_file_is_an_io_error() {
    let err = ConfigStore::load("/nonexistent/merlon.toml").unwrap_err();
    assert!(matches!(err, ConfigError::Io { .. }));
}

#[test]
fn policy_defaults_and_challenge_validation() {
    let base = "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n";
    let cfg = parse(base).unwrap();
    assert!(!cfg.policy.allow_model_block);
    assert_eq!(cfg.policy.challenge.kind, ChallengeKind::Status);
    assert_eq!(cfg.policy.retry_after_secs, 60);

    let ok = format!("{base}[policy.challenge]\nkind = \"redirect\"\nurl = \"/verify\"\n");
    assert_eq!(
        parse(&ok).unwrap().policy.challenge.url.as_deref(),
        Some("/verify")
    );

    for bad in [
        "",
        "url = \"javascript:alert(1)\"",
        "url = \"//evil.example\"",
        "url = \"/a\\r\\nSet-Cookie: x=1\"",
    ] {
        let cfg = format!("{base}[policy.challenge]\nkind = \"redirect\"\n{bad}\n");
        assert!(matches!(parse(&cfg), Err(ConfigError::Invalid(_))), "{bad}");
    }
    let cfg = format!("{base}[policy]\nretry_after_secs = 0\n");
    assert!(matches!(parse(&cfg), Err(ConfigError::Invalid(_))));
}

#[test]
fn pow_challenge_loads_its_keys_and_never_shows_them() {
    let dir = std::env::temp_dir().join(format!("merlon-cfg-pow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("challenge.key");
    let old = dir.join("challenge-old.key");
    let short = dir.join("short.key");
    std::fs::write(&key, format!("{}\n", "a".repeat(64))).unwrap();
    std::fs::write(&old, "b".repeat(40)).unwrap();
    std::fs::write(&short, "too-short").unwrap();
    let base = "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n[policy.challenge]\nkind = \"pow\"\n";

    let cfg = parse(&format!(
        "{base}secret_file = \"{}\"\nprevious_secret_file = \"{}\"\n",
        key.display(),
        old.display()
    ))
    .unwrap();
    assert_eq!(cfg.policy.challenge.difficulty, 16);
    assert_eq!(cfg.policy.challenge.pass_secs, 1800);
    assert!(cfg.policy.challenge.secure_cookie);
    // The trailing newline is trimmed; the current key comes first.
    assert_eq!(cfg.challenge_keys.0, vec![b"a".repeat(64), b"b".repeat(40)]);
    let shown = format!("{cfg:?}");
    assert!(
        !shown.contains("aaaaaaaa") && !shown.contains("bbbbbbbb"),
        "{shown}"
    );

    // Not set, unreadable, too short, or out-of-range settings are rejected.
    for (extra, want) in [
        (String::new(), "secret_file is required"),
        (
            "secret_file = \"/nonexistent/key\"\n".to_owned(),
            "cannot read",
        ),
        (
            format!("secret_file = \"{}\"\n", short.display()),
            "at least 32 bytes",
        ),
        (
            format!("secret_file = \"{}\"\ndifficulty = 30\n", key.display()),
            "difficulty",
        ),
        (
            format!("secret_file = \"{}\"\npass_secs = 5\n", key.display()),
            "pass_secs",
        ),
        // Steps must rise in both risk and difficulty, above the base, within range.
        (
            format!("secret_file = \"{}\"\n{}", key.display(), step(70, 16)),
            "harder[0].difficulty",
        ),
        (
            format!(
                "secret_file = \"{}\"\n{}{}",
                key.display(),
                step(70, 18),
                step(60, 20)
            ),
            "harder[1].risk",
        ),
        (
            format!("secret_file = \"{}\"\n{}", key.display(), step(101, 18)),
            "harder[0].risk",
        ),
        (
            format!("secret_file = \"{}\"\n{}", key.display(), step(90, 25)),
            "harder[0].difficulty",
        ),
    ] {
        let msgs = invalid_messages(&format!("{base}{extra}"));
        assert!(msgs.iter().any(|m| m.contains(want)), "{extra}: {msgs:?}");
        assert!(!msgs.iter().any(|m| m.contains("too-short")), "{msgs:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn step(risk: u8, difficulty: u8) -> String {
    format!("[[policy.challenge.harder]]\nrisk = {risk}\ndifficulty = {difficulty}\n")
}

#[test]
fn challenge_difficulty_rises_with_risk() {
    let toml = format!(
        "mode = \"enforce\"\n[upstreams.a]\nurl = \"http://a\"\n[policy.challenge]\n\
         difficulty = 14\n{}{}",
        step(50, 16),
        step(90, 20)
    );
    let cfg = parse(&toml).unwrap();
    let c = &cfg.policy.challenge;
    assert_eq!(
        c.harder,
        [
            DifficultyStep {
                risk: 50,
                difficulty: 16
            },
            DifficultyStep {
                risk: 90,
                difficulty: 20
            }
        ]
    );
    let got: Vec<u8> = [0, 49, 50, 89, 90, 100]
        .into_iter()
        .map(|r| c.difficulty_for(r))
        .collect();
    assert_eq!(got, [14, 14, 16, 16, 20, 20]);
    // No steps: the base difficulty for every risk.
    let plain = ChallengeConfig::default();
    assert_eq!(
        (plain.difficulty_for(0), plain.difficulty_for(100)),
        (16, 16)
    );
}

#[test]
fn reload_checked_can_veto_and_keeps_previous_config() {
    let dir = std::env::temp_dir().join(format!("merlon-cfg-veto-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("merlon.toml");
    let v1 = "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://a\"\n";
    std::fs::write(&path, v1).unwrap();
    let store = ConfigStore::load(&path).unwrap();
    std::fs::write(&path, v1.replace("monitor", "enforce")).unwrap();
    assert!(store.reload_checked(|_| Err("nope".to_owned())).is_err());
    assert_eq!(store.current().mode, Mode::Monitor);
    store.reload_checked(|_| Ok(())).unwrap();
    assert_eq!(store.current().mode, Mode::Enforce);
}

#[test]
fn onnx_backend_needs_its_section_and_sane_limits() {
    let base = "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n[judge]\nenabled = true\ndefault_backend = \"onnx\"\n";
    let errs = invalid_messages(base);
    assert!(errs.iter().any(|e| e.contains("[judge.onnx]")), "{errs:?}");

    let ok = format!("{base}[judge.onnx]\nprovider = \"cuda\"\ndevice_id = 1\nworkers = 2\n");
    let cfg = parse(&ok).unwrap();
    let onnx = cfg.judge.onnx.unwrap();
    assert_eq!(
        (onnx.provider, onnx.device_id, onnx.workers),
        (OnnxProvider::Cuda, 1, 2)
    );
    assert_eq!((onnx.queue, onnx.warmup, onnx.watch_secs), (64, 5, 15));

    let bad = format!("{base}[judge.onnx]\nworkers = 0\nqueue = 0\nwarmup = 500\ndevice_id = -1\n");
    let errs = invalid_messages(&bad);
    for needle in ["workers", "queue", "warmup", "device_id"] {
        assert!(
            errs.iter().any(|e| e.contains(needle)),
            "{needle}: {errs:?}"
        );
    }
    assert!(parse(&format!("{base}[judge.onnx]\nprovider = \"tpu\"\n")).is_err());
}

#[test]
fn a_route_can_override_shadow_mode() {
    let cfg = parse(
        "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n\
         [judge]\nshadow = true\n\
         [routes.\"/canary\"]\nprofile = \"p\"\njudge = \"live\"\n\
         [routes.\"/other\"]\nprofile = \"p\"\n",
    )
    .unwrap();
    let canary = cfg.routes.lookup("/canary").map(|m| m.config);
    let other = cfg.routes.lookup("/other").map(|m| m.config);
    assert!(!cfg.shadow_for(canary), "live override wins");
    assert!(cfg.shadow_for(other), "falls back to judge.shadow");
    assert!(cfg.shadow_for(None));

    let cfg = parse(
        "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n\
         [judge]\nshadow = false\n\
         [routes.\"/quiet\"]\nprofile = \"p\"\njudge = \"shadow\"\n",
    )
    .unwrap();
    assert!(cfg.shadow_for(cfg.routes.lookup("/quiet").map(|m| m.config)));
    assert!(!cfg.shadow_for(None));
    assert!(
        parse("mode = \"monitor\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n[routes.\"/x\"]\nprofile = \"p\"\njudge = \"maybe\"\n").is_err()
    );
}

#[test]
fn max_tokens_defaults_to_1024_and_is_bounded() {
    let base = "mode = \"monitor\"\n[upstreams.a]\nurl = \"http://10.0.0.1\"\n";
    assert_eq!(parse(base).unwrap().judge.max_tokens, 1024);
    let ok = parse(&format!("{base}[judge]\nmax_tokens = 512\n")).unwrap();
    assert_eq!(ok.judge.max_tokens, 512);
    for bad in ["8", "100000"] {
        let errs = invalid_messages(&format!("{base}[judge]\nmax_tokens = {bad}\n"));
        assert!(errs.iter().any(|e| e.contains("max_tokens")), "{errs:?}");
    }
}
