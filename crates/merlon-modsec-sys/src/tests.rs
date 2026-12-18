// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use super::*;

/// Finds the CRS checkout (`./crs/rules` at the repository root). Without it, the tests
/// are skipped locally; CI sets MERLON_REQUIRE_CRS=1 so a missing CRS fails instead.
fn engine() -> Option<ModSecEngine> {
    let dir = std::env::var_os("MERLON_CRS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crs"))
        .join("rules");
    if !dir.is_dir() {
        assert!(
            std::env::var_os("MERLON_REQUIRE_CRS").is_none(),
            "CRS missing at {}: run scripts/fetch-crs.sh",
            dir.display()
        );
        eprintln!("skipping: CRS not found at {}", dir.display());
        return None;
    }
    Some(
        ModSecEngine::new(&EngineConfig {
            rules_dir: dir,
            paranoia: 1,
            body_limit: 1 << 20,
        })
        .unwrap(),
    )
}

fn req<'a>(method: &'a str, uri: &'a str, body: &'a [u8]) -> SigRequest<'a> {
    SigRequest {
        method,
        uri,
        http_version: "1.1",
        client_ip: "203.0.113.9",
        headers: &[
            (b"Host", b"shop.example"),
            (
                b"User-Agent",
                b"Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0",
            ),
            (b"Accept", b"text/html"),
        ],
        body,
    }
}

#[test]
fn benign_request_scores_zero() {
    let Some(e) = engine() else { return };
    let r = e
        .inspect(&req("GET", "/api/orders/42?expand=items", b""))
        .unwrap();
    assert_eq!(r.anomaly_score(), 0, "{r:?}");
    assert!(!r.has_critical());
}

#[test]
fn sql_injection_in_query_is_flagged() {
    let Some(e) = engine() else { return };
    let r = e
        .inspect(&req(
            "GET",
            "/search?q=1%27%20OR%20%271%27%3D%271%27%20UNION%20SELECT%20password%20FROM%20users--",
            b"",
        ))
        .unwrap();
    assert!(
        r.matches.iter().any(|m| (942_000..943_000).contains(&m.id)),
        "{r:?}"
    );
    assert!(r.has_critical());
    assert!(r.anomaly_score() >= 5);
}

#[test]
fn xss_in_body_is_flagged() {
    let Some(e) = engine() else { return };
    let mut r = req(
        "POST",
        "/comment",
        b"text=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    );
    r.headers = &[
        (b"Host", b"shop.example"),
        (b"User-Agent", b"Mozilla/5.0 Firefox/130.0"),
        (b"Content-Type", b"application/x-www-form-urlencoded"),
        (b"Content-Length", b"42"),
    ];
    let res = e.inspect(&r).unwrap();
    assert!(
        res.matches
            .iter()
            .any(|m| (941_000..942_000).contains(&m.id)),
        "{res:?}"
    );
}

#[test]
fn path_traversal_is_flagged() {
    let Some(e) = engine() else { return };
    let r = e
        .inspect(&req("GET", "/download?file=../../../../etc/passwd", b""))
        .unwrap();
    assert!(
        r.matches.iter().any(|m| (930_000..931_000).contains(&m.id)),
        "{r:?}"
    );
}

#[test]
fn engine_is_usable_from_many_threads() {
    let Some(e) = engine() else { return };
    let e = std::sync::Arc::new(e);
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let e = std::sync::Arc::clone(&e);
            std::thread::spawn(move || {
                for _ in 0..20 {
                    let attack = e
                        .inspect(&req("GET", "/x?q=%27%20OR%201%3D1--", b""))
                        .unwrap();
                    assert!(attack.anomaly_score() > 0, "thread {i}");
                    let clean = e.inspect(&req("GET", "/x?q=hello", b"")).unwrap();
                    assert_eq!(clean.anomaly_score(), 0, "thread {i}");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn bad_inputs_are_errors_not_crashes() {
    let Some(e) = engine() else { return };
    assert!(matches!(
        e.inspect(&req("GET", "/a\0b", b"")),
        Err(ModSecError::InvalidInput(_))
    ));
    let r = e
        .inspect(&req("POST", "/x", &[0xff, 0xfe, 0x00, 0x80]))
        .unwrap();
    let _ = r.anomaly_score();
}

#[test]
fn missing_rules_dir_is_an_error() {
    let err = ModSecEngine::new(&EngineConfig {
        rules_dir: PathBuf::from("/nonexistent/rules"),
        paranoia: 1,
        body_limit: 1024,
    })
    .unwrap_err();
    assert!(matches!(err, ModSecError::NoRules(_)));
}

#[test]
fn invalid_rules_are_rejected() {
    let dir = std::env::temp_dir().join(format!("merlon-badrules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("REQUEST-000-BAD.conf"),
        "SecRule THIS_IS_NOT_A_VARIABLE \"x\" \"id:1\"\n",
    )
    .unwrap();
    let err = ModSecEngine::new(&EngineConfig {
        rules_dir: dir.clone(),
        paranoia: 1,
        body_limit: 1024,
    })
    .unwrap_err();
    assert!(matches!(err, ModSecError::Rules(_)), "{err:?}");
    std::fs::remove_dir_all(dir).unwrap();
}
