// SPDX-License-Identifier: Apache-2.0

//! Runs the attack and benign corpora (`tests/corpora/*.jsonl`) through the real CRS.
//!
//! The attack corpus is synthetic: public example payloads of the kinds OWASP documents.
//! This is a regression check on our integration (normalisation, headers, bodies reach
//! the engine intact), not a benchmark of CRS itself. Needs the CRS; skipped without it
//! unless `MERLON_REQUIRE_CRS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use merlon_modsec_sys::{EngineConfig, ModSecEngine, SigRequest};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Case {
    id: String,
    category: String,
    method: String,
    target: String,
    body: Option<String>,
    content_type: Option<String>,
    headers: Option<BTreeMap<String, String>>,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn engine() -> Option<ModSecEngine> {
    let dir = root().join("crs/rules");
    if !dir.is_dir() {
        assert!(
            std::env::var_os("MERLON_REQUIRE_CRS").is_none(),
            "CRS missing: run scripts/fetch-crs.sh"
        );
        eprintln!("skipping: CRS not found");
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

fn load(name: &str) -> Vec<Case> {
    let text = std::fs::read_to_string(root().join("tests/corpora").join(name)).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Returns (matched rule ids, anomaly score, any critical).
fn run(e: &ModSecEngine, c: &Case) -> (Vec<u32>, u32, bool) {
    let body = c.body.clone().unwrap_or_default();
    let mut headers: Vec<(String, String)> = vec![
        ("Host".into(), "shop.example".into()),
        (
            "User-Agent".into(),
            "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0".into(),
        ),
        ("Accept".into(), "text/html,application/xhtml+xml".into()),
    ];
    if let Some(ct) = &c.content_type {
        headers.push(("Content-Type".into(), ct.clone()));
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    for (k, v) in c.headers.iter().flatten() {
        headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(k));
        headers.push((k.clone(), v.clone()));
    }
    let hs: Vec<(&[u8], &[u8])> = headers
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    let r = e
        .inspect(&SigRequest {
            method: &c.method,
            uri: &c.target,
            http_version: "1.1",
            client_ip: "203.0.113.9",
            headers: &hs,
            body: body.as_bytes(),
        })
        .unwrap();
    (
        r.matches.iter().map(|m| m.id).collect(),
        r.anomaly_score(),
        r.has_critical(),
    )
}

#[test]
fn benign_corpus_raises_no_signature_alerts() {
    let Some(e) = engine() else { return };
    let cases = load("benign.jsonl");
    assert!(cases.len() >= 30);
    let flagged: Vec<_> = cases
        .iter()
        .filter_map(|c| {
            let (ids, score, _) = run(&e, c);
            (score >= 5).then(|| format!("{} score={score} rules={ids:?}", c.id))
        })
        .collect();
    assert!(
        flagged.is_empty(),
        "false positives at paranoia level 1:\n{}",
        flagged.join("\n")
    );
}

#[test]
fn attack_corpus_is_flagged() {
    let Some(e) = engine() else { return };
    let cases = load("attacks.jsonl");
    assert!(cases.len() >= 60);
    let mut by_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut missed = Vec::new();
    for c in &cases {
        let (ids, score, _) = run(&e, c);
        let hit = score >= 5;
        let entry = by_cat.entry(c.category.clone()).or_default();
        entry.0 += 1;
        if hit {
            entry.1 += 1;
        } else {
            missed.push(format!(
                "{} ({}) score={score} rules={ids:?}",
                c.id, c.category
            ));
        }
    }
    let total: usize = by_cat
        .values()
        .map(|v| v.1.max(v.0))
        .sum::<usize>()
        .min(cases.len());
    let hits = cases.len() - missed.len();
    eprintln!("CRS PL1 attack corpus: {hits}/{total} flagged");
    for (cat, (n, h)) in &by_cat {
        eprintln!("  {cat:<22} {h}/{n}");
    }
    for m in &missed {
        eprintln!("  missed: {m}");
    }

    // Misses CRS is known not to catch at paranoia level 1. Tier 2 exists for these.
    // The list is explicit so that a NEW miss fails the build, and so that an upgrade
    // that starts catching one tells us to shrink the list.
    const KNOWN_MISSES: &[&str] = &[
        "rce-02",   // `&& id`: bare short commands need paranoia level 2
        "rce-08",   // newline then `id`
        "rfi-01",   // plain URL in a parameter: paranoia level 2
        "xxe-01",   // external entity in an XML DOCTYPE: CRS has no rule for it
        "xxe-02",   // parameter entity
        "proto-07", // repeated multipart boundary parameter
    ];
    let missed_ids: Vec<&str> = cases
        .iter()
        .filter(|c| missed.iter().any(|m| m.starts_with(&format!("{} ", c.id))))
        .map(|c| c.id.as_str())
        .collect();
    let unexpected: Vec<_> = missed_ids
        .iter()
        .filter(|id| !KNOWN_MISSES.contains(id))
        .collect();
    assert!(
        unexpected.is_empty(),
        "newly missed attacks: {unexpected:?}"
    );
    let fixed: Vec<_> = KNOWN_MISSES
        .iter()
        .filter(|id| !missed_ids.contains(id))
        .collect();
    assert!(
        fixed.is_empty(),
        "now detected, remove from KNOWN_MISSES: {fixed:?}"
    );

    for cat in [
        "sqli",
        "xss",
        "path_traversal",
        "rce",
        "php_injection",
        "java",
        "protocol",
        "nosqli",
    ] {
        assert!(by_cat[cat].1 > 0, "category {cat} not detected at all");
    }
}

/// The bare repeated-prefix traversal shape (`lfi-11` to `lfi-14`, see
/// docs/benchmarks/m6b-external-eval.md). The Tier 2 model scores it just under threshold,
/// so this shape is only covered if CRS marks it critical: the default policy blocks
/// critical matches (P1). This pins that down.
#[test]
fn bare_prefix_traversal_is_critical_under_crs() {
    let Some(e) = engine() else { return };
    let cases = load("attacks.jsonl");
    for id in ["lfi-11", "lfi-12", "lfi-13", "lfi-14"] {
        let c = cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("{id} missing from attacks.jsonl"));
        let (ids, score, critical) = run(&e, c);
        eprintln!("{id}: score={score} critical={critical} rules={ids:?}");
        assert!(
            critical,
            "{id} is not a critical CRS match (score={score}, rules={ids:?}), so P1 would not block it"
        );
    }
}
