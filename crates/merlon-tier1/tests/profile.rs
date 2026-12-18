// SPDX-License-Identifier: Apache-2.0

//! Where does Tier 1 spend its time on a clean request? Run on demand:
//!
//!   cargo test -p merlon-tier1 --release --test profile -- --ignored --nocapture
//!
//! Prints mean and p99 for each stage. Not part of the normal test run.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use merlon_modsec_sys::{EngineConfig, ModSecEngine, SigRequest};
use merlon_normalize::{NormalizeOptions, RawRequest, build_context};

fn stats(name: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let mean = samples.iter().sum::<Duration>() / u32::try_from(samples.len()).unwrap();
    let p99 = samples[samples.len() * 99 / 100];
    eprintln!(
        "{name:<34} mean {:>8.1} us   p99 {:>8.1} us",
        mean.as_secs_f64() * 1e6,
        p99.as_secs_f64() * 1e6
    );
}

fn time<F: FnMut()>(n: usize, mut f: F) -> Vec<Duration> {
    for _ in 0..200 {
        f();
    }
    (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect()
}

#[test]
#[ignore = "profiling aid"]
fn clean_request_stage_costs() {
    let crs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crs/rules");
    let engine = ModSecEngine::new(&EngineConfig {
        rules_dir: crs,
        paranoia: 1,
        body_limit: 1 << 20,
    })
    .unwrap();
    let headers: Vec<(&[u8], &[u8])> = vec![
        (b"Host", b"shop.example"),
        (
            b"User-Agent",
            b"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        ),
        (b"Accept", b"text/html,application/xhtml+xml"),
        (b"Accept-Language", b"en-US,en;q=0.5"),
    ];
    let req = SigRequest {
        method: "GET",
        uri: "/api/orders/42?expand=items&sort=-created",
        http_version: "1.1",
        client_ip: "203.0.113.9",
        headers: &headers,
        body: b"",
    };
    stats(
        "modsecurity + CRS (inspect)",
        time(5000, || {
            engine.inspect(&req).unwrap();
        }),
    );

    let hs: Vec<(&str, &[u8])> = headers
        .iter()
        .map(|(k, v)| (std::str::from_utf8(k).unwrap(), *v))
        .collect();
    let raw = RawRequest {
        request_id: "r",
        method: "GET",
        target: "/api/orders/42?expand=items&sort=-created",
        headers: &hs,
        body: b"",
        client_ip: "203.0.113.9".parse::<IpAddr>().unwrap(),
        route_template: None,
    };
    let opts = NormalizeOptions::default();
    stats(
        "normalise (build_context)",
        time(20000, || {
            std::hint::black_box(build_context(&raw, &opts));
        }),
    );
}

/// Cost of each CRS rule file: how much faster is a clean request without it?
#[test]
#[ignore = "profiling aid"]
fn cost_per_rule_file() {
    let crs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crs/rules");
    let mut files: Vec<_> = std::fs::read_dir(&crs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("REQUEST-"))
        })
        .collect();
    files.sort();
    let headers: Vec<(&[u8], &[u8])> = vec![
        (b"Host", b"shop.example"),
        (
            b"User-Agent",
            b"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        ),
        (b"Accept", b"text/html,application/xhtml+xml"),
    ];
    let req = SigRequest {
        method: "GET",
        uri: "/api/orders/42?expand=items&sort=-created",
        http_version: "1.1",
        client_ip: "203.0.113.9",
        headers: &headers,
        body: b"",
    };
    let measure = |dir: &std::path::Path| {
        let e = ModSecEngine::new(&EngineConfig {
            rules_dir: dir.to_path_buf(),
            paranoia: 1,
            body_limit: 1 << 20,
        })
        .unwrap();
        let mut v = time(1500, || {
            e.inspect(&req).unwrap();
        });
        v.sort();
        v.iter().sum::<Duration>().as_secs_f64() * 1e6 / v.len() as f64
    };
    let base = measure(&crs);
    eprintln!("all files                           {base:7.1} us");
    for skip in &files {
        let tmp = std::env::temp_dir().join(format!("merlon-prof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        for entry in std::fs::read_dir(&crs).unwrap().filter_map(Result::ok) {
            if entry.path() != *skip {
                std::fs::copy(entry.path(), tmp.join(entry.file_name())).unwrap();
            }
        }
        let t = measure(&tmp);
        eprintln!(
            "without {:<40} {t:7.1} us  (saves {:6.1})",
            skip.file_name().unwrap().to_string_lossy(),
            base - t
        );
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
