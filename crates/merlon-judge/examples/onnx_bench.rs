// SPDX-License-Identifier: Apache-2.0

//! Latency benchmark for the in-process ONNX judge.
//!
//! ```text
//! cargo run --release -p merlon-judge --example onnx_bench -- \
//!     --model models/current --states data/corpus/test.jsonl [--provider cuda] [--n 500] [--workers 1] \
//!     [--step 7]
//! ```
//!
//! Measures `Judge::judge` end to end (tokenise, queue, inference, softmax, calibration) with one
//! request at a time, then with `--concurrency` requests in flight.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use merlon_judge::{Judge, JudgeRequest, OnnxJudge, OnnxOptions, Provider, default_questions};

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn pct(sorted: &[f64], q: f64) -> f64 {
    sorted[((sorted.len() as f64 - 1.0) * q).round() as usize]
}

#[tokio::main]
async fn main() {
    let model = arg("--model").expect("--model DIR");
    let states_path = arg("--states").expect("--states FILE.jsonl (rows with a \"state\" field)");
    let n: usize = arg("--n").map_or(500, |v| v.parse().unwrap());
    let workers: usize = arg("--workers").map_or(1, |v| v.parse().unwrap());
    let concurrency: usize = arg("--concurrency").map_or(8, |v| v.parse().unwrap());
    let step: usize = arg("--step").map_or(7, |v| v.parse().unwrap());
    let intra_threads: usize = arg("--intra-threads").map_or(0, |v| v.parse().unwrap());
    let provider = match arg("--provider").as_deref() {
        Some("cuda") => Provider::Cuda { device_id: 0 },
        _ => Provider::Cpu,
    };
    let states: Vec<String> = std::fs::read_to_string(states_path)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["state"].as_str().map(str::to_owned))
        .step_by(step)
        .take(n + 50)
        .collect();
    let judge = Arc::new(
        OnnxJudge::load(
            model,
            OnnxOptions {
                provider,
                workers,
                intra_threads,
                queue: 4096,
                ..OnnxOptions::default()
            },
        )
        .unwrap(),
    );
    let request = |s: &String| JudgeRequest {
        state: s.clone(),
        questions: default_questions(),
        profile: "bench".to_owned(),
    };
    let deadline = Duration::from_secs(30);

    for s in states.iter().take(50) {
        judge.judge(request(s), deadline).await.unwrap();
    }
    let mut ms = Vec::new();
    for s in states.iter().skip(50).take(n) {
        let t = Instant::now();
        judge.judge(request(s), deadline).await.unwrap();
        ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ms.sort_by(f64::total_cmp);
    println!(
        "sequential n={} workers={workers}: p50 {:.2} ms  p95 {:.2} ms  p99 {:.2} ms  max {:.2} ms",
        ms.len(),
        pct(&ms, 0.5),
        pct(&ms, 0.95),
        pct(&ms, 0.99),
        ms[ms.len() - 1]
    );

    let started = Instant::now();
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = Vec::new();
    for s in states.iter().skip(50).take(n) {
        let (j, req, sem) = (Arc::clone(&judge), request(s), Arc::clone(&sem));
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let t = Instant::now();
            j.judge(req, deadline).await.unwrap();
            t.elapsed().as_secs_f64() * 1000.0
        }));
    }
    let mut cms = Vec::new();
    for t in tasks {
        cms.push(t.await.unwrap());
    }
    cms.sort_by(f64::total_cmp);
    println!(
        "concurrent n={} in-flight={concurrency}: {:.0} req/s  p50 {:.2} ms  p99 {:.2} ms",
        cms.len(),
        cms.len() as f64 / started.elapsed().as_secs_f64(),
        pct(&cms, 0.5),
        pct(&cms, 0.99)
    );
}
