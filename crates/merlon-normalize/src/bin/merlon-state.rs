// SPDX-License-Identifier: Apache-2.0

//! Turns raw HTTP requests into the exact model state production feeds Tier 2.
//!
//! Reads JSON lines from stdin, one request per line:
//! `{"method":"GET","target":"/a?b=1","headers":[["host","x"]],"body":"...",`
//! `"route":"/a","sensitive":false}` (everything but `method` and `target` is optional),
//! and writes one JSON line per input: `{"state":"..."}`. The training and benchmark
//! code uses this so it never trains on a rendering the proxy doesn't produce.
//! Tier 1 fields (rate, CRS, reputation) are left at their neutral defaults.

use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr};

use merlon_normalize::{NormalizeOptions, RawRequest, build_context, serialise};
use serde::Deserialize;

#[derive(Deserialize)]
struct Input {
    method: String,
    target: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    route: Option<String>,
    #[serde(default)]
    sensitive: bool,
    /// Optional Tier 1 rate figures, for synthetic behavioural attacks.
    rate: Option<Rate>,
    /// Optional CRS results.
    crs: Option<Crs>,
}

#[derive(Deserialize)]
struct Rate {
    #[serde(default)]
    ip_per_min: u32,
    #[serde(default)]
    user_per_min: u32,
    #[serde(default)]
    route_per_min: u32,
    #[serde(default)]
    failed_auth_15m: u32,
}

#[derive(Deserialize)]
struct Crs {
    score: u32,
    #[serde(default)]
    rules: Vec<u32>,
}

fn main() -> std::io::Result<()> {
    // The model's token limit, which sets how much request text goes into the state. Training
    // and benchmarks must use the same value as the proxy's `judge.max_tokens`.
    let max_tokens = std::env::var("MERLON_STATE_MAX_TOKENS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(512);
    let options = NormalizeOptions {
        request_value_budget: merlon_normalize::text::request_budget_for_tokens(max_tokens),
        ..NormalizeOptions::default()
    };
    let stdin = std::io::stdin().lock();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for (i, line) in stdin.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Input>(&line) {
            Ok(r) => {
                let headers: Vec<(&str, &[u8])> = r
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_bytes()))
                    .collect();
                let id = format!("train-{i}");
                let mut ctx = build_context(
                    &RawRequest {
                        request_id: &id,
                        method: &r.method,
                        target: &r.target,
                        headers: &headers,
                        body: r.body.as_bytes(),
                        // Never a real address: training data carries no client identity.
                        client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        route_template: r.route.as_deref(),
                    },
                    &NormalizeOptions {
                        sensitive: r.sensitive,
                        ..options.clone()
                    },
                );
                if let Some(rate) = &r.rate {
                    ctx.rate.ip_per_min = rate.ip_per_min;
                    ctx.rate.user_per_min = rate.user_per_min;
                    ctx.rate.route_per_min = rate.route_per_min;
                    ctx.rate.failed_auth_15m = rate.failed_auth_15m;
                }
                if let Some(crs) = &r.crs {
                    ctx.crs.anomaly_score = crs.score;
                    ctx.crs.matched_rule_ids.clone_from(&crs.rules);
                }
                serde_json::json!({ "state": serialise(&ctx) })
            }
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
        writeln!(out, "{reply}")?;
    }
    out.flush()
}
