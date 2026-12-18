// SPDX-License-Identifier: Apache-2.0

//! The deterministic text rendering of a [`RequestContext`] that Tier 2 reads.
//!
//! This is the source of truth for the format. `python/merlon_train/serialiser.py` must
//! produce byte-identical output from a JSON dump of the same context; the shared
//! golden files in `tests/corpora/serialiser/` enforce that.
//!
//! Left out on purpose: the client IP, the request id and the user-id hash.

use crate::context::RequestContext;

/// Keeps a value on its own line: newlines and carriage returns are escaped so a
/// request can't forge extra lines in the state.
fn line_safe(s: &str) -> String {
    s.replace('\n', "\\n").replace('\r', "\\r")
}

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref()
        .map_or_else(|| "-".to_owned(), ToString::to_string)
}

fn or_dash(s: String) -> String {
    if s.is_empty() { "-".to_owned() } else { s }
}

/// Renders the context as the model state.
pub fn serialise(ctx: &RequestContext) -> String {
    // `serde_json::Value` objects are sorted maps, and `to_string` is compact with
    // non-ASCII left as UTF-8: the same as Python's
    // `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
    let json = |v: &serde_json::Value| line_safe(&v.to_string());

    let headers = or_dash(
        ctx.headers
            .iter()
            .map(|(k, v)| format!("{k}={}", line_safe(v)))
            .collect::<Vec<_>>()
            .join("; "),
    );
    let rules = or_dash(
        ctx.crs
            .matched_rule_ids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(","),
    );

    [
        format!("method: {}", line_safe(&ctx.method)),
        format!(
            "route: {}",
            ctx.route_template
                .as_deref()
                .map_or_else(|| "-".to_owned(), line_safe)
        ),
        format!("path: {}", line_safe(&ctx.path_norm)),
        format!("query: {}", json(&ctx.query_norm)),
        format!("body: {}", json(&ctx.body_norm)),
        format!("headers: {headers}"),
        format!(
            "session: authenticated={} role={} age_sec={}",
            ctx.session.authenticated,
            ctx.session
                .role
                .as_deref()
                .map_or_else(|| "-".to_owned(), line_safe),
            opt(&ctx.session.age_sec)
        ),
        format!(
            "net: asn_type={} country={} asn={}",
            ctx.asn_type.as_str(),
            ctx.country
                .as_deref()
                .map_or_else(|| "-".to_owned(), line_safe),
            opt(&ctx.asn)
        ),
        format!(
            "rate: ip_per_min={} user_per_min={} route_per_min={} failed_auth_15m={}",
            ctx.rate.ip_per_min,
            ctx.rate.user_per_min,
            ctx.rate.route_per_min,
            ctx.rate.failed_auth_15m
        ),
        format!("crs: score={} rules={rules}", ctx.crs.anomaly_score),
        format!(
            "rep: ip_list_hit={} tor_exit={} prior_blocks_24h={}",
            ctx.reputation.ip_list_hit, ctx.reputation.tor_exit, ctx.reputation.prior_blocks_24h
        ),
        format!(
            "flags: decode_passes={} null_bytes={} control_chars={} oversize={}",
            ctx.flags.decode_passes,
            ctx.flags.null_bytes,
            ctx.flags.control_chars,
            ctx.flags.oversize
        ),
    ]
    .join("\n")
}

#[cfg(test)]
mod golden {
    //! Golden-file test shared with Python (`python/tests/test_serialiser.py`).
    //!
    //! Each `tests/corpora/serialiser/NAME.json` is a `RequestContext` dump and
    //! `NAME.txt` the expected state. Run with `MERLON_BLESS=1` to (re)write the `.txt`
    //! files after an intentional format change, then review the diff.

    use std::path::PathBuf;

    use super::*;

    #[test]
    fn matches_golden_files() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpora/serialiser");
        let bless = std::env::var_os("MERLON_BLESS").is_some();
        let mut seen = 0;
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let path = e.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let ctx: RequestContext =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let got = serialise(&ctx);
            let txt = path.with_extension("txt");
            if bless {
                std::fs::write(&txt, &got).unwrap();
            }
            let want = std::fs::read_to_string(&txt)
                .unwrap_or_else(|_| panic!("missing {}; run with MERLON_BLESS=1", txt.display()));
            assert_eq!(got, want, "{}", path.display());
            seen += 1;
        }
        assert!(seen >= 4, "expected golden files in {}", dir.display());
    }
}
