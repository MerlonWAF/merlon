// SPDX-License-Identifier: Apache-2.0

//! Builds a [`RequestContext`] from a raw request.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::Value;

use crate::body::{BodyLimits, parse_body, parse_urlencoded};
use crate::context::{
    AsnType, CrsResult, Flags, RateInfo, Reputation, RequestContext, SessionInfo,
};
use crate::fields::Fields;
use crate::mask::{is_secret_key, mask_text};
use crate::path::normalize_path;

/// Headers that reach the model unless the operator configures another list.
pub const DEFAULT_HEADER_ALLOWLIST: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "connection",
    "content-length",
    "content-type",
    "host",
    "origin",
    "referer",
    "te",
    "transfer-encoding",
    "user-agent",
    "x-requested-with",
];

/// A request as received, before any processing.
#[derive(Debug, Clone, Copy)]
pub struct RawRequest<'a> {
    /// Unique id for this request.
    pub request_id: &'a str,
    /// HTTP method.
    pub method: &'a str,
    /// Raw request target: path and optional `?query`.
    pub target: &'a str,
    /// Headers in wire order. Values may be non-UTF-8.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The part of the body that was buffered (may be shorter than the real body).
    pub body: &'a [u8],
    /// Client address.
    pub client_ip: IpAddr,
    /// Matched route pattern, if any.
    pub route_template: Option<&'a str>,
}

/// Normalisation settings.
#[derive(Debug, Clone)]
pub struct NormalizeOptions {
    /// Sensitive routes get the larger model budget.
    pub sensitive: bool,
    /// Lower-case the path (for case-insensitive upstreams).
    pub lowercase_paths: bool,
    /// Bytes of body to inspect.
    pub body_inspect_limit: usize,
    /// Per-field model budget on normal routes.
    pub field_budget: usize,
    /// Per-field model budget on sensitive routes.
    pub sensitive_field_budget: usize,
    /// Total bytes of query and body text values in the model state (see
    /// `text::REQUEST_VALUE_BUDGET`). Raise it only together with the model's token limit.
    pub request_value_budget: usize,
    /// Header names (lower-case) that reach the model.
    pub header_allowlist: Vec<String>,
    /// Body parsing limits.
    pub body_limits: BodyLimits,
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        Self {
            sensitive: false,
            lowercase_paths: false,
            body_inspect_limit: 1 << 20,
            field_budget: 2 * 1024,
            sensitive_field_budget: 8 * 1024,
            request_value_budget: crate::text::REQUEST_VALUE_BUDGET,
            header_allowlist: DEFAULT_HEADER_ALLOWLIST
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            body_limits: BodyLimits::default(),
        }
    }
}

fn header_ci<'a>(headers: &'a [(&str, &[u8])], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

/// Every string value in `v` (not keys), depth-first.
fn collect_strings<'a>(v: &'a mut Value, out: &mut Vec<&'a mut String>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(items) => items.iter_mut().for_each(|i| collect_strings(i, out)),
        Value::Object(map) => map.values_mut().for_each(|i| collect_strings(i, out)),
        _ => {}
    }
}

/// Builds the normalised, masked context. Never fails: malformed input is recorded in
/// the flags and kept as masked text.
pub fn build_context(req: &RawRequest<'_>, opts: &NormalizeOptions) -> RequestContext {
    let budget = if opts.sensitive {
        opts.sensitive_field_budget
    } else {
        opts.field_budget
    };
    let mut f = Fields::new(budget);

    let (raw_path, raw_query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target, ""),
    };
    // Strip any fragment that slipped into the target.
    let raw_query = raw_query.split('#').next().unwrap_or("");

    let path = normalize_path(raw_path, opts.lowercase_paths);
    f.flags.decode_passes = f.flags.decode_passes.max(path.decode_passes);
    f.flags.null_bytes |= path.flags.null_bytes;
    f.flags.control_chars |= path.flags.control_chars;
    // The path is masked like any other text (ids in paths can be emails or cards).
    let (path_norm, cut) = crate::text::sample_suspicious(&mask_text(&path.path), budget);
    f.flags.oversize |= cut;

    let query_norm = if raw_query.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        parse_urlencoded(raw_query, &mut f, opts.body_limits)
    };

    let inspected = if req.body.len() > opts.body_inspect_limit {
        f.flags.oversize = true;
        &req.body[..opts.body_inspect_limit]
    } else {
        req.body
    };
    let content_type = header_ci(req.headers, "content-type").map(String::from_utf8_lossy);
    let body_norm = parse_body(content_type.as_deref(), inspected, &mut f, opts.body_limits);

    // The model reads a fixed number of tokens, so the values of one request share a total
    // budget. Fit them now, attack-aware, instead of letting the tokenizer cut blindly later.
    let (mut query_norm, mut body_norm) = (query_norm, body_norm);
    {
        let mut values: Vec<&mut String> = Vec::new();
        collect_strings(&mut query_norm, &mut values);
        collect_strings(&mut body_norm, &mut values);
        if crate::text::fit_values(&mut values, opts.request_value_budget) {
            f.flags.oversize = true;
        }
    }

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut authenticated = false;
    for (name, value) in req.headers {
        let lname = name.to_ascii_lowercase();
        if matches!(
            lname.as_str(),
            "authorization" | "proxy-authorization" | "cookie"
        ) || is_secret_key(&lname)
        {
            authenticated |= matches!(lname.as_str(), "authorization" | "cookie");
            continue; // secrets never reach the model, not even their shape
        }
        if !opts.header_allowlist.contains(&lname) {
            continue;
        }
        let text = String::from_utf8_lossy(value);
        let text = if lname == "referer" {
            // Query strings in referers often carry tokens; keep scheme, host and path.
            text.split(['?', '#']).next().unwrap_or("").to_owned()
        } else {
            text.into_owned()
        };
        let v = f.value(&text, false);
        match headers.get_mut(&lname) {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(&v);
            }
            None => {
                headers.insert(lname, v);
            }
        }
    }

    RequestContext {
        request_id: req.request_id.to_owned(),
        method: req.method.to_ascii_uppercase(),
        route_template: req.route_template.map(str::to_owned),
        path_norm,
        query_norm,
        body_norm,
        headers,
        ip: req.client_ip,
        asn: None,
        asn_type: AsnType::Unknown,
        country: None,
        session: SessionInfo {
            authenticated,
            ..SessionInfo::default()
        },
        rate: RateInfo::default(),
        crs: CrsResult::default(),
        reputation: Reputation::default(),
        flags: Flags { ..f.flags },
    }
}

#[cfg(test)]
mod tests;
