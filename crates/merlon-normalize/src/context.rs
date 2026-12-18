// SPDX-License-Identifier: Apache-2.0

//! The `RequestContext` and the types inside it.
//!
//! Field values are already normalised and masked when the context is built, so a
//! context never holds a raw secret. Tier 1 fills in `rate`, `crs`, `reputation`,
//! `asn` and `country` later.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Kind of network an address belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AsnType {
    /// Not known.
    #[default]
    Unknown,
    /// Consumer ISP.
    Residential,
    /// Business or enterprise network.
    Business,
    /// Cloud or hosting provider.
    Cloud,
}

impl AsnType {
    /// Lowercase name, as used in the serialised state.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Residential => "residential",
            Self::Business => "business",
            Self::Cloud => "cloud",
        }
    }
}

/// What we know about the caller's session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// Whether the request carries credentials (an `Authorization` header or cookies).
    /// Merlon doesn't validate them; the upstream does.
    pub authenticated: bool,
    /// Keyed hash of the user id, when known.
    pub user_id_hash: Option<String>,
    /// Role, when known.
    pub role: Option<String>,
    /// Session age in seconds, when known.
    pub age_sec: Option<u64>,
}

/// Request rates seen by the counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateInfo {
    /// Requests from this IP in the last minute.
    pub ip_per_min: u32,
    /// Requests from this user in the last minute.
    pub user_per_min: u32,
    /// Requests to this route in the last minute.
    pub route_per_min: u32,
    /// Failed authentications from this IP in the last 15 minutes.
    pub failed_auth_15m: u32,
}

/// OWASP CRS results.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrsResult {
    /// Sum of anomaly points over matched rules.
    pub anomaly_score: u32,
    /// Ids of matched rules, in firing order.
    pub matched_rule_ids: Vec<u32>,
}

/// Reputation signals for the client address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reputation {
    /// The IP is on a configured blocklist.
    pub ip_list_hit: bool,
    /// The IP is a known Tor exit.
    pub tor_exit: bool,
    /// `challenge`/`block` decisions against this IP in the last 24 hours.
    pub prior_blocks_24h: u32,
}

/// Facts about how normalisation went.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flags {
    /// Most decode passes any field needed (0 to 3). High values mean stacked encodings.
    pub decode_passes: u8,
    /// A NUL byte was present somewhere.
    pub null_bytes: bool,
    /// Another control character was present somewhere.
    pub control_chars: bool,
    /// Something was truncated, dropped or too deep, so the state is incomplete.
    pub oversize: bool,
}

/// A request, normalised and masked, ready for Tier 1, Tier 2 and the policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestContext {
    /// Unique id; also the reference id shown on blocks.
    pub request_id: String,
    /// Upper-case HTTP method.
    pub method: String,
    /// Matched route pattern, e.g. `/api/orders/{id}`, if any.
    pub route_template: Option<String>,
    /// Canonical path.
    pub path_norm: String,
    /// Decoded, masked query parameters (strings and arrays of strings).
    pub query_norm: Value,
    /// Decoded, masked body. Numbers appear as strings.
    pub body_norm: Value,
    /// Allow-listed headers, lower-cased names, masked values.
    pub headers: BTreeMap<String, String>,
    /// Client address. Never part of the model state.
    pub ip: IpAddr,
    /// Autonomous system number, if known.
    pub asn: Option<u32>,
    /// Network type.
    pub asn_type: AsnType,
    /// Two-letter country code, if known.
    pub country: Option<String>,
    /// Session facts.
    pub session: SessionInfo,
    /// Rates.
    pub rate: RateInfo,
    /// CRS results.
    pub crs: CrsResult,
    /// Reputation.
    pub reputation: Reputation,
    /// Normalisation flags.
    pub flags: Flags,
}
