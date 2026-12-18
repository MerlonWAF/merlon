// SPDX-License-Identifier: Apache-2.0

//! Tier 1 signals: CRS signatures, rate counters, IP reputation and the `t1Risk` score.
//! See docs/design.md section 5.2.
//!
//! [`Tier1::evaluate`] takes the normalised [`merlon_normalize::RequestContext`] plus the
//! raw request for the signature engine, fills the context's Tier 1 fields and returns
//! a [`Tier1Outcome`]: the risk score, its band and any hard rule that applies.

pub mod rates;
pub mod reputation;
pub mod risk;
pub mod signature;
mod tier1;
pub mod trie;

pub use rates::{RateCounters, RateSample};
pub use reputation::{IpVerdict, Reputation};
pub use risk::{Band, HardRule, band, hard_rule, t1_risk, t1_risk_without_escalation};
pub use signature::{
    ModSecAdapter, RuleMatch, SigError, SigInput, SigResult, SignatureEngine, StaticEngine,
};
pub use tier1::{Tier1, Tier1Outcome};
pub use trie::PrefixSet;
