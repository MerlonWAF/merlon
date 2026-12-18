// SPDX-License-Identifier: Apache-2.0

//! Policy evaluation: signals in, `{action, ruleId, reason}` out. See docs/design.md 5.5.
//!
//! A decision table (GoRules JDM, evaluated by ZEN) decides, one table per profile.
//! Two invariants are then enforced here in code, because a mistake in a table must not
//! be able to break them:
//!
//! 1. A Tier 1 hard rule is never downgraded to `allow` (or `log`).
//! 2. The model alone never blocks: a `block` that rests only on model scores, with no
//!    independent signal, becomes `challenge` unless `allow_model_block` is set.

mod engine;
mod input;
mod store;
mod worker;

pub use engine::Decision;
pub use input::{Action, HardRuleKind, PolicyInput, RouteIn, T1In, T2In, T2Status};
pub use store::{PolicyError, PolicySet, Profile, ProfileQuestion};
