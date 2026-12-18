// SPDX-License-Identifier: Apache-2.0

//! Request canonicalisation, body parsing, `RequestContext`, the model-state serialiser
//! and masking. See docs/design.md sections 5.1 and 7.
//!
//! The one entry point is [`build_context`]. Everything it produces is already masked:
//! secrets are reduced to a length and character class, and emails, phone numbers and
//! payment details become typed placeholders, so nothing downstream (events, logs,
//! the model) can leak them.

pub mod body;
pub mod builder;
pub mod context;
pub mod decode;
pub mod mask;
pub mod path;
pub mod pseudonym;
pub mod serialise;
mod suspicious;
pub mod text;

mod fields;

pub use body::BodyLimits;
pub use builder::{DEFAULT_HEADER_ALLOWLIST, NormalizeOptions, RawRequest, build_context};
pub use context::{AsnType, CrsResult, Flags, RateInfo, Reputation, RequestContext, SessionInfo};
pub use pseudonym::Pseudonymizer;
pub use serialise::serialise;
