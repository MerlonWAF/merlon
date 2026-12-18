// SPDX-License-Identifier: Apache-2.0

//! Turns raw strings into normalised, masked, size-bounded strings and tracks flags.

use crate::context::Flags;
use crate::decode::decode_iterative;
use crate::mask::{mask_text, secret_placeholder};
use crate::text::{clean, sample_head_tail, sample_suspicious};

/// Largest key kept in full; longer keys are sampled.
const KEY_BUDGET: usize = 256;

/// Per-request processing state.
#[derive(Debug)]
pub(crate) struct Fields {
    /// Byte budget for each value.
    pub budget: usize,
    /// Flags accumulated so far.
    pub flags: Flags,
}

impl Fields {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            budget,
            flags: Flags::default(),
        }
    }

    fn note(&mut self, passes: u8, null: bool, control: bool, cut: bool) {
        self.flags.decode_passes = self.flags.decode_passes.max(passes);
        self.flags.null_bytes |= null;
        self.flags.control_chars |= control;
        self.flags.oversize |= cut;
    }

    fn process(&mut self, raw: &str, plus_is_space: bool, budget: usize, mask: bool) -> String {
        let decoded = decode_iterative(raw, plus_is_space);
        let (text, cf) = clean(&decoded.text);
        let text = if mask { mask_text(&text) } else { text };
        let (text, cut) = if mask {
            sample_suspicious(&text, budget)
        } else {
            sample_head_tail(&text, budget)
        };
        self.note(decoded.passes, cf.null_bytes, cf.control_chars, cut);
        text
    }

    /// A value: decoded, cleaned, masked and sampled.
    pub(crate) fn value(&mut self, raw: &str, plus_is_space: bool) -> String {
        self.process(raw, plus_is_space, self.budget, true)
    }

    /// A key or name: decoded, cleaned and sampled to a small budget.
    pub(crate) fn key(&mut self, raw: &str, plus_is_space: bool) -> String {
        self.process(raw, plus_is_space, KEY_BUDGET, false)
    }

    /// A secret value: only its length and character class survive. Decoding first
    /// means an encoded secret is measured by what it decodes to.
    pub(crate) fn secret(&mut self, raw: &str, plus_is_space: bool) -> String {
        let decoded = decode_iterative(raw, plus_is_space);
        let (text, cf) = clean(&decoded.text);
        self.note(decoded.passes, cf.null_bytes, cf.control_chars, false);
        secret_placeholder(&text)
    }
}
