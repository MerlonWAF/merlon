// SPDX-License-Identifier: Apache-2.0

//! The Tier 2 judge contract and its backends (docs/design.md 5.4).
//!
//! A [`Judge`] answers typed questions about a serialised request state. Backends are
//! swappable per profile: [`RemoteJudge`] talks to the Python service, [`StubJudge`] is a
//! deterministic fake for tests. [`OnnxJudge`] runs a model in-process.
//! [`Calibrated`] wraps any backend and applies `calibration.json` so every backend
//! returns calibrated probabilities.

mod calibration;
mod onnx;
mod remote;
mod stub;
mod types;

pub use calibration::{Calibrated, Calibration, HeadCalibration, Isotonic};
pub use onnx::{OnnxJudge, OnnxOptions, Provider, RawOutputs};
pub use remote::{RemoteJudge, RemoteOptions};
pub use stub::StubJudge;
pub use types::{
    Answer, Judge, JudgeError, JudgeRequest, JudgeResponse, Question, QuestionKind,
    default_questions,
};

#[cfg(test)]
mod tests;
