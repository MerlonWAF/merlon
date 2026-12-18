// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// What kind of answer a question wants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum QuestionKind {
    /// Yes or no. The distribution has keys `true` and `false`.
    Boolean,
    /// One of several named options.
    Choice {
        /// The options (keep to 20 or fewer; accuracy degrades beyond that).
        options: Vec<String>,
    },
    /// An ordinal scale, lowest to highest.
    Scale {
        /// The scale points, lowest first.
        options: Vec<String>,
    },
}

/// One question for the judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    /// Answer key, e.g. `malicious`.
    pub id: String,
    /// The question in words (used by instruction-following backends).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The kind of answer, flattened into the same JSON object (`"type": "boolean"`).
    #[serde(flatten)]
    pub kind: QuestionKind,
}

/// The three questions every profile asks unless it says otherwise (docs/design.md 5.4).
pub fn default_questions() -> Vec<Question> {
    let opts = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    vec![
        Question {
            id: "malicious".to_owned(),
            text: Some("Is this request an attack or abuse attempt?".to_owned()),
            kind: QuestionKind::Boolean,
        },
        Question {
            id: "category".to_owned(),
            text: None,
            kind: QuestionKind::Choice {
                options: opts(&[
                    "none",
                    "sqli",
                    "xss",
                    "rce",
                    "path_traversal",
                    "ssrf",
                    "credential_stuffing",
                    "scraping",
                    "business_logic",
                ]),
            },
        },
        Question {
            id: "severity".to_owned(),
            text: None,
            kind: QuestionKind::Scale {
                options: opts(&["1", "2", "3", "4", "5"]),
            },
        },
    ]
}

/// A request to the judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeRequest {
    /// The serialised, masked request state.
    pub state: String,
    /// What to ask.
    pub questions: Vec<Question>,
    /// Profile name.
    pub profile: String,
}

/// One answer: a distribution over the options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    /// Probability of each option (`true`/`false` for boolean questions).
    pub dist: BTreeMap<String, f32>,
    /// The probability of the most likely option.
    pub confidence: f32,
    /// Expected value for scale questions (the mean of the numeric options).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<f32>,
}

impl Answer {
    /// The most likely option and its probability.
    pub fn top(&self) -> Option<(&str, f32)> {
        self.dist
            .iter()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(k, v)| (k.as_str(), *v))
    }
}

/// The judge's reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgeResponse {
    /// Answers by question id.
    pub answers: BTreeMap<String, Answer>,
    /// Model name and version.
    pub model: String,
    /// Calibration version that was applied (`none` if raw).
    pub calibration: String,
    /// Time the backend took, in milliseconds.
    pub latency_ms: f32,
}

/// Why a judge call failed. Every variant means "no usable answer"; the policy decides
/// what that costs (docs/design.md 5.5, rule P6).
#[derive(Debug, thiserror::Error)]
pub enum JudgeError {
    /// The deadline passed.
    #[error("judge deadline exceeded")]
    Timeout,
    /// The backend could not be reached or refused the call.
    #[error("judge unavailable: {0}")]
    Unavailable(String),
    /// The backend answered, but not with a valid response to these questions.
    #[error("judge returned an invalid response: {0}")]
    BadResponse(String),
    /// Shed under overload: the answer could not have arrived before the deadline, so the
    /// model was not run. Kept apart from `Timeout` so operators can tell shedding from a slow
    /// model.
    #[error("judge overloaded: no answer possible before the deadline")]
    Expired,
}

impl JudgeError {
    /// Short label for metrics and events.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Unavailable(_) => "unavailable",
            Self::BadResponse(_) => "bad_response",
            Self::Expired => "expired",
        }
    }
}

/// The contract every backend implements.
#[async_trait]
pub trait Judge: Send + Sync {
    /// Answers `req.questions` about `req.state`, within `deadline`.
    async fn judge(
        &self,
        req: JudgeRequest,
        deadline: Duration,
    ) -> Result<JudgeResponse, JudgeError>;
}

/// Checks that `resp` answers every question with a well-formed distribution.
pub(crate) fn validate(questions: &[Question], resp: &JudgeResponse) -> Result<(), JudgeError> {
    for q in questions {
        let a = resp
            .answers
            .get(&q.id)
            .ok_or_else(|| JudgeError::BadResponse(format!("no answer for \"{}\"", q.id)))?;
        let keys: Vec<&str> = match &q.kind {
            QuestionKind::Boolean => vec!["true", "false"],
            QuestionKind::Choice { options } | QuestionKind::Scale { options } => {
                options.iter().map(String::as_str).collect()
            }
        };
        if a.dist.keys().any(|k| !keys.contains(&k.as_str())) {
            return Err(JudgeError::BadResponse(format!(
                "\"{}\" has options that were not asked",
                q.id
            )));
        }
        let sum: f32 = a.dist.values().sum();
        if a.dist.values().any(|p| !p.is_finite() || *p < 0.0) || !(0.98..=1.02).contains(&sum) {
            return Err(JudgeError::BadResponse(format!(
                "\"{}\" is not a probability distribution",
                q.id
            )));
        }
    }
    Ok(())
}
