// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;

use crate::types::{Answer, Judge, JudgeError, JudgeRequest, JudgeResponse, QuestionKind};

/// A deterministic fake judge for tests and demos.
///
/// It looks for a few attack-shaped substrings and answers accordingly. Two markers
/// inject faults: `STUB_TIMEOUT` sleeps past the deadline and `STUB_ERROR` fails.
#[derive(Debug, Clone, Default)]
pub struct StubJudge;

const ATTACK_MARKERS: &[(&str, &str)] = &[
    // Explicit marker for tests whose request must look clean to Tier 1.
    ("stub_malicious", "sqli"),
    ("union select", "sqli"),
    ("' or '", "sqli"),
    ("drop table", "sqli"),
    ("<script", "xss"),
    ("onerror=", "xss"),
    ("../", "path_traversal"),
    ("; cat /etc", "rce"),
    ("http://169.254.169.254", "ssrf"),
];

fn one_hot(options: &[String], pick: &str, p: f32) -> BTreeMap<String, f32> {
    let rest = if options.len() > 1 {
        (1.0 - p) / (options.len() - 1) as f32
    } else {
        0.0
    };
    options
        .iter()
        .map(|o| (o.clone(), if o == pick { p } else { rest }))
        .collect()
}

#[async_trait]
impl Judge for StubJudge {
    async fn judge(
        &self,
        req: JudgeRequest,
        deadline: Duration,
    ) -> Result<JudgeResponse, JudgeError> {
        if req.state.contains("STUB_TIMEOUT") {
            tokio::time::sleep(deadline + Duration::from_millis(50)).await;
            return Err(JudgeError::Timeout);
        }
        if req.state.contains("STUB_ERROR") {
            return Err(JudgeError::Unavailable("stub error requested".to_owned()));
        }
        let lower = req.state.to_lowercase();
        let hit = ATTACK_MARKERS
            .iter()
            .find(|(m, _)| lower.contains(m))
            .map(|(_, c)| *c);
        let mut answers = BTreeMap::new();
        for q in &req.questions {
            let dist: BTreeMap<String, f32> = match (&q.kind, q.id.as_str()) {
                (QuestionKind::Boolean, _) => {
                    let p = if hit.is_some() { 0.95 } else { 0.03 };
                    BTreeMap::from([("true".to_owned(), p), ("false".to_owned(), 1.0 - p)])
                }
                (QuestionKind::Choice { options }, _) => {
                    let pick = hit.filter(|c| options.iter().any(|o| o == c)).unwrap_or(
                        if options.iter().any(|o| o == "none") {
                            "none"
                        } else {
                            options[0].as_str()
                        },
                    );
                    one_hot(options, pick, 0.9)
                }
                (QuestionKind::Scale { options }, _) => {
                    let pick = if hit.is_some() {
                        options.len().saturating_sub(2)
                    } else {
                        0
                    };
                    one_hot(options, &options[pick.min(options.len() - 1)], 0.8)
                }
            };
            let confidence = dist.values().copied().fold(0.0, f32::max);
            let expected = match &q.kind {
                QuestionKind::Scale { options } => {
                    let sum: f32 = options
                        .iter()
                        .filter_map(|o| Some(o.parse::<f32>().ok()? * dist.get(o)?))
                        .sum();
                    Some(sum)
                }
                _ => None,
            };
            answers.insert(
                q.id.clone(),
                Answer {
                    dist,
                    confidence,
                    expected,
                },
            );
        }
        Ok(JudgeResponse {
            answers,
            model: "stub-1".to_owned(),
            calibration: "none".to_owned(),
            latency_ms: 0.0,
        })
    }
}
