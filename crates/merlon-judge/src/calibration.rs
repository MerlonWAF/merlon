// SPDX-License-Identifier: Apache-2.0

//! Calibration from `calibration.json` (docs/design.md 5.4): temperature scaling per head,
//! optionally followed by an isotonic map for yes/no heads.
//!
//! ```json
//! {"version":"ts-2026-12-01","heads":{"malicious":{"temperature":1.4,
//!   "isotonic":{"x":[0,0.5,1],"y":[0,0.4,1]}}}}
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::types::{Answer, Judge, JudgeError, JudgeRequest, JudgeResponse};

/// A piecewise-linear map from raw to calibrated P(true).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Isotonic {
    /// Increasing raw probabilities.
    pub x: Vec<f32>,
    /// Calibrated probabilities at each `x`, non-decreasing, within 0 to 1.
    pub y: Vec<f32>,
}

impl Isotonic {
    fn map(&self, p: f32) -> f32 {
        let (x, y) = (&self.x, &self.y);
        let last = x.len() - 1;
        if p <= x[0] {
            return y[0];
        }
        if p >= x[last] {
            return y[last];
        }
        let i = x
            .partition_point(|v| *v <= p)
            .saturating_sub(1)
            .min(last - 1);
        let t = (p - x[i]) / (x[i + 1] - x[i]);
        y[i] + t * (y[i + 1] - y[i])
    }
}

/// Calibration for one question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadCalibration {
    /// Softmax temperature: above 1 softens, below 1 sharpens.
    #[serde(default = "one")]
    pub temperature: f32,
    /// Optional second stage for yes/no questions.
    #[serde(default)]
    pub isotonic: Option<Isotonic>,
}

fn one() -> f32 {
    1.0
}

/// All heads' calibration, with a version label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Calibration {
    /// Version label, copied into every response and event.
    pub version: String,
    /// Per-question calibration; questions without an entry pass through unchanged.
    #[serde(default)]
    pub heads: BTreeMap<String, HeadCalibration>,
}

impl Calibration {
    /// Reads and validates `calibration.json`.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&text)
    }

    /// Parses and validates calibration JSON.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let cal: Self = serde_json::from_str(text).map_err(|e| format!("calibration: {e}"))?;
        for (name, h) in &cal.heads {
            if !(h.temperature.is_finite() && h.temperature > 0.0) {
                return Err(format!(
                    "calibration head \"{name}\": temperature must be > 0"
                ));
            }
            if let Some(iso) = &h.isotonic {
                let ok = iso.x.len() == iso.y.len()
                    && iso.x.len() >= 2
                    && iso.x.windows(2).all(|w| w[0] < w[1])
                    && iso.y.windows(2).all(|w| w[0] <= w[1])
                    && iso.y.iter().all(|v| (0.0..=1.0).contains(v));
                if !ok {
                    return Err(format!("calibration head \"{name}\": invalid isotonic map"));
                }
            }
        }
        Ok(cal)
    }

    /// Calibrates every answer that has a head entry, in place.
    pub fn apply(&self, answers: &mut BTreeMap<String, Answer>) {
        for (id, answer) in answers.iter_mut() {
            let Some(head) = self.heads.get(id) else {
                continue;
            };
            // Temperature scaling on log-probabilities, then renormalise.
            let logits: Vec<(String, f32)> = answer
                .dist
                .iter()
                .map(|(k, p)| (k.clone(), p.max(1e-9).ln() / head.temperature))
                .collect();
            let max = logits
                .iter()
                .map(|(_, l)| *l)
                .fold(f32::NEG_INFINITY, f32::max);
            let exps: Vec<f32> = logits.iter().map(|(_, l)| (l - max).exp()).collect();
            let sum: f32 = exps.iter().sum();
            for ((k, _), e) in logits.iter().zip(exps) {
                answer.dist.insert(k.clone(), e / sum);
            }
            if let (Some(iso), Some(pt)) = (&head.isotonic, answer.dist.get("true").copied())
                && answer.dist.len() == 2
            {
                let p = iso.map(pt).clamp(0.0, 1.0);
                answer.dist.insert("true".to_owned(), p);
                answer.dist.insert("false".to_owned(), 1.0 - p);
            }
            answer.confidence = answer.dist.values().copied().fold(0.0, f32::max);
            if answer.expected.is_some() {
                answer.expected = Some(
                    answer
                        .dist
                        .iter()
                        .filter_map(|(k, p)| Some(k.parse::<f32>().ok()? * p))
                        .sum(),
                );
            }
        }
    }
}

/// Wraps a backend so its answers come back calibrated.
#[derive(Clone)]
pub struct Calibrated {
    inner: Arc<dyn Judge>,
    calibration: Arc<Calibration>,
}

impl std::fmt::Debug for Calibrated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Calibrated")
            .field("version", &self.calibration.version)
            .finish()
    }
}

impl Calibrated {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn Judge>, calibration: Calibration) -> Self {
        Self {
            inner,
            calibration: Arc::new(calibration),
        }
    }
}

#[async_trait]
impl Judge for Calibrated {
    async fn judge(
        &self,
        req: JudgeRequest,
        deadline: Duration,
    ) -> Result<JudgeResponse, JudgeError> {
        let mut resp = self.inner.judge(req, deadline).await?;
        self.calibration.apply(&mut resp.answers);
        resp.calibration.clone_from(&self.calibration.version);
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bool_answer(p: f32) -> Answer {
        Answer {
            dist: BTreeMap::from([("true".into(), p), ("false".into(), 1.0 - p)]),
            confidence: p.max(1.0 - p),
            expected: None,
        }
    }

    fn cal(json: &str) -> Calibration {
        Calibration::from_json(json).unwrap()
    }

    #[test]
    fn temperature_above_one_softens_and_keeps_a_distribution() {
        let c = cal(r#"{"version":"v","heads":{"malicious":{"temperature":2.0}}}"#);
        let mut a = BTreeMap::from([("malicious".to_owned(), bool_answer(0.99))]);
        c.apply(&mut a);
        let d = &a["malicious"].dist;
        assert!(d["true"] < 0.99 && d["true"] > 0.5, "{d:?}");
        assert!((d["true"] + d["false"] - 1.0).abs() < 1e-5);
        assert!((a["malicious"].confidence - d["true"]).abs() < 1e-6);
    }

    #[test]
    fn temperature_one_is_identity_and_unknown_heads_pass_through() {
        let c = cal(r#"{"version":"v","heads":{"malicious":{"temperature":1.0}}}"#);
        let mut a = BTreeMap::from([
            ("malicious".to_owned(), bool_answer(0.8)),
            ("other".to_owned(), bool_answer(0.7)),
        ]);
        c.apply(&mut a);
        assert!((a["malicious"].dist["true"] - 0.8).abs() < 1e-5);
        assert!((a["other"].dist["true"] - 0.7).abs() < 1e-6);
    }

    #[test]
    fn isotonic_maps_piecewise_linearly() {
        let c = cal(r#"{"version":"v","heads":{"m":{"isotonic":{"x":[0,0.5,1],"y":[0,0.2,1]}}}}"#);
        let mut a = BTreeMap::from([("m".to_owned(), bool_answer(0.5))]);
        c.apply(&mut a);
        assert!((a["m"].dist["true"] - 0.2).abs() < 1e-5);
        let mut a = BTreeMap::from([("m".to_owned(), bool_answer(0.75))]);
        c.apply(&mut a);
        assert!((a["m"].dist["true"] - 0.6).abs() < 1e-5);
    }

    #[test]
    fn scale_expectation_is_recomputed() {
        let c = cal(r#"{"version":"v","heads":{"s":{"temperature":1.0}}}"#);
        let mut a = BTreeMap::from([(
            "s".to_owned(),
            Answer {
                dist: BTreeMap::from([("1".into(), 0.5), ("2".into(), 0.5)]),
                confidence: 0.5,
                expected: Some(0.0),
            },
        )]);
        c.apply(&mut a);
        assert!((a["s"].expected.unwrap() - 1.5).abs() < 1e-5);
    }

    #[test]
    fn invalid_calibration_is_rejected() {
        for bad in [
            r#"{"version":"v","heads":{"m":{"temperature":0}}}"#,
            r#"{"version":"v","heads":{"m":{"temperature":-1}}}"#,
            r#"{"version":"v","heads":{"m":{"isotonic":{"x":[0,1],"y":[0.9,0.1]}}}}"#,
            r#"{"version":"v","heads":{"m":{"isotonic":{"x":[0],"y":[0]}}}}"#,
            r#"{"version":"v","heads":{"m":{"isotonic":{"x":[0,1],"y":[0,2]}}}}"#,
            "not json",
        ] {
            assert!(Calibration::from_json(bad).is_err(), "{bad}");
        }
    }
}
