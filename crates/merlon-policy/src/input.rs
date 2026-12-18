// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// What the proxy does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Forward.
    Allow,
    /// Forward and mark the decision for review.
    Log,
    /// Ask the client to prove itself.
    Challenge,
    /// Reject with 429.
    RateLimit,
    /// Reject with 403.
    Block,
}

impl Action {
    /// Parses an action name from a decision table.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "allow" => Self::Allow,
            "log" => Self::Log,
            "challenge" => Self::Challenge,
            "rate_limit" => Self::RateLimit,
            "block" => Self::Block,
            _ => return None,
        })
    }

    /// The action's name, as used in tables and events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Log => "log",
            Self::Challenge => "challenge",
            Self::RateLimit => "rate_limit",
            Self::Block => "block",
        }
    }
}

/// Which Tier 1 hard rule fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardRuleKind {
    /// No hard rule.
    None,
    /// A critical CRS rule matched.
    CrsCritical,
    /// On the operator's blocklist.
    Blocklist,
    /// Over the hard rate limit.
    RateLimit,
}

impl HardRuleKind {
    /// The action a hard rule demands.
    pub fn action(self) -> Option<Action> {
        match self {
            Self::None => None,
            Self::CrsCritical | Self::Blocklist => Some(Action::Block),
            Self::RateLimit => Some(Action::RateLimit),
        }
    }
}

/// Tier 1 signals.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct T1In {
    /// `t1Risk`, 0 to 100.
    pub risk: u8,
    /// CRS anomaly score.
    pub crs_score: u32,
    /// The hard rule that fired.
    pub hard_rule: HardRuleKind,
}

/// How the Tier 2 call went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum T2Status {
    /// Tier 2 was not needed (clear band) or is not enabled.
    Skipped,
    /// Tier 2 answered.
    Ok,
    /// Tier 2 timed out or failed.
    Failed,
}

/// Tier 2 results. When Tier 2 didn't answer, the numbers are neutral so every table
/// comparison is well defined.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct T2In {
    /// Whether Tier 2 ran.
    pub status: T2Status,
    /// Calibrated probability of malice.
    pub p_malicious: f64,
    /// Most likely category.
    pub category: String,
    /// Severity, 1 to 5.
    pub severity: u8,
    /// Model confidence in its answer.
    pub confidence: f64,
}

impl T2In {
    /// The input for a request that never reached Tier 2.
    pub fn skipped() -> Self {
        Self::neutral(T2Status::Skipped)
    }

    /// The input when Tier 2 timed out or failed.
    pub fn failed() -> Self {
        Self::neutral(T2Status::Failed)
    }

    fn neutral(status: T2Status) -> Self {
        Self {
            status,
            p_malicious: 0.0,
            category: "none".to_owned(),
            severity: 1,
            confidence: 1.0,
        }
    }
}

/// Route facts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteIn {
    /// Whether the route is sensitive.
    pub sensitive: bool,
    /// The route's failure mode (`allow`, `log`, `challenge`, `block`).
    pub failure_mode: String,
}

/// Everything a decision table can look at.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyInput {
    /// Tier 1.
    pub t1: T1In,
    /// Tier 2.
    pub t2: T2In,
    /// Route.
    pub route: RouteIn,
    /// A signal independent of the model agrees (a CRS match, a rate anomaly or a
    /// reputation hit). Computed by the caller.
    pub second_signal: bool,
}
