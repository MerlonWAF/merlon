// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use zen_engine::model::DecisionContent;
use zen_engine::{DecisionEngine, Variable};

use crate::input::{Action, PolicyInput};
use crate::store::PolicyError;

/// A policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What to do.
    pub action: Action,
    /// The rule that decided, e.g. `P4`, or `I1`/`I2` for a code invariant.
    pub rule_id: String,
    /// Why, in words for the decision log.
    pub reason: String,
}

/// One decision table, ready to evaluate. Not `Send`: see `worker`.
pub(crate) struct PolicyEngine {
    decision: zen_engine::Decision,
    allow_model_block: bool,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("allow_model_block", &self.allow_model_block)
            .finish()
    }
}

impl PolicyEngine {
    /// Parses a JDM document. Doesn't check that it behaves; [`crate::PolicySet`] does.
    pub(crate) fn from_json(json: &[u8], allow_model_block: bool) -> Result<Self, PolicyError> {
        let content: DecisionContent = serde_json::from_slice(json)
            .map_err(|e| PolicyError::Table(format!("not a valid JDM document: {e}")))?;
        let decision = DecisionEngine::default()
            .create_decision(Arc::new(content))
            .map_err(|e| PolicyError::Table(format!("{e}")))?;
        Ok(Self {
            decision,
            allow_model_block,
        })
    }

    /// Evaluates the table and applies the code invariants. Never fails: a table error
    /// yields the safest decision available from Tier 1 alone, with rule id `E0`.
    pub(crate) async fn evaluate(&self, input: &PolicyInput) -> Decision {
        match self.evaluate_table(input).await {
            Ok(d) => apply_invariants(input, d, self.allow_model_block),
            Err(e) => {
                tracing::error!(error = %e, "policy table evaluation failed");
                apply_invariants(
                    input,
                    Decision {
                        action: Action::Log,
                        rule_id: "E0".to_owned(),
                        reason: "policy evaluation failed; falling back to Tier 1".to_owned(),
                    },
                    self.allow_model_block,
                )
            }
        }
    }

    /// Evaluates the table only, without the invariants (used to validate tables).
    pub(crate) async fn evaluate_table(
        &self,
        input: &PolicyInput,
    ) -> Result<Decision, PolicyError> {
        let value = serde_json::to_value(input).map_err(|e| PolicyError::Table(e.to_string()))?;
        let response = self
            .decision
            .evaluate(Variable::from(value))
            .await
            .map_err(|e| PolicyError::Table(format!("{e}")))?;
        let out = serde_json::to_value(&response.result)
            .map_err(|e| PolicyError::Table(e.to_string()))?;
        let text = |k: &str| out.get(k).and_then(serde_json::Value::as_str);
        let action = text("action").ok_or_else(|| {
            PolicyError::Table("table produced no action (no rule matched?)".to_owned())
        })?;
        let action = Action::parse(action).ok_or_else(|| {
            PolicyError::Table(format!("table produced unknown action \"{action}\""))
        })?;
        Ok(Decision {
            action,
            rule_id: text("ruleId").unwrap_or("?").to_owned(),
            reason: text("reason").unwrap_or("").to_owned(),
        })
    }
}

/// The invariants. See the crate docs.
fn apply_invariants(input: &PolicyInput, d: Decision, allow_model_block: bool) -> Decision {
    // I1: a Tier 1 hard rule can't end up allowed.
    if let Some(hard) = input.t1.hard_rule.action()
        && matches!(d.action, Action::Allow | Action::Log)
    {
        return Decision {
            action: hard,
            rule_id: "I1".to_owned(),
            reason: format!(
                "Tier 1 hard rule cannot be downgraded (table said {} via {})",
                d.action.as_str(),
                d.rule_id
            ),
        };
    }
    // I2: the model alone never blocks.
    if d.action == Action::Block
        && input.t1.hard_rule.action().is_none()
        && !input.second_signal
        && !allow_model_block
    {
        return Decision {
            action: Action::Challenge,
            rule_id: "I2".to_owned(),
            reason: format!(
                "model alone cannot block (table said block via {}); no independent signal",
                d.rule_id
            ),
        };
    }
    d
}

#[cfg(test)]
mod tests;
