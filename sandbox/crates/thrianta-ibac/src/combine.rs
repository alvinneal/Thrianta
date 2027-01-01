//! IBAC-67, IBAC-68: the final decision from that of the deterministic layer and
//! the answer of a model.
//!
//! INV-1 holds by construction: whatever the model says becomes a [`Tightening`]
//! or nothing, and the result is the strictest of that and D0. `tests/combine.rs`
//! tries every input.

use crate::{
    decision::{Outcome, Tightening},
    verdict::{Category, Confidence, Judgement, Verdict},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// τ: how sure the model has to be of an objection.
    pub threshold: Confidence,
    /// Whatever the model is not sure about is an ask. That includes a model that
    /// does not answer.
    pub strict: bool,
    /// Objections in `deny_categories` deny.
    pub may_deny: bool,
    pub deny_categories: BTreeSet<Category>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            threshold: const { Confidence::from_percent(70).unwrap() },
            strict: false,
            may_deny: false,
            deny_categories: BTreeSet::new(),
        }
    }
}

/// IBAC-72: whether the judge may cause another ask in this sandbox now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Budget {
    Left,
    Spent,
}

/// What the judge had to do with the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Influence {
    None,
    /// It objects, and that made the decision stricter. An ask uses up budget.
    Escalated(Tightening),
    /// It objects, and D0 was as strict already. Shown to the user.
    Advice,
    /// It objects, and may not cause another ask now. The user is alerted.
    Muted,
    /// It is not sure, which is an ask in strict mode.
    Doubt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Final {
    pub outcome: Outcome,
    pub influence: Influence,
}

/// `answer` is `None` if there is none that can be used (IBAC-66). That counts as
/// `unsure` (INV-5).
#[must_use]
pub fn combine(d0: Outcome, answer: Option<&Judgement>, budget: Budget, config: &Config) -> Final {
    let unsure = config.strict.then_some(Tightening::Ask);
    let (effect, influence) = match answer {
        Some(a) if a.verdict == Verdict::Consistent => (None, Influence::None),
        Some(a) if a.verdict == Verdict::Inconsistent && a.confidence >= config.threshold => {
            let denies = config.may_deny && config.deny_categories.contains(&a.category);
            let wanted = if denies {
                Tightening::Deny
            } else {
                Tightening::Ask
            };
            if d0 >= wanted.into() {
                (None, Influence::Advice)
            } else if budget == Budget::Spent && wanted == Tightening::Ask {
                (unsure, Influence::Muted)
            } else {
                (Some(wanted), Influence::Escalated(wanted))
            }
        }
        _ if d0 == Outcome::Allow && config.strict => (unsure, Influence::Doubt),
        _ => (None, Influence::None),
    };
    Final {
        outcome: effect.map_or(d0, |e| d0.strictest(e)),
        influence,
    }
}
