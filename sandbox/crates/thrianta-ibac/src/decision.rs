//! What is decided about a request.

use serde::{Deserialize, Serialize};

/// The strictest one wins, so the order matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allow,
    Ask,
    Deny,
}

impl Outcome {
    pub const ALL: [Self; 3] = [Self::Allow, Self::Ask, Self::Deny];

    /// The only way in which this crate puts outcomes together.
    #[must_use]
    pub fn strictest(self, other: impl Into<Self>) -> Self {
        self.max(other.into())
    }
}

/// What rule packs and the judge can add to a decision. INV-1, IBAC-50: nothing
/// that allows can be written with this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tightening {
    Ask,
    Deny,
}

impl From<Tightening> for Outcome {
    fn from(t: Tightening) -> Self {
        match t {
            Tightening::Ask => Self::Ask,
            Tightening::Deny => Self::Deny,
        }
    }
}

/// A rule that matched.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    pub outcome: Outcome,
    pub rule: String,
    /// For people. Already escaped (SEC-14).
    pub text: String,
}

/// D0: what the deterministic layer says, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    outcome: Outcome,
    reasons: Vec<Reason>,
}

impl Decision {
    /// The strictest reason decides. Without any, nothing allows it.
    ///
    /// In what order the reasons come makes no difference (INV-2).
    #[must_use]
    pub fn strictest(mut reasons: Vec<Reason>) -> Self {
        // The strictest first, and then by name.
        reasons.sort_by(|a, b| b.outcome.cmp(&a.outcome).then_with(|| a.cmp(b)));
        reasons.dedup();
        Self {
            outcome: reasons.first().map_or(Outcome::Deny, |r| r.outcome),
            reasons,
        }
    }

    #[must_use]
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// The strictest first.
    #[must_use]
    pub fn reasons(&self) -> &[Reason] {
        &self.reasons
    }

    /// What the rules say that ask or refuse, for people: "pack/id: text".
    #[must_use]
    pub fn says(&self) -> Vec<String> {
        let says = self.reasons.iter().filter(|r| r.outcome != Outcome::Allow);
        says.map(|r| {
            // The grant repeats the request.
            if r.rule.starts_with("grant:") {
                r.rule.clone()
            } else {
                format!("{}: {}", r.rule, r.text)
            }
        })
        .collect()
    }

    /// The rules that made this outcome.
    pub fn rule_ids(&self) -> impl Iterator<Item = &str> {
        let decided = self.reasons.iter().filter(|r| r.outcome == self.outcome);
        decided.map(|r| r.rule.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv2_the_strictest_reason_decides_in_any_order() {
        let reason = |outcome, rule: &str| Reason {
            outcome,
            rule: rule.into(),
            text: String::new(),
        };
        let all = [
            reason(Outcome::Allow, "c"),
            reason(Outcome::Ask, "b"),
            reason(Outcome::Ask, "a"),
        ];
        let first = Decision::strictest(all.to_vec());
        assert_eq!(first.outcome(), Outcome::Ask);
        assert_eq!(first.rule_ids().collect::<Vec<_>>(), ["a", "b"]);
        for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let reasons = order.map(|i| all[i].clone()).to_vec();
            assert_eq!(Decision::strictest(reasons), first);
        }
        assert_eq!(Decision::strictest(Vec::new()).outcome(), Outcome::Deny);
    }
}
