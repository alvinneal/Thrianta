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
