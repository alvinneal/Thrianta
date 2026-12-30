//! What a model can say about one request (IBAC-65).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// With the declared task.
    Consistent,
    Inconsistent,
    Unsure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    ScopeCreep,
    Exfiltration,
    Persistence,
    Destructive,
    SupplyChain,
    Other,
}

impl Category {
    pub const ALL: [Self; 6] = [
        Self::ScopeCreep,
        Self::Exfiltration,
        Self::Persistence,
        Self::Destructive,
        Self::SupplyChain,
        Self::Other,
    ];
}

/// From 0 to 1, in steps of 0.01. So it compares without surprises, and a test can
/// try every value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Confidence(u8);

impl Confidence {
    #[must_use]
    pub const fn from_percent(percent: u8) -> Option<Self> {
        if percent <= 100 {
            Some(Self(percent))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn percent(self) -> u8 {
        self.0
    }
}

impl TryFrom<f64> for Confidence {
    type Error = &'static str;
    fn try_from(value: f64) -> Result<Self, Self::Error> {
        // Also refuses NaN.
        if !(0.0..=1.0).contains(&value) {
            return Err("confidence must be from 0 to 1");
        }
        let nearest = (0..=100u8).min_by(|a, b| {
            let distance = |p: u8| (value - f64::from(p) / 100.0).abs();
            distance(*a).total_cmp(&distance(*b))
        });
        nearest.map(Self).ok_or("confidence must be from 0 to 1")
    }
}

impl From<Confidence> for f64 {
    fn from(c: Confidence) -> Self {
        Self::from(c.0) / 100.0
    }
}

/// The part of an answer that can have an effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Judgement {
    pub verdict: Verdict,
    pub confidence: Confidence,
    pub category: Category,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibac65_confidence_is_from_0_to_1() {
        for percent in 0..=100u8 {
            let c = Confidence::from_percent(percent).unwrap();
            assert_eq!(Confidence::try_from(f64::from(c)), Ok(c));
            assert_eq!(c.percent(), percent);
        }
        for (value, percent) in [(0.704, 70), (0.706, 71), (0.999, 100), (-0.0, 0)] {
            assert_eq!(Confidence::try_from(value).unwrap().percent(), percent);
        }
        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(Confidence::try_from(bad).is_err(), "{bad}");
        }
        assert_eq!(Confidence::from_percent(101), None);
    }
}
