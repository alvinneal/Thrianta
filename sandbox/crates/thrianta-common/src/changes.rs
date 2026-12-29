//! CMT-11: what the launcher reports about the changes of a sandbox that has
//! ended, for the audit log.

use crate::event::{EventClass, Severity};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::fmt;

/// SHA-256 over a list of changes, written as 64 lower-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Changeset(pub [u8; 32]);

impl fmt::Display for Changeset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Changeset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Changeset({self})")
    }
}

impl Serialize for Changeset {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Changeset {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bad = || D::Error::custom("a changeset is 64 lower-case hex digits");
        let text = String::deserialize(d)?;
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b & 0xf),
            b'a'..=b'f' => Some((b & 0xf).wrapping_add(9)),
            _ => None,
        };
        let mut out = [0; 32];
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if pairs.len() != out.len() || !rest.is_empty() {
            return Err(bad());
        }
        for (to, [high, low]) in out.iter_mut().zip(pairs) {
            let (high, low) = digit(*high).zip(digit(*low)).ok_or_else(bad)?;
            *to = high << 4 | low;
        }
        Ok(Self(out))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The user said yes. Recorded before anything is applied, so that no
    /// commit is missing in the log.
    Approved,
    Applied,
    /// The user said no.
    Declined,
    /// The checks refused them.
    Refused,
    /// An error, and everything was put back.
    Undone,
    /// An error, and something could not be put back.
    Broken,
    Discarded,
}

impl Outcome {
    #[must_use]
    pub const fn event(self) -> (EventClass, Severity) {
        match self {
            Self::Approved => (EventClass::AskResolved, Severity::Info),
            Self::Applied => (EventClass::CommitApplied, Severity::Info),
            Self::Declined => (EventClass::CommitRejected, Severity::Info),
            Self::Refused | Self::Undone => (EventClass::CommitRejected, Severity::Medium),
            Self::Broken => (EventClass::CommitRejected, Severity::High),
            Self::Discarded => (EventClass::CommitDiscarded, Severity::Info),
        }
    }

    const fn text(self) -> &'static str {
        match self {
            Self::Approved => "the user approved applying",
            Self::Applied => "applied",
            Self::Declined => "the user declined",
            Self::Refused => "the checks refused",
            Self::Undone => "applying failed and was undone:",
            Self::Broken => "applying failed and COULD NOT BE UNDONE completely:",
            Self::Discarded => "discarded",
        }
    }
}

/// What was reported. The launcher runs as the user, so it is their word; `uid`
/// is what the kernel says about them.
#[must_use]
pub fn detail(uid: u32, outcome: Outcome, count: u32, changeset: Option<Changeset>) -> String {
    let what = changeset.map_or("changes that were not listed".to_owned(), |c| {
        format!("{count} changes, sha256 {c}")
    });
    format!("reported by uid {uid}: {} {what}", outcome.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmt11_a_changeset_has_one_spelling() {
        let mut bytes = [0; 32];
        for (n, b) in (0u8..).zip(&mut bytes) {
            *b = n.wrapping_mul(9);
        }
        let json = serde_json::to_string(&Changeset(bytes)).unwrap();
        assert!(
            json.starts_with("\"0009121b242d363f48515a636c757e87"),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Changeset>(&json).unwrap().0, bytes);
        let ok = "0f".repeat(32);
        for bad in [
            "",
            &ok[2..],
            &format!("{ok}0"),
            &format!("{ok}00"),
            &ok.replace('f', "F"),
            &ok.replace('f', "g"),
            &ok.replacen("0f", "é", 1),
        ] {
            assert!(
                serde_json::from_value::<Changeset>(bad.into()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn cmt11_what_the_log_says() {
        let said = detail(1000, Outcome::Applied, 5, Some(Changeset([1; 32])));
        let hash = "01".repeat(32);
        assert_eq!(
            said,
            format!("reported by uid 1000: applied 5 changes, sha256 {hash}")
        );
        let said = detail(7, Outcome::Refused, 0, None);
        assert_eq!(
            said,
            "reported by uid 7: the checks refused changes that were not listed"
        );
        assert_eq!(Outcome::Applied.event().0, EventClass::CommitApplied);
        assert_eq!(Outcome::Discarded.event().0, EventClass::CommitDiscarded);
        assert_eq!(
            Outcome::Broken.event(),
            (EventClass::CommitRejected, Severity::High)
        );
    }
}
