//! 128-bit identifiers, written as exactly 32 lower-case hex digits.
//! Generation (DMN-09) belongs to the daemon and is not implemented yet.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::{fmt, str::FromStr};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("an id is 32 lower-case hex digits")]
pub struct BadId;

fn parse(s: &str) -> Result<u128, BadId> {
    // from_str_radix also accepts '+' and upper case; one spelling per id.
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(BadId);
    }
    u128::from_str_radix(s, 16).map_err(|_| BadId)
}

macro_rules! id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u128);

        impl $name {
            #[must_use]
            pub const fn from_random_bytes(b: [u8; 16]) -> Self {
                Self(u128::from_be_bytes(b))
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:032x}", self.0)
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }
        impl FromStr for $name {
            type Err = BadId;
            fn from_str(s: &str) -> Result<Self, BadId> {
                parse(s).map(Self)
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?.parse().map_err(D::Error::custom)
            }
        }
    };
}

id!(
    /// One isolated environment for one task.
    SandboxId
);
id!(
    /// The unit of work the user asked for.
    TaskId
);
id!(
    /// A decision held for human approval.
    AskId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_has_one_spelling() {
        let id =
            SandboxId::from_random_bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let s = id.to_string();
        assert_eq!(s, "000102030405060708090a0b0c0d0e0f");
        assert_eq!(s.parse::<SandboxId>(), Ok(id));
        for bad in [
            "",
            "../../etc",
            "0",
            &s.to_uppercase(),
            &format!("+{}", &s[1..]),
            &format!("{s}0"),
        ] {
            assert!(bad.parse::<SandboxId>().is_err(), "{bad}");
        }
    }
}
