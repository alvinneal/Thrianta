//! SHA-256 of what a decision was based on (IBAC-80).

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sha2::{Digest as _, Sha256};
use std::fmt;

/// Written as 64 lower-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// `kind` keeps two different things with the same bytes apart.
    #[must_use]
    pub fn of(kind: &'static str, content: &[u8]) -> Self {
        let mut hash = Sha256::new();
        hash.update(kind);
        hash.update([0]);
        hash.update(content);
        Self(hash.finalize().into())
    }

    /// Its first 8 bytes, where many are kept and none is trusted.
    #[must_use]
    pub fn short(&self) -> u64 {
        self.0.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b))
    }

    /// Of the JSON form, which is the same for the same value: fields have a fixed
    /// order, and this crate uses no maps with a random one.
    pub fn of_json(kind: &'static str, value: &impl Serialize) -> Result<Self, serde_json::Error> {
        Ok(Self::of(kind, &serde_json::to_vec(value)?))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bad = || D::Error::custom("a digest is 64 lower-case hex digits");
        let text = String::deserialize(d)?;
        if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad());
        }
        let mut out = [0; 32];
        for (to, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
            *to = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
        }
        Ok(Self(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibac80_digest_has_one_spelling() {
        let d = Digest::of("a", b"b");
        assert_eq!(d, Digest::of("a", b"b"));
        // printf 'a\0b' | sha256sum
        let text = "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138";
        assert_eq!(d.to_string(), text);
        assert_ne!(d, Digest::of("ab", b""));
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<Digest>(&json).unwrap(), d);
        for bad in [
            json.to_uppercase(),
            json.replace('"', "\" "),
            "\"\"".to_owned(),
            format!("\"{}\"", "é".repeat(32)),
        ] {
            assert!(serde_json::from_str::<Digest>(&bad).is_err(), "{bad}");
        }
    }
}
