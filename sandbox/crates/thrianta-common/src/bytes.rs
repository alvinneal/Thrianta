//! EVT-02: paths and argv are bytes. In JSON they are `{"text": …}` when valid
//! UTF-8 and `{"b64": …}` otherwise, so a reader never has to guess.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Untrusted bytes. There is no `Display`: use [`RawBytes::escaped`].
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct RawBytes(pub Vec<u8>);

impl RawBytes {
    #[must_use]
    pub fn escaped(&self) -> String {
        crate::escape::escape(&self.0, crate::escape::DEFAULT_MAX)
    }
}

impl std::fmt::Debug for RawBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RawBytes(\"{}\")", self.escaped())
    }
}

impl From<&[u8]> for RawBytes {
    fn from(b: &[u8]) -> Self {
        Self(b.to_vec())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Repr {
    Text(String),
    B64(String),
}

impl Serialize for RawBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(t) => Repr::Text(t.to_owned()),
            Err(_) => Repr::B64(STANDARD.encode(&self.0)),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for RawBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Repr::deserialize(d)? {
            Repr::Text(t) => Ok(Self(t.into_bytes())),
            Repr::B64(b) => {
                let raw = STANDARD
                    .decode(b)
                    .map_err(|_| D::Error::custom("invalid base64"))?;
                // One encoding per value, so equal bytes always hash equally.
                if std::str::from_utf8(&raw).is_ok() {
                    return Err(D::Error::custom("valid UTF-8 must use the text form"));
                }
                Ok(Self(raw))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evt02_round_trip() {
        for (raw, json) in [
            (&b"/workspace/a"[..], r#"{"text":"/workspace/a"}"#),
            (&b"a\xff"[..], r#"{"b64":"Yf8="}"#),
        ] {
            let v = RawBytes::from(raw);
            assert_eq!(serde_json::to_string(&v).unwrap(), json);
            assert_eq!(serde_json::from_str::<RawBytes>(json).unwrap(), v);
        }
    }

    #[test]
    fn evt02_rejects_ambiguous_forms() {
        for bad in [
            r#"{"b64":"YQ=="}"#,
            r#"{"b64":"!"}"#,
            r#"{"text":"a","b64":"Yf8="}"#,
            r#""a""#,
        ] {
            assert!(serde_json::from_str::<RawBytes>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sec14_debug_output_is_escaped() {
        assert_eq!(
            format!("{:?}", RawBytes::from(&b"\x1b[2J"[..])),
            "RawBytes(\"\\x1b[2J\")"
        );
    }
}
