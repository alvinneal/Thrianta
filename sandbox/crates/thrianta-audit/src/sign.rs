//! The signature in a checkpoint (AUD-03).

use crate::Head;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use std::{fmt, str::FromStr};

/// Signs the log. The key is wiped from memory when this is dropped.
#[derive(Clone)]
pub struct Signer(SigningKey);

impl Signer {
    #[must_use]
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(secret))
    }

    #[must_use]
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// The public key is named, so that a log of another machine is told from a
    /// forged one.
    pub(crate) fn sign(&self, head: &Head) -> String {
        let signature = self.0.sign(&message(head)).to_bytes();
        format!("ed25519 {} {}", self.public(), hex(&signature))
    }
}

/// Says what it is for, so that no other signature by this key can pass for it.
fn message(head: &Head) -> Vec<u8> {
    format!(
        "thrianta audit checkpoint 1\n{}\n{}\n",
        head.seq, head.line_hash
    )
    .into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub(crate) fn check(&self, head: &Head, detail: &[u8]) -> Result<(), &'static str> {
        const BAD: &str = "not a valid signature";
        let text = std::str::from_utf8(detail).map_err(|_| BAD)?;
        let (key, signature) = text
            .strip_prefix("ed25519 ")
            .and_then(|t| t.split_once(' '))
            .ok_or(BAD)?;
        if key != self.to_string() {
            return Err("signed with another key");
        }
        let signature = Signature::from_bytes(&unhex(signature).ok_or(BAD)?);
        self.0
            .verify_strict(&message(head), &signature)
            .map_err(|_| "the signature is wrong")
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(self.0.as_bytes()))
    }
}

impl FromStr for PublicKey {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        unhex(s)
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .map(Self)
            .ok_or("not a public key: 64 lower-case hex digits")
    }
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lower case only: one spelling for each value.
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b & 0xf),
        b'a'..=b'f' => Some((b & 0xf).wrapping_add(9)),
        _ => None,
    };
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    let bytes: Option<Vec<u8>> = pairs
        .iter()
        .map(|[a, b]| Some(digit(*a)? << 4 | digit(*b)?))
        .collect();
    bytes.filter(|_| rest.is_empty())?.try_into().ok()
}
