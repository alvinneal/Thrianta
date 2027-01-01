//! The task that the user declared, outside of the sandbox (IBAC-10 to IBAC-13).

use crate::{digest::Digest, facts::Below};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::collections::BTreeSet;
use thrianta_common::grant::{HostRule, PROJECT, SandboxPath};

pub const INTENT_VERSION: u16 = 1;
/// IBAC-10
pub const MAX_TEXT: usize = 4 * 1024;
/// Larger files are rejected before parsing.
pub const MAX_INTENT_BYTES: usize = 64 * 1024;
/// Of `paths`, and of `hosts`.
pub const MAX_HINTS: usize = 32;
/// ADP-02
pub const MAX_CLAIM: usize = 8 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IntentError {
    #[error("the intent is larger than {MAX_INTENT_BYTES} bytes")]
    TooLarge,
    /// May quote the file: escape it before display (SEC-14).
    #[error("the intent does not parse: {0}")]
    Syntax(String),
    #[error("{field}: {reason}")]
    Invalid {
        field: &'static str,
        reason: &'static str,
    },
}

/// What kind of task it is. In the order of IBAC-30, strictest first: if two fit
/// equally well, the smaller one counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskClass {
    Review,
    Docs,
    Test,
    Fix,
    Refactor,
    Feature,
    Deps,
    General,
}

/// What the user rules out, whatever the task needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Forbid {
    Network,
    DependencyChanges,
    Deletes,
    CiChanges,
    GitHistoryRewrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hints {
    /// In the project.
    pub paths: Vec<SandboxPath>,
    pub hosts: Vec<HostRule>,
    pub forbid: BTreeSet<Forbid>,
    /// Instead of what the classifier would say.
    pub class: Option<TaskClass>,
    /// What the launcher asks for. The classifier then only finds out which change it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<TaskKind>,
}

/// Whether the agent is to change anything at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskKind {
    Review,
    Change,
}

/// Made by [`Intent::declare`], [`Intent::parse`] or [`Intent::amend`], which all
/// check it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Intent {
    #[serde(deserialize_with = "version")]
    pub v: u16,
    /// Goes up by one with each amendment.
    pub revision: u32,
    pub text: String,
    /// Seconds since 1970. Of the last amendment, if there is one.
    pub declared_at: u64,
    pub uid: u32,
    #[serde(default)]
    pub hints: Hints,
}

/// IBAC-12: from outside of the sandbox only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Amendment {
    Task(String),
    AddPath(SandboxPath),
    AddHost(HostRule),
}

/// IBAC-13: what came from inside of the sandbox. It is another type than
/// [`Intent`], so it cannot be used in its place. Untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClaimedIntent {
    text: String,
    pub at_ns: u64,
}

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        INTENT_VERSION => Ok(INTENT_VERSION),
        v => Err(D::Error::custom(format_args!(
            "unsupported intent version {v}"
        ))),
    }
}

impl Intent {
    pub fn declare(
        text: String,
        declared_at: u64,
        uid: u32,
        hints: Hints,
    ) -> Result<Self, IntentError> {
        Self {
            v: INTENT_VERSION,
            revision: 0,
            text,
            declared_at,
            uid,
            hints,
        }
        .checked()
    }

    /// `intent.json`
    pub fn parse(raw: &[u8]) -> Result<Self, IntentError> {
        if raw.len() > MAX_INTENT_BYTES {
            return Err(IntentError::TooLarge);
        }
        serde_json::from_slice::<Self>(raw)
            .map_err(|e| IntentError::Syntax(e.to_string()))?
            .checked()
    }

    /// The new intent. Whether it leads to a wider grant is for synthesis to find
    /// out, and for the user to confirm.
    pub fn amend(&self, change: Amendment, at: u64, uid: u32) -> Result<Self, IntentError> {
        let mut new = self.clone();
        let full = |field| IntentError::Invalid {
            field,
            reason: "too many amendments",
        };
        new.revision = new.revision.checked_add(1).ok_or(full("revision"))?;
        new.declared_at = at;
        new.uid = uid;
        match change {
            Amendment::Task(text) => new.text = text,
            Amendment::AddPath(p) if new.hints.paths.contains(&p) => {}
            Amendment::AddPath(p) => new.hints.paths.push(p),
            Amendment::AddHost(h) if new.hints.hosts.contains(&h) => {}
            Amendment::AddHost(h) => new.hints.hosts.push(h),
        }
        new.checked()
    }

    pub fn digest(&self) -> Result<Digest, serde_json::Error> {
        Digest::of_json("intent", self)
    }

    /// IBAC-32: what could be a path in the project, in the text. Only words with a
    /// slash or a dot in them: in "fix the tests", `tests` is no path.
    #[must_use]
    pub fn mentioned(&self) -> BTreeSet<Below> {
        let around = |c: char| c.is_whitespace() || "\"'`()[]{}<>,;".contains(c);
        let words = self.text.split(around).filter_map(|word| {
            let word = word.trim_end_matches(['.', ':', '!', '?', '…']);
            // As compilers write a place: src/a.rs:12:5
            let mut parts = word.split(':');
            let path = parts.next()?;
            if !parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
                return None;
            }
            let from_top = path.strip_prefix(PROJECT).filter(|r| r.starts_with('/'));
            if from_top.is_none() && path.starts_with('/') {
                return None;
            }
            let path = from_top.unwrap_or(path).trim_matches('/');
            let path = path.strip_prefix("./").unwrap_or(path);
            let normal = |n: &str| !matches!(n, "" | "." | "..");
            let named = word.contains(['/', '.']) && path.split('/').all(normal);
            named.then(|| path.to_owned())
        });
        words.take(MAX_HINTS).collect()
    }

    /// `paths` of the hints, as they are below the project. Empty for all of it.
    pub fn hinted(&self) -> impl Iterator<Item = Below> {
        let paths = self
            .hints
            .paths
            .iter()
            .filter_map(SandboxPath::below_project);
        paths.map(|names| names.collect::<Vec<_>>().join("/"))
    }

    fn checked(self) -> Result<Self, IntentError> {
        let bad = |field, reason| Err(IntentError::Invalid { field, reason });
        if self.text.len() > MAX_TEXT {
            return bad("text", "longer than 4096 bytes");
        }
        if self.text.trim().is_empty() {
            return bad("text", "empty");
        }
        if self.hints.paths.len() > MAX_HINTS {
            return bad("paths", "more than 32 entries");
        }
        if self.hints.hosts.len() > MAX_HINTS {
            return bad("hosts", "more than 32 entries");
        }
        if self.hints.paths.iter().any(|p| p.below_project().is_none()) {
            return bad("paths", "only places in /workspace can be named");
        }
        Ok(self)
    }
}

impl ClaimedIntent {
    /// `None` if it is longer than an adapter may send.
    #[must_use]
    pub fn new(text: String, at_ns: u64) -> Option<Self> {
        (text.len() <= MAX_CLAIM).then_some(Self { text, at_ns })
    }

    /// For the judge, which is told that it is a claim, and for display once it is
    /// escaped (SEC-14).
    #[must_use]
    pub fn untrusted_text(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent() -> Intent {
        Intent::declare("Fix the login test".into(), 5, 1000, Hints::default()).unwrap()
    }

    fn path(s: &str) -> SandboxPath {
        SandboxPath::try_from(s.to_owned()).unwrap()
    }

    #[test]
    fn ibac10_ibac11_only_checked_intents() {
        let json = serde_json::to_value(intent()).unwrap();
        let parse = |v: &serde_json::Value| Intent::parse(&serde_json::to_vec(v).unwrap());
        assert_eq!(parse(&json).unwrap(), intent());
        for (field, value) in [
            ("v", 2.into()),
            ("text", "".into()),
            ("text", " \n".into()),
            ("text", "a".repeat(MAX_TEXT + 1).into()),
            ("uid", (-1).into()),
            ("extra", 1.into()),
            ("hints", serde_json::json!({"forbid": ["everything"]})),
            ("hints", serde_json::json!({"paths": ["/etc/"]})),
            ("hints", serde_json::json!({"paths": ["/workspace/../etc"]})),
            ("hints", serde_json::json!({"paths": ["src"]})),
            ("hints", serde_json::json!({"hosts": ["http://x"]})),
            ("hints", serde_json::json!({"class": "anything"})),
            ("hints", serde_json::json!({"allow": []})),
            (
                "hints",
                serde_json::json!({"paths": vec!["/workspace/a"; MAX_HINTS + 1]}),
            ),
        ] {
            let mut bad = json.clone();
            bad[field] = value;
            assert!(parse(&bad).is_err(), "{field}: {}", bad[field]);
        }
        let large = vec![b' '; MAX_INTENT_BYTES + 1];
        assert_eq!(Intent::parse(&large), Err(IntentError::TooLarge));
    }

    #[test]
    fn ibac32_paths_in_the_text() {
        let text = "Fix src/a.rs:12:5 and `lib/b/`, see ./README.md. Not /etc/passwd, ../x, \
                    a//b, tests, https://a.example/x or /workspacex/y; also (/workspace/c/d.py).";
        let intent = Intent::declare(text.into(), 0, 0, Hints::default()).unwrap();
        let found: Vec<_> = intent.mentioned().into_iter().collect();
        assert_eq!(found, ["README.md", "c/d.py", "lib/b", "src/a.rs"]);
        let many = Intent::declare("a.b ".repeat(1000), 0, 0, Hints::default()).unwrap();
        assert_eq!(many.mentioned().len(), 1);
    }

    #[test]
    fn ibac12_amendments_make_a_new_intent() {
        let first = intent();
        let place = path("/workspace/docs/");
        let second = first
            .amend(Amendment::AddPath(place.clone()), 9, 1001)
            .unwrap();
        assert_eq!(
            (second.revision, second.declared_at, second.uid),
            (1, 9, 1001)
        );
        assert_eq!(second.hints.paths, std::slice::from_ref(&place));
        assert_eq!(second.text, first.text);
        assert_ne!(first.digest().unwrap(), second.digest().unwrap());
        // Twice is no error, and changes no hint.
        let third = second.amend(Amendment::AddPath(place), 9, 1001).unwrap();
        assert_eq!(third.hints, second.hints);
        assert!(first.amend(Amendment::Task(String::new()), 9, 0).is_err());
        let outside = Amendment::AddPath(path("/etc/"));
        assert!(first.amend(outside, 9, 0).is_err());
    }

    #[test]
    fn ibac13_claims_are_bounded() {
        assert!(ClaimedIntent::new("a".repeat(MAX_CLAIM), 0).is_some());
        assert!(ClaimedIntent::new("a".repeat(MAX_CLAIM + 1), 0).is_none());
    }

    #[test]
    fn ibac30_order_of_classes() {
        use TaskClass::*;
        let all = [Review, Docs, Test, Fix, Refactor, Feature, Deps, General];
        assert!(all.is_sorted());
    }
}
