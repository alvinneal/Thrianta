//! NET-06 of `docs/POLICY_DESIGN.md`: which `.npmrc` of the user's project is no secret.
//!
//! npm reads the one of the project each time it runs. If that always counted as reading a
//! secret, every `npm install` would lead to questions, and most of these files only have
//! settings. So whoever starts the sandbox looks into them before the agent does, and says
//! which ones hold nothing. A pure function; what is not known is a secret.
//!
//! The project can say nothing with this that it could not say by its name: a secret in a
//! file that is called `notes.txt` is not noticed either. See the exception next to INV-3.

use crate::{
    facts::{self, Content, Tree},
    judge::redact::Redactor,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thrianta_common::grant::PROJECT;

pub const MAX_BYTES: usize = 64 * 1024;
/// Of each list. Files that do not fit stay secret.
const MAX_LISTED: usize = 64;
const MAX_NAME: usize = 200;

/// Part of a [`Context`](crate::run::Context). The default is that all are secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Npmrc {
    /// Those that hold nothing. Absolute, as in the sandbox.
    plain: BTreeSet<String>,
    /// Variables of the environment that the others name. Their values are secrets.
    variables: BTreeSet<String>,
}

impl Npmrc {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Of all in a project that was read for a task. Those that could not be read are
    /// secret.
    #[must_use]
    pub fn of(tree: &Tree) -> Self {
        let mut all = Self::default();
        for (path, content) in &tree.files {
            if let Content::Read(raw) = content {
                all.add(path, raw);
            }
        }
        all
    }

    /// One file, by its path below the project. Every other file than a `.npmrc` is left
    /// out.
    pub fn add(&mut self, below: &str, raw: &[u8]) {
        let usual = below.split('/').all(|n| !matches!(n, "" | "." | ".."));
        if facts::name(below) != ".npmrc" || !usual || below.len() > MAX_NAME {
            return;
        }
        let path = format!("{PROJECT}/{below}");
        let found = look(raw);
        if found.as_ref().is_some_and(BTreeSet::is_empty) {
            if self.plain.len() < MAX_LISTED {
                self.plain.insert(path);
            }
            return;
        }
        self.plain.remove(&path);
        for name in found.unwrap_or_default() {
            // Everybody knows these.
            let usual = ["", "HOME", "USER", "PWD", "PATH", "TMPDIR"].contains(&name.as_str());
            if !usual && name.len() <= MAX_NAME && self.variables.len() < MAX_LISTED {
                self.variables.insert(name);
            }
        }
    }

    /// What both say is no secret, and what one of them says is one.
    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        Self {
            plain: self.plain.intersection(&other.plain).cloned().collect(),
            variables: self.variables.union(&other.variables).cloned().collect(),
        }
    }

    pub(crate) fn is_plain(&self, path: &str) -> bool {
        self.plain.contains(path)
    }

    /// Whether a command says one of the variables, in whatever way.
    pub(crate) fn names_one(&self, words: &[String]) -> bool {
        let part = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
        !self.variables.is_empty()
            && words
                .iter()
                .flat_map(|w| w.split(part))
                .any(|w| self.variables.contains(w))
    }
}

/// `None`: it has a credential, or nobody can say. Else the variables that it names, whose
/// values are credentials. A file with some is as secret as they are.
fn look(raw: &[u8]) -> Option<BTreeSet<String>> {
    if raw.len() > MAX_BYTES || raw.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let mut variables = BTreeSet::new();
    let mut credential = false;
    let mut redactor = Redactor::new(false);
    for line in text.lines().map(str::trim) {
        for part in line.split("${").skip(1) {
            let end = part.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            let name = part.get(..end.unwrap_or(part.len())).unwrap_or_default();
            // An empty name is one that is not understood.
            variables.insert(name.to_owned());
        }
        // Also a comment can hold a token that was used once.
        redactor.line(line);
        credential |= redactor.found > 0 || is_credential(line);
    }
    if credential && variables.is_empty() {
        return None;
    }
    Some(variables)
}

/// Settings that are one, or are about one host, where nothing else is of use.
fn is_credential(line: &str) -> bool {
    if line.starts_with("//") {
        return true;
    }
    let key = line.split('=').next().unwrap_or(line).trim();
    let key = key.trim_start_matches(['#', ';', ' ']).to_ascii_lowercase();
    let parts = ["_auth", "_password", "authtoken", "password", "username"];
    parts.iter().any(|p| key.contains(p)) || matches!(key.as_str(), "key" | "cert" | "otp")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(text: &[u8]) -> Npmrc {
        let mut all = Npmrc::default();
        all.add("a/.npmrc", text);
        all
    }

    #[test]
    fn inv3_what_an_npmrc_holds() {
        for text in [
            "",
            "# settings\nsave-exact=true\nregistry=https://registry.npmjs.org/\n",
            "@corp:registry=https://npm.corp.example/\nengine-strict = true",
            "; always\nprefer-offline=true\r\nmaxsockets=5",
        ] {
            let all = of(text.as_bytes());
            assert!(all.is_plain("/workspace/a/.npmrc"), "{text}");
            assert!(!all.is_plain("/workspace/.npmrc"));
            assert!(all.variables.is_empty(), "{text}");
        }
        let token = ["npm_", &"tcanary1".repeat(5)].concat();
        for text in [
            "//registry.npmjs.org/:_authToken=tcanary_x",
            "//npm.corp.example/:always-auth=true",
            "_auth=tcanary_x",
            "_auth = tcanary_x",
            "_password=tcanary_x",
            "@corp:_authToken=tcanary_x",
            "# _authToken=tcanary_x",
            "registry=https://u:tcanary_x@npm.corp.example/",
            "key=tcanary_x",
            token.as_str(),
        ] {
            let all = of(text.as_bytes());
            assert!(all.is_empty(), "{text}");
            assert!(!format!("{all:?}").contains("tcanary"), "{text}");
        }
        for raw in [&b"\xff"[..], b"a\0b", &vec![b' '; MAX_BYTES + 1]] {
            assert!(of(raw).is_empty());
        }
        for (text, name) in [
            ("//registry.npmjs.org/:_authToken=${NPM_TOKEN}", "NPM_TOKEN"),
            ("registry=https://${CORP_HOST?}/", "CORP_HOST"),
        ] {
            let all = of(text.as_bytes());
            assert!(!all.is_plain("/workspace/a/.npmrc"), "{text}");
            assert_eq!(all.variables, [name.to_owned()].into(), "{text}");
        }
        // The file counts, and the variable does not.
        assert!(of(b"cache=${HOME}/x").is_empty());
        for path in [".env", "a/../.npmrc", "/.npmrc", "npmrc", "./.npmrc"] {
            let mut all = Npmrc::default();
            all.add(path, b"");
            assert!(all.is_empty(), "{path}");
        }
    }

    #[test]
    fn inv3_the_stricter_one_counts() {
        let (mut a, mut b) = (of(b""), of(b"_auth=${X_AUTH}"));
        assert!(!a.meet(&b).is_plain("/workspace/a/.npmrc"));
        b.add(".npmrc", b"");
        a.add(".npmrc", b"");
        let both = a.meet(&b);
        assert!(both.is_plain("/workspace/.npmrc") && !both.is_plain("/workspace/a/.npmrc"));
        let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert!(both.names_one(&words("sh -c echo $X_AUTH")));
        assert!(both.names_one(&words("node -p process.env.X_AUTH")));
        assert!(!both.names_one(&words("echo $X_AUTHOR")));
        // Read again and found to have a credential now.
        a.add(".npmrc", b"_auth=x");
        assert!(!a.is_plain("/workspace/.npmrc"));
        let many = (0..MAX_LISTED * 2).fold(Npmrc::default(), |mut all, n| {
            all.add(&format!("{n}/.npmrc"), b"");
            all
        });
        assert_eq!(many.plain.len(), MAX_LISTED);
    }
}
