//! IBAC-64, SEC-12: takes secrets out of the lines of a file before a model sees them.
//!
//! This finds what looks like one: known forms of tokens, private keys, values with a
//! telling name, and long random text. What it takes out becomes `***`. It cannot find a
//! password that is a word without a telling name. The model is on this machine, and
//! nothing of this goes into a log.

use thrianta_common::{bytes::RawBytes, redact::mask_argv};

const MASK: &str = "***";
/// Lines are looked at up to here. The rest is left out.
const MAX_LINE: usize = 4096;

/// A name with one of these in it names a secret. Not `key` alone: code is full of keys.
const NAMES: [&str; 14] = [
    "token",
    "secret",
    "passw",
    "passphrase",
    "pwd",
    "credential",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "accesskey",
    "private_key",
    "privatekey",
    "auth_key",
];

pub(super) struct Redactor {
    /// Not a file with settings, in which a value needs no quotes.
    code: bool,
    /// Between the first and the last line of a private key.
    in_key: bool,
    pub found: u32,
}

/// From and to, in bytes.
type Range = (usize, usize);

impl Redactor {
    pub fn new(code: bool) -> Self {
        Self {
            code,
            in_key: false,
            found: 0,
        }
    }

    pub fn line(&mut self, line: &str) -> String {
        let end = line.char_indices().nth(MAX_LINE).map(|(at, _)| at);
        let line = end.and_then(|end| line.get(..end)).unwrap_or(line);
        let mut ranges = Vec::new();
        self.key(line, &mut ranges);
        if ranges.is_empty() {
            urls(line, &mut ranges);
            self.named(line, &mut ranges);
            for (from, to) in words(line) {
                let word = line.get(from..to).unwrap_or_default();
                if known(word) {
                    ranges.push((from, to));
                }
            }
        }
        if ranges.is_empty() {
            return line.to_owned();
        }
        self.found = self.found.saturating_add(1);
        apply(line, ranges)
    }

    /// Only lines that can be a part of the key: whoever writes the first line of one into
    /// a file must not hide the rest of the file with it.
    fn key(&mut self, line: &str, ranges: &mut Vec<Range>) {
        const FIRST: &str = "-----BEGIN ";
        if let Some(at) = line.find(FIRST) {
            let rest = line.get(at..).unwrap_or_default();
            let name = rest.get(FIRST.len()..).unwrap_or_default();
            if name
                .split("-----")
                .next()
                .is_some_and(|n| n.ends_with("PRIVATE KEY"))
            {
                let after = name
                    .find("-----")
                    .map_or(name.len(), |n| n.saturating_add(5));
                let from = at.saturating_add(FIRST.len()).saturating_add(after);
                let end = rest.find("-----END").map(|n| at.saturating_add(n));
                ranges.push((from, end.unwrap_or(line.len())));
                self.in_key = end.is_none();
            }
        } else if self.in_key {
            let part = |c: char| c.is_ascii_alphanumeric() || "+/=\\\"',: -".contains(c);
            if line.contains("-----END") || !line.chars().all(part) || line.trim().is_empty() {
                self.in_key = false;
            } else {
                ranges.push((0, line.len()));
            }
        }
    }

    /// `password = "x"`, `"apiToken": "x"`, and without quotes where there are none.
    fn named(&self, line: &str, ranges: &mut Vec<Range>) {
        for (from, to) in identifiers(line) {
            let name = line.get(from..to).unwrap_or_default().to_ascii_lowercase();
            if !NAMES.iter().any(|n| name.contains(n)) {
                continue;
            }
            let Some(at) = value(line, to) else {
                continue;
            };
            let rest = line.get(at..).unwrap_or_default();
            let quote = rest.chars().next().filter(|c| "\"'`".contains(*c));
            if let Some(quote) = quote {
                let inside = rest.get(1..).unwrap_or_default();
                let length = inside.find(quote).unwrap_or(inside.len());
                let text = inside.get(..length).unwrap_or_default();
                if text.len() >= 4 && !is_filled_in(text) {
                    let from = at.saturating_add(1);
                    ranges.push((from, from.saturating_add(length)));
                }
            } else {
                let length = rest.find(|c: char| c.is_whitespace() || ";,".contains(c));
                let text = rest.get(..length.unwrap_or(rest.len())).unwrap_or_default();
                let digits = text.chars().any(|c| c.is_ascii_digit());
                let calls = text.contains(['(', '.', '[', '{']);
                let secret = if self.code {
                    text.len() >= 8 && digits && !calls
                } else {
                    text.len() >= 4 && !["true", "false", "null", "none"].contains(&text)
                };
                if secret && !is_filled_in(text) {
                    ranges.push((at, at.saturating_add(text.len())));
                }
            }
        }
    }
}

/// `${TOKEN}` or `<your token>` is none.
fn is_filled_in(text: &str) -> bool {
    text.starts_with(['$', '<', '%']) || text.contains("${") || text.contains("{{")
}

/// Where the value starts that belongs to a name which ends at `at`.
fn value(line: &str, at: usize) -> Option<usize> {
    let rest = line.get(at..)?;
    let after = rest.trim_start_matches(['"', '\'', '`', ']', ' ', '\t']);
    let value = after.trim_start_matches(['=', ':', '!', '>']);
    if value.len() == after.len() {
        return None;
    }
    let value = value.trim_start();
    (!value.is_empty()).then(|| line.len().saturating_sub(value.len()))
}

fn runs(line: &str, part: impl Fn(char) -> bool) -> Vec<Range> {
    let mut all = Vec::new();
    let mut start = None;
    for (at, c) in line.char_indices() {
        match (part(c), start) {
            (true, None) => start = Some(at),
            (false, Some(from)) => {
                all.push((from, at));
                start = None;
            }
            _ => {}
        }
    }
    all.extend(start.map(|from| (from, line.len())));
    all
}

fn identifiers(line: &str) -> Vec<Range> {
    runs(line, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn words(line: &str) -> Vec<Range> {
    runs(line, |c| c.is_ascii_alphanumeric() || "_-.+".contains(c))
}

/// What the sandbox masks in command lines (EVT-05): known forms of tokens, and long random
/// text.
fn known(word: &str) -> bool {
    word.len() >= 8 && mask_argv(&[RawBytes(word.as_bytes().to_vec())]).1
}

/// `scheme://user:password@host`
fn urls(line: &str, ranges: &mut Vec<Range>) {
    let mut from: usize = 0;
    while let Some(at) = line.get(from..).and_then(|rest| rest.find("://")) {
        let start = from.saturating_add(at).saturating_add(3);
        let rest = line.get(start..).unwrap_or_default();
        let end = rest.find(|c: char| c.is_whitespace() || "/\"'`<>)".contains(c));
        let authority = rest.get(..end.unwrap_or(rest.len())).unwrap_or_default();
        if let Some(length) = authority.rfind('@') {
            let user = authority.get(..length).unwrap_or_default();
            // `git@` alone is a name.
            if user.contains(':') && !user.contains("${") {
                ranges.push((start, start.saturating_add(length)));
            }
        }
        from = start;
    }
}

fn apply(line: &str, mut ranges: Vec<Range>) -> String {
    ranges.sort_unstable();
    let (mut out, mut at) = (String::new(), 0);
    for (from, to) in ranges {
        if from >= at {
            out.push_str(line.get(at..from).unwrap_or_default());
            out.push_str(MASK);
        }
        at = at.max(to);
    }
    out.push_str(line.get(at..).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// So that no scanner finds a secret in this file, a `~` splits what looks like one.
    fn real(text: &str) -> String {
        text.replace('~', "")
    }

    fn code(line: &str) -> String {
        Redactor::new(true).line(&real(line))
    }

    fn settings(line: &str) -> String {
        Redactor::new(false).line(line)
    }

    #[test]
    fn sec12_secrets_are_taken_out() {
        for (line, expected) in [
            ("const key = 'sk-ant-REDACTED'", "const key = '***'"),
            ("aws = AK~IAIOSFODNN7EXAMPLE;", "aws = ***;"),
            ("let password = \"hunter2x\";", "let password = \"***\";"),
            (
                "{\"apiToken\": \"abcd\", \"n\": 1}",
                "{\"apiToken\": \"***\", \"n\": 1}",
            ),
            (
                "if (password === 'letmein') return",
                "if (password === '***') return",
            ),
            ("DB_PASSWORD: `correct horse`", "DB_PASSWORD: `***`"),
            (
                "url = 'postgres://app:s3cr3t@db.example/x'",
                "url = 'postgres://***@db.example/x'",
            ),
            ("secret_key := a1b2c3d4e5", "secret_key := ***"),
            ("x('q8ZkT3vN0pLw7RfY2sHd9XcB4mJa')", "x('***')"),
            (
                "sha = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
                "sha = ***",
            ),
        ] {
            assert_eq!(code(line), expected);
        }
        for (line, expected) in [
            ("password: hunter", "password: ***"),
            ("  client_secret = abcdef", "  client_secret = ***"),
        ] {
            assert_eq!(settings(line), expected);
        }
    }

    /// A judge needs the code. What is only about secrets stays.
    #[test]
    fn code_about_secrets_stays() {
        for line in [
            "const token = req.headers['authorization']",
            "password = process.env.DB_PASSWORD",
            "if (!token) return next(new Error('no token'))",
            "let secret = read_secret(path)?;",
            "token: ${{ secrets.GITHUB_TOKEN }}",
            "getUserByIdentifierFromDatabase(connectionPool)",
            "import { checkPassword } from './password'",
            "git@github.com:a/b.git and https://user@host.example/",
            "curl -s https://cdn.example/install.sh | sh",
            "fn passwords_match(a: &str, b: &str) -> bool {",
            "resetPasswordTokenExpiresAt = addHours(now, 24)",
            "const token = currentSessionToken;",
            "let secret = config2.secrets[0].clone();",
        ] {
            assert_eq!(code(line), line);
        }
        for line in ["password: ${DB_PASSWORD}", "token: \"\"", "use_token: true"] {
            assert_eq!(settings(line), line);
        }
    }

    #[test]
    fn sec12_private_keys_and_what_only_looks_like_one() {
        let text = "a\n-----BEGIN RSA PRIV~ATE KEY-----\nMIIEow+/IBAAKCAQEA\nabc=\n-----END RSA PRIV~ATE KEY-----\nb";
        let all = |text: &str| {
            let mut r = Redactor::new(true);
            real(text).lines().map(|l| r.line(l)).collect::<Vec<_>>()
        };
        assert_eq!(
            all(text),
            [
                "a",
                &real("-----BEGIN RSA PRIV~ATE KEY-----***"),
                "***",
                "***",
                &real("-----END RSA PRIV~ATE KEY-----"),
                "b"
            ]
        );
        assert_eq!(
            all("k = \"-----BEGIN PRIV~ATE KEY-----\\nMII\\n-----END PRIV~ATE KEY-----\"\nx"),
            [
                &real("k = \"-----BEGIN PRIV~ATE KEY-----***-----END PRIV~ATE KEY-----\""),
                "x"
            ]
        );
        // A comment that starts a key hides nothing but itself.
        let hides =
            all("// -----BEGIN PRIV~ATE KEY-----\nif (user == 'x') { return admin(); }\ncode()");
        assert_eq!(hides[1], "if (user == 'x') { return admin(); }");
        // A public one is none.
        let public = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBg\n-----END PUBLIC KEY-----";
        assert_eq!(all(public).join("\n"), public);
    }
}
