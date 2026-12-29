//! CMT-07: what looks like a secret in a text file. Only a warning: it misses
//! some and is wrong about others.

use std::collections::HashMap;
use thrianta_common::redact::{PREFIXES, names_secret};

/// A shorter value is hardly a random one.
const MIN_TOKEN: usize = 12;
const MIN_VALUE: usize = 16;

/// What is in this line, if anything. Never the secret itself.
pub fn find(line: &[u8]) -> Option<String> {
    private_key(line)
        .or_else(|| token(line))
        .or_else(|| login(line))
        .or_else(|| assignment(line))
}

/// Bits per byte: 0 for `aaaa`, at most 4 for hexadecimal digits.
#[allow(clippy::cast_precision_loss)]
fn entropy(text: &[u8]) -> f64 {
    let mut counts: HashMap<u8, u32> = HashMap::new();
    for b in text {
        let n = counts.entry(*b).or_default();
        *n = n.saturating_add(1);
    }
    let all = text.len() as f64;
    let share = |n: &u32| f64::from(*n) / all;
    counts.values().map(|n| -share(n) * share(n).log2()).sum()
}

fn has_digit(text: &[u8]) -> bool {
    text.iter().any(u8::is_ascii_digit)
}

fn private_key(line: &[u8]) -> Option<String> {
    let has = |what: &[u8]| line.windows(what.len()).any(|w| w == what);
    (has(b"-----BEGIN") && has(b"PRIVATE KEY")).then(|| "a private key".into())
}

fn token(line: &[u8]) -> Option<String> {
    let mut before = b' ';
    for (i, b) in line.iter().enumerate() {
        let inside = before.is_ascii_alphanumeric() || before == b'_';
        before = *b;
        if inside {
            continue;
        }
        let rest = line.get(i..)?;
        for (prefix, least, more) in PREFIXES {
            let Some(rest) = rest.strip_prefix(prefix.as_bytes()) else {
                continue;
            };
            let part = |b: &u8| b.is_ascii_alphanumeric() || more && matches!(b, b'-' | b'_');
            let end = rest.iter().position(|b| !part(b)).unwrap_or(rest.len());
            let body = rest.get(..end)?;
            if body.len() >= least.max(MIN_TOKEN) && has_digit(body) && entropy(body) >= 3.0 {
                return Some(format!("a token ({prefix}…)"));
            }
        }
    }
    None
}

/// `scheme://user:password@host`
fn login(line: &[u8]) -> Option<String> {
    let mut rest = line;
    while let Some(at) = rest.windows(3).position(|w| w == b"://") {
        rest = rest.get(at.checked_add(3)?..)?;
        let end = |b: &u8| b.is_ascii_whitespace() || matches!(b, b'/' | b'"' | b'\'' | b'`');
        let host = rest.split(end).next()?;
        let Some(at) = host.iter().rposition(|b| *b == b'@') else {
            continue;
        };
        let mut login = host.get(..at)?.splitn(2, |b| *b == b':');
        let password = login.nth(1).unwrap_or_default();
        // `${PASSWORD}`, `<password>`, `{password}`
        let place = |b: &u8| matches!(b, b'$' | b'<' | b'{' | b'%' | b'*');
        if password.len() >= 8 && has_digit(password) && !password.iter().any(place) {
            return Some("a password in an address".into());
        }
    }
    None
}

/// `password = "…"`, `"apiKey": "…"`, `TOKEN=…`
fn assignment(line: &[u8]) -> Option<String> {
    for (i, sep) in line.iter().enumerate() {
        if !matches!(sep, b'=' | b':') {
            continue;
        }
        let quote = |b: &u8| matches!(b, b'"' | b'\'' | b'`');
        let name = line.get(..i)?.trim_ascii_end();
        let name = name.strip_suffix(b":").unwrap_or(name).trim_ascii_end();
        let name = match name.split_last() {
            Some((q, name)) if quote(q) => name,
            _ => name,
        };
        let part = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
        let start = name.iter().rposition(|b| !part(b));
        let name = name.get(start.map_or(0, |n| n.saturating_add(1))..)?;
        if name.is_empty() || !names_secret(name) {
            continue;
        }
        let after = line.get(i.checked_add(1)?..)?;
        let text = after.trim_ascii_start();
        let value = match text.split_first() {
            Some((q, rest)) if quote(q) => rest.split(|b| b == q).next()?,
            // As in `.env`. Elsewhere, what has no quotes is code.
            _ if *sep == b'=' && text.len() == after.len() => {
                let value = text.split(u8::is_ascii_whitespace).next()?;
                if value.iter().any(|b| matches!(b, b'.' | b'_')) {
                    continue;
                }
                value
            }
            _ => continue,
        };
        let usual = |b: &u8| part(b) || matches!(b, b'+' | b'/' | b'=' | b'~' | b'!' | b'@' | b'#');
        if value.len() >= MIN_VALUE
            && value.iter().all(usual)
            && has_digit(value)
            && value.iter().any(u8::is_ascii_alphabetic)
            && entropy(value) >= 3.5
        {
            return Some("a random value with the name of a secret".into());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmt07_secrets_are_found() {
        // Put together here, so that no scanner takes this file for one.
        let random = "q7Zp2Xv9Lk4Rt8Wm3Bn6";
        for line in [
            format!("-----BEGIN RSA PRIV{} KEY-----", "ATE"),
            format!("const t = 'gh{}_{random}';", 'p'),
            format!("sk{}ant-api03-{random}", '-'),
            format!("key: AK{}{}", "IA", "Q7ZP2XV9LK4RT8WM"),
            format!("postgres://app:{random}@db/x"),
            format!("DB_PASSWORD={random}"),
            format!("  \"apiKey\": \"{random}\","),
            format!("let secret := '{random}'"),
            format!("client_secret = \"{random}\""),
        ] {
            let found = find(line.as_bytes());
            assert!(found.is_some(), "{line}");
            assert!(!found.unwrap().contains(random), "{line}");
        }
    }

    #[test]
    fn ordinary_code_is_not_a_secret() {
        for line in [
            "",
            "let token = parser.next_token_2(input);",
            "password = os.environ[\"DB_PASSWORD_2\"]",
            "password: \"${DB_PASSWORD_1234567890}\"",
            "API_KEY=your-api-key-here",
            "API_KEY=",
            "key = \"aaaaaaaaaaaaaaaa1\"",
            "for (key in keyboard.layouts2) {",
            "https://user:${PASSWORD1}@example.com",
            "https://example.com:8080/a@b",
            "\"integrity\": \"sha512-q7Zp2Xv9Lk4Rt8Wm3Bn6q7Zp2Xv9Lk4Rt8Wm3Bn6==\"",
            "class sk-learning-rate-scheduler",
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxx1",
            "-----BEGIN PUBLIC KEY-----",
            "=:=:=",
        ] {
            assert_eq!(find(line.as_bytes()), None, "{line}");
        }
    }
}
