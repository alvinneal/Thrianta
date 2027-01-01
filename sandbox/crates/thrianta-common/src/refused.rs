//! What an agent and its user are told about a connection that was refused (PRX-07).

use crate::escape::{escape, escape_str};
use crate::id::SandboxId;
use serde::{Deserialize, Serialize};

/// Of a reason, in characters as they are shown.
const MAX_REASON: usize = 200;

/// Who decides after what the agent did, and not by the grant alone.
pub const ENGINE: &str = "engine";
pub const UNLISTED: &str = "net.unlisted";
/// It was no request that the proxy takes.
pub const REQUEST: &str = "proxy.request";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refused {
    /// Of its record in the audit log.
    pub number: u64,
    pub target: String,
    pub rule: String,
    pub reason: String,
}

/// What the daemon still knows about one, for `policy explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Explained {
    /// With the whole reason.
    pub refused: Refused,
    pub sandbox_id: SandboxId,
    pub ts_ns: u64,
    /// Why it was a question, if it was one.
    pub asked: String,
}

impl Refused {
    /// One line, for a terminal and for the agent (SEC-14).
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "blocked by Thrianta: {} ({}): {}. Run: thrianta-sandbox policy explain {}",
            escape_str(&self.target),
            escape_str(&self.rule),
            escape(self.reason.as_bytes(), MAX_REASON),
            self.number
        )
    }
}

/// For rules of the grant, and those that no grant can change.
#[must_use]
pub fn reason(rule: &str) -> &'static str {
    match rule {
        "net.metadata" => "it gives out credentials of this machine, and no grant can allow it",
        "net.ports" => {
            "the grant does not name it, and the user can only be asked about ports 80 and 443"
        }
        "net.allow_hosts" => "the grant does not name it",
        "net.allow_private" => "it leads to a private or local address",
        UNLISTED => "the grant does not name it, and there was no yes",
        ENGINE => "after what happened before, it takes a yes, and there was none",
        REQUEST => "it was no request that the proxy understands",
        _ => "the rules do not allow it",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prx07_one_line_whatever_it_is_about() {
        let all = Refused {
            number: 7,
            target: "a.example:443".into(),
            rule: "net.allow_hosts".into(),
            reason: reason("net.allow_hosts").into(),
        };
        assert_eq!(
            all.line(),
            "blocked by Thrianta: a.example:443 (net.allow_hosts): the grant does not name it. \
             Run: thrianta-sandbox policy explain 7"
        );
        let bad = Refused {
            target: "a\r\nX: y\u{1b}[2K".into(),
            reason: "\u{202e}\n".repeat(500),
            ..all
        };
        let line = bad.line();
        assert!(!line.chars().any(char::is_control) && !line.contains('\u{202e}'));
        assert!(line.len() < 500 && line.ends_with("explain 7"), "{line}");
    }
}
