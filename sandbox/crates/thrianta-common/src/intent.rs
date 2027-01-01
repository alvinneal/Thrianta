//! ADP-01, ADP-02: what the agent's hook says about its tool calls. It comes from
//! inside the sandbox, so all of it is a claim, and the agent can lie.

use crate::{bytes::RawBytes, event::EventClass, redact::mask_argv};
use serde::{Deserialize, Serialize};

/// Where the socket is in a sandbox.
pub const SOCKET: &str = "/run/thrianta/intent.sock";
/// Longer lines are refused.
pub const MAX_LINE: usize = 64 * 1024;
/// The answer once a message is in the log.
pub const RECORDED: &[u8] = b"ok\n";

const MAX_ID: usize = 128;
/// As long as the name of a tool can be in the API of the models.
const MAX_TOOL: usize = 128;
const MAX_SUMMARY: usize = 4 * 1024;
const MAX_TEXT: usize = 8 * 1024;

/// One line of JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    ToolCallStart {
        tool_call_id: String,
        tool: String,
        args_summary: String,
    },
    ToolCallEnd {
        tool_call_id: String,
        status: Status,
    },
    Intent {
        text: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Failed,
    /// It did not run.
    Refused,
}

/// What of a message goes into the log.
#[derive(Debug, PartialEq, Eq)]
pub struct Claim {
    pub class: EventClass,
    pub tool_call_id: Option<String>,
    pub detail: RawBytes,
    /// A secret was taken out of `detail`.
    pub masked: bool,
}

impl Message {
    /// `None` for everything that is not exactly as it has to be.
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        let message: Self = serde_json::from_slice(line).ok()?;
        let fits = match &message {
            Self::ToolCallStart {
                tool_call_id,
                tool,
                args_summary,
            } => {
                name(tool_call_id, MAX_ID)
                    && name(tool, MAX_TOOL)
                    && args_summary.len() <= MAX_SUMMARY
            }
            Self::ToolCallEnd { tool_call_id, .. } => name(tool_call_id, MAX_ID),
            Self::Intent { text } => text.len() <= MAX_TEXT,
        };
        fits.then_some(message)
    }

    /// EVT-05: without secrets.
    #[must_use]
    pub fn claim(self) -> Claim {
        let (class, tool_call_id, detail) = match self {
            Self::ToolCallStart {
                tool_call_id,
                tool,
                args_summary,
            } => (
                EventClass::AgentToolCallStart,
                Some(tool_call_id),
                format!("{tool}: {args_summary}"),
            ),
            Self::ToolCallEnd {
                tool_call_id,
                status,
            } => {
                let what = match status {
                    Status::Ok => "ok",
                    Status::Failed => "failed",
                    Status::Refused => "refused",
                };
                (
                    EventClass::AgentToolCallEnd,
                    Some(tool_call_id),
                    what.into(),
                )
            }
            Self::Intent { text } => (EventClass::AgentIntent, None, text),
        };
        let (mut clean, masked) = mask_argv(&[RawBytes(detail.into_bytes())]);
        Claim {
            class,
            tool_call_id,
            detail: clean.pop().unwrap_or_default(),
            masked,
        }
    }
}

/// Something without spaces and control characters.
fn name(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adp02_only_what_is_expected() {
        let start = |id: &str, tool: &str, args: &str| serde_json::json!({"type": "tool_call_start", "tool_call_id": id, "tool": tool, "args_summary": args});
        let parse = |v: &serde_json::Value| Message::parse(v.to_string().as_bytes());
        let good = start("toolu_1", "Bash", "ls\n\u{1b}[2J");
        let claim = parse(&good).unwrap().claim();
        assert_eq!(claim.class, EventClass::AgentToolCallStart);
        assert_eq!(claim.tool_call_id.as_deref(), Some("toolu_1"));
        assert_eq!(claim.detail.0, b"Bash: ls\n\x1b[2J");
        assert!(parse(&start("a", "b", &"x".repeat(MAX_SUMMARY))).is_some());
        let mut extra = good.clone();
        extra["source"] = "kernel".into();
        for bad in [
            extra,
            start("", "Bash", ""),
            start("a b", "Bash", ""),
            start("a", "Ba\nsh", ""),
            start(&"a".repeat(MAX_ID + 1), "Bash", ""),
            start("a", &"a".repeat(MAX_TOOL + 1), ""),
            start("a", "Bash", &"x".repeat(MAX_SUMMARY + 1)),
            serde_json::json!({"type": "tool_call_end", "tool_call_id": "a", "status": "fine"}),
            serde_json::json!({"type": "intent", "text": "x".repeat(MAX_TEXT + 1)}),
            serde_json::json!({"type": "request_tool_cgroup", "tool_call_id": "a"}),
            serde_json::json!([]),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
        let end = r#"{"type":"tool_call_end","tool_call_id":"a","status":"refused"}"#;
        assert_eq!(
            Message::parse(end.as_bytes()).unwrap().claim().detail.0,
            b"refused"
        );
    }

    #[test]
    fn adp02_evt05_secrets_are_masked() {
        // Built here, so that no scan for secrets takes it for a real one.
        let secret = &["ghp_", "0123456789abcdefghijABCDEFGHIJ012345"].concat();
        let claim = Message::ToolCallStart {
            tool_call_id: "a".into(),
            tool: "Bash".into(),
            args_summary: format!("curl -H 'Authorization: token {secret}' https://x.example"),
        }
        .claim();
        let text = String::from_utf8(claim.detail.0).unwrap();
        assert!(claim.masked && !text.contains(secret), "{text}");
    }
}
