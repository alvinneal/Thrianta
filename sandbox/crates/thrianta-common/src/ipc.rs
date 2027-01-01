//! Control-socket protocol (spec §8): framing and message types. The socket,
//! peer checks and per-connection limits (IPC-04) belong to the daemon.

use crate::{
    bytes::RawBytes,
    event::{Event, EventClass},
    grant::SandboxPath,
    id::{AskId, SandboxId},
    request::{SlowPathRequest, Verdict},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::io::{self, Read, Write};

/// IPC-01.
pub const MAX_BODY: usize = 1024 * 1024;
pub const IPC_VERSION: u64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("message is larger than {MAX_BODY} bytes")]
    TooLarge,
    #[error("connection closed inside a message")]
    Truncated,
    #[error("malformed message")]
    Malformed,
    #[error("unsupported protocol version")]
    Version,
}

/// Reads one frame. `Ok(None)` is a clean end of stream between frames.
/// After any error the caller must close the connection.
pub fn read_frame(r: &mut impl Read) -> Result<Option<Vec<u8>>, IpcError> {
    let mut header = [0u8; 4];
    let mut first = [0u8; 1];
    if r.read(&mut first)? == 0 {
        return Ok(None);
    }
    let [a, rest @ ..] = &mut header;
    let [b] = first;
    *a = b;
    r.read_exact(rest).map_err(eof)?;
    let len = u32::from_be_bytes(header);
    if usize::try_from(len).map_or(true, |n| n > MAX_BODY) {
        return Err(IpcError::TooLarge);
    }
    // Grows with what arrives, not with what the header claims.
    let mut body = Vec::new();
    r.take(u64::from(len)).read_to_end(&mut body)?;
    if u32::try_from(body.len()) != Ok(len) {
        return Err(IpcError::Truncated);
    }
    Ok(Some(body))
}

fn eof(e: io::Error) -> IpcError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        IpcError::Truncated
    } else {
        e.into()
    }
}

pub fn write_frame(w: &mut impl Write, body: &[u8]) -> Result<(), IpcError> {
    let len = u32::try_from(body.len()).map_err(|_| IpcError::TooLarge)?;
    if body.len() > MAX_BODY {
        return Err(IpcError::TooLarge);
    }
    w.write_all(&len.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// IPC-03. Every variant has braces, also when empty: serde silently ignores
/// unknown fields on unit variants of a tagged enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Request {
    /// The grant is sent as text and parsed by the daemon itself (DMN-09).
    CreateSandbox {
        grant: String,
        /// `false` for `run --no-isolate`: the kernel then blocks nothing.
        isolated: bool,
        /// IR-11: what the user wants done, as JSON (`Declared` in `thrianta-engine`).
        /// Without it, less is known, so more is asked about.
        task: Option<String>,
    },
    /// Comes with the listener of LCH-15, on the connection that created the
    /// sandbox. The answer means that its proxy is running (DMN-17).
    SetListener {
        sandbox_id: SandboxId,
    },
    /// Comes with the listener of the intent socket (ADP-01), on the same
    /// connection.
    SetIntent {
        sandbox_id: SandboxId,
    },
    /// Comes with a descriptor of a program that `exec.allow` names, as it was
    /// found in the sandbox, on the same connection. Before `SetProject`.
    SetProgram {
        sandbox_id: SandboxId,
        /// It is in `exec.jit` as well (BPF-24).
        jit: bool,
    },
    /// Comes with a descriptor of the project's file system in the sandbox, on
    /// the same connection. The answer means that the rules of the grant are in
    /// force. Until then, the kernel starts no program in the sandbox.
    SetProject {
        sandbox_id: SandboxId,
    },
    ListSandboxes {},
    KillSandbox {
        sandbox_id: SandboxId,
    },
    /// DMN-18, from the launcher, about twice a second.
    ReportUsage {
        sandbox_id: SandboxId,
        /// `None`: it cannot tell just now, and it could be too much.
        usage: Option<Usage>,
    },
    /// Lets a paused sandbox go on, if there is no reason left to pause it.
    ResumeSandbox {
        sandbox_id: SandboxId,
        /// A new limit.
        upper_mb: Option<u32>,
    },
    /// The questions that are open, the oldest first.
    ListAsks {},
    /// DMN-14: the only way to answer one.
    ResolveAsk {
        ask_id: AskId,
        approve: bool,
        scope: Scope,
    },
    TightenPolicy {
        sandbox_id: SandboxId,
        change: Tighten,
    },
    /// CMT-07: what the grant of a sandbox that has ended says about its changes. Each is
    /// [`SlowPathRequest::Commit`], and one is [`SlowPathRequest::Whole`]. At most
    /// [`MAX_REVIEW`].
    ReviewCommit {
        sandbox_id: SandboxId,
        changes: Vec<SlowPathRequest>,
    },
    /// CMT-11: what became of the changes. For the audit log.
    CommitDone {
        sandbox_id: SandboxId,
        outcome: Outcome,
        /// Of all changes, by the bytes and names that were shown. `None` if they could not
        /// be read as a whole.
        hash: Option<[u8; 32]>,
    },
    Subscribe {
        sandbox_id: SandboxId,
        classes: Vec<EventClass>,
    },
    /// AUD-05: whether anybody changed the audit log. For somebody outside of the machine, who
    /// remembers a record of an earlier answer.
    VerifyLog {
        seen: Option<u64>,
    },
    Health {},
}

/// Changes in one message.
pub const MAX_REVIEW: usize = 500;

/// The end of a commit, or of a discard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    /// The user said yes, and nothing is applied yet. `Applied` or `Failed` follows, perhaps
    /// much later: from the next command, if this one was killed.
    Approved {
        changed: u32,
        /// Those that needed an answer.
        approved: u32,
    },
    Applied {
        changed: u32,
        /// Those that needed an answer, and got a yes.
        approved: u32,
        /// Nothing is left to apply.
        all: bool,
    },
    /// By the grant, or because something in it cannot be applied.
    Refused,
    /// The project was changed meanwhile (CMT-08).
    Conflict,
    /// The user said no.
    Declined,
    Failed {
        /// The project is not as it was before.
        partly: bool,
    },
    Discarded,
    /// The agent changed nothing.
    Unchanged,
}

/// What the grant says about one change, and whoever else decides (POL-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reviewed {
    pub verdict: Verdict,
    pub rules: Vec<String>,
    /// For the user. Can be empty, and can quote the agent: whoever shows it escapes it.
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Noted::is_empty")]
    pub noted: Noted,
}

/// IR-10: what the user should know about a commit besides the reasons for a question.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Noted {
    /// Of rules that only want to have something said.
    pub notes: Vec<String>,
    /// The changes outside of the task's scope, each with its rule, in lines. Empty if there
    /// are none.
    pub outside: String,
    /// A person has to see it before anything is applied, whatever the verdict is.
    pub look: bool,
}

impl Noted {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Until it was used, and for ten seconds after that.
    Once,
    Task,
}

/// An open question (DMN-13). What the agent wants was refused or is held up, and its
/// sandbox is paused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub ask_id: AskId,
    pub sandbox_id: SandboxId,
    pub agent: String,
    /// What the agent tried. Two for whatever has two names: each end of a move, or the
    /// new name and the file of a link.
    pub requests: Vec<SlowPathRequest>,
    /// The program that tried. Unknown for the network.
    pub program: Option<RawBytes>,
    /// Why this is asked.
    pub rules: Vec<String>,
    /// For the user. Can be empty, and can quote the agent: whoever shows it escapes it.
    pub explanation: String,
    /// After that, it is a no.
    pub seconds_left: u32,
    /// IR-15: a yes is for this one time. The daemon takes none for the task.
    pub once: bool,
}

/// The disk space that a sandbox takes, and what is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Bytes that the agent's changes take.
    pub used: u64,
    /// Bytes of the file system they are on.
    pub space: Room,
    /// How many files it has room for. Nothing on btrfs, which has no limit.
    pub files: Room,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Room {
    pub total: u64,
    /// For normal users.
    pub free: u64,
}

impl Room {
    /// Less than 5 %.
    fn low(self) -> bool {
        self.free.saturating_mul(20) < self.total
    }
}

/// Why a sandbox is paused (DMN-13, DMN-15, DMN-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Paused {
    /// It takes more than `upper_mb`.
    Limit,
    /// The disk is almost full, whoever filled it.
    Space,
    /// The launcher does not report.
    Silent,
    /// A question is open.
    Ask,
    /// It had more questions than anybody can answer with care.
    Flood,
    /// The engine found a reason in what happened, and not in a question (IR-11).
    Alarm,
    /// The daemon was restarted meanwhile. What was asked is refused now, and nobody has
    /// seen that yet.
    Restarted,
}

impl std::fmt::Display for Paused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Limit => "its changes take more disk space than upper_mb allows",
            Self::Space => "less than 5 % of the disk is free",
            Self::Silent => "nobody measures how much disk space it takes",
            Self::Ask => "the agent wants something that needs your answer",
            Self::Flood => "it caused more than 10 questions within a minute; all were refused",
            Self::Alarm => {
                "what it did looks like an attack; `thrianta-sandbox events` has the reason"
            }
            Self::Restarted => {
                "the daemon was restarted while it was paused; what was asked then is refused"
            }
        })
    }
}

impl Usage {
    /// Why this is too much. A disk of unknown size counts as full.
    #[must_use]
    pub fn problem(&self, upper_mb: u32) -> Option<Paused> {
        if self.used > u64::from(upper_mb).saturating_mul(1 << 20) {
            Some(Paused::Limit)
        } else if self.space.total == 0 || self.space.low() || self.files.low() {
            Some(Paused::Space)
        } else {
            None
        }
    }
}

/// POL-09: there is no variant that allows anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tighten {
    AddDeny(SandboxPath),
    AddAsk(SandboxPath),
}

/// What the daemon sends back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Response {
    /// The process is in `cgroup` (as in `/proc/<pid>/cgroup`) and may go on.
    Created {
        sandbox_id: SandboxId,
        cgroup: String,
    },
    Sandboxes {
        sandboxes: Vec<SandboxInfo>,
    },
    Asks {
        asks: Vec<Ask>,
    },
    Done {},
    /// To `ReviewCommit`: one for each change, in the same order.
    Reviewed {
        changes: Vec<Reviewed>,
    },
    /// The rules are in force. The number goes up with every change (POL-10).
    Tightened {
        generation: u32,
    },
    /// To `ReportUsage` and `ResumeSandbox`: how it is now.
    Disk {
        upper_mb: u32,
        paused: Option<Paused>,
    },
    /// Sent repeatedly after `Subscribe`.
    Event {
        event: Box<Event>,
    },
    /// To `VerifyLog`. Nothing of what the log says.
    Log {
        /// So many records are as they were written, from the first one on.
        good: u64,
        /// The hash of the last of them.
        hash: String,
        /// What is wrong after them, or that the log was changed earlier and is a new one (AUD-07).
        broken: Option<String>,
        /// The key that signs, and the last record that it vouches for.
        key: String,
        signed: u64,
        /// The hash of the record that was asked about.
        seen: Option<String>,
    },
    Healthy {
        version: String,
        /// AUD-07: what everybody who uses this machine should know now.
        warning: Option<String>,
    },
    Error {
        error: PeerError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxInfo {
    pub sandbox_id: SandboxId,
    pub uid: u32,
    pub agent: String,
    /// Seconds since 1970.
    pub created: u64,
    pub events: u64,
    /// Events lost because the kernel buffer was full.
    pub dropped: u64,
    pub paused: Option<Paused>,
}

/// IPC-05: all a peer ever learns about a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerError {
    #[serde(rename = "invalid request")]
    InvalidRequest,
    #[serde(rename = "not found")]
    NotFound,
    #[serde(rename = "denied")]
    Denied,
}

/// IPC-02: decodes `{"v":1,"id":…,"type":…}` into the id and the message.
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<(u64, T), IpcError> {
    let mut map: Map<String, Value> =
        serde_json::from_slice(body).map_err(|_| IpcError::Malformed)?;
    match map.remove("v").as_ref().and_then(Value::as_u64) {
        Some(IPC_VERSION) => {}
        Some(_) => return Err(IpcError::Version),
        None => return Err(IpcError::Malformed),
    }
    let id = map
        .remove("id")
        .as_ref()
        .and_then(Value::as_u64)
        .ok_or(IpcError::Malformed)?;
    let msg = serde_json::from_value(Value::Object(map)).map_err(|_| IpcError::Malformed)?;
    Ok((id, msg))
}

pub fn encode<T: Serialize>(id: u64, msg: &T) -> Result<Vec<u8>, IpcError> {
    let Ok(Value::Object(mut map)) = serde_json::to_value(msg) else {
        return Err(IpcError::Malformed);
    };
    map.insert("v".into(), IPC_VERSION.into());
    map.insert("id".into(), id.into());
    let body = serde_json::to_vec(&map).map_err(|_| IpcError::Malformed)?;
    if body.len() > MAX_BODY {
        Err(IpcError::TooLarge)
    } else {
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc01_frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{}").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r).unwrap().unwrap(), b"{}");
        assert_eq!(read_frame(&mut r).unwrap().unwrap(), b"");
        assert!(read_frame(&mut r).unwrap().is_none());

        let over = u32::try_from(MAX_BODY + 1).unwrap().to_be_bytes();
        assert!(matches!(
            read_frame(&mut &over[..]),
            Err(IpcError::TooLarge)
        ));
        assert!(matches!(
            read_frame(&mut &[0u8, 0][..]),
            Err(IpcError::Truncated)
        ));
        assert!(matches!(
            read_frame(&mut &[0u8, 0, 0, 9, b'x'][..]),
            Err(IpcError::Truncated)
        ));
        assert!(matches!(
            write_frame(&mut Vec::new(), &vec![0; MAX_BODY + 1]),
            Err(IpcError::TooLarge)
        ));
    }

    #[test]
    fn ipc02_round_trip() {
        let id = SandboxId::from_random_bytes([7; 16]);
        let path = SandboxPath::try_from("/workspace/a/".to_owned()).unwrap();
        for m in [
            Request::Health {},
            Request::VerifyLog { seen: Some(7) },
            Request::CreateSandbox {
                grant: "version = 1".into(),
                isolated: true,
                task: Some("{}".into()),
            },
            Request::TightenPolicy {
                sandbox_id: id,
                change: Tighten::AddDeny(path),
            },
            Request::Subscribe {
                sandbox_id: id,
                classes: vec![EventClass::ProcExec],
            },
        ] {
            assert_eq!(decode::<Request>(&encode(9, &m).unwrap()).unwrap(), (9, m));
        }
    }

    #[test]
    fn dmn18_when_it_is_too_much() {
        const MB: u64 = 1 << 20;
        let all = |total, free| Room { total, free };
        let usage = |used, space, files| Usage { used, space, files };
        let (ok, none) = (all(100, 5), all(0, 0));
        for (u, want) in [
            (usage(10 * MB, ok, none), None),
            (usage(10 * MB + 1, ok, none), Some(Paused::Limit)),
            (usage(u64::MAX, all(100, 4), none), Some(Paused::Limit)),
            (usage(0, all(100, 4), none), Some(Paused::Space)),
            (usage(0, ok, all(100, 4)), Some(Paused::Space)),
            (usage(0, none, none), Some(Paused::Space)),
            (usage(0, all(u64::MAX, u64::MAX / 2), none), None),
        ] {
            assert_eq!(u.problem(10), want, "{u:?}");
        }
        assert_eq!(
            usage(u64::MAX, ok, none).problem(u32::MAX),
            Some(Paused::Limit)
        );
    }

    #[test]
    fn ipc02_unknown_input_rejected() {
        for bad in [
            &br#"{"v":1,"id":1,"type":"Health","x":1}"#[..],
            br#"{"v":1,"id":1,"type":"ListAsks","x":1}"#,
            br#"{"v":1,"id":1,"type":"AllowPolicy"}"#,
            br#"{"v":1,"id":-1,"type":"Health"}"#,
            br#"{"v":1,"type":"Health"}"#,
            br#"{"id":1,"type":"Health"}"#,
            br#"[1]"#,
            b"\xff",
            br#"{"v":1,"id":1,"type":"TightenPolicy","sandbox_id":"00000000000000000000000000000000","change":{"add_allow":"/a"}}"#,
        ] {
            assert!(matches!(decode::<Request>(bad), Err(IpcError::Malformed)), "{}", String::from_utf8_lossy(bad));
        }
        assert!(matches!(
            decode::<Request>(br#"{"v":2,"id":1,"type":"Health"}"#),
            Err(IpcError::Version)
        ));
        assert!(decode::<Request>("[".repeat(100_000).as_bytes()).is_err());
    }
}
