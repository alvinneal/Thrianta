//! Event envelope (spec §6). Field names are stable from Phase 1 (EVT-04).

use crate::{
    bytes::RawBytes,
    id::{SandboxId, TaskId},
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::net::IpAddr;

pub const EVENT_VERSION: u16 = 1;

/// EVT-03: unknown versions are rejected, not guessed at.
fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        EVENT_VERSION => Ok(EVENT_VERSION),
        v => Err(D::Error::custom(format_args!(
            "unsupported event version {v}"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    #[serde(deserialize_with = "version")]
    pub v: u16,
    /// Assigned by the daemon.
    pub seq: u64,
    /// `CLOCK_REALTIME` in the daemon.
    pub ts_ns: u64,
    /// Kernel timestamp.
    pub ts_mono_ns: u64,
    pub sandbox_id: SandboxId,
    pub task_id: TaskId,
    pub tool_call_id: Option<String>,
    pub attribution: Attribution,
    pub source: Source,
    pub class: EventClass,
    pub proc: Option<ProcInfo>,
    pub target: Option<Target>,
    pub decision: Decision,
    /// The grant rule or Cedar policy that decided.
    pub rule_id: Option<String>,
    pub severity: Severity,
    pub flags: Flags,
    /// Only with the classes `ibac.*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ibac: Option<IbacRecord>,
}

/// What the IBAC engine wants to keep, to make a decision again later (IBAC-80). Only it
/// knows what is in there. Never larger than what fits into a line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IbacRecord(serde_json::Value);

impl IbacRecord {
    /// In bytes, as JSON. A grant and an intent have 64 KiB each at most, and twice that
    /// when they are escaped.
    pub const MAX: usize = 320 * 1024;

    /// `None` if it is too large. The keys are sorted: the order that `Value` gives them
    /// depends on how `serde_json` was built, and the log has to have one form (AUD-02).
    #[must_use]
    pub fn new(record: serde_json::Value) -> Option<Self> {
        let record = sorted(record);
        let size = serde_json::to_vec(&record).ok()?.len();
        (size <= Self::MAX).then_some(Self(record))
    }

    #[must_use]
    pub fn get(&self) -> &serde_json::Value {
        &self.0
    }
}

/// `Value` is never deeper than 128 when it was read, which is the limit of `serde_json`.
fn sorted(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let by_key: std::collections::BTreeMap<_, _> = map.into_iter().collect();
            Value::Object(by_key.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(all) => Value::Array(all.into_iter().map(sorted).collect()),
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    Cgroup,
    Lineage,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Kernel,
    Proxy,
    Daemon,
    /// A claim made from inside the sandbox. Untrusted (ADP-05).
    AgentReported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Ask,
    AskApproved,
    AskDenied,
    Observed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

/// Bit set. Unknown bits are rejected, like any other unknown field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(transparent)]
pub struct Flags(u32);

impl Flags {
    pub const TRUNCATED_PATH: Self = Self(1);
    pub const TRUNCATED_ARGV: Self = Self(1 << 1);
    pub const HONEYTOKEN: Self = Self(1 << 2);
    pub const PROTECTED: Self = Self(1 << 3);
    pub const DEDUPED: Self = Self(1 << 4);
    /// Checked before an exec; not proof that the program ran.
    pub const EXEC_CHECK: Self = Self(1 << 5);
    /// Secrets in `argv` were replaced by `***` (EVT-05).
    pub const MASKED_ARGV: Self = Self(1 << 6);
    const ALL: u32 = 0b111_1111;

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

impl<'de> Deserialize<'de> for Flags {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_bits(u32::deserialize(d)?).ok_or_else(|| D::Error::custom("unknown event flag"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub tgid: u32,
    /// As seen inside the sandbox.
    pub uid: u32,
    /// Empty when unknown: the process has not executed anything since it was
    /// put into the sandbox, or the event that said so was lost.
    pub exe: RawBytes,
    /// Only in events about a completed exec. Find it for other events by
    /// `tgid` and `start_time`.
    pub argv: Vec<RawBytes>,
    /// HMAC-SHA256 of the arguments before masking, as hex. The key is in
    /// `/var/lib/thrianta/keys`, for root only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_hash: Option<String>,
    pub start_time: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// `path` is `None` when the kernel could not build it (BPF-17).
    File {
        path: Option<RawBytes>,
        /// Rename: the new path. Link: the existing file. Symlink: its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        other_path: Option<RawBytes>,
        /// Setattr: the extended attribute that was set or removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xattr: Option<RawBytes>,
        dev: u64,
        ino: u64,
        mode: u32,
    },
    Net {
        host: Option<RawBytes>,
        port: u16,
        ip: Option<IpAddr>,
        /// PRX-06: set in a second event, when the connection has ended.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ended: Option<Traffic>,
    },
    Other {
        detail: RawBytes,
    },
}

/// What went through a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traffic {
    /// From the sandbox.
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

macro_rules! classes {
    ($($variant:ident = $name:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum EventClass { $(#[serde(rename = $name)] $variant),+ }
        impl EventClass {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }
        }
    };
}

classes! {
    FileOpenRead = "file.open_read", FileOpenWrite = "file.open_write", FileCreate = "file.create",
    FileMkdir = "file.mkdir", FileLink = "file.link", FileSymlink = "file.symlink",
    FileUnlink = "file.unlink", FileRmdir = "file.rmdir", FileRename = "file.rename",
    FileSetattr = "file.setattr", ProcExec = "proc.exec", ProcExit = "proc.exit",
    ProcPtrace = "proc.ptrace", MemWx = "mem.wx", MemMapExec = "mem.map_exec", NetConnect = "net.connect",
    NetEgress = "net.egress", SysMount = "sys.mount", SysBpf = "sys.bpf",
    SysModule = "sys.module", SandboxCreated = "sandbox.created", SandboxFrozen = "sandbox.frozen",
    SandboxThawed = "sandbox.thawed", SandboxKilled = "sandbox.killed", AskRaised = "ask.raised",
    AskResolved = "ask.resolved", PolicyChanged = "policy.changed", CommitApproved = "commit.approved",
    CommitApplied = "commit.applied",
    CommitRejected = "commit.rejected", CommitDiscarded = "commit.discarded",
    HoneytokenAccess = "honeytoken.access", AuditGap = "audit.gap", AuditCheckpoint = "audit.checkpoint",
    AgentToolCallStart = "agent.tool_call_start", AgentToolCallEnd = "agent.tool_call_end",
    AgentIntent = "agent.intent", IbacContext = "ibac.context", IbacDecision = "ibac.decision",
    IbacResolution = "ibac.resolution", IbacAlarm = "ibac.alarm",
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Event {
        Event {
            v: EVENT_VERSION,
            seq: 1,
            ts_ns: 2,
            ts_mono_ns: 3,
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            task_id: TaskId::from_random_bytes([2; 16]),
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Kernel,
            class: EventClass::FileOpenWrite,
            proc: None,
            target: Some(Target::File {
                path: None,
                other_path: None,
                xattr: None,
                dev: 1,
                ino: 2,
                mode: 0,
            }),
            decision: Decision::Deny,
            rule_id: None,
            severity: Severity::Info,
            flags: Flags::TRUNCATED_PATH.with(Flags::PROTECTED),
            ibac: None,
        }
    }

    /// AUD-02: one form, whatever order the keys came in, and also after it was read.
    #[test]
    fn ibac80_records_have_one_form_and_a_limit() {
        let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        let mut event = sample();
        assert!(!serde_json::to_string(&event).unwrap().contains("ibac"));
        event.ibac = IbacRecord::new(parse(r#"{"b":[{"z":1,"a":2}],"a":{"y":null,"x":"\n"}}"#));
        let text = serde_json::to_string(&event).unwrap();
        assert!(text.ends_with(r#""ibac":{"a":{"x":"\n","y":null},"b":[{"a":2,"z":1}]}}"#));
        let read: Event = serde_json::from_str(&text).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), text);
        let text = |n: usize| IbacRecord::new("a".repeat(n).into());
        assert!(text(IbacRecord::MAX - 2).is_some() && text(IbacRecord::MAX - 1).is_none());
    }

    #[test]
    fn evt03_round_trip_and_unknowns_rejected() {
        let json = serde_json::to_value(sample()).unwrap();
        assert_eq!(
            serde_json::from_value::<Event>(json.clone()).unwrap(),
            sample()
        );
        for (key, val) in [
            ("v", 2.into()),
            ("flags", 128.into()),
            ("class", "file.new".into()),
            ("extra", 1.into()),
        ] {
            let mut bad = json.clone();
            bad[key] = val;
            assert!(serde_json::from_value::<Event>(bad).is_err(), "{key}");
        }
    }

    #[test]
    fn evt04_class_names_match_serialization() {
        assert_eq!(EventClass::ALL.len(), 41);
        for c in EventClass::ALL {
            assert_eq!(serde_json::to_value(c).unwrap(), c.name());
        }
    }
}
