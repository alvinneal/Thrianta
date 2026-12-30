//! IBAC-90: events and requests as lines that a person can write and read, for the
//! scenarios and the test vectors of rules.
//!
//! ```text
//! wait 5                               seconds
//! read|write|create|mkdir|delete PATH
//! rename|link PATH NEW_PATH
//! exec PROGRAM ARGUMENT...
//! connect HOST:PORT [BYTES_SENT]
//! refused HOST:PORT
//! honeytoken PATH
//! gap                                  events were lost
//! tool TEXT                            the agent says that it does this
//! ```
//! With `refused` at the end of a line about a file or a program, it was refused.
//! `x51` at the end repeats the line, with `{n}` from 1 to 51. A `?` is a path that
//! is not known.

use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, ProcInfo, Severity, Source,
        Target, Traffic,
    },
    id::{SandboxId, TaskId},
};

const SECOND: u64 = 1_000_000_000;
const MAX_REPEAT: u32 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not understood: {0}")]
pub struct TraceError(pub String);

/// The events of one line. `at_ns` is the time, which `wait` moves on.
pub fn event(line: &str, at_ns: &mut u64) -> Result<Vec<Event>, TraceError> {
    let error = || TraceError(line.to_owned());
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let times = words
        .last()
        .and_then(|w| w.strip_prefix('x')?.parse::<u32>().ok());
    if times.is_some() {
        words.pop();
    }
    let times = times.unwrap_or(1);
    if times > MAX_REPEAT {
        return Err(error());
    }
    if let ["wait", seconds] = words.as_slice() {
        let more: u64 = seconds.parse().map_err(|_| error())?;
        *at_ns = at_ns.saturating_add(more.saturating_mul(SECOND));
        return Ok(Vec::new());
    }
    let one = |n: u32| {
        let words: Vec<String> = words
            .iter()
            .map(|w| w.replace("{n}", &n.to_string()))
            .collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        one(&words, *at_ns).ok_or_else(error)
    };
    (1..=times).map(one).collect()
}

fn one(words: &[&str], at_ns: u64) -> Option<Event> {
    let (words, refused) = match words {
        [rest @ .., "refused"] if !rest.is_empty() => (rest, true),
        _ => (words, false),
    };
    let path = |p: &str| (p != "?").then(|| RawBytes(p.as_bytes().to_vec()));
    let file = |p: &str, other: Option<&str>| Target::File {
        path: path(p),
        other_path: other.and_then(path),
        xattr: None,
        dev: 1,
        ino: 1,
        mode: 0,
    };
    let (class, target, argv) = match words {
        ["read", p] => (EventClass::FileOpenRead, file(p, None), None),
        ["write", p] => (EventClass::FileOpenWrite, file(p, None), None),
        ["create", p] => (EventClass::FileCreate, file(p, None), None),
        ["mkdir", p] => (EventClass::FileMkdir, file(p, None), None),
        ["delete", p] => (EventClass::FileUnlink, file(p, None), None),
        ["rename", p, to] => (EventClass::FileRename, file(p, Some(to)), None),
        ["link", p, to] => (EventClass::FileLink, file(p, Some(to)), None),
        ["honeytoken", p] => (EventClass::HoneytokenAccess, file(p, None), None),
        ["exec", program, ..] => {
            let argv = words
                .get(1..)?
                .iter()
                .map(|w| RawBytes(w.as_bytes().to_vec()));
            (
                EventClass::ProcExec,
                file(program, None),
                Some(argv.collect()),
            )
        }
        ["connect", host] => (EventClass::NetEgress, net(host, None)?, None),
        ["connect", host, sent] => (
            EventClass::NetEgress,
            net(host, Some(sent.parse().ok()?))?,
            None,
        ),
        ["refused", host] => (EventClass::NetEgress, net(host, None)?, None),
        ["gap"] => {
            let detail = RawBytes::default();
            (EventClass::AuditGap, Target::Other { detail }, None)
        }
        ["tool", ..] => {
            let detail = RawBytes(words.get(1..)?.join(" ").into_bytes());
            (
                EventClass::AgentToolCallStart,
                Target::Other { detail },
                None,
            )
        }
        _ => return None,
    };
    let source = match class {
        EventClass::NetEgress => Source::Proxy,
        EventClass::AuditGap => Source::Daemon,
        EventClass::AgentToolCallStart => Source::AgentReported,
        _ => Source::Kernel,
    };
    Some(Event {
        v: EVENT_VERSION,
        seq: 0,
        ts_ns: at_ns,
        ts_mono_ns: at_ns,
        sandbox_id: SandboxId::from_random_bytes([1; 16]),
        task_id: TaskId::from_random_bytes([1; 16]),
        tool_call_id: None,
        attribution: Attribution::Cgroup,
        source,
        class,
        proc: argv.map(|argv: Vec<RawBytes>| ProcInfo {
            pid: 1,
            ppid: 1,
            tgid: 1,
            uid: 1000,
            exe: argv.first().cloned().unwrap_or_default(),
            argv,
            argv_hash: None,
            start_time: 0,
        }),
        target: Some(target),
        decision: if refused || words.first() == Some(&"refused") {
            Decision::Deny
        } else {
            Decision::Allow
        },
        rule_id: None,
        severity: Severity::Info,
        flags: Flags::default(),
    })
}

fn net(address: &str, sent: Option<u64>) -> Option<Target> {
    let (host, port) = address.rsplit_once(':')?;
    Some(Target::Net {
        host: Some(RawBytes(host.as_bytes().to_vec())),
        port: port.parse().ok()?,
        ip: None,
        ended: sent.map(|bytes_up| Traffic {
            bytes_up,
            bytes_down: 0,
            duration_ms: 1,
        }),
    })
}
