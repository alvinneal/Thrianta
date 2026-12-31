//! IBAC-90: events and requests as lines that a person can write and read, for the
//! scenarios and the test vectors of rules.
//!
//! ```text
//! wait 5                               seconds
//! read|write|create|mkdir|delete PATH
//! rename|link PATH NEW_PATH
//! exec PROGRAM ARGUMENT...
//! exec ["PROGRAM", "ARGUMENT", ...]    with spaces in them
//! connect HOST:PORT [BYTES_SENT]
//! refused HOST:PORT
//! honeytoken PATH
//! gap                                  events were lost
//! tool TEXT                            the agent says that it does this
//! ```
//! With `refused` at the end of a line about a file or a program, it was refused.
//! `x51` at the end repeats the line, with `{n}` from 1 to 51. A `?` is a path that
//! is not known.
//!
//! And requests:
//!
//! ```text
//! ask read|write|create|delete|rename|chmod PATH
//! ask exec PATH
//! egress HOST:PORT [private|unknown]   of a public address, or of one nobody looked up
//! commit PATH [OPTION...]              with a slash at the end, a directory
//! remove PATH                          a commit deletes it
//! whole CHANGED DELETED [SIGN=FILE...] the commit as a whole, and what is new in the files
//! ```
//! Options of `commit`: `new`; `+x`, it becomes a program; `runs`, it was one already;
//! `NAME@VERSION`, a new dependency; `from=HOST:PORT` and `without=HOST:PORT`, where
//! packages come from; `unread`, what changed is not known.
//! A `SIGN` is one of [`Sign`], or `host` for an address that was not named before.

use crate::{
    content::{Content, Sign},
    deps::{self, Changed, Package, Packages},
    digest::Digest,
    judge::diff::Facts,
    request::{Address, ChangeKind, FileAction, Request},
};
use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, ProcInfo, Severity, Source,
        Target, Traffic,
    },
    grant::{HostRule, PROJECT},
    id::{SandboxId, TaskId},
};

const SECOND: u64 = 1_000_000_000;
const MAX_REPEAT: u32 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not understood: {0}")]
pub struct TraceError(pub String);

/// The request of one line.
pub fn request(line: &str) -> Result<Request, TraceError> {
    let words: Vec<&str> = line.split_whitespace().collect();
    asked(&words).ok_or_else(|| TraceError(line.to_owned()))
}

fn asked(words: &[&str]) -> Option<Request> {
    let raw = |p: &str| RawBytes(p.as_bytes().to_vec());
    Some(match words {
        ["ask", "exec", path] => Request::Exec { path: raw(path) },
        ["ask", action, path] => Request::File {
            action: match *action {
                "read" => FileAction::Read,
                "write" => FileAction::Write,
                "create" => FileAction::Create,
                "delete" => FileAction::Delete,
                "rename" => FileAction::Rename,
                "chmod" => FileAction::Chmod,
                _ => return None,
            },
            path: raw(path),
            directory: false,
            setid: false,
        },
        ["egress", host, rest @ ..] => Request::Egress {
            target: HostRule::try_from((*host).to_owned()).ok()?,
            address: match rest {
                [] => Address::Public,
                ["private"] => Address::Private,
                ["unknown"] => Address::Unknown,
                _ => return None,
            },
        },
        ["commit", path, options @ ..] => commit(path, options)?,
        ["remove", path] => Request::Commit {
            runs: thrianta_common::request::Runs::ByPath,
            path: raw(path),
            kind: ChangeKind::Deleted,
            size: 0,
            mode: 0,
            before: Some(0o644),
            packages: known(path, Changed::default()),
        },
        ["whole", changed, deleted, found @ ..] => Request::Whole {
            changed: changed.parse().ok()?,
            deleted: deleted.parse().ok()?,
            diff: if found.is_empty() {
                None
            } else {
                Some(contents(found)?)
            },
        },
        _ => return None,
    })
}

fn contents(found: &[&str]) -> Option<Facts> {
    let mut content = Content::default();
    for word in found {
        let (sign, file) = word.split_once('=')?;
        if sign == "host" {
            content.hosts.insert(file.to_owned());
            continue;
        }
        let sign: Sign = serde_json::from_value(sign.into()).ok()?;
        let files = content.signs.entry(sign).or_default();
        files.push(file.to_owned());
    }
    Some(Facts {
        shown: 1,
        incomplete: 0,
        added: 1,
        removed: 0,
        redacted: 0,
        content,
        text: Digest::of("diff", b""),
    })
}

fn known(path: &str, changed: Changed) -> Packages {
    let below = path.strip_prefix(PROJECT).and_then(|p| p.strip_prefix('/'));
    if below.is_some_and(deps::reads) {
        Packages::Known(changed)
    } else {
        Packages::None
    }
}

fn commit(path: &str, options: &[&str]) -> Option<Request> {
    let mut mode = 0o644;
    let mut before = Some(0o644);
    let mut changed = Changed::default();
    let mut read = true;
    for option in options {
        if let Some(host) = option.strip_prefix("from=") {
            changed.sources.insert(host.to_owned());
        } else if let Some(host) = option.strip_prefix("without=") {
            changed.dropped.insert(host.to_owned());
        } else if let Some(what) = option.strip_prefix("outside=") {
            changed.outside.insert(what.to_owned());
        } else if let Some((name, version)) = option.rsplit_once('@') {
            // `name@1..2` is another version, and `name@1..` is gone.
            let (from, to) = version.split_once("..").unwrap_or(("", version));
            let list = |v: &str| (!v.is_empty()).then(|| v.to_owned()).into_iter().collect();
            changed.packages.push(Package {
                name: name.to_owned(),
                from: list(from),
                to: list(to),
                registry: None,
                scripts: None,
            });
        } else {
            match *option {
                "new" => before = None,
                "+x" => mode = 0o755,
                "runs" => (mode, before) = (0o755, Some(0o755)),
                "unread" => read = false,
                _ => return None,
            }
        }
    }
    Some(Request::Commit {
        runs: thrianta_common::request::Runs::ByPath,
        path: RawBytes(path.as_bytes().to_vec()),
        kind: if path.ends_with('/') {
            ChangeKind::Directory
        } else {
            ChangeKind::File
        },
        size: 1,
        mode,
        before,
        packages: if read {
            known(path, changed)
        } else {
            Packages::Unknown("the file is not read".into())
        },
    })
}

/// A line with `x51` at its end, 51 times, and `{n}` from 1 to 51.
pub fn repeated(line: &str) -> Result<Vec<String>, TraceError> {
    let split = line.trim_end().rsplit_once(' ');
    let times = split.and_then(|(rest, x)| Some((rest, x.strip_prefix('x')?.parse().ok()?)));
    let Some((line, times)) = times else {
        return Ok(vec![line.to_owned()]);
    };
    if times > MAX_REPEAT {
        return Err(TraceError(line.to_owned()));
    }
    Ok((1..=times)
        .map(|n: u32| line.replace("{n}", &n.to_string()))
        .collect())
}

/// The events of one line. `at_ns` is the time, which `wait` moves on.
pub fn event(line: &str, at_ns: &mut u64) -> Result<Vec<Event>, TraceError> {
    let error = |line: &str| TraceError(line.to_owned());
    if let Some(seconds) = line.trim().strip_prefix("wait ") {
        let more: u64 = seconds.trim().parse().map_err(|_| error(line))?;
        *at_ns = at_ns.saturating_add(more.saturating_mul(SECOND));
        return Ok(Vec::new());
    }
    let one = |line: &String| {
        if let Some(list) = line.strip_prefix("exec [") {
            let argv: Vec<String> =
                serde_json::from_str(&format!("[{list}")).map_err(|_| error(line))?;
            let words: Vec<&str> = argv.iter().map(String::as_str).collect();
            return one(&[&["exec"], &words[..]].concat(), *at_ns).ok_or_else(|| error(line));
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        one(&words, *at_ns).ok_or_else(|| error(line))
    };
    repeated(line)?.iter().map(one).collect()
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
        ibac: None,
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
