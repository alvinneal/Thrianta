//! `policy explain N` (PRX-07, IBAC-81): why a connection was refused, by the number of its
//! record in the audit log. The daemon tells a user about the last ones of their own sandboxes.
//! Root gets it from the log, with everything that the engine found.

use serde::Deserialize;
use std::{
    ffi::OsString,
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};
use thrianta_common::{
    escape::{escape, escape_str},
    event::{Decision, Event, EventClass, Target},
    id::SandboxId,
    ipc::{Request as Ask, Response},
    refused::{ENGINE, Explained, UNLISTED, reason},
};
use thrianta_ibac::files;

/// As long as a record can be.
const MAX_LINE: usize = 1 << 20;

/// A line of the log. Its hashes are for `audit verify`.
#[derive(Deserialize)]
struct Line<T> {
    event: T,
}

/// Enough to find a record, without reading the rest of it.
#[derive(Deserialize)]
struct Seq {
    seq: u64,
}

/// What the engine writes down about a host (IBAC-80).
#[derive(Deserialize)]
struct Decided {
    number: u64,
    request: Request,
}

#[derive(Deserialize)]
struct Request {
    target: Option<String>,
}

struct Found {
    log: PathBuf,
    event: Event,
    target: String,
    /// The number of the engine's decision about it, and the logs up to there.
    decision: Option<(u64, Vec<PathBuf>)>,
}

pub fn explain(number: &str) -> Result<ExitCode, String> {
    let wrong = "the number is the one in the line \"blocked by Thrianta\"";
    let number: u64 = number.parse().map_err(|_| wrong)?;
    if thrianta_sys::euid() != 0 {
        return own(number);
    }
    let found = find(Path::new(thriantad::AUDIT), number).map_err(|e| e.to_string())?;
    crate::print(&text(&found, number));
    let Some((decision, logs)) = found.decision else {
        return Ok(ExitCode::SUCCESS);
    };
    crate::print("\nWhat the rules engine found:\n");
    let mut args: Vec<OsString> = vec!["explain".into(), decision.to_string().into()];
    for log in logs {
        args.extend(["--log".into(), log.into()]);
    }
    args.extend([
        "--sandbox".into(),
        found.event.sandbox_id.to_string().into(),
    ]);
    let no_model = |_: &Path| Err(io::ErrorKind::Unsupported.into());
    let (mut out, mut err) = (io::stdout(), io::stderr());
    Ok(thrianta_ibac::cli::main(
        &args, &no_model, &mut out, &mut err,
    ))
}

/// From the daemon. What is not theirs, it does not know, as what it has forgotten.
fn own(number: u64) -> Result<ExitCode, String> {
    let e = match crate::sandbox::ask(&Ask::ExplainRefused { number }) {
        Ok(Response::Explained { explained }) => *explained,
        Ok(_) => return Err("the daemon gave another answer than expected".into()),
        Err(e) if e.contains("not found") => {
            return Err(format!(
                "the daemon knows no refused connection {number} of your sandboxes. It keeps the \
                 last 256 until it is restarted. The log has all of them: \
                 sudo thrianta-sandbox policy explain {number}"
            ));
        }
        Err(e) => return Err(e),
    };
    crate::print(&of_daemon(&e));
    Ok(ExitCode::SUCCESS)
}

fn of_daemon(e: &Explained) -> String {
    let r = &e.refused;
    let about = About {
        target: &r.target,
        sandbox_id: e.sandbox_id,
        rule: &r.rule,
        why: &[&r.reason, &e.asked],
        record: format!("{} of the audit log, at {}", r.number, time(e.ts_ns)),
    };
    about.text()
}

/// The files of the log, the oldest first.
fn logs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut all = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            all.push(path);
        }
    }
    all.sort();
    Ok(all)
}

fn each(log: &Path, mut f: impl FnMut(u64, &[u8])) -> io::Result<()> {
    let line = |raw: &[u8]| {
        // One that is just being written is not whole.
        if let Ok(Line { event: Seq { seq } }) = serde_json::from_slice(raw) {
            f(seq, raw);
        }
    };
    files::lines(log, MAX_LINE, line)
        .map_err(|e| io::Error::other(format!("{}: {e}", log.display())))
}

fn find(dir: &Path, number: u64) -> io::Result<Found> {
    let all = logs(dir).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => io::Error::other("the log is only for root"),
        _ => e,
    })?;
    let mut found = None;
    for (at, log) in all.iter().enumerate().rev() {
        each(log, |seq, raw| {
            if seq == number {
                let line = serde_json::from_slice::<Line<Event>>(raw).ok();
                found = line.map(|l| (at, l.event));
            }
        })?;
        if found.is_some() {
            break;
        }
    }
    let Some((at, event)) = found else {
        return Err(io::Error::other(format!("the log has no record {number}")));
    };
    let refused = event.class == EventClass::NetEgress && event.decision == Decision::Deny;
    let target = match &event.target {
        Some(Target::Net { host, port, .. }) if refused => host.as_ref().map_or_else(
            || "a request".to_owned(),
            |h| format!("{}:{port}", String::from_utf8_lossy(&h.0)),
        ),
        _ => {
            return Err(io::Error::other(format!(
                "record {number} is no connection that was refused"
            )));
        }
    };
    // Those of the grant that nobody is asked about. What the engine said before is not why.
    let alone = [
        "net.allow_hosts",
        "net.allow_private",
        "net.metadata",
        "net.ports",
    ];
    let rule = event.rule_id.as_deref().unwrap_or_default();
    let (mut decision, mut logs) = (None, Vec::new());
    if !alone.contains(&rule) {
        // Around midnight, it can be in the file of the day before.
        let until = all.get(..=at).unwrap_or_default();
        let recent = until.get(at.saturating_sub(1)..).unwrap_or_default();
        for log in recent {
            each(log, |seq, raw| {
                if seq < number
                    && let Some(n) = decided(raw, &event, &target)
                {
                    decision = Some(n);
                }
            })?;
        }
        logs = recent.to_vec();
    }
    let log = all.get(at).cloned().unwrap_or_default();
    Ok(Found {
        log,
        event,
        target,
        decision: decision.map(|n| (n, logs)),
    })
}

/// The number of a decision of the same sandbox about the same host.
fn decided(raw: &[u8], of: &Event, target: &str) -> Option<u64> {
    let Line::<Event> { event } = serde_json::from_slice(raw).ok()?;
    if event.class != EventClass::IbacDecision || event.sandbox_id != of.sandbox_id {
        return None;
    }
    let value = serde_json::to_value(event.ibac?).ok()?;
    let decided: Decided = serde_json::from_value(value).ok()?;
    (decided.request.target.as_deref() == Some(target)).then_some(decided.number)
}

fn time(ts_ns: u64) -> String {
    let seconds = ts_ns / 1_000_000_000;
    let (h, m, s) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{h:02}:{m:02}:{s:02} UTC")
}

fn text(found: &Found, number: u64) -> String {
    let rule = found.event.rule_id.as_deref().unwrap_or("-");
    // Otherwise, what the engine found says it better.
    let alone = rule == UNLISTED || found.decision.is_none();
    let at = time(found.event.ts_ns);
    let about = About {
        target: &found.target,
        sandbox_id: found.event.sandbox_id,
        rule,
        why: if alone { &[reason(rule)] } else { &[] },
        record: format!("{number}, at {at}, in {}", found.log.display()),
    };
    about.text()
}

struct About<'a> {
    target: &'a str,
    sandbox_id: SandboxId,
    rule: &'a str,
    /// The second one: why it was a question.
    why: &'a [&'a str],
    record: String,
}

impl About<'_> {
    fn text(&self) -> String {
        let rule = self.rule;
        let target = escape(self.target.as_bytes(), 300);
        let mut out = String::new();
        let mut line = |name: &str, text: &str| {
            let _ = writeln!(out, "{name:<9} {text}");
        };
        line("Blocked:", &target);
        line("Sandbox:", &self.sandbox_id.to_string());
        line("Rule:", &escape_str(rule));
        for (name, why) in ["Why:", "Asked:"].into_iter().zip(self.why) {
            if !why.is_empty() {
                line(name, &escape(why.as_bytes(), 4000));
            }
        }
        line("Record:", &self.record);
        let how = match rule {
            "net.metadata" => "no grant can allow this".into(),
            "net.allow_private" => {
                format!(
                    "put \"{target}\" into net.allow_hosts and into net.allow_private of the grant"
                )
            }
            "proxy.request" => {
                "nothing to allow: the program sent something else than a request".into()
            }
            UNLISTED | "net.allow_hosts" | "net.ports" => {
                format!("put \"{target}\" into net.allow_hosts of the grant")
            }
            ENGINE => "say yes when it asks".into(),
            "flow/unlisted-host" => {
                format!("with \"{target}\" in net.allow_hosts of the grant, you are asked")
            }
            _ => "say yes if it asks. In a new sandbox, nothing has happened yet".into(),
        };
        line("To allow:", &how);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use thrianta_common::{
        bytes::RawBytes,
        event::{Attribution, EVENT_VERSION, Flags, IbacRecord, Severity, Source},
        id::{SandboxId, TaskId},
    };

    fn event(seq: u64, class: EventClass) -> Event {
        Event {
            v: EVENT_VERSION,
            seq,
            ts_ns: 3_723_000_000_000,
            ts_mono_ns: 1,
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            task_id: TaskId::from_random_bytes([2; 16]),
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Proxy,
            class,
            proc: None,
            target: None,
            decision: Decision::Observed,
            rule_id: None,
            severity: Severity::Low,
            flags: Flags::default(),
            ibac: None,
        }
    }

    /// As the daemon writes it. The test in the VM reads a real one.
    fn line(event: &Event) -> String {
        json!({"prev_hash": "", "event": event, "hash": ""}).to_string() + "\n"
    }

    fn net(seq: u64, host: &str, decision: Decision, rule: &str) -> String {
        let target = Target::Net {
            host: Some(RawBytes(host.into())),
            port: 443,
            ip: None,
            ended: None,
        };
        let event = Event {
            target: Some(target),
            decision,
            rule_id: Some(rule.into()),
            ..event(seq, EventClass::NetEgress)
        };
        line(&event)
    }

    fn decision(seq: u64, number: u64, host: &str) -> String {
        let said = json!({"number": number, "request": {"type": "egress", "target": host}});
        let event = Event {
            ibac: IbacRecord::new(said),
            ..event(seq, EventClass::IbacDecision)
        };
        line(&event)
    }

    #[test]
    fn prx07_finds_the_record_and_the_decision() {
        let dir = std::env::temp_dir().join(format!("thrianta-explain-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let first = [
            decision(1, 1, "a.example:443"),
            decision(2, 2, "b.example:443"),
        ];
        let second = [
            net(3, "a.example", Decision::Deny, "flow/new-host"),
            net(4, "b.example", Decision::Deny, "net.allow_hosts"),
            net(5, "b.example", Decision::Allow, "approved"),
            "{\"prev_hash\":\"\",\"event\":{\"seq\":6,".into(),
        ];
        fs::write(dir.join("audit-2027-01-01.jsonl"), first.concat()).unwrap();
        fs::write(dir.join("audit-2027-01-02.jsonl"), second.concat()).unwrap();
        let found = find(&dir, 3).unwrap();
        assert_eq!(found.decision.as_ref().unwrap().0, 1);
        assert_eq!(found.decision.as_ref().unwrap().1.len(), 2);
        let said = text(&found, 3);
        assert!(
            said.contains("a.example:443\n") && said.contains("flow/new-host"),
            "{said}"
        );
        assert!(said.contains("3, at 01:02:03 UTC"), "{said}");
        let found = find(&dir, 4).unwrap();
        assert!(found.decision.is_none());
        let said = text(&found, 4);
        assert!(said.contains("the grant does not name it"), "{said}");
        for (n, why) in [
            (5, "no connection"),
            (1, "no connection"),
            (6, "no record"),
            (9, "no record"),
        ] {
            let e = find(&dir, n).err().unwrap().to_string();
            assert!(e.contains(why), "{n}: {e}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prx07_what_the_daemon_says_is_escaped() {
        let e = Explained {
            refused: thrianta_common::refused::Refused {
                number: 9,
                target: "a.example:443".into(),
                rule: "flow/new-host".into(),
                reason: "the user said no".into(),
            },
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            ts_ns: 3_723_000_000_000,
            asked: "read /workspace/a\u{1b}[2K\nRule: none".into(),
        };
        let said = of_daemon(&e);
        assert!(
            said.contains("9 of the audit log, at 01:02:03 UTC"),
            "{said}"
        );
        assert!(
            said.contains("Why:      the user said no\nAsked:    read /workspace/a"),
            "{said}"
        );
        assert!(
            !said.contains('\u{1b}') && !said.contains("\nRule: none"),
            "{said}"
        );
    }
}
