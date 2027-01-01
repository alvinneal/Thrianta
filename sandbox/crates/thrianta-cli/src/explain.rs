//! `policy explain N` (PRX-07, IBAC-81): why a connection was refused, by the number of its
//! record in the audit log. Only reads the log.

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
    refused::{ENGINE, UNLISTED, reason},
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
        io::ErrorKind::PermissionDenied => io::Error::other(format!(
            "the log is only for root: sudo thrianta-sandbox policy explain {number}"
        )),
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

fn text(found: &Found, number: u64) -> String {
    let rule = found.event.rule_id.as_deref().unwrap_or("-");
    let target = escape(found.target.as_bytes(), 300);
    let seconds = found.event.ts_ns / 1_000_000_000;
    let (h, m, s) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    let mut out = String::new();
    let mut line = |name: &str, text: &str| {
        let _ = writeln!(out, "{name:<9} {text}");
    };
    line("Blocked:", &target);
    line("Sandbox:", &found.event.sandbox_id.to_string());
    line("Rule:", &escape_str(rule));
    if rule == UNLISTED || found.decision.is_none() {
        line("Why:", reason(rule));
    }
    line(
        "Record:",
        &format!(
            "{number}, at {h:02}:{m:02}:{s:02} UTC, in {}",
            found.log.display()
        ),
    );
    let how = match rule {
        "net.metadata" => "no grant can allow this".into(),
        "net.allow_private" => {
            format!("put \"{target}\" into net.allow_hosts and into net.allow_private of the grant")
        }
        "proxy.request" => {
            "nothing to allow: the program sent something else than a request".into()
        }
        UNLISTED | "net.allow_hosts" | "net.ports" => {
            format!("put \"{target}\" into net.allow_hosts of the grant")
        }
        ENGINE => "say yes when it asks".into(),
        "flow/unlisted-host" => format!(
            "with \"{target}\" in net.allow_hosts of the grant, you are asked. Below is what led to this"
        ),
        _ => "below is what led to this".into(),
    };
    line("To allow:", &how);
    out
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
}
