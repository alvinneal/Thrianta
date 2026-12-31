//! What was refused to the agent and needs a word at the end of a run, when the
//! terminal is the user's again.

use crate::{Client, RunError};
use std::{
    collections::{BTreeSet, HashMap},
    sync::mpsc::{Receiver, sync_channel},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    bytes::RawBytes,
    escape::escape,
    event::{Decision, Event, EventClass, Flags, Target},
    id::SandboxId,
    ipc::Response,
};

/// More than anybody reads. The log has all of them.
const MOST: usize = 8;
/// Refused processes that still run. Any more are only in the log.
const MAX_REFUSED: usize = 4096;
/// The daemon reports the end of a sandbox after everything that happened in it.
const PATIENCE: Duration = Duration::from_secs(3);

/// They end with 1 when they found nothing, which is no failure. All three try to
/// compile patterns (`-P`), and go on without if that is refused.
const SEARCHES: [&[u8]; 3] = [b"grep", b"git", b"rg"];

/// Ends when the sandbox does.
pub struct Advice(Receiver<String>);

impl Advice {
    /// BPF-24: programs that were refused code in memory, and failed. To be called
    /// before the agent starts, and when signals are handled: the thread must not get
    /// any.
    pub fn watch(id: SandboxId) -> Result<Self, RunError> {
        let mut client = Client::connect()?;
        let classes = [
            EventClass::MemWx,
            EventClass::ProcExec,
            EventClass::ProcExit,
        ];
        client.subscribe(id, classes.into())?;
        let (to, from) = sync_channel(MOST.saturating_add(1));
        thread::Builder::new()
            .name("advice".into())
            .spawn(move || {
                let mut refused = Refused::default();
                let mut told = BTreeSet::new();
                let _ = client.follow(|r| {
                    if let Response::Event { event } = r
                        && let Some(text) = of_daemon(&event, id).or_else(|| refused.failed(&event))
                        && told.len() <= MOST
                    {
                        // SEC-14: a path can be anything.
                        let text = escape(&text.0, 600);
                        if told.insert(text.clone()) {
                            let _ = to.try_send(text);
                        }
                    }
                });
            })?;
        Ok(Self(from))
    }

    pub fn tell(self) {
        let end = Instant::now().checked_add(PATIENCE);
        let left = || {
            end.map_or(Duration::ZERO, |e| {
                e.saturating_duration_since(Instant::now())
            })
        };
        let mut n = 0usize;
        while let Ok(text) = self.0.recv_timeout(left()) {
            n = n.saturating_add(1);
            if n > MOST {
                eprintln!("thrianta-sandbox: and more; the log has all of them");
                return;
            }
            eprintln!("thrianta-sandbox: {text}");
        }
    }
}

/// AUD-07: the daemon tells everybody, and not only about this sandbox.
fn of_daemon(event: &Event, id: SandboxId) -> Option<RawBytes> {
    match &event.target {
        Some(Target::Other { detail })
            if event.class == EventClass::AuditGap && event.sandbox_id != id =>
        {
            Some(detail.clone())
        }
        _ => None,
    }
}

/// What was refused to processes that still run the same program, by process.
#[derive(Default)]
struct Refused(HashMap<(u32, u64), RawBytes>);

impl Refused {
    /// The refusal, if this event says that its program has failed. Many programs try
    /// to compile code and work without it, and nothing needs to be said about those.
    fn failed(&mut self, event: &Event) -> Option<RawBytes> {
        let process = event.proc.as_ref()?;
        let key = (process.tgid, process.start_time);
        match (event.class, &event.target) {
            (EventClass::MemWx, Some(Target::Other { detail }))
                if event.decision == Decision::Deny && self.0.len() < MAX_REFUSED =>
            {
                self.0.insert(key, detail.clone());
            }
            // It runs another program now.
            (EventClass::ProcExec, _) if !event.flags.contains(Flags::EXEC_CHECK) => {
                self.0.remove(&key);
            }
            (EventClass::ProcExit, Some(Target::Other { detail })) => {
                let text = self.0.remove(&key)?;
                let name = process.exe.0.rsplit(|b| *b == b'/').next();
                let searches = name.is_some_and(|n| SEARCHES.contains(&n));
                return failure(&detail.0, searches).then_some(text);
            }
            _ => {}
        }
        None
    }
}

/// `exit 3` or `signal 11`, as the log has it.
fn failure(end: &[u8], searches: bool) -> bool {
    /// ILL, TRAP, ABRT, BUS, FPE, SEGV and SYS. The others come from somebody else, such
    /// as KILL for all that still runs when the agent ends, or PIPE from `grep | head`.
    const CRASHES: [&[u8]; 7] = [b"4", b"5", b"6", b"7", b"8", b"11", b"31"];
    if let Some(code) = end.strip_prefix(b"exit ") {
        code != b"0" && !(searches && code == b"1")
    } else {
        end.strip_prefix(b"signal ")
            .is_some_and(|n| CRASHES.contains(&n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::{
        event::{Attribution, EVENT_VERSION, ProcInfo, Severity, Source},
        id::TaskId,
    };

    const REFUSED: &str = "refused";

    fn event(class: EventClass, pid: u32, exe: &str, detail: &str) -> Event {
        Event {
            v: EVENT_VERSION,
            seq: 0,
            ts_ns: 0,
            ts_mono_ns: 0,
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            task_id: TaskId::from_random_bytes([1; 16]),
            tool_call_id: None,
            attribution: Attribution::Cgroup,
            source: Source::Kernel,
            class,
            proc: Some(ProcInfo {
                pid,
                ppid: 1,
                tgid: pid,
                uid: 1000,
                exe: exe.as_bytes().into(),
                argv: vec![],
                argv_hash: None,
                start_time: 7,
            }),
            target: Some(Target::Other {
                detail: detail.as_bytes().into(),
            }),
            decision: if class == EventClass::MemWx {
                Decision::Deny
            } else {
                Decision::Observed
            },
            rule_id: None,
            severity: Severity::Info,
            flags: Flags::default(),
            ibac: None,
        }
    }

    fn told(events: &[Event]) -> usize {
        let mut refused = Refused::default();
        events.iter().filter_map(|e| refused.failed(e)).count()
    }

    #[test]
    fn bpf24_only_programs_that_fail_are_worth_a_word() {
        use EventClass::{MemWx, ProcExec, ProcExit};
        let ends = |exe: &str, how: &str| {
            told(&[
                event(MemWx, 5, exe, REFUSED),
                event(ProcExit, 5, exe, how),
                event(ProcExit, 5, exe, how),
            ])
        };
        for how in ["exit 1", "exit 134", "signal 5", "signal 6", "signal 11"] {
            assert_eq!(ends("/usr/bin/java", how), 1, "{how}");
        }
        for how in ["exit 0", "signal 9", "signal 13", "signal 15"] {
            assert_eq!(ends("/usr/bin/java", how), 0, "{how}");
        }
        for exe in ["/usr/bin/grep", "/usr/bin/git", "/usr/bin/rg"] {
            assert_eq!(ends(exe, "exit 1"), 0, "{exe} found nothing");
            assert_eq!(ends(exe, "exit 2"), 1, "{exe}");
            assert_eq!(ends(exe, "signal 11"), 1, "{exe}");
        }
        // Only that one failed, and only as long as it is the same program.
        let refused = || event(MemWx, 5, "/usr/bin/java", REFUSED);
        let failed = |pid| event(ProcExit, pid, "/usr/bin/java", "exit 1");
        assert_eq!(told(&[refused(), failed(6)]), 0);
        assert_eq!(told(&[failed(5)]), 0);
        let started = event(ProcExec, 5, "/usr/bin/ls", "");
        assert_eq!(told(&[refused(), started, failed(5)]), 0);
        // A check alone starts nothing: this one can still fail.
        let mut checked = event(ProcExec, 5, "/usr/bin/java", "");
        checked.flags = Flags::default().with(Flags::EXEC_CHECK);
        assert_eq!(told(&[refused(), checked, failed(5)]), 1);
    }

    #[test]
    fn sec18_refused_processes_are_limited() {
        let mut refused = Refused::default();
        for pid in 0..10_000 {
            refused.failed(&event(EventClass::MemWx, pid, "/usr/bin/java", REFUSED));
        }
        assert_eq!(refused.0.len(), MAX_REFUSED);
    }
}
