//! What an agent does now, for the app on a Mac: what it says, and what the kernel saw.
//!
//! A sandbox can have more than 100,000 events in a second, so this keeps what a person
//! would want to see, and counts the rest. The audit log has all of them.

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use serde::Serialize;
use thrianta_common::{
    bytes::RawBytes,
    escape::escape,
    event::{Decision, Event, EventClass, Flags, Target},
    id::SandboxId,
    ipc::{Request, Response},
};
use thrianta_run::{Client, RunError};

/// Made by the launcher before the agent starts, and read-only for the agent.
const INIT: &[u8] = b"/run/thrianta/thrianta-sandbox";
const PROJECT: &[u8] = b"/workspace/";
/// The older ones are only in the log.
const MAX_ENTRIES: usize = 2000;
/// In one answer.
const MAX_ANSWER: usize = 500;
const MAX_TEXT: usize = 400;
/// Different files that are counted.
const MAX_FILES: usize = 100_000;
/// Sandboxes that are remembered, with those that have ended.
const MAX_SANDBOXES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The agent says that it begins with something, or that it is done. All others are
    /// from outside of the sandbox.
    Call,
    End,
    File,
    Program,
    Host,
    Question,
    /// About the sandbox itself.
    Note,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// Counts up from 1.
    pub n: u64,
    /// Milliseconds since 1970.
    pub at: u64,
    pub kind: Kind,
    /// Escaped (SEC-14).
    pub what: String,
    pub refused: bool,
    /// Which call, for `Call` and `End`. Also only what the agent says.
    pub call: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub reads: u64,
    /// Of the project.
    pub files: usize,
    pub programs: u64,
    pub hosts: usize,
    pub refused: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub counts: Counts,
    /// This began to follow when the agent worked already.
    pub late: bool,
    pub ended: bool,
}

#[derive(Default)]
struct Live {
    entries: VecDeque<Entry>,
    last: u64,
    counts: Counts,
    files: HashSet<Vec<u8>>,
    hosts: HashSet<String>,
    /// What was shown since the last call began, so that it is not shown again and again.
    shown: HashSet<(Kind, String, bool)>,
    /// The program of the agent has started.
    started: bool,
    /// `INIT` was seen before that.
    whole: bool,
    ended: bool,
}

impl Live {
    fn note(&mut self, at: u64, kind: Kind, what: String, refused: bool, call: String) {
        self.last = self.last.saturating_add(1);
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            n: self.last,
            at,
            kind,
            what,
            refused,
            call,
        });
    }

    fn add(&mut self, e: &Event) {
        use EventClass as C;
        let at = e.ts_ns / 1_000_000;
        let text = |raw: &RawBytes| escape(&raw.0, MAX_TEXT);
        let detail = match &e.target {
            Some(Target::Other { detail }) => text(detail),
            _ => String::new(),
        };
        if let C::AgentToolCallStart | C::AgentToolCallEnd = e.class {
            let id = e.tool_call_id.as_deref().unwrap_or_default();
            let start = e.class == C::AgentToolCallStart;
            if start {
                self.shown.clear();
            }
            let kind = if start { Kind::Call } else { Kind::End };
            self.note(at, kind, detail, false, escape(id.as_bytes(), MAX_TEXT));
            return;
        }
        // The launcher makes the view of the sandbox first, and starts `INIT` in it, which
        // starts the agent. What the agent does comes from another program, and after that
        // nothing is left out here.
        // Not done yet. What becomes of it is another event, and the question is one too.
        if e.decision == Decision::Ask && e.class != C::AskRaised {
            return;
        }
        let exe = e.proc.as_ref().map_or(&b""[..], |p| &p.exe.0);
        let refused = matches!(e.decision, Decision::Deny | Decision::AskDenied);
        if refused {
            self.counts.refused = self.counts.refused.saturating_add(1);
        }
        if !self.started && !refused && matches!(&e.target, Some(Target::File { .. })) {
            if exe.is_empty() || exe == INIT {
                self.whole |= !exe.is_empty();
                return;
            }
            self.started = true;
        }
        let (kind, what) = match (&e.target, e.class) {
            // A second event, for the end of the connection.
            (Some(Target::Net { ended: Some(_), .. }), _) => return,
            (Some(Target::Net { host, port, ip, .. }), class) => {
                // Those that are allowed come again as `net.egress`, with the name.
                if class != C::NetEgress && !refused {
                    return;
                }
                let name = match (host, ip) {
                    (Some(host), _) => text(host),
                    (None, Some(ip)) => ip.to_string(),
                    (None, None) => "a socket".into(),
                };
                let name = format!("{name}:{port}");
                if !refused && self.hosts.len() < MAX_FILES {
                    self.hosts.insert(name.clone());
                    self.counts.hosts = self.hosts.len();
                }
                (Kind::Host, name)
            }
            (Some(Target::File { .. }), C::ProcExec) | (_, C::ProcExec) => {
                let argv = e.proc.as_ref().map_or(&[][..], |p| &p.argv);
                // Only checked. If it starts, there is another event.
                if (e.flags.contains(Flags::EXEC_CHECK) || argv.is_empty()) && !refused {
                    return;
                }
                if !refused {
                    self.counts.programs = self.counts.programs.saturating_add(1);
                }
                let words: Vec<_> = argv.iter().map(text).collect();
                let path = match &e.target {
                    Some(Target::File { path: Some(p), .. }) => text(p),
                    _ => e.proc.as_ref().map_or(String::new(), |p| text(&p.exe)),
                };
                let what = if refused { path } else { words.join(" ") };
                (Kind::Program, what)
            }
            (
                Some(Target::File {
                    path, other_path, ..
                }),
                class,
            ) => {
                if class == C::FileOpenRead && !refused {
                    self.counts.reads = self.counts.reads.saturating_add(1);
                    return;
                }
                let raw = path.as_ref().map_or(&b""[..], |p| &p.0);
                if raw.starts_with(b"/dev/") && !refused {
                    return;
                }
                if !refused && raw.starts_with(PROJECT) && self.files.len() < MAX_FILES {
                    self.files.insert(raw.to_vec());
                    self.counts.files = self.files.len();
                }
                let verb = match class {
                    C::FileOpenRead => "read",
                    C::FileCreate | C::FileMkdir => "create",
                    C::FileUnlink | C::FileRmdir => "delete",
                    C::FileRename => "rename",
                    C::FileLink | C::FileSymlink => "link",
                    C::FileSetattr => "change the rights of",
                    C::FileOpenWrite => "write to",
                    _ => "use",
                };
                let path = path.as_ref().map_or("a file".into(), text);
                let other = other_path.as_ref().map(|p| format!(", {}", text(p)));
                // What was just made is also written to.
                let made = (Kind::File, format!("create {path}"), false);
                if class == C::FileOpenWrite && !refused && self.shown.contains(&made) {
                    return;
                }
                let what = format!("{verb} {path}{}", other.unwrap_or_default());
                (Kind::File, what)
            }
            (_, C::AskRaised | C::AskResolved) => {
                // The id comes first, and who answered is for the log.
                let what = detail.split_once(": ").map_or(&*detail, |(_, what)| what);
                let what = match what.split_once(", by uid ") {
                    Some((said, by)) if e.class == C::AskResolved => {
                        let what = by.split_once(": ").map_or("", |(_, what)| what);
                        format!("{said}: {what}")
                    }
                    _ => what.to_owned(),
                };
                let first = e.class == C::AskRaised;
                let what = format!("{}: {what}", if first { "Question" } else { "Answer" });
                (Kind::Question, what)
            }
            (
                _,
                C::SandboxCreated
                | C::SandboxFrozen
                | C::SandboxThawed
                | C::SandboxKilled
                | C::PolicyChanged
                | C::AuditGap
                | C::HoneytokenAccess
                | C::IbacAlarm,
            ) => {
                // How full the disk is comes after that.
                let detail = detail.split("; it takes ").next().unwrap_or_default();
                (Kind::Note, format!("{} {detail}", e.class.name()))
            }
            (_, class) if refused => (Kind::Other, format!("{} {detail}", class.name())),
            _ => return,
        };
        let mut what = what.trim().to_owned();
        if what.chars().count() > MAX_TEXT {
            what = what.chars().take(MAX_TEXT).chain(['…']).collect();
        }
        if self.shown.len() >= MAX_ENTRIES {
            self.shown.clear();
        }
        if self.shown.insert((kind, what.clone(), refused)) {
            self.note(at, kind, what, refused, String::new());
        }
    }

    fn page(&self, after: u64) -> Page {
        let new = self.entries.iter().filter(|e| e.n > after);
        Page {
            entries: new.take(MAX_ANSWER).cloned().collect(),
            counts: self.counts.clone(),
            late: self.started && !self.whole,
            ended: self.ended,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The oldest first.
type All = Mutex<VecDeque<(SandboxId, Arc<Mutex<Live>>)>>;

/// What happened in a sandbox after entry number `after`. The first question about one makes
/// this follow it, so what was before is only in the log. `None`: it does not run, and
/// nobody has asked about it while it did.
pub fn since(id: SandboxId, after: u64) -> Option<Page> {
    static ALL: All = Mutex::new(VecDeque::new());
    let mut all = lock(&ALL);
    if let Some((_, live)) = all.iter().find(|(i, _)| *i == id) {
        return Some(lock(live).page(after));
    }
    let client = subscribe(id).ok()?;
    let live = Arc::new(Mutex::new(Live::default()));
    if all.len() >= MAX_SANDBOXES {
        all.pop_front();
    }
    all.push_back((id, live.clone()));
    let page = lock(&live).page(after);
    thread::spawn(move || follow(id, client, &live));
    Some(page)
}

/// Follows the next sandbox from its start, which is about to be made. Gives up once `off`.
///
/// ponytail: looks every 5 ms, which is less than what the launcher needs before it starts the
/// agent. If that is too slow once, `late` says so. The launcher could wait for this instead.
pub fn next(off: &AtomicBool) -> Result<(), RunError> {
    let mut client = Client::connect()?;
    let mut old: Option<Vec<SandboxId>> = None;
    while !off.load(Ordering::Relaxed) {
        let Response::Sandboxes { sandboxes } = client.request(&Request::ListSandboxes {}, None)?
        else {
            return Err(RunError::Unexpected);
        };
        let now: Vec<_> = sandboxes.iter().map(|s| s.sandbox_id).collect();
        let old = old.get_or_insert_with(|| now.clone());
        if let Some(new) = now.iter().find(|id| !old.contains(id)) {
            since(*new, u64::MAX);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn subscribe(id: SandboxId) -> Result<Client, RunError> {
    let mut client = Client::connect()?;
    client.subscribe(id, vec![])?;
    Ok(client)
}

fn follow(id: SandboxId, mut client: Client, live: &Mutex<Live>) {
    loop {
        let _ = client.follow(|r| {
            if let Response::Event { event } = r {
                lock(live).add(&event);
            }
        });
        // It has ended, or this was too slow.
        let Ok(again) = subscribe(id) else {
            lock(live).ended = true;
            return;
        };
        client = again;
        let mut live = lock(live);
        let at = live.entries.back().map_or(0, |e| e.at);
        let what = "Too much happened at once. What is missing here is in the log.";
        live.note(at, Kind::Note, what.into(), false, String::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(class: &str, decision: &str, target: &str, more: &str) -> Event {
        let (source, call) = if class.starts_with("agent.") {
            ("agent_reported", "\"c1\"")
        } else {
            ("kernel", "null")
        };
        let argv = if more.is_empty() { "[]" } else { more };
        serde_json::from_str(&format!(
            r#"{{"v":1,"seq":1,"ts_ns":5000000,"ts_mono_ns":1,"sandbox_id":"000102030405060708090a0b0c0d0e0f",
            "task_id":"000102030405060708090a0b0c0d0e0f","tool_call_id":{call},"attribution":"none",
            "source":"{source}","class":"{class}","proc":{{"pid":1,"ppid":1,"tgid":1,"uid":1000,
            "exe":{{"text":"/usr/bin/x"}},"argv":{argv},"start_time":1}},"target":{target},
            "decision":"{decision}","rule_id":null,"severity":"info","flags":0}}"#
        ))
        .unwrap()
    }

    fn file(path: &str) -> String {
        format!(r#"{{"file":{{"path":{{"text":"{path}"}},"dev":1,"ino":1,"mode":1}}}}"#)
    }

    #[test]
    fn a_person_can_read_it() {
        let mut live = Live::default();
        let mut add = |c: &str, d: &str, t: &str, more: &str| live.add(&event(c, d, t, more));
        let other = |s: &str| format!(r#"{{"other":{{"detail":{{"text":"{s}"}}}}}}"#);
        let net = |ended: &str| {
            format!(r#"{{"net":{{"host":{{"text":"a.example"}},"port":443,"ip":null{ended}}}}}"#)
        };
        add("file.open_read", "observed", &file("/workspace/a"), "");
        add("agent.tool_call_start", "observed", &other("Bash: ls"), "");
        add(
            "proc.exec",
            "observed",
            "null",
            r#"[{"text":"ls"},{"text":"-l\u001b"}]"#,
        );
        for _ in 0..3 {
            add("file.open_write", "allow", &file("/workspace/a"), "");
        }
        add("file.open_write", "allow", &file("/dev/null"), "");
        add("file.open_read", "deny", &file("/workspace/.env"), "");
        add("net.egress", "allow", &net(""), "");
        let traffic = r#","ended":{"bytes_up":1,"bytes_down":1,"duration_ms":1}"#;
        add("net.egress", "allow", &net(traffic), "");
        add("proc.exit", "observed", "null", "");
        add("agent.tool_call_end", "observed", &other("ok"), "");
        let page = live.page(0);
        let seen: Vec<_> = (page.entries.iter())
            .map(|e| (e.kind, e.what.as_str(), e.refused))
            .collect();
        assert_eq!(
            seen,
            [
                (Kind::Call, "Bash: ls", false),
                (Kind::Program, "ls -l\\x1b", false),
                (Kind::File, "write to /workspace/a", false),
                (Kind::File, "read /workspace/.env", true),
                (Kind::Host, "a.example:443", false),
                (Kind::End, "ok", false),
            ]
        );
        let c = &page.counts;
        assert_eq!(
            (c.reads, c.files, c.programs, c.hosts, c.refused),
            (1, 1, 1, 1, 1)
        );
        assert_eq!((page.entries[0].at, &*page.entries[0].call), (5, "c1"));
        assert_eq!(live.page(5).entries.len(), 1);
    }

    #[test]
    fn only_the_start_of_the_sandbox_is_left_out() {
        let mut live = Live::default();
        let mut setup = event("file.create", "allow", &file("/root/etc"), "");
        setup.proc.as_mut().unwrap().exe.0.clear();
        let mut init = event("proc.exec", "observed", &file("/x"), r#"[{"text":"init"}]"#);
        init.proc.as_mut().unwrap().exe.0 = INIT.to_vec();
        live.add(&setup);
        live.add(&init);
        assert_eq!(live.page(0).entries.len(), 0);
        let ls = event("proc.exec", "observed", "null", r#"[{"text":"ls"}]"#);
        live.add(&event("file.create", "allow", &file("/tmp/a"), ""));
        assert!(!live.page(0).late);
        live.add(&ls);
        live.add(&init);
        live.add(&setup);
        live.add(&event("file.open_write", "allow", &file("/root/b"), ""));
        assert_eq!(live.page(0).entries.len(), 5);
        // Asked about later, when the agent already works.
        let mut late = Live::default();
        late.add(&event("file.create", "allow", &file("/workspace/a"), ""));
        late.add(&setup);
        assert!(late.page(0).entries.len() == 2 && late.page(0).late);
    }

    #[test]
    fn what_waits_is_not_done() {
        let mut live = Live::default();
        let mut add = |c: &str, d: &str, t: &str| live.add(&event(c, d, t, ""));
        let other = |s: &str| format!(r#"{{"other":{{"detail":{{"text":"{s}"}}}}}}"#);
        add("file.create", "ask", &file("/workspace/a"));
        add("ask.raised", "ask", &other("0f: write to /workspace/a: b"));
        let yes = "0f: yes, once, by uid 1000, pid 1: write to /workspace/a: b";
        add("ask.resolved", "ask_approved", &other(yes));
        add(
            "ask.resolved",
            "ask_denied",
            &other("0f: no, too late: delete b"),
        );
        let page = live.page(0);
        let seen: Vec<_> = (page.entries.iter())
            .map(|e| (e.what.as_str(), e.refused))
            .collect();
        assert_eq!(
            seen,
            [
                ("Question: write to /workspace/a: b", false),
                ("Answer: yes, once: write to /workspace/a: b", false),
                ("Answer: no, too late: delete b", true),
            ]
        );
        assert_eq!((page.counts.files, page.counts.refused), (0, 1));
    }

    #[test]
    fn a_flood_stays_small() {
        let mut live = Live::default();
        for n in 0..5000 {
            let path = file(&format!("/workspace/{n}"));
            live.add(&event("file.create", "allow", &path, ""));
        }
        assert_eq!((live.entries.len(), live.counts.files), (MAX_ENTRIES, 5000));
        assert!(live.shown.len() <= MAX_ENTRIES);
        let page = live.page(0);
        assert_eq!((page.entries.len(), page.entries[0].n), (MAX_ANSWER, 3001));
        let long = file(&"x".repeat(9000));
        live.add(&event("file.create", "allow", &long, ""));
        assert!(live.entries.back().unwrap().what.chars().count() <= MAX_TEXT + 1);
    }
}
