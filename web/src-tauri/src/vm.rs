//! The Linux VM that the sandbox runs in on a Mac (sandbox/docs/MAC.md). The
//! program `thrianta-vm` starts it, and is the only way to it: a pipe that only
//! it and this app have. If one of them ends, the VM ends.
//!
//! Only for development so far, with `--sandbox FOLDER PROJECT`: the kernel and
//! the system in the folder are not yet ones that we can ship.

use crate::apply::{self, Change, Mark, Project, To};
use crate::desk::{Answer, Kind, LogCheck, LogState, Question, Ready, Run};
use crate::{App, lock, now};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::{
    thread,
    time::{Duration, Instant},
};

const LONGEST: u64 = 16 << 20; // bytes in an answer. What the VM says is not trusted.
const SOON: Duration = Duration::from_secs(20);
/// Between two checks of the log.
const LOG_EVERY: Duration = Duration::from_secs(60);
const MOST_TOGETHER: usize = 256 << 20; // bytes of all new files of one review
const RUNS: usize = 8; // agents that are shown, with those that have ended
const LONGEST_SHOWN: u64 = 512 << 10; // bytes of a file whose lines are shown

/// The question ids that wait for an answer. `None`: the VM is gone.
type Waiting = Arc<Mutex<Option<HashMap<u64, Sender<Value>>>>>;

pub struct Vm {
    child: Mutex<Child>,
    to: Mutex<ChildStdin>,
    waiting: Waiting,
    last: AtomicU64,
    project: Project,
    name: String, // of the project
    started: i64,
    /// When each sandbox was first seen, by the clock of the Mac: that of the VM
    /// stands still while the Mac sleeps.
    seen: Mutex<HashMap<String, i64>>,
    /// What the person sees now. Only this can be applied.
    shown: Mutex<Option<Review>>,
    log: Mutex<Witness>,
}

/// What the Mac remembers of the log in the VM. Somebody who is root there could
/// cut it, or write and sign another one. They cannot change what is known here.
///
/// ponytail: gone when the app ends, like the log, as the VM has no disk yet. To be
/// kept in a file of the Mac as soon as it has one.
#[derive(Default)]
struct Witness {
    key: String,
    /// The last record, and its hash.
    last: Option<(u64, String)>,
    /// Stays, even if the log looks good again.
    changed: Option<LogCheck>,
    /// Somebody wants to know now.
    now: bool,
}

// As `Response::Log` in ipc.rs.
#[derive(Deserialize)]
struct LogAnswer {
    good: u64,
    hash: String,
    broken: Option<String>,
    key: String,
    signed: u64,
    seen: Option<String>,
}

impl Witness {
    fn judge(&mut self, answer: Result<LogAnswer, String>, at: u64) -> LogCheck {
        if let Some(c) = &self.changed {
            return LogCheck { at, ..c.clone() };
        }
        let mut c = LogCheck {
            state: LogState::Unknown,
            why: String::new(),
            records: 0,
            signed: 0,
            key: self.key.clone(),
            at,
        };
        let a = match answer {
            Ok(a) => a,
            Err(why) => return LogCheck { why, ..c },
        };
        c.records = a.good;
        let known = self.last.as_ref();
        let wrong = if !self.key.is_empty() && a.key != self.key {
            Some("It is signed with another key than before.".into())
        } else if let Some(why) = a.broken {
            Some(why)
        } else if let Some((n, _)) = known.filter(|(_, hash)| a.seen.as_ref() != Some(hash)) {
            Some(format!(
                "Record {n} is not the one that this Mac has seen before."
            ))
        } else {
            None
        };
        if let Some(why) = wrong {
            c.state = LogState::Changed;
            c.why = why;
            self.changed = Some(c.clone());
            return c;
        }
        c.state = LogState::Good;
        c.signed = a.signed;
        c.key.clone_from(&a.key);
        (self.key, self.last) = (a.key, Some((a.good, a.hash)));
        c
    }
}

/// What the person sees, and what is written if they say yes.
struct Review {
    id: String,
    number: u64,
    hash: Value,
    changes: Vec<Change>,
}

/// The same for the window.
#[derive(Debug, Serialize)]
pub struct Shown {
    number: u64, // of this look at it. 0: nothing can be applied
    refused: String,
    about: Vec<(String, String)>,
    whole: String,
    outside: String,
    new_packages: Vec<String>,
    other_packages: Vec<String>,
    notes: Vec<String>,
    left_out: Vec<(String, u64)>,
    changes: Vec<One>,
}

#[derive(Debug, Serialize)]
struct One {
    path: String,
    what: &'static str, // added, changed or deleted
    note: String,
    why: Vec<String>,
    before: Option<String>, // of a text
    after: Option<String>,
}

// As `Page` in live.rs of the sandbox.
#[derive(Debug, Deserialize, Serialize)]
pub struct Page {
    entries: Vec<Entry>,
    counts: Counts,
    late: bool, // the beginning is missing
    ended: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct Entry {
    n: u64,
    at: u64,
    kind: Seen,
    what: String,
    refused: bool,
    call: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Seen {
    Call,
    End,
    File,
    Program,
    Host,
    Question,
    Note,
    Other,
}

#[derive(Debug, Deserialize, Serialize)]
struct Counts {
    reads: u64,
    files: u64,
    programs: u64,
    hosts: u64,
    refused: u64,
}

#[derive(Deserialize)]
struct Listed {
    sandbox_id: String,
    agent: String,
    paused: Option<Value>,
}

// As `Offer` in channel.rs.
#[derive(Deserialize)]
struct Offer {
    hash: Value,
    changes: Vec<Offered>,
    whole: String,
    outside: String,
    new_packages: Vec<String>,
    other_packages: Vec<String>,
    notes: Vec<String>,
    left_out: Vec<(String, u64)>,
}

#[derive(Deserialize)]
struct Offered {
    path: String,
    to: Type,
    was: Option<Type>,
    mode: u32,
    size: u64,
    target: String,
    why: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Type {
    File,
    Directory,
    Link,
    Gone,
}

#[derive(Deserialize)]
struct Refused {
    why: String,
    about: Vec<(String, String)>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Raw {
    Text(String),
    B64(String),
}

/// As `Paused` in ipc.rs.
fn why_paused(code: &Value) -> String {
    match code.as_str() {
        Some("limit") => "It uses more disk space than it may.",
        Some("space") => "The disk of the sandbox is almost full.",
        Some("silent") => "The program that watches it does not answer.",
        Some("ask") => "It waits for your answer.",
        Some("flood") => "It had more questions than anybody can answer with care.",
        Some("alarm") => "Something looked like an attack.",
        _ => "The sandbox paused it.",
    }
    .into()
}

/// Seconds since 1970.
fn clock() -> i64 {
    (now() / 1000) as i64
}

fn as_text(raw: Vec<u8>) -> Option<String> {
    let text = String::from_utf8(raw).ok()?;
    (!text.contains('\0')).then_some(text)
}

/// Whether a link stays in the project, by its text alone.
fn stays(path: &str, target: &str) -> bool {
    let mut depth = Path::new(path).components().count().saturating_sub(1);
    !target.is_empty()
        && Path::new(target).components().all(|c| match c {
            Component::Normal(_) => {
                depth += 1;
                true
            }
            Component::ParentDir if depth > 0 => {
                depth -= 1;
                true
            }
            Component::CurDir => true,
            _ => false,
        })
}

impl Drop for Vm {
    fn drop(&mut self) {
        let mut child = lock(&self.child);
        let _ = child.kill(); // it may have ended
        let _ = child.wait();
    }
}

#[derive(Deserialize)]
struct Reply {
    id: Option<u64>,
    is: Value,
}

/// A question, as `Shown` in sandbox/crates/thrianta-cli/src/channel.rs.
#[derive(Deserialize)]
struct Asked {
    ask_id: String,
    agent: String,
    wants: String,
    kind: Kind,
    program: Option<String>,
    why: String,
    rules: Vec<String>,
    once: bool, // a yes is for one time only
}

fn read(mut from: impl BufRead, waiting: &Waiting) {
    loop {
        let mut line = vec![];
        match (&mut from).take(LONGEST).read_until(b'\n', &mut line) {
            Ok(_) if line.last() == Some(&b'\n') => {}
            _ => break, // the end, an error, or too long
        }
        let Ok(reply) = serde_json::from_slice::<Reply>(&line) else {
            break; // nothing of what follows can be trusted to be in order
        };
        if let Some(id) = reply.id
            && let Some(wait) = lock(waiting).as_mut().and_then(|w| w.remove(&id))
        {
            let _ = wait.send(reply.is); // whoever asked may have given up
        }
    }
    *lock(waiting) = None; // so nobody waits for an answer that cannot come
}

impl Vm {
    pub fn start(folder: &Path, project: &Path) -> io::Result<Self> {
        let mut c = Command::new(folder.join("thrianta-vm"));
        c.arg("--kernel").arg(folder.join("kernel"));
        c.arg("--system").arg(folder.join("system.img"));
        c.arg("--project").arg(project);
        c.args(["--channel", "--append", "loglevel=3 init=/init"]);
        Self::with(c, project)
    }

    fn with(mut c: Command, project: &Path) -> io::Result<Self> {
        let open = Project::open(project)?;
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let waiting = Waiting::new(Mutex::new(Some(HashMap::new())));
        let for_answers = waiting.clone();
        thread::spawn(move || read(BufReader::<ChildStdout>::new(from), &for_answers));
        Ok(Self {
            child: Mutex::new(child),
            to: Mutex::new(to),
            waiting,
            last: AtomicU64::new(0),
            project: open,
            name: project.display().to_string(),
            started: clock(),
            seen: Mutex::default(),
            shown: Mutex::default(),
            log: Mutex::default(),
        })
    }

    /// The answer comes through the receiver. An error there means that the VM is gone.
    pub fn send(&self, what: Value) -> io::Result<Receiver<Value>> {
        let id = self.last.fetch_add(1, Ordering::Relaxed) + 1;
        let (send, receive) = channel();
        lock(&self.waiting)
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .insert(id, send);
        writeln!(lock(&self.to), "{}", json!({ "id": id, "what": what }))?;
        Ok(receive)
    }

    /// The kind of the answer, and the answer.
    fn reply(&self, what: Value) -> Result<(String, Value), String> {
        let answer = self.send(what).map_err(|e| e.to_string())?;
        let is = answer.recv_timeout(SOON).map_err(|e| e.to_string())?;
        let (kind, value) = match is {
            Value::Object(o) => o.into_iter().next().unwrap_or_default(),
            Value::String(kind) => (kind, Value::Null),
            _ => Default::default(),
        };
        match (kind.as_str(), value.as_str()) {
            ("error", Some(e)) => Err(e.into()),
            ("", _) => Err("The sandbox gave a strange answer.".into()),
            _ => Ok((kind, value)),
        }
    }

    fn ask(&self, what: Value) -> Result<Value, String> {
        self.reply(what).map(|(_, value)| value)
    }

    fn content(&self, id: &str, one: &Offered) -> Result<Vec<u8>, String> {
        let raw = self.ask(json!({ "content": { "id": id, "path": one.path } }))?;
        let raw: Option<Raw> = serde_json::from_value(raw).map_err(|e| e.to_string())?;
        let raw = match raw {
            Some(Raw::Text(text)) => text.into_bytes(),
            Some(Raw::B64(text)) => STANDARD.decode(text).map_err(|e| e.to_string())?,
            // ponytail: up to 8 MB a file. In parts, if somebody needs more.
            None => {
                return Err(format!(
                    "{} is too large to be shown and applied here.",
                    one.path
                ));
            }
        };
        if raw.len() as u64 == one.size {
            Ok(raw)
        } else {
            Err(format!("{} is not what the sandbox said.", one.path))
        }
    }

    /// Gets the changes, to be shown. What the person had seen before cannot be
    /// applied any more.
    pub fn review(&self, id: &str) -> Result<Shown, String> {
        *lock(&self.shown) = None;
        let mut shown = Shown {
            number: 0,
            refused: String::new(),
            about: vec![],
            whole: String::new(),
            outside: String::new(),
            new_packages: vec![],
            other_packages: vec![],
            notes: vec![],
            left_out: vec![],
            changes: vec![],
        };
        let (kind, value) = self.reply(json!({ "review": id }))?;
        if kind == "refused" {
            let no: Refused = serde_json::from_value(value).map_err(|e| e.to_string())?;
            (shown.refused, shown.about) = (no.why, no.about);
            return Ok(shown);
        }
        let offer: Offer = serde_json::from_value(value).map_err(|e| e.to_string())?;
        (shown.whole, shown.left_out) = (offer.whole, offer.left_out);
        (shown.outside, shown.notes) = (offer.outside, offer.notes);
        (shown.new_packages, shown.other_packages) = (offer.new_packages, offer.other_packages);
        // A little earlier: it ran for a moment before it was seen.
        let since = lock(&self.seen).get(id).map_or(self.started, |s| *s) - 1;
        let (mut changes, mut together) = (vec![], 0);
        for one in offer.changes {
            let was = match self.project.look(&one.path) {
                Err(e) => {
                    shown.about.push((one.path, e.to_string()));
                    continue;
                }
                Ok(None) => None,
                Ok(Some((mark, changed))) => {
                    let folder = mark.kind == apply::Kind::Folder;
                    if one.was.is_none() && !(folder && one.to == Type::Directory) {
                        let why = "is new in the project since the agent started";
                        shown.about.push((one.path, why.into()));
                        continue;
                    }
                    if !folder && changed.0 >= since {
                        let why = "was changed since the agent started";
                        shown.about.push((one.path, why.into()));
                        continue;
                    }
                    Some(mark)
                }
            };
            if was.is_none() && one.was.is_some() && one.to != Type::Gone {
                let why = "was removed since the agent started";
                shown.about.push((one.path, why.into()));
                continue;
            }
            let to = match one.to {
                Type::File => To::File {
                    content: self.content(id, &one)?,
                    mode: one.mode,
                },
                Type::Directory => To::Folder,
                Type::Link if stays(&one.path, &one.target) => To::Link {
                    target: one.target.clone(),
                },
                Type::Link => {
                    let why = format!("is a link that leads out of the project, to {}", one.target);
                    shown.about.push((one.path, why));
                    continue;
                }
                Type::Gone => To::Gone,
            };
            if let To::File { content, .. } = &to {
                together += content.len();
                if together > MOST_TOGETHER {
                    return Err("These changes are too large to be shown here.".into());
                }
            }
            shown.changes.push(self.one(&one, &to, was)?);
            changes.push(Change {
                path: one.path,
                to,
                was,
            });
        }
        if !shown.about.is_empty() {
            shown.refused = "The project is not what the agent started from".into();
            return Ok(shown);
        }
        shown.number = self.last.fetch_add(1, Ordering::Relaxed) + 1;
        *lock(&self.shown) = Some(Review {
            id: id.into(),
            number: shown.number,
            hash: offer.hash,
            changes,
        });
        Ok(shown)
    }

    fn one(&self, one: &Offered, to: &To, was: Option<Mark>) -> Result<One, String> {
        let old = was.filter(|w| w.kind == apply::Kind::File);
        let before = match old {
            Some(_) => {
                let read = self.project.read(&one.path, LONGEST_SHOWN);
                read.map_err(|e| format!("{}: {e}", one.path))?
            }
            None => Some(vec![]),
        };
        let after = match to {
            To::File { content, .. } if content.len() as u64 > LONGEST_SHOWN => None,
            To::File { content, .. } => Some(content.clone()),
            _ => Some(vec![]),
        };
        let is_file = old.is_some() || matches!(to, To::File { .. });
        // Both or none: with one of them alone, it would look like all is new.
        let texts = before
            .and_then(as_text)
            .zip(after.and_then(as_text))
            .filter(|_| is_file);
        let mut note = match to {
            To::Folder => "folder".into(),
            To::Link { target } => format!("a link to {target}"),
            To::Gone if !is_file => "folder or link".into(),
            To::File { content, .. } if texts.is_none() => {
                format!(
                    "cannot be shown as text, {} KB",
                    content.len().div_ceil(1024)
                )
            }
            _ => String::new(),
        };
        if let To::File { mode, .. } = to
            && mode & 0o111 != 0
            && old.is_none_or(|w| w.mode & 0o111 == 0)
        {
            note = [note.as_str(), "can be started as a program"]
                .into_iter()
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
        }
        let (before, after) = texts.unzip();
        Ok(One {
            path: one.path.clone(),
            what: match (to, was) {
                (To::Gone, _) => "deleted",
                (_, None) => "added",
                _ => "changed",
            },
            note,
            why: one.why.clone(),
            before,
            after,
        })
    }

    /// The person said yes to exactly what they saw. Gives how many changes there were.
    pub fn apply(&self, id: &str, number: u64) -> Result<usize, String> {
        // Taken: a second click finds nothing.
        let review = lock(&self.shown)
            .take_if(|r| r.id == id && r.number == number)
            .ok_or("This is not what is shown any more. Look at it again.")?;
        // The yes is in the log before it has any effect.
        let (kind, value) = self.reply(json!({ "approve": { "id": id, "hash": review.hash } }))?;
        if kind != "approved" {
            return Err("The rules do not allow this any more, or the project was changed. Nothing was applied.".into());
        }
        let result = self.project.apply(id, &review.changes);
        let told = self.ask(json!({ "applied": { "id": id, "hash": review.hash,
            "changed": review.changes.len(), "approved": value, "worked": result.is_ok() } }));
        match (result, told) {
            (Ok(()), Ok(_)) => Ok(review.changes.len()),
            (Ok(()), Err(e)) => Err(format!(
                "All changes are in the project, but the log of the sandbox does not say so: {e}"
            )),
            (Err(f), _) if f.left.is_empty() => {
                Err(format!("Nothing was applied. {}: {}", f.path, f.why))
            }
            (Err(f), _) => Err(format!(
                "It failed at {}: {}. Not all could be put back: {}. The old files are in the folder .thrianta-{id} of the project.",
                f.path,
                f.why,
                f.left.join(", ")
            )),
        }
    }

    /// Throws the changes away. The project stays as it is.
    pub fn discard(&self, id: &str) -> Result<(), String> {
        *lock(&self.shown) = None;
        self.run(json!(["discard", id, "--yes"]))
    }

    /// Ends an agent now. Its changes stay, to be looked at.
    pub fn end(&self, id: &str) -> Result<(), String> {
        self.run(json!(["kill", id]))
    }

    /// Lets a paused agent go on, if what paused it is gone.
    pub fn resume(&self, id: &str) -> Result<(), String> {
        self.run(json!(["resume", id]))
    }

    /// What happened in a sandbox after entry `after`.
    pub fn live(&self, id: &str, after: u64) -> Result<Page, String> {
        let page = self.ask(json!({ "live": { "id": id, "after": after } }))?;
        serde_json::from_value(page).map_err(|e| e.to_string())
    }

    fn run(&self, args: Value) -> Result<(), String> {
        let done = self.ask(json!({ "run": args }))?;
        match done["code"].as_i64() {
            Some(0) => Ok(()),
            _ => Err(done["err"]
                .as_str()
                .unwrap_or("It did not work.")
                .trim()
                .into()),
        }
    }

    /// Shows the agents that run, and those that have ended lately.
    fn runs(&self, app: &App, list: Vec<Listed>) {
        let mut runs = app.change(|d| (d.view.runs.clone(), false));
        for r in runs.iter_mut().filter(|r| r.ended == 0) {
            if !list.iter().any(|s| s.sandbox_id == r.id) {
                (r.ended, r.paused) = (now(), String::new());
            }
        }
        for s in list {
            let paused = s.paused.as_ref().map(why_paused).unwrap_or_default();
            if let Some(r) = runs.iter_mut().find(|r| r.id == s.sandbox_id) {
                (r.paused, r.ended) = (paused, 0);
                continue;
            }
            lock(&self.seen)
                .entry(s.sandbox_id.clone())
                .or_insert_with(clock);
            // The VM remembers what happens from here on. Nobody needs the answer.
            let _ = self.send(json!({ "live": { "id": s.sandbox_id, "after": 0 } }));
            let run = Run {
                id: s.sandbox_id,
                agent: s.agent,
                project: self.name.clone(),
                since: now(),
                ended: 0,
                paused,
            };
            runs.insert(0, run);
        }
        // Never one that runs, however many there are.
        let mut n = 0;
        runs.retain(|r| {
            n += 1;
            r.ended == 0 || n <= RUNS
        });
        app.change(|d| {
            let new = d.view.runs != runs;
            d.view.runs = runs;
            ((), new)
        });
    }

    /// Notes new sandboxes, and shows those that are ready to be looked at.
    fn ready(&self, app: &App) -> Result<(), String> {
        let list = self.ask(json!({ "ask": { "type": "ListSandboxes" } }))?;
        let list = serde_json::from_value(list["sandboxes"].clone()).map_err(|e| e.to_string())?;
        self.runs(app, list);
        let kept: Vec<String> =
            serde_json::from_value(self.ask(json!("kept"))?).map_err(|e| e.to_string())?;
        let ready: Vec<_> = kept
            .into_iter()
            .map(|id| Ready {
                id,
                project: self.name.clone(),
            })
            .collect();
        app.change(|d| {
            let new = d.view.ready != ready;
            d.view.ready = ready;
            ((), new)
        });
        Ok(())
    }

    /// Checks the log soon, and not only once a minute.
    pub fn check_log(&self) {
        lock(&self.log).now = true;
    }

    /// Asks the daemon about its log, and shows the answer when it is there: it reads
    /// all of it, and questions must not wait for that.
    fn watch_log(
        &self,
        app: &App,
        asked: &mut Option<(Receiver<Value>, Instant)>,
        next: &mut Instant,
    ) {
        let Some((answer, since)) = asked else {
            let mut log = lock(&self.log);
            if log.now || Instant::now() >= *next {
                log.now = false;
                let seen = log.last.as_ref().map(|s| s.0);
                let question = json!({ "ask": { "type": "VerifyLog", "seen": seen } });
                *asked = self.send(question).ok().map(|a| (a, Instant::now()));
            }
            return;
        };
        let Ok(is) = answer.try_recv() else { return };
        // A long log takes long, and must not keep the Mac busy.
        *next = Instant::now() + LOG_EVERY.max(since.elapsed() * 20);
        *asked = None;
        let found = serde_json::from_value(is["answer"].clone()).map_err(|_| {
            let why = is["error"].as_str();
            why.unwrap_or("The sandbox could not read it.").into()
        });
        let check = lock(&self.log).judge(found, now());
        app.change(|d| {
            d.view.log = Some(check);
            ((), true)
        });
    }

    /// Brings the questions of the sandboxes to the person, and the answers back,
    /// until the VM is gone. Without an answer, the daemon in the VM says no.
    pub fn serve(&self, app: &App) -> String {
        let mut open: HashMap<String, (String, Receiver<Answer>)> = HashMap::new();
        let (mut log, mut next) = (None, Instant::now());
        let why = loop {
            self.watch_log(app, &mut log, &mut next);
            let asked = match self
                .ask(json!("asks"))
                .map(serde_json::from_value::<Vec<Asked>>)
            {
                Ok(Ok(asked)) => asked,
                Ok(Err(e)) => break e.to_string(),
                Err(e) => break e,
            };
            if let Err(e) = self.ready(app) {
                break e;
            }
            // The daemon does not wait any longer, or the sandbox has ended.
            open.retain(|ask, (id, _)| {
                let still = asked.iter().any(|a| a.ask_id == *ask);
                if !still {
                    app.change(|d| (d.withdraw(id, now()), true));
                }
                still
            });
            for a in asked {
                let ask = a.ask_id.clone();
                open.entry(ask).or_insert_with(|| {
                    app.change(|d| (d.ask(question(a, &self.name), now()), true))
                });
            }
            let mut said = vec![];
            for (ask, (_, answer)) in &open {
                match answer.try_recv() {
                    Ok(how) => said.push((ask.clone(), how)),
                    // Too many at once: this one is a no.
                    Err(TryRecvError::Disconnected) => said.push((ask.clone(), Answer::Deny)),
                    Err(TryRecvError::Empty) => {}
                }
            }
            for (ask, how) in said {
                open.remove(&ask);
                let scope = if how == Answer::Task { "task" } else { "once" };
                let yes = matches!(how, Answer::Once | Answer::Task);
                // An error means that it is not open any more, and that is a no.
                let _ = self.ask(json!({ "ask": {
                    "type": "ResolveAsk", "ask_id": ask, "approve": yes, "scope": scope } }));
            }
            // ponytail: asks four times a second. Let the VM tell instead if that costs battery.
            thread::sleep(Duration::from_millis(250));
        };
        for (id, _) in open.values() {
            app.change(|d| (d.withdraw(id, now()), true));
        }
        app.change(|d| {
            d.view.ready.clear();
            d.view.runs.clear();
            // With the VM, its log is gone. That it was changed is still worth knowing.
            let good = |l: &mut LogCheck| l.state != LogState::Changed;
            d.view.log.take_if(good);
            ((), true)
        });
        why
    }
}

fn question(a: Asked, project: &str) -> Question {
    let host = matches!(a.kind, Kind::Host);
    let (once, task) = if a.once {
        ("This one time. The next time you are asked again", "")
    } else if host {
        (
            "This connection, until 10 seconds after the first time",
            "Every connection to this host and port until the sandbox ends",
        )
    } else {
        (
            "This, until 10 seconds after the first time",
            "This, as often as it wants, until the sandbox ends",
        )
    };
    Question {
        id: String::new(),
        title: format!("{} wants to {}", a.agent, a.wants),
        what: a
            .program
            .map_or(a.wants, |p| format!("With the program {p}")),
        agent: a.agent,
        project: project.into(),
        kind: a.kind,
        why: a.why,
        rule: a.rules.join(", "),
        model: String::new(),
        once: once.into(),
        task: task.into(),
        before: vec![],
        ends: 0,
        key: String::new(), // the daemon remembers what is for the whole task
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn until<T>(what: &str, f: impl Fn() -> Option<T>) -> T {
        for _ in 0..1000 {
            if let Some(t) = f() {
                return t;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("never: {what}");
    }

    fn first(app: &App) -> Option<Question> {
        app.change(|d| (d.view.questions.first().cloned(), false))
    }

    /// Plays the VM: one question until it is answered, and says the answer on.
    const FAKE: &str = r#"
import json, sys
asks = [{"ask_id": "7", "sandbox_id": "1", "agent": "a", "wants": "delete x", "kind": "file",
         "program": None, "why": "w", "rules": ["r"], "seconds_left": 9, "once": False}]
for line in sys.stdin:
    q = json.loads(line)
    w = q["what"]
    if w != "asks" and "ask" in w and w["ask"]["type"] == "VerifyLog":
        r = {"answer": {"type": "Error", "error": "denied"}}
    elif w == "kept":
        r = {"kept": []}
    elif w != "asks" and "ask" in w and w["ask"]["type"] == "ListSandboxes":
        r = {"answer": {"type": "Sandboxes", "sandboxes": []}}
    elif w == "asks":
        r = {"asks": asks}
    elif "run" in w:
        break
    else:
        asks = [dict(asks[0], ask_id="8", wants=f"{w['ask']['ask_id']} {w['ask']['approve']} {w['ask']['scope']}")] if asks[0]["ask_id"] == "7" else []
        r = {"answer": {"type": "Done"}}
    print(json.dumps({"id": None, "is": {"error": "x"}}))
    print(json.dumps({"id": q["id"], "is": r}), flush=True)
"#;

    #[test]
    fn the_mac_remembers_the_log() {
        let answer = |good: u64, key: &str, seen: Option<&str>| {
            Ok(LogAnswer {
                good,
                hash: format!("h{good}"),
                broken: None,
                key: key.into(),
                signed: 1,
                seen: seen.map(Into::into),
            })
        };
        let known = || {
            let mut w = Witness::default();
            let c = w.judge(answer(9, "k", None), 1);
            assert_eq!((c.state, c.records, c.signed), (LogState::Good, 9, 1));
            w
        };
        let mut w = known();
        let c = w.judge(Err("busy".into()), 2);
        assert_eq!(c.state, LogState::Unknown);
        let c = w.judge(answer(20, "k", Some("h9")), 3);
        assert_eq!((c.state, c.records), (LogState::Good, 20));
        for bad in [
            answer(20, "other", Some("h9")),
            answer(20, "k", Some("x9")),
            answer(5, "k", None),
            answer(3, "k", None).map(|a| LogAnswer {
                broken: Some("line 4".into()),
                ..a
            }),
        ] {
            let mut w = known();
            let c = w.judge(bad, 2);
            assert!(c.state == LogState::Changed && !c.why.is_empty(), "{c:?}");
            // Repaired, or no answer any more: it was changed all the same.
            let again = w.judge(answer(20, "k", Some("h9")), 3);
            assert_eq!((again.state, &again.why, again.at), (c.state, &c.why, 3));
            assert_eq!(w.judge(Err("x".into()), 4).state, LogState::Changed);
        }
    }

    #[test]
    fn links_stay_in_the_project() {
        for (path, target, good) in [
            ("a", "b", true),
            ("a", "./b/../c", true),
            ("d/a", "../b", true),
            ("a", "../b", false),
            ("d/a", "../../b", false),
            ("a", "/etc", false),
            ("a", "", false),
            ("d/a", "../x/../../b", false),
        ] {
            assert_eq!(stays(path, target), good, "{path} -> {target}");
        }
    }

    #[test]
    fn a_question_from_the_vm_gets_its_answer() {
        let mut c = Command::new("python3");
        c.args(["-I", "-c", FAKE]);
        let (vm, app) = (Vm::with(c, &std::env::temp_dir()).unwrap(), App::default());
        thread::scope(|threads| {
            let ended = threads.spawn(|| vm.serve(&app));
            let q = until("the first question", || first(&app));
            assert_eq!(
                (q.title.as_str(), q.what.as_str()),
                ("a wants to delete x", "delete x")
            );
            app.change(|d| (d.answer(&q.id, Answer::Task, now()), true));
            let q = until("the next one", || first(&app).filter(|n| n.id != q.id));
            assert_eq!(q.what, "7 True task", "the answer arrived as it was given");
            // The VM ends: nobody waits, and no question stays on the screen.
            let gone = vm.send(json!({ "run": [] })).unwrap();
            assert!(gone.recv_timeout(SOON).is_err());
            ended.join().unwrap();
            assert!(first(&app).is_none());
            assert!(vm.send(json!("asks")).is_err());
        });
    }

    /// With a real VM: THRIANTA_TEST_VM=FOLDER cargo test -- --ignored
    #[test]
    #[ignore = "needs the files of the VM"]
    fn an_agent_in_the_real_vm_asks_here() {
        let folder = std::env::var_os("THRIANTA_TEST_VM").expect("THRIANTA_TEST_VM");
        let project = std::env::temp_dir().join(format!("thr-app-{}", std::process::id()));
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("kept"), "kept\n").unwrap();
        let (vm, app) = (
            Vm::start(Path::new(&folder), &project).unwrap(),
            App::default(),
        );
        /// If something is wrong here, the VM must not run on.
        struct End<'a>(&'a Vm);
        impl Drop for End<'_> {
            fn drop(&mut self) {
                let _ = lock(&self.0.child).kill();
            }
        }
        thread::scope(|threads| {
            let _end = End(&vm);
            threads.spawn(|| vm.serve(&app));
            for (how, end) in [(Answer::Deny, "kept\n"), (Answer::Once, "changed\n")] {
                let agent = vm
                    .send(json!({ "run": ["run", "--kind", "change", "--grant", "/run/grant.toml",
                        "--project", "/mnt/project", "--", "/bin/bash", "-c",
                        "cd /workspace; for i in 1 2 3; do echo changed >kept && break; sleep 0.5; done; cat kept"] }))
                    .unwrap();
                let q = until("the question", || first(&app));
                assert_eq!(q.title, "test wants to write to /workspace/kept");
                app.change(|d| (d.answer(&q.id, how, now()), true));
                // After a no, the agent tries again, and is asked about again.
                let done = until("the end", || {
                    if let Some(q) = first(&app) {
                        app.change(|d| (d.answer(&q.id, how, now()), true));
                    }
                    agent.try_recv().ok()
                });
                assert_eq!(done["ended"]["out"], end, "{done}");
            }
            // What both did is still there, though they have ended.
            let runs = app.change(|d| (d.view.runs.clone(), false));
            assert_eq!((runs.len(), runs[0].agent.as_str()), (2, "test"));
            let page = until("the end is seen", || {
                vm.live(&runs[0].id, 0).ok().filter(|p| p.ended)
            });
            let wrote = |e: &Entry| {
                e.kind == Seen::File && e.what.ends_with(" /workspace/kept") && !e.refused
            };
            assert!(page.entries.iter().any(wrote), "{page:?}");
            assert!(
                page.counts.files == 1 && page.entries.len() < 20,
                "{page:?}"
            );
            let no = vm.live(&runs[1].id, 0).unwrap();
            let refused = |e: &Entry| e.kind == Seen::Question && e.refused;
            assert!(no.entries.iter().any(refused), "{no:?}");
            assert!(no.counts.files == 0 && no.counts.refused > 0, "{no:?}");
            // From the first thing that the agent did.
            for p in [&page, &no] {
                assert!(
                    !p.late && p.entries[0].what.starts_with("/bin/bash -c cd"),
                    "{p:?}"
                );
            }
            assert!(vm.live(&"0".repeat(32), 0).is_err() && vm.end(&runs[0].id).is_err());
            // The changes of the second agent wait to be looked at, and nothing is in the project.
            let ready = until("the changes", || {
                app.change(|d| (d.view.ready.first().cloned(), false))
            });
            assert_eq!(std::fs::read(project.join("kept")).unwrap(), b"kept\n");
            assert!(vm.apply(&ready.id, 1).is_err(), "nobody has seen it");
            let old = vm.review(&ready.id).unwrap();
            let new = vm.review(&ready.id).unwrap();
            assert_eq!(new.refused, "", "{new:?}");
            let one = &new.changes[0];
            assert_eq!(
                (new.changes.len(), one.path.as_str(), one.what),
                (1, "kept", "changed")
            );
            assert_eq!(
                (one.before.as_deref(), one.after.as_deref()),
                (Some("kept\n"), Some("changed\n"))
            );
            assert!(
                vm.apply(&ready.id, old.number).is_err(),
                "not the one that is shown"
            );
            assert_eq!(vm.apply(&ready.id, new.number), Ok(1));
            assert_eq!(std::fs::read(project.join("kept")).unwrap(), b"changed\n");
            assert!(vm.apply(&ready.id, new.number).is_err(), "a second click");
            until("nothing is left of it", || {
                app.change(|d| (d.view.ready.is_empty().then_some(()), false))
            });

            // The person ends an agent.
            let long = vm
                .send(
                    json!({ "run": ["run", "--kind", "change", "--grant", "/run/grant.toml",
                    "--project", "/mnt/project", "--", "/bin/sleep", "600"] }),
                )
                .unwrap();
            let id = until("it runs", || {
                let runs = app.change(|d| (d.view.runs.clone(), false));
                runs.iter().find(|r| r.ended == 0).map(|r| r.id.clone())
            });
            vm.end(&id).unwrap();
            long.recv_timeout(SOON).unwrap();
            until("it is shown as ended", || {
                let runs = app.change(|d| (d.view.runs.clone(), false));
                runs.iter().find(|r| r.id == id && r.ended > 0).map(drop)
            });

            // Hidden dangers, a change of the person meanwhile, and throwing it away.
            let run = |script: &str| {
                vm.ask(
                    json!({ "run": ["run", "--kind", "change", "--grant", "/run/grant.toml",
                    "--project", "/mnt/project", "--", "/bin/bash", "-c", script] }),
                )
                .unwrap()
            };
            std::fs::write(project.join("mine"), "1").unwrap();
            thread::sleep(Duration::from_secs(3));
            let done = run(
                "cd /workspace; mkdir .VSCODE; echo {} >.VSCODE/tasks.json; echo 2 >mine; echo '{\"dependencies\":{\"left-pad\":\"1.3.0\"}}' >package.json; sleep 1",
            );
            assert_eq!(done["code"], 0, "{done}");
            let id = until("the next ones", || {
                app.change(|d| (d.view.ready.first().map(|r| r.id.clone()), false))
            });
            let seen = vm.review(&id).unwrap();
            let tasks = seen.changes.iter().find(|c| c.path == ".VSCODE/tasks.json");
            assert!(!tasks.expect("the file").why.is_empty(), "{seen:?}");
            let new = &seen.new_packages;
            assert!(new.len() == 1 && new[0].contains("left-pad"), "{seen:?}");
            std::fs::write(project.join("mine"), "3").unwrap();
            assert!(
                vm.apply(&id, seen.number).is_err(),
                "it was changed after it was shown"
            );
            assert_eq!(std::fs::read(project.join("mine")).unwrap(), b"3");
            assert!(!project.join(".vscode").exists());
            let late = vm.review(&id).unwrap();
            assert!(late.number == 0 && !late.refused.is_empty(), "{late:?}");
            vm.discard(&id).unwrap();
            until("it is gone", || {
                app.change(|d| (d.view.ready.is_empty().then_some(()), false))
            });
            assert!(vm.review(&id).is_err());
            // The log is good, until root in the VM changes a word in it.
            let log = || app.change(|d| (d.view.log.clone(), false));
            let first = until("the log is checked", log);
            assert_eq!(first.state, LogState::Good, "{first:?}");
            vm.check_log();
            let next = until("it is checked again", || log().filter(|l| l.at > first.at));
            assert!(
                next.state == LogState::Good && next.records > first.records,
                "{next:?}"
            );
            run("touch /workspace/change-the-log; sleep 1");
            vm.check_log();
            let bad = until("it is seen", || log().filter(|l| l.at > next.at));
            assert_eq!(bad.state, LogState::Changed, "{bad:?}");
            // Found while reading, or already set aside by the daemon.
            let said = bad.why.contains("line 3") || bad.why.contains("changed the audit log");
            assert!(said, "{bad:?}");
        });
        std::fs::remove_dir_all(project).unwrap();
    }
}
