//! `channel`: the line between the app on a Mac and the daemon in its VM (docs/MAC.md).
//!
//! One question per line on standard input, one answer per line on standard output, both
//! JSON, matched by a number. Each question has a thread of its own, so an agent that runs
//! does not hold up the answer to what it asks. It runs as the user and can do what the
//! user can; whoever holds the other end of the line is trusted like the user.

use crate::{
    commit::{notes, packages, reason},
    live,
    sandbox::ask,
};
use rustix::fs::FileType;
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::ffi::OsStrExt as _,
    path::Path,
    process::{Command, ExitCode, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use thrianta_common::{
    bytes::RawBytes,
    escape::{ascii_json, escape, escape_str},
    id::{AskId, SandboxId},
    ipc::{Ask, Outcome, Request, Response},
    request::{SlowPathRequest, Verdict, describe},
};
use thrianta_run::{Choice, Facts, Item, Refusal, Review, To};

/// Of each output of a command. The rest is dropped, and `cut` says so.
const MAX_OUTPUT: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    id: u64,
    what: What,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum What {
    /// For the daemon.
    Ask(Request),
    /// The open questions, in words. So there is one place that escapes names (SEC-14).
    Asks,
    /// What happened in a sandbox after entry `after` (`live.rs`).
    Live { id: SandboxId, after: u64 },
    /// The sandboxes that have ended and left changes.
    Kept,
    /// The changes of one, to be shown.
    Review(SandboxId),
    /// The new content of one of its files.
    Content { id: SandboxId, path: String },
    /// The user said yes to exactly the changes with this hash. The Mac applies them itself:
    /// the VM cannot write to the project.
    Approve { id: SandboxId, hash: [u8; 32] },
    /// What became of them.
    Applied {
        id: SandboxId,
        hash: [u8; 32],
        changed: u32,
        approved: u32,
        worked: bool,
    },
    /// The arguments of a `thrianta-sandbox`.
    Run(Vec<String>),
}

#[derive(Serialize)]
struct Reply {
    /// `None`: the question could not be read.
    id: Option<u64>,
    is: Is,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Is {
    Answer(Response),
    Asks(Vec<Shown>),
    Live(live::Page),
    Kept(Vec<SandboxId>),
    Review(Offer),
    /// Why nothing of it can be applied, and which changes that is about.
    Refused {
        why: &'static str,
        about: Vec<(String, String)>,
    },
    /// `None`: too large.
    Content(Option<RawBytes>),
    /// How many of the changes needed a yes.
    Approved(u32),
    Done,
    /// `code` is `None` if a signal ended it.
    Ended {
        code: Option<i32>,
        out: String,
        err: String,
        cut: bool,
    },
    Error(String),
}

/// An open question, ready to be shown.
#[derive(Serialize)]
struct Shown {
    ask_id: AskId,
    sandbox_id: SandboxId,
    agent: String,
    wants: String,
    kind: &'static str,
    program: Option<String>,
    why: String,
    rules: Vec<String>,
    seconds_left: u32,
    /// IR-15: a yes is for this one time only.
    once: bool,
}

impl From<Ask> for Shown {
    fn from(a: Ask) -> Self {
        Self {
            ask_id: a.ask_id,
            sandbox_id: a.sandbox_id,
            agent: escape_str(&a.agent),
            wants: describe(&a.requests),
            kind: match a.requests.first() {
                Some(SlowPathRequest::Egress { .. }) => "host",
                Some(SlowPathRequest::Exec { .. }) => "program",
                Some(
                    SlowPathRequest::File { .. }
                    | SlowPathRequest::Commit { .. }
                    | SlowPathRequest::Whole { .. },
                )
                | None => "file",
            },
            program: a
                .program
                .filter(|p| !p.0.is_empty())
                .map(|p| escape(&p.0, usize::MAX)),
            why: escape_str(&a.explanation),
            rules: a.rules.iter().map(|r| escape_str(r)).collect(),
            seconds_left: a.seconds_left,
            once: a.once,
        }
    }
}

/// Changes that can be applied.
#[derive(Serialize)]
struct Offer {
    hash: [u8; 32],
    changes: Vec<Offered>,
    /// Why all of it together needs a yes. Empty: it does not.
    whole: String,
    /// IR-10: what is outside of the task's scope, in lines. If there is some, the user has
    /// to see it before a yes.
    outside: String,
    new_packages: Vec<String>,
    other_packages: Vec<String>,
    /// What rules want to have said.
    notes: Vec<String>,
    /// Directories that tools can make again, and how many files are in them.
    left_out: Vec<(String, u64)>,
}

#[derive(Serialize)]
struct Offered {
    /// Below the project, not escaped: it is the name that the file gets.
    path: String,
    to: Kind,
    /// If it was there before.
    was: Option<Kind>,
    mode: u32,
    size: u64,
    /// Of a link.
    target: String,
    /// Why this one needs a yes of its own, escaped. Empty: it does not.
    why: Vec<String>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    File,
    Directory,
    Link,
    Gone,
}

fn offer(r: &Review) -> Result<Offer, String> {
    let changes = r.set.items.iter().zip(&r.facts);
    let [new_packages, other_packages] = packages(&r.set, &r.facts);
    let outside = r.whole.noted.outside.lines().map(escape_str);
    Ok(Offer {
        hash: r.set.hash,
        changes: changes.map(offered).collect::<Result<_, _>>()?,
        whole: match r.whole.verdict {
            Verdict::Allow => String::new(),
            _ => reason(&r.whole),
        },
        outside: outside.collect::<Vec<_>>().join("\n"),
        new_packages,
        other_packages,
        notes: notes(&r.set, &r.facts, &r.whole),
        left_out: (r.set.left_out.iter())
            .map(|(p, n)| (shown(p), *n))
            .collect(),
    })
}

fn shown(path: &Path) -> String {
    escape(path.as_os_str().as_bytes(), usize::MAX)
}

fn offered((item, facts): (&Item, &Facts)) -> Result<Offered, String> {
    let text = |raw: &[u8]| {
        let text = std::str::from_utf8(raw).map(str::to_owned);
        text.map_err(|_| format!("a Mac cannot have this name: {}", shown(&item.path)))
    };
    let (to, mode, size, target) = match &item.to {
        To::File { mode, size, .. } => (Kind::File, *mode, *size, String::new()),
        To::Directory { mode } => (Kind::Directory, *mode, 0, String::new()),
        To::Link { target } => (Kind::Link, 0, 0, text(target)?),
        To::Gone => (Kind::Gone, 0, 0, String::new()),
    };
    let mut why = Vec::new();
    if let Some(entry) = &facts.sensitive {
        why.push(format!(
            "It can make your computer run something, or tells agents what to do ({})",
            escape_str(entry)
        ));
    } else if facts.reviewed.verdict != Verdict::Allow {
        why.push(reason(&facts.reviewed));
    }
    if facts.grant {
        let what = "It is or was a grant, which says what an agent may do";
        why.push(what.into());
    }
    for (line, what) in &facts.secrets {
        why.push(format!("Line {line} looks like {what}"));
    }
    if facts.more_secrets > 0 {
        why.push(format!("{} more lines like that", facts.more_secrets));
    }
    Ok(Offered {
        path: text(item.path.as_os_str().as_bytes())?,
        to,
        was: item.before.map(|b| match b.kind {
            FileType::Directory => Kind::Directory,
            FileType::Symlink => Kind::Link,
            _ => Kind::File,
        }),
        mode,
        size,
        target,
        why,
    })
}

fn review(id: SandboxId) -> Result<Result<Review, Is>, String> {
    let review = thrianta_run::review(id, Choice::default()).map_err(|e| e.to_string())?;
    let list = |all: &[thrianta_run::Problem]| {
        let one = |p: &thrianta_run::Problem| (shown(&p.path), escape_str(&p.why));
        all.iter().map(one).collect()
    };
    Ok(review.map_err(|refusal| match refusal {
        Refusal::Changes(all) => Is::Refused {
            why: "These changes cannot be applied",
            about: list(&all),
        },
        Refusal::Conflicts(all) => Is::Refused {
            why: "The project was changed since the agent started",
            about: list(&all),
        },
        Refusal::Rules(all) => Is::Refused {
            why: "The rules of the task do not allow these changes",
            about: all.iter().map(|(p, r)| (shown(p), reason(r))).collect(),
        },
    }))
}

/// Those that left changes and do not run any more.
fn kept() -> Result<Vec<SandboxId>, String> {
    let Response::Sandboxes { sandboxes } = ask(&Request::ListSandboxes {})? else {
        return Err("unexpected answer from the daemon".into());
    };
    let runs = |id| sandboxes.iter().any(|s| s.sandbox_id == id);
    let all = thrianta_run::kept().map_err(|e| e.to_string())?;
    let ids = all.iter().map(|m| m.sandbox_id);
    Ok(ids.filter(|id| !runs(*id)).collect())
}

/// Only if it is still what the user has seen.
fn approve(id: SandboxId, hash: [u8; 32]) -> Result<Is, String> {
    let review = match review(id)? {
        Ok(review) => review,
        Err(refused) => return Ok(refused),
    };
    if review.set.hash != hash {
        return Err("the changes are not what was shown any more".into());
    }
    review
        .hand_over()
        .map(Is::Approved)
        .map_err(|e| e.to_string())
}

fn answer(what: What) -> Result<Is, String> {
    let text = |e: thrianta_run::RunError| e.to_string();
    match what {
        What::Ask(request) => ask(&request).map(Is::Answer),
        What::Asks => match ask(&Request::ListAsks {})? {
            Response::Asks { asks } => Ok(Is::Asks(asks.into_iter().map(Shown::from).collect())),
            _ => Err("unexpected answer from the daemon".into()),
        },
        What::Live { id, after } => live::since(id, after)
            .map(Is::Live)
            .ok_or_else(|| "the sandbox does not run".into()),
        What::Kept => kept().map(Is::Kept),
        What::Review(id) => match review(id)? {
            Ok(review) => offer(&review).map(Is::Review),
            Err(refused) => Ok(refused),
        },
        What::Content { id, path } => {
            let content = thrianta_run::content(id, &crate::commit::below(Path::new(&path))?);
            Ok(Is::Content(content.map_err(text)?.map(RawBytes)))
        }
        What::Approve { id, hash } => approve(id, hash),
        What::Applied {
            id,
            hash,
            changed,
            approved,
            worked,
        } => {
            let outcome = if worked {
                Outcome::Applied {
                    changed,
                    approved,
                    all: true,
                }
            } else {
                Outcome::Failed { partly: false }
            };
            thrianta_run::handed_over(id, outcome, hash).map_err(text)?;
            Ok(Is::Done)
        }
        What::Run(args) if args.first().is_some_and(|a| a == "run") => {
            let off = AtomicBool::new(false);
            thread::scope(|threads| {
                // Without it, the app follows a little later, and sees that.
                threads.spawn(|| live::next(&off));
                let is = command(&args).map_err(|e| e.to_string());
                off.store(true, Ordering::Relaxed);
                is
            })
        }
        What::Run(args) => command(&args).map_err(|e| e.to_string()),
    }
}

pub fn run() -> Result<ExitCode, String> {
    let from = BufReader::new(Port(std::io::stdin().lock()));
    serve(from, std::io::stdout(), |what| {
        answer(what).unwrap_or_else(Is::Error)
    })
    .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

/// The device in the VM gives 0 bytes now and then although more follows, also in the middle
/// of a line. It is the end only if it stays like that.
struct Port<R>(R);

impl<R: Read> Read for Port<R> {
    fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
        for _ in 0..100 {
            match self.0.read(to)? {
                0 if !to.is_empty() => thread::sleep(Duration::from_millis(5)),
                n => return Ok(n),
            }
        }
        Ok(0)
    }
}

/// Until the other end is gone.
fn serve(
    from: impl BufRead,
    to: impl Write + Send,
    answer: impl Fn(What) -> Is + Sync,
) -> std::io::Result<()> {
    let to = Mutex::new(to);
    let reply = |id, is| {
        let line = serde_json::to_string(&Reply { id, is }).unwrap_or_default();
        let mut to = to.lock().unwrap_or_else(|e| e.into_inner());
        // If nobody listens any more, the loop below ends as well.
        let _ = writeln!(to, "{}", ascii_json(&line)).and_then(|()| to.flush());
    };
    thread::scope(|threads| {
        for line in from.lines() {
            match serde_json::from_str::<Question>(&line?) {
                Ok(q) => {
                    let (reply, answer) = (&reply, &answer);
                    threads.spawn(move || reply(Some(q.id), answer(q.what)));
                }
                Err(e) => reply(None, Is::Error(e.to_string())),
            }
        }
        Ok(())
    })
}

fn command(args: &[String]) -> std::io::Result<Is> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let (out, err) = thread::scope(|threads| {
        let err = threads.spawn(|| read(err));
        (read(out), err.join().unwrap_or_default())
    });
    Ok(Is::Ended {
        code: child.wait()?.code(),
        cut: out.1 || err.1,
        out: out.0,
        err: err.0,
    })
}

/// All of it, so that the command does not hang on a full pipe, but keeps only the start.
fn read(from: Option<impl Read>) -> (String, bool) {
    let Some(mut from) = from else {
        return Default::default();
    };
    let mut kept = Vec::new();
    // What cannot be read ends here, and the exit status tells more.
    let _ = from.by_ref().take(MAX_OUTPUT).read_to_end(&mut kept);
    let more = std::io::copy(&mut from, &mut std::io::sink()).unwrap_or(0);
    (String::from_utf8_lossy(&kept).into_owned(), more > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn a_long_question_holds_up_no_other() {
        let from = "{\"id\":1,\"what\":{\"run\":[\"slow\"]}}\n\
                    no json\n\
                    {\"id\":2,\"what\":{\"ask\":{\"type\":\"ListAsks\"}}}\n\
                    {\"id\":3,\"what\":{\"run\":[]},\"more\":1}\n";
        let mut to = Vec::new();
        let (done, wait) = mpsc::channel();
        let wait = Mutex::new(wait);
        serve(from.as_bytes(), &mut to, |what| match what {
            // Only goes on once the later question was answered.
            What::Run(args) => {
                wait.lock().unwrap().recv().unwrap();
                Is::Error(format!("{args:?}\n\u{202e}"))
            }
            What::Ask(request) => {
                assert_eq!(request, Request::ListAsks {});
                done.send(()).unwrap();
                Is::Answer(Response::Asks { asks: vec![] })
            }
            _ => Is::Done,
        })
        .unwrap();
        let to = String::from_utf8(to).unwrap();
        assert!(to.is_ascii());
        let lines: Vec<serde_json::Value> = to
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4, "{to}");
        let of = |id: Option<u64>| lines.iter().filter(move |l| l["id"].as_u64() == id);
        assert_eq!(of(None).count(), 2);
        assert_eq!(of(Some(2)).next().unwrap()["is"]["answer"]["type"], "Asks");
        let slow = of(Some(1)).next().unwrap()["is"]["error"].as_str();
        assert_eq!(slow, Some("[\"slow\"]\n\u{202e}"));
    }

    #[test]
    fn a_name_cannot_hide_what_is_asked() {
        let ask = serde_json::json!({
            "ask_id": "00000000000000000000000000000001",
            "sandbox_id": "00000000000000000000000000000002",
            "agent": "a\u{202e}", "program": {"text": "/bin/\u{1b}[2Ksh"}, "rules": ["r"],
            "requests": [{"type": "file", "action": "delete", "path": {"text": "/workspace/\u{202e}gpj.exe"},
                          "directory": false, "setid": false}],
            "explanation": "x\ny", "seconds_left": 9,"once":true,
        });
        let shown = Shown::from(serde_json::from_value::<Ask>(ask).unwrap());
        assert_eq!(shown.wants, r"delete /workspace/\u{202e}gpj.exe");
        assert_eq!((shown.agent.as_str(), shown.kind), (r"a\u{202e}", "file"));
        assert_eq!(shown.program.as_deref(), Some(r"/bin/\x1b[2Ksh"));
        assert!(!shown.why.contains('\n'));
    }

    #[test]
    fn nothing_for_a_moment_is_not_the_end() {
        struct Gaps(Vec<&'static [u8]>);
        impl Read for Gaps {
            fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
                match self.0.pop() {
                    Some(mut part) => part.read(to),
                    None => Ok(0),
                }
            }
        }
        let port = Port(Gaps(vec![b"\nc", b"", b"b", b"", b"a", b""]));
        let lines: Vec<_> = BufReader::new(port).lines().map(Result::unwrap).collect();
        assert_eq!(lines, ["ab", "c"]);
    }

    #[test]
    fn long_output_is_cut_and_read_to_the_end() {
        let long = vec![b'x'; 3 << 20];
        let (kept, cut) = read(Some(long.as_slice()));
        assert_eq!((kept.len() as u64, cut), (MAX_OUTPUT, true));
        assert_eq!(read(Some(&b"a\xff"[..])), ("a\u{fffd}".into(), false));
    }
}
