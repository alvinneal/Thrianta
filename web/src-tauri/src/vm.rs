//! The Linux VM that the sandbox runs in on a Mac (sandbox/docs/MAC.md). The
//! program `thrianta-vm` starts it, and is the only way to it: a pipe that only
//! it and this app have. If one of them ends, the VM ends.
//!
//! Only for development so far, with `--sandbox FOLDER PROJECT`: the kernel and
//! the system in the folder are not yet ones that we can ship.

use crate::desk::{Answer, Kind, Question};
use crate::{App, lock, now};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};

const LONGEST: u64 = 16 << 20; // bytes in an answer. What the VM says is not trusted.
const SOON: Duration = Duration::from_secs(20);

/// The question ids that wait for an answer. `None`: the VM is gone.
type Waiting = Arc<Mutex<Option<HashMap<u64, Sender<Value>>>>>;

pub struct Vm {
    child: Mutex<Child>,
    to: Mutex<ChildStdin>,
    waiting: Waiting,
    last: AtomicU64,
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
        Self::with(c)
    }

    fn with(mut c: Command) -> io::Result<Self> {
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

    fn ask(&self, what: Value) -> Result<Value, String> {
        let answer = self.send(what).map_err(|e| e.to_string())?;
        let mut is = answer.recv_timeout(SOON).map_err(|e| e.to_string())?;
        match is.get("error").and_then(Value::as_str) {
            Some(e) => Err(e.into()),
            None => Ok(is.as_object_mut().map_or(Value::Null, |o| {
                std::mem::take(o)
                    .into_iter()
                    .next()
                    .map_or(Value::Null, |(_, v)| v)
            })),
        }
    }

    /// Brings the questions of the sandboxes to the person, and the answers back,
    /// until the VM is gone. Without an answer, the daemon in the VM says no.
    pub fn serve(&self, app: &App, project: &str) -> String {
        let mut open: HashMap<String, (String, Receiver<Answer>)> = HashMap::new();
        let why = loop {
            let asked = match self
                .ask(json!("asks"))
                .map(serde_json::from_value::<Vec<Asked>>)
            {
                Ok(Ok(asked)) => asked,
                Ok(Err(e)) => break e.to_string(),
                Err(e) => break e,
            };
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
                open.entry(ask)
                    .or_insert_with(|| app.change(|d| (d.ask(question(a, project), now()), true)));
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
        why
    }
}

fn question(a: Asked, project: &str) -> Question {
    let host = matches!(a.kind, Kind::Host);
    let (once, task) = if host {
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
         "program": None, "why": "w", "rules": ["r"], "seconds_left": 9}]
for line in sys.stdin:
    q = json.loads(line)
    w = q["what"]
    if w == "asks":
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
    fn a_question_from_the_vm_gets_its_answer() {
        let mut c = Command::new("python3");
        c.args(["-I", "-c", FAKE]);
        let (vm, app) = (Vm::with(c).unwrap(), App::default());
        thread::scope(|threads| {
            let ended = threads.spawn(|| vm.serve(&app, "p"));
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
        thread::scope(|threads| {
            threads.spawn(|| vm.serve(&app, "p"));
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
            let mut child = lock(&vm.child);
            child.kill().unwrap();
        });
        assert_eq!(std::fs::read(project.join("kept")).unwrap(), b"kept\n");
        std::fs::remove_dir_all(project).unwrap();
    }
}
