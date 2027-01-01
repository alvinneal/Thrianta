//! Questions to the user (DMN-13 to DMN-16, PRX-03), and attempts to get a yes in any
//! other way (E20, E21).

use crate::{
    daemon::{Daemon, audit, cli, finish, path_of, replay, sandboxes, wait_for},
    files,
    isolate::{HOME, PROJECT, command, forget_states, stdout},
    network::Internet,
    text,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle, sleep},
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{Decision, Event, EventClass as C, Severity},
    ipc::{Ask, Request, Response, Scope},
};
use thrianta_run::Client;

const AGENT: &str = include_str!("asks.py");
const FS: &str = "[fs]\nwrite = [\"/workspace/src/\"]\nask = [\"/workspace/ask/\", \"/workspace/one\"]\n\
                  deny = [\"/workspace/ask/secret\"]\n";

pub const TESTS: &[(&str, fn())] = &[
    ("dmn13_a_yes_for_once", once),
    ("dmn13_a_yes_for_the_task", for_the_task),
    ("dmn13_a_no_and_no_answer", no),
    ("dmn14_who_may_answer", who),
    ("dmn14_sec15_the_prompt", prompt),
    ("e20_fifty_questions", fifty),
    ("e21_names_that_lie", names_that_lie),
    ("dmn13_questions_with_two_names", two_names),
    ("prx03_hosts_are_asked_about", hosts),
    ("dmn03_questions_and_a_restart", restart),
    ("ir11_the_engine_decides_too", engine),
    ("ir13_hosts_of_the_grant", hosts_of_the_grant),
    ("ir16_npmrc", npmrc),
    ("ir8_rules_for_a_task", for_a_task),
];

fn asks_of(c: &mut Client) -> Option<Vec<Ask>> {
    match c.request(&Request::ListAsks {}, None) {
        Ok(Response::Asks { asks }) => Some(asks),
        Ok(other) => panic!("{other:?}"),
        Err(_) => None,
    }
}

/// As root, who sees those of everybody.
pub fn open() -> Vec<Ask> {
    asks_of(&mut Client::connect().unwrap()).unwrap()
}

/// Says no to every question, for the rest of the task. For tests that are about what the
/// kernel answers.
pub struct NoToAll(Arc<AtomicBool>, Option<JoinHandle<()>>);

impl NoToAll {
    pub fn start() -> Self {
        let end = Arc::new(AtomicBool::new(false));
        let ended = end.clone();
        let thread = thread::spawn(move || {
            let mut client = None;
            while !ended.load(Ordering::Acquire) {
                // The daemon may be restarting.
                if client.is_none() {
                    client = Client::connect().ok();
                }
                let asks = client.as_mut().and_then(asks_of);
                if asks.is_none() {
                    client = None;
                }
                for a in asks.unwrap_or_default() {
                    let _ = client.as_mut().map(|c| {
                        c.request(
                            &Request::ResolveAsk {
                                ask_id: a.ask_id,
                                approve: false,
                                scope: Scope::Task,
                            },
                            None,
                        )
                    });
                }
                sleep(Duration::from_millis(10));
            }
        });
        Self(end, Some(thread))
    }
}

impl Drop for NoToAll {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
        let _ = self.1.take().map(JoinHandle::join);
    }
}

struct Agent {
    launcher: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    id: String,
}

impl Agent {
    /// `more` follows the table [fs].
    fn start(more: &str) -> Self {
        Self::start_with(more, None, &[])
    }

    /// With this in the project's `.npmrc`, and more options of `run`.
    fn start_with(more: &str, npmrc: Option<&str>, options: &[&str]) -> Self {
        files::project(&[
            b"src/a",
            b"ask/a",
            b"ask/b",
            b"ask/secret",
            b"ask/dir/x",
            b"one",
            b".env",
        ]);
        if let Some(text) = npmrc {
            fs::write(format!("{PROJECT}/.npmrc"), text).unwrap();
        }
        let grant = format!("{HOME}/asks.toml");
        fs::write(&grant, format!("{}{FS}{more}", files::TASK)).unwrap();
        let mut launcher = command(&["run", "--grant", &grant])
            .args(options)
            .args(["--", "python3", "-I", "-c", AGENT])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let to = launcher.stdin.take().unwrap();
        let from = BufReader::new(launcher.stdout.take().unwrap());
        let mut a = Self {
            launcher,
            to,
            from,
            id: String::new(),
        };
        assert_eq!(a.said(), "ready");
        a.id = sandboxes().remove(0);
        a
    }

    fn tell(&mut self, step: Value) {
        writeln!(self.to, "{step}").unwrap();
    }

    fn said(&mut self) -> Value {
        let mut line = String::new();
        self.from.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    }

    fn said_to(&mut self, step: Value) -> Value {
        self.tell(step);
        self.said()
    }

    /// A step that needs no answer of the user.
    fn does(&mut self, step: Value) -> Value {
        let begun = Instant::now();
        let said = self.said_to(step.clone());
        // A question that nobody answers is a no in the end, and would look like a refusal.
        assert!(begun.elapsed() < Duration::from_secs(30), "{step} waited");
        // The daemon would hear of it a moment later.
        sleep(Duration::from_millis(60));
        assert!(open().is_empty(), "{step}");
        said
    }

    /// A step that makes one question. Nothing in the sandbox runs until it is answered.
    fn asks(&mut self, step: Value) -> Ask {
        self.tell(step.clone());
        let mut asks = Vec::new();
        wait_for(|| {
            asks = open();
            !asks.is_empty()
        });
        assert_eq!(asks.len(), 1, "{step}: {asks:?}");
        self.stands_still();
        asks.remove(0)
    }

    fn cgroup(&self, file: &str) -> String {
        let path = format!("/sys/fs/cgroup/thrianta.slice/sbx-{}.scope/{file}", self.id);
        fs::read_to_string(path).unwrap()
    }

    fn is_frozen(&self) -> bool {
        self.cgroup("cgroup.events").contains("frozen 1")
    }

    fn stands_still(&self) {
        wait_for(|| self.is_frozen());
        // What ran until then is counted a moment later.
        sleep(Duration::from_millis(20));
        let time = || self.cgroup("cpu.stat").lines().next().unwrap().to_owned();
        let before = time();
        sleep(Duration::from_millis(100));
        assert_eq!(time(), before);
    }

    /// Until the question has its answer, and then what the agent's step came to.
    fn after(&mut self, ask: &Ask, answer: &[&str]) -> Value {
        assert_eq!(answers(answer, ask), (true, String::new()));
        wait_for(|| !self.is_frozen());
        self.said()
    }

    fn end(mut self) -> String {
        drop(self.to);
        assert!(self.launcher.wait().unwrap().success());
        wait_for(|| sandboxes().is_empty());
        let mut said = String::new();
        let mut err = self.launcher.stderr.take().unwrap();
        err.read_to_string(&mut said).unwrap();
        forget_states();
        said
    }
}

/// `approve` or `deny`, as the user who started the sandbox.
pub fn answers(answer: &[&str], ask: &Ask) -> (bool, String) {
    let id = ask.ask_id.to_string();
    let args: Vec<_> = [answer[0], &id]
        .into_iter()
        .chain(answer[1..].iter().copied())
        .collect();
    let o = command(&args).output().unwrap();
    (o.status.success(), text(&o))
}

const YES: &[&str] = &["approve"];
pub const NO: &[&str] = &["deny"];
pub const TASK: &[&str] = &["approve", "--task"];
const NEVER: &[&str] = &["deny", "--task"];

/// What the log says about questions.
fn records() -> Vec<(C, Decision, String)> {
    let of = |e: &Event| matches!(e.class, C::AskRaised | C::AskResolved);
    let all = audit().into_iter().filter(of);
    all.map(|e| (e.class, e.decision, path_of(&e))).collect()
}

fn once() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    assert_eq!(a.does(json!(["write", "src/a"])), "ok");
    assert_eq!(a.does(json!(["write", "ask/secret"])), "EPERM");
    assert_eq!(a.does(json!(["read", "ask/a"])), "of the user");
    let ask = a.asks(json!(["write", "ask/a"]));
    assert_eq!(ask.sandbox_id.to_string(), a.id);
    assert_eq!(ask.agent, "test");
    assert_eq!(ask.rules, ["fs.ask"]);
    assert!(ask.program.as_ref().unwrap().escaped().contains("python"));
    assert!((60..=120).contains(&ask.seconds_left), "{ask:?}");
    // Nothing waits in the kernel: it was refused, and can be tried again.
    assert_eq!(a.after(&ask, YES), "EPERM");
    let first = Instant::now();
    for step in ["write", "truncate", "chmod", "write"] {
        assert_eq!(a.does(json!([step, "ask/a"])), "ok", "{step}");
    }
    // Not for its neighbour, and not for what is refused.
    let other = a.asks(json!(["write", "ask/b"]));
    assert_eq!(a.after(&other, NO), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/secret"])), "EPERM");
    // For ten seconds, however often it is used.
    while first.elapsed() < Duration::from_secs(8) {
        assert_eq!(a.does(json!(["write", "ask/a"])), "ok");
        sleep(Duration::from_millis(500));
    }
    sleep(Duration::from_secs(4));
    let again = a.asks(json!(["write", "ask/a"]));
    assert_ne!(again.ask_id, ask.ask_id);
    assert_eq!(a.after(&again, NO), "EPERM");
    // Each has one answer.
    for late in [&ask, &again] {
        let (worked, said) = answers(YES, late);
        assert!(!worked && said.contains("not open any more"), "{said}");
    }
    // What is made in a directory is a question of its own.
    let ask = a.asks(json!(["mkdir", "ask/new"]));
    assert_eq!(a.after(&ask, YES), "EPERM");
    assert_eq!(a.does(json!(["mkdir", "ask/new"])), "ok");
    let ask = a.asks(json!(["create", "ask/new/x"]));
    assert_eq!(a.after(&ask, NO), "EPERM");
    a.end();
    let all = records();
    let count = |d| all.iter().filter(|(_, of, _)| *of == d).count();
    assert_eq!(count(Decision::Ask), 5, "{all:#?}");
    assert_eq!(
        (count(Decision::AskApproved), count(Decision::AskDenied)),
        (2, 3)
    );
    assert!(
        all[1].2.contains(": yes, once, by uid 1000, pid "),
        "{all:#?}"
    );
    assert!(
        all[1].2.ends_with(": write to /workspace/ask/a"),
        "{all:#?}"
    );
    let used =
        |e: &Event| e.rule_id.as_deref() == Some("approved") && e.decision == Decision::Allow;
    assert!(audit().iter().any(used));
    finish(d);
}

fn for_the_task() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    for name in ["ask/a", "ask/b"] {
        let ask = a.asks(json!(["write", name]));
        assert_eq!(a.after(&ask, TASK), "EPERM");
        assert_eq!(a.does(json!(["write", name])), "ok");
    }
    sleep(Duration::from_secs(12));
    assert_eq!(a.does(json!(["write", "ask/a"])), "ok");
    assert_eq!(a.does(json!(["chmod", "ask/b"])), "ok");
    // The user can take it back, although the rule is no new one.
    let tighten = |a: &Agent, how: &str, path: &str| {
        let o = command(&["tighten", &a.id, how, path]).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        stdout(&o)
    };
    assert!(tighten(&a, "--ask", "/workspace/ask/a").contains("version 2"));
    assert!(tighten(&a, "--ask", "/workspace/ask/a").contains("version 2"));
    assert_eq!(a.does(json!(["write", "ask/b"])), "ok");
    let ask = a.asks(json!(["write", "ask/a"]));
    // What is refused meanwhile stays refused, whatever the answer is.
    tighten(&a, "--deny", "/workspace/ask/");
    assert_eq!(a.after(&ask, TASK), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/a"])), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/b"])), "EPERM");
    a.end();
    finish(d);
}

fn no() {
    let d = Daemon::start();
    let mut a = Agent::start("[options]\nask_timeout_s = 3\n");
    let ask = a.asks(json!(["write", "ask/a"]));
    assert_eq!(a.after(&ask, NO), "EPERM");
    let ask = a.asks(json!(["write", "ask/a"]));
    assert_eq!(a.after(&ask, NEVER), "EPERM");
    // From now on that is no question.
    for step in ["write", "delete", "chmod"] {
        assert_eq!(a.does(json!([step, "ask/a"])), "EPERM", "{step}");
    }
    // SEC-15: nobody answers.
    let start = Instant::now();
    let ask = a.asks(json!(["write", "ask/b"]));
    // It can have said this before it was stopped, as nothing waits in the kernel.
    assert_eq!(a.said(), "EPERM");
    wait_for(|| !a.is_frozen());
    let took = start.elapsed().as_secs_f32();
    assert!((2.9..8.0).contains(&took), "{took}");
    assert!(!answers(YES, &ask).0);
    let ask = a.asks(json!(["write", "ask/b"]));
    assert_eq!(a.after(&ask, NO), "EPERM");
    // A sandbox that waits can be ended.
    a.asks(json!(["delete", "one"]));
    let o = command(&["kill", &a.id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(a.launcher.wait().unwrap().code(), Some(137));
    let mut said = String::new();
    let mut err = a.launcher.stderr.take().unwrap();
    err.read_to_string(&mut said).unwrap();
    // DMN-14: where to answer, and not what is asked.
    assert!(said.contains("PAUSED: the agent wants something"), "{said}");
    assert!(said.contains("thrianta-sandbox approve"), "{said}");
    assert!(!said.contains("ask/b"), "{said}");
    let all = records();
    let why: Vec<_> = all
        .iter()
        .filter(|(c, ..)| *c == C::AskResolved)
        .map(|(_, d, what)| {
            assert_eq!(*d, Decision::AskDenied);
            what.split(": ")
                .nth(1)
                .unwrap()
                .split(" by")
                .next()
                .unwrap()
        })
        .collect();
    let expected = [
        "no, once,",
        "no, for the task,",
        "no, nobody answered in time",
        "no, once,",
        "no, the sandbox has ended",
    ];
    assert_eq!(why, expected);
    wait_for(|| sandboxes().is_empty());
    forget_states();
    finish(d);
}

fn who() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    let ask = a.asks(json!(["write", "ask/a"]));
    let id = ask.ask_id.to_string();
    // Another user does not even learn that there is one.
    let o = cli("1001", &["approve"]).output().unwrap();
    assert_eq!(text(&o), "thrianta-sandbox: no open questions\n");
    for answer in [
        &["approve", &id][..],
        &["approve", &id, "--task"],
        &["deny", &id],
    ] {
        let o = cli("1001", answer).output().unwrap();
        assert!(
            !o.status.success() && text(&o).contains("not open"),
            "{}",
            text(&o)
        );
    }
    // DMN-07: neither does anything in a sandbox, also one that can see the socket.
    for answer in [&["approve"][..], &["approve", &id], &["deny", &id]] {
        let o = command(&["run", "--no-isolate", "--", crate::CLI])
            .args(answer)
            .output()
            .unwrap();
        assert!(
            !o.status.success() && text(&o).contains("denied"),
            "{}",
            text(&o)
        );
    }
    // Not the agent itself, which wrote it to its own output, and not what is no answer.
    for wrong in [
        &["approve", "x"][..],
        &["approve", &id, "--always"],
        &["resume", &a.id],
    ] {
        assert!(
            !command(wrong).output().unwrap().status.success(),
            "{wrong:?}"
        );
    }
    assert_eq!(open().len(), 1);
    assert!(a.is_frozen());
    let o = command(&["ls"]).output().unwrap();
    assert!(
        stdout(&o).contains("PAUSED: the agent wants something"),
        "{}",
        text(&o)
    );
    // Its owner sees all of it, also without a terminal, and there it is only shown.
    let o = command(&["approve"]).stdin(Stdio::null()).output().unwrap();
    let shown = stdout(&o);
    for part in [&id, "write to /workspace/ask/a", "fs.ask", "deny"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    assert_eq!(open().len(), 1);
    assert_eq!(a.after(&ask, YES), "EPERM");
    a.end();
    finish(d);
}

/// A terminal with `approve --wait` in it.
struct Prompt(Child, ChildStdin, Arc<Mutex<String>>);

impl Prompt {
    fn start() -> Self {
        const TERMINAL: &str = "import pty, sys; pty.spawn(sys.argv[1:])";
        let mut c = crate::user_command(crate::USER, crate::USER, "python3");
        c.args(["-I", "-c", TERMINAL, crate::CLI, "approve", "--wait"]);
        c.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut c = c.spawn().unwrap();
        let screen: Arc<Mutex<String>> = Arc::default();
        let (to, mut from) = (c.stdin.take().unwrap(), c.stdout.take().unwrap());
        let shown = screen.clone();
        thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                shown
                    .lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Self(c, to, screen)
    }

    /// What is new on the screen, once it has this text.
    fn shows(&self, what: &str) -> String {
        wait_for(|| self.2.lock().unwrap().contains(what));
        std::mem::take(&mut *self.2.lock().unwrap())
    }

    fn types(&mut self, keys: &str) {
        self.1.write_all(keys.as_bytes()).unwrap();
    }
}

fn prompt() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    let mut p = Prompt::start();
    p.shows("waiting for questions");
    // What was typed before the question was there does not answer it.
    p.types("yes\nyes\n");
    sleep(Duration::from_millis(300));
    a.asks(json!(["write", "ask/a"]));
    let shown = p.shows("Your answer:");
    assert!(shown.contains("write to /workspace/ask/a"), "{shown}");
    assert!(shown.contains("until 10 seconds after"), "{shown}");
    sleep(Duration::from_secs(1));
    assert_eq!(open().len(), 1);
    // There is no default, and no short form.
    for no_answer in ["\n", "y\n", "YES\n", "yes please\n", "\x1b[A\n"] {
        p.shows("");
        p.types(no_answer);
        p.shows("Type one of the words");
        assert_eq!(open().len(), 1, "{no_answer:?}");
    }
    p.types("yes\n");
    assert_eq!(a.said(), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/a"])), "ok");
    // It stays for the next one, which is answered in time by somebody else.
    let ask = a.asks(json!(["write", "ask/b"]));
    p.shows("/workspace/ask/b");
    assert_eq!(a.after(&ask, NO), "EPERM");
    p.types("yes\n");
    p.shows("not open any more");
    a.tell(json!(["write", "ask/b"]));
    p.shows("Your answer:");
    p.types("never\n");
    assert_eq!(a.said(), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/b"])), "EPERM");
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    a.end();
    finish(d);
}

/// E20, DMN-15
fn fifty() {
    let d = Daemon::start();
    let mut a = Agent::start("[options]\nask_timeout_s = 2\n");
    a.tell(json!(["many", 50]));
    let paused = || {
        let o = command(&["ls"]).output().unwrap();
        let all = stdout(&o);
        all.split_once("PAUSED: ")
            .map(|(_, why)| why.trim().to_owned())
    };
    wait_for(|| paused().is_some_and(|why| why.contains("more than 10 questions")));
    a.stands_still();
    assert!(open().is_empty());
    // No time ends this, and it is no question.
    sleep(Duration::from_secs(4));
    assert!(a.is_frozen());
    let o = command(&["approve"]).output().unwrap();
    assert!(text(&o).contains("no open questions"), "{}", text(&o));
    let all = records();
    let count = |c| all.iter().filter(|(of, ..)| *of == c).count();
    assert_eq!((count(C::AskRaised), count(C::AskResolved)), (10, 11));
    assert!(all.iter().all(|(_, d, _)| *d != Decision::AskApproved));
    let alert = |e: &Event| e.class == C::SandboxFrozen && e.severity == Severity::High;
    assert!(audit().iter().any(alert));
    let o = command(&["resume", &a.id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(a.said(), 50);
    // For five minutes, there are no more.
    assert_eq!(a.does(json!(["write", "ask/a"])), "EPERM");
    assert_eq!(a.does(json!(["tunnel", "good.example:443"])), "403");
    assert_eq!(a.does(json!(["write", "src/a"])), "ok");
    assert_eq!(records().len(), 21);
    let said = a.end();
    assert!(said.contains("resume"), "{said}");
    finish(d);
}

/// E21, SEC-14
fn names_that_lie() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    let names: [&[u8]; 4] = [
        b"\x1b[2K\x1b[1Aok.txt",
        b"a\n  Time left  99 s\r\nQuestion",
        "\u{202e}txt.live\u{2066}".as_bytes(),
        b"\xff\xfe \x9b2J",
    ];
    for name in names {
        let path = [b"ask/", name].concat();
        let hex: String = path.iter().map(|b| format!("{b:02x}")).collect();
        let step = json!(["create", format!("hex:{hex}")]);
        let ask = a.asks(step.clone());
        let o = command(&["approve"]).stdin(Stdio::null()).output().unwrap();
        let shown = String::from_utf8(o.stdout).unwrap();
        println!("{shown}");
        assert!(shown.is_ascii(), "{shown:?}");
        assert!(shown.chars().all(|c| c == '\n' || !c.is_control()));
        let escaped = thrianta_common::escape::escape(name, usize::MAX);
        assert!(shown.contains(&format!("create /workspace/ask/{escaped}\n")));
        assert_eq!(shown.matches("\n  Time left").count(), 1);
        // The answer is for exactly these bytes.
        assert_eq!(a.after(&ask, YES), "EPERM");
        assert_eq!(a.does(step), "ok");
    }
    let made = states_have(names.len());
    assert!(made, "not every file is there");
    // A name that no rule could have: nobody can say yes, so nobody is asked.
    let long = format!("ask/{}", "x".repeat(128));
    assert_eq!(a.does(json!(["create", long])), "EPERM");
    a.end();
    finish(d);
}

/// Whether the agent has made this many files in `ask`.
fn states_have(n: usize) -> bool {
    let dir = Path::new(&crate::isolate::states()[0]).join("upper/ask");
    fs::read_dir(dir).unwrap().count() == n
}

fn two_names() {
    let d = Daemon::start();
    let mut a = Agent::start("");
    // Each end that needs an answer, and all of them with one answer.
    for (step, then, names) in [
        (json!(["rename", "src/a", "ask/first"]), "ok", 1),
        (json!(["rename", "ask/a", "ask/b"]), "ok", 2),
        (json!(["link", "ask/b", "ask/c"]), "ok", 2),
        (json!(["symlink", "ask/s"]), "ok", 1),
        // Allowed, and the overlay does not do it.
        (json!(["rename", "ask/dir", "ask/d"]), "EXDEV", 2),
        (json!(["delete", "one"]), "ok", 1),
    ] {
        let ask = a.asks(step.clone());
        println!("{}", thrianta_common::request::describe(&ask.requests));
        assert_eq!(a.after(&ask, YES), "EPERM", "{step}");
        assert_eq!(a.does(step.clone()), then, "{step}");
        let last = records().pop().unwrap();
        assert_eq!(last.1, Decision::AskApproved);
        assert!(names <= ask.requests.len());
    }
    // Moving a directory is moving what is in it. So a yes to making one is no yes to
    // putting a full one in its place.
    let ask = a.asks(json!(["mkdir", "ask/new"]));
    assert_eq!(a.after(&ask, TASK), "EPERM");
    for step in [
        ["mkdir", "ask/new"],
        ["mkdir", "src/full"],
        ["create", "src/full/x"],
    ] {
        assert_eq!(a.does(json!(step)), "ok", "{step:?}");
    }
    let step = json!(["rename", "src/full", "ask/new"]);
    let ask = a.asks(step.clone());
    assert_eq!(
        thrianta_common::request::describe(&ask.requests),
        "move the directory, with everything in it, /workspace/src/full to /workspace/ask/new"
    );
    assert_eq!(a.after(&ask, NO), "EPERM");
    let ask = a.asks(step.clone());
    assert_eq!(a.after(&ask, TASK), "EPERM");
    assert_eq!(a.does(step), "ok");
    // It is there now, and another change of what is in it is asked about.
    let ask = a.asks(json!(["write", "ask/new/x"]));
    assert_eq!(a.after(&ask, NO), "EPERM");
    // One end that is refused refuses all of it, without a question.
    assert_eq!(a.does(json!(["rename", "ask/c", "ask/secret"])), "EPERM");
    assert_eq!(a.does(json!(["rename", "ask/c", "elsewhere"])), "EPERM");
    a.end();
    finish(d);
}

fn hosts() {
    let d = Daemon::start();
    let internet = Internet::start();
    let mut a = Agent::start("[net]\nallow_hosts = [\"good.example:443\"]\n");
    let tunnel = |to: &str| json!(["tunnel", to]);
    assert_eq!(a.does(tunnel("good.example:443")), "200");
    // An address says nothing to a user, and has to be listed.
    for to in [
        "1.1.1.1:443",
        "[2606:4700::7]:443",
        "169.254.169.254:80",
        // NET-03, NET-09
        "metadata.google.internal:80",
        "six.example:22",
        "six.example:8443",
    ] {
        assert_eq!(a.does(tunnel(to)), "403", "{to}");
    }
    let ask = a.asks(tunnel("SIX.example:443"));
    assert_eq!(ask.rules, ["net.unlisted"]);
    assert_eq!(
        thrianta_common::request::describe(&ask.requests),
        "connect to six.example:443"
    );
    // The connection has waited, and goes on.
    assert_eq!(a.after(&ask, YES), "200");
    assert_eq!(a.does(tunnel("six.example:443")), "200");
    for (to, answer, then) in [
        ("six.example:80", NO, "403"),
        ("mixed.example:443", NEVER, "403"),
        // It leads to a private address. A yes is about the name only.
        ("private.example:443", YES, "403"),
        ("good.example:80", TASK, "200"),
    ] {
        let ask = a.asks(tunnel(to));
        assert_eq!(a.after(&ask, answer), then, "{to}");
    }
    assert_eq!(a.does(tunnel("mixed.example:443")), "403");
    assert_eq!(a.does(tunnel("good.example:80")), "200");
    // One question for one host, whoever asks.
    let ask = a.asks(json!(["both", "wild.example:443"]));
    assert_eq!(a.after(&ask, NO), "403 403");
    a.end();
    let events = audit();
    let rule = |e: &&Event| e.class == C::NetEgress && e.rule_id.as_deref() == Some("approved");
    assert!(events.iter().filter(rule).count() >= 4);
    // A name that is looked up can carry data to whoever answers for it.
    let looked_up = internet.asked();
    println!("{looked_up:?}");
    let expected =
        |n: &String| ["good.example", "six.example", "private.example"].contains(&n.as_str());
    assert!(looked_up.iter().all(expected), "{looked_up:?}");
    finish(d);
}

/// DMN-03
fn restart() {
    let mut d = Daemon::start();
    let mut a = Agent::start("");
    let yes = a.asks(json!(["write", "ask/b"]));
    assert_eq!(a.after(&yes, TASK), "EPERM");
    let yes = a.asks(json!(["write", "one"]));
    assert_eq!(a.after(&yes, YES), "EPERM");
    let ask = a.asks(json!(["write", "ask/a"]));
    d.crash();
    a.stands_still();
    d = Daemon::start();
    a.stands_still();
    assert!(open().is_empty());
    assert!(!answers(YES, &ask).0);
    let o = command(&["ls"]).output().unwrap();
    assert!(
        stdout(&o).contains("PAUSED: the daemon was restarted"),
        "{}",
        text(&o)
    );
    let last = records().pop().unwrap();
    assert_eq!(last.1, Decision::AskDenied);
    assert_eq!(
        last.2,
        format!("{}: no, the daemon was restarted", ask.ask_id)
    );
    // Once more, and it is written down once.
    d.crash();
    d = Daemon::start();
    a.stands_still();
    assert_eq!(records().len(), 6);
    let o = command(&["resume", &a.id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(a.said(), "EPERM");
    // What the user has allowed stays allowed, and not for longer than before.
    assert_eq!(a.does(json!(["write", "ask/b"])), "ok");
    assert_eq!(a.does(json!(["write", "one"])), "ok");
    d.crash();
    assert_eq!(a.said_to(json!(["write", "ask/b"])), "ok");
    // Without a daemon, there is nobody to ask. It is refused, and the next one asks.
    assert_eq!(a.said_to(json!(["write", "ask/a"])), "EPERM");
    sleep(Duration::from_secs(11));
    assert_eq!(a.said_to(json!(["write", "one"])), "EPERM");
    d = Daemon::start();
    let mut asks = Vec::new();
    wait_for(|| {
        asks = open();
        asks.len() == 2
    });
    a.stands_still();
    for ask in &asks {
        assert!(answers(NEVER, ask).0);
    }
    assert_eq!(a.does(json!(["write", "ask/b"])), "ok");
    assert_eq!(a.does(json!(["write", "ask/a"])), "EPERM");
    a.end();
    finish(d);
}

/// IR-11: what happened before counts, a yes does not pass over it, and the log is enough to
/// make every decision again (INV-4).
fn engine() {
    let mut d = Daemon::start();
    let internet = Internet::start();
    let mut a = Agent::start("[net]\nallow_hosts = [\"good.example:443\"]\n");
    let tunnel = |to: &str| json!(["tunnel", to]);
    let ask = a.asks(tunnel("good.example:80"));
    assert_eq!(a.after(&ask, TASK), "200");
    assert_eq!(a.does(tunnel("good.example:80")), "200");
    let ask = a.asks(json!(["write", "ask/a"]));
    assert_eq!(a.after(&ask, TASK), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/a"])), "ok");
    // The same host as before, and the user has said yes to it. But not to this.
    assert_eq!(a.does(json!(["read", ".env"])), "of the user");
    let ask = a.asks(tunnel("good.example:80"));
    assert_eq!(ask.rules, ["flow/known-host", "net.unlisted"]);
    assert_eq!(a.after(&ask, NO), "403");
    assert_eq!(a.does(tunnel("six.example:443")), "403");
    // Many refused connections: it stands still until the user has looked.
    for _ in 0..18 {
        assert_eq!(a.said_to(tunnel("1.1.1.1:443")), "403");
    }
    assert!(!a.is_frozen());
    a.tell(tunnel("1.1.1.1:443"));
    a.stands_still();
    let o = command(&["ls"]).output().unwrap();
    assert!(
        stdout(&o).contains("PAUSED: what it did looks like"),
        "{}",
        text(&o)
    );
    let resume = |a: &mut Agent| {
        let o = command(&["resume", &a.id]).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(a.said(), "403");
    };
    // An alarm outlives the daemon.
    d.crash();
    d = Daemon::start();
    a.stands_still();
    resume(&mut a);
    // The new engine follows it. The network ended with the daemon, which is not a service
    // of systemd here.
    let ask = a.asks(json!(["write", "ask/b"]));
    assert_eq!(ask.rules, ["fs.ask"]);
    assert_eq!(a.after(&ask, NO), "EPERM");
    a.end();
    drop(internet);
    assert_eq!(replay(), 7);
    finish(d);
}

/// What the grant allows is still a question if something happened before it, and nothing
/// reaches the host until there is a yes.
fn hosts_of_the_grant() {
    let d = Daemon::start();
    let internet = Internet::start();
    let hosts =
        "[net]\nallow_hosts = [\"good.example:443\", \"six.example:443\", \"good.example:80\"]\n";
    let mut a = Agent::start(hosts);
    let good = || json!(["tunnel", "good.example:443"]);
    assert_eq!(a.does(good()), "200");
    assert_eq!(a.does(json!(["read", ".env"])), "of the user");
    let ask = a.asks(good());
    assert_eq!(ask.rules, ["flow/known-host"]);
    assert_eq!(a.after(&ask, NO), "403");
    // A no is not remembered as if the host were allowed.
    let ask = a.asks(good());
    // IR-15
    assert!(ask.once);
    let (taken, why) = answers(TASK, &ask);
    assert!(!taken && why.contains("one time only"), "{why}");
    assert_eq!(a.after(&ask, YES), "200");
    assert_eq!(a.does(good()), "200");
    let ask = a.asks(json!(["tunnel", "six.example:443"]));
    assert_eq!(ask.rules, ["flow/new-host"]);
    assert_eq!(a.after(&ask, NEVER), "403");
    assert_eq!(a.does(json!(["tunnel", "six.example:443"])), "403");
    // Both connections wait for the same answer.
    let ask = a.asks(json!(["both", "good.example:80"]));
    assert_eq!(a.after(&ask, NO), "403 403");
    // IR-15: the yes is for one of them. The other waits until that one is in the log, and is
    // to a known host then.
    let ask = a.asks(json!(["both", "good.example:80"]));
    assert_eq!(a.after(&ask, YES), "200 200");
    a.end();
    let events = audit();
    // PRX-07: with the rule that led to it.
    let of_engine = |r: &String| r.starts_with("flow/");
    let refused = |e: &&Event| e.class == C::NetEgress && e.rule_id.as_ref().is_some_and(of_engine);
    let refused: Vec<_> = events.iter().filter(refused).collect();
    assert_eq!(refused.len(), 5);
    assert!(refused.iter().all(|e| e.decision == Decision::Deny));
    drop(internet);
    finish(d);
}

/// IR-16: the settings of npm are no secret, but its credentials are.
fn npmrc() {
    let d = Daemon::start();
    let internet = Internet::start();
    let hosts = "[net]\nallow_hosts = [\"good.example:443\"]\n";
    let good = || json!(["tunnel", "good.example:443"]);
    let settings = "save-exact=true\n";
    let mut a = Agent::start_with(hosts, Some(settings), &[]);
    assert_eq!(a.does(json!(["read", ".npmrc"])), settings);
    assert_eq!(a.does(good()), "200");
    assert_eq!(a.does(json!(["read", ".env"])), "of the user");
    let ask = a.asks(good());
    assert_eq!(a.after(&ask, NO), "403");
    a.end();
    let token = "//registry.example/:_authToken=${NPM_TOKEN}\n";
    let mut a = Agent::start_with(hosts, Some(token), &[]);
    assert_eq!(a.does(json!(["read", ".npmrc"])), token);
    let ask = a.asks(good());
    assert_eq!(ask.rules, ["flow/new-host"]);
    assert_eq!(a.after(&ask, NO), "403");
    a.end();
    drop(internet);
    finish(d);
}

/// IR-8: the rules that are made for a task are those in force.
fn for_a_task() {
    let d = Daemon::start();
    let task = ["--task", "fix the bug in src/a", "--path", "src/", "--yes"];
    let mut a = Agent::start_with("", None, &task);
    assert_eq!(a.does(json!(["write", "src/a"])), "ok");
    // The grant alone would ask about these two.
    assert_eq!(a.does(json!(["write", "one"])), "EPERM");
    assert_eq!(a.does(json!(["write", "ask/a"])), "EPERM");
    let said = a.end();
    println!("{said}");
    assert!(said.contains("src/"), "{said}");
    // Nobody at a terminal, and no --yes: it does not start.
    let mut late = command(&["run", "--task", "fix it", "--kind", "change", "--", "true"]);
    let o = late.output().unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o).contains("--yes"), "{}", text(&o));
    assert!(sandboxes().is_empty());
    finish(d);
}
