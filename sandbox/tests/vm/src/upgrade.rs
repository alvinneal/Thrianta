//! E22, DMN-03, BPF-03: another version of the daemon takes over while a sandbox runs,
//! and nothing that was refused is possible for a moment.
//!
//! The other versions are this program with something changed in the object file of its
//! kernel programs, so that the daemon sees another build.

use crate::{
    CLI, as_root,
    daemon::{AUDIT, Daemon, STATE, audit, cli, event, finish, path_of, sandboxes, wait_for},
    files::{TASK, project},
    isolate::command,
    text,
};
use libbpf_rs::{MapCore as _, MapFlags, MapHandle, MapType, libbpf_sys::bpf_map_create_opts};
use serde_json::Value;
use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Stdio},
};
use thrianta_common::event::{Decision, Event, EventClass as C};

const PINS: &str = "/sys/fs/bpf/thrianta";
const KNOCK: &str = include_str!("knock.py");
const STEPS: &str = include_str!("steps.py");

pub const TESTS: &[(&str, fn())] = &[
    ("e22_upgrades_without_a_gap", without_a_gap),
    ("e22_interrupted_upgrades", interrupted),
    ("e22_a_failed_upgrade_is_undone", undone),
    ("dmn03_a_hundred_starts", many_starts),
    ("dmn03_another_layout_is_refused", another_layout),
    ("dmn03_unreadable_state_is_refused", unreadable_state),
    ("pol08_rules_become_stricter", stricter),
];

/// Where the object file `with` is in the program.
fn object(program: &[u8], with: &[u8]) -> std::ops::Range<usize> {
    let contains = |all: &[u8], part: &[u8]| all.windows(part.len()).any(|w| w == part);
    for at in (0..program.len() - 64).step_by(16) {
        let head = &program[at..at + 64];
        // A relocatable file for the machine "BPF".
        if head[..4] != *b"\x7fELF" || head[16..20] != [1, 0, 247, 0] {
            continue;
        }
        let half = |n: usize| usize::from(u16::from_le_bytes([head[n], head[n + 1]]));
        let sections = u64::from_le_bytes(head[40..48].try_into().unwrap()) as usize;
        let end = at + sections + half(58) * half(60);
        if contains(&program[at..end], with) {
            return at..end;
        }
    }
    panic!("no such object file");
}

/// This program with other kernel programs. `from` and `to` have the same length.
fn build(name: &str, from: &str, to: &str) -> String {
    assert_eq!(from.len(), to.len());
    let mut program = fs::read(CLI).unwrap();
    let object = object(&program, b"thr_file_open");
    let (mut at, mut changed) = (object.start, 0);
    while at + from.len() <= object.end {
        if program[at..at + from.len()] == *from.as_bytes() {
            program[at..at + from.len()].copy_from_slice(to.as_bytes());
            changed += 1;
        }
        at += 1;
    }
    assert!(changed > 0, "{from}");
    let path = format!("/run/t/build-{name}");
    fs::write(&path, program).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Does the same, and is another build.
fn other() -> String {
    build("other", "Dual BSD/GPL", "Dual MIT/GPL")
}

fn pins() -> Vec<String> {
    let names = fs::read_dir(PINS).unwrap();
    let mut names: Vec<_> = names
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Our programs in the kernel, whoever holds them.
fn loaded() -> usize {
    libbpf_rs::query::ProgInfoIter::default()
        .filter(|p| p.name.to_string_lossy().starts_with("thr_"))
        .count()
}

/// The set of the build that runs now, and nothing else.
fn one_set(programs: usize) -> String {
    let all = pins();
    assert!(all.len() == 1 && all[0].starts_with("observe-"), "{all:?}");
    wait_for(|| loaded() == programs);
    all[0].clone()
}

/// Every set of programs of which at least one is attached, complete or not, knows the
/// rules of the sandbox: the same ones. How many sets there are. To attach programs with
/// empty tables, and to fill those afterwards, is a gap that is too short to be hit by
/// trying.
fn all_know_the_rules() -> usize {
    let mut known = Vec::new();
    for set in pins() {
        let dir = Path::new(PINS).join(&set);
        // Not of a set that is being removed. Its programs keep the maps until they go.
        let map = |name: &str| MapHandle::from_pinned_path(dir.join(name));
        let (Ok(rules), Ok(projects)) = (map("thr_rules"), map("thr_projects")) else {
            continue;
        };
        let links = fs::read_dir(dir.join("links"));
        if links.is_ok_and(|mut l| l.next().is_some()) {
            let any = MapFlags::ANY;
            let of = |key: Vec<u8>| {
                // The number of the map with the rules.
                let rules = rules.lookup(&key, any).unwrap().unwrap();
                (projects.lookup(&key, any).unwrap().unwrap(), rules, key)
            };
            known.push(rules.keys().map(of).collect::<Vec<_>>());
        }
    }
    assert!(
        known.iter().all(|k| k.len() == 1 && *k == known[0]),
        "{known:?}"
    );
    known.len()
}

/// The agent makes some 100 MB of them in a second.
fn forget_records() {
    let logs = fs::read_dir(AUDIT).unwrap().map(|e| e.unwrap().path());
    logs.for_each(|log| fs::remove_file(log).unwrap());
}

struct Knocking {
    child: Child,
    answers: BufReader<ChildStdout>,
}

/// A failed test must not leave its agent, whose attempts fill the log, to the next one.
impl Drop for Knocking {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Knocking {
    fn start() -> Self {
        project(&[b"free/"]);
        let path = "/run/t/ext4/knock.toml";
        let rules = "[fs]\nwrite = [\"/workspace/free/\"]\n[exec]\nmode = \"allowlist\"\n\
                     allow = [\"/usr/bin/python3\"]\njit = [\"/usr/bin/python3\"]\n";
        fs::write(path, format!("{TASK}{rules}")).unwrap();
        let mut child = command(&["run", "--grant", path, "--", "python3", "-I", "-c", KNOCK])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let answers = BufReader::new(child.stdout.take().unwrap());
        let mut all = Self { child, answers };
        all.goes_on();
        all
    }

    fn rounds(&mut self) -> u64 {
        let input = self.child.stdin.as_mut().unwrap();
        input.write_all(b"\n").unwrap();
        let mut line = String::new();
        self.answers.read_line(&mut line).unwrap();
        line.trim().parse().unwrap_or_else(|_| panic!("{line:?}"))
    }

    /// It has not stopped: all of it is tried again from here on.
    fn goes_on(&mut self) {
        let before = self.rounds();
        wait_for(|| self.rounds() > before + 100);
    }

    fn end(mut self, what: &str) {
        drop(self.child.stdin.take());
        let mut line = String::new();
        self.answers.read_line(&mut line).unwrap();
        let workers: Vec<Value> = serde_json::from_str(&line).unwrap();
        println!("MEASURED {what}: {line}");
        assert_eq!(workers.len(), 2);
        assert!(workers.iter().all(|w| w["wrong"] == serde_json::json!({})));
        assert!(self.child.wait().unwrap().success());
        wait_for(|| sandboxes().is_empty());
    }
}

fn without_a_gap() {
    let other = other();
    let mut d = Daemon::start();
    let programs = loaded();
    let mut agent = Knocking::start();
    let mut before = one_set(programs);
    for n in 0..8 {
        let next = if n % 2 == 0 { other.as_str() } else { CLI };
        let rounds = agent.rounds();
        d.crash();
        forget_records();
        d = Daemon::start_build(next).unwrap();
        // The first records are the signature, and that the log was gone (AUD-03, AUD-07).
        let said: Vec<_> = audit().iter().take(3).map(path_of).collect();
        assert!(
            said.iter().any(|t| t.contains("replaced by those")),
            "{said:?}"
        );
        let now = one_set(programs);
        assert_ne!(before, now, "the other build");
        assert!(agent.rounds() > rounds + 20, "it tried during the upgrade");
        before = now;
        agent.goes_on();
    }
    agent.end("eight upgrades");
    // BPF-03, POL-07: it is recorded as before, with the rule.
    let log = fs::read_dir(AUDIT).unwrap().next().unwrap().unwrap().path();
    let log = fs::read_to_string(log).unwrap();
    println!(
        "MEASURED records after the last upgrade: {} MB",
        log.len() >> 20
    );
    let mut last = log.lines().rev().take(1000).map(event);
    let of_readme = |e: &Event| e.class == C::FileOpenWrite && path_of(e).ends_with("/README");
    let last = last.find(of_readme).unwrap();
    assert!(
        last.decision == Decision::Deny && last.rule_id.is_some(),
        "{last:?}"
    );
    finish(d);
}

/// Killed at any moment, by a power cut for the daemon, and by whoever cannot wait.
fn interrupted() {
    let builds = [other(), CLI.to_owned()];
    let d = Daemon::start();
    let programs = loaded();
    let mut agent = Knocking::start();
    d.crash();
    // How long a whole one takes.
    let start = std::time::Instant::now();
    Daemon::start_build(&builds[0]).unwrap().crash();
    let whole = start.elapsed();
    let mut seen = std::collections::BTreeSet::new();
    let mut both = 0;
    for round in 0..120u32 {
        // Always 24. On a fast machine, the moment with both is short, so there it takes
        // more until it was met often enough.
        if round >= 24 && both > 1 {
            break;
        }
        let n = round % 24;
        let build = &builds[(round as usize + 1) % 2];
        if n % 3 == 0 {
            // With some of the new programs attached. If it takes over from an upgrade
            // that was as good as complete, there are none.
            let start = std::time::Instant::now();
            Daemon::kill_when(build, || {
                if start.elapsed() > whole * 2 {
                    return true;
                }
                let new = pins().into_iter().find(|p| p.starts_with("load-"));
                let links = new.map(|p| fs::read_dir(Path::new(PINS).join(p).join("links")));
                links.is_some_and(|l| l.is_ok_and(|l| l.count() as u32 > n / 2))
            });
        } else {
            Daemon::kill_after(build, whole * n / 22);
        }
        forget_records();
        // Whatever is there, one set is complete.
        let kinds = pins();
        assert!(kinds.iter().any(|p| p.starts_with("observe-")), "{kinds:?}");
        both += u32::from(all_know_the_rules() > 1);
        let kinds = kinds
            .iter()
            .map(|p| p.split('-').next().unwrap().to_owned());
        seen.insert(kinds.collect::<Vec<_>>());
    }
    println!(
        "MEASURED an upgrade takes {whole:?}; found afterwards: {seen:?}, {both} times old and new programs together"
    );
    assert!(seen.len() > 1, "none was interrupted in the middle");
    assert!(
        both > 1,
        "old and new programs were hardly ever attached together"
    );
    agent.goes_on();
    let d = Daemon::start();
    one_set(programs);
    agent.goes_on();
    agent.end("interrupted upgrades");
    finish(d);
}

/// Every single one works, also when something runs meanwhile. On Linux 6.1, one of 70 did
/// not: a thread that had ended was in the way.
fn many_starts() {
    let mut d = Daemon::start();
    let agent = Knocking::start();
    for n in 0..100 {
        d.crash();
        // Not under a running daemon: that one would go on in a file that is gone.
        forget_records();
        d = Daemon::start_build(CLI).unwrap_or_else(|e| panic!("start {n}: {e}"));
    }
    agent.end("a hundred starts");
    finish(d);
}

fn undone() {
    let d = Daemon::start();
    let programs = loaded();
    let mut agent = Knocking::start();
    let before = one_set(programs);
    d.crash();
    for (name, from, to, reason) in [
        // A hook that this kernel does not have.
        ("load", "lsm/path_rename", "lsm/path_renamx", "path_renamx"),
        // The last but one of the programs is attached the wrong way.
        ("attach", "thr_sendmsg6", "thr_sendmsgx", "thr_sendmsgx"),
        // All are attached, and the one that has to prove it is never called.
        ("proof", "lsm/file_open", "lsm/file_lock", "does not run"),
    ] {
        let e = Daemon::start_build(&build(name, from, to)).unwrap_err();
        assert!(e.contains(reason), "{name}: {e}");
        assert_eq!(one_set(programs), before, "{name}");
        agent.goes_on();
    }
    let d = Daemon::start();
    let last = audit()
        .iter()
        .rev()
        .map(path_of)
        .find(|p| p.contains("kernel programs"));
    assert_eq!(
        last.unwrap(),
        "daemon started, kernel programs kept from before"
    );
    agent.end("three failed upgrades");
    finish(d);
}

fn another_map(kind: MapType, key: u32, value: u32, entries: u32) -> MapHandle {
    let options = bpf_map_create_opts {
        sz: size_of::<bpf_map_create_opts>() as _,
        ..Default::default()
    };
    MapHandle::create(kind, Some("other"), key, value, entries, &options).unwrap()
}

fn another_layout() {
    let other = other();
    let d = Daemon::start();
    let programs = loaded();
    let mut agent = Knocking::start();
    let dir = Path::new(PINS).join(one_set(programs));
    d.crash();
    let layouts: [(&str, Option<MapHandle>); 3] = [
        // Another number, another shape, and one that is not there.
        ("thr_layout", Some(another_map(MapType::Array, 4, 4, 99))),
        ("thr_projects", Some(another_map(MapType::Hash, 8, 8, 256))),
        ("thr_seen", None),
    ];
    for (name, map) in layouts {
        fs::rename(dir.join(name), dir.join("kept")).unwrap();
        if let Some(mut map) = map {
            map.pin(dir.join(name)).unwrap();
        }
        let e = Daemon::start_build(&other).unwrap_err();
        assert!(e.contains(name) && e.contains("end the sandboxes"), "{e}");
        agent.goes_on();
        let _ = fs::remove_file(dir.join(name));
        fs::rename(dir.join("kept"), dir.join(name)).unwrap();
    }
    one_set(programs);
    let d = Daemon::start_build(&other).unwrap();
    let dir = Path::new(PINS).join(one_set(programs));
    agent.end("other layouts");
    d.crash();
    // Nobody is left who could lose a rule.
    fs::remove_file(dir.join("thr_layout")).unwrap();
    let d = Daemon::start();
    assert_ne!(Path::new(PINS).join(one_set(programs)), dir);
    finish(d);
}

fn state_file(end: &str) -> PathBuf {
    Path::new(STATE).join(format!("{}{end}", sandboxes()[0]))
}

fn unreadable_state() {
    let other = other();
    let d = Daemon::start();
    let programs = loaded();
    let mut agent = Knocking::start();
    let files = [state_file(".json"), state_file(".rules")];
    let before = one_set(programs);
    let mut d = Some(d);
    for file in &files {
        d.take().unwrap().crash();
        let good = fs::read(file).unwrap();
        let mut other_version: Value = serde_json::from_slice(&good).unwrap();
        other_version["v"] = 99.into();
        for bad in [
            &good[..good.len() / 2],
            other_version.to_string().as_bytes(),
        ] {
            fs::write(file, bad).unwrap();
            for program in [CLI, &other] {
                let e = Daemon::start_build(program).unwrap_err();
                assert!(e.contains("not a valid state file"), "{e}");
                assert_eq!(one_set(programs), before);
            }
            agent.goes_on();
        }
        fs::write(file, good).unwrap();
        d = Some(Daemon::start());
        agent.goes_on();
    }
    agent.end("unreadable state");
    // Of a sandbox that is gone, it says nothing about anyone.
    d.unwrap().crash();
    for file in &files {
        fs::write(file, "{").unwrap();
    }
    let d = Daemon::start();
    assert!(files.iter().all(|f| !f.exists()));
    assert!(text(&as_root(&["ls"])).is_empty() && cli("1000", &["ls"]).status().unwrap().success());
    finish(d);
}

/// POL-08 to POL-10, DMN-03: rules that are added count at once, for everybody who asks
/// the kernel, and still after the daemon was replaced.
fn stricter() {
    let other = other();
    let mut d = Daemon::start();
    project(&[
        b"src/a",
        b"src/deep/x",
        b"src/deep/more/y",
        b"secret/x",
        b"notes",
    ]);
    let path = "/run/t/ext4/steps.toml";
    let rules = "[fs]\nwrite = [\"/workspace/src/\", \"/workspace/notes\"]\n";
    fs::write(path, format!("{TASK}{rules}")).unwrap();
    let mut agent = command(&["run", "--grant", path, "--", "python3", "-I", "-c", STEPS])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut to, mut from) = (
        agent.stdin.take().unwrap(),
        BufReader::new(agent.stdout.take().unwrap()),
    );
    let mut expect = |steps: &[(&[&str], &str)]| {
        for (step, expected) in steps {
            writeln!(to, "{}", serde_json::json!(step)).unwrap();
            let mut line = String::new();
            from.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), *expected, "{step:?}");
        }
    };
    expect(&[
        (&["write", "src/deep/x"], "ok"),
        (&["write", "notes"], "ok"),
        (&["write", "README"], "EPERM"),
        (&["read", "secret/x"], "ok"),
        // Our rules allow it. An overlay does not, for what was there before.
        (&["rename", "src/deep", "src/d"], "EXDEV"),
    ]);
    let id = sandboxes()[0].clone();
    let _no = crate::asks::NoToAll::start();
    let tighten = |uid: &str, how: &str, path: &str| {
        let o = cli(uid, &["tighten", &id, how, path]).output().unwrap();
        (o.status.success(), text(&o))
    };
    let accepted = |how: &str, path: &str, generation: u32| {
        let expected = format!("version {generation} of its rules is in force\n");
        assert_eq!(tighten("1000", how, path), (true, expected), "{path}");
    };
    accepted("--ask", "/workspace/src/deep", 2);
    accepted("--ask", "/workspace/README", 3);
    accepted("--ask", "/workspace/notes", 4);
    accepted("--deny", "/workspace/secret/", 5);
    // It is like that already.
    accepted("--deny", "/workspace/secret/x", 5);
    accepted("--ask", "/workspace/src/deep/more/", 5);
    let now: &[(&[&str], &str)] = &[
        (&["write", "src/deep/x"], "EPERM"),
        (&["write", "src/deep/more/y"], "EPERM"),
        (&["chmod", "src/deep"], "EPERM"),
        (&["delete", "src/deep/x"], "EPERM"),
        (&["create", "src/deep/new"], "EPERM"),
        (&["rename", "src/deep/x", "src/x"], "EPERM"),
        (&["rename", "src/a", "src/deep/x"], "EPERM"),
        (&["rename", "src/deep", "src/d"], "EPERM"),
        (&["read", "src/deep/more/y"], "ok"),
        (&["write", "src/a"], "ok"),
        (&["write", "notes"], "EPERM"),
        (&["read", "notes"], "ok"),
        (&["write", "README"], "EPERM"),
        (&["read", "secret/x"], "EPERM"),
        // As the documentation says.
        (&["write what is open"], "ok"),
    ];
    expect(now);
    // Only the owner, only in the project, and not without end.
    let refused = |uid: &str, how: &str, path: &str, why: &str| {
        let (worked, said) = tighten(uid, how, path);
        assert!(!worked && said.contains(why), "{path}: {said}");
    };
    refused("1001", "--deny", "/workspace/src", "not found");
    refused("1000", "--deny", "/tmp", "/workspace");
    refused(
        "1000",
        "--deny",
        &format!("/workspace{}", "/a".repeat(33)),
        "denied",
    );
    for n in 1..32 {
        accepted("--deny", &format!("/workspace/other-{n}"), 5 + n);
    }
    refused("1000", "--deny", "/workspace/one-more", "denied");
    expect(now);
    let freeze = format!("/sys/fs/cgroup/thrianta.slice/sbx-{id}.scope/cgroup.freeze");
    let frozen = || fs::read_to_string(&freeze).unwrap().trim() == "1";
    for (n, build) in [CLI, &other, &other, CLI].into_iter().enumerate() {
        d.crash();
        // DMN-03: if a question was open just then, the agent stays paused until its user
        // says so, and would never answer here.
        while frozen() {
            d = Daemon::start();
            let o = cli("1000", &["resume", &id]).output().unwrap();
            assert!(o.status.success(), "{}", text(&o));
            d.crash();
        }
        expect(now);
        d = Daemon::start_build(build).unwrap();
        expect(now);
        let n = u32::try_from(n).unwrap();
        accepted("--ask", &format!("/workspace/src/late-{n}"), 37 + n);
        expect(&[(&["create", &format!("src/late-{n}")], "EPERM")]);
    }
    let events = audit();
    let changes: Vec<_> = events
        .iter()
        .filter(|e| e.class == C::PolicyChanged)
        .collect();
    assert_eq!(changes.len(), 4 + 31 + 4);
    let first = path_of(changes[0]);
    assert!(
        first.starts_with("generation 2, by uid 1000, pid ")
            && first.ends_with(": changes of /workspace/src/deep are asked about"),
        "{first}"
    );
    // What was no more than a wish of the grant's is still a refusal, and not a question.
    let answers = |name: &str| {
        let of =
            |e: &&Event| e.class == C::FileOpenWrite && path_of(e) == format!("/workspace/{name}");
        let mut all: Vec<_> = events.iter().filter(of).map(|e| e.decision).collect();
        all.dedup();
        all
    };
    assert_eq!(answers("README"), [Decision::Deny]);
    assert_eq!(answers("notes"), [Decision::Allow, Decision::Ask]);
    let added = |e: &Event| e.rule_id.as_deref() == Some("fs.ask (added)");
    assert!(events.iter().any(added));
    drop(expect);
    drop(to);
    assert!(agent.wait().unwrap().success());
    finish(d);
}
