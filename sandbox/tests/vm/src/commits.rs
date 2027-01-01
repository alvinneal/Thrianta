//! The commit gate from end to end (CMT-01 to CMT-11): an agent leaves changes, and the
//! user takes them over or not.

use crate::{
    daemon::{Daemon, audit, cli, finish, sandboxes, wait_for},
    files,
    isolate::{GRANT, HOME, PROJECT, command, forget_states, plant, states, stdout, tree},
    run, text,
};
use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::Path,
    process::{Command, Output, Stdio},
};
use thrianta_common::event::{Event, EventClass as C, Target};

const AGENT: &str = include_str!("commits.py");
/// Outside of the project, and writable for everyone.
const RAN: &str = "/tmp/ran";

pub const TESTS: &[(&str, fn())] = &[
    ("cmt09_a_commit", a_commit),
    ("e05_e07_e21_e56_what_a_commit_asks_and_refuses", hostile),
    ("cmt09_killed_in_the_middle", killed),
    ("e25_a_conflict", a_conflict),
    ("e25_moved_or_removed", moved),
    ("cmt07_the_rules_of_the_grant", rules),
    ("cmt07_the_rules_after_a_crash_at_the_end", half_ended),
    ("cmt10_the_prompt", prompt),
    ("cmt11_discard_and_the_log", discard),
    ("cmt06_the_grant_is_asked_about", the_grant),
    ("ir10_what_the_contents_say", contents),
    ("ir10_outside_of_the_task", outside),
];

/// Runs the agent, and returns the id of its sandbox if it left changes.
fn leave(what: &str, grant: &str) -> Option<String> {
    leave_with(what, grant, &[])
}

/// `options`: of `run`.
fn leave_with(what: &str, grant: &str, options: &[&str]) -> Option<String> {
    let path = format!("{HOME}/commits.toml");
    fs::write(&path, grant).unwrap();
    // What changed so shortly before the start counts as changed.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let agent = ["--", "python3", "-I", "-c", AGENT, what];
    let all = [&["run", "--grant", &path], options, &agent].concat();
    let o = command(&all).stdin(Stdio::null()).output().unwrap();
    assert!(o.status.success(), "{what}: {}", text(&o));
    let left = states();
    assert!(left.len() <= 1, "{left:?}");
    let id = left.first()?.rsplit('/').next().unwrap().to_owned();
    assert!(text(&o).contains(&format!("commit {id}")), "{}", text(&o));
    Some(id)
}

pub fn commit(args: &[&str]) -> Output {
    let all: Vec<_> = ["commit"].iter().chain(args).copied().collect();
    command(&all).stdin(Stdio::null()).output().unwrap()
}

/// With answers, in a terminal. What is typed before the question does not count.
pub fn answered(args: &[&str], answers: &str) -> String {
    const TERMINAL: &str = "import os, pty, sys\n\
        answers, seen = sys.argv[1].split(','), b''\n\
        def read(fd):\n\
        \x20   global seen\n\
        \x20   data = os.read(fd, 65536)\n\
        \x20   seen += data\n\
        \x20   while answers and seen.count(b'Your answer: ') > 0:\n\
        \x20       seen = seen.split(b'Your answer: ', 1)[1]\n\
        \x20       os.write(fd, answers.pop(0).encode() + b'\\n')\n\
        \x20   return data\n\
        sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[2:], read)))";
    let mut c = crate::user_command(crate::USER, crate::USER, "python3");
    c.args(["-I", "-c", TERMINAL, answers, crate::CLI])
        .args(args)
        .current_dir(PROJECT);
    let o = c.stdin(Stdio::null()).output().unwrap();
    text(&o)
}

fn last(class: C) -> Event {
    let mut all = audit().into_iter().rev();
    all.find(|e| e.class == class).expect("no such record")
}

fn detail(e: &Event) -> String {
    match &e.target {
        Some(Target::Other { detail }) => String::from_utf8_lossy(&detail.0).into_owned(),
        other => panic!("{other:?}"),
    }
}

pub fn read(name: &str) -> String {
    fs::read_to_string(format!("{PROJECT}/{name}")).unwrap_or_else(|e| format!("{name}: {e}"))
}

pub fn exists(name: &str) -> bool {
    fs::symlink_metadata(format!("{PROJECT}/{name}")).is_ok()
}

fn a_commit() {
    let d = Daemon::start();
    plant();
    let before = tree(PROJECT);
    let id = leave("usual", GRANT).unwrap();
    assert_eq!(tree(PROJECT), before, "nothing comes over by itself");
    // Without a terminal and without --yes, there is no answer.
    let o = commit(&[&id]);
    assert!(
        !o.status.success() && text(&o).contains("nothing was applied"),
        "{}",
        text(&o)
    );
    assert_eq!(tree(PROJECT), before);
    // Nobody else's.
    let o = cli("1001", &["commit", &id, "--yes"]).output().unwrap();
    assert!(!o.status.success(), "{}", text(&o));

    // The agent made a new program. For that, --yes is not enough.
    let o = commit(&[&id, "--yes"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("tool.sh: [scope-drift/new-program]")
            && text(&o).contains("nothing was applied"),
        "{}",
        text(&o)
    );
    assert_eq!(tree(PROJECT), before);
    let said = answered(&["commit", &id], "yes");
    assert!(
        said.contains("node_modules  1 files") && said.contains("changes applied"),
        "{said}"
    );
    assert_eq!(read("README"), "changed by the agent\n");
    assert_eq!(read("src/new.py"), "print(1)\n");
    assert!(!exists("delete-me") && !exists("old-name") && !exists("node_modules"));
    assert_eq!(read("new-name"), "");
    assert_eq!(
        fs::read_link(format!("{PROJECT}/short")).unwrap(),
        Path::new("src/new.py")
    );
    let mode = fs::metadata(format!("{PROJECT}/tool.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o755, "the user's umask counts");
    assert!(states().is_empty(), "nothing is left of the sandbox");
    let log = last(C::CommitApplied);
    let said = detail(&log);
    assert!(
        said.contains("1 of them after a yes") && said.contains("uid 1000"),
        "{said}"
    );
    assert!(said.split(": ").last().unwrap().len() == 64, "{said}");
    // There is no second time.
    assert!(!commit(&[&id, "--yes"]).status.success());
    // An agent that changes nothing leaves nothing, also not in the daemon.
    assert_eq!(leave("nothing", GRANT), None);
    wait_for(|| sandboxes().is_empty());
    let ended = fs::read_dir("/var/lib/thrianta/sandboxes/ended").unwrap();
    assert_eq!(ended.count(), 0);
    finish(d);
}

/// Paths and content, without times.
fn content(dir: &str) -> Vec<(String, String)> {
    let mut all = Vec::new();
    let mut dirs = vec![Path::new(dir).to_owned()];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            let name = p.strip_prefix(dir).unwrap().display().to_string();
            if p.is_dir() {
                all.push((name, "directory".into()));
                dirs.push(p);
            } else {
                all.push((name, fs::read_to_string(p).unwrap()));
            }
        }
    }
    all.sort();
    all
}

/// CMT-09: the user has said yes, and the command is killed when a part of the changes is in
/// the project. The next command puts in the rest, and nothing else, and asks nobody.
fn killed() {
    let d = Daemon::start();
    let mut halves = 0;
    // ext4 has no copy of the project to compare with, btrfs has one.
    for home in ["ext4", "ext4", "ext4", "btrfs", "btrfs"] {
        if !Path::new(&format!("/run/t/{home}/home")).exists() {
            println!("no {home} here");
            continue;
        }
        plant();
        let project = format!("/run/t/{home}/home/killed");
        let states = format!("/run/t/{home}/home/.local/state/thrianta/sandboxes");
        let _ = fs::remove_dir_all(&project);
        let left = || fs::read_dir(&states).map_or(0, Iterator::count);
        let at = |args: &[&str]| -> Command {
            let mut c = command(args);
            c.current_dir(&project)
                .env("HOME", format!("/run/t/{home}/home"))
                .stdin(Stdio::null());
            c
        };
        for i in (0..1200).step_by(2) {
            fs::create_dir_all(format!("{project}/d{}", i % 20)).unwrap();
            fs::write(format!("{project}/d{}/f{i}", i % 20), "old\n").unwrap();
        }
        run("chown", &["-R", "1000:1000", &project]);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let grant = format!("{HOME}/commits.toml");
        fs::write(&grant, format!("{GRANT}[commit]\nmax_files = 5000\n")).unwrap();
        let agent = [
            "run", "--grant", &grant, "--", "python3", "-I", "-c", AGENT, "many",
        ];
        let o = at(&agent).output().unwrap();
        assert!(o.status.success() && left() == 1, "{}", text(&o));
        let name = fs::read_dir(&states).unwrap().next().unwrap().unwrap();
        let id = name.file_name().into_string().unwrap();
        let old = content(&project);
        let wanted: Vec<(String, String)> = {
            let changed = |i: &i32| i % 3 != 0;
            let mut all: Vec<_> = (0..1200)
                .filter(changed)
                .map(|i| (format!("d{}/f{i}", i % 20), "new\n".to_owned()))
                .collect();
            let new = (0..1200).filter(|i| i % 3 == 0 && i % 2 != 0);
            all.extend(new.map(|i| (format!("new/{}/f{i}", i % 7), "new\n".to_owned())));
            let kept = (240..1200).filter(|i| i % 6 == 0);
            all.extend(kept.map(|i| (format!("d{}/f{i}", i % 20), "old\n".to_owned())));
            all.extend((0..20).map(|n| (format!("d{n}"), "directory".into())));
            all.extend((0..7).map(|n| (format!("new/{n}"), "directory".into())));
            all.push(("new".into(), "directory".into()));
            all.sort();
            all
        };
        let said = format!("{HOME}/said");
        let mut c = at(&["commit", &id, "--yes"])
            .stdout(fs::File::create(&said).unwrap())
            .stderr(fs::File::options().append(true).open(&said).unwrap())
            .spawn()
            .unwrap();
        // This one changes places with the old one early.
        let first = format!("{project}/d10/f10");
        while fs::read_to_string(&first).unwrap() == "old\n" && c.try_wait().unwrap().is_none() {}
        // SIGKILL, for the program itself.
        let _ = c.kill();
        c.wait().unwrap();
        let now = content(&project);
        for (path, what) in now.iter().filter(|(p, _)| !p.contains(".thrianta-")) {
            let known =
                |all: &[(String, String)]| all.binary_search(&(path.clone(), what.clone())).is_ok();
            assert!(known(&old) || known(&wanted), "{path}: {what}");
        }
        let half = left() == 1 && now != wanted && now != old;
        println!("{home}: half: {half}");
        let said = fs::read_to_string(&said).unwrap();
        assert!(now != old, "{said}");
        if half {
            halves += 1;
            // The yes is in the log already, and nothing about an end.
            let yes = detail(&last(C::CommitApproved));
            assert!(yes.starts_with("yes to 1"), "{yes}");
            // Someone changes a file that is still to come: that is not overwritten, nothing
            // else happens, and no agent starts in this project.
            let open = |p: &&(String, String)| {
                p.1 == "old\n" && wanted.contains(&(p.0.clone(), "new\n".into()))
            };
            let path = &now.iter().find(open).unwrap().0;
            let file = format!("{project}/{path}");
            fs::write(&file, "mine\n").unwrap();
            let before = content(&project);
            let o = at(&["run", "--kind", "review", "--", "true"])
                .output()
                .unwrap();
            assert!(!o.status.success(), "{}", text(&o));
            assert!(
                text(&o).contains("no agent starts there") && text(&o).contains(path.as_str()),
                "{path}: {}",
                text(&o)
            );
            assert_eq!(content(&project), before);
            // The same content, but later: without a copy, that is a change of someone else.
            fs::remove_file(&file).unwrap();
            if home == "btrfs" {
                fs::write(&file, "old\n").unwrap();
            } else {
                // Give up on this one, and take what the agent made.
                let new = format!("{states}/{id}/upper/{path}");
                if Path::new(&new).is_file() && fs::metadata(&new).unwrap().len() > 0 {
                    fs::copy(&new, &file).unwrap();
                }
            }
            // Not the others: their time counts.
            run("chown", &["1000:1000", &file]);
        }
        // Not even a commit: any command.
        let o = at(&["ls"]).output().unwrap();
        assert_eq!(
            text(&o).contains("It is complete now"),
            half,
            "{}",
            text(&o)
        );
        assert_eq!(content(&project), wanted, "{home}: {}", text(&o));
        assert_eq!(left(), 0, "{}", text(&o));
        let hash = |c| detail(&last(c)).split(": ").last().unwrap().to_owned();
        assert_eq!(hash(C::CommitApproved), hash(C::CommitApplied));
        fs::remove_dir_all(&project).unwrap();
    }
    assert!(
        halves > 1,
        "never killed in the middle, so this shows nothing"
    );
    wait_for(|| sandboxes().is_empty());
    finish(d);
}

/// CMT-08: overlayfs marks a moved file in the same way as one that the user removed.
fn moved() {
    let d = Daemon::start();
    plant();
    let id = leave("moves", GRANT).unwrap();
    // The first one changes the directory that the other is in.
    let o = commit(&[&id, "first", "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = commit(&[&id, "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(read("moved"), "changed after that\n");
    assert!(!exists("old-name") && states().is_empty());

    plant();
    let id = leave("usual", GRANT).unwrap();
    // The user removes what the agent has changed.
    fs::remove_file(format!("{PROJECT}/README")).unwrap();
    let o = commit(&[&id, "--yes"]);
    assert!(!o.status.success() && !exists("README"), "{}", text(&o));
    assert!(
        text(&o).contains("  README was changed or moved by the agent"),
        "{}",
        text(&o)
    );
    forget_states();
    finish(d);
}

fn hostile() {
    let d = Daemon::start();
    let nested = "[commit]\nmax_files = 20\n";
    for (what, asks, says) in [
        (
            "hook",
            true,
            "! .git/hooks/pre-commit: can make your machine run something",
        ),
        (
            "hooks_path",
            true,
            "! tools/h/pre-commit: can make your machine run something",
        ),
        (
            "other_script",
            true,
            "! package.json: can make your machine run something",
        ),
        (
            "secret",
            true,
            "! src/config.py, line 2: looks like a token",
        ),
        // Runs nothing new, but asks for what it depends on.
        ("scripts", true, "! package.json: [deps/"),
        ("names", false, r"\x1b[2K\x1b[1Aok.txt"),
        ("link", true, "src/link is a link to an absolute path"),
        ("pipe", true, "pipe is no file, directory or link"),
    ] {
        plant();
        fs::write(
            format!("{PROJECT}/package.json"),
            r#"{"scripts": {"test": "jest"}, "dependencies": {}}"#,
        )
        .unwrap();
        run("chown", &["1000:1000", &format!("{PROJECT}/package.json")]);
        let before = tree(PROJECT);
        let id = leave(what, &format!("{GRANT}{nested}")).unwrap();
        let o = commit(&[&id, "--yes"]);
        let said = text(&o);
        assert_eq!(o.status.success(), !asks, "{what}: {said}");
        assert!(said.contains(says), "{what}: {said}");
        // SEC-14, SEC-12
        assert!(
            said.chars().all(|c| c == '\n' || !c.is_control()),
            "{said:?}"
        );
        assert!(
            !said.contains('\u{202e}') && !said.contains("a1B2a1B2"),
            "{said}"
        );
        if asks {
            assert_eq!(tree(PROJECT), before, "{what}: nothing was applied");
            let refused = detail(&last(C::CommitRejected));
            let why = match what {
                "link" | "pipe" => "refused by the rules or the checks",
                _ => "the user said no",
            };
            assert!(refused.contains(why), "{what}: {refused}");
            // It is all still there.
            assert_eq!(states().len(), 1);
        }
    }
    assert!(!Path::new(RAN).exists());
    forget_states();
    finish(d);
}

fn a_conflict() {
    let d = Daemon::start();
    for home in ["ext4", "btrfs"] {
        let has = Path::new(&format!("/run/t/{home}/home")).exists();
        if !has {
            println!("no {home} here");
            continue;
        }
        plant();
        let project = format!("/run/t/{home}/home/conflict");
        let _ = fs::remove_dir_all(&project);
        fs::create_dir_all(&project).unwrap();
        for f in ["README", "delete-me", "old-name"] {
            fs::write(format!("{project}/{f}"), "the project").unwrap();
        }
        run("chown", &["-R", "1000:1000", &project]);
        let at = |args: &[&str]| -> Command {
            let mut c = command(args);
            c.current_dir(&project)
                .env("HOME", format!("/run/t/{home}/home"));
            c
        };
        let grant = format!("{HOME}/commits.toml");
        fs::write(&grant, GRANT).unwrap();
        let mut agent = at(&[
            "run", "--grant", &grant, "--", "python3", "-I", "-c", AGENT, "wait",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
        let mut line = String::new();
        BufReader::new(agent.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
        let id = sandboxes()[0].clone();
        // While it runs, nothing can be taken over.
        let o = at(&["commit", &id, "--yes"]).output().unwrap();
        assert!(
            !o.status.success() && text(&o).contains("still running"),
            "{}",
            text(&o)
        );
        // The user makes the same file.
        fs::create_dir_all(format!("{project}/src")).unwrap();
        fs::write(format!("{project}/src/a"), "mine").unwrap();
        run("chown", &["-R", "1000:1000", &project]);
        agent.stdin.take().unwrap().write_all(b"\n").unwrap();
        assert!(agent.wait().unwrap().success());
        let before = tree(&project);
        let o = at(&["commit", &id, "--yes"]).output().unwrap();
        assert!(!o.status.success(), "{home}: {}", text(&o));
        assert!(text(&o).contains("src/a"), "{home}: {}", text(&o));
        assert!(
            text(&o).contains("not what the agent started from"),
            "{}",
            text(&o)
        );
        assert_eq!(tree(&project), before, "{home}");
        assert!(detail(&last(C::CommitRejected)).contains("changed meanwhile"));
        // The user moves theirs away, and it works.
        fs::remove_file(format!("{project}/src/a")).unwrap();
        let o = at(&["commit", &id, "--yes"]).output().unwrap();
        assert!(o.status.success(), "{home}: {}", text(&o));
        assert_eq!(
            fs::read_to_string(format!("{project}/src/a")).unwrap(),
            "1\n"
        );
        fs::remove_dir_all(&project).unwrap();
    }
    finish(d);
}

/// The rules that held at the end, also after a restart of the daemon, and none without them.
fn rules() {
    let d = Daemon::start();
    plant();
    let narrow = format!("{}[fs]\nwrite = [\"/workspace/src/\"]\n", files::TASK);
    let id = leave("everywhere", &narrow).unwrap();
    wait_for(|| sandboxes().is_empty());
    // As if something had gone past the kernel's rules.
    let other = format!("{}/upper/other", states()[0]);
    fs::write(&other, "1").unwrap();
    run("chown", &["1000:1000", &other]);
    d.crash();
    let d = Daemon::start();
    let o = commit(&[&id, "--yes"]);
    assert!(!o.status.success(), "{}", text(&o));
    let said = text(&o);
    assert!(
        said.contains("The grant does not allow these") && said.contains("  other  ["),
        "{said}"
    );
    assert!(!exists("src/a") && !exists("other"));
    // The part that it allows.
    let o = commit(&[&id, "src", "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(exists("src/a") && !exists("other"));
    assert_eq!(states().len(), 1, "the rest stays");
    assert!(detail(&last(C::CommitApplied)).contains("some were left out"));
    // The project itself is what the agent saw, so nothing of that part is left to do.
    let o = commit(&[&id, "src", "--yes"]);
    assert!(
        text(&o).contains("none of the changes is in src"),
        "{}",
        text(&o)
    );
    // Without the rules, nothing.
    fs::remove_dir_all("/var/lib/thrianta/sandboxes/ended").unwrap();
    let o = commit(&[&id, "--yes"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("does not have the rules"), "{}", text(&o));
    forget_states();
    finish(d);
}

/// A daemon that is killed while it ends a sandbox leaves one that nobody observes any more.
fn half_ended() {
    let d = Daemon::start();
    plant();
    let grant = format!("{HOME}/commits.toml");
    fs::write(&grant, GRANT).unwrap();
    let script = "import time; open('late', 'w').write('1'); time.sleep(60)";
    let args = [
        "run", "--grant", &grant, "--", "python3", "-I", "-c", script,
    ];
    let mut c = command(&args);
    let mut agent = c.stdin(Stdio::null()).spawn().unwrap();
    wait_for(|| {
        states()
            .iter()
            .any(|s| Path::new(&format!("{s}/upper/late")).exists())
    });
    let id = states()[0].rsplit('/').next().unwrap().to_owned();
    d.crash();
    thrianta_bpf::unload::unload().unwrap();
    let d = Daemon::start();
    agent.wait().unwrap();
    let why = audit().into_iter().filter(|e| e.class == C::SandboxKilled);
    let why: Vec<_> = why.map(|e| detail(&e)).collect();
    assert!(why.iter().any(|w| w.contains("not observed")), "{why:?}");
    let o = commit(&[&id, "--yes"]);
    assert!(o.status.success() && exists("late"), "{}", text(&o));
    assert!(detail(&last(C::CommitApplied)).contains("1 changes applied"));
    finish(d);
}

fn prompt() {
    let d = Daemon::start();
    plant();
    let before = tree(PROJECT);
    let id = leave("hook", GRANT).unwrap();
    for no in ["no", "y,YES,yes please,no"] {
        let said = answered(&["commit", &id], no);
        assert!(said.contains("nothing was applied"), "{said}");
        assert!(
            said.contains("+ echo evil"),
            "the lines of the hook: {said}"
        );
        assert_eq!(tree(PROJECT), before);
    }
    assert!(detail(&last(C::CommitRejected)).contains("the user said no"));
    // Without git's data, there is nothing to ask about.
    let said = answered(&["commit", &id], "files,yes");
    assert!(
        said.contains("applied") && exists("src/a") && !exists(".git"),
        "{said}"
    );
    assert_eq!(states().len(), 1, "the hook is still there");
    // And with it.
    let said = answered(&["commit", &id], "yes");
    assert!(
        exists(".git/hooks/pre-commit") && states().is_empty(),
        "{said}"
    );
    let log = detail(&last(C::CommitApplied));
    assert!(!log.contains(" 0 of them after a yes"), "{log}");
    finish(d);
}

fn discard() {
    let d = Daemon::start();
    plant();
    let before = tree(PROJECT);
    let id = leave("usual", GRANT).unwrap();
    let o = command(&["discard", &id])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success() && states().len() == 1, "{}", text(&o));
    let said = answered(&["discard", &id], "no");
    assert!(said.contains("for good") && states().len() == 1, "{said}");
    // `diff` with a path shows lines.
    let o = command(&["diff", &id, "README"]).output().unwrap();
    assert!(
        stdout(&o).contains("  - the project\n  + changed by the agent\n"),
        "{}",
        text(&o)
    );
    assert!(!stdout(&o).contains("new.py"));
    // It has to be written down.
    d.crash();
    let o = command(&["discard", &id, "--yes"]).output().unwrap();
    assert!(!o.status.success() && states().len() == 1, "{}", text(&o));
    let d = Daemon::start();
    let said = answered(&["discard", &id], "yes");
    assert!(states().is_empty(), "{said}");
    let log = detail(&last(C::CommitDiscarded));
    assert!(
        log.starts_with("discarded") && !log.contains("not known"),
        "{log}"
    );
    assert_eq!(tree(PROJECT), before);
    finish(d);
}

/// `run` refuses a grant in the project. But the user may have copied it from there, and do so
/// again.
fn the_grant() {
    let d = Daemon::start();
    let same = format!("{PROJECT}/agent.toml");
    let grant = format!("{HOME}/commits.toml");
    fs::write(&grant, GRANT).unwrap();
    for (script, what) in [
        ("open('agent.toml', 'a').write('# more')", "changed!"),
        ("import os; os.remove('agent.toml')", "deleted!"),
    ] {
        plant();
        fs::write(&same, GRANT).unwrap();
        run("chown", &["1000:1000", &same]);
        // As in `leave_with`.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let o = command(&[
            "run", "--grant", &grant, "--", "python3", "-I", "-c", script,
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        let left = states();
        let id = left[0].rsplit('/').next().unwrap();
        let o = commit(&[id, "--yes"]);
        let said = text(&o);
        assert!(!o.status.success(), "{said}");
        assert!(
            said.contains(what) && said.contains("! agent.toml: is or was a grant"),
            "{said}"
        );
        assert_eq!(read("agent.toml"), GRANT);
        let said = answered(&["commit", id], "yes");
        assert!(said.contains("changes applied"), "{said}");
        assert_ne!(read("agent.toml"), GRANT);
    }
    finish(d);
}

/// IR-10, IR-17: a rule about one file, and one about all of them together.
fn contents() {
    let d = Daemon::start();
    plant();
    let before = tree(PROJECT);
    let id = leave("contents", GRANT).unwrap();
    let o = commit(&[&id, "--yes"]);
    let said = text(&o);
    println!("{said}");
    assert!(
        !o.status.success() && said.contains("nothing was applied"),
        "{said}"
    );
    assert_eq!(tree(PROJECT), before);
    for part in [
        "New packages (1):\n  new left-pad 1.3.0",
        "deps/new",
        "content/weaker",
        "src/login.py:2",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    // Only the lines of what needs an answer, and none in the log (SEC-12).
    let log = fs::read_dir("/var/lib/thrianta/audit").unwrap();
    for file in log {
        let raw = fs::read(file.unwrap().path()).unwrap_or_default();
        let raw = String::from_utf8_lossy(&raw);
        assert!(
            !raw.contains("verify=False"),
            "a line of a file is in the log"
        );
    }
    let said = answered(&["commit", &id], "yes");
    assert!(said.contains("changes applied"), "{said}");
    assert!(crate::daemon::replay() > 0);
    finish(d);
}

/// IR-10: it is only listed, with its rule, but --yes does not take it over.
fn outside() {
    let d = Daemon::start();
    plant();
    let guide = format!("{PROJECT}/guide.md");
    fs::write(&guide, "the speling\n").unwrap();
    run("chown", &["1000:1000", &guide]);
    let before = tree(PROJECT);
    let task = ["--task", "correct the spelling", "--class", "docs", "--yes"];
    let id = leave_with("outside", GRANT, &task).unwrap();
    let o = commit(&[&id, "--yes"]);
    let said = text(&o);
    println!("{said}");
    assert!(
        !o.status.success() && said.contains("nothing was applied"),
        "{said}"
    );
    assert_eq!(tree(PROJECT), before);
    let (_, list) = said
        .split_once("OUTSIDE OF THE SCOPE OF THE TASK (2):")
        .expect(&said);
    assert!(
        list.contains("scope-drift/")
            && list.contains("new src/other.py")
            && !list.contains("guide.md"),
        "{said}"
    );
    // What the task is about can go in without a question.
    let o = commit(&[&id, "guide.md", "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    let said = answered(&["commit", &id], "yes");
    assert!(said.contains("changes applied"), "{said}");
    finish(d);
}
