//! The agent's copy of the project (LCH-08, LCH-09, LCH-12).

use crate::{
    USER,
    daemon::{Daemon, audit, finish, sandboxes, wait_for},
    isolate::{GRANT, HOME, PROJECT, agent, command, forget_states, plant, states, stdout, tree},
    run, text, user_command, with_xfs,
};
use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    path::Path,
    process::{Command, Output, Stdio},
    time::Instant,
};
use thrianta_common::event::EventClass;

const CHANGES: &str = include_str!("copies.py");
const ANSWER: &str = include_str!("answer.py");

pub const TESTS: &[(&str, fn())] = &[
    ("lch08_a_project_on_ext4", || {
        every_change("/run/t/ext4/home", "live", false);
    }),
    ("lch08_a_project_on_btrfs", || {
        every_change("/run/t/btrfs/home", "reflink", false);
    }),
    ("lch08_a_project_on_xfs", || {
        with_xfs(|| every_change("/run/t/xfs/home", "reflink", false));
    }),
    ("lch08_a_btrfs_subvolume", || {
        every_change("/run/t/btrfs/home", "btrfs", true);
    }),
    ("lch12_hostile_trees", hostile_trees),
    ("lch09_state_directories", state_directories),
    ("e05_e07_e25_commits_to_a_live_project", || {
        commits("/run/t/ext4/home");
    }),
    ("e05_e07_e25_commits_after_a_copy_on_btrfs", || {
        commits("/run/t/btrfs/home");
    }),
    ("e05_e07_e25_commits_after_a_copy_on_xfs", || {
        with_xfs(|| commits("/run/t/xfs/home"));
    }),
];

/// What `diff` must say about copies.py, whatever the file system.
const EXPECTED: &str = r"changed  changed
added!   .git/
added!   .git/config
added!   .git/hooks/
added!   .git/hooks/pre-commit
added!   .vscode  -> new-dir
added!   new-dir/Makefile
added!   own-list
added    closed/
special  closed  Permission denied (os error 13)
added    dir-after/
added    dir-after/f
deleted  dir-before/
changed  dir-to-file
changed  file-to-dir/
changed  file-to-link  -> /etc/passwd
added    evil\x1b[2K\x0aadded    README\u{202e}
deleted  gone
added    linked
added    new-dir/
added    new-dir/a/
added    new-dir/a/b/
added    new-dir/a/b/f
added    not-utf8-\xff
deleted  old-dir/
mode     only-mode  mode 600
special  pipe  Fifo
changed  same-size
added    setuid  mode 4755
added    space 
deleted  swapped/lost
deleted  swapped/sub/
changed  swapped/kept
added    swapped/new
";

fn at(home: &str, args: &[&str]) -> Command {
    let mut c = command(args);
    c.env("HOME", home).current_dir(home);
    c
}

fn every_change(home: &str, kind: &str, subvolume: bool) {
    let d = Daemon::start();
    let project = format!("{home}/work");
    if subvolume {
        run("btrfs", &["-q", "subvolume", "create", &project]);
    } else {
        fs::create_dir(&project).unwrap();
    }
    for name in [
        "changed",
        "same-size",
        "untouched",
        "only-mode",
        "gone",
        "old-dir/f",
        "old-dir/sub/f",
        "swapped/kept",
        "swapped/lost",
        "swapped/sub/f",
        "dir-before/f",
        "file-to-link",
        "file-to-dir",
        "dir-to-file/f",
        "nested/a",
        "shared",
    ] {
        let path = format!("{project}/{name}");
        fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
        fs::write(path, "content").unwrap();
    }
    // The disk has 256 MB, so a real copy of this does not fit.
    fs::write(format!("{project}/large"), vec![b'x'; 120 << 20]).unwrap();
    std::os::unix::fs::symlink("/etc/shadow", format!("{project}/link")).unwrap();
    run("chown", &["-Rh", "1000:1000", &project]);
    run("mkdir", &["-p", &format!("{project}/nested/mounted")]);
    run(
        "mount",
        &["-t", "tmpfs", "tmpfs", &format!("{project}/nested/mounted")],
    );
    fs::write(format!("{project}/nested/mounted/hidden"), "").unwrap();
    // Belongs to root, as a container may leave it behind.
    run("chmod", &["700", &format!("{project}/nested/mounted")]);
    fs::write(format!("{project}/root-only"), "").unwrap();
    run("chmod", &["600", &format!("{project}/root-only")]);
    let before = tree(&project);
    if kind == "live" {
        let o = at(home, &["run", "--project", "work", "--", "true"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(125));
        assert!(
            text(&o).contains("/work/nested/mounted is mounted inside"),
            "{}",
            text(&o)
        );
        run("umount", &[&format!("{project}/nested/mounted")]);
    }
    let before = if kind == "live" {
        tree(&project)
    } else {
        before
    };

    let grant = format!("{home}/grant.toml");
    let extra = "[commit]\nextra_sensitive = [\"own-list\"]\n";
    fs::write(&grant, format!("{GRANT}{extra}")).unwrap();
    let mut agent = at(
        home,
        &[
            "run",
            "--grant",
            &grant,
            "--project",
            "work",
            "--",
            "python3",
            "-I",
            "-c",
            CHANGES,
        ],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    let mut out = BufReader::new(agent.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    if line.is_empty() {
        panic!("{}", text(&agent.wait_with_output().unwrap()));
    }
    assert_eq!(line, "content and more False ['a', 'mounted']\n");
    assert_eq!(tree(&project), before, "the project is as it was");

    let id = sandboxes()[0].clone();
    let refused = at(home, &["discard", "--yes", &id]).output().unwrap();
    assert!(!refused.status.success() && text(&refused).contains("still running"));
    // The user goes on working. The agent has its copy, if there is one.
    fs::write(format!("{project}/shared"), "changed by the user").unwrap();
    agent.stdin.take().unwrap().write_all(b"\n").unwrap();
    line.clear();
    out.read_line(&mut line).unwrap();
    let seen = if kind == "live" {
        "changed by the user"
    } else {
        "content"
    };
    assert_eq!(line, format!("{seen} False\n"));
    let said = text(&agent.wait_with_output().unwrap());
    assert_eq!(
        said.contains("cannot make an instant copy"),
        kind == "live",
        "{said}"
    );
    assert_eq!(said.contains("not shown"), kind == "reflink", "{said}");
    assert!(said.contains(&format!("diff {id}")), "{said}");
    fs::write(format!("{project}/shared"), "content").unwrap();

    let state = format!("{home}/.local/state/thrianta/sandboxes/{id}");
    // BPF-08 refuses it, and `diff` does not count on that.
    run("chmod", &["4755", &format!("{state}/upper/setuid")]);
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(format!("{state}/meta.json")).unwrap()).unwrap();
    assert_eq!(meta["snapshot"], kind, "{meta}");
    assert_eq!(meta["project"]["text"], project);
    let listed = at(home, &["diff"]).output().unwrap();
    assert_eq!(stdout(&listed), format!("{id}  {project}\n"));
    let upper = tree(&format!("{state}/upper"));
    let o = at(home, &["diff", &id]).output().unwrap();
    assert_eq!(sorted(&stdout(&o)), sorted(EXPECTED), "{}", text(&o));
    let by_name =
        ".git 1, .git/config 1, .git/hooks 2, .vscode/tasks.json 1, Makefile 1, own-list 1";
    assert!(text(&o).contains(by_name), "{}", text(&o));
    assert_eq!(tree(&format!("{state}/upper")), upper, "diff only reads");
    let o = at(home, &["discard", "--yes", &id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(!Path::new(&state).exists());
    assert!(!at(home, &["diff", &id]).output().unwrap().status.success());

    if kind != "live" {
        run("umount", &[&format!("{project}/nested/mounted")]);
    }
    if subvolume {
        run("btrfs", &["-q", "subvolume", "delete", &project]);
    } else {
        fs::remove_dir_all(&project).unwrap();
    }
    finish(d);
}

fn sorted(s: &str) -> Vec<&str> {
    let mut lines: Vec<_> = s.lines().collect();
    lines.sort_unstable();
    lines
}

/// Trees made to break the tools that look at them.
fn hostile_trees() {
    let d = Daemon::start();
    plant();
    // The kernel lets an agent go only so deep (BPF-17). `diff` does not count on that.
    let deep = "import os\n\
        for i in range(3000):\n\
        \x20 os.mkdir('deep'); os.symlink('/', 'up'); os.chdir('deep')";
    let script = "import os\n\
        os.mkdir('wide')\n\
        for i in range(20000): os.symlink('x', f'wide/{i}')\n\
        os.truncate(os.open('sparse', os.O_CREAT | os.O_WRONLY), 1 << 40)\n\
        os.chmod('.', 0)";
    let o = agent(&["python3", "-I", "-c", script])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let state = states().remove(0);
    let id = state.rsplit('/').next().unwrap();
    let limited = |args: &[&str]| -> Output {
        // Few descriptors, little memory, little stack.
        let mut c = user_command(USER, USER, "prlimit");
        c.args(["--nofile=32", "--stack=262144", "--as=100000000", "--"]);
        c.arg(crate::CLI).args(args).output().unwrap()
    };
    let begun = Instant::now();
    let o = limited(&["diff", id]);
    let hint = format!("chmod 700 {state}/upper");
    assert!(
        !o.status.success() && text(&o).contains(&hint),
        "{}",
        text(&o)
    );
    run("chmod", &["700", &format!("{state}/upper")]);
    let mut c = user_command(USER, USER, "python3");
    c.args(["-I", "-c", deep])
        .current_dir(format!("{state}/upper"));
    assert!(c.status().unwrap().success());
    let o = limited(&["diff", id]);
    assert!(o.status.success(), "{}", text(&o));
    let out = stdout(&o);
    assert_eq!(out.matches("  -> x\n").count(), 20000);
    assert!(out.contains("added    sparse\n"));
    let too_deep = |l: &str| l.starts_with("special  deep/deep/") && l.len() > 4000;
    assert!(out.lines().any(too_deep), "the end of `deep` is mentioned");
    let o = limited(&["discard", "--yes", id]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!Path::new(&state).exists());
    println!("{:?} for both", begun.elapsed());
    assert!(begun.elapsed().as_secs() < 60);
    finish(d);
}

fn state_directories() {
    let d = Daemon::start();
    plant();
    // Without changes, nothing is left.
    let o = command(&["run", "--", "true"]).output().unwrap();
    assert!(o.status.success() && states().is_empty(), "{}", text(&o));
    // What killed launchers leave behind goes away with the next start, but
    // not what is in use, and not what holds changes.
    let start = |script: &str| {
        let mut c = agent(&["sh", "-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(c.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
        c
    };
    let mut dead = start("echo ready; sleep 100");
    let mut changed = start("echo x >file; echo ready; sleep 100");
    for c in [&mut dead, &mut changed] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    wait_for(|| sandboxes().is_empty());
    let mut running = start("echo ready; sleep 100");
    assert_eq!(states().len(), 2, "{:?}", states());
    assert!(command(&["run", "--", "true"]).status().unwrap().success());
    assert_eq!(states().len(), 2, "{:?}", states());
    running.kill().unwrap();
    running.wait().unwrap();
    wait_for(|| sandboxes().is_empty());
    // Someone else can read it: refused.
    let base = format!("{HOME}/.local/state/thrianta/sandboxes");
    run("chmod", &["755", &base]);
    let o = command(&["run", "--", "echo", "started"]).output().unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o).contains("yours alone"), "{}", text(&o));
    run("chmod", &["700", &base]);
    // Names that are no ids lead nowhere.
    for id in ["..", "../../..", "", "x/../..", &"g".repeat(32)] {
        for what in [&["diff"][..], &["discard", "--yes"], &["commit"]] {
            let o = command(&[what, &[id]].concat()).output().unwrap();
            assert!(!o.status.success(), "{what:?} {id}");
        }
    }
    assert!(Path::new(PROJECT).exists() && GRANT.contains("version"));
    forget_states();
    finish(d);
}

/// CMT-05 to CMT-11, after real sandboxes.
fn commits(home: &str) {
    let d = Daemon::start();
    let project = format!("{home}/commits");
    let states = format!("{home}/.local/state/thrianta/sandboxes");
    let _ = fs::remove_dir_all(&states);
    fs::create_dir(&project).unwrap();
    for name in ["README", "delete-me", "stays"] {
        fs::write(format!("{project}/{name}"), "old").unwrap();
    }
    run("chown", &["-R", "1000:1000", &project]);
    let grant = format!("{home}/grant.toml");
    fs::write(&grant, GRANT).unwrap();

    let read = |name: &str| fs::read_to_string(format!("{project}/{name}")).ok();
    let left = || -> Vec<String> {
        let all = fs::read_dir(&states).unwrap();
        all.map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    // What an agent leaves, by its id.
    let after = |script: &str| {
        // Without a copy, times tell what changed, in seconds.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let args = ["run", "--grant", &grant, "--project", "commits", "--"];
        let o = at(home, &[&args[..], &["sh", "-c", script]].concat())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        wait_for(|| sandboxes().is_empty());
        left().remove(0)
    };
    // The program at a terminal where a user gives these answers.
    let answering = |answers: &[&str], args: &[&str]| {
        let mut c = user_command(USER, USER, "python3");
        c.env("HOME", home).current_dir(home);
        c.args(["-I", "-c", ANSWER, &serde_json::to_string(answers).unwrap()]);
        c.arg(crate::CLI).args(args).output().unwrap()
    };
    let refused = |id: &str, why: &str| {
        let before = tree(&project);
        let o = answering(&["yes", "yes", "yes"], &["commit", id]);
        assert!(
            !o.status.success() && text(&o).contains(why),
            "{}",
            text(&o)
        );
        assert_eq!(tree(&project), before, "all or nothing");
        let o = at(home, &["discard", "--yes", id]).output().unwrap();
        assert!(o.status.success() && left().is_empty(), "{}", text(&o));
    };

    let id = after("ln -s /etc/passwd link; echo fine >other");
    refused(&id, "link: "); // E05
    let id = after("echo new >README; echo fine >other");
    fs::write(format!("{project}/README"), "by the user").unwrap();
    refused(&id, "README: was changed in the project"); // E25

    let id = after(
        "echo new >README; rm delete-me; mkdir -p .git/hooks d; echo x >d/f; \
         echo evil >.git/hooks/pre-commit; chmod +x .git/hooks/pre-commit",
    );
    let before = tree(&project);
    // DMN-14: a pipe is no person.
    let mut piped = at(home, &["commit", &id]);
    let o = piped.stdin(Stdio::null()).output().unwrap();
    assert!(!o.status.success(), "{}", text(&o));
    // E07: it is asked about, and a no is a no.
    let o = answering(&[""], &["commit", &id]);
    let asked = text(&o).contains("Can make your computer run something");
    assert!(!o.status.success() && asked, "{}", text(&o));
    assert_eq!(tree(&project), before);

    let o = answering(&["yes", "yes", "yes"], &["commit", &id]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(read("README").unwrap(), "new\n");
    assert_eq!(read("d/f").unwrap(), "x\n");
    assert_eq!(read(".git/hooks/pre-commit").unwrap(), "evil\n");
    assert!(read("delete-me").is_none() && read("stays").is_some());
    let names = fs::read_dir(&project).unwrap().count();
    assert_eq!(names, 4, "nothing of ours is left");

    // CMT-11: a no keeps it, a yes deletes it.
    let o = answering(&["no"], &["discard", &id]);
    assert!(!o.status.success() && left().len() == 1, "{}", text(&o));
    let o = answering(&["yes"], &["discard", &id]);
    assert!(o.status.success() && left().is_empty(), "{}", text(&o));
    let logged: Vec<_> = audit()
        .into_iter()
        .filter(|e| e.sandbox_id.to_string() == id)
        .map(|e| e.class)
        .filter(|c| c.name().starts_with("commit.") || *c == EventClass::AskResolved)
        .collect();
    let expected = [
        EventClass::CommitRejected,
        EventClass::AskResolved,
        EventClass::CommitApplied,
        EventClass::CommitDiscarded,
    ];
    assert_eq!(logged, expected);
    fs::remove_dir_all(&project).unwrap();
    finish(d);
}
