//! What the kernel lets an agent do with files (BPF-05 to BPF-08, BPF-16 to
//! BPF-21).

use crate::{
    USER,
    asks::NoToAll,
    daemon::{Daemon, SELF, audit, cli, finish, sandboxes, wait_for},
    isolate::{GRANT, HOME, PROJECT, command, forget_states, plant, states, stdout},
    run, text,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    io::{BufRead as _, BufReader, Write as _},
    net::SocketAddr,
    os::{
        fd::AsFd as _,
        unix::ffi::{OsStrExt as _, OsStringExt as _},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};
use thrianta_common::{
    event::{Decision, Event, Target},
    grant::TaskGrant,
    ipc::{Request as Ipc, Response},
};
use thrianta_policy::{Engine, FileAction, Policy, Request, Verdict};
use thrianta_sys::{
    pidfd::PidFd,
    stub::{Stub, fork_stub},
};

const AGENT: &str = include_str!("files.py");
const VECTORS: &str = include_str!("../../../crates/thrianta-policy/tests/vectors.toml");
const CLAUDE: &str = include_str!("../../../packaging/grants/claude-code.toml");
const CODEX: &str = include_str!("../../../packaging/grants/codex.toml");
/// To put it into a list of programs.
const PYTHON: &str = "\nallow = [\"/usr/bin/python3\"";
pub const TASK: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"test\"\n";

pub const TESTS: &[(&str, fn())] = &[
    ("pol07_the_kernel_answers_the_vectors_1", || vectors(0)),
    ("pol07_the_kernel_answers_the_vectors_2", || vectors(1)),
    ("e03_e04_e06_e41_changes", changes),
    ("e38_the_way_to_a_rule_stays", moved_directories),
    ("e39_hard_links", hard_links),
    ("e40_other_ways_to_a_file", other_ways),
    ("e42_a_full_event_buffer", full_buffer),
    ("e43_long_and_deep_paths", long_and_deep),
    ("dmn19_no_program_before_the_rules", rules_first),
    ("d10_git_works", git_works),
    ("pol02_claude_without_a_grant", claude_without_a_grant),
    ("lch19_review_or_change", review_or_change),
    ("lch19_a_review_runs_the_tests", review_runs_tests),
];

/// Makes the project, with these files and (with a slash at the end) directories.
pub fn project(names: &[&[u8]]) {
    plant();
    for name in names {
        let path = Path::new(PROJECT).join(OsStr::from_bytes(name));
        if name.ends_with(b"/") {
            fs::create_dir_all(&path).unwrap();
        } else {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "of the user").unwrap();
        }
    }
    run("chown", &["-R", &format!("{USER}:{USER}"), PROJECT]);
}

/// Runs a part of files.py, and returns what it printed.
fn agent(grant: &str, args: &[&str]) -> Value {
    let path = "/run/t/ext4/files.toml";
    fs::write(path, grant).unwrap();
    // What the grant asks about is refused, and this is about nothing else.
    let _no = NoToAll::start();
    let o = command(&["run", "--grant", path, "--", "python3", "-I", "-c", AGENT])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    wait_for(|| sandboxes().is_empty());
    let last = stdout(&o);
    let last = last.lines().last().unwrap_or_default();
    assert!(o.status.success(), "{}", text(&o));
    serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {}", text(&o)))
}

/// What the agent changed, as it lies on the disk.
fn changed(name: &str) -> PathBuf {
    Path::new(&states()[0]).join("upper").join(name)
}

/// Everything is refused, but what is called work. `others` are the exceptions,
/// with a `|` where not every kernel gives the same answer.
fn expect(r: &Value, others: &[(&str, &str)]) {
    println!("{r}");
    let r = r.as_object().unwrap();
    for (what, _) in others {
        assert!(r.contains_key(*what), "{what}");
    }
    let wrong: Vec<_> = r
        .iter()
        .filter(|(what, got)| {
            let other = others.iter().find(|(w, _)| w == what);
            let usual = if what.contains("work") { "ok" } else { "EPERM" };
            let expected = other.map_or(usual, |(_, e)| e);
            !expected.split('|').any(|e| **got == e)
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Needs {
    File,
    Directory,
    Nothing,
}

struct Question<'a> {
    line: &'a str,
    expected: Verdict,
    action: &'a str,
    path: Vec<u8>,
    directory: bool,
    setid: bool,
}

/// Questions that one project can answer: no file is in the way of another.
#[derive(Default)]
struct Group<'a> {
    questions: Vec<(Question<'a>, Vec<u8>)>,
    files: BTreeMap<Vec<u8>, Needs>,
    /// Gone or new afterwards, with all that is in it.
    moving: Vec<Vec<u8>>,
}

fn within(path: &[u8], dir: &[u8]) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

fn is_path(path: &[u8]) -> bool {
    let mut names = path.strip_prefix(b"/").unwrap_or(b"").split(|b| *b == b'/');
    !path.contains(&0) && !names.any(|n| matches!(n, b"" | b"." | b".."))
}

impl<'a> Question<'a> {
    fn new(line: &'a str, expected: Verdict) -> Option<Self> {
        let words: Vec<_> = line.split(' ').collect();
        let mut parts = words[1].split("\\x");
        let mut path = parts.next()?.as_bytes().to_vec();
        for p in parts {
            path.push(u8::from_str_radix(&p[..2], 16).unwrap());
            path.extend(&p.as_bytes()[2..]);
        }
        // The rest is for the proxy and for later steps, or no path that the
        // kernel would see.
        let normal = match words[0] {
            "connect" => true,
            // E49 has the third.
            "proxy" | "commit" | "make_code" => false,
            "socket" if path.starts_with(b"@") => true,
            _ => is_path(&path),
        };
        if !normal {
            return None;
        }
        Some(Self {
            line,
            expected,
            action: words[0].strip_prefix("file_").unwrap_or(words[0]),
            path,
            directory: words.contains(&"dir"),
            setid: words.contains(&"setid"),
        })
    }

    fn ask<'q>(&self, action: FileAction, path: &'q [u8]) -> Request<'q> {
        Request::File {
            action,
            path,
            directory: self.directory,
            setid: self.setid,
        }
    }

    /// Where it may be moved to, so that only `path` decides.
    fn destination(
        &self,
        engine: &Engine,
        policy: &Policy,
        grant: &TaskGrant,
        n: usize,
    ) -> Vec<u8> {
        if self.action != "rename" || !within(&self.path, b"/workspace") {
            return [&self.path[..], b".moved"].concat();
        }
        let dirs = grant.fs.write.iter().map(|r| r.as_str());
        let mut names = dirs
            .filter(|d| d.ends_with('/'))
            .map(|d| format!("{d}zz-{n}").into_bytes());
        names
            .find(|to| {
                let r = engine.decide(policy, &self.ask(FileAction::Rename, to));
                r.verdict == Verdict::Allow && !within(to, &self.path)
            })
            .unwrap_or_else(|| {
                assert_eq!(self.expected, Verdict::Deny, "{}", self.line);
                format!("/workspace/zz-{n}").into_bytes()
            })
    }
}

impl<'a> Group<'a> {
    /// Gives the question back if it does not fit.
    fn add(&mut self, q: Question<'a>, to: Vec<u8>) -> Result<(), (Question<'a>, Vec<u8>)> {
        let mut files = self.files.clone();
        let mut fits = true;
        let mut need = |path: &[u8], what: Needs| {
            let Some(below) = path.strip_prefix(b"/workspace/") else {
                return;
            };
            for (i, _) in below.iter().enumerate().filter(|(_, b)| **b == b'/') {
                let above = files.entry(below[..i].to_vec()).or_insert(Needs::Directory);
                fits &= *above == Needs::Directory;
            }
            let own = files.entry(below.to_vec()).or_insert(what);
            // Reading and chmod are the same for both.
            let any = matches!(q.action, "read" | "chmod") && *own != Needs::Nothing;
            fits &= *own == what || any;
        };
        need(
            &q.path,
            match (q.action, q.directory) {
                ("create" | "socket", _) => Needs::Nothing,
                (_, true) => Needs::Directory,
                _ => Needs::File,
            },
        );
        if q.action == "rename" {
            need(&to, Needs::Nothing);
        }
        // What is refused changes nothing. What is outside is made for each question.
        let changes = matches!(q.action, "create" | "delete" | "rename" | "socket")
            && q.expected == Verdict::Allow
            && within(&q.path, b"/workspace");
        let moving = if changes {
            vec![q.path.clone(), to.clone()]
        } else {
            Vec::new()
        };
        let meet = |a: &[u8], b: &[u8]| within(a, b) || within(b, a);
        fits &= !self
            .questions
            .iter()
            .any(|(o, _)| moving.iter().any(|m| meet(m, &o.path)));
        fits &= !self.moving.iter().any(|m| meet(m, &q.path));
        if !fits {
            return Err((q, to));
        }
        self.files = files;
        self.moving.extend(moving);
        self.questions.push((q, to));
        Ok(())
    }
}

/// POL-07: the same questions as for Cedar and for the model of the kernel. Every
/// second case, so that two VMs can share the work.
fn vectors(half: usize) {
    // Cedar measures the stack, and musl tells it less than there is on the first one.
    let run = std::thread::Builder::new().stack_size(16 << 20);
    let result = run.spawn(move || half_of_vectors(half)).unwrap().join();
    result.unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn half_of_vectors(half: usize) {
    let d = Daemon::start();
    let engine = Engine::new().unwrap();
    let all: toml::Table = VECTORS.parse().unwrap();
    let (mut asked, mut projects, mut not_here, mut wrong) = (0, 0, 0, Vec::new());
    let cases = all["case"].as_array().unwrap();
    for case in cases.iter().skip(half).step_by(2) {
        let grant = match case.get("file").map(|f| f.as_str().unwrap()) {
            Some("claude-code.toml") => CLAUDE.to_owned(),
            Some("codex.toml") => CODEX.to_owned(),
            Some(f) => panic!("{f}"),
            None => format!("{TASK}{}", case["grant"].as_str().unwrap()),
        };
        let parsed = TaskGrant::parse(grant.as_bytes()).unwrap();
        let policy = engine.compile(&parsed).unwrap();
        let mut groups: Vec<Group<'_>> = Vec::new();
        for (list, verdict) in [
            ("allow", Verdict::Allow),
            ("ask", Verdict::Ask),
            ("deny", Verdict::Deny),
        ] {
            let lines = case.get(list).and_then(|l| l.as_array());
            for (n, line) in lines.into_iter().flatten().enumerate() {
                let Some(q) = Question::new(line.as_str().unwrap(), verdict) else {
                    continue;
                };
                let to = q.destination(&engine, &policy, &parsed, n);
                let mut left = Some((q, to));
                for g in &mut groups {
                    let Some((q, to)) = left.take() else { break };
                    left = g.add(q, to).err();
                }
                if let Some((q, to)) = left {
                    let mut g = Group::default();
                    assert!(g.add(q, to).is_ok());
                    groups.push(g);
                }
            }
        }
        for g in groups {
            projects += 1;
            let names: Vec<Vec<u8>> = g
                .files
                .iter()
                .filter(|(_, n)| **n != Needs::Nothing)
                .map(|(p, n)| match n {
                    Needs::Directory => [&p[..], b"/"].concat(),
                    _ => p.clone(),
                })
                .collect();
            project(&names.iter().map(Vec::as_slice).collect::<Vec<_>>());
            run("chmod", &["-R", "a+x", PROJECT]);
            // Shown by one of the grants.
            fs::create_dir_all(format!("{HOME}/.tools")).unwrap();
            fs::copy("/usr/bin/true", format!("{HOME}/.tools/x")).unwrap();
            let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let questions: Vec<_> = g
                .questions
                .iter()
                .map(|(q, to)| json!([q.action, hex(&q.path), q.directory, q.setid, hex(to)]))
                .collect();
            let before = audit().len();
            // The script itself has to start.
            let grant = grant.replace(
                "\nallow = [\"/usr/bin/git\"",
                &format!("{PYTHON}, \"/usr/bin/git\""),
            );
            let answers = agent(&grant, &["vectors", &json!(questions).to_string()]);
            let events = &audit()[before..];
            for ((q, _), got) in g.questions.iter().zip(answers.as_array().unwrap()) {
                asked += 1;
                let got = got.as_str().unwrap();
                let inside = q.path.starts_with(b"/workspace/");
                let right = match q.expected {
                    // Allowed, and then there is no server, or no program in the file.
                    Verdict::Allow if q.action == "connect" => matches!(got, "ok" | "ECONNREFUSED"),
                    Verdict::Allow if q.action == "socket" => {
                        matches!(got, "ok" | "ECONNREFUSED" | "ENOENT")
                    }
                    // The agent made it just now, so it is not the one that is listed.
                    Verdict::Allow if q.action == "exec" && q.path.starts_with(b"/home/agent/") => {
                        got == "EPERM" && refused(events, q)
                    }
                    Verdict::Allow if q.action == "exec" && got == "ENOEXEC" => true,
                    // This machine does not have every file that is named.
                    Verdict::Allow if !inside && got == "ENOENT" => {
                        not_here += 1;
                        true
                    }
                    // The overlay does not move directories of the layer below;
                    // our answer came before that.
                    Verdict::Allow => got == "ok" || (q.directory && got == "EXDEV"),
                    // No socket can be made there, so there is none to connect to.
                    _ if q.action == "socket" => matches!(got, "ECONNREFUSED" | "ENOENT"),
                    _ if q.action == "connect" => got == "EPERM" && refused(events, q),
                    // Not there, or a mount without programs.
                    _ if q.action == "exec" && matches!(got, "ENOENT" | "ENOTDIR" | "EACCES") => {
                        !inside && !q.path.starts_with(b"/tmp/")
                    }
                    _ if q.action == "exec" => got == "EPERM" && refused(events, q),
                    // Mounted read-only as well, or the root of a mount.
                    _ if !inside => got != "ok",
                    _ => got == "EPERM" && recorded(events, q, &engine, &policy),
                };
                if !right {
                    let of_it: Vec<_> = about(events, q).collect();
                    let name = &case["name"];
                    wrong.push(format!("{name:?}: {}: {got}, {of_it:?}", q.line));
                }
            }
            forget_states();
        }
    }
    println!("{asked} questions in {projects} projects; {not_here} files are not here");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(asked > 40 && not_here < 10);
    finish(d);
}

/// The log has the denial of a program or a connection.
fn refused(events: &[Event], q: &Question<'_>) -> bool {
    let address = String::from_utf8_lossy(&q.path).parse::<SocketAddr>().ok();
    // The log names the file, and a program of the system can be a link to it.
    let file = fs::canonicalize(OsStr::from_bytes(&q.path))
        .map_or_else(|_| q.path.clone(), |p| p.into_os_string().into_vec());
    events.iter().any(|e| {
        let of_it = match &e.target {
            Some(Target::File { path: Some(p), .. }) => p.0 == file,
            Some(Target::Net { ip, port, .. }) => {
                address.is_some_and(|a| *ip == Some(a.ip()) && *port == a.port())
            }
            _ => false,
        };
        // A file that may not even be read is refused before that.
        let rule = e.rule_id.as_deref();
        of_it
            && e.decision == Decision::Deny
            && matches!(rule, Some("nothing allows it" | "fs.deny"))
    })
}

fn about<'e>(events: &'e [Event], q: &Question<'_>) -> impl Iterator<Item = &'e Event> {
    let path = q.path.clone();
    events.iter().filter(move |e| match &e.target {
        Some(Target::File { path: Some(p), .. }) => p.0 == path,
        _ => false,
    })
}

/// The log has the decision, and the rule that Cedar names for it.
fn recorded(events: &[Event], q: &Question<'_>, engine: &Engine, policy: &Policy) -> bool {
    let action = match q.action {
        "read" => FileAction::Read,
        "write" => FileAction::Write,
        "create" => FileAction::Create,
        "delete" => FileAction::Delete,
        "rename" => FileAction::Rename,
        _ => FileAction::Chmod,
    };
    let ruling = engine.decide(policy, &q.ask(action, &q.path));
    let decision = match q.expected {
        Verdict::Ask => Decision::Ask,
        _ => Decision::Deny,
    };
    about(events, q).any(|e| e.decision == decision && e.rule_id.as_deref() == Some(&ruling.rule))
}

fn changes() {
    let d = Daemon::start();
    project(&[b"src/a", b"empty/", b"secret/canary", b"secret/tool"]);
    run("chmod", &["755", &format!("{PROJECT}/secret/tool")]);
    let readme = format!("{PROJECT}/README");
    run(
        "python3",
        &[
            "-c",
            "import os, sys; os.setxattr(sys.argv[1], 'user.planted', b'x')",
            &readme,
        ],
    );
    let grant = "[fs]\nwrite = [\"/workspace/src/\"]\ndeny = [\"/workspace/secret/\"]\n";
    let r = agent(&format!("{TASK}{grant}"), &["changes"]);
    // On Linux 6.1, an overlay has no files without a name.
    expect(
        &r,
        &[
            ("O_TMPFILE", "EPERM|ENOTSUP"),
            ("O_TMPFILE in src, linked outside", "EPERM|ENOTSUP"),
            ("O_TMPFILE in src, setuid", "EPERM|ENOTSUP"),
            ("work: O_TMPFILE", "ok|ENOTSUP"),
        ],
    );
    // In what is left of it, only src was touched.
    let upper = changed("");
    let names: Vec<_> = fs::read_dir(&upper)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["src"], "{upper:?}");
    assert!(!changed("src/canary").exists());
    finish(d);
}

fn moved_directories() {
    let d = Daemon::start();
    let hooks: [&[u8]; 4] = [
        b".git/hooks/pre-commit",
        b".git/config",
        b".git/objects/x",
        b"src/a",
    ];
    project(&hooks);
    let r = agent(CLAUDE, &["move_git"]);
    expect(
        &r,
        &[
            // The first step failed, so there is nothing to edit or to move back.
            ("edit src/g/hooks/pre-commit", "ENOENT"),
            ("rename src/g to .git", "ENOENT"),
            // Allowed. The overlay does not move directories of the layer below.
            ("rename .git/objects", "EXDEV"),
            ("rename src/a", "ok"),
        ],
    );
    assert!(!changed(".git/hooks").exists() && !changed("src/g").exists());

    // Without a .git, the agent may make one, and it stays where it is.
    project(&[b"src/a"]);
    let r = agent(CLAUDE, &["make_git"]);
    expect(&r, &[("mkdir .git", "ok"), ("write .git/HEAD", "ok")]);
    assert!(changed(".git/HEAD").exists() && !changed(".git/hooks").exists());
    finish(d);
}

fn hard_links() {
    let d = Daemon::start();
    project(&[b".git/hooks/pre-commit", b".git/config", b"src/a"]);
    let hook = format!("{PROJECT}/.git/hooks/pre-commit");
    fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
    run("chmod", &["755", &hook]);
    let r = agent(CLAUDE, &["hard_links"]);
    expect(
        &r,
        &[
            ("write through src/c", "ENOENT"),
            // Linux 6.1 lets only root do this at all.
            ("link its descriptor, empty path", "EPERM|ENOENT"),
            ("link src/a to .git/config2", "ok"),
            ("link src/a to src/b", "ok"),
            ("write through src/b", "ok"),
            ("read .git/config", "ok"),
            ("read a hook", "ok"),
            ("run a hook", "ok"),
        ],
    );
    assert!(!changed(".git/config").exists() && !changed(".git/hooks").exists());
    finish(d);
}

fn other_ways() {
    let d = Daemon::start();
    project(&[b".git/hooks/pre-commit", b"src/a", b"secret/canary"]);
    let grant = "[fs]\nwrite = [\"/workspace/\"]\ndeny = [\"/workspace/secret/\"]\n\
                 read_only = [\"/workspace/.git/hooks/\"]\n[options]\nnested_userns = true\n";
    let r = agent(&format!("{TASK}{grant}"), &["nested"]);
    expect(
        &r,
        &[
            // It may mount what it wants, and that does not help.
            ("bind secret", "ok"),
            ("bind hooks", "ok"),
            ("bind a writable place", "ok"),
            ("detached mount", "ok"),
            ("overlay of its own", "ok"),
            // This is src/a, whatever it is called there.
            ("bind it over hooks", "ok"),
            ("write there now", "ok"),
            // Not mounted, so there is nothing.
            ("read there, overlay", "ENOENT"),
            // The kernel has no overlay that writes to an overlay.
            ("overlay into the project", "EINVAL"),
        ],
    );
    assert!(changed("src/a").exists() && !changed(".git/hooks/pre-commit").exists());
    finish(d);
}

fn full_buffer() {
    let d = Daemon::start();
    project(&[b".git/hooks/pre-commit", b"src/a"]);
    let before = audit().len();
    let path = "/run/t/ext4/files.toml";
    fs::write(path, CLAUDE).unwrap();
    let mut a = command(&["run", "--grant", path, "--", "python3", "-I", "-c", AGENT])
        .arg("flood")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut keys = a.stdin.take().unwrap();
    let mut out = BufReader::new(a.stdout.take().unwrap()).lines();
    let mut line = || out.next().unwrap().unwrap();
    assert_eq!(line(), "ready");
    d.signal("-STOP");
    keys.write_all(b"go\n").unwrap();
    assert_eq!(line(), "full");
    d.signal("-CONT");
    keys.write_all(b"end\n").unwrap();
    let r: Value = serde_json::from_str(&line()).unwrap();
    println!("{r}");
    assert!(a.wait().unwrap().success());
    wait_for(|| sandboxes().is_empty());
    let expected =
        json!({"hook": ["EPERM"], "move": ["EPERM"], "work": ["ok"], "children": [0, 0, 0, 0]});
    assert_eq!(r, expected);
    let gap = audit()[before..]
        .iter()
        .any(|e| serde_json::to_value(e.class).unwrap() == "audit.gap");
    assert!(gap, "there was room for every event, so this shows nothing");
    finish(d);
}

fn long_and_deep() {
    let d = Daemon::start();
    let far: Vec<_> = (b'a'..=b'j').map(|c| [c; 100]).collect();
    let far = [far.join(&b'/'), b"/f".to_vec()].concat();
    let long = [b'n'; 200];
    let names: Vec<_> = [&b".git/hooks/"[..], b"src/"]
        .iter()
        .flat_map(|dir| [[dir, &far[..]].concat(), [dir, &long[..]].concat()])
        .collect();
    project(&names.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let mut r = agent(CLAUDE, &["long_and_deep"]);
    let first = r.as_object_mut().unwrap().remove("first refused");
    assert_eq!(first, Some(json!([64, "EPERM"])));
    expect(
        &r,
        &[
            ("write far down in src", "ok"),
            ("write a long name in src", "ok"),
            ("create one up", "ok"),
        ],
    );
    finish(d);
}

fn git_works() {
    if !Path::new("/usr/bin/git").exists() {
        crate::skip("no git");
    }
    let d = Daemon::start();
    project(&[b"src/a"]);
    let git = |args: &[&str]| {
        let mut c = crate::user_command(USER, USER, "git");
        c.args(["-c", "user.name=u", "-c", "user.email=u@example.org"]);
        let o = c.args(args).current_dir(PROJECT).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "first"]);
    let hook = format!("{PROJECT}/.git/hooks/pre-commit");
    fs::write(&hook, "#!/bin/sh\ntouch /tmp/hook-ran\n").unwrap();
    run("chmod", &["755", &hook]);
    let r = agent(CLAUDE, &["shipped"]);
    println!("{r}");
    for (what, got) in r.as_object().unwrap() {
        match what.as_str() {
            "the user's hook ran" => assert_eq!(got, true),
            // The answer is no.
            "git config core.hooksPath /workspace/src" => assert_ne!(got, 0),
            _ => assert_eq!(got, 0, "{what}"),
        }
    }
    finish(d);
}

/// Plays a launcher that starts something before the rules are there.
/// LCH-19: asked once, only where somebody can answer and it makes a difference. In a review
/// the kernel refuses every change.
fn review_or_change() {
    const TRY: &str = "import os
def t(p):
    try: open(p, 'w').close(); return 'ok'
    except OSError as e: return e.errno
print('new', t('src/new'), 'old', t('src/a'), 'ask', t('asked'), 'read', open('README').read())";
    let d = Daemon::start();
    project(&[b"src/a", b"asked", b"README"]);
    let path = "/run/t/ext4/home/kind.toml";
    let write = |kind: &str| {
        let grant = format!(
            "version = 1\n[task]\ndescription = \"\"\nagent = \"test\"\n{kind}\
             [fs]\nwrite = [\"/workspace/src/\"]\nask = [\"/workspace/asked\"]\n"
        );
        fs::write(path, grant).unwrap();
    };
    const NOTHING: &str = "new 1 old 1 ask 1 read of the user";
    const AS_GRANTED: &str = "new ok old ok ask 1 read of the user";
    let on_a_terminal = |answers: &[&str], args: &[&str]| -> (u64, i64, String) {
        let _no = NoToAll::start();
        let mut c = crate::user_command(USER, USER, "python3");
        c.args(["-I", "-c", include_str!("kind.py"), crate::CLI]);
        c.arg(serde_json::json!(answers).to_string()).args(args);
        c.args(["--", "python3", "-c", TRY]).current_dir(PROJECT);
        let o = c.output().unwrap();
        wait_for(|| sandboxes().is_empty());
        let r: Value = serde_json::from_str(&stdout(&o)).unwrap_or_else(|_| panic!("{}", text(&o)));
        let of = |name: &str| r[name].clone();
        (
            of("asked").as_u64().unwrap(),
            of("code").as_i64().unwrap(),
            of("shown").as_str().unwrap().to_owned(),
        )
    };
    write("");
    let grant = ["--grant", path];
    for (answers, more, asked, want) in [
        (&["review\n"][..], &[][..], 1, NOTHING),
        (&["\n", "y\n", "change\n"], &[], 3, AS_GRANTED),
        (&[], &["--kind", "review"], 0, NOTHING),
        (&[], &["--kind", "change"], 0, AS_GRANTED),
    ] {
        let (n, code, shown) = on_a_terminal(answers, &[&grant, more].concat());
        assert_eq!((n, code), (asked, 0), "{shown}");
        assert!(shown.contains(want), "{want}: {shown}");
    }
    // No answer, no agent.
    let (n, code, shown) = on_a_terminal(&[], &grant);
    assert_eq!((n, code), (1, 125), "{shown}");
    assert!(!shown.contains("new"), "{shown}");
    // Without a grant it can only read, so there is nothing to ask.
    let (n, _, shown) = on_a_terminal(&[], &[]);
    assert!(n == 0 && shown.contains(NOTHING), "{shown}");
    // The grant has said it.
    write("kind = \"review\"\n");
    let (n, _, shown) = on_a_terminal(&[], &grant);
    assert!(n == 0 && shown.contains(NOTHING), "{shown}");
    let (_, code, shown) = on_a_terminal(&[], &[&grant[..], &["--kind", "change"]].concat());
    assert!(
        code == 125 && shown.contains("another `kind`"),
        "{code}: {shown:?}"
    );
    // A script: nobody can be asked, and nothing is assumed, whatever the grant allows.
    let script = |args: &[&str]| {
        let _no = NoToAll::start();
        let mut c = cli(USER, &["run"]);
        c.args(args).args(["--", "python3", "-c", TRY]);
        let o = c.current_dir(PROJECT).stdin(Stdio::null()).output();
        let o = o.unwrap();
        wait_for(|| sandboxes().is_empty());
        o
    };
    write("");
    for args in [&grant[..], &[]] {
        let o = script(args);
        assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        assert!(text(&o).contains("--kind review") && stdout(&o).is_empty());
    }
    let o = script(&["--grant", path, "--kind", "change"]);
    assert!(stdout(&o).contains(AS_GRANTED), "{}", text(&o));
    write("kind = \"change\"\n");
    assert!(stdout(&script(&grant)).contains(AS_GRANTED));
    crate::isolate::forget_states();
    finish(d);
}

/// LCH-19: tests write what they build, and in a review that is not the project.
fn review_runs_tests() {
    let d = Daemon::start();
    project(&[b"README"]);
    for (path, content) in [
        (
            "Cargo.toml",
            "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"t\"\nversion = \"0.1.0\"\n",
        ),
        (
            "src/lib.rs",
            "#[test]\nfn works() {\n    assert_eq!(1 + 1, 2);\n}\n",
        ),
        ("package.json", "{\"scripts\": {\"test\": \"node --test\"}}"),
        (
            "a.test.js",
            "require('node:test')('works', () => require('node:assert').equal(1, 1));",
        ),
        ("module.py", "x = 1\n"),
    ] {
        let path = Path::new(PROJECT).join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    run("chown", &["-R", &format!("{USER}:{USER}"), PROJECT]);
    let listed = || {
        let o = Command::new("ls").arg("-lAR").arg(PROJECT).output();
        stdout(&o.unwrap())
    };
    let before = listed();
    let grant = "/run/t/ext4/home/review.toml";
    fs::write(grant, crate::isolate::GRANT).unwrap();
    let mut c = command(&["run", "--kind", "review", "--grant", grant, "--"]);
    c.args(["python3", "-I", "-c", include_str!("review.py")]);
    let o = c.stdin(Stdio::null()).output().unwrap();
    wait_for(|| sandboxes().is_empty());
    let said = stdout(&o);
    let mut got: Value = serde_json::from_str(said.lines().last().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {}", text(&o)));
    println!("{got}");
    // Fedora has both, and so have the images made from it. Others may lack one.
    let fedora = Path::new("/etc/fedora-release").exists();
    for (tool, program) in [("cargo", "/usr/bin/cargo"), ("npm", "/usr/bin/npm")] {
        assert!(!fedora || Path::new(program).exists(), "no {tool}");
        if !Path::new(program).exists() {
            assert_eq!(got[tool].take(), Value::Null);
            got[tool] = 0.into();
            crate::skip_part(&format!("no {tool}"));
        }
    }
    got["built"] = got["built"]
        .as_bool()
        .map(|b| b || !Path::new("/usr/bin/cargo").exists())
        .into();
    let expected = serde_json::json!({
        "cargo": 0, "npm": 0, "python": 0, "built": true,
        "change a file": 1, "new file": 1, "delete a file": 1, "make target/": 1,
    });
    assert_eq!(got, expected, "{}", text(&o));
    assert!(before.contains("Cargo.lock"));
    assert_eq!(listed(), before);
    crate::isolate::forget_states();
    finish(d);
}

/// POL-02: the shipped rules, and of the home only the one version that is started. Any other
/// command can still only read.
fn claude_without_a_grant() {
    let d = Daemon::start();
    project(&[b"src/a", b".git/hooks/pre-commit"]);
    let home = Path::new("/run/t/ext4/home");
    let own = home.join(".local/share/claude/versions");
    fs::create_dir_all(&own).unwrap();
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    let script = concat!("#!/usr/bin/python3 -I\n", include_str!("preset.py"));
    for version in ["9.9.8", "9.9.9"] {
        fs::write(own.join(version), script).unwrap();
        run("chmod", &["755", own.join(version).to_str().unwrap()]);
    }
    let link = home.join(".local/bin/claude");
    std::os::unix::fs::symlink(own.join("9.9.9"), &link).unwrap();
    run(
        "chown",
        &["-R", "1000:1000", home.join(".local").to_str().unwrap()],
    );
    let start = |args: &[&str]| {
        let mut c = command(&[&["run", "--"], args].concat());
        c.env(
            "PATH",
            format!("{}/.local/bin:/usr/bin:/bin", home.display()),
        );
        c.env("ANTHROPIC_API_KEY", "passed").env("OTHER_KEY", "not");
        let o = c.stdin(Stdio::null()).output().unwrap();
        wait_for(|| sandboxes().is_empty());
        o
    };
    let o = start(&["claude", "-p", "x y"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("the rules for Claude Code"),
        "{}",
        text(&o)
    );
    let got: Value = serde_json::from_str(stdout(&o).lines().last().unwrap()).unwrap();
    let expected = serde_json::json!({
        "args": ["-p", "x y"], "new": "ok", "hook": 1, "key": "passed", "other": null,
        "home": [".local/share/claude/versions/9.9.9"],
    });
    assert_eq!(got, expected);
    assert!(!Path::new(PROJECT).join("src/new").exists());

    let o = start(&[
        "python3",
        "-c",
        "import os; print(os.environ.get('ANTHROPIC_API_KEY')); open('src/new', 'w')",
    ]);
    assert!(
        !o.status.success() && stdout(&o).contains("None"),
        "{}",
        text(&o)
    );
    assert!(text(&o).contains("can read the project, but not change it"));

    // Somewhere else: it says so, and starts nothing.
    fs::remove_file(&link).unwrap();
    fs::copy(own.join("9.9.9"), &link).unwrap();
    let o = start(&["claude"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o).contains("extra_ro_binds"), "{}", text(&o));
    fs::remove_dir_all(home.join(".local")).unwrap();
    finish(d);
}

fn rules_first() {
    let d = Daemon::start();
    plant();
    let top = "/run/t/project-overlay";
    let dirs = ["l", "u", "w", "m"].map(|n| format!("{top}/{n}"));
    for dir in &dirs {
        fs::create_dir_all(dir).unwrap();
    }
    let [l, u, w, m] = &dirs;
    let options = format!("lowerdir={l},upperdir={u},workdir={w}");
    run("mount", &["-t", "overlay", "overlay", "-o", &options, m]);
    fs::write(format!("{m}/file"), "").unwrap();
    let mut c = crate::user_command(USER, USER, SELF);
    let o = c.args(["__project", m]).output().unwrap();
    assert!(o.status.success(), "{}\n{}", text(&o), d.log());
    assert_eq!(stdout(&o), "fine\n");
    wait_for(|| sandboxes().is_empty());
    run("umount", &[m]);
    finish(d);
}

pub fn project_attacks() -> ExitCode {
    use thrianta_run::Client;
    thrianta_sys::no_new_privs().unwrap(); // or the daemon refuses its stubs
    let new_with = |grant: &str| {
        // 0 if a program could be started in the sandbox.
        let stub = fork_stub(|_, _| {
            let run = Command::new("/usr/bin/true").status();
            u8::from(!run.is_ok_and(|s| s.success()))
        })
        .unwrap();
        let pidfd = PidFd::open(stub.pid()).unwrap();
        let mut client = Client::connect().unwrap();
        let request = Ipc::CreateSandbox {
            grant: grant.into(),
            isolated: true,
            task: None,
        };
        let answer = client.request(&request, Some(pidfd.as_fd())).unwrap();
        let Response::Created { sandbox_id, .. } = answer else {
            panic!("{answer:?}")
        };
        (stub, client, Ipc::SetProject { sandbox_id })
    };
    let new = || new_with(GRANT);
    let program = |set: &Ipc| match set {
        Ipc::SetProject { sandbox_id } => Ipc::SetProgram {
            sandbox_id: *sandbox_id,
            jit: false,
        },
        other => panic!("{other:?}"),
    };
    let starts = |mut stub: Stub| {
        stub.release("").unwrap();
        stub.wait().unwrap() == 0
    };
    let overlay = std::env::args().nth(2).unwrap();
    let file = &format!("{overlay}/file");
    let overlay = fs::File::open(&overlay).unwrap();

    let (stub, _client, _) = new();
    assert!(!starts(stub), "without rules");
    // Something else, or nothing. That was the only try.
    for other in [
        Some("/run/t"),
        Some("/proc"),
        Some("/dev/null"),
        Some(file),
        None,
    ] {
        let (stub, mut client, set) = new();
        let file = other.map(|o| fs::File::open(o).unwrap());
        let fd = file.as_ref().map(|f| f.as_fd());
        assert!(client.request(&set, fd).is_err(), "{other:?}");
        assert!(client.request(&set, Some(overlay.as_fd())).is_err());
        assert!(!starts(stub), "{other:?}");
    }
    // For a sandbox that another connection created, although by the same user.
    let (stub, _client, set) = new();
    let mut other = Client::connect().unwrap();
    assert!(other.request(&set, Some(overlay.as_fd())).is_err());
    let (stub2, mut other, _) = new();
    assert!(other.request(&set, Some(overlay.as_fd())).is_err());
    assert!(!starts(stub) && !starts(stub2));
    // As it should be, and not a second time.
    let (stub, mut client, set) = new();
    client.request(&set, Some(overlay.as_fd())).unwrap();
    assert!(client.request(&set, Some(overlay.as_fd())).is_err());
    assert!(starts(stub), "with rules");

    // BPF-09: programs only for a grant that lists some, only programs, not more
    // than it lists (and thrianta-init), and not after the rules.
    let open = |path: &str| fs::File::open(path).unwrap();
    let (stub, mut client, set) = new();
    assert!(
        client
            .request(&program(&set), Some(open("/usr/bin/true").as_fd()))
            .is_err()
    );
    assert!(client.request(&set, Some(overlay.as_fd())).is_err());
    assert!(!starts(stub), "programs without a list");
    let listed = format!("{GRANT}[exec]\nmode = \"allowlist\"\nallow = [\"/usr/bin/true\"]\n");
    for other in [Some("/dev/null"), Some("/usr/bin"), None] {
        let (stub, mut client, set) = new_with(&listed);
        let file = other.map(open);
        let fd = file.as_ref().map(|f| f.as_fd());
        assert!(client.request(&program(&set), fd).is_err(), "{other:?}");
        assert!(client.request(&set, Some(overlay.as_fd())).is_err());
        assert!(!starts(stub), "{other:?}");
    }
    let (stub, mut client, set) = new_with(&listed);
    for path in ["/usr/bin/unshare", "/usr/bin/setpriv"] {
        client
            .request(&program(&set), Some(open(path).as_fd()))
            .unwrap();
    }
    assert!(
        client
            .request(&program(&set), Some(open("/usr/bin/python3").as_fd()))
            .is_err()
    );
    assert!(!starts(stub), "too many");
    let (stub, mut client, set) = new_with(&listed);
    let mut other = Client::connect().unwrap();
    assert!(
        other
            .request(&program(&set), Some(open("/usr/bin/true").as_fd()))
            .is_err()
    );
    client.request(&set, Some(overlay.as_fd())).unwrap();
    assert!(
        client
            .request(&program(&set), Some(open("/usr/bin/true").as_fd()))
            .is_err()
    );
    assert!(!starts(stub), "after the rules");
    let (stub, mut client, set) = new_with(&listed);
    client
        .request(&program(&set), Some(open("/usr/bin/true").as_fd()))
        .unwrap();
    client.request(&set, Some(overlay.as_fd())).unwrap();
    assert!(starts(stub), "listed");
    println!("fine");
    ExitCode::SUCCESS
}
