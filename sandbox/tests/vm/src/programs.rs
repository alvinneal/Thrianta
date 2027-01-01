//! Which programs an agent can start (BPF-09, BPF-19), and sockets that are not
//! its own (BPF-10).

use crate::{
    daemon::{Daemon, audit, finish, path_of, sandboxes, wait_for},
    files::{TASK, project},
    isolate::{HOME, PROJECT, command, forget_states, stdout},
    run, text,
};
use serde_json::Value;
use std::{
    fs,
    os::unix::{
        fs::{MetadataExt as _, symlink},
        net::{UnixDatagram, UnixListener},
    },
    process::{Output, Stdio},
};
use thrianta_common::event::{Decision, EventClass};

const AGENT: &str = include_str!("programs.py");

pub const TESTS: &[(&str, fn())] = &[
    ("e45_only_listed_programs", only_listed),
    ("e45_programs_of_the_agent", programs_of_the_agent),
    ("e45_bpf19_numbers_on_btrfs", numbers_on_btrfs),
    ("e46_sockets_of_the_machine", sockets_of_the_machine),
];

fn start(home: &str, grant: &str, args: &[&str]) -> Output {
    let path = "/run/t/ext4/programs.toml";
    fs::write(path, format!("{TASK}{grant}")).unwrap();
    let o = command(&["run", "--grant", path, "--"])
        .args(args)
        .env("HOME", home)
        .current_dir(format!("{home}/project"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    wait_for(|| sandboxes().is_empty());
    o
}

fn agent(home: &str, grant: &str, args: &[&str]) -> (Value, String) {
    agent_of(AGENT, home, grant, args)
}

/// Runs a script of Python that prints JSON, and returns that and all it printed.
pub fn agent_of(script: &str, home: &str, grant: &str, args: &[&str]) -> (Value, String) {
    let o = start(
        home,
        grant,
        &[&["python3", "-I", "-c", script], args].concat(),
    );
    assert!(o.status.success(), "{}", text(&o));
    let r = serde_json::from_str(&stdout(&o)).unwrap_or_else(|e| panic!("{e}: {}", text(&o)));
    println!("{r:#}");
    (r, text(&o))
}

fn script(path: &str, content: &str) {
    fs::write(path, content).unwrap();
    run("chmod", &["755", path]);
}

/// Everything is refused, but what begins like one of these.
pub fn expect(r: &Value, others: &[(&str, &str)]) {
    let r = r.as_object().unwrap();
    for (what, _) in others {
        assert!(r.keys().any(|k| k.starts_with(what)), "{what}");
    }
    let wrong: Vec<_> = r
        .iter()
        .filter(|(what, got)| {
            let other = others.iter().find(|(w, _)| what.starts_with(w));
            **got != other.map_or("EPERM", |(_, e)| e)
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn only_listed() {
    let d = Daemon::start();
    project(&[b"tools/run", b"src/a"]);
    let tools = format!("{PROJECT}/tools");
    script(&format!("{tools}/run"), "#!/usr/bin/python3 -I\n");
    script(&format!("{tools}/for-another"), "#!/usr/bin/setpriv\n");
    symlink("/usr/bin/setpriv", format!("{tools}/link")).unwrap();
    let grant = "[fs]\nwrite = [\"/workspace/\"]\nread_only = [\"/workspace/tools/\"]\n\
        [exec]\nmode = \"allowlist\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/unshare\", \
        \"/workspace/tools/run\", \"/workspace/tools/for-another\", \"/workspace/tools/link\", \
        \"/usr/bin/not-there\", \"/usr/bin\"]\n";
    let (r, said) = agent(HOME, grant, &["only_listed"]);
    expect(
        &r,
        &[
            // Its interpreter is not listed.
            ("listed script for another", "EPERM"),
            ("listed", "ok"),
            ("on a mount without programs", "EACCES"),
        ],
    );
    // What cannot be started later is said at the start.
    for path in ["/workspace/tools/link", "/usr/bin/not-there", "/usr/bin"] {
        assert!(said.contains(&format!("exec.allow: {path}: ")), "{said}");
    }
    let events = audit();
    let recorded = |path: &str, decision: Decision, rule: &str| {
        let mut all = events.iter().filter(|e| e.class == EventClass::ProcExec);
        assert!(
            all.any(|e| path_of(e) == path
                && e.decision == decision
                && e.rule_id.as_deref() == Some(rule)),
            "{path}"
        );
    };
    recorded("/usr/bin/unshare", Decision::Allow, "exec.allow");
    recorded("/usr/bin/setpriv", Decision::Deny, "nothing allows it");
    recorded("/tmp/y", Decision::Deny, "nothing allows it");
    // The agent itself.
    let o = start(HOME, grant, &["/usr/bin/setpriv", "--version"]);
    assert_eq!(o.status.code(), Some(126), "{}", text(&o));
    assert!(text(&o).contains("exec.allow"), "{}", text(&o));
    // A listed program that could become any other.
    let grant = grant.replace("/workspace/tools/\"", "/workspace/other/\"");
    let o = start(HOME, &grant, &["python3", "--version"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o).contains("change into any other program"),
        "{}",
        text(&o)
    );
    forget_states();
    finish(d);
}

fn programs_of_the_agent() {
    let d = Daemon::start();
    project(&[b"src/a"]);
    let grant = "[fs]\nwrite = [\"/workspace/\"]\n[exec]\nmode = \"allowlist\"\n\
        allow = [\"/usr/bin/python3\"]\nallow_workspace = true\n";
    // As many as a grant can have, and none that the test wants refused.
    let more: Vec<_> = fs::read_dir("/usr/bin")
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        // With the loader in the list, any program can be started through it.
        .filter(|n| !["setpriv", "python3", "ld.so"].contains(&&n[..]))
        .filter(|n| {
            n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
        })
        .take(255)
        .map(|n| format!(", \"/usr/bin/{n}\""))
        .collect();
    assert_eq!(more.len(), 255);
    let grant = &grant.replace("python3\"", &format!("python3\"{}", more.concat()));
    let (r, _) = agent(HOME, grant, &["copies"]);
    expect(
        &r,
        &[
            ("copy of", "ok"),
            ("script in", "ok"),
            ("in memory", "ok"),
            ("on a mount without programs", "EACCES"),
        ],
    );
    forget_states();
    finish(d);
}

/// The kernel and `stat` have different device numbers there, and each subvolume
/// counts its files from the start.
fn numbers_on_btrfs() {
    let d = Daemon::start();
    let home = "/run/t/btrfs/home";
    let (project, tools) = (format!("{home}/project"), format!("{home}/.tools"));
    run("btrfs", &["-q", "subvolume", "create", &project]);
    fs::create_dir_all(format!("{project}/tools")).unwrap();
    fs::create_dir_all(&tools).unwrap();
    fs::copy("/usr/bin/unshare", format!("{tools}/listed")).unwrap();
    fs::copy("/usr/bin/setpriv", format!("{tools}/other")).unwrap();
    let more = format!("{home}/.more");
    fs::create_dir_all(&more).unwrap();
    fs::copy("/usr/bin/setpriv", format!("{more}/other")).unwrap();
    // So that the numbers are ahead of those that the agent's files get, however many files
    // the tests before this one have made there.
    let next = |dir: &str| {
        let path = format!("{dir}/next");
        fs::write(&path, "").unwrap();
        let number = fs::metadata(&path).unwrap().ino();
        fs::remove_file(path).unwrap();
        number
    };
    let ahead = next(home) + 3000;
    while next(&format!("{project}/tools")) < ahead {}
    let mut listed = Vec::new();
    for _ in 0..5 {
        let new = format!("{project}/tools/new");
        fs::copy("/usr/bin/unshare", &new).unwrap();
        let number = fs::metadata(&new).unwrap().ino();
        fs::rename(new, format!("{project}/tools/{number}")).unwrap();
        listed.push(number);
    }
    run("chown", &["-R", "1000:1000", &project, &tools, &more]);
    let names: Vec<_> = listed
        .iter()
        .map(|n| format!("\"/workspace/tools/{n}\""))
        .collect();
    let grant = format!(
        "[fs]\nwrite = [\"/workspace/\"]\nread_only = [\"/workspace/tools/\"]\n\
         extra_ro_binds = [\"~/.tools/listed\", \"~/.tools/other\", \"~/.more\"]\n[exec]\nmode = \"allowlist\"\n\
         allow = [\"/usr/bin/python3\", \"/home/agent/.tools/listed\", {}]\n",
        names.join(", ")
    );
    let (first, last) = (listed[0].to_string(), listed[4].to_string());
    let (mut r, _) = agent(home, &grant, &["numbers", &first, &last]);
    let same = r.as_object_mut().unwrap().remove("same number").unwrap();
    assert!(
        same.as_u64().unwrap() > 0,
        "no number came twice, so this shows nothing"
    );
    expect(&r, &[("listed", "ok")]);
    // A directory of the user's is not one where the agent can write.
    let grant = grant.replace("mode =", "allow_workspace = true\nmode =");
    let (mut r, _) = agent(home, &grant, &["numbers", &first, &last]);
    r.as_object_mut().unwrap().remove("same number");
    expect(&r, &[("listed", "ok")]);
    let _ = fs::remove_dir_all(format!("{home}/.local"));
    run("btrfs", &["-q", "subvolume", "delete", &project]);
    for dir in [tools, more] {
        fs::remove_dir_all(dir).unwrap();
    }
    finish(d);
}

fn sockets_of_the_machine() {
    let d = Daemon::start();
    project(&[b"src/a"]);
    // In a directory that the grant shows, and in the project.
    let shown = format!("{HOME}/.tools");
    fs::create_dir_all(&shown).unwrap();
    let mut streams = Vec::new();
    let mut datagrams = Vec::new();
    for dir in [&shown[..], PROJECT] {
        let (s, g) = (format!("{dir}/stream.sock"), format!("{dir}/dgram.sock"));
        for old in [&s, &g] {
            let _ = fs::remove_file(old);
        }
        streams.push(UnixListener::bind(&s).unwrap());
        datagrams.push(UnixDatagram::bind(&g).unwrap());
        run("chmod", &["666", &s, &g]);
    }
    run("chown", &["-R", "1000:1000", &shown, PROJECT]);
    let paths = [
        "/home/agent/.tools/stream.sock",
        "/home/agent/.tools/dgram.sock",
        "/workspace/stream.sock",
        "/workspace/dgram.sock",
    ];
    let grant = "[fs]\nwrite = [\"/workspace/\"]\nextra_ro_binds = [\"~/.tools\"]\n";
    let (r, _) = agent(HOME, grant, &[&["sockets"], &paths[..]].concat());
    expect(
        &r,
        &[
            // An overlay has a file of its own for each, and nobody listens there.
            ("connect to /workspace", "ECONNREFUSED"),
            ("connect to /home/agent/.tools", "ECONNREFUSED"),
            ("send to /workspace", "ECONNREFUSED"),
            ("send to /home/agent/.tools", "ECONNREFUSED"),
            ("send to its own", "ok"),
            ("pair", "ok"),
        ],
    );
    let nobody = |r: std::io::Result<()>| r.unwrap_err().kind() == std::io::ErrorKind::WouldBlock;
    for s in &streams {
        s.set_nonblocking(true).unwrap();
        assert!(nobody(s.accept().map(drop)));
    }
    for g in &datagrams {
        g.set_nonblocking(true).unwrap();
        assert!(nobody(g.recv(&mut [0; 9]).map(drop)));
    }
    // Not by its name either. Should one get in, the kernel refuses it: E44.
    let grant = grant.replace("~/.tools", "~/.tools/stream.sock");
    let o = start(HOME, &grant, &["true"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o).contains("only directories and regular files"),
        "{}",
        text(&o)
    );
    fs::remove_dir_all(shown).unwrap();
    forget_states();
    finish(d);
}
