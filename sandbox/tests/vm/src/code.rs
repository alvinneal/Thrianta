//! An agent's own code in a program that its grant lists: libraries, compiled modules,
//! everything else that is mapped and not started (BPF-23), and code in memory (BPF-24).

use crate::{
    daemon::{Daemon, audit, finish, path_of},
    files::project,
    isolate::{HOME, PROJECT, forget_states},
    programs::{agent_of, expect},
    run,
};
use std::{fs, process::Command};
use thrianta_common::event::{Decision, Event, EventClass, Target};

const LIBRARY: &str = include_str!("library.py");
const TOOLS: &str = include_str!("tools.py");
const JIT: &str = include_str!("jit.py");
const NODE: &str = include_str!("node.js");
const AGENT: &str = concat!(include_str!("library.py"), include_str!("code.py"));

pub const TESTS: &[(&str, fn())] = &[
    ("e47_code_of_the_agent_in_listed_programs", ways),
    ("e47_libraries_that_the_grant_shows", shown),
    ("e48_read_only_mounts_of_the_agent", nested),
    ("e49_programs_that_make_code", tools),
    ("e50_exec_jit_belongs_to_the_program", jit),
    ("e50_node_starts_node", node),
];

const GRANT: &str = "[fs]\nwrite = [\"/workspace/\"]\nread_only = [\"/workspace/tools/\"]\n\
    extra_ro_binds = [\"~/.tools\"]\n[exec]\nmode = \"allowlist\"\n";
const LIST: &str =
    "allow = [\"/usr/bin/python3\", \"/usr/bin/unshare\", \"/workspace/tools/listed.so\"]\n";

/// Libraries of the user's, in the project and beside it.
fn plant() {
    project(&[b"src/a", b"tools/a"]);
    fs::create_dir_all(format!("{HOME}/.tools")).unwrap();
    for path in [
        format!("{PROJECT}/tools/listed.so"),
        format!("{PROJECT}/tools/other.so"),
        format!("{HOME}/.tools/l.so"),
    ] {
        let write = format!("{LIBRARY}\nopen({path:?}, 'wb').write(library())");
        let python = Command::new("python3").args(["-I", "-c", &write]).status();
        assert!(python.unwrap().success());
    }
    run(
        "chown",
        &["-R", "1000:1000", PROJECT, &format!("{HOME}/.tools")],
    );
}

fn end(d: Daemon) {
    fs::remove_dir_all(format!("{HOME}/.tools")).unwrap();
    forget_states();
    finish(d);
}

/// What belongs to no file that could be judged.
const MEMORY: [&str; 6] = [
    "no file",
    "the stack",
    "library without code in its file",
    "a library of the system, writable",
    "a library of the system, then changed",
    "a library of the system, changed and locked",
];

/// What the log says about code in memory that was refused to a program whose name
/// begins like this.
fn refusals(events: &[Event], program: &str) -> Vec<String> {
    let of = |e: &Event| match &e.target {
        Some(Target::Other { detail }) => String::from_utf8_lossy(&detail.0).into_owned(),
        _ => panic!("{e:?}"),
    };
    events
        .iter()
        .filter(|e| e.class == EventClass::MemWx && e.decision == Decision::Deny)
        .inspect(|e| assert_eq!(e.rule_id.as_deref(), Some("exec.jit")))
        .map(of)
        .filter(|text| text.contains(&format!("/{program}")))
        .collect()
}

fn ways() {
    let d = Daemon::start();
    plant();
    let strict = format!("{GRANT}{LIST}");
    let (r, said) = agent_of(AGENT, HOME, &strict, &["ways"]);
    expect(&r, &[("system: ", "ok")]);
    let events = audit();
    for program in ["python3", "unshare"] {
        let told = refusals(&events, program);
        assert!(!told.is_empty(), "{program}");
        assert!(told[0].contains("add it to exec.jit"), "{told:?}");
    }
    // They went on without it, so nobody needs to do anything.
    assert!(!said.contains("exec.jit"), "{said}");
    for path in ["/workspace/l.so", "/workspace/src/agent.so", "/tmp/l.so"] {
        assert!(
            events.iter().any(|e| e.class == EventClass::MemMapExec
                && path_of(e) == path
                && e.decision == Decision::Deny
                && e.rule_id.as_deref() == Some("exec.allow_workspace")),
            "{path}"
        );
    }
    // The grant allows them code in memory, and no more than that.
    let before = events.len();
    let jit = "jit = [\"/usr/bin/python3\", \"/usr/bin/unshare\"]\n";
    let (r, said) = agent_of(AGENT, HOME, &format!("{strict}{jit}"), &["ways"]);
    let mut fine: Vec<_> = MEMORY.iter().map(|what| (*what, "ok")).collect();
    fine.push(("system: ", "ok"));
    expect(&r, &fine);
    assert!(!said.contains("exec.jit"), "{said}");
    assert!(refusals(&audit()[before..], "").is_empty());
    // The same where the grant allows it, or the test would show nothing.
    for grant in [
        format!("{GRANT}{LIST}allow_workspace = true\n"),
        GRANT.replace("[exec]\nmode = \"allowlist\"\n", ""),
    ] {
        let (r, _) = agent_of(AGENT, HOME, &grant, &["ways"]);
        expect(&r, &[("", "ok")]);
    }
    end(d);
}

fn shown() {
    let d = Daemon::start();
    plant();
    let paths = [
        "/workspace/tools/listed.so",
        "/workspace/tools/other.so",
        "/home/agent/.tools/l.so",
    ];
    let grant = format!("{GRANT}{LIST}");
    let (r, _) = agent_of(AGENT, HOME, &grant, &[&["shown"], &paths[..]].concat());
    expect(
        &r,
        &[
            ("preload /workspace/tools/listed.so", "ok"),
            ("map /workspace/tools/listed.so", "ok"),
            // The agent could never change it, but the grant does not name it.
            ("preload /home/agent/.tools/l.so", "ok"),
            ("map /home/agent/.tools/l.so", "ok"),
        ],
    );
    end(d);
}

fn nested() {
    let d = Daemon::start();
    plant();
    let grant = format!("{GRANT}{LIST}[options]\nnested_userns = true\n");
    let (r, _) = agent_of(AGENT, HOME, &grant, &["nested"]);
    expect(&r, &[]);
    let grant = grant.replace("allow =", "allow_workspace = true\nallow =");
    let (r, _) = agent_of(AGENT, HOME, &grant, &["nested"]);
    expect(&r, &[("", "ok")]);
    end(d);
}

/// Which of them need `exec.jit` depends on how each system builds them. What must hold
/// everywhere: with it they work, and what does not work without it is told why.
fn tools() {
    const PROGRAMS: [&str; 6] = ["python3", "node", "java", "grep", "git", "rg"];
    let d = Daemon::start();
    project(&[b"src/a"]);
    let list = PROGRAMS.map(|p| format!("\"/usr/bin/{p}\"")).join(", ");
    let strict = format!(
        "[fs]\nwrite = [\"/workspace/\"]\n[exec]\nmode = \"allowlist\"\nallow = [{list}]\n"
    );
    let try_all = |grant: &str| {
        let before = audit().len();
        let (r, said) = agent_of(TOOLS, HOME, grant, &[]);
        let events = audit().split_off(before);
        let start = |name: &str| {
            let path = format!("/workspace/{name}");
            let found = events
                .iter()
                .position(|e| e.class == EventClass::FileMkdir && path_of(e) == path);
            found.unwrap_or_else(|| panic!("{name}"))
        };
        let all = r.as_object().unwrap();
        let mut starts: Vec<_> = all.keys().map(|n| start(n)).chain([start("end")]).collect();
        starts.sort_unstable();
        let tools: Vec<_> = all
            .iter()
            .map(|(name, answer)| {
                let from = start(name);
                let to = starts.iter().find(|s| **s > from).unwrap();
                let refused = refusals(&events[from..*to], "");
                (name.clone(), answer["worked"] == true, refused)
            })
            .collect();
        (tools, said)
    };
    let (without, said) = try_all(&strict);
    let (with, quiet) = try_all(&format!("{strict}jit = [{list}]\n"));
    for ((name, works, refused), (_, works_with, refused_with)) in without.iter().zip(&with) {
        let what = match (works, refused.is_empty()) {
            (true, true) => "does not need it",
            (true, false) => "works without it, after a refusal",
            (false, _) => "NEEDS IT",
        };
        println!("exec.jit: {name}: {what}");
        assert!(
            *works_with && refused_with.is_empty(),
            "{name}: {refused_with:?}"
        );
        assert!(
            *works || !refused.is_empty(),
            "{name} failed without a word"
        );
        // It is said once, and only if the program failed. Nothing found is no failure.
        for text in refused {
            let times = usize::from(!*works);
            assert_eq!(said.matches(text).count(), times, "{name}: {said}");
        }
    }
    assert!(!quiet.contains("exec.jit"), "{quiet}");
    for name in ["node", "java"] {
        let refused = without.iter().any(|(n, _, r)| n == name && !r.is_empty());
        assert!(refused, "{name} was not refused, so this shows nothing");
    }
    forget_states();
    finish(d);
}

fn jit() {
    let d = Daemon::start();
    project(&[b"src/a"]);
    let tools = format!("{HOME}/.tools");
    let planted = Command::new("/usr/bin/python3")
        .args(["-I", "-c", JIT, "plant", &tools])
        .status();
    assert!(planted.unwrap().success());
    run("chown", &["-R", "1000:1000", &tools]);
    let own = |names: &[&str]| {
        let paths = names.iter().map(|n| format!("\"/home/agent/.tools/{n}\""));
        paths.collect::<Vec<_>>().join(", ")
    };
    let loader = if cfg!(target_arch = "x86_64") {
        "/lib64/ld-linux-x86-64.so.2"
    } else {
        "/lib/ld-linux-aarch64.so.1"
    };
    let grant = format!(
        "[fs]\nwrite = [\"/workspace/\"]\nextra_ro_binds = [\"~/.tools\"]\n[exec]\nmode = \"allowlist\"\n\
         allow = [\"/usr/bin/python3\", \"{loader}\", {}]\n\
         jit = [\"/usr/bin/python3\", {}]\n",
        own(&["plain", "broken", "script"]),
        own(&["broken", "script"]),
    );
    let (r, _) = agent_of(JIT, HOME, &grant, &["jit"]);
    assert_eq!(r.as_object().unwrap().len(), 34);
    expect(
        &r,
        &[
            ("jit stays", "ok"),
            ("jit becomes one in exec.jit", "ok"),
            ("plain becomes one in exec.jit", "ok"),
        ],
    );
    let grant = format!("{grant}[options]\nnested_userns = true\n");
    let (r, _) = agent_of(JIT, HOME, &grant, &["nested"]);
    // It is the file that counts, wherever it is.
    expect(&r, &[("the first at the path of another", "ok")]);
    end(d);
}

/// One program in `exec.jit` starts another that is in it as well: both have it, however
/// many programs are in between, as each is judged by its own entry.
fn node() {
    let d = Daemon::start();
    project(&[b"src/a"]);
    let grant = "[fs]\nwrite = [\"/workspace/\"]\n[exec]\nmode = \"allowlist\"\n\
        allow = [\"/usr/bin/python3\", \"/usr/bin/node\", \"/usr/bin/java\", \"/usr/bin/sh\"]\n\
        jit = [\"/usr/bin/node\", \"/usr/bin/java\"]\n";
    let start = "import os, sys; os.execv('/usr/bin/node', ['node', '-e', sys.argv[1]])";
    let (r, said) = agent_of(start, HOME, grant, &[NODE]);
    assert_eq!(r.as_object().unwrap().len(), 10);
    expect(&r, &[("works: ", "ok")]);
    // Python was refused, and went on.
    assert!(!said.contains("exec.jit"), "{said}");
    let events = audit();
    assert!(refusals(&events, "node").is_empty() && refusals(&events, "java").is_empty());
    assert_eq!(refusals(&events, "python3").len(), 2);
    forget_states();
    finish(d);
}
