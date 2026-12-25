//! An agent's own code in a program that its grant lists (BPF-23): libraries,
//! compiled modules, and everything else that is mapped and not started.

use crate::{
    daemon::{Daemon, audit, finish, path_of},
    files::project,
    isolate::{HOME, PROJECT, forget_states},
    programs::{agent_of, expect},
    run,
};
use std::{fs, process::Command};
use thrianta_common::event::{Decision, EventClass};

const LIBRARY: &str = include_str!("library.py");
const AGENT: &str = concat!(include_str!("library.py"), include_str!("code.py"));

pub const TESTS: &[(&str, fn())] = &[
    ("e47_code_of_the_agent_in_listed_programs", ways),
    ("e47_libraries_that_the_grant_shows", shown),
    ("e48_read_only_mounts_of_the_agent", nested),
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

fn ways() {
    let d = Daemon::start();
    plant();
    let (r, _) = agent_of(AGENT, HOME, &format!("{GRANT}{LIST}"), &["ways"]);
    expect(
        &r,
        &[
            ("system: ", "ok"),
            // A limit, see DECISIONS: compilers at run time need such memory, and
            // whoever makes a library for it can use it as well.
            ("no file", "ok"),
            ("library without code in its file", "ok"),
        ],
    );
    let events = audit();
    for path in ["/workspace/l.so", "/workspace/src/agent.so", "/tmp/l.so"] {
        assert!(
            events.iter().any(|e| e.class == EventClass::MemMapExec
                && path_of(e) == path
                && e.decision == Decision::Deny
                && e.rule_id.as_deref() == Some("exec.allow_workspace")),
            "{path}"
        );
    }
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
