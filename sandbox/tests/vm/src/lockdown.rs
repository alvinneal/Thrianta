//! The role `init`: what a program can still do after it (INI-01, INI-03).

use crate::{CLI, text};
use serde_json::Value;
use std::process::{Command, Output};

const ATTACKS: &str = include_str!("lockdown.py");

pub const TESTS: &[(&str, fn())] = &[
    ("ini03_e12_e24_e29_e35_system_calls", system_calls),
    ("ini01_refuses_to_start_half_locked", refuses_half_locked),
    ("ini01_first_process", first_process),
    ("ini03_ordinary_programs_work", ordinary_programs),
];

/// What the launcher hands over: an ordinary user without any capability.
const READY: [&str; 3] = ["--reuid=1000", "--regid=1000", "--bounding-set=-all"];

/// Runs a command as the first process of a pid namespace.
fn first(privileges: &[&str], command: &[&str]) -> Output {
    let mut c = Command::new("unshare");
    c.args(["--pid", "--fork", "--mount-proc", "setpriv"]);
    c.args(["--clear-groups", "--inh-caps=-all"]);
    c.args(privileges).arg("--").args(command);
    c.env_clear().env("PATH", "/usr/bin:/bin");
    c.current_dir("/tmp").output().unwrap()
}

fn attacks(prefix: &[&str]) -> Value {
    let mut c = prefix.to_vec();
    c.extend(["python3", "-I", "-c", ATTACKS]);
    let o = first(&READY, &c);
    assert!(o.status.success(), "{}", text(&o));
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(&o)))
}

fn system_calls() {
    let free = attacks(&[]);
    let locked = attacks(&[CLI, "init", "--"]);
    let nested = attacks(&[CLI, "init", "--nested-userns", "--"]);
    println!("without the filter: {free}");
    let locked = locked.as_object().unwrap();
    assert!(locked.len() > 60, "{}", locked.len());
    for (name, got) in locked {
        // The name says what is expected: "EPERM keyctl".
        let (want, _) = name.split_once(' ').unwrap();
        assert_eq!(got, want, "{name}");
        // Nesting leaves user namespaces to the kernel, and changes nothing
        // else. On Ubuntu, AppArmor allows them to this program and to what
        // it starts, but not to the attacks without it.
        if name.contains("NEWUSER") {
            let got = nested[name].as_str().unwrap();
            assert!(got.starts_with("ok") || free[name] == got, "{name}: {got}");
        } else {
            assert_eq!(nested[name], want, "nested: {name}");
        }
    }
    // The filter did it, not the kernel's configuration.
    for name in [
        "EPERM keyctl",
        "EPERM add_key",
        "EPERM kcmp",
        "EPERM unshare(NEWUSER)",
        "EPERM unshare(NEWUSER), rubbish above",
        "EPERM personality(READ_IMPLIES_EXEC)",
        "EPERM ioctl(TIOCSTI)",
        "EPERM ioctl(TIOCSTI), rubbish above",
        "EPERM name_to_handle_at",
        "ENOSYS clone3",
        "ENOSYS io_uring_setup",
        "EAFNOSUPPORT AF_VSOCK",
        "EAFNOSUPPORT AF_ALG",
        "EAFNOSUPPORT netlink audit",
        #[cfg(target_arch = "x86_64")]
        "SIGSYS i386 getpid",
    ] {
        let without = free.get(name).unwrap_or_else(|| panic!("no {name}"));
        assert_ne!(
            without, &locked[name],
            "{name} fails without the filter too"
        );
    }
}

fn refuses_half_locked() {
    let refused = |privileges: [&str; 3], command: &[&str], why: &str| {
        let o = first(&privileges, command);
        assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        assert!(!text(&o).contains("started"));
        assert!(text(&o).contains(why), "{why}: {}", text(&o));
    };
    let start = [CLI, "init", "--", "echo", "started"];
    // Each of these is one mistake a launcher could make.
    let [uid, gid, none] = READY;
    let caps = "still has capabilities";
    refused([uid, gid, "--bounding-set=-all,+chown"], &start, caps);
    let last = "--bounding-set=-all,+checkpoint_restore";
    refused([uid, gid, last], &start, caps);
    refused(["--reuid=0", gid, none], &start, "running as root");
    refused([uid, "--regid=0", none], &start, "running as root");
    refused(
        READY,
        &[CLI, "init", "--unknown", "--", "echo", "started"],
        "usage",
    );
    refused(READY, &[CLI, "init", "echo", "started"], "usage");
    let not_first = format!("{CLI} init -- echo started; exit $?");
    refused(READY, &["sh", "-c", &not_first], "not the first process");
}

fn first_process() {
    let status = |args: &[&str]| {
        first(&READY, &[&[CLI, "init", "--"], args].concat())
            .status
            .code()
    };
    assert_eq!(status(&["true"]), Some(0));
    assert_eq!(status(&["sh", "-c", "exit 7"]), Some(7));
    assert_eq!(status(&["sh", "-c", "kill -TERM $$"]), Some(143));
    assert_eq!(status(&["no-such-program"]), Some(127));
    assert_eq!(status(&["/etc/passwd"]), Some(126));
    // Orphans are collected while the agent runs, and end with it.
    let script = "for i in 1 2 3 4 5; do (sh -c 'true' & ) ; done; (sleep 100 &); sleep 0.5; \
                  grep -l '^State:.*zombie' /proc/[0-9]*/status; echo done";
    let begun = std::time::Instant::now();
    let o = first(&READY, &[CLI, "init", "--", "sh", "-c", script]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "done\n", "{}", text(&o));
    assert!(begun.elapsed().as_secs() < 20);
}

fn ordinary_programs() {
    // Threads and processes without clone3, a pipe, a pty, name lookup.
    let script = "import os, pty, socket, subprocess, threading\n\
        t = [threading.Thread(target=lambda: None) for _ in range(20)]\n\
        [x.start() for x in t]; [x.join() for x in t]\n\
        assert subprocess.run('echo a | tr a b', shell=True, capture_output=True).stdout == b'b\\n'\n\
        assert pty.spawn(['sh', '-c', 'test -t 0']) == 0\n\
        socket.getaddrinfo('127.0.0.1', 80); socket.if_nameindex()\n\
        a, b = socket.socketpair(); a.send(b'x'); assert b.recv(1) == b'x'\n\
        print('fine')";
    let o = first(&READY, &[CLI, "init", "--", "python3", "-I", "-c", script]);
    assert!(text(&o).trim_end().ends_with("fine"), "{}", text(&o));
}
