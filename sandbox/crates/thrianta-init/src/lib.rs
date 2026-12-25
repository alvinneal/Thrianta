//! PID 1 inside the sandbox (spec §5.5).
//!
//! `thrianta-sandbox init [--nested-userns | --report FD] -- COMMAND [ARG...]`
//!
//! The launcher has already built the namespaces and mounts and dropped every
//! capability. This gives up the rest and starts the agent. If anything is not
//! as it should be, the agent does not start.

mod filter;

use rustix::{
    io::Errno,
    process::{Pid, WaitOptions, WaitStatus, getegid, geteuid, getgid, getpid, getuid, wait},
};
use std::{
    ffi::OsString,
    io,
    os::{
        fd::{AsFd as _, RawFd},
        unix::net::UnixStream,
    },
    process::{Command, ExitCode},
};
use thrianta_sys::{self as sys, fdstream::FdStream};

/// Exit status when the sandbox failed, as opposed to the agent.
const FAILED: u8 = 125;

pub fn main(args: &[OsString]) -> ExitCode {
    let (namespaces, command) = match args {
        [a, rest @ ..] if a == "--nested-userns" => (Namespaces::Allowed, rest),
        [a, fd, rest @ ..] if a == "--report" => match fd.to_str().and_then(|n| n.parse().ok()) {
            Some(n) => (Namespaces::Reported(n), rest),
            None => return usage(),
        },
        _ => (Namespaces::Refused, args),
    };
    let Some((_, command)) = command.split_first().filter(|(a, _)| *a == "--") else {
        return usage();
    };
    let code = match lock_down(namespaces) {
        Ok(()) => run(command),
        Err(e) => {
            eprintln!("thrianta-init: {e}; not starting the agent");
            FAILED
        }
    };
    ExitCode::from(code)
}

/// What happens when a program wants a user namespace.
#[derive(Clone, Copy)]
enum Namespaces {
    /// The grant says `nested_userns`.
    Allowed,
    Refused,
    /// Refused by the stub, which gets the means for that through this
    /// descriptor (INI-05).
    Reported(RawFd),
}

fn usage() -> ExitCode {
    eprintln!("usage: thrianta-sandbox init [--nested-userns | --report FD] -- COMMAND [ARG...]");
    ExitCode::from(FAILED)
}

/// INI-01, steps 1 to 4.
fn lock_down(namespaces: Namespaces) -> Result<(), String> {
    let fail = |what: &str, e: Errno| format!("{what}: {e}");
    let report = match namespaces {
        Namespaces::Reported(n) => Some(sys::stub::claim_fd(n).map_err(|e| fail("--report", e))?),
        _ => None,
    };
    // Only PID 1 inherits orphans, and only its end ends all others.
    if getpid() != Pid::INIT {
        return Err("not the first process of a sandbox".into());
    }
    sys::no_new_privs().map_err(|e| fail("no_new_privs", e))?;
    if !sys::caps::none_left().map_err(|e| fail("capabilities", e))? {
        return Err("still has capabilities".into());
    }
    // The saved ids equal the effective ones, since exec sets them.
    if getuid().is_root() || geteuid().is_root() || getgid().is_root() || getegid().is_root() {
        return Err("running as root".into());
    }
    // The agent runs as the same user, but has no business in here.
    sys::ns::not_dumpable().map_err(|e| fail("own memory", e))?;
    let nested = matches!(namespaces, Namespaces::Allowed);
    let program =
        filter::program(nested, report.is_some()).ok_or("cannot build the system call filter")?;
    let Some(report) = report else {
        return sys::seccomp::install(&program).map_err(|e| fail("system call filter", e));
    };
    let refusals =
        sys::seccomp::install_with_refusals(&program).map_err(|e| fail("system call filter", e))?;
    // Both descriptors are closed here, before the agent exists. With this
    // one it could let its own calls through.
    FdStream::new(UnixStream::from(report))
        .send_with_fd(b"R", refusals.as_fd())
        .map_err(|e| format!("system call filter: {e}"))
}

/// Starts the agent, looks after orphans, and returns the agent's status as a
/// shell would (INI-01, steps 5 and 6).
fn run(command: &[OsString]) -> u8 {
    let Some((program, args)) = command.split_first() else {
        eprintln!("thrianta-init: no command");
        return FAILED;
    };
    // LCH-13: looked up here, inside the new root.
    let agent = match Command::new(program).args(args).spawn() {
        Ok(child) => i32::try_from(child.id()).ok().and_then(Pid::from_raw),
        Err(e) => {
            // BPF-09. Nothing else gives this answer for a program that exists.
            let why = if e.raw_os_error() == Some(Errno::PERM.raw_os_error()) {
                ". The grant does not let it start: see exec.allow and fs.deny"
            } else {
                ""
            };
            eprintln!("thrianta-init: cannot start the agent: {e}{why}");
            let found = e.kind() != io::ErrorKind::NotFound;
            return if found { 126 } else { 127 };
        }
    };
    loop {
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if Some(pid) == agent => return code(status),
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => return FAILED,
        }
    }
}

fn code(s: WaitStatus) -> u8 {
    let code = s
        .exit_status()
        .or_else(|| s.terminating_signal().map(|n| n.saturating_add(128)));
    code.and_then(|c| u8::try_from(c).ok()).unwrap_or(FAILED)
}
