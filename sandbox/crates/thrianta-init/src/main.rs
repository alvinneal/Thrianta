//! PID 1 inside the sandbox (spec §5.5).
//!
//!     thrianta-init [--nested-userns] -- COMMAND [ARG...]
//!
//! The launcher has already built the namespaces and mounts and dropped every
//! capability. This gives up the rest and starts the agent. If anything is not
//! as it should be, the agent does not start.

mod filter;

use rustix::{
    io::Errno,
    process::{Pid, WaitOptions, WaitStatus, getegid, geteuid, getgid, getpid, getuid, wait},
};
use std::{ffi::OsString, io, process::Command, process::ExitCode};
use thrianta_sys as sys;

/// Exit status when the sandbox failed, as opposed to the agent.
const FAILED: u8 = 125;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (nested, command) = match args.split_first() {
        Some((a, rest)) if a == "--nested-userns" => (true, rest),
        _ => (false, args.as_slice()),
    };
    let code = match command.split_first() {
        Some((dashes, command)) if dashes == "--" => match lock_down(nested) {
            Ok(()) => run(command),
            Err(e) => {
                eprintln!("thrianta-init: {e}; not starting the agent");
                FAILED
            }
        },
        _ => {
            eprintln!("usage: thrianta-init [--nested-userns] -- COMMAND [ARG...]");
            FAILED
        }
    };
    ExitCode::from(code)
}

/// INI-01, steps 1 to 4.
fn lock_down(nested: bool) -> Result<(), String> {
    let fail = |what: &str, e: Errno| format!("{what}: {e}");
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
    let program = filter::program(nested).ok_or("cannot build the system call filter")?;
    sys::seccomp::install(&program).map_err(|e| fail("system call filter", e))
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
            eprintln!("thrianta-init: cannot start the agent: {e}");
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
