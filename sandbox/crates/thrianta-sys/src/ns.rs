//! The namespaces of a sandbox (LCH-02, LCH-03).

use crate::pidfd::last_error;
use rustix::{
    io,
    process::{Pid, Resource, Rlimit, WaitOptions, setrlimit, setsid, waitpid},
    thread::{self, ThreadNameSpaceType, UnshareFlags},
};
use std::fs;
use std::os::fd::AsFd;

/// Moves the calling process into seven new namespaces at once. The pid
/// namespace is for its children only.
///
/// Fails with `EINVAL` when the process has more than one thread (kernel rule
/// for user namespaces).
pub fn unshare_all() -> io::Result<()> {
    let all = UnshareFlags::NEWUSER
        | UnshareFlags::NEWNS
        | UnshareFlags::NEWPID
        | UnshareFlags::NEWNET
        | UnshareFlags::NEWIPC
        | UnshareFlags::NEWUTS
        | UnshareFlags::NEWCGROUP;
    // SAFETY: the function is unsafe only because CLONE_FILES can separate the
    // descriptor tables of threads. That flag is not passed.
    #[allow(unsafe_code)]
    unsafe {
        thread::unshare_unsafe(all)
    }
}

/// Gives `uid` and `gid` of the outside the id `inside` in this new user
/// namespace. There are no other ids in it.
pub fn map_ids(inside: u32, uid: u32, gid: u32) -> std::io::Result<()> {
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("{inside} {uid} 1"))?;
    fs::write("/proc/self/gid_map", format!("{inside} {gid} 1"))
}

/// Joins the user namespace that `process` is in. The user who created it has
/// all capabilities in it: over their own processes and files there, and over
/// nothing else.
pub fn join_user_namespace(process: impl AsFd) -> io::Result<()> {
    thread::move_into_thread_name_spaces(process.as_fd(), ThreadNameSpaceType::USER)?;
    die_with_parent()
}

/// No process in this user namespace can create another one, whatever the
/// system call filter says. Only `CAP_SYS_RESOURCE` in it could undo this.
pub fn no_more_user_namespaces() -> std::io::Result<()> {
    fs::write("/proc/sys/user/max_user_namespaces", "0")
}

pub fn set_hostname(name: &str) -> io::Result<()> {
    rustix::system::sethostname(name.as_bytes())
}

/// Waits until this process has one thread, for at most a second, and is an error if it still has
/// more. Joining them is not enough: the kernel wakes the one that joins before it stops counting
/// the other. For those who fork afterwards; the fork checks it again.
pub fn alone() -> std::io::Result<()> {
    let count = || fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
    for _ in 0..1000 {
        if count() == 1 {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    match count() {
        1 => Ok(()),
        n => Err(std::io::Error::other(format!(
            "the agent was not started: this program still has {n} threads after a second, and a \
             start needs exactly one. Nothing was changed; please try again"
        ))),
    }
}

/// Forks a process with one thread, and refuses to if there are more.
///
/// One that has ended and was joined can still count, for a moment. So whoever needs both
/// has to fork first.
pub(crate) fn fork() -> std::io::Result<Option<Pid>> {
    let threads = fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
    if threads != 1 {
        return Err(std::io::Error::other(format!(
            "cannot fork: this process has {threads} threads, and not one"
        )));
    }
    // SAFETY: this process has one thread, so no lock can be held by a thread
    // that does not exist in the child, and any code may run there.
    #[allow(unsafe_code)]
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(last_error().into());
    }
    Ok(Pid::from_raw(pid))
}

/// Runs `child` in a new process, which exits with its result and dies with
/// this one. Returns its pid.
pub fn fork_child(child: impl FnOnce() -> u8) -> std::io::Result<Pid> {
    match fork()? {
        Some(pid) => Ok(pid),
        None => {
            // If the parent is already gone, so is the pid namespace's reason
            // to exist; its cgroup is killed by the daemon.
            let code = match die_with_parent() {
                Ok(()) => child(),
                Err(_) => 125,
            };
            std::process::exit(i32::from(code));
        }
    }
}

/// Again after every change of user namespace: that can undo it.
pub fn die_with_parent() -> io::Result<()> {
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
}

/// Waits for a child and returns its exit status as a shell would.
pub fn wait_for(pid: Pid) -> io::Result<u8> {
    loop {
        match waitpid(Some(pid), WaitOptions::empty()) {
            Err(io::Errno::INTR) | Ok(None) => {}
            Err(e) => return Err(e),
            Ok(Some((_, s))) => {
                let code = s
                    .exit_status()
                    .or_else(|| s.terminating_signal().map(|n| n.saturating_add(128)));
                return Ok(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(255));
            }
        }
    }
}

/// A new session without a terminal: the user's cannot be reached through
/// `/dev/tty` any more (E29).
pub fn leave_terminal() -> io::Result<()> {
    setsid().map(drop)
}

/// A crash must not start the host's crash handler, which runs as root and
/// would parse what the agent left in memory. The limit is 1 and not 0,
/// because the kernel ignores 0 when that handler is a program (core(5);
/// measured, see DECISIONS). So the system call filter must keep this limit
/// from being lowered.
pub fn no_core_dumps() -> io::Result<()> {
    let one = Some(1);
    setrlimit(
        Resource::Core,
        Rlimit {
            current: one,
            maximum: one,
        },
    )
}

/// LCH-17: whether [`no_core_dumps`] is enough here. Since Linux 6.16 the handler can
/// also listen on a socket (`core_pattern` starts with `@`), and then the
/// kernel does not look at the limit at all. There a BPF program stops it
/// (`thr_crash_socket`).
pub fn crashes_stay_inside() -> std::io::Result<bool> {
    let pattern = fs::read("/proc/sys/kernel/core_pattern")?;
    Ok(!pattern.starts_with(b"@"))
}

/// Other processes of the same user cannot read or trace this one.
pub fn not_dumpable() -> io::Result<()> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
}
