//! LCH-02: the stub process that waits to be moved into its cgroup.

use crate::pidfd::last_error;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io,
    pipe::{PipeFlags, pipe_with},
    process::{Pid, Signal, WaitOptions, set_parent_process_death_signal, waitpid},
};
use std::{
    fs::File,
    io::Read as _,
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

/// The stub gives up after this long without a reply.
pub const STUB_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest release message.
const MAX_MESSAGE: u64 = 4096;

/// The launcher's side.
#[derive(Debug)]
pub struct Stub {
    pid: Pid,
    go: File,
}

/// Forks. The parent gets `Some(Stub)`; the child runs `then` with the
/// message of [`Stub::release`] and exits with its result. If no message
/// arrives in time, or the parent dies, the child exits without running it.
///
/// Refuses to run in a process with several threads.
pub fn fork_stub(then: impl FnOnce(&[u8]) -> u8) -> io::Result<Stub> {
    let threads = std::fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
    if threads != 1 {
        return Err(io::Errno::BUSY);
    }
    let parent = std::process::id();
    let (wait, go) = pipe_with(PipeFlags::CLOEXEC)?;
    // SAFETY: this process has one thread, so no lock can be held by a thread
    // that does not exist in the child, and any code may run there.
    #[allow(unsafe_code)]
    let pid = unsafe { libc::fork() };
    match pid {
        0 => {
            drop(go); // or the pipe would never report the parent's death
            let code = match wait_for_release(parent, wait) {
                Some(message) => then(&message),
                None => 125,
            };
            std::process::exit(i32::from(code));
        }
        p => match Pid::from_raw(p).filter(|_| p > 0) {
            Some(pid) => Ok(Stub { pid, go: go.into() }),
            None => Err(last_error()),
        },
    }
}

fn wait_for_release(parent: u32, wait: OwnedFd) -> Option<Vec<u8>> {
    set_parent_process_death_signal(Some(Signal::KILL)).ok()?;
    // The parent may have died before the line above.
    if std::os::unix::process::parent_id() != parent {
        return None;
    }
    let deadline = Instant::now().checked_add(STUB_TIMEOUT)?;
    let mut wait = File::from(wait);
    let mut message = Vec::new();
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).ok()?,
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut fds = [PollFd::new(&wait, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(io::Errno::INTR) => continue,
            Err(_) => return None,
        }
        let mut chunk = [0u8; 512];
        let n = wait.read(&mut chunk).ok()?;
        if n == 0 {
            // Closed without a complete message: the launcher failed.
            return None;
        }
        message.extend_from_slice(chunk.get(..n)?);
        if let Some(line) = message.strip_suffix(b"\n") {
            return Some(line.to_vec());
        }
        if u64::try_from(message.len()).ok()? > MAX_MESSAGE {
            return None;
        }
    }
}

impl Stub {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    /// Lets the stub continue, with a one-line message.
    pub fn release(&mut self, message: &str) -> std::io::Result<()> {
        use std::io::Write as _;
        if message.contains('\n') {
            return Err(io::Errno::INVAL.into());
        }
        self.go.write_all(format!("{message}\n").as_bytes())
    }

    /// Waits for the process and returns its exit status as a shell would.
    /// Dropping `go` first makes an unreleased stub exit.
    pub fn wait(self) -> io::Result<u8> {
        drop(self.go);
        loop {
            match waitpid(Some(self.pid), WaitOptions::empty()) {
                Err(io::Errno::INTR) => {}
                Err(e) => return Err(e),
                Ok(None) => {}
                Ok(Some((_, s))) => {
                    let code = s
                        .exit_status()
                        .or_else(|| s.terminating_signal().map(|n| n.saturating_add(128)));
                    return Ok(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(255));
                }
            }
        }
    }
}

/// LCH-07: descriptors from 3 up are closed when this process execs.
pub fn close_fds_on_exec() -> io::Result<()> {
    // SAFETY: only sets the close-on-exec flag; every descriptor stays valid
    // for its owner until the exec replaces the process.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// Like a shell while a command runs: Ctrl-C and Ctrl-\ are for the command.
pub fn ignore_terminal_signals() {
    for signal in [libc::SIGINT, libc::SIGQUIT] {
        // SAFETY: SIG_IGN installs no handler, so no code of ours can run in
        // signal context.
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(signal, libc::SIG_IGN);
        }
    }
}
