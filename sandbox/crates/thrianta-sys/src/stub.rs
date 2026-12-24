//! LCH-02: the stub process that waits to be moved into its cgroup.

use crate::{fdstream::FdStream, ns, pidfd::last_error};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io,
    process::Pid,
};
use std::{
    io::{Read as _, Write as _},
    os::{
        fd::{BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    time::{Duration, Instant},
};

/// The stub gives up after this long without a reply.
pub const STUB_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest release message.
const MAX_MESSAGE: usize = 4096;

/// The launcher's side.
#[derive(Debug)]
pub struct Stub {
    pid: Pid,
    channel: FdStream,
}

/// The stub's side: hands descriptors to the launcher.
#[derive(Debug)]
pub struct Channel(FdStream);

impl Channel {
    /// Sends `fd`, with a byte that says what it is.
    pub fn send(&mut self, what: u8, fd: BorrowedFd<'_>) -> std::io::Result<()> {
        self.0.send_with_fd(&[what], fd)
    }
}

/// Forks. The parent gets the [`Stub`]; the child runs `then` with the message
/// of [`Stub::release`] and exits with its result. If no message arrives in
/// time, or the parent dies, the child exits without running it.
///
/// Refuses to run in a process with several threads.
pub fn fork_stub(then: impl FnOnce(&[u8], Channel) -> u8) -> std::io::Result<Stub> {
    let parent = std::process::id();
    let (ours, theirs) = UnixStream::pair()?;
    match ns::fork()? {
        None => {
            drop(ours); // or the parent's death would never show
            let code = match wait_for_release(parent, theirs) {
                Some((message, channel)) => then(&message, channel),
                None => 125,
            };
            std::process::exit(i32::from(code));
        }
        Some(pid) => Ok(Stub {
            pid,
            channel: FdStream::new(ours),
        }),
    }
}

fn wait_for_release(parent: u32, channel: UnixStream) -> Option<(Vec<u8>, Channel)> {
    ns::die_with_parent().ok()?;
    // The parent may have died before the line above.
    if std::os::unix::process::parent_id() != parent {
        return None;
    }
    let deadline = Instant::now().checked_add(STUB_TIMEOUT)?;
    let mut channel = FdStream::new(channel);
    let mut message = Vec::new();
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).ok()?,
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut fds = [PollFd::new(&channel, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(io::Errno::INTR) => continue,
            Err(_) => return None,
        }
        let mut chunk = [0u8; 512];
        let n = channel.read(&mut chunk).ok()?;
        if n == 0 {
            // Closed without a complete message: the launcher failed.
            return None;
        }
        message.extend_from_slice(chunk.get(..n)?);
        if let Some(line) = message.strip_suffix(b"\n") {
            return Some((line.to_vec(), Channel(channel)));
        }
        if message.len() > MAX_MESSAGE {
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
        if message.contains('\n') {
            return Err(io::Errno::INVAL.into());
        }
        self.channel.write_all(format!("{message}\n").as_bytes())
    }

    /// The next descriptor from the stub, with its byte. `None` when it will
    /// send no more: it closed its side, or it is gone.
    pub fn receive(&mut self) -> std::io::Result<Option<(u8, OwnedFd)>> {
        let mut what = [0u8; 1];
        match self.channel.read(&mut what) {
            Ok(0) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(None),
            Err(e) => Err(e),
            Ok(_) => {
                let [what] = what;
                let fd = self.channel.take_fd().ok_or(io::Errno::BADMSG)?;
                Ok(Some((what, fd)))
            }
        }
    }

    /// Waits for the process and returns its exit status as a shell would.
    /// Closing the channel first makes an unreleased stub exit.
    pub fn wait(self) -> io::Result<u8> {
        drop(self.channel);
        ns::wait_for(self.pid)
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
