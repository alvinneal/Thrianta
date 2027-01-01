//! SEC-10: processes are tracked by pidfd. A pid number is only a name that
//! can be given to another process; a pidfd always means the same one.

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io,
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd},
    time::Duration,
};

#[derive(Debug)]
pub struct PidFd(OwnedFd);

impl PidFd {
    pub fn open(pid: u32) -> io::Result<Self> {
        let pid = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(io::Errno::INVAL)?;
        pidfd_open(pid, PidfdFlags::empty()).map(Self)
    }

    /// Accepts a descriptor from another process, if it really is a pidfd.
    pub fn from_received(fd: OwnedFd) -> io::Result<Self> {
        let fd = Self(fd);
        fd.pid_field()?;
        Ok(fd)
    }

    /// The process at the other end of a Unix socket (DMN-06).
    ///
    /// Kernels from 6.5 name the exact process. Before that the pid recorded
    /// at connect time is opened, which could already be another process; see
    /// DECISIONS.md.
    pub fn of_peer(socket: impl AsFd) -> io::Result<Self> {
        match peer_pidfd(socket.as_fd()) {
            Err(io::Errno::NOPROTOOPT) => {}
            other => return other.map(Self),
        }
        let pid = rustix::net::sockopt::socket_peercred(socket)?.pid;
        pidfd_open(pid, PidfdFlags::empty()).map(Self)
    }

    /// The pid, or `None` if the process is gone or not visible from here.
    pub fn pid(&self) -> io::Result<Option<u32>> {
        Ok(u32::try_from(self.pid_field()?).ok().filter(|p| *p != 0))
    }

    /// The `Pid:` line that only pidfds have: -1 once reaped, 0 if the process
    /// is not in our pid namespace.
    fn pid_field(&self) -> io::Result<i64> {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.0.as_raw_fd()))
            .map_err(|e| io::Errno::from_io_error(&e).unwrap_or(io::Errno::IO))?;
        let field = info.lines().find_map(|l| l.strip_prefix("Pid:"));
        field
            .and_then(|v| v.trim().parse().ok())
            .ok_or(io::Errno::INVAL)
    }

    /// Waits until the process has ended or `other` has something to read, but
    /// no longer than `time`.
    pub fn wait_or(&self, other: Option<BorrowedFd<'_>>, time: Duration) -> io::Result<()> {
        let time = Timespec {
            tv_sec: i64::try_from(time.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: time.subsec_nanos().into(),
        };
        let mut fds = vec![PollFd::new(&self.0, PollFlags::IN)];
        fds.extend(other.map(|o| PollFd::from_borrowed_fd(o, PollFlags::IN)));
        match poll(&mut fds, Some(&time)) {
            Ok(_) | Err(io::Errno::INTR) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Ends the process, and no other that may have its number by now.
    pub fn kill(&self) -> io::Result<()> {
        rustix::process::pidfd_send_signal(&self.0, rustix::process::Signal::KILL)
    }

    /// Whether the process still runs. A zombie does not.
    pub fn alive(&self) -> io::Result<bool> {
        let mut fds = [PollFd::new(&self.0, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        Ok(poll(&mut fds, Some(&zero))? == 0)
    }
}

impl AsFd for PidFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// `SO_PEERPIDFD`, which rustix does not have.
fn peer_pidfd(socket: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    const SO_PEERPIDFD: libc::c_int = 77;
    let mut fd: libc::c_int = -1;
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| io::Errno::INVAL)?;
    // SAFETY: `fd` and `len` are valid for writes, `len` is the size of `fd`,
    // and the kernel writes at most that many bytes.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut len,
        )
    };
    if ret != 0 || fd < 0 {
        return Err(last_error());
    }
    // SAFETY: the call succeeded, so `fd` is a new descriptor nobody else
    // owns. The kernel creates it close-on-exec.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn last_error() -> io::Errno {
    io::Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(io::Errno::IO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::net::UnixStream, process::Command};

    #[test]
    fn sec10_pidfd_follows_one_process() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let fd = PidFd::open(child.id()).unwrap();
        assert_eq!(fd.pid().unwrap(), Some(child.id()));
        assert!(fd.alive().unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!fd.alive().unwrap());
        assert_eq!(fd.pid().unwrap(), None);
    }

    #[test]
    fn dmn09_other_descriptors_are_not_pidfds() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(PidFd::from_received(file.into()).is_err());
    }

    #[test]
    fn dmn06_peer_is_this_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(
            PidFd::of_peer(&a).unwrap().pid().unwrap(),
            Some(std::process::id())
        );
    }
}
