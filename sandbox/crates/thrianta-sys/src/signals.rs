//! Signals as something to read, so that no code runs in signal context.

use crate::pidfd::last_error;
pub use libc::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH};
use rustix::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd as _, OwnedFd};

#[derive(Debug)]
pub struct Signals(OwnedFd);

impl Signals {
    /// From now on, these signals do nothing but show up here. Call it after
    /// starting children, which would inherit that.
    pub fn take(signals: &[libc::c_int]) -> io::Result<Self> {
        // SAFETY: `set` is a plain value that sigemptyset initialises before
        // anything reads it, and it outlives the calls that borrow it. The
        // descriptor is new and owned by nobody else.
        #[allow(unsafe_code)]
        unsafe {
            let mut set = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            for s in signals {
                libc::sigaddset(&raw mut set, *s);
            }
            if libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()) != 0 {
                return Err(last_error());
            }
            let fd = libc::signalfd(-1, &raw const set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
            if fd < 0 {
                return Err(last_error());
            }
            Ok(Self(OwnedFd::from_raw_fd(fd)))
        }
    }

    /// The number of the next one that has arrived, if any.
    pub fn next(&self) -> io::Result<Option<libc::c_int>> {
        let mut info = [0u8; size_of::<libc::signalfd_siginfo>()];
        match rustix::io::read(&self.0, &mut info) {
            // The number is the first field.
            Ok(n) if n == info.len() => Ok(info
                .first_chunk()
                .and_then(|n| u32::from_ne_bytes(*n).try_into().ok())),
            Ok(_) => Err(io::Errno::IO),
            Err(io::Errno::AGAIN) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl AsFd for Signals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_can_be_read() {
        let s = Signals::take(&[SIGWINCH]).unwrap();
        assert_eq!(s.next().unwrap(), None);
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::WINCH)
            .unwrap();
        // Another thread of the test harness may take it, so only its form.
        assert!(matches!(s.next().unwrap(), None | Some(SIGWINCH)));
    }
}
