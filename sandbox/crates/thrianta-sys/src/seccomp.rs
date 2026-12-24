//! INI-03: installs a system call filter. INI-05: hears about refused calls.

use crate::pidfd::last_error;
use libc::{seccomp_notif, seccomp_notif_resp, seccomp_notif_sizes, sock_filter, sock_fprog};
use rustix::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

/// Installs `program` for this process and everything it starts, for good.
/// The kernel checks the program and wants `no_new_privs` to be set.
///
/// Refuses to run in a process with several threads, as only the calling
/// thread would be filtered.
pub fn install(program: &[sock_filter]) -> io::Result<()> {
    set_filter(program, 0).map(drop)
}

/// The same, for a program that answers some calls with
/// `SECCOMP_RET_USER_NOTIF`. They wait until the [`Refusals`] are handled.
pub fn install_with_refusals(program: &[sock_filter]) -> io::Result<OwnedFd> {
    let fd = set_filter(program, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER)?;
    let fd = i32::try_from(fd).map_err(|_| io::Errno::BADF)?;
    // SAFETY: with this flag the call returns a new descriptor (close-on-exec
    // already), which nothing else owns.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn set_filter(program: &[sock_filter], flags: libc::c_ulong) -> io::Result<libc::c_long> {
    let threads = std::fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
    if threads != 1 {
        return Err(io::Errno::BUSY);
    }
    let prog = sock_fprog {
        len: program.len().try_into().map_err(|_| io::Errno::INVAL)?,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points to `len` instructions that live until the call
    // returns. The kernel copies them and does not write through the pointer.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            flags,
            &raw const prog,
        )
    };
    if ret >= 0 { Ok(ret) } else { Err(last_error()) }
}

/// The calls that a filter handed over, from outside the filtered processes.
#[derive(Debug)]
pub struct Refusals(OwnedFd);

/// Room for a kernel whose structures have grown.
#[repr(C)]
struct Roomy<T> {
    value: T,
    room: [u64; 64],
}

impl Refusals {
    pub fn new(listener: OwnedFd) -> io::Result<Self> {
        let mut sizes = seccomp_notif_sizes {
            seccomp_notif: 0,
            seccomp_notif_resp: 0,
            seccomp_data: 0,
        };
        // SAFETY: the kernel fills the three numbers of `sizes`.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_GET_NOTIF_SIZES,
                0,
                &raw mut sizes,
            )
        };
        if ret != 0 {
            return Err(last_error());
        }
        let fits = usize::from(sizes.seccomp_notif) <= size_of::<Roomy<seccomp_notif>>()
            && usize::from(sizes.seccomp_notif_resp) <= size_of::<Roomy<seccomp_notif_resp>>();
        if fits {
            Ok(Self(listener))
        } else {
            Err(io::Errno::NOTSUP)
        }
    }

    /// Answers one waiting call with `EPERM`. `false` if there was none: its
    /// process may be gone. Never lets a call through: its arguments could
    /// change after they were looked at.
    pub fn refuse_one(&self) -> io::Result<bool> {
        // SAFETY: both structures are plain numbers, for which zero is valid,
        // and the kernel wants the first one to be zero.
        #[allow(unsafe_code)]
        let (mut call, mut answer): (Roomy<seccomp_notif>, Roomy<seccomp_notif_resp>) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        // SAFETY: `new` checked that the kernel's structure fits into `call`.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_RECV,
                &raw mut call,
            )
        };
        if ret != 0 {
            return gone(last_error());
        }
        answer.value.id = call.value.id;
        answer.value.error = libc::EPERM.wrapping_neg();
        // SAFETY: as above, for `answer`, which the kernel only reads.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::ioctl(
                self.0.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_SEND,
                &raw mut answer,
            )
        };
        if ret == 0 {
            Ok(true)
        } else {
            gone(last_error())
        }
    }
}

fn gone(e: io::Errno) -> io::Result<bool> {
    match e {
        io::Errno::NOENT | io::Errno::INTR => Ok(false),
        e => Err(e),
    }
}

impl AsFd for Refusals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
