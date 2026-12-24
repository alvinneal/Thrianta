//! INI-03: installs a system call filter.

use crate::pidfd::last_error;
use libc::{sock_filter, sock_fprog};
use rustix::io;

/// Installs `program` for this process and everything it starts, for good.
/// The kernel checks the program and wants `no_new_privs` to be set.
///
/// Refuses to run in a process with several threads, as only the calling
/// thread would be filtered.
pub fn install(program: &[sock_filter]) -> io::Result<()> {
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
            0,
            &raw const prog,
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}
