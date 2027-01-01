//! Running a BPF program once, on request. The rest of BPF is done by libbpf-rs,
//! which can do this only for a program that it has just loaded itself.

use crate::pidfd::last_error;
use rustix::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};

/// `BPF_PROG_RUN`
const PROG_RUN: libc::c_long = 10;

/// The part of `union bpf_attr` that belongs to it.
#[repr(C)]
#[derive(Default)]
struct Attributes {
    prog_fd: u32,
    retval: u32,
    data_sizes: [u32; 2],
    data: [u64; 2],
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    unused: u32,
}

const _: () = assert!(size_of::<Attributes>() == 80);

/// Runs a program of the kind `syscall`, which reads and changes `context`, and
/// returns its answer.
pub fn run(program: BorrowedFd<'_>, context: &mut [u8]) -> io::Result<u32> {
    let mut a = Attributes {
        prog_fd: program.as_raw_fd().cast_unsigned(),
        ctx_size_in: u32::try_from(context.len()).map_err(|_| io::Errno::INVAL)?,
        ctx_in: context.as_mut_ptr() as u64,
        ..Attributes::default()
    };
    // SAFETY: the kernel reads and writes `a`, whose layout and size are given,
    // and `context`, whose address and length are in it. Both live until the call
    // returns, and nothing else uses them meanwhile.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_bpf, PROG_RUN, &raw mut a, size_of_val(&a)) };
    if ret == 0 {
        Ok(a.retval)
    } else {
        Err(last_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd as _;

    #[test]
    fn bpf19_something_else_is_an_error() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(run(file.as_fd(), &mut [0; 16]).is_err());
    }
}
