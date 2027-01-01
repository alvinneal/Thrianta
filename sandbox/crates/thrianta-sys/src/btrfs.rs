//! Snapshots of btrfs subvolumes (LCH-08), without privileges.

use crate::pidfd::last_error;
use rustix::io;
use std::os::{
    fd::{AsRawFd as _, BorrowedFd},
    raw::c_ulong,
};

// Numbers from <linux/btrfs.h>. The size of the structure is part of them.
const SNAP_CREATE_V2: c_ulong = 0x5000_9417;
const SUBVOL_SETFLAGS: c_ulong = 0x4008_941a;
const GET_SUBVOL_ROOTREF: c_ulong = 0xd000_943d;
const RDONLY: u64 = 2;

/// `struct btrfs_ioctl_vol_args_v2`
#[repr(C)]
struct VolArgs {
    fd: i64,
    transid: u64,
    flags: u64,
    unused: [u64; 4],
    name: [u8; 4040],
}

/// `struct btrfs_ioctl_get_subvol_rootref_args`
#[repr(C)]
struct Rootrefs {
    min_treeid: u64,
    rootref: [[u64; 2]; 255],
    num_items: u8,
    align: [u8; 7],
}

const _: () = assert!(size_of::<VolArgs>() == 4096 && size_of::<Rootrefs>() == 4096);

/// Makes `dir/name` a read-only snapshot of the subvolume whose top directory
/// is `source`. The user must own both.
pub fn snapshot(source: BorrowedFd<'_>, dir: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let mut args = VolArgs {
        fd: source.as_raw_fd().into(),
        transid: 0,
        flags: RDONLY,
        unused: [0; 4],
        name: [0; 4040],
    };
    // One byte stays zero, as the end of the name.
    if name.len() >= args.name.len() || name.contains(['/', '\0']) {
        return Err(io::Errno::INVAL);
    }
    for (to, from) in args.name.iter_mut().zip(name.bytes()) {
        *to = from;
    }
    // SAFETY: the kernel reads `args`, which has the layout and size that the
    // number of the call stands for.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), SNAP_CREATE_V2 as _, &raw const args) };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// Lets the user change a snapshot again, which is needed to delete it.
pub fn make_writable(subvolume: BorrowedFd<'_>) -> io::Result<()> {
    let flags = 0u64;
    // SAFETY: as above, for one number.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            subvolume.as_raw_fd(),
            SUBVOL_SETFLAGS as _,
            &raw const flags,
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// Whether other subvolumes lie inside. In a snapshot they would be empty.
pub fn has_nested(subvolume: BorrowedFd<'_>) -> io::Result<bool> {
    let mut args = Rootrefs {
        min_treeid: 0,
        rootref: [[0; 2]; 255],
        num_items: 0,
        align: [0; 7],
    };
    // SAFETY: as above; the kernel also writes to `args`, not beyond its size.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            subvolume.as_raw_fd(),
            GET_SUBVOL_ROOTREF as _,
            &raw mut args,
        )
    };
    match (ret, args.num_items) {
        (0, n) => Ok(n > 0),
        // More than fit.
        _ if last_error() == io::Errno::OVERFLOW => Ok(true),
        _ => Err(last_error()),
    }
}
