//! Safe wrappers over the Linux system calls the sandbox needs.
//!
//! SEC-01: `unsafe` is allowed only in this crate, and every block states why
//! it is sound. Wrappers own their file descriptors and set `O_CLOEXEC`
//! (SEC-06). Where rustix already has a safe API it is used as is, so only a
//! handful of calls here are unsafe.

pub mod bpf;
pub mod btrfs;
pub mod caps;
pub mod fdstream;
pub mod mnt;
pub mod net;
pub mod ns;
pub mod pidfd;
pub mod seccomp;
pub mod signals;
pub mod stub;
pub mod tty;

use rustix::{
    fs::{self, CWD, Mode, OFlags, ResolveFlags},
    io,
    mount::{self, MountFlags},
    thread::{self, UnshareFlags},
};
use std::{
    ffi::CStr,
    os::fd::{AsFd, OwnedFd},
    path::Path,
};

/// `f_type` values from `statfs(2)`.
pub mod fsmagic {
    pub const BPF: u64 = 0xcafe_4a11;
    pub const BTRFS: u64 = 0x9123_683e;
    pub const CGROUP2: u64 = 0x6367_7270;
    pub const EXT: u64 = 0xef53;
    pub const OVERLAY: u64 = 0x794c_7630;
    pub const TMPFS: u64 = 0x0102_1994;
    pub const XFS: u64 = 0x5846_5342;
}

/// SEC-05: the flags for any path the sandbox or a grant can influence.
const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Opens a directory we trust, to resolve other paths against.
pub fn open_trusted_dir(path: &Path) -> io::Result<OwnedFd> {
    fs::openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// SEC-05: opens a directory below `dir`: no symlinks, no `..` out of it, no
/// crossing into another file system.
pub fn open_dir_beneath(dir: impl AsFd, path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    fs::openat2(
        dir,
        path,
        flags,
        Mode::empty(),
        BENEATH | ResolveFlags::NO_XDEV,
    )
}

/// Whether the kernel has a working `openat2` (DOC-01).
pub fn openat2_works() -> io::Result<()> {
    let root = open_trusted_dir(Path::new("/"))?;
    match open_dir_beneath(&root, Path::new("..")) {
        // BENEATH must refuse to leave the directory.
        Err(io::Errno::XDEV) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Errno::NOTSUP),
    }
}

pub fn fs_magic(path: &Path) -> io::Result<u64> {
    // Widths and signs of f_type differ per architecture.
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    fs::statfs(path).map(|s| s.f_type as u64)
}

/// The same of an open file.
pub fn fs_magic_of(file: impl AsFd) -> io::Result<u64> {
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    fs::fstatfs(file).map(|s| s.f_type as u64)
}

#[must_use]
pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[must_use]
pub fn egid() -> u32 {
    rustix::process::getegid().as_raw()
}

/// Moves the calling process into a new user and mount namespace.
///
/// Fails with `EINVAL` when the process has more than one thread (kernel rule
/// for user namespaces).
pub fn unshare_user_and_mount() -> io::Result<()> {
    // SAFETY: the function is unsafe only because CLONE_FILES can separate the
    // descriptor tables of threads. That flag is not passed.
    #[allow(unsafe_code)]
    unsafe {
        thread::unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
    }
}

/// Mounts a file system with nosuid and nodev.
pub fn mount_fs(kind: &CStr, target: &Path, options: &CStr) -> io::Result<()> {
    mount::mount(
        kind,
        target,
        kind,
        MountFlags::NOSUID | MountFlags::NODEV,
        options,
    )
}

/// Sets the process umask. Call before starting threads.
pub fn umask(mask: u32) -> u32 {
    rustix::process::umask(Mode::from_bits_truncate(mask)).bits()
}

/// Takes an exclusive lock that lasts as long as the file stays open. `false`
/// if someone else holds it.
pub fn try_lock(file: impl AsFd) -> io::Result<bool> {
    match fs::flock(file, fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(io::Errno::WOULDBLOCK) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether the file itself, not the target of a symlink, has this attribute.
pub fn has_xattr(path: &Path, name: &CStr) -> io::Result<bool> {
    match fs::lgetxattr(path, name, &mut [0u8; 0][..]) {
        Ok(_) => Ok(true),
        Err(io::Errno::NODATA | io::Errno::NOTSUP) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `CLOCK_MONOTONIC`, the clock of the kernel's event timestamps.
#[must_use]
pub fn monotonic_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(t.tv_nsec).unwrap_or(0))
}

/// `SO_PEERCRED`: the user at the other end, as of when it connected.
pub fn peer_uid(socket: impl AsFd) -> io::Result<u32> {
    rustix::net::sockopt::socket_peercred(socket).map(|c| c.uid.as_raw())
}

/// `PR_SET_NO_NEW_PRIVS`: this process and its children can never gain
/// privileges through exec.
pub fn no_new_privs() -> io::Result<()> {
    thread::set_no_new_privs(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec05_dir_opens_do_not_follow_or_escape() {
        let base = std::env::temp_dir().join(format!("thrianta-sys-{}", std::process::id()));
        std::fs::create_dir_all(base.join("in/sub")).unwrap();
        std::os::unix::fs::symlink("sub", base.join("in/link")).unwrap();
        let dir = open_trusted_dir(&base.join("in")).unwrap();
        assert!(open_dir_beneath(&dir, Path::new("sub")).is_ok());
        assert_eq!(
            open_dir_beneath(&dir, Path::new("link")).unwrap_err(),
            io::Errno::LOOP
        );
        assert_eq!(
            open_dir_beneath(&dir, Path::new("../in")).unwrap_err(),
            io::Errno::XDEV
        );
        assert_eq!(
            open_dir_beneath(&dir, Path::new("/")).unwrap_err(),
            io::Errno::XDEV
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
