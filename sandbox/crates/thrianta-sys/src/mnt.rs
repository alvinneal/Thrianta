//! Builds a mount tree out of descriptors (LCH-04). Everything that is mounted
//! gets its restrictions before it becomes visible anywhere.

use crate::pidfd::last_error;
pub use rustix::mount::MountAttrFlags as Attr;
use rustix::{
    fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, openat2},
    io,
    mount::{
        FsMountFlags, FsOpenFlags, MountPropagationFlags, MoveMountFlags, OpenTreeFlags,
        UnmountFlags, fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen,
        mount_change, move_mount, open_tree, unmount,
    },
};
use std::{
    ffi::CStr,
    os::fd::{AsFd, AsRawFd as _, OwnedFd},
    path::Path,
};

/// Nothing below may gain privileges or act as a device.
pub const PLAIN: Attr = Attr::MOUNT_ATTR_NOSUID.union(Attr::MOUNT_ATTR_NODEV);
pub const READ_ONLY: Attr = PLAIN.union(Attr::MOUNT_ATTR_RDONLY);

/// `struct mount_attr` of the kernel.
#[repr(C)]
struct MountAttr {
    set: u64,
    clear: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Adds restrictions to a mount, and to all below it if `recursive`. Also cuts
/// its connection to other mount namespaces.
pub fn restrict(mount: impl AsFd, attrs: Attr, recursive: bool) -> io::Result<()> {
    let attr = MountAttr {
        set: attrs.bits().into(),
        clear: 0,
        propagation: MountPropagationFlags::PRIVATE.bits().into(),
        userns_fd: 0,
    };
    let mut flags = libc::AT_EMPTY_PATH;
    if recursive {
        flags |= libc::AT_RECURSIVE;
    }
    // SAFETY: the path is a constant C string, and `attr` is a live struct of
    // the layout and size that is passed. The kernel only reads both.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mount.as_fd().as_raw_fd(),
            c"".as_ptr(),
            flags,
            &raw const attr,
            size_of::<MountAttr>(),
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// A private copy of what is mounted at `source`, with everything below it. It
/// is visible nowhere until [`attach`].
pub fn copy(source: impl AsFd, attrs: Attr) -> io::Result<OwnedFd> {
    let flags = OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC
        | OpenTreeFlags::AT_EMPTY_PATH
        | OpenTreeFlags::AT_RECURSIVE;
    let tree = open_tree(source, c"", flags)?;
    restrict(&tree, attrs, true)?;
    Ok(tree)
}

/// A new file system. An option without a value is a flag.
pub fn create(kind: &CStr, options: &[(&CStr, Option<&CStr>)], attrs: Attr) -> io::Result<OwnedFd> {
    let fs = fsopen(kind, FsOpenFlags::FSOPEN_CLOEXEC)?;
    fsconfig_set_string(&fs, c"source", kind)?;
    for (name, value) in options {
        match value {
            Some(v) => fsconfig_set_string(&fs, *name, *v)?,
            None => fsconfig_set_flag(&fs, *name)?,
        }
    }
    fsconfig_create(&fs)?;
    fsmount(&fs, FsMountFlags::FSMOUNT_CLOEXEC, attrs)
}

/// Makes a mount visible on top of `target`.
pub fn attach(mount: impl AsFd, target: impl AsFd) -> io::Result<()> {
    let flags = MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH;
    move_mount(mount, c"", target, c"", flags)
}

/// From now on, nothing mounted here shows up elsewhere, and the reverse.
pub fn detach_from_others() -> io::Result<()> {
    let flags = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    mount_change(c"/", flags)
}

/// Makes `root` the root of this mount namespace and drops the old one.
pub fn change_root(root: impl AsFd) -> io::Result<()> {
    rustix::process::fchdir(root)?;
    // Both the same: the old root ends up on top of the new one, and no
    // directory is needed for it. See pivot_root(2).
    rustix::process::pivot_root(c".", c".")?;
    unmount(c".", UnmountFlags::DETACH)?;
    rustix::process::chdir(c"/")
}

/// Opens a file or directory just to refer to it. Follows symlinks.
pub fn locate(path: &Path) -> io::Result<OwnedFd> {
    rustix::fs::openat(CWD, path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
}

/// The same below `dir`, which must not be left, without symlinks (SEC-05).
pub fn locate_beneath(dir: impl AsFd, path: &Path) -> io::Result<OwnedFd> {
    let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    openat2(
        dir,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        how,
    )
}

/// Device and inode number: whether two descriptors are the same file.
pub fn identity(file: impl AsFd) -> io::Result<(u64, u64)> {
    let s = rustix::fs::statat(file, c"", AtFlags::EMPTY_PATH)?;
    Ok((s.st_dev, s.st_ino))
}
