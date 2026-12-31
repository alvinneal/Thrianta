//! Walks, copies and removes directory trees that an agent may have built. No
//! step follows a symlink, and depth costs neither stack nor descriptors.

use rustix::{
    fs::{
        self, AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, Stat, Timespec, Timestamps,
    },
    io::Errno,
};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::{
        fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd},
        unix::ffi::{OsStrExt as _, OsStringExt as _},
    },
    path::{Path, PathBuf},
};
use thrianta_sys::{self as sys, mnt};

/// One file or directory, seen from the directory it is in.
pub struct Entry<'a> {
    pub dir: BorrowedFd<'a>,
    pub name: &'a OsStr,
    /// From the top of the tree.
    pub path: &'a Path,
    pub stat: Stat,
}

impl Entry<'_> {
    pub fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.stat.st_mode)
    }

    /// Opens a regular file for reading, if it still is one.
    pub fn open(&self) -> io::Result<File> {
        open_file(self.dir, self.name)
    }

    pub fn link_target(&self) -> io::Result<OsString> {
        let target = fs::readlinkat(self.dir, self.name, Vec::new())?;
        Ok(OsString::from_vec(target.into_bytes()))
    }
}

/// The names of the extended attributes of a file or directory, not those of what a link
/// leads to.
pub fn attributes(e: &Entry<'_>) -> io::Result<Vec<Vec<u8>>> {
    let path = by_descriptor(e);
    let mut all = Vec::new();
    // The kernel's own limit is the second one.
    for size in [1024, 64 * 1024] {
        all.resize(size, 0u8);
        match fs::llistxattr(path.as_slice(), &mut all[..]) {
            Ok(n) => {
                all.truncate(n);
                let names = all.split(|b| *b == 0).filter(|n| !n.is_empty());
                return Ok(names.map(<[u8]>::to_vec).collect());
            }
            Err(Errno::RANGE) => {}
            Err(Errno::NOTSUP) => return Ok(Vec::new()),
            Err(why) => return Err(why.into()),
        }
    }
    Err(Errno::RANGE.into())
}

/// Whether an attribute has exactly this value.
pub fn has_attribute(e: &Entry<'_>, name: &[u8], value: &[u8]) -> io::Result<bool> {
    let mut found = [0u8; 16];
    match fs::lgetxattr(by_descriptor(e).as_slice(), name, &mut found[..]) {
        Ok(n) => Ok(found.get(..n) == Some(value)),
        // It is longer.
        Err(Errno::RANGE) => Ok(false),
        Err(why) => Err(why.into()),
    }
}

fn by_descriptor(e: &Entry<'_>) -> Vec<u8> {
    let mut path = format!("/proc/self/fd/{}/", e.dir.as_raw_fd()).into_bytes();
    path.extend_from_slice(e.name.as_bytes());
    path
}

/// Opens `name` in `dir` for reading if it is a regular file. A pipe put in
/// its place must not block.
pub fn open_file(dir: impl AsFd, name: impl AsRef<Path>) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = fs::openat(dir, name.as_ref(), flags, Mode::empty())?;
    if FileType::from_raw_mode(fs::fstat(&file)?.st_mode) == FileType::RegularFile {
        Ok(File::from(file))
    } else {
        Err(Errno::INVAL.into())
    }
}

pub fn names(dir: &OwnedFd) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    names.sort();
    Ok(names)
}

/// Calls `visit` for everything below `top`: a directory before its content,
/// and names in order. If `visit` says `false`, a directory is left out. What
/// cannot be read is given to `skipped`, with the reason.
pub fn walk(
    top: &OwnedFd,
    mut visit: impl FnMut(&Entry<'_>) -> io::Result<bool>,
    mut skipped: impl FnMut(&Path, io::Error) -> io::Result<()>,
) -> io::Result<()> {
    // Directories by path, not by descriptor: there may be a great many.
    let mut todo = vec![PathBuf::new()];
    while let Some(path) = todo.pop() {
        let here = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &path
        };
        // Does not enter other file systems, which the agent does not see
        // either: overlayfs shows only the one the directory is on.
        let opened = sys::open_dir_beneath(top, here);
        let (dir, names) = match opened
            .map_err(io::Error::from)
            .and_then(|d| names(&d).map(|n| (d, n)))
        {
            Ok(both) => both,
            Err(e) => {
                skipped(&path, e)?;
                continue;
            }
        };
        let mut inside = Vec::new();
        for name in names {
            let path = path.join(&name);
            let stat = match fs::statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(s) => s,
                // It is gone again.
                Err(Errno::NOENT) => continue,
                Err(e) => {
                    skipped(&path, e.into())?;
                    continue;
                }
            };
            let entry = Entry {
                dir: dir.as_fd(),
                name: &name,
                path: &path,
                stat,
            };
            if visit(&entry)? && entry.kind() == FileType::Directory {
                inside.push(path);
            }
        }
        todo.extend(inside.into_iter().rev());
    }
    Ok(())
}

/// What [`copy`] could not take along: how many, and the first of them.
#[derive(Debug, Default)]
pub struct Skipped {
    pub count: usize,
    pub first: Option<(PathBuf, String)>,
}

impl Skipped {
    fn add(&mut self, path: &Path, why: &dyn std::fmt::Display) {
        self.count = self.count.saturating_add(1);
        if self.first.is_none() {
            self.first = Some((path.into(), why.to_string()));
        }
    }
}

/// Copies the tree `from` into the empty directory `to`, sharing the content
/// of files (reflink). `None` if this file system cannot do that; then `to` may
/// hold a part of it.
///
/// Extended attributes stay behind: some have a meaning for overlayfs.
pub fn copy(from: &OwnedFd, to: &OwnedFd) -> io::Result<Option<Skipped>> {
    let mut skipped = Skipped::default();
    // Set last, or writing into them would change their time, or fail.
    let mut directories = vec![(PathBuf::from("."), fs::fstat(from)?)];
    let mut unreadable = Vec::new();
    let mut possible = true;
    // The directory that the last file went into. Most have more than one.
    let mut last: Option<(PathBuf, OwnedFd)> = None;
    walk(
        from,
        |e| {
            if !possible {
                return Ok(false);
            }
            let parent = e.path.parent().unwrap_or(Path::new(""));
            if last.as_ref().is_none_or(|(p, _)| p != parent) {
                let path = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                last = Some((parent.into(), sys::open_dir_beneath(to, path)?));
            }
            let Some((_, dir)) = &last else {
                return Ok(false);
            };
            let mode = Mode::from_raw_mode(e.stat.st_mode & 0o777);
            match e.kind() {
                FileType::Directory => {
                    fs::mkdirat(dir, e.name, Mode::RWXU)?;
                    directories.push((e.path.into(), e.stat));
                    return Ok(true);
                }
                FileType::Symlink => {
                    let target = e.link_target()?;
                    fs::symlinkat(&target, dir, e.name)?;
                    fs::utimensat(dir, e.name, &times(&e.stat), AtFlags::SYMLINK_NOFOLLOW)?;
                }
                FileType::RegularFile => {
                    let mut source = match e.open() {
                        Ok(f) => f,
                        Err(why) => {
                            skipped.add(e.path, &why);
                            return Ok(false);
                        }
                    };
                    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                    let mut target = File::from(fs::openat(dir, e.name, flags, Mode::RUSR)?);
                    match fs::ioctl_ficlone(&target, &source) {
                        Ok(()) => {}
                        Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::NOTTY | Errno::NOSYS) => {
                            possible = false;
                            return Ok(false);
                        }
                        // Single files that btrfs cannot share, such as those
                        // without checksums.
                        Err(Errno::INVAL | Errno::TXTBSY) => {
                            io::copy(&mut source, &mut target)?;
                        }
                        Err(why) => return Err(why.into()),
                    }
                    fs::fchmod(&target, mode)?;
                    fs::futimens(&target, &times(&e.stat))?;
                }
                // Sockets, pipes, devices.
                _ => skipped.add(e.path, &"not a file or directory"),
            }
            Ok(false)
        },
        |path, e| {
            unreadable.push((path.to_owned(), e.to_string()));
            Ok(())
        },
    )?;
    if !possible {
        return Ok(None);
    }
    for (path, stat) in directories.into_iter().rev() {
        let dir = sys::open_dir_beneath(to, &path)?;
        // The user must be able to delete it again; see `remove`.
        fs::fchmod(&dir, Mode::from_raw_mode(stat.st_mode & 0o777))?;
        fs::futimens(&dir, &times(&stat))?;
    }
    for (path, why) in unreadable {
        skipped.add(&path, &why);
    }
    Ok(Some(skipped))
}

fn times(s: &Stat) -> Timestamps {
    // The types of these fields differ per architecture.
    #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
    let time = |sec, nsec| Timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    Timestamps {
        last_access: time(s.st_atime as _, s.st_atime_nsec as _),
        last_modification: time(s.st_mtime as _, s.st_mtime_nsec as _),
    }
}

/// Removes everything in `top`, whatever it is and however deep. Directories
/// inside directories are first moved up, so there is only ever one level.
pub fn empty(top: &OwnedFd) -> io::Result<()> {
    empty_except(top, None)
}

/// The same, but leaves this one file in `top`.
pub fn empty_except(top: &OwnedFd, kept: Option<&str>) -> io::Result<()> {
    let mut next: u64 = 0;
    let mut todo = vec![OsString::from(".")];
    while let Some(name) = todo.pop() {
        let own = name == ".";
        let dir = sys::open_dir_beneath(top, Path::new(&name))?;
        for inner in names(&dir)? {
            if own && kept.is_some_and(|k| inner == k) {
                continue;
            }
            match fs::unlinkat(&dir, &inner, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => continue,
                Err(Errno::ISDIR | Errno::PERM) => {}
                Err(e) => return Err(e.into()),
            }
            // First of all, as an empty one may belong to someone else.
            if fs::unlinkat(&dir, &inner, AtFlags::REMOVEDIR).is_ok() {
                continue;
            }
            // The agent may have taken away every permission.
            let sub = mnt::locate_beneath(&dir, Path::new(&inner))?;
            let by_fd = format!("/proc/self/fd/{}", sub.as_raw_fd());
            fs::chmodat(CWD, by_fd, Mode::RWXU, AtFlags::empty())?;
            if own {
                todo.push(inner);
                continue;
            }
            loop {
                next = next.saturating_add(1);
                let up = OsString::from(format!(".removing-{next}"));
                match fs::renameat_with(&dir, &inner, top, &up, RenameFlags::NOREPLACE) {
                    Ok(()) => {
                        todo.push(up);
                        break;
                    }
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if !own {
            fs::unlinkat(top, &name, AtFlags::REMOVEDIR)?;
        }
    }
    Ok(())
}

/// For messages: the bytes of a path.
pub fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("thr-tree-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn fd(&self) -> OwnedFd {
            sys::open_trusted_dir(&self.0).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            empty(&self.fd()).unwrap();
            std::fs::remove_dir(&self.0).unwrap();
        }
    }

    #[test]
    fn a_walk_stays_inside_and_in_order() {
        let t = Temp::new("walk");
        std::fs::create_dir_all(t.0.join("b/c")).unwrap();
        std::fs::write(t.0.join("b/c/f"), "").unwrap();
        std::fs::write(t.0.join("z"), "").unwrap();
        symlink("/", t.0.join("a")).unwrap();
        symlink("..", t.0.join("b/up")).unwrap();
        let mut seen = Vec::new();
        walk(
            &t.fd(),
            |e| {
                seen.push(e.path.to_str().unwrap().to_owned());
                Ok(true)
            },
            |p, e| panic!("{p:?}: {e}"),
        )
        .unwrap();
        assert_eq!(seen, ["a", "b", "z", "b/c", "b/up", "b/c/f"]);
    }

    #[test]
    fn anything_can_be_removed() {
        let t = Temp::new("remove");
        let outside = Temp::new("outside");
        std::fs::write(outside.0.join("keep"), "").unwrap();
        symlink(&outside.0, t.0.join("link")).unwrap();
        // Deeper than a path can be long, and without permissions.
        let mut dir = t.fd();
        for _ in 0..3000 {
            fs::mkdirat(&dir, "deep", Mode::RWXU).unwrap();
            let next = sys::open_dir_beneath(&dir, Path::new("deep")).unwrap();
            symlink("/", format!("/proc/self/fd/{}/up", next.as_raw_fd())).unwrap();
            fs::fchmod(&dir, Mode::empty()).unwrap();
            dir = next;
        }
        fs::fchmod(t.fd_of_top(), Mode::RWXU).unwrap();
        std::fs::create_dir(t.0.join(".removing-1")).unwrap();
        std::fs::write(t.0.join(".removing-1/f"), "").unwrap();
        empty(&t.fd()).unwrap();
        assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0);
        assert!(outside.0.join("keep").exists());
    }

    impl Temp {
        /// Also when it cannot be read.
        fn fd_of_top(&self) -> OwnedFd {
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
            self.fd()
        }
    }

    #[test]
    fn a_copy_is_complete_or_refused() {
        let (a, b) = (Temp::new("from"), Temp::new("to"));
        std::fs::create_dir(a.0.join("d")).unwrap();
        std::fs::write(a.0.join("d/f"), "content").unwrap();
        std::fs::set_permissions(a.0.join("d/f"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        symlink("/etc/passwd", a.0.join("link")).unwrap();
        std::fs::set_permissions(a.0.join("d"), std::fs::Permissions::from_mode(0o555)).unwrap();
        // /tmp may be a file system with or without reflinks. Both are tested
        // in the VMs; here, whatever it is must be handled.
        let Some(skipped) = copy(&a.fd(), &b.fd()).unwrap() else {
            return;
        };
        assert_eq!(skipped.count, 0);
        let m = b.0.join("d/f").metadata().unwrap();
        assert_eq!(m.mode() & 0o7777, 0o755);
        assert_eq!(
            m.mtime_nsec(),
            a.0.join("d/f").metadata().unwrap().mtime_nsec()
        );
        assert_eq!(b.0.join("d").metadata().unwrap().mode() & 0o777, 0o555);
        let link = std::fs::read_link(b.0.join("link")).unwrap();
        assert_eq!(link, Path::new("/etc/passwd"));
    }
}
