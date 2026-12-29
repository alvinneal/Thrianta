//! CMT-01 to CMT-05: what an agent changed, or why none of it can be taken.
//!
//! `diff` (LCH-12) lists as much as it can. This is stricter: what is not
//! understood completely refuses everything, since the user confirms the list
//! that comes out of here.

use rustix::{
    fs::{self, AtFlags, FileType, Stat},
    io::Errno,
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read as _},
    os::{fd::OwnedFd, unix::ffi::OsStrExt as _},
    path::{Path, PathBuf},
};
use thrianta_common::{
    changes::Changeset,
    escape::{DEFAULT_MAX, escape},
};
use thrianta_run::tree::{self, Entry};
use thrianta_sys as sys;

/// More reasons than this help nobody.
const MAX_REASONS: usize = 20;

/// `[commit]` of the grant.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Of changes, where a deleted directory counts with all that was in it.
    pub max_files: u32,
    /// Of the new content together.
    pub max_bytes: u64,
}

/// What is to be there afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File {
        size: u64,
        /// Permissions only: no setuid, setgid or sticky bit (CMT-04).
        mode: u32,
        /// Of the content that was checked. Whoever applies it must compare.
        sha256: [u8; 32],
    },
    /// A new one. New permissions of an old one are not taken over.
    Directory {
        mode: u32,
    },
    Symlink {
        target: Vec<u8>,
    },
    Deleted,
}

/// Bytes of the agent's: escape them before printing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Below the project, without a `/` at the end.
    pub path: Vec<u8>,
    pub kind: Kind,
    /// What was there before, if anything.
    pub was: Option<FileType>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub path: Vec<u8>,
    pub why: String,
}

/// Nothing may be applied. At least one reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub Vec<Reason>);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, r) in self.0.iter().enumerate() {
            let line = if n == 0 { "" } else { "\n" };
            write!(f, "{line}{}: {}", escape(&r.path, DEFAULT_MAX), r.why)?;
        }
        Ok(())
    }
}

impl std::error::Error for Refused {}

/// Reads the changes in `upper` against `lower`, the project as it was. A
/// directory comes before what is in it, also if both are deleted.
///
/// The sandbox must have ended, and its lock must be held: a running agent
/// could change a file after it was read.
pub fn read(upper: &OwnedFd, lower: &OwnedFd, limits: Limits) -> Result<Vec<Change>, Refused> {
    let mut r = Reader {
        upper,
        lower,
        limits,
        changes: Vec::new(),
        bytes: 0,
        reasons: Vec::new(),
        links: HashMap::new(),
        covering: HashSet::new(),
        parent: None,
    };
    let mut unreadable = Vec::new();
    let done = r.top().and_then(|()| {
        tree::walk(
            upper,
            |e| match r.entry(e) {
                Ok(inside) => Ok(inside),
                Err(Stop::Here(why)) => r.refuse(tree::bytes(e.path), why).map(|()| false),
                Err(Stop::All) => Err(stopped()),
            },
            |path, e| {
                unreadable.push(reason(tree::bytes(path), format!("cannot be read: {e}")));
                if unreadable.len() < MAX_REASONS {
                    Ok(())
                } else {
                    Err(stopped())
                }
            },
        )
    });
    r.reasons.append(&mut unreadable);
    if let Err(e) = done
        && r.reasons.is_empty()
    {
        r.reasons.push(reason(b"", e.to_string()));
    }
    // CMT-03: a file with one more name than was found is also somewhere else.
    for (path, missing) in r.links.into_values() {
        if missing != 0 && r.reasons.len() < MAX_REASONS {
            let why = "has another name (hard link) outside of the changes";
            r.reasons.push(reason(&path, why.into()));
        }
    }
    if r.reasons.is_empty() {
        Ok(r.changes)
    } else {
        Err(Refused(r.reasons))
    }
}

pub(crate) fn reason(path: &[u8], why: String) -> Reason {
    Reason {
        path: path.to_vec(),
        why,
    }
}

/// Ends the walk. The reasons say why.
fn stopped() -> io::Error {
    io::Error::other("stopped")
}

enum Stop {
    /// Refused, but the rest is still looked at for more reasons.
    Here(String),
    All,
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Self::Here(format!("cannot be read: {e}"))
    }
}

impl From<Errno> for Stop {
    fn from(e: Errno) -> Self {
        io::Error::from(e).into()
    }
}

struct Reader<'a> {
    upper: &'a OwnedFd,
    lower: &'a OwnedFd,
    limits: Limits,
    changes: Vec<Change>,
    bytes: u64,
    reasons: Vec<Reason>,
    /// Files with several names: one of them, and how many are still missing.
    links: HashMap<(u64, u64), (Vec<u8>, u64)>,
    /// Directories of `upper` that hide the one below instead of adding to it.
    covering: HashSet<PathBuf>,
    /// The directory below the one that is being read.
    parent: Option<(PathBuf, Option<OwnedFd>)>,
}

impl Reader<'_> {
    fn refuse(&mut self, path: &[u8], why: String) -> io::Result<()> {
        self.reasons.push(reason(path, why));
        if self.reasons.len() < MAX_REASONS {
            Ok(())
        } else {
            Err(stopped())
        }
    }

    /// The project directory itself, which `walk` does not visit.
    fn top(&mut self) -> io::Result<()> {
        match opaque(self.upper) {
            Ok(false) => Ok(()),
            Ok(true) => {
                self.covering.insert(PathBuf::new());
                match self.missing(Path::new("")) {
                    Ok(()) => Ok(()),
                    Err(Stop::Here(why)) => self.refuse(b"", why),
                    Err(Stop::All) => Err(stopped()),
                }
            }
            Err(Stop::Here(why)) => self.refuse(b"", why),
            Err(Stop::All) => Err(stopped()),
        }
    }

    fn add(&mut self, path: &Path, kind: Kind, was: Option<FileType>) -> Result<(), Stop> {
        let path = tree::bytes(path).to_vec();
        if let Kind::File { size, .. } = kind {
            self.bytes = self.bytes.saturating_add(size);
        }
        let count = u32::try_from(self.changes.len()).unwrap_or(u32::MAX);
        let max = self.limits;
        let why = if count >= max.max_files {
            format!("more than {} changes (max_files)", max.max_files)
        } else if self.bytes > max.max_bytes {
            format!("more than {} bytes (max_bytes)", max.max_bytes)
        } else {
            self.changes.push(Change { path, kind, was });
            return Ok(());
        };
        // First, so that it is not among those that are left out.
        self.reasons.insert(0, reason(&path, why));
        Err(Stop::All)
    }

    /// Whether to go into it.
    fn entry(&mut self, e: &Entry<'_>) -> Result<bool, Stop> {
        // The kernel does not let these through. A broken file system might.
        if e.name.as_bytes().iter().any(|b| matches!(b, b'/' | 0)) {
            return Err(Stop::Here("not a possible name".into()));
        }
        let parent = e.path.parent().unwrap_or(Path::new(""));
        if self.parent.as_ref().is_none_or(|(p, _)| p != parent) {
            self.parent = Some((parent.into(), directory(self.lower, parent)?));
        }
        let before = match &self.parent {
            Some((_, Some(dir))) => status(dir, e.name)?,
            _ => None,
        };
        let was = before.as_ref().map(kind_of);
        if e.kind() == FileType::Directory {
            let dir = sys::open_dir_beneath(self.upper, e.path)?;
            let covers = opaque(&dir)? || self.covering.contains(parent);
            if was != Some(FileType::Directory) {
                let mode = e.stat.st_mode & 0o777;
                self.add(e.path, Kind::Directory { mode }, was)?;
            }
            if covers {
                self.covering.insert(e.path.into());
                if was == Some(FileType::Directory) {
                    self.missing(e.path)?;
                }
            }
            return Ok(true);
        }
        let new = match e.kind() {
            // How overlayfs records that something is gone.
            FileType::CharacterDevice if e.stat.st_rdev == 0 => match was {
                Some(was) => {
                    self.add(e.path, Kind::Deleted, Some(was))?;
                    None
                }
                None => return Ok(false),
            },
            FileType::Symlink => {
                let target = e.link_target()?.as_bytes().to_vec();
                if !stays_inside(e.path, &target) {
                    let why = format!(
                        "a link that leads or may lead out of the project, to {}",
                        escape(&target, DEFAULT_MAX)
                    );
                    return Err(Stop::Here(why));
                }
                if was == Some(FileType::Symlink) && self.same_link(e.name, &target)? {
                    return Ok(false);
                }
                Some(Kind::Symlink { target })
            }
            FileType::RegularFile => match self.file(e, before.as_ref())? {
                Some(kind) => Some(kind),
                None => return Ok(false),
            },
            _ => {
                let why = "a device, pipe or socket, which no project needs";
                return Err(Stop::Here(why.into()));
            }
        };
        if let Some(kind) = new {
            self.add(e.path, kind, was)?;
        }
        if was == Some(FileType::Directory) {
            self.below(e.path)?;
        }
        Ok(false)
    }

    fn same_link(&self, name: &OsStr, target: &[u8]) -> Result<bool, Stop> {
        let Some((_, Some(dir))) = &self.parent else {
            return Ok(false);
        };
        Ok(fs::readlinkat(dir, name, Vec::new())?.as_bytes() == target)
    }

    /// `None` if it is as before.
    fn file(&mut self, e: &Entry<'_>, before: Option<&Stat>) -> Result<Option<Kind>, Stop> {
        let mut file = e.open()?;
        overlay_marks(&file)?;
        // From here on only what was opened counts, not what `walk` saw.
        let stat = fs::fstat(&file)?;
        // The types of these fields differ per architecture.
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let (id, names) = ((stat.st_dev as u64, stat.st_ino), stat.st_nlink as u64);
        if names > 1 {
            let path = tree::bytes(e.path).to_vec();
            let (_, missing) = self.links.entry(id).or_insert((path, names));
            *missing = missing.saturating_sub(1);
        }
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        // Before it is read: a file can claim any size without using space.
        if size > self.limits.max_bytes {
            self.reasons.insert(
                0,
                reason(
                    tree::bytes(e.path),
                    format!("larger than {} bytes (max_bytes)", self.limits.max_bytes),
                ),
            );
            return Err(Stop::All);
        }
        let mode = stat.st_mode & 0o777;
        let sha256 = digest(&mut file, size)?;
        if let Some(old) = before
            && kind_of(old) == FileType::RegularFile
            && old.st_size == stat.st_size
            && old.st_mode & 0o777 == mode
            && let Some((_, Some(dir))) = &self.parent
            && digest(&mut tree::open_file(dir, e.name)?, size)? == sha256
        {
            return Ok(None);
        }
        Ok(Some(Kind::File { size, mode, sha256 }))
    }

    /// What the directory below has and the one that covers it does not.
    fn missing(&mut self, path: &Path) -> Result<(), Stop> {
        let (Some(old), Some(new)) = (directory(self.lower, path)?, directory(self.upper, path)?)
        else {
            return Ok(());
        };
        for name in tree::names(&old)? {
            if status(&new, &name)?.is_none()
                && let Some(s) = status(&old, &name)?
            {
                let (path, was) = (path.join(&name), kind_of(&s));
                self.add(&path, Kind::Deleted, Some(was))?;
                if was == FileType::Directory {
                    self.below(&path)?;
                }
            }
        }
        Ok(())
    }

    /// Everything in a directory of the project that is gone. Each file counts,
    /// or one line could hide that a whole project is deleted.
    fn below(&mut self, path: &Path) -> Result<(), Stop> {
        let Some(top) = directory(self.lower, path)? else {
            return Ok(());
        };
        let mut stop = None;
        let done = tree::walk(
            &top,
            |e| match self.add(&path.join(e.path), Kind::Deleted, Some(e.kind())) {
                Ok(()) => Ok(true),
                Err(why) => {
                    stop = Some(why);
                    Err(stopped())
                }
            },
            |_, e| Err(e),
        );
        match (stop, done) {
            (Some(why), _) => Err(why),
            (None, Err(e)) => Err(e.into()),
            (None, Ok(())) => Ok(()),
        }
    }
}

pub(crate) fn kind_of(s: &Stat) -> FileType {
    FileType::from_raw_mode(s.st_mode)
}

/// `None` only if there is none. Anything else that goes wrong is an error, as
/// a change must not look like something new.
pub(crate) fn directory(top: &OwnedFd, path: &Path) -> io::Result<Option<OwnedFd>> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    match sys::open_dir_beneath(top, path) {
        Ok(dir) => Ok(Some(dir)),
        // LOOP: there is a symlink, so no directory.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn status(dir: &OwnedFd, name: &OsStr) -> io::Result<Option<Stat>> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => Ok(Some(s)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// CMT-05. The way to the link itself has no symlinks, so `..` at the beginning
/// means what it says. Later it does not: with `d -> .`, the target `d/../x`
/// is outside, although it looks as if it were not.
fn stays_inside(link: &Path, target: &[u8]) -> bool {
    // Directories between the link and the top of the project.
    let mut up = link.components().count().saturating_sub(1);
    let mut down = false;
    if target.is_empty() || target.starts_with(b"/") {
        return false;
    }
    for part in target.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." if down => return false,
            b".." => match up.checked_sub(1) {
                Some(n) => up = n,
                None => return false,
            },
            _ => down = true,
        }
    }
    true
}

/// Reads exactly `size` bytes.
pub(crate) fn digest(file: &mut File, size: u64) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut part = vec![0u8; 64 * 1024];
    let mut done: u64 = 0;
    let mut all = file.take(size.saturating_add(1));
    loop {
        let n = match all.read(&mut part) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        hash.update(part.get(..n).unwrap_or_default());
        done = done.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    if done == size {
        Ok(hash.finalize().into())
    } else {
        Err(io::Error::other("it changes while it is read"))
    }
}

/// Whether a directory hides the one below (CMT-02).
fn opaque(dir: &OwnedFd) -> Result<bool, Stop> {
    if !overlay_marks(dir)? {
        return Ok(false);
    }
    let mut value = [0u8; 1];
    match fs::fgetxattr(dir, c"user.overlay.opaque", &mut value) {
        Ok(1) if value == *b"y" => Ok(true),
        _ => Err(Stop::Here("an unknown mark of overlayfs".into())),
    }
}

/// Whether it has the mark `opaque`. Refuses marks after which the file is not
/// what it seems, such as `redirect` and `metacopy`. The sandbox's overlay does
/// not make them. All other attributes stay behind (CMT-04).
fn overlay_marks(file: impl std::os::fd::AsFd) -> Result<bool, Stop> {
    let mut names = vec![0u8; 64 * 1024];
    let n = match fs::flistxattr(file, &mut names) {
        Ok(n) => n,
        Err(Errno::NOTSUP) => 0,
        Err(e) => return Err(e.into()),
    };
    let mut opaque = false;
    for name in names.get(..n).unwrap_or_default().split(|b| *b == 0) {
        match name.strip_prefix(b"user.overlay.") {
            None | Some(b"origin" | b"impure" | b"nlink" | b"uuid" | b"protattr") => {}
            Some(b"opaque") => opaque = true,
            // How overlayfs stores what the agent itself called `user.overlay.…`.
            Some(own) if own.starts_with(b"overlay.") => {}
            Some(_) => return Err(Stop::Here("an unknown mark of overlayfs".into())),
        }
    }
    Ok(opaque)
}

/// CMT-11: the same for the same changes, in whatever order they were found.
#[must_use]
pub fn changeset(changes: &[Change]) -> Changeset {
    let mut all: Vec<_> = changes.iter().collect();
    all.sort_unstable_by_key(|c| &c.path);
    let mut hash = Sha256::new();
    // Each part has a fixed length or says how long it is, so that no two lists
    // look the same.
    let mut bytes = |b: &[u8]| {
        hash.update(u64::try_from(b.len()).unwrap_or(u64::MAX).to_le_bytes());
        hash.update(b);
    };
    for c in all {
        bytes(&c.path);
        bytes(&[u8::from(c.was.is_some())]);
        match &c.kind {
            Kind::File { size, mode, sha256 } => {
                bytes(b"file");
                bytes(&size.to_le_bytes());
                bytes(&mode.to_le_bytes());
                bytes(sha256);
            }
            Kind::Directory { mode } => {
                bytes(b"directory");
                bytes(&mode.to_le_bytes());
            }
            Kind::Symlink { target } => {
                bytes(b"link");
                bytes(target);
            }
            Kind::Deleted => bytes(b"deleted"),
        }
    }
    Changeset(hash.finalize().into())
}

#[cfg(test)]
mod tests;
