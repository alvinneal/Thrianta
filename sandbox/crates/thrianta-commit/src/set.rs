//! CMT-02 to CMT-05: all changes of a sandbox, checked as a whole. If one of them cannot
//! be applied, none is.

use crate::{
    TEMPORARY,
    diff::{self, Change, Is, Trees, What},
    tree::{self, Entry},
};
use rustix::{
    fs::{self, AtFlags, FileType},
    io::Errno,
};
use sha2::{Digest as _, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsStr,
    io::{self, Read as _},
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt as _,
    },
    path::{Component, Path, PathBuf},
};
use thrianta_common::request;
use thrianta_sys as sys;

pub type Hash = [u8; 32];

/// What will stand in one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum To {
    /// The mode is the one that the file gets.
    File {
        mode: u32,
        size: u64,
        hash: Hash,
    },
    /// As in the copy. Exists in the project already, or is made.
    Directory {
        mode: u32,
    },
    Link {
        target: Vec<u8>,
    },
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Below the project.
    pub path: PathBuf,
    pub to: To,
    /// When the sandbox started.
    pub before: Option<Is>,
    /// overlayfs made this file from one of the project, also if that is gone by now.
    pub copied: bool,
    /// CMT-04: it was setuid, setgid or sticky, and will not be.
    pub stripped: bool,
}

impl Item {
    /// Of the place and what comes there. The same for the same change.
    pub fn hash(&self) -> Hash {
        hash(std::slice::from_ref(self))
    }

    pub fn is_directory(&self) -> bool {
        matches!(self.to, To::Directory { .. })
    }

    /// Something else than a directory takes the place of one, or nothing does.
    pub fn was_directory(&self) -> bool {
        !self.is_directory() && self.before.is_some_and(|b| b.kind == FileType::Directory)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub files: u32,
    pub bytes: u64,
}

/// What of the changes is meant.
#[derive(Debug, Clone, Default)]
pub struct Choice {
    /// Below the project. Empty: everything.
    pub only: Vec<PathBuf>,
    /// `commit.skip` of the grant: names of directories.
    pub skip: Vec<String>,
    /// Without the agent's version of git's data.
    pub without_git: bool,
}

/// Why nothing can be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Empty if it is about all of it. The agent's: escape it.
    pub path: PathBuf,
    pub why: String,
}

/// All changes, sorted: a directory before what is in it.
#[derive(Debug, Clone, Default)]
pub struct Set {
    pub items: Vec<Item>,
    /// Directories that are not applied, and how many files the agent changed in them.
    pub left_out: BTreeMap<PathBuf, u64>,
    pub hash: Hash,
    /// Of all files together.
    pub bytes: u64,
}

/// Directories that tools make again: packages, caches and build results. The usual limits
/// would refuse any project where the agent has run a build.
const BUILDS: [&str; 5] = ["node_modules", "__pycache__", ".tox", ".nox", ".venv"];
/// A file by which such a directory says so itself.
const MARKERS: [&str; 2] = ["CACHEDIR.TAG", "pyvenv.cfg"];
/// More are counted.
const MAX_PROBLEMS: usize = 50;

struct Builder<'a> {
    trees: Trees<'a>,
    choice: &'a Choice,
    limits: Limits,
    umask: u32,
    set: Set,
    problems: Vec<Problem>,
    more: usize,
}

/// Reads all changes. `Err` in the inner result says why they cannot be applied.
pub fn collect(
    trees: Trees<'_>,
    choice: &Choice,
    limits: Limits,
    umask: u32,
) -> io::Result<Result<Set, Vec<Problem>>> {
    let mut b = Builder {
        trees,
        choice,
        limits,
        umask,
        set: Set::default(),
        problems: Vec::new(),
        more: 0,
    };
    b.structure()?;
    // They are about the copy itself, and what follows relies on it.
    if b.problems.is_empty() {
        b.changes()?;
    }
    if b.more > 0 {
        let why = format!("and {} more", b.more);
        b.problems.push(Problem {
            path: PathBuf::new(),
            why,
        });
    }
    if !b.problems.is_empty() {
        return Ok(Err(b.problems));
    }
    b.set.items.sort_by(|a, b| a.path.cmp(&b.path));
    b.set.hash = hash(&b.set.items);
    Ok(Ok(b.set))
}

impl Builder<'_> {
    fn problem(&mut self, path: &Path, why: impl Into<String>) {
        if self.problems.len() >= MAX_PROBLEMS {
            self.more = self.more.saturating_add(1);
            return;
        }
        self.problems.push(Problem {
            path: path.into(),
            why: why.into(),
        });
    }

    /// Looks at the copy itself, without the project: what is left out, and what no
    /// overlayfs can have made.
    fn structure(&mut self) -> io::Result<()> {
        let mut links: HashMap<(u64, u64), (u64, PathBuf)> = HashMap::new();
        let mut out: BTreeSet<PathBuf> = BTreeSet::new();
        let mut bad: Vec<(PathBuf, String)> = Vec::new();
        let mut unread: Vec<(PathBuf, String)> = Vec::new();
        let mut left_out: BTreeMap<PathBuf, u64> = BTreeMap::new();
        tree::walk(
            self.trees.upper,
            |e| {
                let directory = e.kind() == FileType::Directory;
                let parent = e.path.parent().unwrap_or(Path::new(""));
                // The number of links has to be right also for these.
                let inside = out.contains(parent);
                if inside || self.leaves_out(e.path) {
                    if directory {
                        out.insert(e.path.into());
                    }
                    if !inside {
                        left_out.insert(e.path.into(), 0);
                    }
                    if !directory {
                        let top = e.path.ancestors().find(|a| left_out.contains_key(*a));
                        if let Some(n) = top.and_then(|t| left_out.get_mut(t)) {
                            *n = n.saturating_add(1);
                        }
                    }
                } else if let Some(why) = unusual(e) {
                    bad.push((e.path.into(), why));
                }
                if e.kind() == FileType::RegularFile && e.stat.st_nlink > 1 {
                    #[allow(clippy::unnecessary_cast)] // differs per architecture
                    let first = (e.stat.st_nlink as u64, e.path.to_owned());
                    let known = links.entry((e.stat.st_dev, e.stat.st_ino)).or_insert(first);
                    known.0 = known.0.saturating_sub(1);
                }
                Ok(true)
            },
            |path, e| {
                unread.push((path.to_owned(), format!("cannot be read: {e}")));
                Ok(())
            },
        )?;
        unread.retain(|(path, _)| !path.ancestors().any(|a| out.contains(a)));
        bad.append(&mut unread);
        // CMT-03. No mount of the sandbox lets the agent make one.
        for (left, path) in links.into_values().filter(|(left, _)| *left > 0) {
            bad.push((path, format!("has {left} more names outside of the copy")));
        }
        for (path, why) in bad {
            self.problem(&path, why);
        }
        self.set.left_out = left_out;
        Ok(())
    }

    fn leaves_out(&self, path: &Path) -> bool {
        let wanted = |p: &PathBuf| p.starts_with(path) || path.starts_with(p);
        if !self.choice.only.is_empty() && self.choice.only.iter().any(wanted) {
            return false;
        }
        if self.choice.without_git && path == Path::new(".git") {
            return true;
        }
        let name = path.file_name().unwrap_or_default();
        let named = |n: &str| name.as_bytes() == n.as_bytes();
        let both = [self.trees.upper, self.trees.lower];
        let is_directory = || {
            let there = |top| status(top, path).is_some_and(|s| s.kind == FileType::Directory);
            both.into_iter().any(there)
        };
        let marked = || {
            let marker = |top, m: &&str| {
                status(top, &path.join(m)).is_some_and(|s| s.kind == FileType::RegularFile)
            };
            both.into_iter()
                .any(|top| MARKERS.iter().any(|m| marker(top, m)))
        };
        (BUILDS.into_iter().any(named) || self.choice.skip.iter().any(|s| named(s)))
            && is_directory()
            || marked()
    }

    fn changes(&mut self) -> io::Result<()> {
        let trees = self.trees;
        let left_out: BTreeSet<PathBuf> = self.set.left_out.keys().cloned().collect();
        let this = RefCell::new(self);
        diff::changes(&trees, &|path| !left_out.contains(path), |c| {
            let mut b = this.borrow_mut();
            if let Err((path, why)) = b.change(&c) {
                b.problem(&path, why);
            }
        })?;
        let b = this.into_inner();
        let n = b.set.items.len();
        let max = b.limits.files;
        if u32::try_from(n).unwrap_or(u32::MAX) > max {
            // Everything is in here, or nothing that is said about it would be right.
            let why = format!(
                "the changes are {n} files and directories, and commit.max_files allows {max}. \
                 Most are in {}",
                b.most()
            );
            b.problems = vec![Problem {
                path: PathBuf::new(),
                why,
            }];
            b.more = 0;
        } else if b.set.bytes > b.limits.bytes {
            let why = format!(
                "the changed files have {} bytes, and commit.max_bytes allows {}",
                b.set.bytes, b.limits.bytes
            );
            b.problem(Path::new(""), why);
        }
        Ok(())
    }

    /// The directory at the top that most changes are in.
    fn most(&self) -> String {
        let mut all: BTreeMap<&OsStr, usize> = BTreeMap::new();
        for i in &self.set.items {
            let top = i.path.iter().next().unwrap_or_default();
            let n = all.entry(top).or_default();
            *n = n.saturating_add(1);
        }
        let most = all.into_iter().max_by_key(|(_, n)| *n);
        let name = most.map(|(name, _)| name.as_bytes()).unwrap_or_default();
        thrianta_common::escape::escape(name, 200)
    }

    fn change(&mut self, c: &Change) -> Result<(), (PathBuf, String)> {
        let path = Path::new(OsStr::from_bytes(
            c.path.strip_suffix(b"/").unwrap_or(&c.path),
        ));
        let fail = |why: String| (path.to_owned(), why);
        let only = &self.choice.only;
        // The directories above what was chosen are needed for it.
        let above = c.now.is_some_and(|n| n.kind == FileType::Directory)
            && only.iter().any(|o| o.starts_with(path));
        let was = c.before.map(|b| b.kind);
        let is_directory = c.now.is_some_and(|n| n.kind == FileType::Directory);
        let went = was == Some(FileType::Directory) && !is_directory;
        if !only.is_empty() && !above && !only.iter().any(|o| path.starts_with(o)) {
            // Something in a directory that went as a whole.
            if went && only.iter().any(|o| o.starts_with(path)) {
                self.below(path)
                    .map_err(|e| fail(format!("cannot be read in the project: {e}")))?;
            }
            return Ok(());
        }
        if c.what == What::Other {
            let note = String::from_utf8_lossy(&c.note).into_owned();
            return Err(fail(format!(
                "is no file, directory or link, or cannot be read: {note}"
            )));
        }
        if c.path.len() > request::MAX_PATH {
            return Err(fail("has a path that is too long".into()));
        }
        let ours = |p: Component<'_>| {
            let name = p.as_os_str().as_bytes();
            name.starts_with(TEMPORARY.as_bytes())
        };
        if path.components().any(ours) {
            return Err(fail(format!(
                "has a name that Thrianta uses itself: {TEMPORARY}*"
            )));
        }
        if went {
            if c.now.is_none() && self.leaves_out(path) {
                // The agent removed a directory that is not applied anyway.
                self.set.left_out.entry(path.into()).or_default();
                return Ok(());
            }
            self.below(path)
                .map_err(|e| fail(format!("cannot be read in the project: {e}")))?;
        }
        let Some(now) = c.now else {
            self.add(path, To::Gone, c.before, false, false);
            return Ok(());
        };
        let mut copied = false;
        let to = match now.kind {
            FileType::Directory => {
                if c.before.is_none() {
                    let dir = sys::open_dir_beneath(self.trees.upper, path);
                    let marked = dir.map_err(io::Error::from).and_then(is_copied);
                    copied = marked.map_err(|e| fail(format!("cannot be read: {e}")))?;
                }
                To::Directory {
                    mode: now.mode & 0o777 & !self.umask,
                }
            }
            FileType::Symlink => {
                let target = c.note.strip_prefix(b"-> ").unwrap_or(&c.note).to_vec();
                inside(path, &target).map_err(|why| fail(why.into()))?;
                To::Link { target }
            }
            FileType::RegularFile => {
                self.set.bytes = self.set.bytes.saturating_add(now.size);
                // The rest is refused anyway, and one file can say that it has 8 EB.
                let too_much = self.set.bytes > self.limits.bytes
                    || self.set.items.len() > self.limits.files.try_into().unwrap_or(usize::MAX);
                let hash = if too_much {
                    [0; 32]
                } else {
                    let mut read = || -> io::Result<Hash> {
                        let mut file = open(self.trees.upper, path)?;
                        copied = is_copied(&file)?;
                        copy(&mut file, now.size, &mut io::sink())
                    };
                    read().map_err(|e| fail(format!("cannot be read: {e}")))?
                };
                // A mode that the agent did not touch is the user's.
                let old = c.before.filter(|b| b.kind == FileType::RegularFile);
                let mode = now.mode & 0o777;
                let mode = match old {
                    Some(b) if b.mode & 0o777 == mode => mode,
                    _ => mode & !self.umask,
                };
                // Only a bit that is not taken over.
                if c.what == What::Mode && old.is_some_and(|b| b.mode & 0o777 == mode) {
                    return Ok(());
                }
                To::File {
                    mode,
                    size: now.size,
                    hash,
                }
            }
            _ => return Err(fail("is no file, directory or link".into())),
        };
        let stripped = now.kind == FileType::RegularFile && now.mode & 0o7000 != 0;
        self.add(path, to, c.before, copied, stripped);
        Ok(())
    }

    fn add(&mut self, path: &Path, to: To, before: Option<Is>, copied: bool, stripped: bool) {
        self.set.items.push(Item {
            path: path.into(),
            to,
            before,
            copied,
            stripped,
        });
    }

    /// Everything in a directory of the project that goes, or what was chosen of it.
    fn below(&mut self, path: &Path) -> io::Result<()> {
        let top = sys::open_dir_beneath(self.trees.lower, path)?;
        tree::walk(
            &top,
            |e| {
                let path = path.join(e.path);
                let only = &self.choice.only;
                if only.is_empty() || only.iter().any(|o| path.starts_with(o)) {
                    self.add(&path, To::Gone, Some(Is::of(&e.stat)), false, false);
                }
                Ok(true)
            },
            |_, e| Err(e),
        )
    }
}

/// What overlayfs never leaves behind for an agent that only sees its mount.
fn unusual(e: &Entry<'_>) -> Option<String> {
    if !matches!(e.kind(), FileType::RegularFile | FileType::Directory) {
        // Links can have no such attributes. Everything else is refused later, by name.
        return None;
    }
    let names = tree::attributes(e).map_err(|why| format!("cannot be read: {why}"));
    let names = match names {
        Ok(names) => names,
        Err(why) => return Some(why),
    };
    let opaque = b"user.overlay.opaque";
    // The kernel would take another value as something that this does not know.
    if names.iter().any(|n| n == opaque) {
        match tree::has_attribute(e, opaque, b"y") {
            Ok(true) => {}
            Ok(false) => {
                return Some("has an attribute of overlayfs that is not understood: opaque".into());
            }
            Err(why) => return Some(format!("cannot be read: {why}")),
        }
    }
    let known = [
        &b"opaque"[..],
        b"origin",
        b"impure",
        b"nlink",
        b"upper",
        b"uuid",
        b"protattr",
    ];
    let strange = names.iter().find_map(|n| {
        let own = n.strip_prefix(b"user.overlay.")?;
        // How overlayfs keeps attributes of an overlay that the agent mounted itself.
        (!own.starts_with(b"overlay.") && !known.contains(&own)).then_some(own)
    })?;
    let name = thrianta_common::escape::escape(strange, 50);
    Some(format!(
        "has an attribute of overlayfs that is not understood: {name}"
    ))
}

/// CMT-05, and stricter: `..` only at the start. In `a/../../x`, `a` can be a link itself,
/// and then the path leads somewhere else than its text says.
fn inside(link: &Path, target: &[u8]) -> Result<(), &'static str> {
    let target = Path::new(OsStr::from_bytes(target));
    let mut up: usize = 0;
    let mut names = false;
    for c in target.components() {
        match c {
            Component::RootDir | Component::Prefix(_) => {
                return Err("is a link to an absolute path");
            }
            Component::ParentDir if names => {
                return Err("is a link with a `..` in the middle");
            }
            Component::ParentDir => up = up.saturating_add(1),
            Component::CurDir => {}
            Component::Normal(_) => names = true,
        }
    }
    let depth = link.components().count().saturating_sub(1);
    if up > depth {
        return Err("is a link that leaves the project");
    }
    Ok(())
}

/// `None` if there is nothing, or nothing that can be reached without a link.
pub(crate) fn status(top: &OwnedFd, path: &Path) -> Option<Is> {
    let (dir, name) = parent(top, path).ok()?;
    let s = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    Some(Is::of(&s))
}

/// The directory of a path, and its last name (SEC-05).
pub(crate) fn parent<'a>(top: &OwnedFd, path: &'a Path) -> Result<(OwnedFd, &'a OsStr), Errno> {
    let name = path.file_name().ok_or(Errno::INVAL)?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = sys::open_dir_beneath(top, dir.unwrap_or(Path::new(".")))?;
    Ok((dir, name))
}

pub(crate) fn open(top: &OwnedFd, path: &Path) -> io::Result<std::fs::File> {
    let (dir, name) = parent(top, path)?;
    tree::open_file(&dir, name)
}

/// Copies exactly `size` bytes, and returns their hash. More or fewer are an error: someone
/// is writing.
pub(crate) fn copy(
    from: &mut std::fs::File,
    size: u64,
    to: &mut dyn io::Write,
) -> io::Result<Hash> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut left = size;
    loop {
        let n = from.read(&mut buf)?;
        let some = buf.get(..n).unwrap_or_default();
        let len = u64::try_from(n).unwrap_or(u64::MAX);
        if n == 0 && left == 0 {
            return Ok(hash.finalize().into());
        }
        if n == 0 || len > left {
            return Err(io::Error::other("it was changed while it was read"));
        }
        left = left.saturating_sub(len);
        hash.update(some);
        to.write_all(some)?;
    }
}

fn is_copied(file: impl AsFd) -> io::Result<bool> {
    match fs::fgetxattr(file, c"user.overlay.origin", &mut [0u8; 0][..]) {
        Ok(_) | Err(Errno::RANGE) => Ok(true),
        Err(Errno::NODATA | Errno::NOTSUP) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// CMT-11. Everything that is applied, and nothing about when or from where.
fn hash(items: &[Item]) -> Hash {
    let mut h = Sha256::new();
    let mut add = |kind: u8, path: &Path, mode: u32, content: &[u8]| {
        h.update([kind]);
        for part in [tree::bytes(path), content] {
            h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(part);
        }
        h.update(mode.to_be_bytes());
    };
    for i in items {
        match &i.to {
            To::File { mode, hash, .. } => add(b'f', &i.path, *mode, hash),
            To::Directory { mode } => add(b'd', &i.path, *mode, b""),
            To::Link { target } => add(b'l', &i.path, 0, target),
            To::Gone => add(b'-', &i.path, 0, b""),
        }
    }
    h.finalize().into()
}
