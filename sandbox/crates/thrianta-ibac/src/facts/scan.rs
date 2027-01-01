//! IBAC-01, IBAC-20: reads a project, as the user, in the launcher. Everything has a
//! limit, and no symlink is followed.

// Reading files and the clock is what this is for. What it returns is an input of the
// deterministic layer.
#![allow(clippy::disallowed_methods)]

use super::{Below, Content, Kind, Tree, join, reads, walks};
use rustix::{
    fs::{self, AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags},
    io::Errno,
};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read as _},
    os::fd::OwnedFd,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub entries: usize,
    pub file_bytes: u64,
    pub total_bytes: u64,
    pub time: Duration,
    /// A rule of a grant cannot be deeper either (BPF-18), so nothing is lost.
    pub depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 20_000,
            file_bytes: 1 << 20,
            total_bytes: 16 << 20,
            time: Duration::from_secs(2),
            depth: thrianta_common::grant::MAX_RULE_DEPTH,
        }
    }
}

/// SEC-05: as `thrianta-sys` opens what a sandbox or a grant can influence.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

fn open(top: &OwnedFd, path: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
    let path = if path.is_empty() { "." } else { path };
    fs::openat2(top, path, flags | OFlags::CLOEXEC, Mode::empty(), RESOLVE)
}

fn kind(file_type: FileType) -> Kind {
    match file_type {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Directory,
        FileType::Symlink => Kind::Symlink,
        _ => Kind::Other,
    }
}

/// `named` are paths that the intent mentions. They are looked up one by one, so
/// they are known in a project of any size.
pub fn scan(project: &Path, named: &[Below], limits: Limits) -> io::Result<Tree> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let top = fs::openat(CWD, project, flags, Mode::empty())?;
    let mut scan = Scan {
        top,
        limits,
        until: Instant::now().checked_add(limits.time),
        bytes_left: limits.total_bytes,
        tree: Tree::default(),
    };
    for path in named {
        let kind = scan.look_up(path);
        scan.tree.named.insert(path.clone(), kind);
    }
    scan.walk();
    if scan.tree.entries.get(".git") == Some(&Kind::Directory) {
        scan.read(".git/config");
    }
    Ok(scan.tree)
}

struct Scan {
    top: OwnedFd,
    limits: Limits,
    until: Option<Instant>,
    bytes_left: u64,
    tree: Tree,
}

impl Scan {
    fn late(&self) -> bool {
        self.until.is_none_or(|until| Instant::now() >= until)
    }

    fn look_up(&self, path: &str) -> Option<Kind> {
        // O_PATH opens nothing: a pipe does not block, a device is not started.
        let file = open(&self.top, path, OFlags::PATH | OFlags::NOFOLLOW).ok()?;
        let stat = fs::fstat(&file).ok()?;
        Some(kind(FileType::from_raw_mode(stat.st_mode)))
    }

    /// Level by level, so that a limit leaves out what is deepest.
    fn walk(&mut self) {
        let mut todo = VecDeque::from([(String::new(), 0usize)]);
        while let Some((dir, depth)) = todo.pop_front() {
            if self.late() {
                self.tree.cut = true;
                return;
            }
            let Ok(names) = self.names(&dir) else {
                self.tree.unread.insert(dir);
                continue;
            };
            let Some(names) = names else {
                self.tree.cut = true;
                return;
            };
            let mut inside = Vec::new();
            for (name, kind) in names {
                let path = join(&dir, &name);
                if kind == Kind::File && reads(&path) {
                    self.read(&path);
                }
                if kind == Kind::Directory && walks(&name) && depth < self.limits.depth {
                    inside.push((path.clone(), depth.saturating_add(1)));
                }
                self.tree.entries.insert(path, kind);
            }
            todo.extend(inside);
        }
    }

    /// `None` if there are more than may be looked at. Names that no rule of a grant
    /// can have are left out.
    fn names(&self, dir: &str) -> Result<Option<Vec<(String, Kind)>>, Errno> {
        let fd = open(&self.top, dir, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let left = self.limits.entries.saturating_sub(self.tree.entries.len());
        let mut names = Vec::new();
        for (count, entry) in Dir::read_from(&fd)?.enumerate() {
            // "." and ".." count as well.
            if count > left.saturating_add(1) || count % 1024 == 1023 && self.late() {
                return Ok(None);
            }
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." || name.chars().any(char::is_control) {
                continue;
            }
            let kind = match entry.file_type() {
                FileType::Unknown => fs::statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_or(Kind::Other, |s| kind(FileType::from_raw_mode(s.st_mode))),
                known => kind(known),
            };
            names.push((name.to_owned(), kind));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(names))
    }

    fn read(&mut self, path: &str) {
        let content = self.content(path).unwrap_or(Content::Unknown);
        self.tree.files.insert(path.to_owned(), content);
    }

    fn content(&mut self, path: &str) -> io::Result<Content> {
        if self.late() {
            return Ok(Content::Unknown);
        }
        // A pipe put in its place must not block.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = open(&self.top, path, flags)?;
        if FileType::from_raw_mode(fs::fstat(&file)?.st_mode) != FileType::RegularFile {
            return Ok(Content::Unknown);
        }
        let most = self.limits.file_bytes.min(self.bytes_left);
        let mut raw = Vec::new();
        // Not what the size claims, but what comes.
        let mut file = File::from(file).take(most.saturating_add(1));
        let n = u64::try_from(file.read_to_end(&mut raw)?).unwrap_or(u64::MAX);
        self.bytes_left = self.bytes_left.saturating_sub(n);
        Ok(if n > most {
            Content::Unknown
        } else {
            Content::Read(raw)
        })
    }
}
