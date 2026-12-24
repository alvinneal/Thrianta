//! LCH-12: what an agent changed in its copy of the project. Only reads.
//!
//! `upper` is the agent's: names, types, sizes and depth can be anything, and
//! it may still be running. So everything is opened relative to a descriptor
//! and never through a symlink (SEC-05).

use crate::{
    state::{Kept, is_opaque},
    tree::{self, Entry},
};
use rustix::fs::{self, AtFlags, FileType, Stat};
use std::{
    collections::HashSet,
    io::{self, Read as _},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use thrianta_common::sensitive;
use thrianta_sys as sys;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Added,
    Changed,
    Deleted,
    /// Only the permissions.
    Mode,
    /// Cannot be read, or is no file, directory or symlink.
    Other,
}

/// Bytes of the agent's: escape them before printing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub what: What,
    /// Below the project. Ends in `/` for a directory.
    pub path: Vec<u8>,
    pub note: Vec<u8>,
}

impl Change {
    /// CMT-06: whether this can make the user's machine run something, and why.
    pub fn sensitive<'a>(&self, extra: &'a [String]) -> Option<&'a str> {
        sensitive::kind(&self.path, self.path.ends_with(b"/"), extra)
    }
}

/// Reports every change, parents before what is in them.
///
/// What fails at one file is reported there. It must not end the list, or an
/// agent could hide the rest of its changes behind it.
pub fn changes(kept: &Kept, report: impl FnMut(Change)) -> io::Result<()> {
    let report = std::cell::RefCell::new(report);
    let failed = |path: &Path, e: &dyn std::fmt::Display| {
        (report.borrow_mut())(Change {
            what: What::Other,
            path: tree::bytes(path).to_vec(),
            note: e.to_string().into_bytes(),
        });
    };
    // Directories of `upper` that hide the one below instead of adding to it.
    let mut covering: HashSet<PathBuf> = HashSet::new();
    let mut last: Option<(PathBuf, Option<OwnedFd>)> = None;
    tree::walk(
        &kept.upper,
        |e| {
            let parent = e.path.parent().unwrap_or(Path::new(""));
            if last.as_ref().is_none_or(|(p, _)| p != parent) {
                last = Some((parent.into(), directory(&kept.lower, parent)));
            }
            let below = last.as_ref().and_then(|(_, dir)| dir.as_ref());
            let before = below.and_then(|d| status(d, e.name));
            if e.kind() != FileType::Directory {
                match compare(e, before.as_ref(), below) {
                    Ok(Some(c)) => (report.borrow_mut())(c),
                    Ok(None) => {}
                    Err(why) => failed(e.path, &why),
                }
                return Ok(false);
            }
            let was_directory = before.as_ref().is_some_and(is_directory);
            if !was_directory {
                let what = if before.is_some() {
                    What::Changed
                } else {
                    What::Added
                };
                (report.borrow_mut())(change(what, e, b""));
            }
            let covers = directory(&kept.upper, e.path)
                .is_some_and(|dir| matches!(is_opaque(&dir), Ok(true)));
            if covers || covering.contains(parent) {
                covering.insert(e.path.into());
                if was_directory && let Err(why) = missing(kept, e.path, &report) {
                    failed(e.path, &why);
                }
            }
            Ok(true)
        },
        |path, e| {
            failed(path, &e);
            Ok(())
        },
    )
}

fn is_directory(s: &Stat) -> bool {
    FileType::from_raw_mode(s.st_mode) == FileType::Directory
}

fn change(what: What, e: &Entry<'_>, note: &[u8]) -> Change {
    let mut path = tree::bytes(e.path).to_vec();
    if e.kind() == FileType::Directory {
        path.push(b'/');
    }
    Change {
        what,
        path,
        note: note.to_vec(),
    }
}

/// `None` if there is none, or none that can be read.
fn directory(top: &OwnedFd, path: &Path) -> Option<OwnedFd> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    sys::open_dir_beneath(top, path).ok()
}

fn status(dir: &OwnedFd, name: &std::ffi::OsStr) -> Option<Stat> {
    fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).ok()
}

/// What the directory below has and the one that covers it does not.
fn missing(
    kept: &Kept,
    path: &Path,
    report: &std::cell::RefCell<impl FnMut(Change)>,
) -> io::Result<()> {
    let (Some(old), Some(new)) = (directory(&kept.lower, path), directory(&kept.upper, path))
    else {
        return Ok(());
    };
    for name in tree::names(&old)? {
        if let Some(s) = status(&old, &name)
            && status(&new, &name).is_none()
        {
            let mut path = tree::bytes(&path.join(&name)).to_vec();
            if is_directory(&s) {
                path.push(b'/');
            }
            (report.borrow_mut())(Change {
                what: What::Deleted,
                path,
                note: Vec::new(),
            });
        }
    }
    Ok(())
}

fn compare(
    e: &Entry<'_>,
    before: Option<&Stat>,
    below: Option<&OwnedFd>,
) -> io::Result<Option<Change>> {
    let was = before.map(|s| FileType::from_raw_mode(s.st_mode));
    let what = if was.is_some() {
        What::Changed
    } else {
        What::Added
    };
    Ok(match e.kind() {
        // How overlayfs records that a file is gone.
        FileType::CharacterDevice if e.stat.st_rdev == 0 => {
            let mut c = change(What::Deleted, e, b"");
            if was == Some(FileType::Directory) {
                c.path.push(b'/');
            }
            was.is_some().then_some(c)
        }
        FileType::Symlink => {
            let target = e.link_target()?;
            let target = tree::bytes(Path::new(&target));
            let same = was == Some(FileType::Symlink)
                && below
                    .map(|d| fs::readlinkat(d, e.name, Vec::new()))
                    .transpose()?
                    .is_some_and(|t| t.as_bytes() == target);
            let note = [b"-> ", target].concat();
            (!same).then(|| change(what, e, &note))
        }
        FileType::RegularFile => {
            let same = match (before, below) {
                (Some(old), Some(dir)) if was == Some(FileType::RegularFile) => {
                    old.st_size == e.stat.st_size && same_content(e, dir)?
                }
                _ => false,
            };
            let mode = |s: &Stat| s.st_mode & 0o7777;
            let note = if e.stat.st_mode & 0o6000 == 0 {
                String::new()
            } else {
                format!("mode {:o}", mode(&e.stat))
            };
            if !same {
                Some(change(what, e, note.as_bytes()))
            } else if before.is_some_and(|old| mode(old) != mode(&e.stat)) {
                let note = format!("mode {:o}", mode(&e.stat));
                Some(change(What::Mode, e, note.as_bytes()))
            } else {
                None
            }
        }
        kind => Some(change(What::Other, e, format!("{kind:?}").as_bytes())),
    })
}

/// Of files with the same size, so it reads no more than the project has.
fn same_content(e: &Entry<'_>, below: &OwnedFd) -> io::Result<bool> {
    let (mut new, mut old) = match (e.open(), tree::open_file(below, e.name)) {
        (Ok(a), Ok(b)) => (a, b),
        // Cannot be compared, so it counts as changed.
        _ => return Ok(false),
    };
    let limit = u64::try_from(e.stat.st_size).unwrap_or(0);
    let (mut a, mut b) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    let mut done: u64 = 0;
    while done < limit {
        let n = new.read(&mut a)?;
        let (Some(a), Some(b)) = (a.get(..n), b.get_mut(..n)) else {
            return Ok(false);
        };
        // Shorter by now: someone is writing.
        if n == 0 || old.read_exact(b).is_err() || a != b {
            return Ok(false);
        }
        done = done.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(true)
}
