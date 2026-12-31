//! CMT-08: whether the project is still what the agent started from.

use crate::{
    diff::{Is, Trees},
    set::{Item, Problem, Set, To, copy, open, parent},
    tree,
};
use rustix::{
    fs::{self, AtFlags, FileType, Stat},
    io::Errno,
};
use std::{
    collections::{BTreeSet, HashSet},
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use thrianta_sys as sys;

/// The very file that was compared. Moving it changes neither of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    file: (u64, u64),
    is: Is,
    modified: (i64, i64),
}

impl Mark {
    pub fn of(s: &Stat) -> Self {
        // The types of these fields differ per architecture.
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
        Self {
            file: (s.st_dev as u64, s.st_ino as u64),
            is: Is::of(s),
            modified: (s.st_mtime as i64, s.st_mtime_nsec as i64),
        }
    }

    /// To be written down, and compared after a restart of the machine. The number of the
    /// file system is not in it, as it can be another one then.
    #[must_use]
    pub fn note(&self) -> Note {
        let (seconds, nanoseconds) = self.modified;
        Note(
            self.file.1,
            self.is.mode,
            self.is.size,
            seconds,
            nanoseconds,
        )
    }
}

/// [`Mark::note`]. Files only: directories change with what is in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Note(u64, u32, u64, i64, i64);

/// Those of all files that were compared, and that the commit may remove.
pub fn notes(now: &[Now]) -> impl Iterator<Item = Note> + '_ {
    now.iter().filter_map(|n| match n {
        Now::Same(Some(mark)) if mark.is.kind != FileType::Directory => Some(mark.note()),
        _ => None,
    })
}

/// What is in one place of the project now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now {
    /// Already what the change wants, for example after a commit that was interrupted.
    Done,
    /// As it was when the sandbox started. `None`: nothing is there.
    Same(Option<Mark>),
}

/// When the project was last known to be what the agent sees.
#[derive(Debug, Clone, Copy)]
pub enum Since {
    /// There is a copy of it to compare with.
    Copy,
    /// There is none, so only the time of the start is known: seconds and nanoseconds.
    Start(i64, i64),
}

/// Compares every place that the changes are about. The answer has one entry for each
/// change, or all conflicts. `moved` is what [`crate::moves::moved`] found, and empty with a
/// copy.
pub fn compare(
    project: &OwnedFd,
    trees: Trees<'_>,
    since: Since,
    moved: &BTreeSet<PathBuf>,
    set: &Set,
) -> Result<Vec<Now>, Vec<Problem>> {
    let known: HashSet<&Path> = set.items.iter().map(|i| i.path.as_path()).collect();
    // With a copy, what the agent started from is still there.
    let lost = |i: &Item| {
        let live = matches!(since, Since::Start(..));
        live && i.copied && i.before.is_none() && !moved.contains(&i.path)
    };
    let mut all = Vec::with_capacity(set.items.len());
    let mut conflicts = Vec::new();
    for item in &set.items {
        let found = place(project, trees, since, &known, item);
        let absent = matches!(found, Ok(Ok(Now::Same(None))));
        match found {
            _ if absent && lost(item) => {
                conflicts.push((item, LOST.to_owned()));
            }
            Ok(Ok(now)) => all.push(now),
            Ok(Err(why)) => conflicts.push((item, why.to_owned())),
            Err(e) => conflicts.push((item, format!("cannot be read in the project: {e}"))),
        }
    }
    if conflicts.is_empty() {
        return Ok(all);
    }
    let problem = |(i, why): (&Item, String)| Problem {
        path: i.path.clone(),
        why,
    };
    Err(conflicts.into_iter().map(problem).collect())
}

const CHANGED: &str = "was changed in the project since the sandbox started";
const REMOVED: &str = "was removed from the project since the sandbox started";
const LOST: &str = "was changed or moved by the agent, and its original may have been removed from the \
                    project since the sandbox started";
const NEW: &str = "is new in the project since the sandbox started";

type Answer = Result<Now, &'static str>;

fn place(
    project: &OwnedFd,
    trees: Trees<'_>,
    since: Since,
    known: &HashSet<&Path>,
    item: &Item,
) -> io::Result<Answer> {
    let path = &item.path;
    let (dir, name) = match parent(project, path) {
        Ok(both) => both,
        // Its directory is one of the changes, or was removed.
        Err(Errno::NOENT) => {
            return Ok(match (&item.to, item.before) {
                (To::Gone, _) => Ok(Now::Done),
                (_, Some(_)) => Err(REMOVED),
                _ if path.parent().is_some_and(|p| known.contains(p)) => Ok(Now::Same(None)),
                _ => Err("is in a directory that was removed from the project"),
            });
        }
        // A file or a link stands there. Either the agent made a directory of it, or this commit
        // was killed after it had put it in the place of a directory.
        Err(Errno::NOTDIR | Errno::LOOP) if path.parent().is_some_and(|p| known.contains(p)) => {
            return Ok(match (&item.to, item.before) {
                (To::Gone, _) => Ok(Now::Done),
                (_, None) => Ok(Now::Same(None)),
                _ => Err(CHANGED),
            });
        }
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Ok(Err(
                "is in a directory that is something else in the project now",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let stat = match fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(Errno::NOENT) => {
            return Ok(match item.to {
                To::Gone => Ok(Now::Done),
                _ if item.before.is_none() => Ok(Now::Same(None)),
                _ => Err(REMOVED),
            });
        }
        Err(e) => return Err(e.into()),
    };
    let is = Is::of(&stat);
    if wanted(&dir, name, is, &item.to)? {
        return Ok(Ok(Now::Done));
    }
    let Some(before) = item.before else {
        return Ok(Err(NEW));
    };
    let same_kind = is.kind == before.kind;
    let same = match since {
        _ if !same_kind => false,
        Since::Copy => match is.kind {
            FileType::Directory => true,
            FileType::Symlink => {
                let (old, old_name) = parent(trees.lower, path)?;
                fs::readlinkat(&dir, name, Vec::new())?
                    == fs::readlinkat(&old, old_name, Vec::new())?
            }
            FileType::RegularFile => {
                is.mode & 0o777 == before.mode & 0o777
                    && is.size == before.size
                    && same_content(&dir, name, trees.lower, path)?
            }
            _ => true,
        },
        // A directory changes with each file in it, and those are looked at themselves.
        Since::Start(..) if is.kind == FileType::Directory => true,
        Since::Start(seconds, nanoseconds) => {
            #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
            let changed = (stat.st_ctime as i64, stat.st_ctime_nsec as i64);
            changed < (seconds, nanoseconds)
        }
    };
    if !same {
        return Ok(Err(CHANGED));
    }
    // What the user put into a directory that is to go must not go with it.
    if is.kind == FileType::Directory && !item.is_directory() {
        let inside = sys::open_dir_beneath(&dir, Path::new(name))?;
        for name in tree::names(&inside)? {
            if !known.contains(path.join(name).as_path()) {
                return Ok(Err("has something new in the project"));
            }
        }
    }
    // Read before the content was compared, so a change in between is found later.
    Ok(Ok(Now::Same(Some(Mark::of(&stat)))))
}

/// Whether the change is made already.
pub(crate) fn wanted(dir: &OwnedFd, name: &std::ffi::OsStr, is: Is, to: &To) -> io::Result<bool> {
    Ok(match to {
        // Its mode is not worth a conflict.
        To::Directory { .. } => is.kind == FileType::Directory,
        To::Link { target } => {
            is.kind == FileType::Symlink
                && fs::readlinkat(dir, name, Vec::new())?.as_bytes() == target.as_slice()
        }
        To::File { mode, size, hash } => {
            is.kind == FileType::RegularFile
                && is.mode & 0o777 == *mode
                && is.size == *size
                && copy(&mut tree::open_file(dir, name)?, *size, &mut io::sink())? == *hash
        }
        To::Gone => false,
    })
}

fn same_content(
    dir: &OwnedFd,
    name: &std::ffi::OsStr,
    lower: &OwnedFd,
    path: &Path,
) -> io::Result<bool> {
    let mut now = tree::open_file(dir, name)?;
    let mut old = open(lower, path)?;
    let size = |f: &std::fs::File| Ok::<_, io::Error>(f.metadata()?.len());
    let (a, b) = (size(&now)?, size(&old)?);
    Ok(a == b && copy(&mut now, a, &mut io::sink())? == copy(&mut old, b, &mut io::sink())?)
}
