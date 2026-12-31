//! CMT-08, for a project that the agent looked at directly: a changed file that the project
//! has no file for. Either the user removed that file meanwhile, or the agent has moved it
//! there. overlayfs writes the same mark for both. It could say in it which file it was, but
//! does so only for a mount that root made.
//!
//! What does tell them apart: a directory in which nothing was added or removed since the
//! start has the names that it had then. So a file that is not in it never was.

use crate::{
    diff::Trees,
    set::{Item, Set, To, status},
    tree,
};
use rustix::{
    fs::{self, FileType, Stat},
    io::Errno,
};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashSet},
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use thrianta_sys as sys;

const MARK: &[u8] = b"user.overlay.origin";

/// Size, and time of the last change in seconds and nanoseconds.
type Look = (u64, i64, i64);

#[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)] // differs per architecture
fn look(s: &Stat) -> Look {
    let size = u64::try_from(s.st_size).unwrap_or(u64::MAX);
    (size, s.st_mtime as i64, s.st_mtime_nsec as i64)
}

/// The files that the agent has moved to where they are now, as far as that is certain.
/// `known` is what an earlier call found: it stays true, but a commit of a part changes the
/// directories that tell it. This looks at all changes, also at those that `set` has not.
pub fn moved(
    project: &OwnedFd,
    trees: Trees<'_>,
    start: (i64, i64),
    set: &Set,
    known: &BTreeSet<PathBuf>,
) -> io::Result<BTreeSet<PathBuf>> {
    let mut originals: Option<HashSet<Look>> = None;
    let mut found = BTreeSet::new();
    let failed = RefCell::new(None);
    tree::walk(
        trees.upper,
        |e| {
            // overlayfs does not move a directory that the project has. It lets the program
            // copy it instead.
            if e.kind() == FileType::Directory {
                return Ok(!set.left_out.contains_key(e.path));
            }
            if e.kind() != FileType::RegularFile || status(trees.lower, e.path).is_some() {
                return Ok(true);
            }
            if !tree::attributes(e)?.iter().any(|a| a == MARK) {
                return Ok(true);
            }
            // Moved as it was, and the project still has the original.
            let originals = originals.get_or_insert_with(|| all_originals(trees, set));
            if known.contains(e.path)
                || originals.contains(&look(&e.stat))
                || never_was(project, e.path, start)?
            {
                found.insert(e.path.to_owned());
            }
            Ok(true)
        },
        |_, e| {
            failed.borrow_mut().get_or_insert(e);
            Ok(())
        },
    )?;
    match failed.into_inner() {
        Some(e) => Err(e),
        None => Ok(found),
    }
}

/// What the project has in places where the agent removed it or put something else.
fn all_originals(trees: Trees<'_>, set: &Set) -> HashSet<Look> {
    let away = |i: &&Item| {
        let was_file = i.before.is_some_and(|b| b.kind == FileType::RegularFile);
        was_file && !(matches!(i.to, To::File { .. }) && i.copied)
    };
    let paths = set.items.iter().filter(away).map(|i| i.path.as_path());
    paths
        .filter_map(|path| {
            let (dir, name) = crate::set::parent(trees.lower, path).ok()?;
            let stat = fs::statat(&dir, name, fs::AtFlags::SYMLINK_NOFOLLOW).ok()?;
            Some(look(&stat))
        })
        .collect()
}

/// Whether nothing can have been in this place at the start. The time that this goes by is
/// the one that programs cannot set.
fn never_was(project: &OwnedFd, path: &Path, start: (i64, i64)) -> io::Result<bool> {
    for dir in path.ancestors().skip(1) {
        let stat = if dir.as_os_str().is_empty() {
            fs::fstat(project)
        } else {
            sys::open_dir_beneath(project, dir).and_then(fs::fstat)
        };
        match stat {
            #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
            Ok(s) => return Ok((s.st_ctime as i64, s.st_ctime_nsec as i64) < start),
            // Then the one above tells whether it was there.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}
