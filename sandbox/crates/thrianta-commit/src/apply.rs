//! CMT-09: puts the changes into the project: all of them, or none.
//!
//! Everything new is first written into a directory of its own in the project,
//! and compared with what was checked. From there, each file goes to its place
//! in one step that puts the old one here instead. So the old one can be looked
//! at once more, after nobody can save over it any longer, and everything can
//! be put back.

use crate::{
    read::{Change, Kind, Reason, Refused, directory, reason},
    review::{Sandbox, State, conflict, path_of, split, state},
};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags};
use sha2::{Digest as _, Sha256};
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use thrianta_run::tree;
use thrianta_sys as sys;

/// How the name of the directory begins that everything goes through.
const STAGE: &str = ".thrianta-apply-";

#[derive(Debug)]
pub struct Failed {
    pub why: Refused,
    /// What could not be put back. Empty: the project is as it was.
    pub left: Vec<Reason>,
    /// The old files are here, by number, if something could not be put back.
    pub old: Option<PathBuf>,
}

/// One step, by the number of its change.
enum Done {
    /// The new one is in its place, and the old one in the stage.
    Swapped(usize),
    Placed(usize),
    /// Deleted: it is in the stage.
    Taken(usize),
}

/// Applies what `review` returned and the user said yes to. The process should
/// not be interrupted meanwhile.
///
/// The result is the stage, if it could not be removed again.
pub fn apply(s: &Sandbox<'_>, changes: &[Change]) -> Result<Option<PathBuf>, Failed> {
    let nothing = |why: Refused| Failed {
        why,
        left: Vec::new(),
        old: None,
    };
    // Time has passed since the review, while the user was reading.
    let (mut before, mut refused) = (Vec::new(), Vec::new());
    for c in changes {
        match conflict(s, c) {
            Ok((None, old)) => before.push(old),
            Ok((Some(why), _)) => refused.push(reason(&c.path, why.into())),
            Err(e) => refused.push(reason(&c.path, format!("cannot be compared: {e}"))),
        }
    }
    if !refused.is_empty() {
        return Err(nothing(Refused(refused)));
    }
    let one = |path: &[u8], e: io::Error| nothing(Refused(vec![reason(path, e.to_string())]));
    let name = format!("{STAGE}{}-{}", std::process::id(), sys::monotonic_ns());
    let make = || -> io::Result<OwnedFd> {
        fs::mkdirat(s.project, &name, Mode::RWXU)?;
        Ok(sys::open_dir_beneath(s.project, Path::new(&name))?)
    };
    let stage = make().map_err(|e| one(b"", e))?;
    let at = s.path.join(&name);
    let remove = || -> io::Result<()> {
        tree::empty(&stage)?;
        Ok(fs::unlinkat(s.project, &name, AtFlags::REMOVEDIR)?)
    };

    let mut work = Work {
        s,
        changes,
        before: &before,
        stage: &stage,
        done: Vec::new(),
    };
    let Err((path, e)) = work.run() else {
        return Ok(remove().is_err().then_some(at));
    };
    let mut failed = one(&path, e);
    failed.left = work.undo();
    if !failed.left.is_empty() || remove().is_err() {
        failed.old = Some(at);
    }
    Err(failed)
}

struct Work<'a> {
    s: &'a Sandbox<'a>,
    changes: &'a [Change],
    /// What was there before each.
    before: &'a [State],
    stage: &'a OwnedFd,
    done: Vec<Done>,
}

type Step = Result<(), (Vec<u8>, io::Error)>;

impl Work<'_> {
    fn run(&mut self) -> Step {
        let (changes, before) = (self.changes, self.before);
        let all = || changes.iter().zip(before).enumerate();
        for (n, (c, before)) in all() {
            self.write(n, c, before).map_err(|e| (c.path.clone(), e))?;
        }
        let whole = |e: rustix::io::Errno| (Vec::new(), e.into());
        fs::syncfs(self.stage).map_err(whole)?;
        // What is in a directory goes before the directory.
        for (n, (c, before)) in all().rev().filter(|(_, (c, _))| c.kind == Kind::Deleted) {
            let step = self.take(n, c, before);
            step.map_err(|e| (c.path.clone(), e))?;
        }
        for (n, (c, before)) in all().filter(|(_, (c, _))| c.kind != Kind::Deleted) {
            let step = self.place(n, c, before);
            step.map_err(|e| (c.path.clone(), e))?;
        }
        fs::syncfs(self.stage).map_err(whole)
    }

    /// Makes the new one in the stage.
    fn write(&self, n: usize, c: &Change, before: &State) -> io::Result<()> {
        let name = n.to_string();
        // The kernel takes the bits of the umask away.
        let bits = |mode| Mode::from_raw_mode(mode & 0o777);
        match &c.kind {
            Kind::Deleted => {}
            // Always with all rights for the user, or nothing could go into it.
            Kind::Directory { mode } => fs::mkdirat(self.stage, name, bits(*mode) | Mode::RWXU)?,
            Kind::Symlink { target } => {
                let target = std::ffi::OsStr::new(path_of(target));
                fs::symlinkat(target, self.stage, name)?;
            }
            Kind::File { size, mode, sha256 } => {
                let flags = OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC;
                let mut new = File::from(fs::openat(self.stage, name, flags, bits(*mode))?);
                if copy(self.s.upper, path_of(&c.path), *size, &mut new)? != *sha256 {
                    return Err(io::Error::other("it was changed after it was checked"));
                }
                // An existing file keeps what it had, whatever the umask.
                if let State::File { mode: old, .. } = before {
                    let given = fs::fstat(&new)?.st_mode & 0o777;
                    fs::fchmod(&new, bits(mode & (given | old)))?;
                }
                new.sync_data()?;
            }
        }
        Ok(())
    }

    /// The directory in the project that a change is in.
    fn parent(&self, path: &Path) -> io::Result<OwnedFd> {
        directory(self.s.project, split(path).0)?
            .ok_or_else(|| io::Error::other("its directory is gone"))
    }

    fn rename(&self, n: usize, into: bool, flags: RenameFlags) -> io::Result<()> {
        let Some(c) = self.changes.get(n) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let path = path_of(&c.path);
        let (dir, name) = (self.parent(path)?, split(path).1);
        let slot = n.to_string();
        if into {
            fs::renameat_with(self.stage, slot, &dir, name, flags)?;
        } else {
            fs::renameat_with(&dir, name, self.stage, slot, flags)?;
        }
        Ok(())
    }

    fn take(&mut self, n: usize, c: &Change, before: &State) -> io::Result<()> {
        self.rename(n, false, RenameFlags::NOREPLACE)?;
        self.done.push(Done::Taken(n));
        self.look_again(n, c, before)
    }

    fn place(&mut self, n: usize, c: &Change, before: &State) -> io::Result<()> {
        if c.was.is_none() {
            // Fails if there is something by now.
            self.rename(n, true, RenameFlags::NOREPLACE)?;
            self.done.push(Done::Placed(n));
            return Ok(());
        }
        self.rename(n, true, RenameFlags::EXCHANGE)?;
        self.done.push(Done::Swapped(n));
        self.look_again(n, c, before)
    }

    /// CMT-08, for the time between the comparison and this step: the old one is
    /// in the stage now.
    fn look_again(&self, n: usize, c: &Change, before: &State) -> io::Result<()> {
        let slot = n.to_string();
        let (now, _) = state(self.stage, Path::new(&slot))?;
        let full = c.was == Some(FileType::Directory)
            && match directory(self.stage, Path::new(&slot))? {
                Some(dir) => !tree::names(&dir)?.is_empty(),
                None => true,
            };
        if now != *before || full {
            return Err(io::Error::other(
                "was changed in the project at the last moment",
            ));
        }
        Ok(())
    }

    /// While undoing: what is in the stage again will be deleted, so it must not
    /// be something that the user has just saved.
    fn still_ours(&self, n: usize) -> io::Result<()> {
        let slot = n.to_string();
        let slot = Path::new(&slot);
        let ours = match (
            self.changes.get(n).map(|c| &c.kind),
            state(self.stage, slot)?.0,
        ) {
            (Some(Kind::File { sha256: a, .. }), State::File { sha256: b, .. }) => *a == b,
            (Some(Kind::Symlink { target: a }), State::Symlink(b)) => *a == b,
            (Some(Kind::Directory { .. }), State::Directory) => {
                let dir = directory(self.stage, slot)?;
                dir.is_some_and(|d| tree::names(&d).is_ok_and(|n| n.is_empty()))
            }
            _ => false,
        };
        if ours {
            Ok(())
        } else {
            Err(io::Error::other("somebody changed it meanwhile"))
        }
    }

    /// Puts everything back, the last step first. The result is what that did
    /// not work for.
    fn undo(&mut self) -> Vec<Reason> {
        let mut left = Vec::new();
        while let Some(step) = self.done.pop() {
            let back = |n, flags| {
                self.rename(n, false, flags)?;
                self.still_ours(n)
            };
            let (n, result) = match step {
                Done::Swapped(n) => (n, back(n, RenameFlags::EXCHANGE)),
                Done::Placed(n) => (n, back(n, RenameFlags::NOREPLACE)),
                Done::Taken(n) => (n, self.rename(n, true, RenameFlags::NOREPLACE)),
            };
            if let Err(e) = result {
                let path = self.changes.get(n).map_or(&[][..], |c| &c.path);
                let why = format!("could not be put back: {e}. See \"{n}\" there");
                left.push(reason(path, why));
            }
        }
        left
    }
}

/// Copies exactly `size` bytes and returns their hash.
fn copy(upper: &OwnedFd, path: &Path, size: u64, to: &mut File) -> io::Result<[u8; 32]> {
    let (parent, name) = split(path);
    let dir = directory(upper, parent)?.ok_or(io::ErrorKind::NotFound)?;
    let mut from = tree::open_file(&dir, name)?.take(size.saturating_add(1));
    let (mut hash, mut part) = (Sha256::new(), vec![0u8; 64 * 1024]);
    loop {
        match from.read(&mut part) {
            Ok(0) => return Ok(hash.finalize().into()),
            Ok(n) => {
                let part = part.get(..n).unwrap_or_default();
                hash.update(part);
                to.write_all(part)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests;
