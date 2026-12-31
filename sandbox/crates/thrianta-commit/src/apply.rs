//! CMT-09: puts the changes into the project, all or none.
//!
//! First everything new is written beside where it goes. If the disk is full, nothing has
//! happened yet. Then each file changes places with the old one in one step, and the old
//! one is looked at again: if it is not what was compared before, someone has just changed
//! it, and it goes back. Old files are removed at the very end. Until then, everything can
//! be undone.
//!
//! If this is killed at any moment, each place has either the old or the new, and the same
//! commit can be made again.
//!
//! Nothing is ever deleted that is not known: neither while undoing, nor what an attempt left
//! that was killed. The user may have saved a file in between.

use crate::{
    TEMPORARY,
    diff::Is,
    project::{Mark, Note, Now, wanted},
    set::{Item, Set, To, copy, open, parent},
    tree,
};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read as _},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use thrianta_common::id::SandboxId;
use thrianta_sys as sys;

#[derive(Debug)]
pub struct Failed {
    pub path: PathBuf,
    pub why: String,
    /// What could not be undone, and why. Empty: the project is as it was.
    pub left: Vec<(PathBuf, String)>,
    /// As in [`Applied`].
    pub kept: Vec<PathBuf>,
}

#[derive(Debug, Default)]
pub struct Applied {
    pub changed: usize,
    /// The project had these already.
    pub already: usize,
    /// Old files that could not be removed, under their temporary names.
    pub leftovers: Vec<PathBuf>,
    /// The user has saved these while a commit was at it. They are not in their places any
    /// more, but under temporary names.
    pub kept: Vec<PathBuf>,
}

/// One step that was made.
enum Step {
    Directory(PathBuf),
    /// In a place that was free.
    New(PathBuf),
    /// The old one has this name now, in the same directory.
    Replaced(PathBuf, OsString),
    /// The same, and nothing took its place.
    Away(PathBuf, OsString),
}

struct Work<'a> {
    project: &'a OwnedFd,
    upper: &'a OwnedFd,
    prefix: String,
    next: u64,
    marks: HashMap<&'a Path, Mark>,
    wants: HashMap<&'a Path, &'a To>,
    kept: Vec<PathBuf>,
    /// Written, and not in their places yet.
    ready: BTreeMap<&'a Path, OsString>,
    /// Directories that went, each as a whole.
    swept: HashSet<&'a Path>,
    steps: Vec<Step>,
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// The path that it is about, and why.
struct Error(PathBuf, String);

trait At<T> {
    fn at(self, path: &Path) -> Result<T>;
}

impl<T, E: std::fmt::Display> At<T> for std::result::Result<T, E> {
    fn at(self, path: &Path) -> Result<T> {
        self.map_err(|e| Error(path.into(), e.to_string()))
    }
}

const JUST_CHANGED: &str = "was changed in the project just now";

/// `now` is what [`crate::project::compare`] found for each change. `earlier`: the
/// [`crate::project::notes`] of attempts of this commit that did not come to an end.
pub fn apply(
    id: SandboxId,
    project: &OwnedFd,
    upper: &OwnedFd,
    set: &Set,
    now: &[Now],
    earlier: &HashSet<Note>,
) -> std::result::Result<Applied, Failed> {
    let todo: Vec<&Item> = (set.items.iter().zip(now))
        .filter(|(_, n)| **n != Now::Done)
        .map(|(i, _)| i)
        .collect();
    let marks = set.items.iter().zip(now).filter_map(|(i, n)| match n {
        Now::Same(Some(mark)) => Some((i.path.as_path(), *mark)),
        _ => None,
    });
    let mut work = Work {
        project,
        upper,
        prefix: format!("{TEMPORARY}{id}-"),
        next: 0,
        marks: marks.collect(),
        wants: (set.items.iter())
            .map(|i| (i.path.as_path(), &i.to))
            .collect(),
        kept: Vec::new(),
        ready: BTreeMap::new(),
        swept: HashSet::new(),
        steps: Vec::new(),
    };
    // Also those beside places that have what they should.
    let all: Vec<&Item> = set.items.iter().collect();
    let done = work
        .leftovers(&all, earlier)
        .and_then(|()| work.everything(&todo));
    match done {
        Ok(()) => {
            let leftovers = work.finish();
            Ok(Applied {
                changed: todo.len(),
                already: set.items.len().saturating_sub(todo.len()),
                leftovers,
                kept: work.kept,
            })
        }
        Err(Error(path, why)) => Err(Failed {
            path,
            why,
            left: work.undo(),
            kept: work.kept,
        }),
    }
}

impl<'a> Work<'a> {
    fn everything(&mut self, todo: &[&'a Item]) -> Result<()> {
        for i in todo.iter().filter(|i| i.is_directory()) {
            self.directory(i)?;
        }
        for i in todo.iter().filter(|i| !i.is_directory()) {
            self.write(i)?;
        }
        for i in todo
            .iter()
            .filter(|i| i.to != To::Gone && !i.is_directory())
        {
            self.place(i)?;
        }
        for i in todo.iter().filter(|i| i.to == To::Gone) {
            // Directories go in one step, so nothing can be added to them meanwhile.
            if !i.path.ancestors().any(|a| self.swept.contains(a)) {
                self.away(i)?;
            }
        }
        // Only now is it on the disk.
        let places: BTreeSet<&Path> = todo.iter().filter_map(|i| i.path.parent()).collect();
        for dir in places {
            let here = Some(dir).filter(|d| !d.as_os_str().is_empty());
            match sys::open_dir_beneath(self.project, here.unwrap_or(Path::new("."))) {
                Ok(fd) => fs::fsync(&fd).at(dir)?,
                // It went as well.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
                Err(e) => return Err(Error(dir.into(), e.to_string())),
            }
        }
        Ok(())
    }

    /// A commit of this sandbox that was killed has left these. What the user had just saved
    /// can be among them, if it was killed between changing places and looking at the old one.
    fn leftovers(&mut self, all: &[&Item], earlier: &HashSet<Note>) -> Result<()> {
        let places: BTreeSet<&Path> = all.iter().filter_map(|i| i.path.parent()).collect();
        for dir in places {
            let here = Some(dir).filter(|d| !d.as_os_str().is_empty());
            let Ok(fd) = sys::open_dir_beneath(self.project, here.unwrap_or(Path::new("."))) else {
                continue;
            };
            for name in tree::names(&fd).at(dir)? {
                if !name.as_encoded_bytes().starts_with(self.prefix.as_bytes()) {
                    continue;
                }
                let path = dir.join(&name);
                let here = all.iter().filter(|i| i.path.parent() == Some(dir));
                if self.is_leftover(&fd, &name, here, earlier).at(&path)? {
                    remove(&fd, &name).at(&path)?;
                } else {
                    self.kept.push(path);
                }
            }
        }
        Ok(())
    }

    /// Whether this is an old file that was compared, or a new one, perhaps not written to
    /// its end. For a directory: whether there is nothing else in it.
    fn is_leftover<'b>(
        &self,
        dir: &OwnedFd,
        name: &OsStr,
        mut here: impl Iterator<Item = &'b &'b Item>,
        earlier: &HashSet<Note>,
    ) -> io::Result<bool> {
        let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let known = |s: &fs::Stat| earlier.contains(&Mark::of(s).note());
        match FileType::from_raw_mode(stat.st_mode) {
            _ if known(&stat) => Ok(true),
            FileType::Directory => {
                let mut all = true;
                let top = sys::open_dir_beneath(dir, Path::new(name))?;
                let look = |e: &tree::Entry<'_>| {
                    all &= e.kind() == FileType::Directory || known(&e.stat);
                    Ok(all)
                };
                tree::walk(&top, look, |_, e| Err(e))?;
                Ok(all)
            }
            FileType::Symlink => {
                let target = fs::readlinkat(dir, name, Vec::new())?;
                Ok(
                    here.any(
                        |i| matches!(&i.to, To::Link { target: t } if *t == target.as_bytes()),
                    ),
                )
            }
            FileType::RegularFile => {
                for i in here.filter(|i| matches!(i.to, To::File { .. })) {
                    let mut new = open(self.upper, &i.path)?;
                    if is_start(&mut tree::open_file(dir, name)?, &mut new)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn temporary(&mut self) -> OsString {
        // What was kept has such a name, too.
        let taken =
            |name: &OsString| (self.kept.iter()).any(|k| k.file_name() == Some(name.as_os_str()));
        loop {
            self.next = self.next.saturating_add(1);
            let name = format!("{}{}", self.prefix, self.next).into();
            if !taken(&name) {
                return name;
            }
        }
    }

    fn directory(&mut self, i: &'a Item) -> Result<()> {
        let To::Directory { mode } = i.to else {
            return Ok(());
        };
        let (dir, name) = parent(self.project, &i.path).at(&i.path)?;
        // Files go into it, and the user must be able to remove it. The mode is set after that,
        // as the umask would change it here (SEC-06).
        let mode = mode | 0o700;
        let make = |name: &OsStr| -> io::Result<()> {
            fs::mkdirat(&dir, name, Mode::RWXU)?;
            let made = sys::open_dir_beneath(&dir, Path::new(name));
            let done = made.and_then(|d| fs::fchmod(&d, Mode::from_raw_mode(mode)));
            if done.is_err() {
                let _ = fs::unlinkat(&dir, name, AtFlags::REMOVEDIR);
            }
            Ok(done?)
        };
        if self.marks.contains_key(i.path.as_path()) {
            // A file is there.
            let new = self.temporary();
            self.ready.insert(&i.path, new.clone());
            make(&new).at(&i.path)?;
            return self.exchange(&i.path, &dir, name, new);
        }
        make(name).at(&i.path)?;
        self.steps.push(Step::Directory(i.path.clone()));
        Ok(())
    }

    /// With what is there.
    fn exchange(
        &mut self,
        path: &'a Path,
        dir: &OwnedFd,
        name: &OsStr,
        new: OsString,
    ) -> Result<()> {
        fs::renameat_with(dir, &new, dir, name, RenameFlags::EXCHANGE).at(path)?;
        self.ready.remove(path);
        self.steps.push(Step::Replaced(path.into(), new.clone()));
        self.is_known(path, dir, &new)
    }

    /// Beside the place where it goes.
    fn write(&mut self, i: &'a Item) -> Result<()> {
        if i.to == To::Gone {
            return Ok(());
        }
        let (dir, _) = parent(self.project, &i.path).at(&i.path)?;
        let name = self.temporary();
        // Before it exists, so that it is removed in any case.
        self.ready.insert(&i.path, name.clone());
        match &i.to {
            To::Link { target } => fs::symlinkat(target.as_slice(), &dir, &name).at(&i.path),
            To::File { mode, size, hash } => {
                let write = || -> io::Result<()> {
                    let flags = OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC;
                    let mut to =
                        File::from(fs::openat(&dir, &name, flags, Mode::RUSR | Mode::WUSR)?);
                    let mut from = open(self.upper, &i.path)?;
                    if copy(&mut from, *size, &mut to)? != *hash {
                        return Err(io::Error::other("is not what was shown any more"));
                    }
                    fs::fchmod(&to, Mode::from_raw_mode(*mode))?;
                    to.sync_all()
                };
                write().at(&i.path)
            }
            To::Directory { .. } | To::Gone => Ok(()),
        }
    }

    fn place(&mut self, i: &'a Item) -> Result<()> {
        let path = i.path.as_path();
        let Some(new) = self.ready.get(path).cloned() else {
            return Err(Error(path.into(), "was not written".into()));
        };
        let (dir, name) = parent(self.project, path).at(path)?;
        if self.marks.contains_key(path) {
            if i.was_directory() {
                self.swept.insert(path);
            }
            return self.exchange(path, &dir, name, new);
        }
        match fs::renameat_with(&dir, &new, &dir, name, RenameFlags::NOREPLACE) {
            Ok(()) => {
                self.ready.remove(path);
                self.steps.push(Step::New(path.into()));
                Ok(())
            }
            Err(Errno::EXIST) => Err(Error(path.into(), JUST_CHANGED.into())),
            Err(e) => Err(Error(path.into(), e.to_string())),
        }
    }

    /// Moves what is there out of the way, and looks at it again.
    fn away(&mut self, i: &'a Item) -> Result<()> {
        let path = i.path.as_path();
        let old = self.temporary();
        let (dir, name) = parent(self.project, path).at(path)?;
        match fs::renameat_with(&dir, name, &dir, &old, RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(Errno::NOENT) => return Err(Error(path.into(), JUST_CHANGED.into())),
            Err(e) => return Err(Error(path.into(), e.to_string())),
        }
        self.steps.push(Step::Away(path.into(), old.clone()));
        if i.was_directory() {
            self.swept.insert(path);
        }
        self.is_known(path, &dir, &old)
    }

    /// Whether what was at `path` until now is what was compared before, with all that is in
    /// it.
    fn is_known(&self, path: &Path, dir: &OwnedFd, old: &OsString) -> Result<()> {
        let changed = |p: &Path| Error(p.into(), JUST_CHANGED.into());
        let stat = fs::statat(dir, old, AtFlags::SYMLINK_NOFOLLOW).at(path)?;
        let mark = Mark::of(&stat);
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            let same = self.marks.get(path) == Some(&mark);
            return if same { Ok(()) } else { Err(changed(path)) };
        }
        let top = sys::open_dir_beneath(dir, Path::new(old)).at(path)?;
        let mut other = None;
        tree::walk(
            &top,
            |e| {
                let inner = path.join(e.path);
                let known = match self.marks.get(inner.as_path()) {
                    // Its time changes with what is in it, and that is looked at itself.
                    Some(_) if e.kind() == FileType::Directory => true,
                    Some(mark) => *mark == Mark::of(&e.stat),
                    None => false,
                };
                if !known && other.is_none() {
                    other = Some(inner);
                }
                Ok(known)
            },
            |_, e| Err(e),
        )
        .at(path)?;
        other.map_or(Ok(()), |p| Err(changed(&p)))
    }

    /// The old files. Everything new is in its place.
    fn finish(&mut self) -> Vec<PathBuf> {
        let mut left = Vec::new();
        for step in std::mem::take(&mut self.steps) {
            let (Step::Replaced(path, old) | Step::Away(path, old)) = step else {
                continue;
            };
            let name = path.with_file_name(&old);
            let done = parent(self.project, &path)
                .map_err(io::Error::from)
                .and_then(|(dir, _)| {
                    // An editor may have had it open all the time.
                    if self.is_known(&path, &dir, &old).is_err() {
                        self.kept.push(name.clone());
                        return Ok(());
                    }
                    remove(&dir, &old)
                });
            if done.is_err() {
                left.push(name);
            }
        }
        left
    }

    /// In the reverse order. Returns what stays, and why.
    fn undo(&mut self) -> Vec<(PathBuf, String)> {
        let mut left = Vec::new();
        for (path, name) in &self.ready {
            if let Ok((dir, _)) = parent(self.project, path) {
                match remove(&dir, name) {
                    Ok(()) => {}
                    // It was never made.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => left.push((path.with_file_name(name), e.to_string())),
                }
            }
        }
        for step in std::mem::take(&mut self.steps).into_iter().rev() {
            let (path, done) = match &step {
                Step::Directory(path) => (path, self.undo_directory(path)),
                Step::New(path) => (path, self.undo_new(path)),
                Step::Replaced(path, old) => (path, self.undo_replaced(path, old)),
                Step::Away(path, old) => (path, self.put_back(path, old)),
            };
            if let Err(e) = done {
                left.push((path.clone(), e.to_string()));
            }
        }
        left
    }

    fn undo_directory(&self, path: &Path) -> io::Result<()> {
        at(self.project, path, |dir, name| {
            match fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(Errno::NOTEMPTY | Errno::NOTDIR | Errno::EXIST) => Err(meanwhile("")),
                Err(e) => Err(e.into()),
            }
        })
    }

    /// Whether what is at `name` is what this commit had put at `path`.
    fn is_ours(&self, path: &Path, dir: &OwnedFd, name: &OsStr) -> io::Result<bool> {
        let Some(to) = self.wants.get(path) else {
            return Ok(false);
        };
        let is = Is::of(&fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?);
        let ours = wanted(dir, name, is, to)?;
        // All that was in a directory has been taken out before.
        Ok(ours
            && (is.kind != FileType::Directory
                || tree::names(&sys::open_dir_beneath(dir, Path::new(name))?)?.is_empty()))
    }

    /// Takes it away first, and then looks. So nobody can save it in between.
    fn undo_new(&mut self, path: &Path) -> io::Result<()> {
        let away = self.temporary();
        at(self.project, path, |dir, name| {
            match fs::renameat_with(dir, name, dir, &away, RenameFlags::NOREPLACE) {
                // The user has removed it, too.
                Err(Errno::NOENT) => return Ok(()),
                done => done?,
            }
            if self.is_ours(path, dir, &away)? {
                return remove(dir, &away);
            }
            match fs::renameat_with(dir, &away, dir, name, RenameFlags::NOREPLACE) {
                Ok(()) => Err(meanwhile("")),
                Err(_) => Err(meanwhile(&beside("One version is", &away))),
            }
        })
    }

    fn undo_replaced(&self, path: &Path, old: &OsString) -> io::Result<()> {
        at(self.project, path, |dir, name| {
            match fs::renameat_with(dir, old, dir, name, RenameFlags::EXCHANGE) {
                // The user has removed the new one.
                Err(Errno::NOENT) => return self.put_back(path, old),
                done => done?,
            }
            if self.is_ours(path, dir, old)? {
                return remove(dir, old);
            }
            fs::renameat_with(dir, old, dir, name, RenameFlags::EXCHANGE)?;
            Err(meanwhile(&beside("What was there before is", old)))
        })
    }

    fn put_back(&self, path: &Path, old: &OsString) -> io::Result<()> {
        at(self.project, path, |dir, name| {
            match fs::renameat_with(dir, old, dir, name, RenameFlags::NOREPLACE) {
                Err(Errno::EXIST) => Err(meanwhile(&beside("What was there before is", old))),
                done => Ok(done?),
            }
        })
    }
}

fn beside(what: &str, name: &OsStr) -> String {
    format!(". {what} beside it as {}", name.to_string_lossy())
}

fn meanwhile(more: &str) -> io::Error {
    io::Error::other(format!("somebody changed it meanwhile, so it stays{more}"))
}

/// Whether `whole` begins with all that is in `part`.
fn is_start(part: &mut File, whole: &mut File) -> io::Result<bool> {
    let (mut a, mut b) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    loop {
        let n = part.read(&mut a)?;
        let Some(read) = a.get(..n).filter(|r| !r.is_empty()) else {
            return Ok(true);
        };
        let other = b.get_mut(..n).unwrap_or_default();
        match whole.read_exact(other) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            done => done?,
        }
        if read != other {
            return Ok(false);
        }
    }
}

fn at(
    project: &OwnedFd,
    path: &Path,
    f: impl FnOnce(&OwnedFd, &OsStr) -> io::Result<()>,
) -> io::Result<()> {
    let (dir, name) = parent(project, path)?;
    f(&dir, name)
}

/// A file, a link, or a directory with all that is in it.
fn remove(dir: &OwnedFd, name: &OsString) -> io::Result<()> {
    match fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => return Ok(()),
        Err(Errno::ISDIR | Errno::PERM) => {}
        Err(e) => return Err(e.into()),
    }
    tree::empty(&sys::open_dir_beneath(dir, Path::new(name))?)?;
    Ok(fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?)
}

#[cfg(test)]
mod tests;
