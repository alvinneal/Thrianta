//! Puts the changes of a sandbox into the project, on a Mac. All or none, and
//! nothing is written that the person did not see: the contents are in memory
//! since then. The names are the agent's, so no link is ever followed, and what
//! the person changed meanwhile is never overwritten.
//!
//! New files are made in a folder of ours in the project. Then each trades places
//! with the old one, which stays there until all is done.
//!
//! ponytail: if the app is killed in the middle, the old files are still in
//! `.thrianta-…`, but nobody puts them back. A journal, before this ships.

use std::ffi::{CStr, CString};
use std::fs::{File, Permissions};
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum To {
    File { content: Vec<u8>, mode: u32 },
    Folder,
    Link { target: String },
    Gone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
    Link,
}

/// What was in a place when the person saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub kind: Kind,
    pub mode: u32,
    file: (i32, u64),
    size: i64,
    written: (i64, i64),
}

#[derive(Debug, Clone)]
pub struct Change {
    pub path: String, // below the project
    pub to: To,
    pub was: Option<Mark>,
}

/// Which file, and why.
#[derive(Debug, PartialEq, Eq)]
pub struct Failed {
    pub path: String,
    pub why: String,
    /// What could not be put back.
    pub left: Vec<String>,
}

fn c(text: &str) -> Result<CString> {
    CString::new(text).map_err(|_| Error::other("there is a zero in the name"))
}

fn check(result: i32) -> Result<i32> {
    if result < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn open(dir: &OwnedFd, name: &str, flags: i32) -> Result<OwnedFd> {
    let name = c(name)?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: the name ends with a zero, and the new descriptor belongs to nobody else.
    unsafe {
        let fd = check(libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn make_folder(dir: &OwnedFd, name: &str) -> Result<()> {
    let name = c(name)?;
    // SAFETY: the name ends with a zero.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) }).map(drop)
}

fn remove(dir: &OwnedFd, name: &str, folder: bool) -> Result<()> {
    let (name, flags) = (c(name)?, if folder { libc::AT_REMOVEDIR } else { 0 });
    // SAFETY: the name ends with a zero.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) }).map(drop)
}

/// `flags`: RENAME_SWAP, or RENAME_EXCL if there must be nothing yet.
fn rename(from: (&OwnedFd, &str), to: (&OwnedFd, &str), flags: u32) -> Result<()> {
    let (a, b) = (c(from.1)?, c(to.1)?);
    let (from, to) = (from.0.as_raw_fd(), to.0.as_raw_fd());
    // SAFETY: both names end with a zero.
    check(unsafe { libc::renameatx_np(from, a.as_ptr(), to, b.as_ptr(), flags) }).map(drop)
}

fn stat(dir: &OwnedFd, name: &str) -> Result<Option<(Mark, (i64, i64))>> {
    let name = c(name)?;
    // SAFETY: a stat is only numbers, so zeros are one, and the call fills it.
    let (result, s) = unsafe {
        let mut s: libc::stat = std::mem::zeroed();
        let fd = dir.as_raw_fd();
        (
            check(libc::fstatat(
                fd,
                name.as_ptr(),
                &mut s,
                libc::AT_SYMLINK_NOFOLLOW,
            )),
            s,
        )
    };
    match result {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let kind = match s.st_mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Folder,
        libc::S_IFLNK => Kind::Link,
        _ => return Err(Error::other("is neither a file nor a folder nor a link")),
    };
    let mark = Mark {
        kind,
        mode: u32::from(s.st_mode) & 0o7777,
        file: (s.st_dev, s.st_ino),
        size: s.st_size,
        written: (s.st_mtime, s.st_mtime_nsec),
    };
    Ok(Some((mark, (s.st_ctime, s.st_ctime_nsec))))
}

/// Whether the folder has this name, letter by letter. For a Mac, `README` and
/// `readme` are one file, and the person must not think of another one.
fn has_exactly(dir: &OwnedFd, name: &str) -> Result<bool> {
    let again = open(dir, ".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    // SAFETY: the stream owns its descriptor from here on, each entry is used
    // before the next one is read, and its name ends with a zero.
    unsafe {
        let stream = libc::fdopendir(std::os::fd::IntoRawFd::into_raw_fd(again));
        if stream.is_null() {
            return Err(Error::last_os_error());
        }
        let mut found = false;
        loop {
            let entry = libc::readdir(stream);
            if entry.is_null() {
                break;
            }
            found |= CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() == name.as_bytes();
        }
        libc::closedir(stream);
        Ok(found)
    }
}

fn names(path: &str) -> Result<Vec<&str>> {
    let clean = !path.is_empty()
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && path
            .split('/')
            .all(|n| !n.is_empty() && n != "." && !n.starts_with(".thrianta-"));
    // Such as a long s, which is an s for the file system: `.vſcode`.
    let disguised = |n: &str| !n.is_ascii() && n.to_uppercase().to_lowercase().is_ascii();
    if !clean {
        Err(Error::other("is not a clean path"))
    } else if path.split('/').any(disguised) {
        Err(Error::other("has letters that a Mac takes for others"))
    } else {
        Ok(path.split('/').collect())
    }
}

/// The project, held open: nobody can put another folder in its place.
pub struct Project(OwnedFd);

impl Project {
    pub fn open(path: &Path) -> Result<Self> {
        let top = File::open(path)?;
        if !top.metadata()?.is_dir() {
            return Err(Error::other("the project is not a folder"));
        }
        Ok(Self(top.into()))
    }

    fn parent<'a>(&self, path: &'a str) -> Result<(OwnedFd, &'a str)> {
        let mut names = names(path)?;
        let last = names.pop().unwrap_or_default();
        let mut dir = self.0.try_clone()?;
        for name in names {
            let next = open(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            if !has_exactly(&dir, name)? {
                return Err(Error::other(SAME_NAME));
            }
            dir = next;
        }
        Ok((dir, last))
    }

    /// What is in a place now, and when that was last changed.
    pub fn look(&self, path: &str) -> Result<Option<(Mark, (i64, i64))>> {
        let (dir, name) = match self.parent(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let found = stat(&dir, name)?;
        if found.is_some() && !has_exactly(&dir, name)? {
            return Err(Error::other(SAME_NAME));
        }
        Ok(found)
    }

    /// The content of a file, if it is not longer.
    pub fn read(&self, path: &str, longest: u64) -> Result<Option<Vec<u8>>> {
        let (dir, name) = self.parent(path)?;
        // Without O_NONBLOCK, a pipe in its place would hold this up.
        let file = File::from(open(&dir, name, libc::O_RDONLY | libc::O_NONBLOCK)?);
        if !file.metadata()?.is_file() {
            return Err(Error::other("is not a file any more"));
        }
        let mut content = vec![];
        file.take(longest + 1).read_to_end(&mut content)?;
        Ok((content.len() as u64 <= longest).then_some(content))
    }

    /// Everything, or nothing. `id` names our folder.
    pub fn apply(&self, id: &str, changes: &[Change]) -> std::result::Result<(), Failed> {
        let none = |(path, e): (&str, Error)| Failed {
            path: path.into(),
            why: e.to_string(),
            left: vec![],
        };
        let ours = format!(".thrianta-{id}");
        make_folder(&self.0, &ours).map_err(|e| none((&ours, e)))?;
        let stage = open(&self.0, &ours, libc::O_RDONLY | libc::O_DIRECTORY)
            .map_err(|e| none((&ours, e)))?;
        let mut work = Work {
            project: self,
            stage,
            made: 0,
            steps: vec![],
        };
        let result = work.all(changes).map_err(none);
        let left = if result.is_err() { work.undo() } else { vec![] };
        // What could not be put back stays in there.
        if left.is_empty() {
            for n in 0..work.made {
                let _ = remove(&work.stage, &n.to_string(), false); // not all are still there
            }
            let _ = remove(&self.0, &ours, true);
        }
        result.map_err(|f| Failed { left, ..f })
    }
}

const SAME_NAME: &str = "has the same name for a Mac as another one, in other letters";
const CHANGED: &str = "was changed in the project just now";

/// What was done, to undo it.
enum Step<'a> {
    Added(&'a str, String),
    Swapped(&'a str, String),
    Away(&'a str, String),
    MadeFolder(&'a str),
    RemovedFolder(&'a str, u32),
}

struct Work<'a> {
    project: &'a Project,
    stage: OwnedFd,
    made: usize,
    steps: Vec<Step<'a>>,
}

impl<'a> Work<'a> {
    fn next(&mut self) -> String {
        self.made += 1;
        (self.made - 1).to_string()
    }

    fn all(&mut self, changes: &'a [Change]) -> std::result::Result<(), (&'a str, Error)> {
        let folder = |i: &&Change| i.to == To::Folder;
        let gone = |i: &&Change| i.to == To::Gone;
        for i in changes.iter().filter(folder) {
            self.folder(i).map_err(|e| (i.path.as_str(), e))?;
        }
        let mut ready = vec![];
        for i in changes.iter().filter(|i| !folder(i) && !gone(i)) {
            ready.push((i, self.write(&i.to).map_err(|e| (i.path.as_str(), e))?));
        }
        // One full flush for all. Each file was handed to the disk before.
        let flushed = self
            .stage
            .try_clone()
            .and_then(|s| File::from(s).sync_all());
        flushed.map_err(|e| ("", e))?;
        for (i, new) in ready {
            self.place(i, new).map_err(|e| (i.path.as_str(), e))?;
        }
        // What is in a folder comes after it, and has to go first.
        for i in changes.iter().rev().filter(gone) {
            self.away(i).map_err(|e| (i.path.as_str(), e))?;
        }
        Ok(())
    }

    fn folder(&mut self, i: &'a Change) -> Result<()> {
        match i.was.map(|w| w.kind) {
            Some(Kind::Folder) => return Ok(()),
            Some(_) => return Err(Error::other("a folder cannot replace a file yet")),
            None => {}
        }
        let (dir, name) = self.project.parent(&i.path)?;
        make_folder(&dir, name)?;
        self.steps.push(Step::MadeFolder(&i.path));
        let made = File::from(open(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?);
        made.set_permissions(Permissions::from_mode(0o755))
    }

    fn write(&mut self, to: &To) -> Result<String> {
        let name = self.next();
        match to {
            To::File { content, mode } => {
                let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
                let mut file = File::from(open(&self.stage, &name, flags)?);
                file.write_all(content)?;
                // Never setuid, setgid or sticky, whatever the VM says.
                file.set_permissions(Permissions::from_mode(mode & 0o777))?;
                // SAFETY: the file is open.
                check(unsafe { libc::fsync(file.as_raw_fd()) })?;
            }
            To::Link { target } => {
                let (target, at) = (c(target)?, c(&name)?);
                let stage = self.stage.as_raw_fd();
                // SAFETY: both end with a zero.
                check(unsafe { libc::symlinkat(target.as_ptr(), stage, at.as_ptr()) })?;
            }
            To::Folder | To::Gone => {}
        }
        Ok(name)
    }

    fn place(&mut self, i: &'a Change, new: String) -> Result<()> {
        if i.was.is_some_and(|w| w.kind == Kind::Folder) {
            return Err(Error::other("a file cannot replace a folder yet"));
        }
        if self.project.look(&i.path)?.map(|(m, _)| m) != i.was {
            return Err(Error::other(CHANGED));
        }
        let (dir, name) = self.project.parent(&i.path)?;
        if i.was.is_none() {
            rename((&self.stage, &new), (&dir, name), libc::RENAME_EXCL)?;
            self.steps.push(Step::Added(&i.path, new));
            return Ok(());
        }
        rename((&self.stage, &new), (&dir, name), libc::RENAME_SWAP)?;
        self.steps.push(Step::Swapped(&i.path, new.clone()));
        self.is_known(i, &new)
    }

    /// What came out of the project is what the person saw there, and nothing newer.
    fn is_known(&self, i: &Change, old: &str) -> Result<()> {
        if stat(&self.stage, old)?.map(|(m, _)| m) == i.was {
            Ok(())
        } else {
            Err(Error::other(CHANGED))
        }
    }

    fn away(&mut self, i: &'a Change) -> Result<()> {
        let Some(was) = i.was else {
            return Ok(()); // it is gone already
        };
        let (dir, name) = self.project.parent(&i.path)?;
        if was.kind == Kind::Folder {
            remove(&dir, name, true)?; // only if nothing is in it
            self.steps.push(Step::RemovedFolder(&i.path, was.mode));
            return Ok(());
        }
        if self.project.look(&i.path)?.map(|(m, _)| m) != i.was {
            return Err(Error::other(CHANGED));
        }
        let old = self.next();
        rename((&dir, name), (&self.stage, &old), libc::RENAME_EXCL)?;
        self.steps.push(Step::Away(&i.path, old.clone()));
        self.is_known(i, &old)
    }

    fn undo(&mut self) -> Vec<String> {
        let mut left = vec![];
        while let Some(step) = self.steps.pop() {
            let (Step::Added(path, _)
            | Step::Swapped(path, _)
            | Step::Away(path, _)
            | Step::MadeFolder(path)
            | Step::RemovedFolder(path, _)) = step;
            let back = || -> Result<()> {
                let (dir, name) = self.project.parent(path)?;
                match &step {
                    Step::Added(_, n) => rename((&dir, name), (&self.stage, n), libc::RENAME_EXCL),
                    Step::Swapped(_, n) => {
                        rename((&self.stage, n), (&dir, name), libc::RENAME_SWAP)
                    }
                    Step::Away(_, n) => rename((&self.stage, n), (&dir, name), libc::RENAME_EXCL),
                    Step::MadeFolder(_) => remove(&dir, name, true),
                    Step::RemovedFolder(_, mode) => {
                        make_folder(&dir, name)?;
                        File::from(open(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?)
                            .set_permissions(Permissions::from_mode(*mode))
                    }
                }
            };
            if back().is_err() {
                left.push(path.into());
            }
        }
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct Folder(PathBuf);
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A project beside a folder that nobody may touch.
    fn project(name: &str) -> (Folder, PathBuf, Project) {
        let top = std::env::temp_dir().join(format!("thr-apply-{name}-{}", std::process::id()));
        let p = top.join("p");
        fs::create_dir_all(p.join("src/old")).unwrap();
        fs::create_dir(top.join("outside")).unwrap();
        for (at, text) in [
            ("p/a", "a"),
            ("p/b", "b"),
            ("p/src/old/x", "x"),
            ("outside/x", "mine"),
        ] {
            fs::write(top.join(at), text).unwrap();
        }
        let open = Project::open(&p).unwrap();
        (Folder(top), p, open)
    }

    fn file(text: &str) -> To {
        To::File {
            content: text.into(),
            mode: 0o4755,
        }
    }

    fn change(p: &Project, path: &str, to: To) -> Change {
        let was = p.look(path).unwrap().map(|(m, _)| m);
        Change {
            path: path.into(),
            to,
            was,
        }
    }

    fn all(top: &Path) -> Vec<String> {
        let mut out = vec![];
        for e in fs::read_dir(top).unwrap().map(|e| e.unwrap()) {
            let (path, kind) = (e.path(), e.file_type().unwrap());
            if kind.is_dir() {
                out.push(path.display().to_string());
                out.extend(all(&path));
            } else if kind.is_symlink() {
                out.push(format!(
                    "{} -> {:?}",
                    path.display(),
                    fs::read_link(&path).unwrap()
                ));
            } else {
                out.push(format!("{} {:?}", path.display(), fs::read(&path).unwrap()));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn all_kinds_of_changes() {
        let (_top, at, p) = project("kinds");
        let changes = [
            change(&p, "a", file("new")),
            change(&p, "dir", To::Folder),
            change(&p, "dir/in", file("in")),
            change(
                &p,
                "dir/link",
                To::Link {
                    target: "in".into(),
                },
            ),
            change(&p, "src", To::Folder),
            change(&p, "src/old", To::Gone),
            change(&p, "src/old/x", To::Gone),
        ];
        p.apply("1", &changes).unwrap();
        assert_eq!(fs::read(at.join("a")).unwrap(), b"new");
        let mode = fs::metadata(at.join("a")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755, "without setuid");
        assert_eq!(fs::read(at.join("dir/link")).unwrap(), b"in");
        assert!(!at.join("src/old").exists() && at.join("src").exists());
        assert!(!at.join(".thrianta-1").exists());
    }

    #[test]
    fn one_that_fails_undoes_all() {
        let (top, at, p) = project("undo");
        let before = all(&top.0);
        let good = [
            change(&p, "a", file("new")),
            change(&p, "dir", To::Folder),
            change(&p, "dir/in", file("in")),
        ];
        let gone = [
            change(&p, "src/old", To::Gone),
            change(&p, "src/old/x", To::Gone),
        ];
        // The person changed b after they had seen it.
        let late = change(&p, "b", file("new"));
        fs::write(at.join("b"), "mine").unwrap();
        let with_mine = all(&top.0);
        assert_ne!(before, with_mine);
        let run = |more: &[Change]| {
            let f = p.apply("2", &[&good, more].concat()).unwrap_err();
            assert_eq!(all(&top.0), with_mine, "{f:?}");
            assert!(f.left.is_empty(), "{f:?}");
            f
        };
        assert_eq!(run(std::slice::from_ref(&late)).why, CHANGED);
        run(&[Change {
            to: To::Gone,
            ..late
        }]);
        // Something new is in a folder that is to go.
        fs::write(at.join("src/old/mine"), "mine").unwrap();
        let f = p.apply("2", &gone).unwrap_err();
        assert_eq!(f.path, "src/old");
        assert_eq!(fs::read(at.join("src/old/x")).unwrap(), b"x");
        assert_eq!(fs::read(at.join("src/old/mine")).unwrap(), b"mine");
        fs::remove_file(at.join("src/old/mine")).unwrap();
        // Something new is where the agent has something new.
        let new = change(&p, "n", file("agent"));
        fs::write(at.join("n"), "mine").unwrap();
        assert_eq!(p.apply("2", &[good[0].clone(), new]).unwrap_err().path, "n");
        assert_eq!(fs::read(at.join("n")).unwrap(), b"mine");
        assert_eq!(fs::read(at.join("a")).unwrap(), b"a");
        // A file cannot take the place of a folder, or the other way round.
        run_none(&p, &top.0, change(&p, "src", file("x")));
        run_none(&p, &top.0, change(&p, "a", To::Folder));
    }

    fn run_none(p: &Project, top: &Path, one: Change) {
        let before = all(top);
        p.apply("3", &[one]).unwrap_err();
        assert_eq!(all(top), before);
    }

    #[test]
    fn nothing_leads_out_of_the_project() {
        let (top, at, p) = project("out");
        symlink("../outside", at.join("way")).unwrap();
        symlink("../outside/x", at.join("file")).unwrap();
        for path in [
            "way/x",
            "way/new",
            "../outside/x",
            "/etc/hosts",
            "",
            ".",
            "a/../b",
            "a//b",
            "./a",
            ".thrianta-1/x",
            "a\0b",
            "dir/",
            ".v\u{17f}code",
            "pac\u{212a}age.json",
        ] {
            let one = Change {
                path: path.into(),
                to: file("evil"),
                was: None,
            };
            run_none(&p, &top.0, one);
            assert!(p.read(path, 9).is_err(), "{path:?}");
        }
        assert!(p.read("file", 9).is_err(), "a link is not followed");
        // A link that is replaced is replaced itself.
        p.apply("4", &[change(&p, "file", file("new"))]).unwrap();
        assert_eq!(fs::read(top.0.join("outside/x")).unwrap(), b"mine");
        assert_eq!(fs::read(at.join("file")).unwrap(), b"new");
    }

    #[test]
    fn other_letters_are_the_same_name() {
        let (top, at, p) = project("case");
        fs::create_dir(at.join(".vscode")).unwrap();
        fs::write(at.join(".vscode/tasks.json"), "{}").unwrap();
        // A disk can also be made so that these are two names.
        if at.join(".VSCODE").exists() {
            for path in [".VSCODE/tasks.json", ".vscode/Tasks.json", "A"] {
                assert!(p.look(path).is_err(), "{path}");
                run_none(
                    &p,
                    &top.0,
                    Change {
                        path: path.into(),
                        to: file("evil"),
                        was: None,
                    },
                );
            }
            // Two new ones that are one.
            let two = [change(&p, "new", file("1")), change(&p, "NEW", file("2"))];
            let before = all(&top.0);
            p.apply("5", &two).unwrap_err();
            assert_eq!(all(&top.0), before);
        }
        assert_eq!(p.read("a", 1).unwrap(), Some(b"a".to_vec()));
        assert_eq!(p.read(".vscode/tasks.json", 1).unwrap(), None, "too long");
    }
}
