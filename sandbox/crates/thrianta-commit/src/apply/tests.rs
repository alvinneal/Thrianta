//! What the user does between two steps. From outside, no test comes in between.

use super::*;
use crate::{
    diff::Trees,
    project::{Since, compare, notes},
    set::{Choice, Limits, collect},
};
use std::{fs as files, os::unix::fs::symlink};

struct Case(PathBuf);

impl Drop for Case {
    fn drop(&mut self) {
        let _ = files::remove_dir_all(&self.0);
    }
}

impl Case {
    /// The project has `a`, `d/f` and `gone`. The agent has changed `a` and replaced `run`,
    /// a file, by a directory; it has added `n` and `new/f`, and removed `gone`.
    fn new(name: &str) -> Self {
        let name = format!("thr-apply-{name}-{}", sys::monotonic_ns());
        // Not in /tmp: the marks of overlayfs for removed files do not work on every tmpfs.
        let exe = std::env::current_exe().unwrap();
        let c = Self(exe.ancestors().nth(3).unwrap().join("tmp").join(name));
        for top in ["lower", "project"] {
            for path in ["a", "d/f", "gone", "run"] {
                c.write(&format!("{top}/{path}"), "old");
            }
        }
        for path in ["a", "n", "new/f", "run/inside"] {
            c.write(&format!("upper/{path}"), "new");
        }
        rustix::fs::mknodat(
            rustix::fs::CWD,
            c.0.join("upper/gone"),
            FileType::CharacterDevice,
            Mode::empty(),
            0,
        )
        .unwrap();
        c
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.0.join(path);
        files::create_dir_all(path.parent().unwrap()).unwrap();
        files::write(path, content).unwrap();
    }

    fn read(&self, path: &str) -> Option<String> {
        files::read_to_string(self.0.join("project").join(path)).ok()
    }

    /// Everything in the project that has this content, by its name.
    fn with(&self, content: &str) -> Vec<String> {
        let top = sys::open_trusted_dir(&self.0.join("project")).unwrap();
        let mut found = Vec::new();
        let look = |e: &tree::Entry<'_>| {
            let path = e.path.to_str().unwrap().to_owned();
            if e.kind() == FileType::RegularFile && self.read(&path).as_deref() == Some(content) {
                found.push(path);
            }
            Ok(true)
        };
        tree::walk(&top, look, |_, e| Err(e)).unwrap();
        found.sort();
        found
    }

    /// With all that a commit needs, before its first step.
    fn work<T>(
        &self,
        f: impl for<'a> FnOnce(&mut Work<'a>, &[&'a Item], &HashSet<Note>) -> T,
    ) -> T {
        let open = |d: &str| sys::open_trusted_dir(&self.0.join(d)).unwrap();
        let (upper, lower, project) = (open("upper"), open("lower"), open("project"));
        let trees = Trees {
            upper: &upper,
            lower: &lower,
        };
        let set = collect(trees, &Choice::default(), LIMITS, 0o022)
            .unwrap()
            .unwrap();
        let now = compare(&project, trees, Since::Copy, &BTreeSet::new(), &set).unwrap();
        let marks = set.items.iter().zip(&now).filter_map(|(i, n)| match n {
            Now::Same(Some(mark)) => Some((i.path.as_path(), *mark)),
            _ => None,
        });
        let mut work = Work {
            project: &project,
            upper: &upper,
            prefix: format!("{TEMPORARY}{}-", id()),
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
        let todo: Vec<&Item> = set.items.iter().collect();
        f(&mut work, &todo, &notes(&now).collect())
    }

    /// The same commit once more, as the next command makes it.
    fn again(&self, earlier: &HashSet<Note>) -> std::result::Result<Applied, String> {
        let open = |d: &str| sys::open_trusted_dir(&self.0.join(d)).unwrap();
        let (upper, lower, project) = (open("upper"), open("lower"), open("project"));
        let trees = Trees {
            upper: &upper,
            lower: &lower,
        };
        let set = collect(trees, &Choice::default(), LIMITS, 0o022)
            .unwrap()
            .unwrap();
        let now = compare(&project, trees, Since::Copy, &BTreeSet::new(), &set)
            .map_err(|p| format!("{p:?}"))?;
        apply(id(), &project, &upper, &set, &now, earlier).map_err(|f| format!("{f:?}"))
    }
}

const LIMITS: Limits = Limits {
    files: 100,
    bytes: 1 << 20,
};

fn id() -> SandboxId {
    SandboxId::from_random_bytes([5; 16])
}

/// Found on 2026-12-31: undoing deleted what the user had saved over a new file.
#[test]
fn cmt09_undoing_keeps_what_the_user_saved_meanwhile() {
    let c = Case::new("undo");
    c.work(|work, todo, earlier| {
        assert!(work.everything(todo).is_ok());
        for path in ["a", "n", "gone", "new/mine", "run/mine"] {
            c.write(&format!("project/{path}"), "mine");
        }
        let left = work.undo();
        let named: BTreeSet<_> = left.iter().map(|(p, _)| p.to_str().unwrap()).collect();
        assert_eq!(named, ["a", "gone", "n", "new", "run"].into());
        // The user's stay where they are, and what was there before is beside them.
        assert_eq!(c.with("mine"), ["a", "gone", "n", "new/mine", "run/mine"]);
        assert_eq!(c.with("new"), [""; 0], "nothing of the agent's stays");
        for path in ["a", "gone", "run"] {
            let (_, why) = left.iter().find(|(p, _)| p == Path::new(path)).unwrap();
            let (_, beside) = why.rsplit_once(' ').unwrap();
            assert_eq!(c.read(beside).as_deref(), Some("old"), "{path}: {why}");
        }
        // The next attempt sees a conflict, and deletes nothing.
        assert!(c.again(earlier).unwrap_err().contains("was changed"));
        assert_eq!(c.with("mine").len(), 5);
    });
}

/// Without anybody in between, nothing is left.
#[test]
fn cmt09_undoing_puts_everything_back() {
    let c = Case::new("back");
    c.work(|work, todo, _| {
        assert!(work.everything(todo).is_ok());
        assert_eq!(work.undo(), []);
    });
    assert_eq!(c.with("old"), ["a", "d/f", "gone", "run"]);
    let names = files::read_dir(c.0.join("project")).unwrap().count();
    assert_eq!(names, 4);
    // Or the user has removed the new ones.
    c.work(|work, todo, _| {
        assert!(work.everything(todo).is_ok());
        files::remove_file(c.0.join("project/a")).unwrap();
        files::remove_file(c.0.join("project/n")).unwrap();
        assert_eq!(work.undo(), []);
    });
    assert_eq!(c.with("old"), ["a", "d/f", "gone", "run"]);
}

/// Found on 2026-12-31: saved just before the file was replaced, and then the commit was
/// killed before it looked at the old one. The next command completed the commit and deleted
/// that version.
#[test]
fn cmt09_recovery_keeps_what_the_user_saved_before_the_kill() {
    for late in ["a", "gone", "run"] {
        let c = Case::new("kill");
        let earlier = c.work(|work, todo, earlier| {
            c.write(&format!("project/{late}"), "saved just now");
            // It stops where it finds this out. A kill comes just before that.
            assert!(work.everything(todo).is_err());
            for (path, name) in &work.ready {
                // Some are only half written then.
                let name = c.0.join("project").join(path).with_file_name(name);
                if name.is_file() {
                    files::write(name, "ne").unwrap();
                }
            }
            earlier.clone()
        });
        let done = c.again(&earlier).unwrap();
        assert_eq!(done.kept.len(), 1, "{late}: {:?}", done.kept);
        let kept = done.kept[0].to_str().unwrap();
        assert_eq!(c.with("saved just now"), [kept], "{late}");
        assert_eq!(c.read("a").as_deref(), Some("new"));
        assert!(c.read("gone").is_none());
        // Of everything else, nothing is left.
        let names = files::read_dir(c.0.join("project")).unwrap();
        let ours = names.filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            name.to_str().unwrap().starts_with(TEMPORARY)
        });
        assert_eq!(ours.count(), 1);
        // And it is still there after one more.
        assert_eq!(c.again(&earlier).unwrap().kept.len(), 1);
        assert_eq!(c.with("saved just now"), [kept]);
    }
}

/// An editor that writes into the old file while it is being replaced.
#[test]
fn cmt08_a_change_after_the_last_look_is_kept() {
    let c = Case::new("open");
    c.work(|work, todo, _| {
        let mut editor = File::options()
            .append(true)
            .open(c.0.join("project/a"))
            .unwrap();
        assert!(work.everything(todo).is_ok());
        io::Write::write_all(&mut editor, b", and more").unwrap();
        assert!(work.finish().is_empty());
        assert_eq!(work.kept.len(), 1);
    });
    assert_eq!(c.with("old, and more").len(), 1);
    assert_eq!(c.with("old"), ["d/f"], "all others are gone");
}

/// CMT-09: the way to a file must not lead out of the project.
#[test]
fn cmt09_a_directory_that_became_a_link_is_not_followed() {
    let c = Case::new("link");
    c.write("upper/d/f", "new");
    c.write("upper/d/g", "new");
    c.write("outside/f", "old");
    c.work(|work, todo, _| {
        files::remove_dir_all(c.0.join("project/d")).unwrap();
        symlink("../outside", c.0.join("project/d")).unwrap();
        assert!(work.everything(todo).is_err());
        assert_eq!(work.undo(), []);
    });
    let outside = |f: &str| files::read_to_string(c.0.join("outside").join(f)).ok();
    assert_eq!(outside("f").as_deref(), Some("old"));
    assert!(outside("g").is_none());
}
