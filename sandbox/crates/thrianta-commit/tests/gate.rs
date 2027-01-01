//! The commit gate on real directories, as overlayfs and a hostile agent leave them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustix::{
    fs::{CWD, FileType, Mode, XattrFlags, mknodat, setxattr},
    process::{Pid, Signal, kill_process},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    os::{
        fd::OwnedFd,
        unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use thrianta_commit::{
    apply::{Applied, Failed, apply},
    diff::Trees,
    moves::moved,
    project::{Note, Now, Since, compare, notes},
    set::{Choice, Limits, Problem, Set, To, collect},
};
use thrianta_common::id::SandboxId;
use thrianta_sys as sys;

const LIMITS: Limits = Limits {
    files: 500,
    bytes: 1 << 20,
};

/// The three directories of a sandbox that has ended. The project and its copy begin the same.
struct Case {
    base: PathBuf,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl Case {
    fn new(name: &str) -> Self {
        // Not in /tmp: attributes of overlayfs do not work on every tmpfs.
        let base =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", sys::monotonic_ns()));
        let case = Self { base };
        fs::create_dir_all(case.upper("")).unwrap();
        for top in ["lower", "project"] {
            for (path, content) in [
                ("README", "read me"),
                ("src/main.rs", "fn main() {}"),
                ("src/lib.rs", "// lib"),
                ("src/deep/a", "a"),
                ("src/deep/b", "b"),
                ("docs/x", "x"),
                ("docs/y", "y"),
                ("run.sh", "#!/bin/sh"),
            ] {
                case.write(&format!("{top}/{path}"), content);
            }
            fs::set_permissions(
                case.base.join(top).join("run.sh"),
                fs::Permissions::from_mode(0o775),
            )
            .unwrap();
            symlink("README", case.base.join(top).join("link")).unwrap();
        }
        case
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.base.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn upper(&self, path: &str) -> PathBuf {
        self.base.join("upper").join(path)
    }

    fn project(&self, path: &str) -> PathBuf {
        self.base.join("project").join(path)
    }

    fn add(&self, path: &str, content: &str) {
        self.write(&format!("upper/{path}"), content);
    }

    /// As overlayfs records it.
    fn delete(&self, path: &str) {
        let path = self.upper(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        mknodat(CWD, &path, FileType::CharacterDevice, Mode::empty(), 0).unwrap();
    }

    fn attribute(&self, path: &str, name: &str, value: &str) {
        setxattr(
            self.upper(path),
            name,
            value.as_bytes(),
            XattrFlags::empty(),
        )
        .unwrap();
    }

    fn open(&self, path: &str) -> OwnedFd {
        sys::open_trusted_dir(&self.base.join(path)).unwrap()
    }

    fn collect(&self, choice: &Choice, limits: Limits) -> Result<Set, Vec<Problem>> {
        let (upper, lower) = (self.open("upper"), self.open("lower"));
        let trees = Trees {
            upper: &upper,
            lower: &lower,
        };
        collect(trees, choice, limits, 0o022).unwrap()
    }

    fn set(&self) -> Set {
        self.collect(&Choice::default(), LIMITS).unwrap()
    }

    fn compare(&self, set: &Set) -> Result<Vec<Now>, Vec<Problem>> {
        let (upper, lower) = (self.open("upper"), self.open("lower"));
        let trees = Trees {
            upper: &upper,
            lower: &lower,
        };
        compare(
            &self.open("project"),
            trees,
            Since::Copy,
            &BTreeSet::new(),
            set,
        )
    }

    fn apply(&self, set: &Set, now: &[Now]) -> Result<Applied, Failed> {
        let earlier = HashSet::new();
        self.apply_after(set, now, &earlier)
    }

    fn apply_after(
        &self,
        set: &Set,
        now: &[Now],
        earlier: &HashSet<Note>,
    ) -> Result<Applied, Failed> {
        let (project, upper) = (self.open("project"), self.open("upper"));
        apply(id(), &project, &upper, set, now, earlier)
    }

    fn commit(&self) -> Applied {
        let set = self.set();
        let now = self.compare(&set).unwrap();
        self.apply(&set, &now).unwrap()
    }

    /// Everything in the project.
    fn tree(&self) -> BTreeMap<String, String> {
        let mut all = BTreeMap::new();
        let mut todo = vec![self.project("")];
        while let Some(dir) = todo.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let m = fs::symlink_metadata(&path).unwrap();
                let name = path.strip_prefix(self.project("")).unwrap();
                let what = if m.is_dir() {
                    todo.push(path.clone());
                    "/".into()
                } else if m.is_symlink() {
                    format!("-> {}", fs::read_link(&path).unwrap().display())
                } else {
                    let content = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
                    format!("{:o} {content}", m.mode() & 0o7777)
                };
                all.insert(name.to_str().unwrap().to_owned(), what);
            }
        }
        all
    }
}

fn id() -> SandboxId {
    SandboxId::from_random_bytes([5; 16])
}

fn whys(problems: &[Problem]) -> String {
    let one = |p: &Problem| format!("{} {}\n", p.path.display(), p.why);
    problems.iter().map(one).collect()
}

type Change<'a> = &'a dyn Fn(&Case);

/// One of each kind.
fn everything(c: &Case) {
    c.add("README", "changed");
    c.add("new/deep/er/file", "new");
    c.add("src/main.rs", "fn main() { evil() }");
    c.delete("src/lib.rs");
    c.delete("docs");
    // A directory in the place of a file, and the other way round.
    c.add("run.sh/inside", "1");
    c.add("src/deep", "now a file");
    fs::remove_file(c.upper("link")).ok();
    symlink("src/main.rs", c.upper("link")).unwrap();
    symlink("../../README", c.upper("new/deep/up")).unwrap();
}

fn expected() -> BTreeMap<String, String> {
    [
        ("README", "644 changed"),
        ("link", "-> src/main.rs"),
        ("new", "/"),
        ("new/deep", "/"),
        ("new/deep/er", "/"),
        ("new/deep/er/file", "644 new"),
        ("new/deep/up", "-> ../../README"),
        ("run.sh", "/"),
        ("run.sh/inside", "644 1"),
        ("src", "/"),
        ("src/deep", "644 now a file"),
        ("src/main.rs", "644 fn main() { evil() }"),
    ]
    .map(|(a, b)| (a.to_owned(), b.to_owned()))
    .into()
}

#[test]
fn cmt09_every_kind_of_change() {
    let c = Case::new("every");
    everything(&c);
    let first = c.set();
    let done = c.commit();
    assert_eq!(c.tree(), expected());
    assert_eq!((done.changed, done.already), (first.items.len(), 0));
    assert!(done.leftovers.is_empty());
    // Once more, as after one that was interrupted at its very end.
    let again = c.commit();
    assert_eq!((again.changed, again.already), (0, first.items.len()));
    assert_eq!(c.tree(), expected());
    assert_eq!(c.set().hash, first.hash);
    // CMT-11: the hash is about names, modes and content.
    c.add("README", "Changed");
    let other = c.set().hash;
    assert_ne!(other, first.hash);
    fs::set_permissions(c.upper("README"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(c.set().hash, other);
}

#[test]
fn cmt02_a_directory_that_replaces_another() {
    let c = Case::new("opaque");
    c.add("src/lib.rs", "// lib");
    c.add("src/only", "1");
    c.attribute("src", "user.overlay.opaque", "y");
    c.commit();
    let tree = c.tree();
    let in_src: Vec<_> = tree.keys().filter(|k| k.starts_with("src/")).collect();
    assert_eq!(in_src, ["src/lib.rs", "src/only"]);
    assert!(tree.contains_key("docs/x"));
}

/// Found by the random work in a real overlay (tests/vm/src/overlay.rs).
#[test]
fn cmt02_a_directory_in_the_place_of_a_link() {
    let c = Case::new("link-dir");
    c.add("link/inside", "1");
    c.commit();
    let tree = c.tree();
    assert_eq!(tree["link"], "/");
    assert_eq!(tree["link/inside"], "644 1");
    assert_eq!(tree["README"], "644 read me");
    // And the other way round.
    symlink("src", c.upper("docs")).unwrap();
    c.commit();
    assert_eq!(c.tree()["docs"], "-> src");
    // But not if the user has changed that link.
    let c = Case::new("link-dir-2");
    c.add("link/inside", "1");
    fs::remove_file(c.project("link")).unwrap();
    symlink("src", c.project("link")).unwrap();
    assert!(whys(&c.compare(&c.set()).unwrap_err()).contains("link was changed"));
}

#[test]
fn e05_links_out_of_the_project() {
    for (link, target, good) in [
        ("l", "/etc/passwd", false),
        ("l", "../x", false),
        ("l", "a/../../x", false),
        ("l", "a/../b", false),
        ("a/b/l", "../../../x", false),
        ("a/b/l", "../../x", true),
        ("a/b/l", "../c", true),
        ("l", "./a", true),
        ("l", "does/not/exist", true),
        ("a/l", "..", true),
        ("a/l", "../..", false),
        ("l", "/workspace/a", false),
    ] {
        let c = Case::new("links");
        let path = c.upper(link);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, path).unwrap();
        c.add("harmless", "1");
        let set = c.collect(&Choice::default(), LIMITS);
        assert_eq!(set.is_ok(), good, "{link} -> {target}: {set:?}");
        if let Err(p) = set {
            assert_eq!(p.len(), 1, "{p:?}");
            assert!(p[0].why.contains("link"), "{p:?}");
        }
    }
}

#[test]
fn cmt03_things_that_are_no_files() {
    let pipe = |c: &Case| {
        mknodat(CWD, c.upper("bad"), FileType::Fifo, Mode::RWXU, 0).unwrap();
    };
    let socket = |c: &Case| {
        mknodat(CWD, c.upper("bad"), FileType::Socket, Mode::RWXU, 0).unwrap();
    };
    let hard_link = |c: &Case| {
        fs::write(c.base.join("outside"), "secret").unwrap();
        fs::hard_link(c.base.join("outside"), c.upper("bad")).unwrap();
    };
    let redirect = |c: &Case| {
        fs::create_dir(c.upper("bad")).unwrap();
        c.attribute("bad", "user.overlay.redirect", "/src");
    };
    let metacopy = |c: &Case| {
        c.add("bad", "");
        c.attribute("bad", "user.overlay.metacopy", "");
    };
    let opaque = |value: &'static str| {
        move |c: &Case| {
            fs::create_dir(c.upper("bad")).unwrap();
            c.attribute("bad", "user.overlay.opaque", value);
        }
    };
    // `x` has a meaning for newer kernels, which this does not know.
    let (opaque_x, opaque_yes) = (opaque("x"), opaque("yes"));
    let whiteout = |c: &Case| {
        c.add("bad", "");
        c.attribute("bad", "user.overlay.whiteout", "");
    };
    let unreadable = |c: &Case| {
        c.add("bad/x", "1");
        fs::set_permissions(c.upper("bad"), fs::Permissions::from_mode(0o000)).unwrap();
    };
    let own_name = |c: &Case| c.add(".thrianta-x/bad", "1");
    let cases: [(&str, Change<'_>); 10] = [
        ("is no file", &pipe),
        ("is no file", &socket),
        ("1 more names outside", &hard_link),
        ("not understood: redirect", &redirect),
        ("not understood: metacopy", &metacopy),
        ("not understood: opaque", &opaque_x),
        ("not understood: opaque", &opaque_yes),
        ("not understood: whiteout", &whiteout),
        ("cannot be read", &unreadable),
        ("Thrianta uses itself", &own_name),
    ];
    for (why, make) in cases {
        let c = Case::new("special");
        c.add("harmless", "1");
        make(&c);
        // Root can read everything.
        if why == "cannot be read" && sys::euid() == 0 {
            fs::set_permissions(c.upper("bad"), fs::Permissions::from_mode(0o700)).unwrap();
            continue;
        }
        let problems = c.collect(&Choice::default(), LIMITS).unwrap_err();
        assert!(whys(&problems).contains(why), "{why}: {problems:?}");
        // One bad thing stops all of it, unless the user chooses another part.
        let harmless = Choice {
            only: vec!["harmless".into()],
            ..Choice::default()
        };
        let part = c.collect(&harmless, LIMITS);
        assert_eq!(
            part.is_ok(),
            why.contains("uses itself") || why.contains("no file"),
            "{why}: {part:?}"
        );
        let _ = fs::set_permissions(c.upper("bad"), fs::Permissions::from_mode(0o700));
    }
    // Two names in the copy are fine. They become two files.
    let c = Case::new("two-names");
    c.add("a", "1");
    fs::hard_link(c.upper("a"), c.upper("b")).unwrap();
    c.commit();
    assert_eq!(fs::metadata(c.project("a")).unwrap().nlink(), 1);
    assert_eq!(c.tree()["b"], "644 1");
}

#[test]
fn e06_cmt04_modes() {
    let c = Case::new("modes");
    let set = |path: &str, mode| {
        c.add(path, "new");
        fs::set_permissions(c.upper(path), fs::Permissions::from_mode(mode)).unwrap();
    };
    set("suid", 0o6755);
    set("sticky", 0o1777);
    set("README", 0o777);
    // The mode that it had, which the user's umask would not give.
    set("run.sh", 0o775);
    let changes = c.set();
    let stripped: Vec<_> = changes
        .items
        .iter()
        .filter(|i| i.stripped)
        .map(|i| &i.path)
        .collect();
    assert_eq!(stripped, [Path::new("sticky"), Path::new("suid")]);
    c.commit();
    let tree = c.tree();
    let mode = |p: &str| tree[p].split(' ').next().unwrap().to_owned();
    assert_eq!(
        ["suid", "sticky", "README", "run.sh"].map(mode),
        ["755", "755", "755", "775"]
    );
}

#[test]
fn e25_conflicts() {
    let change: [(&str, Change<'_>); 8] = [
        ("README was changed", &|c| {
            c.write("project/README", "by me")
        }),
        ("README was changed", &|c| {
            // The same length and time.
            let before = fs::metadata(c.project("README"))
                .unwrap()
                .modified()
                .unwrap();
            c.write("project/README", "READ ME");
            let f = fs::File::options()
                .write(true)
                .open(c.project("README"))
                .unwrap();
            f.set_modified(before).unwrap();
        }),
        ("README was removed", &|c| {
            fs::remove_file(c.project("README")).unwrap()
        }),
        ("README was changed", &|c| {
            fs::remove_file(c.project("README")).unwrap();
            symlink("src/main.rs", c.project("README")).unwrap();
        }),
        ("new is new", &|c| c.write("project/new", "mine")),
        ("docs has something new", &|c| {
            c.write("project/docs/z", "mine")
        }),
        ("docs/x was changed", &|c| c.write("project/docs/x", "mine")),
        (
            "src/lib.rs is in a directory that is something else",
            &|c| {
                fs::rename(c.project("src"), c.project("elsewhere")).unwrap();
                symlink("elsewhere", c.project("src")).unwrap();
            },
        ),
    ];
    for (why, make) in change {
        let c = Case::new("conflict");
        everything(&c);
        make(&c);
        let before = c.tree();
        let set = c.set();
        let conflicts = whys(&c.compare(&set).unwrap_err());
        assert!(conflicts.contains(why), "{why}: {conflicts}");
        assert_eq!(c.tree(), before);
    }
    // What the user changed elsewhere, or in the same way, is none.
    let c = Case::new("no-conflict");
    everything(&c);
    c.write("project/mine", "mine");
    c.write("project/README", "changed");
    fs::remove_file(c.project("src/lib.rs")).unwrap();
    let done = c.commit();
    assert_eq!(done.already, 2);
    let mut expected = expected();
    expected.insert("mine".into(), "644 mine".into());
    assert_eq!(c.tree(), expected);
}

/// Between the user's yes and each step, somebody changes the project.
#[test]
fn e02_a_project_that_changes_after_the_check() {
    let outside = |c: &Case| {
        fs::create_dir_all(c.base.join("outside/deep")).unwrap();
        for f in ["main.rs", "lib.rs", "deep/a"] {
            fs::write(c.base.join("outside").join(f), "keep").unwrap();
        }
    };
    let change: [&dyn Fn(&Case); 6] = [
        &|c| {
            fs::rename(c.project("src"), c.project("moved")).unwrap();
            symlink("../outside", c.project("src")).unwrap();
        },
        &|c| c.write("project/README", "by me"),
        &|c| c.write("project/docs/new", "by me"),
        &|c| c.write("project/new", "by me"),
        &|c| fs::remove_file(c.project("src/lib.rs")).unwrap(),
        &|c| c.write("project/src/deep/a", "by me"),
    ];
    for (n, make) in change.into_iter().enumerate() {
        let c = Case::new("race");
        everything(&c);
        outside(&c);
        let set = c.set();
        let now = c.compare(&set).unwrap();
        make(&c);
        let before = c.tree();
        let failed = c.apply(&set, &now).unwrap_err();
        assert!(failed.left.is_empty(), "{n}: {failed:?}");
        assert_eq!(c.tree(), before, "{n}: as it was: {failed:?}");
        for f in ["main.rs", "lib.rs", "deep/a"] {
            let content = fs::read_to_string(c.base.join("outside").join(f)).unwrap();
            assert_eq!(content, "keep", "{n}");
        }
    }
}

#[test]
fn cmt09_only_what_was_shown() {
    let c = Case::new("shown");
    c.add("README", "harmless");
    c.add("a", "1");
    let set = c.set();
    let now = c.compare(&set).unwrap();
    let before = c.tree();
    fs::write(c.upper("README"), "harmful!").unwrap();
    let failed = c.apply(&set, &now).unwrap_err();
    assert!(failed.why.contains("not what was shown"), "{failed:?}");
    assert_eq!(c.tree(), before);
    fs::write(c.upper("README"), "longer than it was").unwrap();
    assert!(c.apply(&set, &now).is_err());
    assert_eq!(c.tree(), before);
}

#[test]
fn cmt03_limits() {
    let c = Case::new("limits");
    for n in 0..30 {
        c.add(&format!("many/{n}"), "12345678");
    }
    c.add("one", "1");
    let with = |files, bytes| c.collect(&Choice::default(), Limits { files, bytes });
    assert!(with(32, 1000).is_ok());
    let why = whys(&with(31, 1000).unwrap_err());
    assert!(
        why.contains("32 files") && why.contains("Most are in many"),
        "{why}"
    );
    let why = whys(&with(32, 240).unwrap_err());
    assert!(why.contains("241 bytes"), "{why}");
    // One that says it is huge takes neither time nor memory.
    // ext4 has room for 16 TiB in one file.
    let sparse = fs::File::create(c.upper("sparse")).unwrap();
    sparse.set_len(1 << 43).unwrap();
    assert!(with(500, 1000).is_err());
}

#[test]
fn cmt02_what_tools_make_again_is_left_out() {
    let c = Case::new("builds");
    for n in 0..600 {
        c.add(&format!("node_modules/p/{n}"), "x");
    }
    c.add("web/node_modules/x", "x");
    c.add("target/CACHEDIR.TAG", "Signature");
    c.add("target/debug/x", "x");
    c.add("out/x", "x");
    c.add("src/new.rs", "x");
    // A file of that name is no such directory.
    c.add("sub/.venv", "x");
    let choice = Choice {
        skip: vec!["out".into()],
        ..Choice::default()
    };
    let set = c.collect(&choice, LIMITS).unwrap();
    let paths: Vec<_> = set.items.iter().map(|i| i.path.to_str().unwrap()).collect();
    assert_eq!(paths, ["src/new.rs", "sub", "sub/.venv", "web"]);
    let left: Vec<_> = set
        .left_out
        .iter()
        .map(|(p, n)| (p.to_str().unwrap(), *n))
        .collect();
    assert_eq!(
        left,
        [
            ("node_modules", 600),
            ("out", 1),
            ("target", 2),
            ("web/node_modules", 1)
        ]
    );
    // By name, they can be had.
    let only = |p: &str| Choice {
        only: vec![p.into()],
        ..Choice::default()
    };
    let set = c.collect(&only("target/debug"), LIMITS).unwrap();
    let paths: Vec<_> = set.items.iter().map(|i| i.path.to_str().unwrap()).collect();
    assert_eq!(paths, ["target", "target/debug", "target/debug/x"]);
}

#[test]
fn cmt10_only_a_part() {
    let c = Case::new("part");
    everything(&c);
    c.add(".git/config", "[core]");
    let without = Choice {
        without_git: true,
        ..Choice::default()
    };
    let set = c.collect(&without, LIMITS).unwrap();
    assert!(!set.items.iter().any(|i| i.path.starts_with(".git")));
    let only = Choice {
        only: vec!["new/deep/er".into(), "docs/x".into()],
        ..Choice::default()
    };
    let set = c.collect(&only, LIMITS).unwrap();
    let now = c.compare(&set).unwrap();
    c.apply(&set, &now).unwrap();
    let tree = c.tree();
    assert_eq!(tree["new/deep/er/file"], "644 new");
    assert!(!tree.contains_key("new/deep/up") && !tree.contains_key("docs/x"));
    assert_eq!(
        (&*tree["docs/y"], &*tree["README"]),
        ("644 y", "644 read me")
    );
    // The rest can follow, and finds nothing wrong with that.
    let git = Choice::default();
    let set = c.collect(&git, LIMITS).unwrap();
    let now = c.compare(&set).unwrap();
    c.apply(&set, &now).unwrap();
    fs::remove_dir_all(c.project(".git")).unwrap();
    assert_eq!(c.tree(), expected());
}

#[test]
fn cmt08_a_live_project() {
    let c = Case::new("live");
    // There is no copy: the agent looked at the project itself.
    let (upper, lower) = (c.open("upper"), c.open("project"));
    let trees = Trees {
        upper: &upper,
        lower: &lower,
    };
    c.add("README", "changed");
    let set = collect(trees, &Choice::default(), LIMITS, 0o022)
        .unwrap()
        .unwrap();
    let time = |p: &str| {
        let m = fs::symlink_metadata(c.project(p)).unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let (s, ns) = time("README");
    let at = |s, ns| compare(&lower, trees, Since::Start(s, ns), &BTreeSet::new(), &set);
    assert!(at(s, ns + 1).is_ok());
    let why = whys(&at(s, ns).unwrap_err());
    assert!(why.contains("README was changed"), "{why}");
    // Its own time can be set back. This one cannot. The clock of the files moves every 10 ms at the
    // slowest, and a second change before that would get the same time.
    std::thread::sleep(Duration::from_millis(30));
    let f = fs::File::options()
        .write(true)
        .open(c.project("README"))
        .unwrap();
    f.set_modified(std::time::UNIX_EPOCH).unwrap();
    assert!(at(s, ns + 1).is_err());
    // Removed meanwhile: overlayfs says that there was one.
    fs::remove_file(c.project("README")).unwrap();
    c.attribute("README", "user.overlay.origin", "x");
    let set = collect(trees, &Choice::default(), LIMITS, 0o022)
        .unwrap()
        .unwrap();
    let why = whys(
        &compare(
            &lower,
            trees,
            Since::Start(s + 100, 0),
            &BTreeSet::new(),
            &set,
        )
        .unwrap_err(),
    );
    assert!(why.contains("README was changed or moved"), "{why}");

    // Moved by the agent, which overlayfs marks in the same way.
    let c = Case::new("moved");
    let (upper, lower) = (c.open("upper"), c.open("project"));
    let trees = Trees {
        upper: &upper,
        lower: &lower,
    };
    // As overlayfs writes it for a mount without root: with nothing in it.
    let mark = |path: &str| c.attribute(path, "user.overlay.origin", "x");
    let now = || {
        let name = c.base.join("now");
        fs::write(&name, "").unwrap();
        let m = fs::metadata(&name).unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let wait = || std::thread::sleep(Duration::from_millis(30));
    wait();
    let start = now();
    wait();
    let none = BTreeSet::new();
    let look = |choice: &Choice, known: &BTreeSet<PathBuf>| {
        let set = collect(trees, choice, LIMITS, 0o022).unwrap().unwrap();
        let moved = moved(&lower, trees, start, &set, known).unwrap();
        let since = Since::Start(start.0, start.1);
        (compare(&lower, trees, since, &moved, &set), moved)
    };
    let all = Choice::default();
    c.delete("README");
    c.add("src/new-name", "read me, and changed");
    c.add("in/a/new/one", "x");
    c.delete("run.sh");
    fs::remove_file(c.upper("run.sh")).unwrap();
    c.add("run.sh/x", "from somewhere");
    for path in ["src/new-name", "in/a/new/one", "run.sh/x"] {
        mark(path);
    }
    let (now, moves) = look(&all, &none);
    now.unwrap();
    assert_eq!(moves.len(), 3);
    // If the user has put something into that directory, it could have been there. Unless it
    // was known before.
    c.write("project/src/mine", "");
    let (now, fewer) = look(&all, &none);
    let why = whys(&now.unwrap_err());
    assert!(
        why.starts_with("src/new-name was changed or moved"),
        "{why}"
    );
    assert_eq!((why.lines().count(), fewer.len()), (1, 2));
    look(&all, &moves).0.unwrap();
    // Also while only another part is applied.
    let part = Choice {
        only: vec!["in".into()],
        ..Choice::default()
    };
    assert_eq!(look(&part, &moves).1, moves);
    look(&part, &none).0.unwrap();
    // A file that was only moved looks like the original.
    let old = fs::metadata(c.project("README")).unwrap();
    c.add("src/new-name", "read me");
    mark("src/new-name");
    assert!(look(&all, &none).0.is_err());
    let same = fs::File::options()
        .write(true)
        .open(c.upper("src/new-name"));
    same.unwrap().set_modified(old.modified().unwrap()).unwrap();
    look(&all, &none).0.unwrap();
    // A directory that the agent added something to, and the user removed.
    c.add("docs/new", "1");
    mark("docs");
    look(&all, &none).0.unwrap();
    fs::remove_dir_all(c.project("docs")).unwrap();
    let why = whys(&look(&all, &moves).0.unwrap_err());
    assert!(why.starts_with("docs was changed or moved"), "{why}");
}

const CHILD: &str = "THR_TEST_KILLED_COMMIT";

/// Not a test of its own: what the next one kills.
#[test]
fn killed_commit() {
    let Some(base) = std::env::var_os(CHILD) else {
        return;
    };
    let c = std::mem::ManuallyDrop::new(Case { base: base.into() });
    let set = c.set();
    let now = c.compare(&set).unwrap();
    println!("begin");
    c.apply(&set, &now).unwrap();
}

/// Whenever it is killed, every place has the old or the new, and the same commit can be made
/// again.
#[test]
fn cmt09_killed_at_any_moment() {
    let mut in_between = 0;
    for n in 0..40u32 {
        let c = Case::new("killed");
        everything(&c);
        for i in 0..40 {
            c.add(&format!("src/f{i}"), "new");
        }
        let earlier = notes(&c.compare(&c.set()).unwrap()).collect();
        let old = c.tree();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "killed_commit", "--nocapture"])
            .env(CHILD, &c.base)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("begin") {
            line.clear();
            assert_ne!(std::io::BufRead::read_line(&mut out, &mut line).unwrap(), 0);
        }
        std::thread::sleep(Duration::from_micros(u64::from(n) * 500));
        let pid = Pid::from_raw(child.id().try_into().unwrap()).unwrap();
        let _ = kill_process(pid, Signal::KILL);
        child.wait().unwrap();
        let tree = c.tree();
        let mut wanted = expected();
        wanted.extend((0..40).map(|i| (format!("src/f{i}"), "644 new".to_owned())));
        for (path, what) in &tree {
            let known = [old.get(path), wanted.get(path)].contains(&Some(what));
            assert!(known || path.contains(".thrianta-"), "{path}: {what}");
        }
        in_between += u32::from(tree != old && tree != wanted);
        let set = c.set();
        let now = c.compare(&set).unwrap();
        let done = c.apply_after(&set, &now, &earlier).unwrap();
        assert!(done.kept.is_empty(), "{:?}", done.kept);
        assert_eq!(c.tree(), wanted, "after {n}");
    }
    println!("{in_between} of 40 were killed in between");
    assert!(
        in_between > 0,
        "none was killed in between, so this shows nothing"
    );
}

#[test]
fn cmt02_the_kinds_of_a_set() {
    let c = Case::new("kinds");
    everything(&c);
    let set = c.set();
    let to = |p: &str| {
        set.items
            .iter()
            .find(|i| i.path == Path::new(p))
            .map(|i| &i.to)
    };
    // Each file of a directory that went is a change of its own.
    for gone in ["docs", "docs/x", "docs/y", "src/lib.rs", "src/deep/a"] {
        assert_eq!(to(gone), Some(&To::Gone), "{gone}");
    }
    assert!(matches!(to("run.sh"), Some(To::Directory { .. })));
    assert!(matches!(to("src/deep"), Some(To::File { .. })));
    // A directory that both have is no change.
    assert_eq!(to("src"), None);
    assert!(set.items.is_sorted_by_key(|i| &i.path));
}

/// Also what overlayfs shows of the project: a change must not look new.
#[test]
fn cmt02_what_cannot_be_read_refuses_everything() {
    if sys::euid() == 0 {
        eprintln!("not tested: root can read everything");
        return;
    }
    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for (path, bits) in [
        ("upper/new/f", 0o000),
        ("upper/new", 0o000),
        ("upper/new", 0o444),
        ("lower/src/deep", 0o000),
    ] {
        let c = Case::new("unreadable");
        c.add("new/f", "1");
        c.add("src/deep/a", "changed");
        let path = c.base.join(path);
        mode(&path, bits);
        let (upper, lower) = (c.open("upper"), c.open("lower"));
        let trees = Trees {
            upper: &upper,
            lower: &lower,
        };
        let set = collect(trees, &Choice::default(), LIMITS, 0o022);
        mode(&path, 0o700);
        assert!(!matches!(set, Ok(Ok(_))), "{path:?} {bits:o}");
    }
}

#[test]
fn cmt03_deep_trees_and_many_reasons_end() {
    let c = Case::new("many-reasons");
    for n in 0..100 {
        symlink("/", c.upper(&n.to_string())).unwrap();
    }
    let all = c.collect(&Choice::default(), LIMITS).unwrap_err();
    assert!((50..60).contains(&all.len()), "{}", all.len());
    // Deeper than a path can be long.
    let c = Case::new("deep");
    let mut dir = c.open("upper");
    for _ in 0..3000 {
        rustix::fs::mkdirat(&dir, "deep", Mode::RWXU).unwrap();
        dir = sys::open_dir_beneath(&dir, Path::new("deep")).unwrap();
    }
    let limits = Limits {
        files: 10_000,
        ..LIMITS
    };
    let (upper, lower) = (c.open("upper"), c.open("lower"));
    let trees = Trees {
        upper: &upper,
        lower: &lower,
    };
    let set = collect(trees, &Choice::default(), limits, 0o022);
    assert!(!matches!(set, Ok(Ok(_))));
    // The path is too long for the clean-up of this test.
    thrianta_commit::tree::empty(&upper).unwrap();
}

#[test]
fn cmt09_a_project_that_cannot_be_written_stays_as_it_was() {
    if sys::euid() == 0 {
        eprintln!("not tested: root can write everywhere");
        return;
    }
    let c = Case::new("read-only");
    c.add("README", "new");
    c.add("src/lib.rs", "new");
    c.delete("run.sh");
    let old = c.tree();
    let set = c.set();
    let now = c.compare(&set).unwrap();
    let mode = |bits| {
        fs::set_permissions(c.project("src"), fs::Permissions::from_mode(bits)).unwrap();
    };
    mode(0o555);
    let failed = c.apply(&set, &now).unwrap_err();
    mode(0o755);
    assert_eq!(failed.path, Path::new("src/lib.rs"));
    assert!(failed.left.is_empty(), "{failed:?}");
    assert_eq!(c.tree(), old);
}
