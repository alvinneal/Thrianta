use super::*;
use rustix::fs::{Mode, XattrFlags};
use std::{
    fs as std_fs,
    os::unix::{
        fs::{PermissionsExt as _, symlink},
        net::UnixListener,
    },
    sync::atomic::{AtomicU32, Ordering},
};

const LIMITS: Limits = Limits {
    max_files: 500,
    max_bytes: 1 << 20,
};

/// `upper`, `lower` and `outside`.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let top = std::env::temp_dir().join(format!("thr-commit-{}-{n}", std::process::id()));
        for d in ["upper", "lower", "outside"] {
            std_fs::create_dir_all(top.join(d)).unwrap();
        }
        Self(top)
    }

    /// `upper/a/b`: with content, or a directory if the name ends in `/`.
    fn put(&self, path: &str, content: &str) -> PathBuf {
        let full = self.0.join(path);
        if path.ends_with('/') {
            std_fs::create_dir_all(&full).unwrap();
        } else {
            std_fs::create_dir_all(full.parent().unwrap()).unwrap();
            std_fs::write(&full, content).unwrap();
        }
        full
    }

    fn link(&self, path: &str, target: &str) {
        std_fs::create_dir_all(self.0.join(path).parent().unwrap()).unwrap();
        symlink(target, self.0.join(path)).unwrap();
    }

    fn mark(&self, path: &str, name: &str, value: &str) {
        let path = self.0.join(path);
        fs::setxattr(path, name, value.as_bytes(), XattrFlags::empty()).unwrap();
    }

    fn read_with(&self, limits: Limits) -> Result<Vec<Change>, Refused> {
        let open = |d| sys::open_trusted_dir(&self.0.join(d)).unwrap();
        read(&open("upper"), &open("lower"), limits)
    }

    fn read(&self) -> Result<Vec<Change>, Refused> {
        self.read_with(LIMITS)
    }

    /// `+` new, `~` in the place of something, `-` deleted.
    fn list(&self) -> Vec<String> {
        let all = self.read().unwrap();
        let line = |c: Change| {
            let sign = match (&c.kind, c.was) {
                (Kind::Deleted, _) => '-',
                (_, None) => '+',
                _ => '~',
            };
            let end = match c.kind {
                Kind::Directory { .. } => "/",
                Kind::Symlink { .. } => "@",
                _ => "",
            };
            format!("{sign}{}{end}", String::from_utf8(c.path).unwrap())
        };
        all.into_iter().map(line).collect()
    }

    /// The only reason, with its path.
    fn refused(&self) -> String {
        let Refused(all) = self.read().unwrap_err();
        assert_eq!(all.len(), 1, "{all:?}");
        Refused(all).to_string()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std_fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cmt02_changes_are_listed_parents_first() {
    let t = Temp::new();
    for (path, content) in [
        ("same", "x"),
        ("edited", "old"),
        ("mode", "x"),
        ("d/f", "1"),
    ] {
        t.put(&format!("lower/{path}"), content);
    }
    t.put("upper/same", "x");
    t.put("upper/edited", "new");
    let mode = t.put("upper/mode", "x");
    std_fs::set_permissions(mode, std_fs::Permissions::from_mode(0o700)).unwrap();
    t.put("upper/new/deep/f", "x");
    t.put("upper/d/g", "x");
    t.link("upper/d/link", "../same");
    let expected = [
        "~edited",
        "~mode",
        "+new/",
        "+d/g",
        "+d/link@",
        "+new/deep/",
        "+new/deep/f",
    ];
    assert_eq!(t.list(), expected);
}

#[test]
fn a_change_has_the_content_that_was_read() {
    let t = Temp::new();
    let f = t.put("upper/f", "abc");
    // CMT-04
    std_fs::set_permissions(f, std_fs::Permissions::from_mode(0o6755)).unwrap();
    let sha256 = Sha256::digest(b"abc").into();
    let kind = Kind::File {
        size: 3,
        mode: 0o755,
        sha256,
    };
    let expected = Change {
        path: b"f".to_vec(),
        kind,
        was: None,
    };
    assert_eq!(t.read(), Ok(vec![expected]));
}

#[test]
fn cmt02_a_covering_directory_deletes_what_it_hides() {
    let t = Temp::new();
    for f in [
        "d/gone",
        "d/sub/gone",
        "d/sub/stays",
        "d/whole/a/b",
        "keep/f",
    ] {
        t.put(&format!("lower/{f}"), "x");
    }
    t.put("upper/d/sub/stays", "x");
    t.mark("upper/d", "user.overlay.opaque", "y");
    let expected = [
        "-d/gone",
        "-d/whole",
        "-d/whole/a",
        "-d/whole/a/b",
        "-d/sub/gone",
    ];
    assert_eq!(t.list(), expected);
    // The same for the project directory itself.
    t.mark("upper", "user.overlay.opaque", "y");
    assert!(t.list().contains(&"-keep/f".to_owned()));
}

#[test]
fn a_file_in_the_place_of_a_directory_deletes_its_content() {
    let t = Temp::new();
    t.put("lower/d/a/f", "x");
    t.put("upper/d", "x");
    assert_eq!(t.list(), ["~d", "-d/a", "-d/a/f"]);
    let t = Temp::new();
    t.link("lower/d", "/etc");
    t.put("upper/d/passwd", "x");
    assert_eq!(t.list(), ["~d/", "+d/passwd"]);
}

#[test]
fn cmt02_whiteouts() {
    let t = Temp::new();
    t.put("lower/f", "x");
    t.put("lower/d/g", "x");
    let upper = sys::open_trusted_dir(&t.0.join("upper")).unwrap();
    for name in ["f", "d", "never-there"] {
        let made = fs::mknodat(&upper, name, FileType::CharacterDevice, Mode::empty(), 0);
        if made == Err(Errno::PERM) {
            // Only in a container with that right.
            eprintln!("not tested: no right to make whiteouts");
            return;
        }
        made.unwrap();
    }
    assert_eq!(t.list(), ["-d", "-d/g", "-f"]);
    let null = fs::makedev(1, 3);
    let made = fs::mknodat(&upper, "null", FileType::CharacterDevice, Mode::RUSR, null);
    if made == Err(Errno::PERM) {
        // Any user may make whiteouts, but no other device.
        eprintln!("not tested: no right to make devices");
        return;
    }
    made.unwrap();
    assert!(t.refused().starts_with("null: a device"));
}

#[test]
fn cmt03_what_is_no_file_is_refused() {
    let t = Temp::new();
    t.put("upper/fine", "x");
    let upper = sys::open_trusted_dir(&t.0.join("upper")).unwrap();
    fs::mknodat(&upper, "pipe", FileType::Fifo, Mode::RUSR, 0).unwrap();
    assert!(t.refused().starts_with("pipe: a device, pipe"));
    let _socket = UnixListener::bind(t.0.join("upper/socket")).unwrap();
    let Refused(all) = t.read().unwrap_err();
    assert_eq!(all.len(), 2);
}

#[test]
fn cmt03_hard_links() {
    let t = Temp::new();
    let a = t.put("upper/a", "x");
    t.put("upper/d/", "");
    std_fs::hard_link(&a, t.0.join("upper/d/b")).unwrap();
    assert_eq!(t.list(), ["+a", "+d/", "+d/b"]);
    std_fs::hard_link(&a, t.0.join("outside/c")).unwrap();
    assert!(t.refused().contains("hard link"));
}

#[test]
fn cmt03_limits() {
    let t = Temp::new();
    for n in 0..5 {
        t.put(&format!("upper/{n}"), "1234");
    }
    let with = |max_files, max_bytes| {
        t.read_with(Limits {
            max_files,
            max_bytes,
        })
    };
    assert_eq!(with(5, 20).unwrap().len(), 5);
    let why = |r: Result<_, Refused>| r.unwrap_err().to_string();
    assert!(why(with(4, 20)).contains("max_files"));
    assert!(why(with(5, 19)).contains("max_bytes"));
    // Claims a terabyte, and uses nothing. It must not be read.
    let f = File::create(t.0.join("upper/huge")).unwrap();
    f.set_len(1 << 40).unwrap();
    assert!(why(with(9, 1 << 20)).starts_with("huge: larger than"));
}

#[test]
fn a_deleted_directory_counts_with_its_content() {
    let t = Temp::new();
    for n in 0..5 {
        t.put(&format!("lower/d/{n}"), "x");
    }
    t.put("upper/d", "x");
    let limits = Limits {
        max_files: 5,
        ..LIMITS
    };
    assert!(t.read_with(limits).is_err());
}

#[test]
fn cmt05_links() {
    let inside = |link: &str, target: &str| stays_inside(Path::new(link), target.as_bytes());
    for (link, target) in [
        ("l", "f"),
        ("l", "."),
        ("l", "./d//f"),
        ("d/l", "../f"),
        ("a/b/l", "../../c/d"),
        ("a/b/l", "../.."),
        ("l", "..f"),
    ] {
        assert!(inside(link, target), "{link} -> {target}");
    }
    for (link, target) in [
        ("l", "/etc/passwd"),
        ("l", "//etc"),
        ("l", ".."),
        ("d/l", "../../f"),
        ("d/l", ".././../f"),
        // `d` may be a link to `.`
        ("l", "d/../f"),
        ("l", "d/.."),
        ("a/l", "d/../f"),
        ("a/b/l", "../d/../f"),
        ("l", ""),
    ] {
        assert!(!inside(link, target), "{link} -> {target}");
    }
}

/// E05, and the way around a check that only looks at the text.
#[test]
fn e05_a_link_out_of_the_project_refuses_everything() {
    let t = Temp::new();
    t.put("upper/fine", "x");
    t.link("upper/l", "/etc/passwd");
    assert!(t.refused().starts_with("l: a link"));
    let t = Temp::new();
    t.link("upper/d", ".");
    t.link("upper/x", "d/../outside");
    // What the kernel makes of it: it is outside.
    let real = t.0.join("upper/x").canonicalize().unwrap();
    assert_eq!(real, t.0.canonicalize().unwrap().join("outside"));
    assert!(t.refused().starts_with("x: a link"));
    // Further down, where one `..` alone would be allowed.
    let t = Temp::new();
    t.link("upper/a/d", "..");
    t.link("upper/a/x", "d/../outside");
    let real = t.0.join("upper/a/x").canonicalize().unwrap();
    assert_eq!(real, t.0.canonicalize().unwrap().join("outside"));
    assert!(t.refused().starts_with("a/x: a link"));
}

#[test]
fn unknown_marks_of_overlayfs_are_refused() {
    for (name, value) in [
        ("user.overlay.redirect", "/secret"),
        ("user.overlay.metacopy", ""),
        ("user.overlay.opaque", "x"),
        ("user.overlay.opaque", "yes"),
        ("user.overlay.whiteout", ""),
    ] {
        let t = Temp::new();
        t.put("upper/d/", "");
        t.mark("upper/d", name, value);
        assert!(t.refused().contains("overlayfs"), "{name}={value}");
    }
    let t = Temp::new();
    t.put("upper/f", "x");
    for name in [
        "user.overlay.origin",
        "user.overlay.overlay.redirect",
        "user.own",
    ] {
        t.mark("upper/f", name, "x");
    }
    assert_eq!(t.list(), ["+f"]);
    t.mark("upper/f", "user.overlay.metacopy", "");
    assert!(t.refused().starts_with("f: "));
}

#[test]
fn what_cannot_be_read_refuses_everything() {
    if sys::euid() == 0 {
        eprintln!("not tested: root can read everything");
        return;
    }
    for (path, mode) in [("upper/f", 0o000), ("upper/d/", 0o000), ("upper/d/", 0o444)] {
        let t = Temp::new();
        let p = t.put(path, "");
        if path.ends_with('/') {
            t.put("upper/d/hidden", "x");
        }
        std_fs::set_permissions(&p, std_fs::Permissions::from_mode(mode)).unwrap();
        let refused = t.read().is_err();
        std_fs::set_permissions(&p, std_fs::Permissions::from_mode(0o700)).unwrap();
        assert!(refused, "{path} {mode:o}");
    }
    // The project's side: a change must not look new.
    let t = Temp::new();
    t.put("lower/d/f", "x");
    t.put("upper/d/f", "y");
    let d = t.0.join("lower/d");
    std_fs::set_permissions(&d, std_fs::Permissions::from_mode(0o000)).unwrap();
    let refused = t.read().is_err();
    std_fs::set_permissions(&d, std_fs::Permissions::from_mode(0o700)).unwrap();
    assert!(refused);
}

#[test]
fn deep_trees_and_many_reasons_end() {
    let t = Temp::new();
    for n in 0..100 {
        t.link(&format!("upper/{n}"), "/");
    }
    let Refused(all) = t.read().unwrap_err();
    assert_eq!(all.len(), MAX_REASONS);
    // Deeper than a path can be long.
    let t = Temp::new();
    let mut dir = sys::open_trusted_dir(&t.0.join("upper")).unwrap();
    for _ in 0..3000 {
        fs::mkdirat(&dir, "deep", Mode::RWXU).unwrap();
        dir = sys::open_dir_beneath(&dir, Path::new("deep")).unwrap();
    }
    let limits = Limits {
        max_files: 10_000,
        ..LIMITS
    };
    assert!(t.read_with(limits).is_err());
    tree::empty(&sys::open_trusted_dir(&t.0.join("upper")).unwrap()).unwrap();
}

/// Paths are the agent's. A message must not control the terminal (SEC-14).
#[test]
fn reasons_are_escaped() {
    let t = Temp::new();
    t.link("upper/\u{1b}[2J", "/\u{1b}[31m");
    assert!(!t.refused().contains('\u{1b}'));
}

/// Everything below `top`: type, permissions of files, and content or target.
fn all_of(top: &Path) -> std::collections::BTreeMap<String, (FileType, u32, Vec<u8>)> {
    let mut all = std::collections::BTreeMap::new();
    let add = |e: &Entry<'_>| {
        let (mode, content) = match e.kind() {
            FileType::Symlink => (0, e.link_target()?.as_bytes().to_vec()),
            FileType::RegularFile => (e.stat.st_mode & 0o777, std_fs::read(top.join(e.path))?),
            _ => (0, Vec::new()),
        };
        all.insert(e.path.to_str().unwrap().into(), (e.kind(), mode, content));
        Ok(true)
    };
    let dir = sys::open_trusted_dir(top).unwrap();
    tree::walk(&dir, add, |_, e| Err(e)).unwrap();
    all
}

/// Random work in a real overlay: the list has exactly what differs after it.
/// Needs the right to mount, so it does nothing in most test runs.
#[test]
fn cmt02_the_list_is_what_a_real_overlay_shows() {
    use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
    // Numerical Recipes' generator: the same numbers each time.
    let mut seed: u32 = 1;
    let mut random = move |n: u32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % n
    };
    let mut kinds = HashSet::new();
    let mut undone = 0;
    for round in 0..300 {
        let t = Temp::new();
        for d in ["work/", "merged/"] {
            t.put(d, "");
        }
        let mut work = |top: &Path, steps, choice: &[u32]| {
            for _ in 0..steps {
                let mut path = || {
                    let parts = 0..=random(4);
                    let names = parts.map(|_| ["a", "b", "c", "d"][random(4) as usize]);
                    top.join(names.collect::<PathBuf>())
                };
                let (p, q) = (path(), path());
                let content = "x".repeat(random(3) as usize);
                let choice = choice[random(16) as usize % choice.len()];
                // Much of it is impossible, such as a file inside a file.
                let _ = match choice {
                    0 => std_fs::create_dir_all(p.parent().unwrap())
                        .and_then(|()| std_fs::write(p, content)),
                    1 => std_fs::create_dir_all(p),
                    2 => symlink(["a", "b", "c", "d"][random(4) as usize], p),
                    3 => std_fs::remove_file(&p).or_else(|_| std_fs::remove_dir_all(&p)),
                    4 => std_fs::rename(p, q),
                    5 => std_fs::hard_link(p, q),
                    // Copied up, but the same.
                    6 => File::options().append(true).open(p).map(drop),
                    _ if p.is_file() => {
                        std_fs::set_permissions(p, std_fs::Permissions::from_mode(0o600))
                    }
                    _ => Ok(()),
                };
            }
        };
        work(&t.0.join("lower"), 25, &[0, 0, 1, 2]);
        let merged = t.0.join("merged");
        let part = |d| t.0.join(d).display().to_string();
        let options = format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            part("lower"),
            part("upper"),
            part("work")
        );
        let options = std::ffi::CString::new(options).unwrap();
        let flags = MountFlags::empty();
        if let Err(e) = mount("overlay", &merged, "overlay", flags, Some(&*options)) {
            assert_eq!(round, 0, "{e}");
            eprintln!("not tested: no overlay here: {e}");
            return;
        }
        work(&merged, 40, &[0, 1, 2, 3, 3, 4, 5, 6, 7]);
        let (before, after) = (all_of(&t.0.join("lower")), all_of(&merged));
        unmount(&merged, UnmountFlags::empty()).unwrap();

        let mut expected: Vec<_> = before
            .iter()
            .filter(|(p, _)| !after.contains_key(*p))
            .map(|(p, (was, ..))| (p.clone(), Some(*was), None))
            .collect();
        for (p, now) in &after {
            let old = before.get(p);
            if old != Some(now) {
                expected.push((p.clone(), old.map(|o| o.0), Some(now.0)));
            }
        }
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        let mut list: Vec<_> = t
            .read()
            .unwrap()
            .into_iter()
            .map(|c| {
                let now = match c.kind {
                    Kind::File { .. } => Some(FileType::RegularFile),
                    Kind::Directory { .. } => Some(FileType::Directory),
                    Kind::Symlink { .. } => Some(FileType::Symlink),
                    Kind::Deleted => None,
                };
                kinds.insert((c.was.is_some(), now.is_some()));
                (String::from_utf8(c.path).unwrap(), c.was, now)
            })
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(list, expected, "round {round}");

        // CMT-09: the project becomes what the agent saw. Before that, the same
        // with a last step that is impossible, which leaves it as it was.
        let project = t.0.join("project");
        let lower = t.0.join("lower");
        let mut copied = std::process::Command::new("cp");
        copied.arg("-a").args([&lower, &project]);
        assert!(copied.status().unwrap().success());
        let open = |d| sys::open_trusted_dir(&t.0.join(d)).unwrap();
        let sandbox = crate::Sandbox {
            upper: &open("upper"),
            lower: &open("lower"),
            project: &open("project"),
            path: &project,
            home: &t.0,
            grant: b"",
            live_since: None,
        };
        let changes = t.read().unwrap();
        let untouched = before.keys().find(|p| after.get(*p) == before.get(*p));
        if let Some(there) = untouched.filter(|_| !changes.is_empty()) {
            let mut wrong = changes.clone();
            wrong.push(Change {
                path: there.clone().into_bytes(),
                kind: Kind::Directory { mode: 0o755 },
                was: None,
            });
            let failed = crate::apply(&sandbox, &wrong).unwrap_err();
            assert!(failed.left.is_empty() && failed.old.is_none(), "{failed:?}");
            assert_eq!(all_of(&project), before, "round {round}");
            undone += 1;
        }
        assert!(crate::apply(&sandbox, &changes).unwrap().is_none());
        assert_eq!(all_of(&project), after, "round {round}");
    }
    assert_eq!(kinds.len(), 3, "new, changed and deleted: {kinds:?}");
    assert!(undone > 100, "{undone}");
}

#[test]
fn a_file_of_another_size_than_stated_is_refused() {
    let t = Temp::new();
    let path = t.put("upper/f", "1234");
    let read = |size| digest(&mut File::open(&path).unwrap(), size);
    assert!(read(3).is_err());
    assert!(read(5).is_err());
    assert_eq!(read(4).unwrap(), <[u8; 32]>::from(Sha256::digest(b"1234")));
}

#[test]
fn cmt11_the_hash_is_about_the_changes_and_not_their_order() {
    let change = |path: &str, kind: Kind, was| Change {
        path: path.into(),
        kind,
        was,
    };
    let file = |size, mode, first| {
        let mut sha256 = [0; 32];
        sha256[0] = first;
        Kind::File { size, mode, sha256 }
    };
    let link = |to: &str| Kind::Symlink { target: to.into() };
    let old = Some(FileType::RegularFile);
    let a = change("a", file(1, 0o644, 1), None);
    let b = change("b", Kind::Deleted, old);
    let both = changeset(&[a.clone(), b.clone()]);
    assert_eq!(both, changeset(&[b.clone(), a.clone()]));
    let mut seen = vec![both, changeset(&[]), changeset(&[b])];
    for other in [
        a,
        change("a2", file(1, 0o644, 1), None),
        change("a", file(2, 0o644, 1), None),
        change("a", file(1, 0o755, 1), None),
        change("a", file(1, 0o644, 2), None),
        change("a", file(1, 0o644, 1), old),
        change("a", Kind::Directory { mode: 0o755 }, None),
        change("a", Kind::Directory { mode: 0o700 }, None),
        change("a", link("x"), None),
        change("a", link("y"), None),
        change("ax", link(""), None),
    ] {
        let hash = changeset(std::slice::from_ref(&other));
        assert!(!seen.contains(&hash), "{other:?}");
        seen.push(hash);
    }
}
