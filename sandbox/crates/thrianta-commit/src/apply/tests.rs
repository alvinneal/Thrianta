use super::*;
use crate::{
    read::{Limits, read},
    review::tests::Temp,
};
use std::{
    fs as std_fs,
    os::unix::fs::{PermissionsExt as _, symlink},
};

fn with<T>(t: &Temp, f: impl FnOnce(&Sandbox<'_>, Vec<Change>) -> T) -> T {
    let open = |d| sys::open_trusted_dir(&t.0.join(d)).unwrap();
    let (upper, lower) = (open("upper"), open("lower"));
    let limits = Limits {
        max_files: 100,
        max_bytes: 1 << 20,
    };
    let changes = read(&upper, &lower, limits).unwrap();
    let sandbox = Sandbox {
        upper: &upper,
        lower: &lower,
        project: &open("project"),
        path: &t.0.join("project"),
        home: &t.0.join("home"),
        grant: b"",
        live_since: None,
    };
    f(&sandbox, changes)
}

fn content(t: &Temp, path: &str) -> String {
    std_fs::read_to_string(t.0.join("project").join(path)).unwrap()
}

fn mode(t: &Temp, path: &str) -> u32 {
    t.0.join(path).metadata().unwrap().permissions().mode() & 0o7777
}

fn set_mode(t: &Temp, path: &str, mode: u32) {
    std_fs::set_permissions(t.0.join(path), std_fs::Permissions::from_mode(mode)).unwrap();
}

/// Nothing of ours is left in the project.
fn is_clean(t: &Temp) -> bool {
    let mut all = std_fs::read_dir(t.0.join("project")).unwrap();
    !all.any(|e| e.unwrap().file_name().to_str().unwrap().starts_with(STAGE))
}

#[test]
fn cmt09_changes_are_applied() {
    let t = Temp::new();
    t.had("src/a", "old");
    t.had("other", "x");
    t.put("upper/src/a", "new");
    t.put("upper/new/deep/f", "f");
    t.link("upper/l", "src/a");
    assert!(with(&t, |s, c| apply(s, &c)).unwrap().is_none());
    assert_eq!(content(&t, "src/a"), "new");
    assert_eq!(content(&t, "new/deep/f"), "f");
    assert_eq!(content(&t, "l"), "new");
    assert_eq!(content(&t, "other"), "x");
    assert!(is_clean(&t));
}

#[test]
fn cmt04_permissions() {
    let t = Temp::new();
    t.had("a", "old");
    t.put("upper/a", "new");
    t.put("upper/run", "x");
    t.put("upper/open", "x");
    // The group may write to this one already, whatever the umask of today.
    for d in ["lower", "project", "upper"] {
        set_mode(&t, &format!("{d}/a"), 0o664);
    }
    set_mode(&t, "upper/run", 0o6755);
    set_mode(&t, "upper/open", 0o666);
    with(&t, |s, c| apply(s, &c)).unwrap();
    assert_eq!(mode(&t, "project/a"), 0o664);
    assert_eq!(mode(&t, "project/run"), 0o755);
    // Asked of the system, since tests run with any umask.
    t.put("by-umask", "");
    assert_eq!(mode(&t, "project/open"), mode(&t, "by-umask"));
}

#[test]
fn a_file_that_was_changed_after_the_yes_is_not_applied() {
    let t = Temp::new();
    t.had("a", "old");
    t.had("b", "old");
    t.put("upper/a", "new");
    t.put("upper/b", "new");
    // By the agent's side.
    let failed = with(&t, |s, c| {
        t.put("upper/b", "bad");
        apply(s, &c).unwrap_err()
    });
    assert_eq!(failed.why.0[0].path, b"b");
    assert_eq!(
        (content(&t, "a"), content(&t, "b")),
        ("old".into(), "old".into())
    );
    t.put("upper/b", "new");
    // By the user.
    let failed = with(&t, |s, c| {
        t.put("project/b", "mine");
        apply(s, &c).unwrap_err()
    });
    assert_eq!(failed.why.0.len(), 1);
    assert_eq!(
        (content(&t, "a"), content(&t, "b")),
        ("old".into(), "mine".into())
    );
    assert!(is_clean(&t));
}

/// The user saves a file between the comparison and the moment when it is
/// replaced. `before` stands for what the comparison saw.
#[test]
fn cmt08_a_change_at_the_last_moment_is_kept() {
    let t = Temp::new();
    t.had("a", "old");
    t.had("b", "old");
    t.had("d/f", "old");
    t.put("upper/a", "new");
    t.put("upper/b", "new");
    t.put("upper/d", "a file now");
    with(&t, |s, changes| {
        for late in ["b", "d/f", "d/new"] {
            let before: Vec<_> = changes
                .iter()
                .map(|c| state(s.lower, path_of(&c.path)).unwrap().0)
                .collect();
            t.put(&format!("project/{late}"), "saved just now");
            t.put("stage/x", "");
            let stage = sys::open_trusted_dir(&t.0.join("stage")).unwrap();
            std_fs::remove_file(t.0.join("stage/x")).unwrap();
            let mut work = Work {
                s,
                changes: &changes,
                before: &before,
                stage: &stage,
                done: Vec::new(),
            };
            let (path, e) = work.run().unwrap_err();
            assert!(late.as_bytes().starts_with(&path), "{late}: {e}");
            assert_eq!(work.undo(), []);
            assert_eq!(content(&t, late), "saved just now");
            assert_eq!(content(&t, "a"), "old");
            for other in ["b", "d/f"] {
                assert!(other == late || content(&t, other) == "old", "{late}");
                t.put(&format!("project/{other}"), "old");
            }
            tree::empty(&stage).unwrap();
        }
    });
}

#[test]
fn undoing_keeps_what_the_user_put_there_meanwhile() {
    let t = Temp::new();
    t.had("a", "old");
    t.put("upper/a", "new");
    t.put("upper/new/f", "x");
    with(&t, |s, changes| {
        let before: Vec<_> = changes
            .iter()
            .map(|c| state(s.lower, path_of(&c.path)).unwrap().0)
            .collect();
        std_fs::create_dir(t.0.join("stage")).unwrap();
        let stage = sys::open_trusted_dir(&t.0.join("stage")).unwrap();
        let mut work = Work {
            s,
            changes: &changes,
            before: &before,
            stage: &stage,
            done: Vec::new(),
        };
        work.run().unwrap();
        t.put("project/new/mine", "mine");
        t.put("project/a", "mine too");
        let left = work.undo();
        // Both are named, so the stage stays, and nothing is lost.
        let mut paths: Vec<_> = left.iter().map(|r| r.path.as_slice()).collect();
        paths.sort_unstable();
        assert_eq!(paths, [&b"a"[..], b"new"]);
    });
    assert_eq!(content(&t, "a"), "old");
    let saved = |f: &str| {
        let all = std_fs::read_dir(t.0.join("stage")).unwrap();
        all.map(|e| e.unwrap().path()).any(|p| {
            std_fs::read_to_string(p.join(f))
                .or(std_fs::read_to_string(p))
                .is_ok_and(|c| c.starts_with("mine"))
        })
    };
    assert!(saved("mine"));
}

/// CMT-09: the way to a file must not lead out of the project.
#[test]
fn a_directory_that_became_a_link_is_not_followed() {
    let t = Temp::new();
    t.had("d/f", "old");
    t.put("upper/d/f", "new");
    t.put("upper/d/g", "new");
    t.put("outside/f", "old");
    let failed = with(&t, |s, c| {
        std_fs::remove_dir_all(t.0.join("project/d")).unwrap();
        symlink("../outside", t.0.join("project/d")).unwrap();
        apply(s, &c).unwrap_err()
    });
    assert_eq!(failed.why.0.len(), 2);
    assert_eq!(
        std_fs::read_to_string(t.0.join("outside/f")).unwrap(),
        "old"
    );
    assert!(!t.0.join("outside/g").exists());
}

#[test]
fn a_project_that_cannot_be_written_stays_as_it_was() {
    if sys::euid() == 0 {
        eprintln!("not tested: root can write everywhere");
        return;
    }
    let t = Temp::new();
    t.had("a", "old");
    t.had("locked/b", "old");
    t.put("upper/a", "new");
    t.put("upper/locked/b", "new");
    set_mode(&t, "project/locked", 0o555);
    let failed = with(&t, |s, c| apply(s, &c).unwrap_err());
    set_mode(&t, "project/locked", 0o755);
    assert_eq!(failed.why.0[0].path, b"locked/b");
    assert!(failed.left.is_empty() && failed.old.is_none());
    assert_eq!(
        (content(&t, "a"), content(&t, "locked/b")),
        ("old".into(), "old".into())
    );
    assert!(is_clean(&t));
}
