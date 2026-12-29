use super::*;
use crate::Reason;
use std::{
    fs as std_fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
    sync::atomic::{AtomicU32, Ordering},
};

pub(crate) const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n";
pub(crate) const WRITE: &str = "[fs]\nwrite = [\"/workspace/\"]\n";

/// `upper`, `lower`, `project` and `home`.
pub(crate) struct Temp(pub(crate) PathBuf);

impl Temp {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let top = std::env::temp_dir().join(format!("thr-review-{}-{n}", std::process::id()));
        for d in ["upper", "lower", "project", "home"] {
            std_fs::create_dir_all(top.join(d)).unwrap();
        }
        Self(top.canonicalize().unwrap())
    }

    pub(crate) fn put(&self, path: &str, content: &str) {
        let full = self.0.join(path);
        std_fs::create_dir_all(full.parent().unwrap()).unwrap();
        std_fs::write(full, content).unwrap();
    }

    /// In the project, before the agent started.
    pub(crate) fn had(&self, path: &str, content: &str) {
        self.put(&format!("lower/{path}"), content);
        self.put(&format!("project/{path}"), content);
    }

    pub(crate) fn link(&self, path: &str, target: &str) {
        std_fs::create_dir_all(self.0.join(path).parent().unwrap()).unwrap();
        symlink(target, self.0.join(path)).unwrap();
    }

    pub(crate) fn with(&self, grant: &str, live_since: Option<u64>) -> Result<Review, Refused> {
        let open = |d| thrianta_sys::open_trusted_dir(&self.0.join(d)).unwrap();
        let lower = if live_since.is_some() {
            "project"
        } else {
            "lower"
        };
        review(&Sandbox {
            upper: &open("upper"),
            lower: &open(lower),
            project: &open("project"),
            path: &self.0.join("project"),
            home: &self.0.join("home"),
            grant: grant.as_bytes(),
            live_since,
        })
    }

    /// `path: why` of each warning.
    pub(crate) fn warnings(&self) -> Vec<String> {
        let all = self.with(&format!("{GRANT}{WRITE}"), None).unwrap();
        all.warnings
            .into_iter()
            .map(|w| format!("{}: {}", String::from_utf8(w.path).unwrap(), w.why))
            .collect()
    }

    pub(crate) fn refused(&self) -> Vec<String> {
        let all = self.with(&format!("{GRANT}{WRITE}"), None).unwrap_err();
        all.0.into_iter().map(show).collect()
    }
}

fn show(r: Reason) -> String {
    format!("{}: {}", String::from_utf8(r.path).unwrap(), r.why)
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std_fs::remove_dir_all(&self.0);
    }
}

fn about(all: &[String], path: &str, what: &str) -> bool {
    all.iter()
        .any(|w| w.starts_with(&format!("{path}: ")) && w.contains(what))
}

#[test]
fn ordinary_changes_pass_without_a_warning() {
    let t = Temp::new();
    t.had("src/a", "old");
    t.put("upper/src/a", "new");
    t.put("upper/src/b", "x");
    let r = t.with(&format!("{GRANT}{WRITE}"), None).unwrap();
    assert_eq!((r.changes.len(), r.warnings), (2, vec![]));
}

#[test]
fn cmt07_what_the_grant_does_not_allow_is_refused() {
    let t = Temp::new();
    t.put("upper/src/a", "x");
    t.put("upper/b", "x");
    let grant =
        format!("{GRANT}[fs]\nwrite = [\"/workspace/src/\"]\nask = [\"/workspace/src/a\"]\n");
    let Refused(all) = t.with(&grant, None).unwrap_err();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].path, b"b");
    std_fs::remove_file(t.0.join("upper/b")).unwrap();
    let r = t.with(&grant, None).unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.path == b"src/a" && w.why.contains("asks"))
    );
    assert!(t.with("not a grant", None).is_err());
}

#[test]
fn e07_git_hooks_are_always_asked_about() {
    let t = Temp::new();
    t.had(".git/config", "[core]\nhooksPath = tools/hooks\n");
    t.put("home/.gitconfig", "[core]\nhooksPath = .global\n");
    for f in [
        ".git/hooks/pre-commit",
        "tools/hooks/pre-push",
        ".global/x",
        "tools/other",
    ] {
        t.put(&format!("upper/{f}"), "x");
    }
    let w = t.warnings();
    for f in [".git/hooks/pre-commit", "tools/hooks/pre-push", ".global/x"] {
        assert!(about(&w, f, "run something"), "{f}: {w:?}");
    }
    assert!(!about(&w, "tools/other", ""), "{w:?}");
}

#[test]
fn cmt06_the_agents_config_counts_too() {
    let t = Temp::new();
    t.had(".git/config", "");
    t.put("upper/.git/config", "[include]\npath = ../more\n");
    t.put("upper/more", "[core]\nhooksPath = mine\n");
    t.put("upper/mine/pre-commit", "x");
    let w = t.warnings();
    assert!(about(&w, ".git/config", "run something"));
    assert!(about(&w, "mine/pre-commit", "(mine)"), "{w:?}");
}

#[test]
fn cmt06_hooks_behind_a_link() {
    let t = Temp::new();
    t.had("scripts/pre-commit", "old");
    for d in ["lower", "project"] {
        t.link(&format!("{d}/.git/hooks"), "../scripts");
    }
    t.put("upper/scripts/pre-commit", "new");
    assert!(about(&t.warnings(), "scripts/pre-commit", "(scripts)"));
}

#[test]
fn cmt06_hooks_in_the_project_directory_itself() {
    let t = Temp::new();
    t.had(".git/config", "[core]\nhooksPath = .\n");
    t.put("upper/pre-commit", "x");
    assert!(about(&t.warnings(), "pre-commit", "git hook"));
}

#[test]
fn cmt06_the_grant_is_asked_about() {
    let t = Temp::new();
    let grant = format!("{GRANT}{WRITE}");
    t.had("agent.toml", &grant);
    t.put("upper/agent.toml", "x");
    assert!(about(&t.warnings(), "agent.toml", "is the grant"));
}

#[test]
fn e25_a_file_that_the_user_changed_is_a_conflict() {
    // What was there, what the user made of it, and what the agent did.
    for (old, now, agent) in [
        (Some("a"), Some("b"), Some("c")),
        // The same, but it is still the user's to decide.
        (Some("a"), Some("c"), Some("c")),
        (Some("a"), None, Some("c")),
        (None, Some("b"), Some("c")),
    ] {
        let t = Temp::new();
        for (d, content) in [("lower", old), ("project", now), ("upper", agent)] {
            if let Some(c) = content {
                t.put(&format!("{d}/f"), c);
            }
        }
        t.put("upper/fine", "x");
        let all = t.refused();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(about(&all, "f", "since the agent started"));
    }
}

#[test]
fn cmt08_other_conflicts() {
    // Permissions.
    let t = Temp::new();
    t.had("f", "x");
    t.put("upper/f", "y");
    let f = t.0.join("project/f");
    std_fs::set_permissions(f, std_fs::Permissions::from_mode(0o600)).unwrap();
    assert!(about(&t.refused(), "f", "since"));
    // The directory of a new file is gone.
    let t = Temp::new();
    t.put("lower/d/old", "x");
    t.put("upper/d/new", "x");
    assert!(about(&t.refused(), "d/new", "since"));
    // A new file of the user's in a directory that the agent replaced.
    let t = Temp::new();
    t.had("d/f", "x");
    t.put("upper/d", "x");
    assert_eq!(t.warnings(), [""; 0]);
    t.put("project/d/mine", "x");
    assert!(about(&t.refused(), "d", "since"));
    // Another file is no conflict.
    let t = Temp::new();
    t.had("f", "x");
    t.put("upper/f", "y");
    t.put("project/g", "x");
    assert_eq!(t.warnings(), [""; 0]);
}

/// Without a copy of the project, only the times tell.
#[test]
fn cmt08_conflicts_in_a_live_project() {
    let t = Temp::new();
    t.put("project/d/f", "x");
    t.put("upper/d/f", "y");
    let changed = |p: &str| u64::try_from(t.0.join(p).metadata().unwrap().ctime()).unwrap();
    let grant = format!("{GRANT}{WRITE}");
    let now = changed("project/d/f");
    assert!(t.with(&grant, Some(now + 1)).is_ok());
    assert!(t.with(&grant, Some(now)).is_err());
    // Deleted by the user, so it looks new.
    std_fs::remove_file(t.0.join("project/d/f")).unwrap();
    assert!(t.with(&grant, Some(changed("project/d"))).is_err());
    assert!(t.with(&grant, Some(changed("project/d") + 1)).is_ok());
}

#[test]
fn cmt07_new_secrets_are_named_and_never_shown() {
    let t = Temp::new();
    let secret = |n| format!("API_KEY={n}q7Zp2Xv9Lk4Rt8Wm3Bn6\n");
    t.had(".env", &secret(1));
    t.put("upper/.env", &format!("{}\n{}", secret(1), secret(2)));
    t.put("upper/binary", &format!("\0{}", secret(3)));
    t.put("upper/many", &(0..50).map(secret).collect::<String>());
    let w = t.warnings();
    // The old one was there before.
    assert_eq!(w.iter().filter(|w| w.starts_with(".env: ")).count(), 1);
    assert!(about(&w, ".env", "line 3 "), "{w:?}");
    assert!(!about(&w, "binary", ""));
    assert_eq!(
        w.iter().filter(|w| w.starts_with("many: ")).count(),
        MAX_LINES + 1
    );
    assert!(!w.concat().contains("q7Zp"));
}

#[test]
fn a_file_that_changes_after_the_check_is_refused() {
    let t = Temp::new();
    t.put("upper/f", "checked");
    let open = |d| thrianta_sys::open_trusted_dir(&t.0.join(d)).unwrap();
    let (upper, lower) = (open("upper"), open("lower"));
    let limits = Limits {
        max_files: 1,
        max_bytes: 100,
    };
    let all = read(&upper, &lower, limits).unwrap();
    let s = Sandbox {
        upper: &upper,
        lower: &lower,
        project: &open("project"),
        path: &t.0.join("project"),
        home: &t.0.join("home"),
        grant: b"",
        live_since: None,
    };
    assert!(find_secrets(&s, &all[0], 100).is_ok());
    t.put("upper/f", "swapped");
    assert!(find_secrets(&s, &all[0], 100).is_err());
}

/// The name of a hook directory can come from the agent's git config (SEC-14).
#[test]
fn warnings_are_escaped() {
    let t = Temp::new();
    t.put("upper/.git/config", "[core]\nhooksPath = a\u{1b}[2J\n");
    t.put("upper/a\u{1b}[2J/x", "x");
    let all = t.with(&format!("{GRANT}{WRITE}"), None).unwrap().warnings;
    let hook = all.iter().find(|w| w.path.starts_with(b"a")).unwrap();
    assert!(
        hook.why.contains("\\x1b[2J") && !hook.why.contains('\u{1b}'),
        "{hook:?}"
    );
}

/// The main thread of the program as it ships looks like this to Cedar.
#[test]
fn the_check_does_not_need_the_stack_of_its_caller() {
    let t = Temp::new();
    t.put("upper/a", "x");
    let small = std::thread::Builder::new().stack_size(90 << 10);
    let result = std::thread::scope(|scope| {
        let thread = small.spawn_scoped(scope, || t.with(&format!("{GRANT}{WRITE}"), None).is_ok());
        thread.unwrap().join().unwrap()
    });
    assert!(result);
}
