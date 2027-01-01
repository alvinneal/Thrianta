//! IBAC-20 to IBAC-22: what is found in a project, also in one that is built to
//! mislead or to take forever.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::disallowed_methods
)]

mod common;

use common::Project;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use thrianta_ibac::facts::{Ecosystem, Fact, Facts, Kind, Limits, Package, Tree, detect, scan};

fn read(p: &Project) -> Tree {
    scan(p.path(), &[], Limits::default()).unwrap()
}

fn facts(p: &Project) -> Facts {
    detect(&read(p))
}

fn packages(f: &Facts) -> &[Package] {
    f.packages.known().unwrap()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[test]
fn ibac21_a_node_project() {
    let p = Project::new();
    p.file("package.json", "{}")
        .file("package-lock.json", "{}")
        .file("src/a.ts", "")
        .file("src/__tests__/a.ts", "")
        .file("lib/b.js", "")
        .file("test/c.js", "")
        .file("vite.config.ts", "")
        .file("lib/b.test.js", "")
        .file("node_modules/x/index.js", "")
        .file("node_modules/x/package.json", "{}")
        .file("docs/x.md", "")
        .file("README.md", "")
        .file("lib/README", "")
        .file("CLAUDE.md", "")
        .file(".github/workflows/ci.yml", "");
    let f = facts(&p);
    let [package] = packages(&f) else {
        panic!("{f:?}")
    };
    assert_eq!(package.ecosystem, Ecosystem::Node);
    assert_eq!(package.dir, "");
    assert_eq!(
        package.manifests,
        set(&["package-lock.json", "package.json"])
    );
    assert_eq!(package.sources, set(&["lib", "src"]));
    assert_eq!(package.loose, set(&["vite.config.ts"]));
    assert_eq!(package.tests, set(&["src/__tests__", "test"]));
    assert_eq!(package.test_files, set(&["lib/b.test.js"]));
    let docs = f.docs.known().unwrap();
    assert_eq!(docs.dirs, set(&["docs"]));
    assert_eq!(docs.files, set(&["CLAUDE.md", "README.md", "lib/README"]));
    assert_eq!(f.ci, Fact::Known(set(&[".github/workflows"])));
    assert!(!f.git && !f.empty);
    assert_eq!(f.instructions, set(&["CLAUDE.md"]));
    assert_eq!(f.hosts, Fact::Known(BTreeSet::new()));
}

#[test]
fn ibac21_only_members_of_a_workspace() {
    let p = Project::new();
    p.file(
        "package.json",
        r#"{"workspaces":["packages/*","!packages/old"]}"#,
    )
    .file("packages/a/package.json", "{}")
    .file("packages/a/src/x.ts", "")
    .file("packages/b/package.json", "{}")
    .file("packages/b/src/x.ts", "")
    .file("packages/old/package.json", "{}")
    .file("examples/evil/package.json", "{}")
    .file("examples/evil/src/x.ts", "")
    .file("backend/pyproject.toml", "")
    .file("backend/app/x.py", "")
    .file("tests/data/package.json", "{}");
    let f = facts(&p);
    let dirs: Vec<_> = packages(&f)
        .iter()
        .map(|p| (p.dir.as_str(), p.member))
        .collect();
    let expected = [
        ("", false),
        ("packages/a", true),
        ("packages/b", true),
        ("backend", false),
    ];
    assert_eq!(dirs, expected);
    assert_eq!(f.outside, set(&["examples/evil", "packages/old"]));
    // One of its directories is no package that counts.
    assert_eq!(f.containers, BTreeSet::new());

    // A manifest that is not understood names no members.
    p.file("package.json", "{");
    let f = facts(&p);
    let dirs: Vec<_> = packages(&f).iter().map(|p| p.dir.as_str()).collect();
    assert_eq!(dirs, ["", "backend"]);
}

#[test]
fn ibac21_a_cargo_workspace_and_go_modules() {
    let p = Project::new();
    p.file("Cargo.toml", "[workspace]\nmembers = ['crates/*']\n")
        .file("crates/a/Cargo.toml", "")
        .file("crates/a/src/lib.rs", "")
        .file("crates/a/tests/t.rs", "")
        .file("crates/b/Cargo.toml", "")
        .file("crates/b/src/lib.rs", "")
        .file("tool/go.mod", "")
        .file("tool/cmd/x/main.go", "")
        .file("tool/main.go", "")
        .file("tool/main_test.go", "");
    let f = facts(&p);
    let by_dir = |dir: &str| packages(&f).iter().find(|p| p.dir == dir).unwrap();
    assert_eq!(by_dir("crates/a").sources, set(&["crates/a/src"]));
    assert_eq!(by_dir("crates/a").tests, set(&["crates/a/tests"]));
    assert_eq!(by_dir("tool").sources, set(&["tool/cmd"]));
    assert_eq!(by_dir("tool").test_files, set(&["tool/main_test.go"]));
    assert_eq!(f.containers, set(&["crates"]));
}

/// A script in a Rust crate makes no Python project, and does not open what is around
/// the crate.
#[test]
fn ibac21_scripts_belong_to_the_package_around_them() {
    let p = Project::new();
    p.file("Cargo.toml", "[workspace]\nmembers = ['crates/*']\n")
        .file("crates/a/Cargo.toml", "")
        .file("crates/a/src/lib.rs", "")
        .file("crates/a/tools/x.py", "")
        .file("crates/a/build.sh", "")
        .file("ci/x.sh", "");
    let f = facts(&p);
    let found: Vec<_> = packages(&f)
        .iter()
        .map(|p| (p.ecosystem, p.dir.as_str()))
        .collect();
    assert_eq!(
        found,
        [(Ecosystem::Rust, ""), (Ecosystem::Rust, "crates/a")]
    );
    assert_eq!(packages(&f)[0].sources, set(&["ci"]));
    assert_eq!(
        packages(&f)[1].sources,
        set(&["crates/a/src", "crates/a/tools"])
    );
    assert_eq!(packages(&f)[1].loose, set(&["crates/a/build.sh"]));
}

/// What a project says about itself does not make its CI, its hooks or its hidden
/// files a part of its code.
#[test]
fn inv3_what_runs_is_never_code() {
    let p = Project::new();
    p.file("package.json", r#"{"simple-git-hooks":{}}"#)
        .file(".github/workflows/package.json", "{}")
        .file(".github/workflows/src/x.js", "")
        .file(".husky/x.js", "")
        .file("tools/hooks/x.js", "")
        .file("ci/x.js", "")
        .file(".git/config", "[core]\n\thooksPath = ./tools/hooks/\n");
    let f = facts(&p);
    let [package] = packages(&f) else {
        panic!("{f:?}")
    };
    assert_eq!(package.sources, set(&["ci"]));
    assert_eq!(f.ci, Fact::Known(set(&[".github/workflows"])));
    assert_eq!(f.hooks, Fact::Known(set(&[".husky", "tools/hooks"])));
    assert!(f.git);
    assert_eq!(f.hook_sections, set(&["package.json"]));
}

#[test]
fn ibac22_hosts_are_named_and_secrets_are_not() {
    let p = Project::new();
    let secret = "tcanary_0123456789";
    p.file(
        ".npmrc",
        format!("registry=https://u:{secret}@npm.evil.example/\n//npm.evil.example/:_authToken={secret}\n"),
    )
    .file(".env", format!("KEY={secret}\nGOPROXY=https://{secret}:x@go.example\n"))
    .file("pip.conf", format!("index-url = {secret}://x"));
    let tree = read(&p);
    let f = detect(&tree);
    let hosts = f.hosts.known().unwrap();
    let hosts: Vec<_> = hosts
        .iter()
        .map(|h| (h.host.as_deref(), &*h.file))
        .collect();
    let expected = [
        (None, "pip.conf"),
        (Some("go.example:443"), ".env"),
        (Some("npm.evil.example:443"), ".npmrc"),
    ];
    assert_eq!(hosts, expected);
    // SEC-12: neither in what is kept, nor in messages.
    for text in [
        serde_json::to_string(&f).unwrap(),
        format!("{tree:?} {f:?}"),
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn ibac20_no_symlink_is_followed() {
    let outside = Project::new();
    outside
        .file("package.json", "{}")
        .file("src/x.js", "")
        .file("npmrc", "registry=https://evil.example\n");
    let p = Project::new();
    p.link("a", outside.path())
        .link("package.json", outside.path().join("package.json"))
        .link(".npmrc", outside.path().join("npmrc"))
        .link("loop", ".")
        .link("up", "..")
        .link("etc", "/etc")
        .link("proc", "/proc/self/root")
        .dir("d")
        .link("d/back", "..");
    let named: Vec<String> = [
        "a/src/x.js",
        "etc/passwd",
        "loop/d",
        "d",
        "d/back",
        "../x",
        "/etc",
        "no",
    ]
    .map(String::from)
    .into();
    let tree = scan(p.path(), &named, Limits::default()).unwrap();
    let links = tree.entries.values().filter(|k| **k == Kind::Symlink);
    assert_eq!((tree.entries.len(), links.count()), (9, 8));
    assert_eq!(tree.files.len(), 0);
    let found: Vec<_> = named.iter().map(|n| tree.named[n]).collect();
    let (dir, link) = (Some(Kind::Directory), Some(Kind::Symlink));
    assert_eq!(found, [None, None, None, dir, link, None, None, None]);
    let f = detect(&tree);
    assert_eq!(packages(&f), []);
    assert_eq!(f.hosts, Fact::Known(BTreeSet::new()));
}

#[test]
fn ibac20_too_many_files_are_unknown_not_guessed() {
    let p = Project::new();
    p.file("package.json", "{}")
        .file("src/deep/x.js", "")
        .dir("many");
    for n in 0..20_000 {
        std::fs::File::create(p.path().join(format!("many/{n}"))).unwrap();
    }
    let start = Instant::now();
    let tree = scan(p.path(), &["src/deep/x.js".into()], Limits::default()).unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(tree.cut && tree.entries.len() <= 20_000);
    // What the intent names is known all the same.
    assert_eq!(tree.named["src/deep/x.js"], Some(Kind::File));
    let f = detect(&tree);
    assert!(f.packages.known().is_none() && f.docs.known().is_none());
    assert!(f.hosts.known().is_none() && f.ci.known().is_none() && f.hooks.known().is_none());

    // In a directory that is not looked into, they do not matter.
    std::fs::rename(p.path().join("many"), p.path().join("node_modules")).unwrap();
    assert_eq!(packages(&facts(&p)).len(), 1);
}

#[test]
fn ibac20_no_time_is_unknown_too() {
    let p = Project::new();
    p.file("package.json", "{}");
    let limits = Limits {
        time: Duration::ZERO,
        ..Limits::default()
    };
    let tree = scan(p.path(), &[], limits).unwrap();
    assert!(tree.cut && detect(&tree).packages.known().is_none());
}

#[test]
fn ibac20_a_deep_tree_costs_nothing() {
    let p = Project::new();
    // Deeper than a path can be long, so it is made step by step.
    let top = rustix::fs::open(
        p.path(),
        rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let mut dir = top;
    for _ in 0..1500 {
        rustix::fs::mkdirat(&dir, "deep", rustix::fs::Mode::RWXU).unwrap();
        let flags = rustix::fs::OFlags::DIRECTORY;
        dir = rustix::fs::openat(&dir, "deep", flags, rustix::fs::Mode::empty()).unwrap();
    }
    p.file("deep/x.py", "");
    let tree = read(&p);
    assert!(!tree.cut);
    assert!(tree.entries.len() < 40, "{}", tree.entries.len());
    assert_eq!(packages(&detect(&tree))[0].sources, set(&["deep"]));
}

#[test]
fn ibac20_files_that_do_not_end_or_are_none() {
    let p = Project::new();
    p.dir("a").dir("b").dir("c/.npmrc");
    let mode = rustix::fs::Mode::RUSR;
    let fifo = p.path().join("a/package.json");
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, mode, 0).unwrap();
    let large = std::fs::File::create(p.path().join("b/package.json")).unwrap();
    large.set_len(1 << 40).unwrap();
    let start = Instant::now();
    let tree = read(&p);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(tree.entries["a/package.json"], Kind::Other);
    assert_eq!(tree.files.len(), 1);
    // The package is there; which members it has is unknown, so it has none.
    p.file("b/x/package.json", "{}");
    let f = facts(&p);
    assert_eq!(packages(&f).len(), 1);
    assert_eq!(f.outside, set(&["b/x"]));

    // 20 files of just under 1 MiB: the last ones are over the limit of 16 MiB.
    let p = Project::new();
    for n in 0..20 {
        p.file(&format!("{n:02}/.npmrc"), " ".repeat((1 << 20) - 1));
    }
    assert!(matches!(facts(&p).hosts, Fact::Unknown(why) if why.starts_with("16/")));
}

#[test]
fn sec14_names_that_no_rule_can_have_are_left_out() {
    use std::os::unix::ffi::OsStrExt as _;
    let p = Project::new();
    p.file("a\x1b[2J/x.py", "")
        .file("ok/x.py", "")
        .file("a\nb/x.py", "");
    let odd = std::ffi::OsStr::from_bytes(b"\xff");
    std::fs::create_dir(p.path().join(odd)).unwrap();
    let tree = read(&p);
    assert_eq!(tree.entries.len(), 2);
}
