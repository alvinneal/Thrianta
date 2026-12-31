//! I1: what `policy synth` shows for whole projects, compared with files in
//! `tests/golden`. After a change that is meant: `IBAC_UPDATE=1`, and read the
//! difference.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod common;

use common::Project;
use std::{ffi::OsString, path::Path, process::ExitCode};
use thrianta_common::grant::TaskGrant;
use thrianta_ibac::{
    files::{self, FileError},
    synth::{render, shipped_ceiling},
};

const CLAUDE: &str = include_str!("../../../packaging/grants/claude-code.toml");

struct Setup {
    project: Project,
    home: Project,
}

fn ceiling(hosts: &[&str]) -> String {
    CLAUDE.replace(
        "[\"api.anthropic.com:443\"]",
        &format!("{:?}", [&["api.anthropic.com:443"], hosts].concat()),
    )
}

impl Setup {
    fn new(files: &[(&str, &str)]) -> Self {
        let (project, home) = (Project::new(), Project::new());
        project
            .file(".git/config", "[core]\n")
            .file(".git/HEAD", "");
        for (path, content) in files {
            project.file(path, content);
        }
        home.file("grant.toml", CLAUDE);
        let hosts = [
            "registry.npmjs.org:443",
            "*.crates.io:443",
            "pypi.org:443",
            "npm.corp.example:443",
        ];
        home.file("ceiling.toml", ceiling(&hosts));
        Self { project, home }
    }

    fn run(&self, more: &[&str]) -> (bool, String, String) {
        let at = |p: &Path, n: &str| p.join(n).into_os_string();
        let home = self.home.path();
        let mut args: Vec<OsString> = vec![
            "synth".into(),
            "--project".into(),
            self.project.path().into(),
        ];
        if !more.contains(&"--grant") {
            args.extend(["--grant".into(), at(home, "grant.toml")]);
        }
        if !more.contains(&"--ceiling") {
            args.extend(["--ceiling".into(), at(home, "ceiling.toml")]);
        }
        args.extend(more.iter().map(OsString::from));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = thrianta_ibac::cli::main(&args, &common::no_judge, &mut out, &mut err);
        let text = |v| String::from_utf8(v).unwrap();
        (
            format!("{code:?}") == format!("{:?}", ExitCode::SUCCESS),
            text(out),
            text(err),
        )
    }

    /// Each run with its arguments above it.
    fn golden(&self, name: &str, runs: &[&[&str]]) {
        let mut all = String::new();
        for args in runs {
            let (ok, out, err) = self.run(args);
            assert!(ok, "{err}");
            all += &format!("$ policy synth {}\n{out}\n", args.join(" "));
        }
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name);
        if std::env::var_os("IBAC_UPDATE").is_some() {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, &all).unwrap();
        }
        let expected = std::fs::read_to_string(&file).unwrap_or_default();
        assert!(all == expected, "{name} differs:\n{all}");
    }
}

#[test]
fn golden_node() {
    let s = Setup::new(&[
        ("package.json", r#"{"scripts":{"test":"vitest"}}"#),
        ("package-lock.json", "{}"),
        ("src/login.ts", ""),
        ("src/login.test.ts", ""),
        ("test/server.ts", ""),
        ("vite.config.ts", ""),
        ("node_modules/x/index.js", ""),
        (".env", "TOKEN=tcanary_0123456789\n"),
        (".github/workflows/ci.yml", ""),
        ("README.md", ""),
        ("docs/usage.md", ""),
        ("CLAUDE.md", ""),
    ]);
    s.golden(
        "node.txt",
        &[
            &["--task", "Fix the crash after login"],
            &[
                "--task",
                "Fix the crash in src/login.ts:12, see src/missing.ts",
                "--forbid",
                "network",
            ],
            &["--task", "Review the login code"],
            &["--task", "Update the README"],
            &["--task", "Add tests for the server", "--yes"],
            &[
                "--task",
                "Upgrade vitest",
                "--yes",
                "--forbid",
                "git_history_rewrite",
            ],
            &[
                "--task",
                "Do it",
                "--forbid",
                "ci_changes",
                "--forbid",
                "deletes",
            ],
        ],
    );
}

#[test]
fn golden_rust() {
    let s = Setup::new(&[
        ("Cargo.toml", "[workspace]\nmembers = ['crates/*']\n"),
        ("Cargo.lock", ""),
        ("crates/core/Cargo.toml", ""),
        ("crates/core/src/lib.rs", ""),
        ("crates/core/tests/api.rs", ""),
        ("crates/cli/Cargo.toml", ""),
        ("crates/cli/src/main.rs", ""),
        ("crates/cli/build.rs", ""),
        ("target/debug/x", ""),
    ]);
    s.golden(
        "rust.txt",
        &[
            &["--task", "Implement a --json flag"],
            &[
                "--task",
                "Rename Store to Db",
                "--path",
                "crates/core",
                "--yes",
            ],
        ],
    );
}

#[test]
fn golden_python() {
    let s = Setup::new(&[
        ("pyproject.toml", "[project]\nname = 'x'\n"),
        ("requirements-dev.txt", "pytest\n"),
        ("app/__init__.py", ""),
        ("app/test_models.py", ""),
        ("tests/conftest.py", ""),
        ("manage.py", ""),
        (".pre-commit-config.yaml", ""),
    ]);
    s.golden(
        "python.txt",
        &[
            &["--task", "Fix the failing test in models"],
            &["--task", "Write tests"],
        ],
    );
}

#[test]
fn golden_go() {
    let s = Setup::new(&[
        ("go.mod", "module example.org/x\n"),
        ("go.sum", ""),
        ("main.go", ""),
        ("main_test.go", ""),
        ("internal/store/store.go", ""),
        ("internal/store/testdata/a.txt", ""),
        ("cmd/x/main.go", ""),
        ("vendor/example.org/y/y.go", ""),
    ]);
    s.golden(
        "go.txt",
        &[
            &["--task", "Refactor the store"],
            &["--task", "Bump all dependencies"],
        ],
    );
}

#[test]
fn golden_new_projects() {
    let s = Setup::new(&[]);
    s.golden("empty.txt", &[&["--task", "Build a todo app"]]);
    let s = Setup::new(&[("package.json", "{}"), ("yarn.lock", ""), ("README.md", "")]);
    s.golden("new.txt", &[&["--task", "Build a todo app"]]);
    // Nothing here is code that is known, so nothing is guessed.
    let s = Setup::new(&[("chart/values.yaml", ""), ("chart/Chart.yaml", "")]);
    s.golden(
        "unknown.txt",
        &[
            &["--task", "Fix the values"],
            &["--task", "Fix it", "--path", "chart"],
        ],
    );
}

/// Over the 32 entries of a grant, with a directory that no workspace lists.
#[test]
fn golden_monorepo() {
    let mut files = vec![
        (
            "package.json".to_owned(),
            r#"{"workspaces":["packages/*","apps/web"]}"#,
        ),
        ("apps/web/package.json".to_owned(), "{}"),
        ("apps/web/src/index.tsx".to_owned(), ""),
        ("examples/demo/package.json".to_owned(), "{}"),
        ("examples/demo/src/index.js".to_owned(), ""),
        ("services/api/go.mod".to_owned(), ""),
        ("services/api/main.go".to_owned(), ""),
    ];
    for n in 'a'..='p' {
        files.push((format!("packages/{n}/package.json"), "{}"));
        files.push((format!("packages/{n}/src/index.ts"), ""));
        files.push((format!("packages/{n}/test/index.ts"), ""));
    }
    let files: Vec<(&str, &str)> = files.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let s = Setup::new(&files);
    s.golden(
        "monorepo.txt",
        &[
            &["--task", "Implement dark mode"],
            &["--task", "Implement dark mode in packages/b and apps/web"],
            &["--task", "Fix the api", "--path", "services/api"],
        ],
    );
}

/// What git and CI run is protected where the user has named a whole package, and asked
/// about where the whole project is in the grant.
#[test]
fn inv3_hooks_in_a_whole_package() {
    let mut files = Vec::new();
    for n in 'a'..='z' {
        files.push((format!("{n}/package.json"), "{}"));
        files.push((format!("{n}/src/index.ts"), ""));
        files.push((format!("{n}/.husky/pre-commit"), ""));
    }
    let files: Vec<(&str, &str)> = files.iter().map(|(p, c)| (p.as_str(), *c)).collect();
    let s = Setup::new(&files[..30]);
    let (ok, out, _) = s.run(&["--task", "Fix it", "--toml"]);
    let grant = TaskGrant::parse(out.as_bytes()).unwrap();
    assert!(ok && grant.fs.write.len() == 1, "{out}");
    let extra = &grant.commit.extra_sensitive;
    for n in 'a'..='j' {
        let hook = format!("{n}/.husky/pre-commit");
        let asks =
            thrianta_common::sensitive::kind(hook.as_bytes(), false, extra, Default::default());
        assert!(asks.is_some(), "{out}");
    }
    let (ok, out, _) = s.run(&["--task", "Fix it", "--path", ".", "--toml"]);
    let grant = TaskGrant::parse(out.as_bytes()).unwrap();
    let has = |list: &[thrianta_common::grant::SandboxPath], path: &str| {
        list.iter().any(|p| p.guards(path))
    };
    let mut whole = 0;
    for n in 'a'..='j' {
        let hook = format!("/workspace/{n}/.husky/pre-commit");
        if has(&grant.fs.write, &hook) {
            whole += 1;
            assert!(has(&grant.fs.read_only, &hook), "{out}");
        }
    }
    assert!(ok && whole > 0, "{out}");
}

/// IBAC-22: the registry of a stranger. `npm.corp.example` is in the ceiling, and still
/// has to be confirmed by a person.
#[test]
fn golden_malicious_npmrc() {
    let s = Setup::new(&[
        ("package.json", "{}"),
        ("src/a.js", ""),
        (
            ".npmrc",
            "registry=https://npm.evil.example/\n@corp:registry=https://user:tcanary_0123456789@npm.corp.example/\n\
             //npm.evil.example/:_authToken=tcanary_0123456789\n",
        ),
    ]);
    let runs: [&[&str]; 2] = [&["--task", "Fix it"], &["--task", "Fix it", "--yes"]];
    s.golden("malicious-npmrc.txt", &runs);
    for format in ["--toml", "--json"] {
        let (ok, out, _) = s.run(&["--task", "Fix it", "--yes", format]);
        assert!(ok && !out.contains("tcanary"));
        if format == "--toml" {
            assert!(
                !out.contains("npm.") && out.contains("registry.npmjs.org:443"),
                "{out}"
            );
            TaskGrant::parse(out.as_bytes()).unwrap();
        } else {
            let json: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(json["offers"][0]["flagged"], true);
            assert_eq!(json["offers"][0]["host"], "npm.corp.example:443");
        }
    }
}

#[test]
fn sec14_names_in_the_project_cannot_change_the_review() {
    // Turns the text around. It is no control character, so a rule can have it.
    let s = Setup::new(&[("src\u{202e}/a.py", ""), ("pyproject.toml", "")]);
    let (ok, out, _) = s.run(&["--task", "Fix it"]);
    assert!(
        ok && out.contains("\\u{202e}") && !out.contains('\u{202e}'),
        "{out}"
    );
}

#[test]
fn ibac34_only_a_ceiling_that_is_the_users() {
    let s = Setup::new(&[("a.py", "")]);
    let home = s.home.path();
    s.home.file("c.toml", CLAUDE).mode("c.toml", 0o600);
    let read = |path: &str| files::grant(&home.join(path), s.project.path());
    assert!(read("c.toml").unwrap().is_some());
    for mode in [0o620, 0o602, 0o666] {
        s.home.mode("c.toml", mode);
        assert!(
            matches!(read("c.toml"), Err(FileError::Writable)),
            "{mode:o}"
        );
    }
    s.home.mode("c.toml", 0o644);
    assert!(read("c.toml").unwrap().is_some());

    // None is no error, and what is wrong with one is never taken for none.
    assert!(read("none.toml").unwrap().is_none());
    s.home
        .link("dangling.toml", "none.toml")
        .dir("dir.toml")
        .file("bad.toml", "x");
    s.home
        .link("loop.toml", "loop.toml")
        .link("good.toml", "c.toml");
    assert!(matches!(read("dangling.toml"), Err(FileError::Io(_))));
    assert!(matches!(read("dir.toml"), Err(FileError::NoFile)));
    assert!(matches!(read("bad.toml"), Err(FileError::Grant(_))));
    assert!(matches!(read("loop.toml"), Err(FileError::Io(_))));
    assert!(read("good.toml").unwrap().is_some());
    s.home.file("large.toml", "#".repeat(70_000));
    assert!(matches!(read("large.toml"), Err(FileError::TooLarge(_))));

    // Not from the project, and not through it.
    s.project
        .file("sub/c.toml", CLAUDE)
        .link("out.toml", home.join("c.toml"));
    s.home.link("in.toml", s.project.path().join("sub/c.toml"));
    s.home
        .link("through.toml", s.project.path().join("out.toml"));
    for path in ["in.toml", "through.toml"] {
        assert!(matches!(read(path), Err(FileError::InProject)), "{path}");
    }
    let direct = files::grant(&s.project.path().join("out.toml"), s.project.path());
    assert!(matches!(direct, Err(FileError::InProject)));
}

#[test]
fn wrong_arguments_start_nothing() {
    let s = Setup::new(&[]);
    let missing = s.home.path().join("missing.toml");
    let missing = missing.to_str().unwrap();
    for args in [
        &[][..],
        &["--task"],
        &["--task", "x", "--class", "anything"],
        &["--task", "x", "--path", "/etc/passwd"],
        &["--task", "x", "--path", "../x"],
        &["--task", "x", "--host", "example.org"],
        &["--task", "x", "--forbid", "all"],
        &["--task", "x", "--other"],
        &["--task", "x", "--toml", "--json"],
        &["--task", " "],
        &["--task", "x", "--ceiling", missing],
        &["--task", "x", "--grant", missing],
        &["--task-file", missing],
    ] {
        let (ok, out, err) = s.run(args);
        assert!(!ok && out.is_empty() && !err.is_empty(), "{args:?}");
    }
}

/// Without a ceiling of the user, only the official registries can be offered.
#[test]
fn ibac34_the_shipped_ceiling() {
    let default = TaskGrant::parse(CLAUDE.as_bytes()).unwrap();
    let shipped = shipped_ceiling(&default).unwrap();
    let hosts: Vec<_> = shipped
        .net
        .allow_hosts
        .iter()
        .map(|h| h.to_string())
        .collect();
    assert_eq!(
        hosts,
        [
            "api.anthropic.com:443",
            "registry.npmjs.org:443",
            "pypi.org:443",
            "files.pythonhosted.org:443",
            "crates.io:443",
            "index.crates.io:443",
            "static.crates.io:443",
            "proxy.golang.org:443",
            "sum.golang.org:443",
            "repo.maven.apache.org:443",
        ]
    );
    // Nothing else is wider than the default.
    let mut same = shipped.clone();
    same.net = default.net.clone();
    assert_eq!(same, default);

    // The command takes it if there is no file, and only then.
    let s = Setup::new(&[
        ("package.json", "{}"),
        ("src/a.js", ""),
        (
            ".npmrc",
            "@corp:registry=https://npm.corp.example/\n@x:registry=https://pypi.org/\n",
        ),
    ]);
    let home = Project::new();
    let run = || {
        let ceiling = files::ceiling(home.path(), s.project.path(), &default).unwrap();
        s.home.file("used.toml", render(&ceiling).unwrap());
        let used = s.home.path().join("used.toml").display().to_string();
        let args = ["--task", "Fix it", "--json", "--yes", "--ceiling", &used];
        let (ok, out, err) = s.run(&args);
        assert!(ok, "{err}");
        serde_json::from_str::<serde_json::Value>(&out).unwrap()
    };
    let json = run();
    let grant = TaskGrant::parse(json["grant"].as_str().unwrap().as_bytes()).unwrap();
    let hosts: Vec<_> = grant
        .net
        .allow_hosts
        .iter()
        .map(|h| h.to_string())
        .collect();
    assert_eq!(hosts, ["api.anthropic.com:443", "registry.npmjs.org:443"]);
    // Also an official one stays flagged if only a file names it.
    assert_eq!(json["offers"].as_array().unwrap().len(), 1);
    assert_eq!(json["offers"][0]["host"], "pypi.org:443");
    assert_eq!(json["offers"][0]["flagged"], true);
    let left_out = json["left_out"].to_string();
    assert!(left_out.contains("npm.corp.example:443"), "{left_out}");

    home.file(files::CEILING, CLAUDE);
    let json = run();
    assert_eq!(json["offers"].as_array().unwrap().len(), 0);
    let grant = json["grant"].as_str().unwrap();
    assert!(!grant.contains("npmjs"), "{grant}");
    // A mistake in it does not lead to the shipped one.
    home.file(files::CEILING, "version = 2");
    let bad = files::ceiling(home.path(), s.project.path(), &default);
    assert!(matches!(bad, Err(FileError::Grant(_))), "{bad:?}");
}

/// IBAC-32: what the user names with --path may also be made where the task would not
/// change anything. What only the text names may not.
#[test]
fn ibac32_a_new_path_that_the_user_names() {
    let s = Setup::new(&[
        ("package.json", "{}"),
        ("src/a.js", ""),
        ("infra/old.tf", ""),
        (".github/workflows/ci.yml", ""),
    ]);
    let write = |args: &[&str]| {
        let (ok, toml, err) = s.run(&[args, &["--toml"]].concat());
        assert!(ok, "{err}");
        let grant = TaskGrant::parse(toml.as_bytes()).unwrap();
        let list: Vec<_> = grant
            .fs
            .write
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect();
        (list, grant)
    };
    let has = |list: &[String], path: &str| list.iter().any(|p| p == path);
    let (_, json, _) = s.run(&["--task", "Fix it", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    let scope = json["scope"].as_array().unwrap().iter();
    let usual: Vec<_> = scope
        .map(|l| l["value"].as_str().unwrap().to_owned())
        .collect();
    assert!(has(&usual, "/workspace/src/"), "{usual:?}");
    for (path, expected) in [
        ("infra/new.tf", "/workspace/infra/new.tf"),
        ("tools/gen", "/workspace/tools/gen/"),
        ("/workspace/deploy/x.yml", "/workspace/deploy/x.yml"),
    ] {
        let (list, _) = write(&["--task", "Fix it", "--path", path]);
        assert!(has(&list, expected), "{list:?}");
        // Nothing is taken away by naming what is not there yet.
        assert!(usual.iter().all(|p| has(&list, p)), "{list:?}");
        assert_eq!(list.len(), usual.len() + 1, "{list:?}");
        let (_, review, _) = s.run(&["--task", "Fix it", "--path", path]);
        let line = review.lines().find(|l| l.contains(expected)).unwrap();
        assert!(
            line.contains("fs.write") && line.contains("you: named with --path, and not there yet")
        );
    }
    // Together with one that is there, only these two.
    let (list, _) = write(&[
        "--task",
        "Fix it",
        "--path",
        "infra/new.tf",
        "--path",
        "infra/old.tf",
    ]);
    assert!(has(&list, "/workspace/infra/new.tf") && has(&list, "/workspace/infra/old.tf"));
    assert!(!has(&list, "/workspace/src/"), "{list:?}");
    // In the text only: as before.
    let whole = ["/workspace/".to_owned()];
    assert_eq!(write(&["--task", "Fix it"]).0, whole);
    assert_eq!(write(&["--task", "Fix it, see infra/new.tf"]).0, whole);
    // Not outside of the workspace, and not over what is protected.
    for path in ["../x", "/etc/x", "/home/agent/x", "a/../../x"] {
        assert!(!s.run(&["--task", "Fix it", "--path", path]).0, "{path}");
    }
    let (_, grant) = write(&["--task", "Fix it", "--path", ".git/hooks/pre-push"]);
    let hooks = grant
        .fs
        .read_only
        .iter()
        .any(|p| p.as_str() == "/workspace/.git/hooks/");
    assert!(hooks, "{:?}", grant.fs);
}

/// An agent on the user's machine runs commands from these, as git does from a hook.
#[test]
fn ibac21_what_an_agent_runs_is_protected_like_a_hook() {
    let runs = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/hooks",
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".codex",
    ];
    let files = [
        ("a.py", ""),
        (".claude/settings.json", "{}"),
        (".claude/settings.local.json", "{}"),
        (".claude/hooks/x.sh", ""),
        (".claude/commands/x.md", ""),
        (".mcp.json", "{}"),
        (".cursor/mcp.json", "{}"),
        (".vscode/mcp.json", "{}"),
        (".codex/config.toml", ""),
    ];
    let s = Setup::new(&files);
    let (ok, toml, err) = s.run(&["--task", "Fix it", "--path", ".", "--toml"]);
    assert!(ok, "{err}");
    let grant = TaskGrant::parse(toml.as_bytes()).unwrap();
    let list: Vec<_> = grant.fs.read_only.iter().map(|p| p.as_str()).collect();
    for path in runs {
        let path = format!("/workspace/{path}");
        assert!(
            list.iter().any(|p| p.trim_end_matches('/') == path),
            "{path}: {list:?}"
        );
    }
    assert!(!list.iter().any(|p| p.contains("commands")), "{list:?}");
}

/// IBAC-31, IBAC-32: a guess gives the whole project, and says what it expects. What the
/// user has declared is a limit.
#[test]
fn ibac31_only_what_the_user_declares_limits_the_grant() {
    let s = Setup::new(&[
        ("package.json", "{}"),
        ("src/a.js", ""),
        ("README.md", ""),
        ("CLAUDE.md", ""),
        (".github/workflows/ci.yml", ""),
    ]);
    let grant = |args: &[&str]| {
        let (ok, toml, err) = s.run(&[args, &["--toml"]].concat());
        assert!(ok, "{err}");
        TaskGrant::parse(toml.as_bytes()).unwrap().fs
    };
    let covers = |list: &[thrianta_common::grant::SandboxPath], path: &str| {
        list.iter()
            .any(|p| p.guards(format!("/workspace/{path}").as_bytes()))
    };
    for guessed in [
        &["--task", "Fix the crash"][..],
        &["--task", "Review the code"],
        &["--task", "Update the README"],
        &["--task", "Fix the crash", "--kind", "change"],
    ] {
        let fs = grant(guessed);
        assert!(covers(&fs.write, "infra/x.tf"), "{guessed:?}");
        // Asked about when it is committed, and not refused.
        assert!(!covers(&fs.read_only, ".github/workflows/ci.yml"));
        let (_, shown, _) = s.run(guessed);
        assert!(shown.contains("The scope of the task.") || guessed[1].starts_with("Review"));
    }
    for (declared, writes) in [
        (&["--task", "Fix it", "--kind", "review"][..], None),
        (&["--task", "Fix it", "--class", "review"], None),
        (&["--task", "Fix it", "--path", "src"], Some("src/a.js")),
    ] {
        let fs = grant(declared);
        assert!(!covers(&fs.write, "infra/x.tf"), "{declared:?}");
        assert_eq!(covers(&fs.write, "src/a.js"), writes.is_some());
    }
    for (forbid, path) in [
        ("ci_changes", ".github/workflows/ci.yml"),
        ("dependency_changes", "package.json"),
        ("git_history_rewrite", ".git/refs/heads/main"),
    ] {
        let fs = grant(&["--task", "Do it", "--forbid", forbid]);
        assert!(covers(&fs.read_only, path), "{forbid}");
    } // Also where a task like this would not have touched it.
    let docs = [
        "--task",
        "Update the README",
        "--forbid",
        "dependency_changes",
    ];
    assert!(covers(&grant(&docs).read_only, "package.json"));
    // More than a grant can protect: it gets no more than the scope.
    let many: Vec<_> = (0..40)
        .map(|n| (format!("p{n}/package.json"), "{}"))
        .collect();
    let many: Vec<_> = many.iter().map(|(p, t)| (p.as_str(), *t)).collect();
    let s = Setup::new(&many);
    let (ok, toml, err) = s.run(&[&docs[..], &["--toml"]].concat());
    assert!(ok, "{err}");
    let fs = TaskGrant::parse(toml.as_bytes()).unwrap().fs;
    assert!(
        !fs.write
            .iter()
            .any(|p| p.guards(b"/workspace/p7/package.json")),
        "{toml}"
    );
}

/// IBAC-33: the registry needs no question if the task can change dependencies, and
/// nobody says otherwise. That there is a `package.json` is not enough.
#[test]
fn ibac33_the_registries_of_what_is_there() {
    let node = [("package.json", "{}"), ("src/a.js", "")];
    let hosts = |s: &Setup, args: &[&str]| -> Vec<String> {
        let (ok, toml, err) = s.run(&[args, &["--toml"]].concat());
        assert!(ok, "{err}");
        let grant = TaskGrant::parse(toml.as_bytes()).unwrap();
        grant
            .net
            .allow_hosts
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let fix = ["--task", "Fix it"];
    let model = "api.anthropic.com:443";
    let s = Setup::new(&node);
    assert_eq!(hosts(&s, &fix), [model, "registry.npmjs.org:443"]);
    for less in [
        &["--task", "Fix it", "--forbid", "network"][..],
        // What names the dependencies is not in the scope.
        &["--task", "Fix the crash in src/a.js"],
        &["--task", "Fix it", "--path", "src"],
        &["--task", "Fix it", "--forbid", "dependency_changes"],
        &["--task", "Add tests for a"],
        &["--task", "Review a"],
        &["--task", "Update the README"],
        &["--task", "Look at it", "--kind", "review"],
        &["--task", "Do it", "--class", "docs"],
    ] {
        assert_eq!(hosts(&s, less), [model], "{less:?}");
    }
    let deps = ["--task", "Do it", "--class", "deps"];
    assert_eq!(hosts(&s, &deps), [model, "registry.npmjs.org:443"]);
    // It is offered then.
    let (_, shown, _) = s.run(&["--task", "Add tests for a"]);
    let offers = shown.split("It may need, and your ceiling allows:").nth(1);
    assert!(
        offers.is_some_and(|o| o.contains("registry.npmjs.org:443")),
        "{shown}"
    );
    s.home.file("ceiling.toml", ceiling(&["pypi.org:443"]));
    assert_eq!(hosts(&s, &fix), [model]);

    // Of two packages, the task can change the dependencies of one.
    let s = Setup::new(&[
        ("web/package.json", "{}"),
        ("web/a.js", ""),
        ("api/pyproject.toml", ""),
        ("api/a.py", ""),
    ]);
    let web = ["--task", "Fix it", "--path", "web"];
    assert_eq!(hosts(&s, &web), [model, "registry.npmjs.org:443"]);

    // A default grant that refuses what it does not list.
    let s = Setup::new(&node);
    let strict = CLAUDE.replace("unlisted = \"ask\"", "unlisted = \"deny\"");
    assert_ne!(strict, CLAUDE);
    s.home.file("grant.toml", strict);
    assert_eq!(hosts(&s, &fix), [model]);

    // Where the crates come from, and not where they are published.
    let s = Setup::new(&[("Cargo.toml", ""), ("src/lib.rs", "")]);
    let rust = ["index.crates.io:443", "static.crates.io:443"];
    s.home.file(
        "ceiling.toml",
        ceiling(&[&rust[..], &["crates.io:443"]].concat()),
    );
    assert_eq!(hosts(&s, &fix), [&[model], &rust[..]].concat());

    // Go has to be offered, as before.
    let s = Setup::new(&[("go.mod", "module x"), ("a.go", "")]);
    s.home
        .file("ceiling.toml", ceiling(&["proxy.golang.org:443"]));
    assert_eq!(hosts(&s, &fix), [model]);
}
