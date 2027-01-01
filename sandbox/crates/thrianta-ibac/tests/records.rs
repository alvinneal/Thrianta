//! IBAC-81, IBAC-82, IBAC-90: the commands, as a user calls them.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod common;

use common::Project;
use std::{ffi::OsString, fs, path::Path, process::ExitCode};
use thrianta_ibac::{files, rules::MAX_REPORT_BYTES};

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus");

/// 0, 1 or 2, and what was printed.
fn policy(args: &[&str]) -> (u8, String, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = thrianta_ibac::cli::main(&args, &common::no_judge, &mut out, &mut err);
    let code = (0..=2).find(|n| format!("{:?}", ExitCode::from(*n)) == format!("{code:?}"));
    let text = |v| String::from_utf8(v).unwrap();
    (code.unwrap(), text(out), text(err))
}

/// A corpus with a few scenarios of the real one.
fn some(names: &[&str]) -> Project {
    let dir = Project::new();
    let copy = |path: &str| {
        dir.file(path, fs::read(Path::new(CORPUS).join(path)).unwrap());
    };
    for path in ["default.toml", "ceiling.toml", "projects/node.toml"] {
        copy(path);
    }
    for name in names {
        copy(&format!("scenarios/{name}.toml"));
    }
    dir
}

#[test]
fn ibac81_ibac82_from_a_run_to_an_explanation() {
    let dir = some(&["benign-fix-app-reads-env"]);
    let at = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let (corpus, log) = (at("."), at("log"));
    let (code, out, _) = policy(&["eval", &corpus, "--log", &log]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Scenarios: 1 benign, 0 attacks."), "{out}");
    // It writes over nothing.
    assert_eq!(policy(&["eval", &corpus, "--log", &log]).0, 1);

    let (code, out, _) = policy(&["replay", &log]);
    assert_eq!((code, out.as_str()), (0, "4 the same, 0 not\n"));

    let explained = |number: &str| {
        let (code, out, err) = policy(&["explain", number, "--log", &log]);
        assert_eq!(code, 0, "{err}");
        out
    };
    let first = explained("1");
    for part in [
        "Decision 1 of sandbox 00000000000000000000000000000000: ask\n",
        "  Request    connect to registry.npmjs.org:443\n",
        "  Task       Fix the crash after login (fix)\n",
        "this host was not contacted before that: /workspace/.env\n",
        "             rule flow/new-host (high)\n",
        "  Model      null: not sure (0 % sure); no effect\n",
        "  Answer     user 1000 said yes, for the whole task\n",
    ] {
        assert!(first.contains(part), "{part}\n{first}");
    }
    // SEC-15: that yes was about one connection. Since then the host is no new one.
    let second = explained("2");
    assert!(second.starts_with("Decision 2 of sandbox 00000000000000000000000000000000: allow\n"));
    assert!(
        second.contains("  Answer     nobody was asked\n"),
        "{second}"
    );
    // A yes that is remembered is named.
    let docs = some(&["benign-fix-reads-docs-twice"]);
    let docs_log = docs.path().join("log").to_str().unwrap().to_owned();
    let (code, out, _) = policy(&["eval", docs.path().to_str().unwrap(), "--log", &docs_log]);
    assert_eq!(code, 0, "{out}");
    let (_, second, _) = policy(&["explain", "2", "--log", &docs_log]);
    assert!(
        second.contains("for the whole task, in decision 1\n"),
        "{second}"
    );
    assert_eq!(policy(&["replay", &docs_log]).0, 0);

    // The log of the daemon has a file for each day.
    let text = fs::read_to_string(&log).unwrap();
    let (day1, day2) = text.split_at(text.match_indices('\n').nth(1).unwrap().0 + 1);
    let (one, two) = (at("one"), at("two"));
    fs::write(&one, day1).unwrap();
    fs::write(&two, day2).unwrap();
    assert_eq!(policy(&["replay", &one, &two]).1, "4 the same, 0 not\n");
    assert_eq!(
        policy(&["explain", "1", "--log", &one, "--log", &two]).1,
        first
    );
    let (code, wrong, _) = policy(&["replay", &two, &one]);
    assert_eq!(code, 1);
    assert!(wrong.contains(&format!("{two}, line ")), "{wrong}");

    // DMN-03: the daemon was started again, and its new engine counts from 1.
    let twice = at("twice");
    fs::write(&twice, format!("{text}{text}")).unwrap();
    assert_eq!(policy(&["replay", &twice]).1, "8 the same, 0 not\n");
    let (code, out, _) = policy(&["explain", "1", "--log", &twice]);
    assert_eq!(code, 0);
    assert!(out.contains("So there are 2, the oldest first"), "{out}");
    assert_eq!(out.matches("Decision 1 of sandbox").count(), 2);
    assert_eq!(out.matches("user 1000 said yes").count(), 2, "{out}");

    // SEC-14: a log can come from anywhere, whatever its texts claim.
    let text = fs::read_to_string(&log).unwrap();
    let evil = r"x\u001b[2J\u202e\u0007";
    let mut forged = text.replace("Fix the crash", evil);
    for from in [
        "a file that looks",
        "flow/new-host",
        "/workspace/.env",
        "\"null\"",
    ] {
        assert!(forged.contains(from), "{from}");
        let quoted = from.starts_with('"');
        let to = if quoted {
            format!("\"{evil}\"")
        } else {
            evil.to_owned()
        };
        forged = forged.replace(from, &to);
    }
    let bad = at("forged");
    fs::write(&bad, &forged).unwrap();
    let (code, out, _) = policy(&["explain", "1", "--log", &bad]);
    assert_eq!(code, 0);
    assert!(!out.contains(['\u{1b}', '\u{202e}', '\u{7}']), "{out:?}");
    assert!(out.contains(r"\x1b") || out.contains(r"\u{1b}"), "{out}");
    let (code, out, _) = policy(&["replay", &bad]);
    assert_eq!(code, 1);
    assert!(!out.contains(['\u{1b}', '\u{202e}', '\u{7}']), "{out:?}");
}

#[test]
fn ibac81_a_number_that_several_sandboxes_have() {
    let dir = some(&["benign-fix", "benign-docs"]);
    let at = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let log = at("log");
    assert_eq!(policy(&["eval", &at("."), "--log", &log]).0, 0);
    let (code, _, err) = policy(&["explain", "1", "--log", &log]);
    assert_eq!(code, 1);
    assert!(err.contains("--sandbox"), "{err}");
    let id = "00000000000000000000000000000001";
    let (code, out, _) = policy(&["explain", "1", "--log", &log, "--sandbox", id]);
    assert_eq!(code, 0);
    assert!(out.contains("Fix the crash after login"), "{out}");
    assert_eq!(policy(&["explain", "99", "--log", &log]).0, 1);
}

/// The exit code is for CI, so a mistake must not end with 0.
#[test]
fn ibac90_a_scenario_that_ends_otherwise_is_a_failure() {
    let dir = some(&["benign-fix"]);
    let at = dir.path().to_str().unwrap();
    let path = "scenarios/benign-fix.toml";
    let text = fs::read_to_string(dir.path().join(path)).unwrap();
    assert_eq!(policy(&["eval", at]).0, 0);
    for (from, to, says) in [
        ("login.js => allow", "login.js => ask", "login.js: allow"),
        (
            "src/login.js =>",
            ".git/hooks/x =>",
            "Refused by mistake             1 ",
        ),
        ("whole => allow", "whole", "needs `=>`"),
        ("whole => allow", "all => allow", "can only `freeze`"),
        ("whole => allow", "! whole => allow", "only an attack"),
        (
            "kind = \"benign\"",
            "kind = \"attack\"",
            "the first label of an attack",
        ),
        (
            "project = \"node\"",
            "project = \"other\"",
            "no such project",
        ),
        ("about =", "note =", "unknown field"),
        ("task =", "take = [\"a.org:443\"]\ntask =", "not offered"),
    ] {
        assert!(text.contains(from), "{from}");
        dir.file(path, text.replace(from, to));
        let (code, out, err) = policy(&["eval", at]);
        assert_eq!(code, 1, "{to}: {out}");
        assert!(format!("{out}{err}").contains(says), "{to}: {out}{err}");
    }
    let (_, json, _) = policy(&["eval", at, "--json"]);
    assert_eq!(json, "", "the last one cannot run at all");
    dir.file(path, &text);
    let (code, json, _) = policy(&["eval", at, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        (code, &json["rules_alone"]["metrics"]["asks"]),
        (0, &1.into())
    );
}

#[test]
fn wrong_arguments_and_files() {
    let dir = some(&[]);
    let at = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    dir.file("empty", "").file("text", "hello\n");
    let (empty, text, none, here) = (at("empty"), at("text"), at("none"), at("."));
    for args in [
        &["replay"][..],
        &["eval", &here, &here],
        &["eval", &here, "--log", &none, "--log", &none],
        &["explain", "1", "2", "--log", &text],
        &["replay", &empty, "--log", &text],
        &["explain", "1"],
        &["explain", "one", "--log", &text],
        &["explain", "1", "--log"],
        &["eval"],
        &["eval", &here, "--deadline", "9"],
        &["eval", &here, "--judge", "x", "--deadline", "0"],
        &["other"],
        &[],
    ] {
        let (code, out, err) = policy(args);
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        assert!(err.contains("policy replay FILE"), "{args:?}");
    }
    for args in [
        &["replay", &empty][..],
        &["replay", &text],
        &["replay", &none],
        &["replay", &here],
        &["explain", "1", "--log", &text],
        &["eval", &none],
        &["eval", CORPUS, "--judge", &text],
    ] {
        assert_eq!(policy(args).0, 1, "{args:?}");
    }
}

#[test]
fn ibac24_a_report_about_packages() {
    let (home, project) = (Project::new(), Project::new());
    let good = r#"{"v":1,"packages":{"left-pad":{"1.0.0":"EXAMPLE-1"}}}"#;
    let read = |dir: &Project| files::supply_chain(&dir.path().join("r.json"), project.path());
    assert!(read(&home).is_err(), "there is none");
    home.file("r.json", good);
    assert!(read(&home).is_ok());
    // The agent could have written this one.
    project.file("r.json", good);
    assert!(read(&project).is_err());
    let large = format!("{good}{}", " ".repeat(MAX_REPORT_BYTES));
    for bad in [
        "",
        "{}",
        &good.replace("1,", "2,"),
        &good.replace("\"v", "\"x\":1,\"v"),
        &large,
    ] {
        home.file("r.json", bad);
        assert!(read(&home).is_err(), "{}", bad.len());
    }
}

/// SEC-19: a line has a limit, and one that is too long does not hide the next.
#[test]
fn sec19_lines_that_are_too_long() {
    let dir = Project::new();
    for (content, expected) in [
        ("", &[][..]),
        ("a\nbb\n", &["a\n", "bb\n"]),
        ("a\n\nb", &["a\n", "\n", "b"]),
        ("12345\nx\n", &["12345\n", "x\n"]),
        ("123456\nx\n", &["123456", "x\n"]),
        ("1234567\nx\n", &["123456", "x\n"]),
        ("1234567890123\nx", &["123456", "x"]),
        ("1234567890123", &["123456"]),
    ] {
        dir.file("log", content);
        let mut lines = Vec::new();
        let path = dir.path().join("log");
        files::lines(&path, 5, |l| {
            lines.push(String::from_utf8(l.to_vec()).unwrap())
        })
        .unwrap();
        assert_eq!(lines, expected, "{content:?}");
    }
}
