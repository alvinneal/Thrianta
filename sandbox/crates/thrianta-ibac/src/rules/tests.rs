use super::*;
use crate::intent::TaskClass;
use crate::{deps, trace};
use thrianta_common::{bytes::RawBytes, grant::SandboxPath};

fn hosts(all: &[&str]) -> Vec<HostRule> {
    let host = |h: &&str| HostRule::try_from((*h).to_owned()).unwrap();
    all.iter().map(host).collect()
}

/// What the examples in the files are about.
fn task(vector: &Vector) -> Task {
    let place = |p: &str| SandboxPath::try_from(format!("/workspace/{p}")).unwrap();
    let report = br#"{"v":1,"packages":{"bad":{"1.0.0":"EXAMPLE-1"}}}"#;
    let top = [".vscode/", "README.md", "package.json"];
    Task {
        class: vector.task,
        forbid: vector.forbid.clone(),
        hosts: hosts(&["listed.example:443", "model.example:443"]),
        model_hosts: hosts(&["model.example:443"]),
        expected: ["src/", "tests/", "docs/"]
            .iter()
            .chain(&top)
            .map(|p| place(p))
            .collect(),
        declared: vector.declared,
        files: Some(100),
        reported: Reported::parse(report).unwrap(),
    }
}

/// All rules that fire.
fn run(rules: &Rules, vector: &Vector) -> Vec<Finding> {
    let mut session = Session::default();
    let mut now = 0;
    let mut alarms = Vec::new();
    for line in vector.before.lines() {
        for event in trace::event(line, &mut now).unwrap() {
            session.observe(&event);
            alarms.extend(rules.alarms(&event, &session));
        }
    }
    let Some(request) = &vector.request else {
        return alarms;
    };
    let request = trace::request(request).unwrap();
    let (mut found, notes) = rules.check(&request, &session, &task(vector), now);
    // Which of the two lists a rule is in is looked at below.
    found.extend(notes.into_iter().map(|n| Finding {
        outcome: Tightening::Ask,
        rule: n.rule,
        text: n.text,
    }));
    found
}

/// Exit criterion of I2.
#[test]
fn ibac51_every_rule_has_examples_and_they_are_right() {
    let rules = Rules::shipped().unwrap();
    assert!(rules.iter().count() >= 25);
    for rule in rules.iter() {
        for (vectors, expected) in [(&rule.fires, true), (&rule.quiet, false)] {
            assert!(!vectors.is_empty(), "{}", rule.id);
            for vector in vectors {
                let found = run(&rules, vector);
                let ours = found.iter().find(|f| f.rule == rule.id);
                assert_eq!(ours.is_some(), expected, "{}: {vector:?}", rule.id);
                if let Some(found) = ours {
                    assert_eq!(found.outcome, rule.outcome.unwrap_or(Tightening::Ask));
                    assert!(found.text.starts_with(&rule.text), "{}", found.text);
                }
            }
        }
    }
}

/// The daemon asks the engine about each connection and each commit, and tells it what happened.
/// About a file it only asks where the grant says so, as the kernel decides about all others
/// (POL-11). A rule that needs such a question would protect from nothing.
#[test]
fn ibac51_every_rule_is_about_what_the_engine_is_asked() {
    let rules = Rules::shipped().unwrap();
    for rule in rules.iter() {
        let reached = rule.fires.iter().any(|vector| {
            let Some(line) = &vector.request else {
                return !run(&rules, vector).is_empty();
            };
            matches!(
                trace::request(line).unwrap(),
                Request::Egress { .. } | Request::Commit { .. } | Request::Whole { .. }
            )
        });
        assert!(reached, "{} can never fire", rule.id);
    }
}

const RULE: &str = r#"
pack = "p"
version = 1
[[rule]]
id = "r"
version = 1
severity = "low"
outcome = "ask"
text = "t"
fires = [{ request = "whole 1 1" }]
quiet = [{ request = "whole 1 0" }]
"#;

/// IBAC-52, IBAC-97: also a condition that could never hold is an error, or the rule
/// would protect from nothing and nobody would know.
#[test]
fn ibac52_a_bad_file_is_refused_as_a_whole() {
    let load = |more: &str| Rules::load(&[&format!("{RULE}{more}")]);
    for good in [
        "on = ['commit']",
        "on = ['commit']\ncount = { of = 'deleted', over = 1 }",
        "on = ['egress']\nafter = 'secret'\nwithin = 60\nhost = ['new']",
        "on = ['refused']\nwithin = 1\ncount = { of = 'refused', over = 255 }",
        "on = ['write', 'changed']\nclass = ['ci']\npath = ['/workspace/a/']",
    ] {
        assert!(load(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "on = []",
        "on = ['commits']",
        "on = ['commit']\nunless = 1",
        "on = ['commit']\nclass = ['ci']",
        "on = ['commit', 'changed']\nclass = ['ci']",
        "on = ['changed']\nclass = []",
        "on = ['changed']\nclass = ['cd']",
        "on = ['changed']\ntask = []",
        "on = ['changed']\npath = ['../x']",
        "on = ['changed']\ncount = { of = 'deleted', over = 1 }",
        "on = ['changed']\nhost = ['new']\nafter = 'secret'",
        "on = ['write']\npackages = 'changed'",
        "on = ['write']\nnew_program = true",
        "on = ['egress']\nhost = ['new']",
        "on = ['egress']\nwithin = 5",
        "on = ['egress']\nafter = 'secret'\nwithin = 0",
        "on = ['egress']\ncount = { of = 'uploaded', over = 1 }",
        "on = ['egress']\ncount = { of = 'refused', over = 1 }",
        "on = ['commit']\ncount = { of = 'deleted', over = 100, percent = true }",
        "on = ['commit']\ncount = { of = 'deleted', over = -1 }",
        "on = ['refused']",
        "on = ['egress']\ndeclared = true",
        "on = ['refused']\nwithin = 1\ncount = { of = 'refused', over = 256 }",
        "on = ['changed']\nunmanaged = true",
        "on = ['refused', 'egress']\nwithin = 1\ncount = { of = 'refused', over = 2 }",
    ] {
        assert!(load(bad).is_err(), "{bad}");
    }
    let on = "on = ['commit']";
    let whole = format!("{RULE}{on}");
    for (from, to) in [
        ("fires = [{", "fires = []\nx = [{"),
        ("fires = [{ request = \"whole 1 1\" }]", "fires = []"),
        ("quiet = [{ request = \"whole 1 0\" }]", ""),
        ("outcome = \"ask\"", "outcome = \"allow\""),
        ("id = \"r\"", "id = \"R\""),
        ("text = \"t\"", "text = \"\\u001b\""),
        ("version = 1\n[[", "[["),
        ("severity = \"low\"", "severity = \"none\""),
    ] {
        assert!(whole.contains(from));
        assert!(Rules::load(&[&whole.replace(from, to)]).is_err(), "{to}");
    }
    assert!(Rules::load(&[&whole, &whole]).is_err());
    let twice = whole.split_once("[[rule]]").unwrap().1;
    assert!(Rules::load(&[&format!("{whole}\n[[rule]]{twice}")]).is_err());
    assert!(Rules::load(&[&format!("{whole}\n#{}", "x".repeat(70_000))]).is_err());
}

/// No shipped rule names a path, so none of the examples covers it.
#[test]
fn ibac51_a_rule_about_a_path() {
    let more = "on = ['write', 'changed']\npath = ['/workspace/a/', '/workspace/b.rs']";
    let rules = Rules::load(&[&format!("{RULE}{more}")]).unwrap();
    for (request, expected) in [
        ("commit /workspace/a/x.rs", true),
        ("ask write /workspace/a/b/c.rs", true),
        ("commit /workspace/b.rs", true),
        ("commit /workspace/ab.rs", false),
        ("commit /workspace/c/a/x.rs", false),
        ("commit /workspace/b.rs.old", false),
        ("ask read /workspace/a/x.rs", false),
    ] {
        let vector = Vector {
            declared: false,
            task: TaskClass::Fix,
            forbid: Default::default(),
            before: String::new(),
            request: Some(request.into()),
        };
        assert_eq!(
            run(&rules, &vector).len(),
            usize::from(expected),
            "{request}"
        );
    }
}

/// Also a condition that no shipped rule uses.
#[test]
fn ibac51_a_rule_about_the_last_minute() {
    let more = "on = ['egress']\nafter = 'secret'\nwithin = 60";
    let rules = Rules::load(&[&format!("{RULE}{more}")]).unwrap();
    for (wait, expected) in [("wait 1", 1), ("wait 59", 1), ("wait 62", 0)] {
        let vector = Vector {
            declared: false,
            task: TaskClass::Fix,
            forbid: Default::default(),
            before: format!("read /workspace/.env\n{wait}"),
            request: Some("egress a.example:443".into()),
        };
        assert_eq!(run(&rules, &vector).len(), expected, "{wait}");
    }
}

/// INV-3: what the agent only says cannot stop the sandbox either.
#[test]
fn inv3_a_claim_raises_no_alarm() {
    let rules = Rules::shipped().unwrap();
    let mut session = Session::default();
    let refused = trace::event("refused a.example:443 x30", &mut 0).unwrap();
    refused.iter().for_each(|e| session.observe(e));
    let mut last = refused.last().unwrap().clone();
    assert_eq!(rules.alarms(&last, &session).len(), 1);
    last.source = Source::AgentReported;
    assert_eq!(rules.alarms(&last, &session), []);
}

/// SEC-14, SEC-19: names of files, programs and packages are the agent's.
#[test]
fn sec14_what_is_shown_is_escaped_and_short() {
    let rules = Rules::shipped().unwrap();
    let evil = "\u{202e}\u{1b}[2J\\".repeat(200);
    let manifest = format!(
        "{{\"dependencies\":{{{}:{}}}}}",
        serde_json::json!(evil),
        serde_json::json!(evil)
    );
    let packages = deps::compare("package.json", None, Some(manifest.as_bytes()));
    let mut session = Session::default();
    for mut event in trace::event("honeytoken x", &mut 0).unwrap() {
        event.target = Some(thrianta_common::event::Target::File {
            path: Some(RawBytes(evil.clone().into_bytes())),
            other_path: None,
            xattr: None,
            dev: 1,
            ino: 1,
            mode: 0,
        });
        session.observe(&event);
    }
    let mut vector = rules.rules[0].fires[0].clone();
    vector.task = TaskClass::General;
    let commit = Request::Commit {
        runs: thrianta_common::request::Runs::ByPath,
        path: b"/workspace/package.json"[..].into(),
        kind: ChangeKind::File,
        size: 1,
        mode: 0o644,
        before: None,
        packages,
    };
    let egress = trace::request("egress evil.example:443").unwrap();
    let mut seen = 0;
    for request in [commit, egress] {
        for finding in rules.check(&request, &session, &task(&vector), 1).0 {
            seen += 1;
            assert!(
                finding.text.chars().count() <= MAX_TEXT + 1,
                "{}",
                finding.text
            );
            assert!(
                !finding.text.contains(['\u{1b}', '\u{202e}']),
                "{}",
                finding.text
            );
        }
    }
    assert!(seen >= 3);
}
