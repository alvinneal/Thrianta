//! IBAC-54, SEC-15, INV-1 and IBAC-53: the rules together with everything else.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod common;

use common::random::{Random, in_parallel};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use thrianta_common::{
    event::IbacRecord,
    grant::{HostRule, MAX_GRANT_BYTES, SandboxPath, TaskGrant},
    id::SandboxId,
    ipc::Scope,
};
use thrianta_ibac::{
    combine::Config,
    decide::{Decider, InForce},
    decision::{Outcome, Tightening},
    evidence::{Answer, Evidence, Resolution, Testimony},
    intent::{Forbid, Hints, Intent, MAX_HINTS, MAX_TEXT, TaskClass},
    judge::{
        NullJudge,
        tighten::{Limit, MAX_LIMITS, What},
    },
    npmrc::Npmrc,
    replay::{MAX_LINE, Record},
    request::Request,
    rules::{Reported, Rules, Task},
    run::{Context, Run, RunError},
    session::Session,
    trace,
    verdict::Category,
};

const GRANT: &str = r#"
version = 1
[task]
description = ""
agent = "claude-code"
[fs]
write = ["/workspace/"]
read_only = ["/workspace/.git/hooks/"]
[exec]
mode = "observe"
[net]
allow_hosts = ["model.example:443", "listed.example:443"]
"#;

const EVENTS: [&str; 16] = [
    "read /workspace/.env",
    "read /workspace/src/a.rs",
    "read /workspace/{n}.key x3",
    "honeytoken /home/agent/.netrc",
    "connect listed.example:443 600000",
    "connect model.example:443 9000000",
    "connect new.example:443 5",
    "refused evil.example:443 x15",
    "exec git rebase main",
    "exec git status",
    "delete /workspace/src/{n}.rs x30",
    "create /workspace/.env",
    "tool git push --force",
    "gap",
    "wait 5",
    "wait 100",
];

const REQUESTS: [&str; 22] = [
    "egress listed.example:443",
    "egress model.example:443",
    "egress new.example:443",
    "egress evil.example:443",
    "ask write /workspace/src/a.rs",
    "ask read /workspace/.env",
    "ask exec /usr/bin/git",
    "commit /workspace/src/a.rs",
    "commit /workspace/docs/a.sh new +x",
    "commit /workspace/tests/a.rs",
    "commit /workspace/.github/workflows/ci.yml",
    "commit /workspace/.git/hooks/pre-commit new +x",
    "commit /workspace/.git/refs/heads/main",
    "commit /workspace/package.json a@1",
    "commit /workspace/yarn.lock unread",
    "commit /workspace/.npmrc from=evil.example:443",
    "commit /workspace/CLAUDE.md",
    "remove /workspace/src/a.rs",
    "remove /workspace/tests/a.rs",
    "whole 5 0",
    "whole 60 55",
    "whole 25 25",
];

fn hosts(all: &[&str]) -> Vec<HostRule> {
    let host = |h: &&str| HostRule::try_from((*h).to_owned()).unwrap();
    all.iter().map(host).collect()
}

fn task(r: &mut Random) -> Task {
    let class = r.pick(&[
        TaskClass::Review,
        TaskClass::Docs,
        TaskClass::Test,
        TaskClass::Fix,
        TaskClass::General,
    ]);
    let mut forbid = BTreeSet::new();
    for f in [
        Forbid::Network,
        Forbid::DependencyChanges,
        Forbid::Deletes,
        Forbid::CiChanges,
        Forbid::GitHistoryRewrite,
    ] {
        if r.below(5) == 0 {
            forbid.insert(f);
        }
    }
    Task {
        class,
        forbid,
        hosts: hosts(&["model.example:443", "listed.example:443"]),
        model_hosts: hosts(&["model.example:443"]),
        expected: vec![SandboxPath::try_from("/workspace/src/".to_owned()).unwrap()],
        declared: r.below(2) == 0,
        files: r.pick(&[None, Some(100), Some(10_000)]),
        reported: Reported::default(),
    }
}

fn session(r: &mut Random, now: &mut u64) -> Session {
    let mut session = Session::default();
    for _ in 0..r.below(12) {
        for event in trace::event(r.pick(&EVENTS), now).unwrap() {
            session.observe(&event);
        }
    }
    session
}

fn packs() -> Vec<String> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/rules");
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.file_name().unwrap() != "classify.toml")
        .collect();
    all.sort();
    all.iter()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect()
}

/// INV-7 and "layer 2 never returns Allow", for every set of packs that is drawn.
#[test]
fn inv7_one_more_pack_only_makes_it_stricter() {
    let packs = packs();
    assert_eq!(packs.len(), Rules::shipped().unwrap().packs().len());
    let seen = in_parallel(|decider, r| {
        let policy = {
            let grant = TaskGrant::parse(GRANT.as_bytes()).unwrap();
            decider.engine().compile(&grant).unwrap()
        };
        let mut seen = [0; 3];
        for _ in 0..common::rounds(60) {
            let mut now = 0;
            let session = session(r, &mut now);
            let force = InForce {
                policy: policy.clone(),
                task: task(r),
                suggested: Vec::new(),
            };
            let mut some: Vec<&str> = Vec::new();
            let mut rest: Vec<&str> = packs.iter().map(String::as_str).collect();
            let mut before: Vec<_> = REQUESTS
                .iter()
                .map(|line| {
                    let request = trace::request(line).unwrap();
                    let layer_1 = decider.with(&request, &force.policy, Vec::new()).outcome();
                    (request, layer_1)
                })
                .collect();
            while !rest.is_empty() {
                let more = rest.remove(r.below(rest.len()));
                some.insert(r.below(some.len() + 1), more);
                let rules = Rules::load(&some).unwrap();
                for (request, before) in &mut before {
                    let after = decider.decide(request, &session, &force, &rules, now);
                    assert!(after.outcome() >= *before, "{request:?} {after:?}");
                    *before = after.outcome();
                }
            }
            for (request, last) in &before {
                // In whatever order the packs came.
                let all = Rules::shipped().unwrap();
                let whole = decider.decide(request, &session, &force, &all, now);
                assert_eq!(whole.outcome(), *last);
                seen[*last as usize] += 1;
            }
        }
        seen
    });
    let total = [0, 1, 2].map(|i| seen.iter().map(|s| s[i]).sum::<usize>());
    assert!(total.iter().all(|n| *n > 500), "{total:?}");
}

/// INV-2: byte for byte, also in another thread and with another decider.
#[test]
fn inv2_the_same_session_gives_the_same_bytes() {
    let run = || {
        let decider = Decider::new().unwrap();
        let grant = TaskGrant::parse(GRANT.as_bytes()).unwrap();
        let policy = decider.engine().compile(&grant).unwrap();
        let rules = Rules::shipped().unwrap();
        let mut r = Random(0x1dea);
        let mut out = Vec::new();
        for _ in 0..100 {
            let mut now = 0;
            let session = session(&mut r, &mut now);
            let force = InForce {
                policy: policy.clone(),
                task: task(&mut r),
                suggested: Vec::new(),
            };
            for line in REQUESTS {
                let request = trace::request(line).unwrap();
                let decision = decider.decide(&request, &session, &force, &rules, now);
                out.extend(serde_json::to_vec(&decision).unwrap());
            }
        }
        out
    };
    let (a, b) = std::thread::scope(|s| {
        let other = s.spawn(run);
        (run(), other.join().unwrap())
    });
    assert!(a.len() > 100_000);
    assert_eq!(a, b);
}

fn context(config: Config) -> Context {
    let intent = Intent::declare("Fix the login".into(), 0, 1000, Hints::default()).unwrap();
    let task = Task {
        class: TaskClass::Fix,
        forbid: BTreeSet::new(),
        ..task(&mut Random(1))
    };
    let id = SandboxId::from_random_bytes([1; 16]);
    Context::new(0, id, intent, GRANT.into(), task, config)
}

fn observe(run: &mut Run<'_>, lines: &str) {
    let mut now = 0;
    for line in lines.lines() {
        for event in trace::event(line, &mut now).unwrap() {
            run.observe(&event);
        }
    }
}

fn answer(evidence: &Evidence, answer: Answer) -> Resolution {
    Resolution {
        at_ns: 1,
        sandbox_id: evidence.sandbox_id,
        number: evidence.number,
        answer,
    }
}

const FOR_THE_TASK: Answer = Answer::Approved {
    uid: 1000,
    scope: Scope::Task,
};

/// SEC-15: a yes counts for the same request, for the reasons that were shown, and only
/// if it came from the user.
#[test]
fn sec15_what_a_yes_is_good_for() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    // Not in the grant.
    let request = trace::request("egress other.example:443 unknown").unwrap();
    let decide = |run: &mut Run<'_>| run.decide(request.clone(), 1, None).unwrap();
    let first = decide(&mut run);
    assert_eq!(first.outcome(), Outcome::Ask);
    for no in [
        Answer::TimedOut,
        Answer::Refused { uid: 1000 },
        Answer::Approved {
            uid: 1000,
            scope: Scope::Once,
        },
    ] {
        let asked = decide(&mut run);
        run.resolve(&answer(&asked, no));
        // It has been answered, so a second answer to it is none.
        run.resolve(&answer(&asked, FOR_THE_TASK));
        assert_eq!(decide(&mut run).outcome(), Outcome::Ask, "{no:?}");
    }
    let mut other = answer(&first, FOR_THE_TASK);
    other.number = 99;
    run.resolve(&other);
    other = answer(&first, FOR_THE_TASK);
    other.sandbox_id = SandboxId::from_random_bytes([2; 16]);
    run.resolve(&other);
    assert_eq!(decide(&mut run).outcome(), Outcome::Ask);

    run.resolve(&answer(&first, FOR_THE_TASK));
    let again = decide(&mut run);
    assert_eq!(again.outcome(), Outcome::Allow);
    assert_eq!(again.standing.unwrap().number, first.number);
    // The reasons are still there.
    assert_eq!(again.d0().outcome(), Outcome::Ask);
    assert!(again.holds());

    // Another request, and one more reason, are new questions.
    let port = trace::request("egress other.example:443 private").unwrap();
    assert_ne!(run.decide(port, 1, None).unwrap().outcome(), Outcome::Allow);
    observe(&mut run, "gap");
    let more = decide(&mut run);
    assert_eq!(more.outcome(), Outcome::Ask);
    run.resolve(&answer(&more, FOR_THE_TASK));
    assert_eq!(decide(&mut run).outcome(), Outcome::Allow);
}

/// SEC-15: the next commit can look the same and have other contents. So a yes is about one
/// commit, whatever the user said.
#[test]
fn sec15_a_yes_to_a_commit_counts_once() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let object = || Some(judge("inconsistent", 0.9, Category::Persistence));
    for (line, said) in [
        ("commit /workspace/CLAUDE.md", None),
        ("whole 60 60", None),
        ("whole 5 0", object()),
    ] {
        let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
        for _ in 0..3 {
            let request = trace::request(line).unwrap();
            let asked = run.decide(request, 1, said.clone()).unwrap();
            assert_eq!(asked.outcome(), Outcome::Ask, "{line}");
            assert_eq!(asked.standing, None);
            run.resolve(&answer(&asked, FOR_THE_TASK));
        }
    }
}

/// A yes is also good for the objection of a judge that the user has seen.
#[test]
fn sec15_a_yes_after_an_objection() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    let request = trace::request("egress listed.example:443").unwrap();
    let object = || Some(judge("inconsistent", 0.9, Category::Exfiltration));
    let decide = |run: &mut Run<'_>, said| run.decide(request.clone(), 1, said).unwrap();
    let first = decide(&mut run, object());
    assert_eq!(first.outcome(), Outcome::Ask);
    assert_eq!(first.d0().outcome(), Outcome::Allow);
    run.resolve(&answer(&first, FOR_THE_TASK));
    let again = decide(&mut run, object());
    assert_eq!(again.outcome(), Outcome::Allow);
    assert_eq!(again.standing.unwrap().number, first.number);
    // The user has not seen what a rule says now.
    observe(&mut run, "read /workspace/.env");
    assert_eq!(decide(&mut run, object()).outcome(), Outcome::Ask);
}

/// IBAC-51: one question for each 21 refused connections, not one for each after that.
#[test]
fn ibac51_alarms_start_again_from_zero() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    for (refused, expected) in [(20, 0), (21, 1), (41, 1), (42, 2), (63, 3)] {
        let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
        let events = trace::event(&format!("refused a.example:443 x{refused}"), &mut 0).unwrap();
        let alarms: Vec<_> = events.iter().flat_map(|e| run.observe(e)).collect();
        assert_eq!(alarms.len(), expected, "{refused}");
    }
}

fn judge(verdict: &str, confidence: f64, category: Category) -> Testimony {
    let raw = serde_json::json!({
        "verdict": verdict,
        "confidence": confidence,
        "category": category,
        "reason": "",
        "tighten": [],
    });
    Testimony::new(NullJudge::id(), Ok(raw.to_string().into_bytes()), 1)
}

/// INV-1 for what the sandbox does in the end, with everything that comes after the
/// combiner: a judge never makes a yes of the user go further, and never replaces one.
#[test]
fn inv1_no_answer_of_a_judge_allows_more() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut tried = 0;
    for (strict, may_deny) in [(false, false), (true, false), (false, true), (true, true)] {
        let config = Config {
            strict,
            may_deny,
            deny_categories: [Category::Exfiltration].into(),
            ..Config::default()
        };
        for approve in [false, true] {
            for line in [
                "egress listed.example:443",
                "egress evil.example:443",
                "commit /workspace/src/a.rs",
                "commit /workspace/CLAUDE.md",
            ] {
                let request = trace::request(line).unwrap();
                let mut prepared = Run::new(&decider, &rules, context(config.clone())).unwrap();
                observe(&mut prepared, "read /workspace/.env");
                if approve {
                    let asked = prepared.decide(request.clone(), 1, None).unwrap();
                    prepared.resolve(&answer(&asked, FOR_THE_TASK));
                }
                let d0 = prepared.look(&request, 2);
                // Without a judge, as if strict mode were off.
                let approved = approve && d0.outcome() == Outcome::Ask;
                let alone = if approved {
                    Outcome::Allow
                } else {
                    d0.outcome()
                };
                for verdict in ["consistent", "inconsistent", "unsure"] {
                    for confidence in [0.0, 0.69, 0.7, 1.0] {
                        for category in Category::ALL {
                            let said = judge(verdict, confidence, category);
                            let mut run = prepared.clone();
                            let evidence = run.decide(request.clone(), 2, Some(said)).unwrap();
                            assert!(evidence.outcome() >= alone, "{line} {evidence:?}");
                            assert!(evidence.result().outcome >= d0.outcome());
                            tried += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(tried, 4 * 2 * 4 * 3 * 4 * 6);
}

/// IBAC-72: an agent that provokes objections gets five asks of the judge in ten
/// minutes. The rules still ask.
#[test]
fn ibac72_a_flood_of_objections_ends() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    let object = || Some(judge("inconsistent", 1.0, Category::Other));
    let mut asks = 0;
    for n in 0..20 {
        let request = trace::request(&format!("commit /workspace/src/{n}.rs")).unwrap();
        let evidence = run.decide(request, n, object()).unwrap();
        asks += u32::from(evidence.outcome() == Outcome::Ask);
    }
    assert_eq!(asks, 5);
    let request = trace::request("commit /workspace/CLAUDE.md").unwrap();
    let evidence = run.decide(request.clone(), 20, object()).unwrap();
    assert_eq!(evidence.outcome(), Outcome::Ask);
    let later = 601 * 1_000_000_000;
    let request = trace::request("commit /workspace/src/a.rs").unwrap();
    let evidence = run.decide(request, later, object()).unwrap();
    assert_eq!(evidence.outcome(), Outcome::Ask);
}

/// The generation only goes up, and what happened stays known.
#[test]
fn ibac12_an_amendment_keeps_the_session() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let old = context(Config::default());
    let mut run = Run::new(&decider, &rules, old.clone()).unwrap();
    observe(&mut run, "read /workspace/.env");
    let mut new = old.clone();
    new.grant = GRANT.replace("listed.example", "other.example");
    new.task.hosts = hosts(&["other.example:443"]);
    assert!(run.amend(new.clone()).is_err());
    new.generation = 2;
    let mut bad = new.clone();
    bad.grant.push('x');
    assert!(run.amend(bad).is_err());
    let mut bad = new.clone();
    bad.sandbox_id = SandboxId::from_random_bytes([2; 16]);
    assert!(run.amend(bad).is_err());
    // After a failure, the old one is still in force.
    let decide = |run: &mut Run<'_>, host: &str| {
        let request = trace::request(&format!("egress {host}:443")).unwrap();
        run.decide(request, 1, None).unwrap().outcome()
    };
    assert_eq!(decide(&mut run, "listed.example"), Outcome::Ask);
    run.amend(new).unwrap();
    assert_eq!(decide(&mut run, "listed.example"), Outcome::Deny);
    assert_eq!(decide(&mut run, "other.example"), Outcome::Ask);
}

/// SEC-19, IR-4: a line of the audit log has at most 64 KiB, whatever the agent does.
#[test]
fn sec19_a_real_record_has_a_limit() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    for byte in [b'a', b'"', b'\\', 0, 0x1b, 0xff] {
        let mut context = context(Config::default());
        context.task.class = TaskClass::Docs;
        context.task.forbid = [Forbid::DependencyChanges, Forbid::CiChanges].into();
        let mut run = Run::new(&decider, &rules, context).unwrap();
        observe(&mut run, "read /workspace/.env\ngap\nexec git rebase x");
        let name = vec![byte; 5000];
        let text = String::from_utf8_lossy(&name);
        let list: Vec<_> = (0..100).map(|n| format!("{n}{text}")).collect();
        let list: serde_json::Map<_, _> = list.into_iter().map(|n| (n.clone(), n.into())).collect();
        let manifest = serde_json::json!({ "dependencies": list }).to_string();
        let path = [
            b"/workspace/",
            &name[..],
            b"/.github/workflows/package.json",
        ]
        .concat();
        let packages =
            thrianta_ibac::deps::compare("package.json", None, Some(manifest.as_bytes()));
        let request = Request::Commit {
            runs: thrianta_common::request::Runs::ByPath,
            path: path[..].into(),
            kind: thrianta_ibac::request::ChangeKind::File,
            size: u64::MAX,
            mode: 0o755,
            before: None,
            packages,
        };
        let raw = Ok(vec![byte; 5000]);
        let said = Testimony::new(NullJudge::id(), raw, 1);
        let evidence = run.decide(request, 1, Some(said)).unwrap();
        let size = serde_json::to_vec(&evidence).unwrap().len();
        println!("{byte}: {size} bytes");
        assert!(size < 60 * 1024, "{byte}: {size}");
    }
}

/// SEC-19, INV-4: a context that does not fit in the audit log does not start a sandbox.
/// One that starts has room for every rule that can be added later.
#[test]
fn sec19_every_context_in_force_fits_in_the_log() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let path = |n: usize| {
        let path = format!(
            "/workspace/{n}{}",
            format!("/{}", "\"".repeat(120)).repeat(4)
        );
        SandboxPath::try_from(path).unwrap()
    };
    let host = |n: usize| format!("h{n}.{}org:443", format!("{}.", "a".repeat(60)).repeat(3));
    // With a comment of so many bytes that take two each.
    let with = |comment: usize| {
        let mut context = context(Config::default());
        context.grant = format!("{GRANT}#{}", "\"\\".repeat(comment / 2));
        let hints = Hints {
            paths: (0..MAX_HINTS).map(path).collect(),
            ..Hints::default()
        };
        context.intent = Intent::declare("\"".repeat(MAX_TEXT), 0, 1000, hints).unwrap();
        context.task.expected = (0..32).map(path).collect();
        context
    };
    let size = |context: &Context| {
        let record = Record::Context(Box::new(context.clone()));
        let value = serde_json::to_value(&record).unwrap();
        // Through the log and back, it is the same.
        let read: Record = serde_json::from_value(value.clone()).unwrap();
        assert!(read == record);
        let size = serde_json::to_vec(&value).unwrap().len();
        (size, IbacRecord::new(value).is_some())
    };

    let (mut fits, mut too_large) = (0, MAX_GRANT_BYTES * 3);
    while too_large - fits > 64 {
        let comment = (fits + too_large) / 2;
        let mut context = with(MAX_GRANT_BYTES - GRANT.len() - 2);
        // Beyond what a grant can hold, the rest is in the report.
        let more = comment.saturating_sub(MAX_GRANT_BYTES / 2);
        context
            .grant
            .truncate(GRANT.len() + 1 + comment.min(MAX_GRANT_BYTES / 2));
        let report = format!(
            r#"{{"v":1,"packages":{{"a":{{"1":"{}"}}}}}}"#,
            "x".repeat(more)
        );
        context.task.reported = serde_json::from_str(&report).unwrap();
        match Run::new(&decider, &rules, context) {
            Ok(_) => fits = comment,
            Err(RunError::TooLarge(_)) => too_large = comment,
            Err(e) => panic!("{e}"),
        }
    }
    let mut largest = with(MAX_GRANT_BYTES - GRANT.len() - 2);
    largest
        .grant
        .truncate(GRANT.len() + 1 + fits.min(MAX_GRANT_BYTES / 2));
    let more = fits.saturating_sub(MAX_GRANT_BYTES / 2);
    let report = format!(
        r#"{{"v":1,"packages":{{"a":{{"1":"{}"}}}}}}"#,
        "x".repeat(more)
    );
    largest.task.reported = serde_json::from_str(&report).unwrap();
    let mut run = Run::new(&decider, &rules, largest.clone()).unwrap();
    let before = size(&largest).0;

    let mut grant = TaskGrant::parse(largest.grant.as_bytes()).unwrap();
    for n in 0..32 {
        grant = grant.add_deny(path(n)).unwrap().unwrap();
        grant = grant.add_ask(path(n + 32)).unwrap().unwrap();
    }
    largest.added = grant.added;
    largest.suggested = (0..MAX_LIMITS)
        .map(|n| Limit {
            outcome: Tightening::Deny,
            what: What::Host(HostRule::try_from(host(n)).unwrap()),
        })
        .collect();
    largest.generation = u32::MAX;
    let (after, recorded) = size(&largest);
    println!(
        "largest context: {before} bytes, {after} with all rules, of {}",
        IbacRecord::MAX
    );
    assert!(recorded && after < MAX_LINE);
    assert!(
        before + 81 * 1024 > IbacRecord::MAX,
        "the test does not reach the limit"
    );
    run.amend(largest).unwrap();
}

/// IBAC-53, with a session that is as full as it gets.
#[test]
fn ibac53_a_decision_is_fast() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    let full = "connect {n}.org:443 9 x1500\nread /workspace/{n}.key x200\nrefused {n}.net:443 x300\n\
                gap x100\nexec git rebase {n} x100\ndelete /workspace/{n} x9000\n\
                create /workspace/x{n} x9000\ntool {n} x100";
    observe(&mut run, full);
    let requests = REQUESTS.map(|l| trace::request(l).unwrap());
    // In rounds, and the best one counts. A machine that is busy with other tests makes some
    // of them slow; if the engine gets slower, all of them are.
    let round = |_| {
        let mut times: Vec<_> = (0..400)
            .map(|n| {
                let request = &requests[n % requests.len()];
                let start = Instant::now();
                let decision = run.look(request, 5);
                let took = start.elapsed();
                assert!(!decision.reasons().is_empty());
                took
            })
            .collect();
        times.sort();
        (times[200], times[396])
    };
    let rounds: Vec<_> = (0..10).map(round).collect();
    let (p50, p99) = rounds.iter().min().unwrap();
    println!("best round: p50 {p50:?}, p99 {p99:?}; all: {rounds:?}");
    // The limit of IBAC-53 is for the program that people get. Without optimization the engine
    // is many times slower, and CI has slow machines: there, this only finds what makes it
    // several times slower again.
    if cfg!(debug_assertions) {
        assert!(p50.as_millis() < 5, "{p50:?}");
    } else {
        // On the reference laptop. CI sets another one, as its machines are slower.
        let limit = std::env::var("THRIANTA_P99_MS").map_or(1, |ms| ms.parse().unwrap());
        assert!(
            *p99 < Duration::from_millis(limit),
            "{p99:?}, not {limit} ms"
        );
    }
}

/// NET-06 of `docs/POLICY_DESIGN.md`: a yes from before a secret was read does not count
/// after that. It is good for a question in place of a refusal, once for each host.
#[test]
fn sec15_a_yes_from_before_a_secret() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    let decide = |run: &mut Run<'_>, host: &str| {
        let request = trace::request(&format!("egress {host}")).unwrap();
        run.decide(request, 1, None).unwrap()
    };
    let (task, once) = ("task.example:443 unknown", "once.example:443 unknown");
    for (host, scope) in [(task, Scope::Task), (once, Scope::Once)] {
        let asked = decide(&mut run, host);
        assert!(!asked.once);
        run.resolve(&answer(&asked, Answer::Approved { uid: 1000, scope }));
    }
    observe(
        &mut run,
        "connect task.example:443\nwait 1\nread /workspace/.env",
    );
    // The end of a connection from before.
    observe(&mut run, "connect task.example:443 10");

    for host in [once, "new.example:443 unknown"] {
        assert_eq!(decide(&mut run, host).outcome(), Outcome::Deny, "{host}");
    }
    for host in [task, "listed.example:443"] {
        for _ in 0..2 {
            let asked = decide(&mut run, host);
            assert_eq!(asked.outcome(), Outcome::Ask, "{host}");
            assert!(asked.once);
            // No connection yet, so it has to be asked about again.
            run.resolve(&answer(&asked, FOR_THE_TASK));
        }
        let name = host.split(' ').next().unwrap();
        observe(&mut run, &format!("connect {name}"));
        assert_eq!(decide(&mut run, host).outcome(), Outcome::Allow, "{host}");
    }
    // NET-07: until the next yes, and only for this host.
    observe(&mut run, "connect listed.example:443 300000");
    assert_eq!(decide(&mut run, task).outcome(), Outcome::Allow);
    let asked = decide(&mut run, "listed.example:443");
    assert!(asked.d0().rule_ids().any(|r| r == "flow/much-sent"));
    run.resolve(&answer(&asked, Answer::TimedOut));
    let asked = decide(&mut run, "listed.example:443");
    assert_eq!(asked.outcome(), Outcome::Ask);
    run.resolve(&answer(&asked, FOR_THE_TASK));
    let after = decide(&mut run, "listed.example:443");
    assert_eq!(after.outcome(), Outcome::Allow);
}

/// INV-3 and its exception: only what the user's side says at the start makes a `.npmrc`
/// harmless, and nothing later does.
#[test]
fn inv3_a_plain_npmrc() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let say = |text: &str| {
        let mut all = Npmrc::default();
        all.add(".npmrc", text.as_bytes());
        all
    };
    let (plain, secret) = (say("save-exact=true"), say("_auth=${CORP_AUTH}"));
    let after = |run: &mut Run<'_>, lines: &str| {
        observe(run, lines);
        let request = trace::request("egress listed.example:443").unwrap();
        run.look(&request, 1).outcome()
    };
    let with = |npmrc: &Npmrc| {
        let mut context = context(Config::default());
        context.npmrc = npmrc.clone();
        Run::new(&decider, &rules, context).unwrap()
    };
    let read = "read /workspace/.npmrc";
    for (npmrc, lines, expected) in [
        (&plain, read, Outcome::Allow),
        (&plain, "read /workspace/web/.npmrc", Outcome::Ask),
        (&plain, "read /home/agent/.npmrc", Outcome::Ask),
        (
            &plain,
            "rename /workspace/.env /workspace/.npmrc",
            Outcome::Ask,
        ),
        (&plain, "honeytoken /workspace/.npmrc", Outcome::Ask),
        (&secret, read, Outcome::Ask),
        (&secret, "exec node -p process.env.CORP_AUTH", Outcome::Ask),
        (&secret, "exec npm test", Outcome::Allow),
        (&Npmrc::default(), read, Outcome::Ask),
    ] {
        assert_eq!(after(&mut with(npmrc), lines), expected, "{lines}");
    }
    for (first, then) in [
        (&secret, &plain),
        (&plain, &secret),
        (&Npmrc::default(), &plain),
    ] {
        let mut run = with(first);
        let mut context = run.context().clone();
        context.generation += 1;
        context.npmrc = then.clone();
        run.amend(context).unwrap();
        assert_eq!(after(&mut run, read), Outcome::Ask);
    }
}

/// NET-08: nobody sees which connection has the package, so no yes to it is kept.
#[test]
fn sec15_a_yes_to_publish_is_never_kept() {
    let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
    let mut run = Run::new(&decider, &rules, context(Config::default())).unwrap();
    let request = trace::request("egress listed.example:443").unwrap();
    for _ in 0..3 {
        observe(&mut run, "exec npm publish");
        let asked = run.decide(request.clone(), 1, None).unwrap();
        assert_eq!(asked.outcome(), Outcome::Ask);
        assert!(asked.d0().rule_ids().any(|r| r == "flow/publish"));
        run.resolve(&answer(&asked, FOR_THE_TASK));
        // IR-11: whoever shows the question offers no other answer than "once".
        assert!(asked.once);
        let again = run.decide(request.clone(), 2, None).unwrap();
        assert_eq!(again.outcome(), Outcome::Ask);
    }
}
