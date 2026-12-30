//! INV-2, INV-7 and IBAC-50, with random grants, requests and findings.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use common::random::{NAMES, Random, Rules, in_parallel};
use std::{collections::BTreeSet, sync::Mutex, thread};
use thrianta_common::{bytes::RawBytes, grant::SandboxPath};
use thrianta_ibac::{
    decide::Decider,
    decision::Outcome,
    request::{FileAction, Request},
};

#[test]
fn inv7_and_ibac50_findings_only_make_it_stricter() {
    let seen = in_parallel(|decider, r| {
        let mut seen = [0; 3];
        for _ in 0..15 {
            let policy = Rules::random(r).compile(decider);
            for _ in 0..100 {
                let request = r.request();
                let layer_1 = decider
                    .engine()
                    .decide(&policy, &request.as_policy().unwrap());
                let mut findings = Vec::new();
                let mut before = decider.decide(&request, &policy, Vec::new());
                // Without findings, it is what the sandbox says today.
                assert_eq!(before.outcome() as usize, layer_1.verdict as usize);
                seen[before.outcome() as usize] += 1;
                for _ in 0..3 {
                    let new = r.finding();
                    findings.insert(r.below(findings.len() + 1), new.clone());
                    let after = decider.decide(&request, &policy, findings.clone());
                    assert!(after.outcome() >= before.outcome(), "{request:?} {new:?}");
                    assert!(after.outcome() >= Outcome::from(new.outcome));
                    before = after;
                }
            }
        }
        seen
    });
    let total = |i: usize| seen.iter().map(|s| s[i]).sum::<usize>();
    let total = [0, 1, 2].map(total);
    assert!(total.iter().all(|n| *n > 200), "{total:?}");
}

/// Decisions of a grant, and of the same with one more rule in `list`.
fn with_one_more(list: &str, check: impl Fn(&SandboxPath, &Request, Outcome, Outcome) + Sync) {
    let at = NAMES.iter().position(|n| *n == list).unwrap();
    in_parallel(|decider, r| {
        for _ in 0..10 {
            let old = Rules::random(r);
            let mut new = old.clone();
            let rule = format!("{}{}", r.path(&["/workspace"]), r.pick(&["", "/"]));
            new.fs[at].push(rule.clone());
            let rule = SandboxPath::try_from(rule).unwrap();
            let (old, new) = (old.compile(decider), new.compile(decider));
            for _ in 0..100 {
                let request = r.request();
                let [before, after] = [&old, &new]
                    .map(|policy| decider.decide(&request, policy, Vec::new()).outcome());
                check(&rule, &request, before, after);
            }
        }
    });
}

/// INV-7, for the one list of a grant that only takes away.
#[test]
fn inv7_one_more_deny_in_a_grant_only_makes_it_stricter() {
    with_one_more("deny", |rule, request, before, after| {
        assert!(after >= before, "{rule:?} {request:?} {before:?} {after:?}");
    });
}

/// `ask` and `read_only` also give: what only they name can be read, and with `ask`
/// be changed after a question. That is right in a grant. But it means that adding
/// such an entry is no way to make a running sandbox stricter, whoever does it
/// (IR-1 in `docs/INTERFACE_REQUESTS.md`). So this crate never does.
#[test]
fn inv7_ask_and_read_only_in_a_grant_also_give() {
    for (list, most) in [("ask", 2), ("read_only", 1)] {
        let loosened = Mutex::new(BTreeSet::new());
        with_one_more(list, |rule, request, before, after| {
            if after < before {
                // Only what was refused, and only in the place that the rule names.
                assert_eq!(before, Outcome::Deny, "{rule:?} {request:?}");
                let path = match request {
                    Request::File { path, .. } | Request::Commit { path, .. } => path,
                    _ => panic!("{rule:?} {request:?}"),
                };
                assert!(rule.guards(&path.0), "{rule:?} {request:?}");
                let read = matches!(
                    request,
                    Request::File {
                        action: FileAction::Read,
                        ..
                    }
                );
                assert_eq!(after == Outcome::Allow, read, "{rule:?} {request:?}");
                loosened.lock().unwrap().insert(after);
            }
        });
        assert_eq!(loosened.into_inner().unwrap().len(), most, "{list}");
    }
}

/// The example in IR-1.
#[test]
fn inv7_the_example_of_ir_1() {
    let decider = Decider::new().unwrap();
    let mut rules = Rules {
        fs: [(); 5].map(|()| Vec::new()),
        ..Rules::default()
    };
    rules.fs[0] = vec!["/workspace/src/".into()];
    let old = rules.compile(&decider);
    rules.fs[2] = vec!["/workspace/secret/".into()];
    let new = rules.compile(&decider);
    for (action, after) in [
        (FileAction::Read, Outcome::Allow),
        (FileAction::Write, Outcome::Ask),
    ] {
        let request = Request::File {
            action,
            path: b"/workspace/secret/key"[..].into(),
            directory: false,
            setid: false,
        };
        let outcome = |policy| decider.decide(&request, policy, Vec::new()).outcome();
        assert_eq!((outcome(&old), outcome(&new)), (Outcome::Deny, after));
    }
}

#[test]
fn inv2_the_same_input_gives_the_same_bytes() {
    let run = || {
        let decider = Decider::new().unwrap();
        let mut r = Random(0xbee);
        let mut out = Vec::new();
        for _ in 0..10 {
            let policy = Rules::random(&mut r).compile(&decider);
            for _ in 0..50 {
                let request = r.request();
                let findings = (0..r.below(4)).map(|_| r.finding()).collect();
                let decision = decider.decide(&request, &policy, findings);
                out.push(serde_json::to_string(&decision).unwrap());
            }
        }
        out
    };
    let (a, b) = thread::scope(|s| {
        let other = s.spawn(run);
        (run(), other.join().unwrap())
    });
    assert_eq!(a, b);
}

#[test]
fn sec14_what_is_the_agents_is_escaped() {
    let decider = Decider::new().unwrap();
    let policy = Rules::random(&mut Random(1)).compile(&decider);
    let request = Request::Exec {
        path: RawBytes(b"/workspace/\x1b[2Jok".to_vec()),
    };
    let decision = decider.decide(&request, &policy, Vec::new());
    let shown = &decision.reasons()[0].text;
    assert!(shown.contains("\\x1b[2Jok"), "{shown}");
    assert!(!shown.chars().any(char::is_control), "{shown}");
}
