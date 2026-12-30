//! INV-2, INV-7 and IBAC-50, with random grants, requests and findings.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::{collections::BTreeSet, sync::Mutex, thread};
use thrianta_common::{
    bytes::RawBytes,
    grant::{HostRule, SandboxPath, TaskGrant},
};
use thrianta_ibac::{
    decide::{Decider, Finding},
    decision::{Outcome, Tightening},
    request::{ChangeKind, FileAction, Request},
};
use thrianta_policy::Policy;

/// xorshift64*, always from the same start.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    /// Few names, so that rules and requests meet often.
    fn path(&mut self, tops: &[&str]) -> String {
        let mut path = self.pick(tops).to_owned();
        for _ in 0..self.below(4) {
            path += "/";
            path += self.pick(&["a", "b", "ab", ".git", "package.json"]);
        }
        path
    }

    fn rules(&mut self) -> Vec<String> {
        let one = |r: &mut Self| format!("{}{}", r.path(&["/workspace"]), r.pick(&["", "/"]));
        (0..self.below(3)).map(|_| one(self)).collect()
    }

    fn request(&mut self) -> Request {
        let path = self.path(&[
            "/workspace",
            "/workspace",
            "/workspace",
            "/tmp",
            "/usr",
            "x",
        ]);
        let path = RawBytes(path.into_bytes());
        use FileAction::*;
        match self.below(8) {
            0 => Request::Exec { path },
            1 => Request::Egress {
                target: HostRule::try_from(self.pick(&HOSTS).to_owned()).unwrap(),
                public: self.below(2) == 0,
            },
            2 | 3 => Request::Commit {
                path,
                kind: self.pick(&[
                    ChangeKind::File,
                    ChangeKind::Directory,
                    ChangeKind::Symlink,
                    ChangeKind::Deleted,
                ]),
                size: 1,
                mode: 0o644,
            },
            _ => Request::File {
                action: self.pick(&[Read, Write, Create, Delete, Rename, Chmod]),
                path,
                directory: self.below(2) == 0,
                setid: self.below(8) == 0,
            },
        }
    }

    fn finding(&mut self) -> Finding {
        Finding {
            outcome: self.pick(&[Tightening::Ask, Tightening::Deny]),
            rule: self.pick(&["flow", "volume", "scope-drift"]).into(),
            text: String::new(),
        }
    }
}

const HOSTS: [&str; 5] = [
    "a.org:443",
    "x.a.org:443",
    "*.a.org:443",
    "10.0.0.1:80",
    "b.org:80",
];

/// The rules of a grant, before they are written down.
#[derive(Clone)]
struct Rules {
    /// read, write, ask, read_only, deny
    fs: [Vec<String>; 5],
    hosts: Vec<&'static str>,
}

const NAMES: [&str; 5] = ["read", "write", "ask", "read_only", "deny"];

impl Rules {
    fn random(r: &mut Random) -> Self {
        let mut fs = [(); 5].map(|()| r.rules());
        // Mostly as in real grants, or almost everything is refused.
        if r.below(4) > 0 {
            fs[0].push("/workspace/".into());
        }
        if r.below(2) > 0 {
            fs[1].push("/workspace/".into());
        }
        let hosts = (0..r.below(3)).map(|_| r.pick(&HOSTS)).collect();
        Self { fs, hosts }
    }

    fn compile(&self, decider: &Decider) -> Policy {
        let mut text = "version = 1\n[task]\ndescription = ''\nagent = 'a'\n[fs]\n".to_owned();
        for (name, list) in NAMES.iter().zip(&self.fs) {
            text += &format!("{name} = {list:?}\n");
        }
        text += &format!("[net]\nallow_hosts = {:?}\n", self.hosts);
        let grant = TaskGrant::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{text}"));
        decider.engine().compile(&grant).unwrap()
    }
}

/// Cedar is slow without optimization, so the work is shared by four threads. Each
/// has its own start.
fn in_parallel<T: Send>(work: impl Fn(&Decider, &mut Random) -> T + Sync) -> Vec<T> {
    let decider = &Decider::new().unwrap();
    let work = &work;
    thread::scope(|scope| {
        let all = [0x5eed, 0xace, 0xbee, 0xcafe]
            .map(|start| scope.spawn(move || work(decider, &mut Random(start))));
        all.map(|t| t.join().unwrap()).into()
    })
}

#[test]
fn inv7_and_ibac50_findings_only_make_it_stricter() {
    let seen = in_parallel(|decider, r| {
        let mut seen = [0; 3];
        for _ in 0..15 {
            let policy = Rules::random(r).compile(decider);
            for _ in 0..100 {
                let request = r.request();
                let layer_1 = decider.engine().decide(&policy, &request.as_policy());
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
        hosts: Vec::new(),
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
