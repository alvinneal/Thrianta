//! Decisions that something may still wait for (POL-06, IBAC spec §13): a question that
//! the kernel or the proxy left open, or a change that is to be applied to the project.
//!
//! Who decides can be replaced. [`CedarOnly`] is what happens without anything else: the
//! grant decides, and so do the rules that were added while the sandbox runs.

use crate::{Engine, Policy, Request, Verdict};
use thrianta_common::{event::IbacRecord, id::SandboxId, ipc::Noted, request::SlowPathRequest};

impl<'a> Request<'a> {
    /// The question for the grant. `None` if a grant says nothing about it.
    #[must_use]
    pub fn of(request: &'a SlowPathRequest) -> Option<Self> {
        Some(match request {
            SlowPathRequest::File {
                action,
                path,
                directory,
                setid,
            } => Request::File {
                action: *action,
                path: &path.0,
                directory: *directory,
                setid: *setid,
            },
            SlowPathRequest::Exec { path } => Request::Exec { path: &path.0 },
            SlowPathRequest::Egress { target, address } => Request::Proxy {
                target,
                address: *address,
            },
            SlowPathRequest::Commit {
                path,
                kind,
                size,
                mode,
                before: _,
                packages: _,
                runs,
            } => Request::Commit {
                path: &path.0,
                kind: *kind,
                size: *size,
                mode: *mode,
                runs: *runs,
            },
            SlowPathRequest::Whole { .. } => return None,
        })
    }
}

/// What a decision can depend on, besides the request and what the decider has seen of
/// the sandbox's events. No clock: the time is given, so a decision can be made again.
#[derive(Clone, Copy)]
pub struct DecisionContext<'a> {
    pub sandbox_id: SandboxId,
    pub engine: &'a Engine,
    /// With everything that was added while the sandbox runs (POL-08).
    pub policy: &'a Policy,
    /// Of the policy (BPF-03).
    pub generation: u32,
    /// The clock of `Event::ts_ns`.
    pub now_ns: u64,
    /// Every event of this sandbox up to this one was given to the decider before, and
    /// none that happened before the request is missing, but for those that an
    /// `audit.gap` reports.
    pub through_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    /// What decided, the strictest first.
    pub rules: Vec<String>,
    /// For the user, in words. Can be empty. Whoever shows it escapes it (SEC-14).
    pub explanation: String,
    /// IBAC-80: what the decider needs to make the decision again. For the log.
    pub record: Option<IbacRecord>,
    /// What the decider calls this decision. The user's answer names it (IR-11).
    pub numbers: Vec<u64>,
    /// IR-15: a yes is about this one time, and "for the task" is no answer.
    pub once: bool,
    /// About a commit.
    pub noted: Noted,
}

pub trait SlowPathDecider: Send + Sync {
    /// Can take as long as a model needs, so the caller holds no lock meanwhile. An error
    /// is a refusal. A panic ends the daemon (SEC-03): then nobody gets an answer, which
    /// is a refusal too.
    fn decide(&self, request: &SlowPathRequest, context: &DecisionContext<'_>) -> Decision;
}

/// The grant, and nothing else.
#[derive(Debug, Clone, Copy, Default)]
pub struct CedarOnly;

impl SlowPathDecider for CedarOnly {
    fn decide(&self, request: &SlowPathRequest, context: &DecisionContext<'_>) -> Decision {
        let Some(request) = Request::of(request) else {
            // Nothing that a grant decides, so nothing is added to what it says of the rest.
            return Decision {
                verdict: Verdict::Allow,
                rules: Vec::new(),
                explanation: String::new(),
                record: None,
                numbers: Vec::new(),
                once: false,
                noted: Noted::default(),
            };
        };
        let ruling = context.engine.decide(context.policy, &request);
        Decision {
            verdict: ruling.verdict,
            rules: vec![ruling.rule],
            explanation: String::new(),
            record: None,
            numbers: Vec::new(),
            once: false,
            noted: Noted::default(),
        }
    }
}

/// Asks a decider. The answer is never less strict than that of the grant, whatever the
/// decider says. It is asked also when the grant refuses, for its record.
#[must_use]
pub fn decide(
    decider: &dyn SlowPathDecider,
    request: SlowPathRequest,
    context: &DecisionContext<'_>,
) -> Decision {
    let request = request.bounded();
    let floor = CedarOnly.decide(&request, context);
    let decision = decider.decide(&request, context);
    if decision.verdict < floor.verdict {
        // What it said about its own answer would not fit.
        return Decision {
            record: decision.record,
            numbers: decision.numbers,
            noted: decision.noted,
            ..floor
        };
    }
    decision
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::{
        bytes::RawBytes,
        grant::{HostRule, TaskGrant},
        request::{Address, ChangeKind, FileAction, Runs},
    };

    const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n[fs]\nwrite = [\"/workspace/src/\"]\nask = [\"/workspace/package.json\"]\n[net]\nallow_hosts = [\"example.org:443\"]\nunlisted = \"deny\"\n";

    struct Always(Verdict);
    impl SlowPathDecider for Always {
        fn decide(&self, _: &SlowPathRequest, _: &DecisionContext<'_>) -> Decision {
            Decision {
                verdict: self.0,
                rules: vec!["always".into()],
                explanation: "because".into(),
                record: IbacRecord::new(1.into()),
                numbers: vec![7],
                once: false,
                noted: Noted::default(),
            }
        }
    }

    fn write(path: &str) -> SlowPathRequest {
        SlowPathRequest::File {
            action: FileAction::Write,
            path: RawBytes(path.as_bytes().to_vec()),
            directory: false,
            setid: false,
        }
    }

    fn egress(target: &str) -> SlowPathRequest {
        SlowPathRequest::Egress {
            target: HostRule::try_from(target.to_owned()).unwrap(),
            address: Address::Public,
        }
    }

    /// INV-1, IBAC-50: a decider can only make an answer stricter.
    #[test]
    fn pol06_no_decider_is_less_strict_than_the_grant() {
        use Verdict::{Allow, Ask, Deny};
        let engine = Engine::new().unwrap();
        let policy = engine
            .compile(&TaskGrant::parse(GRANT.as_bytes()).unwrap())
            .unwrap();
        let context = DecisionContext {
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            engine: &engine,
            policy: &policy,
            generation: 1,
            now_ns: 0,
            through_seq: 0,
        };
        let commit = SlowPathRequest::Commit {
            path: RawBytes(b"/workspace/src/a".to_vec()),
            kind: ChangeKind::File,
            size: 1,
            mode: 0o644,
            before: None,
            runs: Runs::ByPath,
            packages: None,
        };
        let whole = SlowPathRequest::Whole {
            changed: 3,
            deleted: 1,
            diff: None,
        };
        for (request, grant) in [
            (write("/workspace/src/a"), Allow),
            (write("/workspace/package.json"), Ask),
            (write("/workspace/README"), Deny),
            (write(&format!("/workspace/src/{}", "a".repeat(5000))), Deny),
            (egress("example.org:443"), Allow),
            (egress("example.com:443"), Deny),
            (commit, Allow),
            (whole, Allow),
        ] {
            let ask = |d: &dyn SlowPathDecider| decide(d, request.clone(), &context);
            assert_eq!(ask(&CedarOnly).verdict, grant, "{request:?}");
            for says in [Allow, Ask, Deny] {
                let decision = ask(&Always(says));
                assert_eq!(decision.verdict, grant.max(says), "{request:?}");
                assert!(decision.record.is_some());
                assert_eq!(decision.numbers, [7]);
                assert_eq!(decision.explanation.is_empty(), says < grant);
            }
        }
    }
}
