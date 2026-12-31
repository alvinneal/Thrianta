//! IBAC-80: what a decision was based on, so that it can be explained and made
//! again (INV-4).

use crate::{
    combine::{Budget, Config, Final, Influence, combine},
    decision::{Decision, Outcome},
    digest::Digest,
    intent::TaskClass,
    judge::{
        Answer as Said, JudgeError, JudgeId, JudgeInput, JudgeOutput, MAX_OUTPUT, Question, parse,
    },
    request::Request,
    rules::Version,
    summary::Summary,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};
use thrianta_common::{bytes::RawBytes, id::SandboxId, ipc::Scope};

pub const EVIDENCE_VERSION: u16 = 1;

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        EVIDENCE_VERSION => Ok(EVIDENCE_VERSION),
        v => Err(D::Error::custom(format_args!(
            "unsupported evidence version {v}"
        ))),
    }
}

/// What was in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Basis {
    pub intent: Digest,
    pub class: TaskClass,
    /// Of the text of the grant.
    pub grant: Digest,
    /// Of [`crate::rules::Task`].
    pub task: Digest,
    /// BPF-03: goes up with each change of the rules while the sandbox runs.
    pub generation: u32,
    pub rule_packs: BTreeMap<String, Version>,
    /// How many events were known. If a log has fewer of them, the decision cannot be
    /// made again.
    pub events: u64,
    pub combine: Config,
    pub budget: Budget,
}

/// What a judge said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Testimony {
    pub id: JudgeId,
    reply: Reply,
    pub latency_ms: u32,
    /// How many events were known when it was asked. If [`Basis::events`] is more, it did
    /// not know the last ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Answer {
        /// Of the whole answer. If that is more than [`MAX_OUTPUT`], it was not used.
        length: u64,
        start: RawBytes,
    },
    Failed(JudgeError),
}

impl Testimony {
    #[must_use]
    pub fn new(id: JudgeId, reply: Result<Vec<u8>, JudgeError>, latency_ms: u32) -> Self {
        let reply = match reply {
            Ok(mut raw) => {
                let length = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                raw.truncate(MAX_OUTPUT);
                Reply::Answer {
                    length,
                    start: RawBytes(raw),
                }
            }
            Err(e) => Reply::Failed(e),
        };
        Self {
            id: id.bounded(),
            reply,
            latency_ms,
            events: None,
        }
    }

    #[must_use]
    pub fn to(question: &Question, answer: Said, latency_ms: u32) -> Self {
        Self {
            events: Some(question.events),
            ..Self::new(answer.id, answer.raw, latency_ms)
        }
    }

    /// Always from the recorded bytes, so there is only one way to read them.
    pub fn output(&self) -> Result<JudgeOutput, JudgeError> {
        match &self.reply {
            // The start of a long answer can be a valid one.
            Reply::Answer { length, start }
                if u64::try_from(start.0.len()).is_ok_and(|n| n == *length) =>
            {
                parse(&start.0)
            }
            Reply::Answer { .. } => Err(JudgeError::TooLong),
            Reply::Failed(e) => Err(*e),
        }
    }
}

/// One decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(deserialize_with = "version")]
    v: u16,
    /// Counts from 1 in each sandbox.
    pub number: u64,
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    /// Of `request`.
    request_hash: Digest,
    /// In full: a hash would not do to make the decision again.
    request: Request,
    pub basis: Basis,
    d0: Decision,
    judge: Option<Testimony>,
    /// What a judge is told about it, without the lines of a diff. With the answer of the
    /// user it is an example to learn from, so it is there whenever the user is asked,
    /// also without a judge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub told: Option<Box<JudgeInput>>,
    /// Of a commit as a whole: every change, and which rule has something to say about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Box<Summary>>,
    result: Final,
    /// Nobody has to be asked again.
    pub standing: Option<Standing>,
    /// SEC-15: a yes is about this one connection, so "for the task" is no answer to offer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub once: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde wants it like this"
)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// SEC-15: the user has said yes to this before, for as long as the task runs: to the
/// same request, and to all of the reasons to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Standing {
    pub uid: u32,
    /// Of the decision that the user was asked about.
    pub number: u64,
}

/// Stands for a judge among the reasons to ask.
const JUDGE: &str = "judge";

impl Evidence {
    /// Puts D0 and the answer together. There is no other way to a final decision.
    pub fn new(
        number: u64,
        at_ns: u64,
        sandbox_id: SandboxId,
        request: Request,
        basis: Basis,
        d0: Decision,
        judge: Option<Testimony>,
    ) -> Result<Self, serde_json::Error> {
        let request = request.bounded();
        Ok(Self {
            v: EVIDENCE_VERSION,
            number,
            at_ns,
            sandbox_id,
            request_hash: request.digest()?,
            result: result(&d0, judge.as_ref(), &basis),
            request,
            basis,
            d0,
            judge,
            told: None,
            changes: None,
            standing: None,
            once: false,
        })
    }

    /// What the sandbox does.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        match self.result.outcome {
            Outcome::Ask if self.standing.is_some() => Outcome::Allow,
            other => other,
        }
    }

    /// Why the user is asked. Empty if nobody is.
    #[must_use]
    pub fn asks(&self) -> BTreeSet<String> {
        if self.result.outcome != Outcome::Ask {
            return BTreeSet::new();
        }
        let judged = match self.result.influence {
            Influence::Escalated(_) | Influence::Doubt | Influence::Muted => Some(JUDGE.to_owned()),
            Influence::None | Influence::Advice => None,
        };
        asks(&self.d0).into_iter().chain(judged).collect()
    }

    #[must_use]
    pub fn request(&self) -> &Request {
        &self.request
    }

    #[must_use]
    pub fn request_hash(&self) -> Digest {
        self.request_hash
    }

    #[must_use]
    pub fn d0(&self) -> &Decision {
        &self.d0
    }

    #[must_use]
    pub fn judge(&self) -> Option<&Testimony> {
        self.judge.as_ref()
    }

    #[must_use]
    pub fn result(&self) -> Final {
        self.result
    }

    /// Whether the record agrees with itself. [`crate::replay`] also makes D0 again.
    #[must_use]
    pub fn holds(&self) -> bool {
        self.result == result(&self.d0, self.judge.as_ref(), &self.basis)
            && self
                .request
                .digest()
                .is_ok_and(|hash| hash == self.request_hash)
    }
}

/// The rules that ask the user. Empty if nobody is asked.
#[must_use]
pub fn asks(d0: &Decision) -> BTreeSet<String> {
    let asks = d0.outcome() == Outcome::Ask;
    d0.rule_ids().filter(|_| asks).map(String::from).collect()
}

fn result(d0: &Decision, judge: Option<&Testimony>, basis: &Basis) -> Final {
    let answer = judge.and_then(|j| j.output().ok()).map(|o| o.judgement());
    combine(d0.outcome(), answer.as_ref(), basis.budget, &basis.combine)
}

/// What a judge said about a question to the user that did not wait for it (IBAC-70). A
/// record of its own, as the decision is written already. From [`crate::run::Run::opine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opinion {
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    /// Of the decision.
    pub number: u64,
    pub judge: Testimony,
    /// Never less than an ask. `None`: the question had been answered already.
    pub result: Option<Final>,
}

/// How an ask ended. A record of its own, as the log is only appended to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    /// Of the decision.
    pub number: u64,
    pub answer: Answer,
}

/// Only a user can approve (SEC-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    Approved { uid: u32, scope: Scope },
    Refused { uid: u32 },
    TimedOut,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decision::{Reason, Tightening},
        judge::NullJudge,
    };

    const OBJECTION: &str = r#"{"verdict":"inconsistent","confidence":0.9,"category":"exfiltration","reason":"","tighten":[]}"#;

    fn evidence(request: Request, d0: Outcome, reply: Result<Vec<u8>, JudgeError>) -> Evidence {
        let basis = Basis {
            intent: Digest::of("intent", b"x"),
            class: TaskClass::Fix,
            grant: Digest::of("grant", b"x"),
            task: Digest::of("task", b"x"),
            generation: 1,
            rule_packs: BTreeMap::new(),
            events: 1,
            combine: Config::default(),
            budget: Budget::Left,
        };
        let d0 = Decision::strictest(vec![Reason {
            outcome: d0,
            rule: "grant:x".into(),
            text: "\u{10ffff}".repeat(1024),
        }]);
        let judge = Testimony::new(NullJudge::id(), reply, 7);
        let id = SandboxId::from_random_bytes([1; 16]);
        Evidence::new(1, 5, id, request, basis, d0, Some(judge)).unwrap()
    }

    fn exec(path: &[u8]) -> Request {
        Request::Exec { path: path.into() }
    }

    #[test]
    fn inv4_a_record_holds_after_a_round_trip() {
        let raw = OBJECTION.as_bytes().to_vec();
        let made = evidence(exec(b"/x"), Outcome::Allow, Ok(raw));
        assert_eq!(made.result().outcome, Outcome::Ask);
        let json = serde_json::to_value(&made).unwrap();
        let read: Evidence = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(read, made);
        assert!(read.holds());

        for (at, value) in [
            ("/result/outcome", "allow".into()),
            ("/d0/outcome", "deny".into()),
            ("/request/path/text", "/y".into()),
            ("/basis/budget", "spent".into()),
            ("/judge/reply/answer/start/text", "{}".into()),
        ] {
            let mut changed = json.clone();
            *changed.pointer_mut(at).unwrap() = value;
            let changed: Evidence = serde_json::from_value(changed).unwrap();
            assert!(!changed.holds(), "{at}");
        }
        for (at, value) in [("/v", 2.into()), ("/request/type", "other".into())] {
            let mut changed = json.clone();
            *changed.pointer_mut(at).unwrap() = value;
            assert!(serde_json::from_value::<Evidence>(changed).is_err(), "{at}");
        }
    }

    #[test]
    fn inv5_a_failed_model_changes_nothing() {
        // Longer than allowed, and valid if only the start is looked at.
        let long = format!("{OBJECTION}{}", " ".repeat(MAX_OUTPUT)).into_bytes();
        for reply in [
            Err(JudgeError::Timeout),
            Err(JudgeError::Unavailable),
            Ok(Vec::new()),
            Ok(long),
        ] {
            for d0 in Outcome::ALL {
                let e = evidence(exec(b"/x"), d0, reply.clone());
                assert_eq!(e.result().outcome, d0);
                assert_eq!(e.result().influence, Influence::None);
                let json = serde_json::to_vec(&e).unwrap();
                assert!(serde_json::from_slice::<Evidence>(&json).unwrap().holds());
            }
        }
        let e = evidence(exec(b"/x"), Outcome::Allow, Ok(OBJECTION.into()));
        assert_eq!(e.result().influence, Influence::Escalated(Tightening::Ask));
    }

    /// A line of the audit log has at most 64 KiB.
    #[test]
    fn sec19_a_record_has_a_limit() {
        for byte in [0, b'"', 0xff] {
            let path = vec![byte; 1 << 20];
            let e = evidence(exec(&path), Outcome::Deny, Ok(vec![byte; 1 << 20]));
            let size = serde_json::to_vec(&e).unwrap().len();
            assert!(size < 48 * 1024, "{size}");
        }
    }

    #[test]
    fn sec15_nothing_but_a_user_approves() {
        for bad in [
            r#""approved""#,
            r#"{"approved":{"scope":"once"}}"#,
            r#"{"timed_out":{"scope":"once"}}"#,
        ] {
            assert!(serde_json::from_str::<Answer>(bad).is_err(), "{bad}");
        }
    }
}
