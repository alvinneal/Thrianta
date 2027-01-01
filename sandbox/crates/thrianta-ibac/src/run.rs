//! The engine for one sandbox: what is in force, what happened, and the decisions.
//!
//! The daemon (phase I4), the replay of a log and the evaluation all use this, so what
//! is tested is what runs. It reads no clock and no file.

use crate::{
    class::{Classes, PathClass},
    combine::{Config, Influence, combine},
    decide::{Decider, InForce},
    decision::{Decision, Outcome, Tightening},
    digest::Digest,
    evidence::{Basis, Evidence, Opinion, Resolution, Testimony, asks},
    intent::Intent,
    judge::{
        JudgeInput, Question, When,
        diff::Diff,
        tighten::{Limit, MAX_LIMITS, What},
    },
    npmrc::Npmrc,
    own::Own,
    request::Request,
    rules::{Finding, Rules, Task},
    session::Session,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thrianta_common::{
    event::{Event, IbacRecord},
    grant::{Added, GrantError, TaskGrant},
    id::SandboxId,
};
use thrianta_policy::PolicyError;

pub const CONTEXT_VERSION: u16 = 1;

/// What is left free in the record of a context when a sandbox starts: enough for every
/// rule that can be added later. So no rule is ever refused for want of room.
const ROOM: usize = 80 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("the grant is not valid: {0}")]
    Grant(#[from] GrantError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("the record cannot be written: {0}")]
    Record(#[from] serde_json::Error),
    #[error("the grant, the task and the report about packages are too large together: {0} bytes")]
    TooLarge(usize),
    #[error("it is about another sandbox")]
    OtherSandbox,
    #[error("the rules have generation {now}, and this is {new}")]
    Older { now: u32, new: u32 },
}

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        CONTEXT_VERSION => Ok(CONTEXT_VERSION),
        v => Err(D::Error::custom(format_args!(
            "unsupported context version {v}"
        ))),
    }
}

/// What the user has set, in full. Recorded when a sandbox starts and with each
/// change, as a decision names it only by its digests (INV-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    #[serde(deserialize_with = "version")]
    v: u16,
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    /// BPF-03
    pub generation: u32,
    pub intent: Intent,
    /// The text of the file.
    pub grant: String,
    /// POL-08
    pub added: Added,
    /// IBAC-69: rules that a judge suggested. Those about paths are in `added`.
    pub suggested: Vec<Limit>,
    pub task: Task,
    pub combine: Config,
    /// From whoever starts the sandbox, who can read the project before the agent does.
    #[serde(default, skip_serializing_if = "Npmrc::is_empty")]
    pub npmrc: Npmrc,
}

impl Context {
    #[must_use]
    pub fn new(
        at_ns: u64,
        sandbox_id: SandboxId,
        intent: Intent,
        grant: String,
        task: Task,
        combine: Config,
    ) -> Self {
        Self {
            v: CONTEXT_VERSION,
            at_ns,
            sandbox_id,
            generation: 1,
            intent,
            grant,
            added: Added::default(),
            suggested: Vec::new(),
            task,
            combine,
            npmrc: Npmrc::default(),
        }
    }

    /// DMN-03: after a restart, the daemon has a new engine for a sandbox that still runs.
    /// It has seen nothing and counts from 1. In the log, that is a context with the number
    /// of the one before; whatever changes the rules has the next number.
    #[must_use]
    pub fn starts_again(&self, before: &Self) -> bool {
        self.generation == before.generation
    }

    /// Whether the new engine has what the one before had.
    #[must_use]
    pub fn same_rules(&self, before: &Self) -> bool {
        (
            &self.intent,
            &self.grant,
            &self.added,
            &self.suggested,
            &self.npmrc,
        ) == (
            &before.intent,
            &before.grant,
            &before.added,
            &before.suggested,
            &before.npmrc,
        )
    }

    fn grant(&self) -> Result<TaskGrant, GrantError> {
        TaskGrant::parse_with(self.grant.as_bytes(), self.added.clone())
    }

    /// SEC-19, INV-4: a context that does not fit in the log could not be replayed.
    fn check_size(&self) -> Result<(), RunError> {
        let later = serde_json::to_vec(&(&self.added, &self.suggested))?.len();
        let size = serde_json::to_vec(self)?.len().saturating_sub(later);
        if size > IbacRecord::MAX.saturating_sub(ROOM) {
            return Err(RunError::TooLarge(size));
        }
        Ok(())
    }

    /// Adds a rule. `None` if it is there already, or there is no room for it.
    fn with(&self, limit: &Limit) -> Option<Self> {
        let mut new = self.clone();
        if let What::Path(path) = &limit.what {
            let grant = self.grant().ok()?;
            let grant = match limit.outcome {
                Tightening::Ask => grant.add_ask(path.clone()),
                Tightening::Deny => grant.add_deny(path.clone()),
            };
            new.added = grant.ok()??.added;
        } else {
            if self.suggested.contains(limit) || self.suggested.len() >= MAX_LIMITS {
                return None;
            }
            new.suggested.push(limit.clone());
        }
        Some(new)
    }
}

/// IBAC-69: what a judge suggested, after all checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tightened {
    /// For `TightenPolicy`, and to show to the user.
    pub limits: Vec<Limit>,
    /// For [`Run::amend`], with the next generation.
    pub context: Context,
}

/// An event alone gave reason to freeze the sandbox and to ask the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alarm {
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    pub finding: Finding,
}

#[derive(Clone)]
pub struct Run<'a> {
    decider: &'a Decider,
    rules: &'a Rules,
    context: Context,
    force: InForce,
    intent: Digest,
    grant: Digest,
    task: Digest,
    session: Session,
}

impl<'a> Run<'a> {
    /// Slow, as the grant is compiled and checked (POL-05).
    pub fn new(decider: &'a Decider, rules: &'a Rules, context: Context) -> Result<Self, RunError> {
        context.check_size()?;
        let grant = context.grant()?;
        Ok(Self {
            decider,
            rules,
            force: InForce {
                policy: decider.engine().compile(&grant)?,
                task: context.task.clone(),
                suggested: context.suggested.clone(),
            },
            intent: Digest::of_json("intent", &context.intent)?,
            grant: Digest::of_json(
                "grant",
                &(&context.grant, &context.added, &context.suggested),
            )?,
            task: if context.npmrc.is_empty() {
                Digest::of_json("task", &context.task)?
            } else {
                Digest::of_json("task", &(&context.task, &context.npmrc))?
            },
            session: Session::default()
                .with_npmrc(context.npmrc.clone())
                .with_own(Own::of(&grant)),
            context,
        })
    }

    /// IBAC-12, POL-08: the user or a tightening changed something. What happened stays
    /// known.
    ///
    /// A file that was secret stays secret, whatever the new context says (INV-3).
    pub fn amend(&mut self, mut context: Context) -> Result<(), RunError> {
        let (now, new) = (self.context.generation, context.generation);
        if context.sandbox_id != self.context.sandbox_id {
            return Err(RunError::OtherSandbox);
        }
        if new <= now {
            return Err(RunError::Older { now, new });
        }
        context.npmrc = self.context.npmrc.meet(&context.npmrc);
        let npmrc = context.npmrc.clone();
        let session = std::mem::take(&mut self.session);
        match Self::new(self.decider, self.rules, context) {
            Ok(new) => {
                let own = session.own().meet(new.session.own());
                let session = session.with_npmrc(npmrc).with_own(own);
                *self = Self { session, ..new };
            }
            Err(e) => {
                self.session = session;
                return Err(e);
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn task(&self) -> &Task {
        &self.force.task
    }

    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }

    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// In the order of the log.
    pub fn observe(&mut self, event: &Event) -> Vec<Alarm> {
        self.session.observe(event);
        let found = self.rules.alarms(event, &self.session);
        if !found.is_empty() {
            self.session.alarmed();
        }
        let alarm = |finding| Alarm {
            at_ns: event.ts_ns,
            sandbox_id: self.context.sandbox_id,
            finding,
        };
        found.into_iter().map(alarm).collect()
    }

    /// D0 as it is now, to see whether a judge is worth asking.
    #[must_use]
    pub fn look(&self, request: &Request, now_ns: u64) -> Decision {
        self.decider
            .decide(request, &self.session, &self.force, self.rules, now_ns)
    }

    /// What to ask a judge, if that makes sense. `d0` is from [`Run::look`].
    ///
    /// IBAC-70: it is asked about what the user is asked about anyway, and about a commit
    /// as a whole. Whatever is allowed or refused goes on at once. A connection never
    /// waits for a judge: its answer comes later, and the user sees it if the question is
    /// still open.
    #[must_use]
    pub fn question(
        &self,
        request: &Request,
        d0: &Decision,
        diff: Option<&Diff>,
    ) -> Option<Question> {
        let when = match (request, d0.outcome()) {
            (_, Outcome::Deny) | (Request::Commit { .. }, _) => return None,
            (Request::Whole { .. }, _) => When::First,
            (_, Outcome::Allow) => return None,
            (Request::Egress { .. }, Outcome::Ask) => When::Later,
            (Request::File { .. } | Request::Exec { .. }, Outcome::Ask) => When::First,
        };
        // Nobody is asked again, so nobody needs advice.
        let known = request.clone().bounded().digest().ok()?;
        if self.session.standing(known, &asks(d0)).is_some() {
            return None;
        }
        Some(Question {
            input: self.told(request, d0, diff),
            when,
            events: self.session.events(),
        })
    }

    fn told(&self, request: &Request, d0: &Decision, diff: Option<&Diff>) -> JudgeInput {
        let Context { intent, task, .. } = &self.context;
        JudgeInput::new(request, d0, intent, task, &self.session, diff)
    }

    /// The answer to a question that did not wait ([`When::Later`]). It is advice for
    /// the user, or a refusal if the user has said that a judge may refuse. If the
    /// question has been answered already, it changes nothing.
    pub fn opine(&mut self, number: u64, at_ns: u64, judge: Testimony) -> Opinion {
        let open = self.session.is_open(number);
        let result = open.then(|| {
            let answer = judge.output().ok().map(|o| o.judgement());
            let budget = self.session.budget(at_ns);
            combine(Outcome::Ask, answer.as_ref(), budget, &self.context.combine)
        });
        if result.is_some_and(|r| r.outcome == Outcome::Deny) {
            self.session.close(number);
        }
        Opinion {
            at_ns,
            sandbox_id: self.context.sandbox_id,
            number,
            judge,
            result,
        }
    }

    /// Of a commit: whether the user or a judge should look at this change first.
    #[must_use]
    pub fn unusual(&self, evidence: &Evidence) -> bool {
        let path = evidence.request().path();
        let expected = path.is_some_and(|p| self.context.task.expects(p));
        !expected || evidence.d0().outcome() != Outcome::Allow
    }

    /// Of a commit: a task like this is not expected to change this file. What git or a
    /// build makes is never expected, and says nothing.
    fn outside(&self, evidence: &Evidence) -> bool {
        let path = evidence.request().path();
        path.is_some_and(|p| {
            let classes = Classes::of(p);
            !self.context.task.expects(p)
                && !classes.has(PathClass::Git)
                && !classes.has(PathClass::Output)
        })
    }

    /// IBAC-69: what follows from the suggestions in an answer. They count only with an
    /// objection that counts: a judge that is sure enough, and was not stopped because
    /// it objects to everything.
    pub fn suggestions(&mut self, evidence: &Evidence) -> Option<Tightened> {
        let influence = evidence.result().influence;
        if !matches!(influence, Influence::Escalated(_) | Influence::Advice) {
            return None;
        }
        let output = evidence.judge()?.output().ok()?;
        let mut limits = Vec::new();
        let mut context = self.context.clone();
        for suggestion in output.tighten() {
            let task = &self.context.task;
            let Some(limit) = Limit::check(suggestion, task, &self.context.combine) else {
                continue;
            };
            let Some(new) = context.with(&limit) else {
                continue;
            };
            if !self.session.tighten(evidence.at_ns) {
                break;
            }
            context = new;
            limits.push(limit);
        }
        if limits.is_empty() {
            return None;
        }
        context.at_ns = evidence.at_ns;
        context.generation = context.generation.saturating_add(1);
        Some(Tightened { limits, context })
    }

    /// D0 is made here, also if [`Run::look`] was called before a judge answered: what
    /// happened in the meantime counts.
    pub fn decide(
        &mut self,
        request: Request,
        now_ns: u64,
        judge: Option<Testimony>,
    ) -> Result<Evidence, RunError> {
        let request = request.bounded();
        let basis = Basis {
            intent: self.intent,
            class: self.context.task.class,
            grant: self.grant,
            task: self.task,
            generation: self.context.generation,
            rule_packs: self.rules.packs().clone(),
            events: self.session.events(),
            combine: self.context.combine.clone(),
            budget: self.session.budget(now_ns),
        };
        let d0 = self.look(&request, now_ns);
        let mut evidence = Evidence::new(
            self.session.next_number(),
            now_ns,
            self.context.sandbox_id,
            request,
            basis,
            d0,
            judge,
        )?;
        let request = evidence.request_hash();
        evidence.once = self.rules.once(&evidence.asks());
        evidence.standing = self.session.standing(request, &evidence.asks());
        if evidence.outcome() == Outcome::Ask || evidence.judge().is_some() {
            let told = self.told(evidence.request(), evidence.d0(), None);
            evidence.told = Some(Box::new(told));
        }
        if matches!(evidence.request(), Request::Whole { .. }) {
            evidence.changes = Some(Box::new(self.session.summary().clone()));
        }
        let (usual, outside) = (!self.unusual(&evidence), self.outside(&evidence));
        self.session.decided(&evidence, usual, outside);
        Ok(evidence)
    }

    pub fn resolve(&mut self, resolution: &Resolution) {
        if resolution.sandbox_id == self.context.sandbox_id {
            self.session.resolve(resolution);
        }
    }
}
