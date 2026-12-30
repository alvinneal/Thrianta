//! The engine for one sandbox: what is in force, what happened, and the decisions.
//!
//! The daemon (phase I4), the replay of a log and the evaluation all use this, so what
//! is tested is what runs. It reads no clock and no file.

use crate::{
    combine::Config,
    decide::{Decider, InForce},
    decision::Decision,
    digest::Digest,
    evidence::{Basis, Evidence, Resolution, Testimony},
    intent::Intent,
    request::Request,
    rules::{Finding, Rules, Task},
    session::Session,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thrianta_common::{
    event::Event,
    grant::{Added, GrantError, TaskGrant},
    id::SandboxId,
};
use thrianta_policy::PolicyError;

pub const CONTEXT_VERSION: u16 = 1;

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("the grant is not valid: {0}")]
    Grant(#[from] GrantError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("the record cannot be written: {0}")]
    Record(#[from] serde_json::Error),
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
    pub task: Task,
    pub combine: Config,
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
            task,
            combine,
        }
    }

    fn force(&self, decider: &Decider) -> Result<InForce, RunError> {
        let grant = TaskGrant::parse_with(self.grant.as_bytes(), self.added.clone())?;
        Ok(InForce {
            policy: decider.engine().compile(&grant)?,
            task: self.task.clone(),
        })
    }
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
        Ok(Self {
            decider,
            rules,
            force: context.force(decider)?,
            intent: Digest::of_json("intent", &context.intent)?,
            grant: Digest::of_json("grant", &(&context.grant, &context.added))?,
            task: Digest::of_json("task", &context.task)?,
            context,
            session: Session::default(),
        })
    }

    /// IBAC-12, POL-08: the user or a tightening changed something. What happened stays
    /// known.
    pub fn amend(&mut self, context: Context) -> Result<(), RunError> {
        let (now, new) = (self.context.generation, context.generation);
        if context.sandbox_id != self.context.sandbox_id {
            return Err(RunError::OtherSandbox);
        }
        if new <= now {
            return Err(RunError::Older { now, new });
        }
        let session = std::mem::take(&mut self.session);
        match Self::new(self.decider, self.rules, context) {
            Ok(new) => *self = Self { session, ..new },
            Err(e) => {
                self.session = session;
                return Err(e);
            }
        }
        Ok(())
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
        evidence.standing = self.session.standing(&evidence);
        self.session.decided(&evidence);
        Ok(evidence)
    }

    pub fn resolve(&mut self, resolution: &Resolution) {
        if resolution.sandbox_id == self.context.sandbox_id {
            self.session.resolve(resolution);
        }
    }
}
