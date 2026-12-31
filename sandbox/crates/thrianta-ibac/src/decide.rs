//! The deterministic decider (IBAC-50).
//!
//! Layer 1 is the grant's own policy in `thrianta-policy`. Layer 2, the rule packs, can
//! only add an ask or a denial, or a note that decides nothing.

use crate::{
    decision::{Decision, Outcome, Reason},
    judge::tighten::{self, Limit},
    request::Request,
    rules::{Finding, Rules, Task},
    session::Session,
};
use thrianta_policy::{Engine, Policy, PolicyError, Verdict};

pub struct Decider {
    engine: Engine,
}

/// A grant, compiled, and what rules know about its task.
#[derive(Debug, Clone)]
pub struct InForce {
    pub policy: Policy,
    pub task: Task,
    /// IBAC-69
    pub suggested: Vec<Limit>,
}

impl Decider {
    pub fn new() -> Result<Self, PolicyError> {
        Ok(Self {
            engine: Engine::new()?,
        })
    }

    #[must_use]
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// D0. A pure function (INV-2).
    #[must_use]
    pub fn decide(
        &self,
        request: &Request,
        session: &Session,
        force: &InForce,
        rules: &Rules,
        now_ns: u64,
    ) -> Decision {
        let (mut findings, notes) = rules.check(request, session, &force.task, now_ns);
        findings.extend(tighten::check(&force.suggested, request, &force.task));
        self.with(request, &force.policy, findings).noting(notes)
    }

    #[must_use]
    pub fn with(&self, request: &Request, grant: &Policy, findings: Vec<Finding>) -> Decision {
        let added = findings.into_iter().map(|f| Reason {
            outcome: f.outcome.into(),
            rule: f.rule,
            text: f.text,
        });
        let mut reasons = vec![self.layer_1(request, grant)];
        reasons.extend(added);
        Decision::strictest(reasons)
    }

    fn layer_1(&self, request: &Request, grant: &Policy) -> Reason {
        let Some(question) = request.as_policy() else {
            return Reason {
                outcome: Outcome::Allow,
                rule: "grant:each change".into(),
                text: "the grant decides about each change by itself".into(),
            };
        };
        let ruling = self.engine.decide(grant, &question);
        let (outcome, says) = match ruling.verdict {
            Verdict::Allow => (Outcome::Allow, "allowed by the grant"),
            Verdict::Ask => (Outcome::Ask, "the grant asks"),
            Verdict::Deny => (Outcome::Deny, "refused by the grant"),
        };
        Reason {
            outcome,
            // `question` escapes what is the agent's.
            text: format!("{question}: {says} ({})", ruling.rule),
            rule: format!("grant:{}", ruling.rule),
        }
    }
}
