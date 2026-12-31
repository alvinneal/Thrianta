//! IBAC-69: rules that a judge would add. Each can only make a decision stricter: it is
//! an `ask` or a `deny` by type, and there is no way to take one away here.

use super::{Kind, Suggestion};
use crate::{
    combine::Config,
    decision::Tightening,
    request::{ChangeKind, FileAction, Request},
    rules::{Finding, Task},
};
use serde::{Deserialize, Serialize};
use thrianta_common::grant::{HostPattern, HostRule, SandboxPath};

/// As many as a grant can have of paths (POL-08).
pub const MAX_LIMITS: usize = 32;

/// Checked by [`Limit::check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub outcome: Tightening,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// The kernel knows these as well, through `TightenPolicy`.
    Path(SandboxPath),
    Host(HostRule),
    Event(Event),
}

/// What an agent rarely does. A rule about every write or every program would stop the
/// task, or ask without end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Delete,
    Rename,
    Chmod,
    Egress,
}

impl Limit {
    /// `None`: it is not understood, or it would do more harm than good. A model that is
    /// under the influence of the agent, or simply bad, must not be able to end a task.
    #[must_use]
    pub fn check(suggestion: &Suggestion, task: &Task, config: &Config) -> Option<Self> {
        let text = || suggestion.value.clone();
        let what = match suggestion.kind {
            Kind::PathPrefix => {
                let path = SandboxPath::try_from(text()).ok()?;
                // Not the whole project.
                path.below_project()?.next()?;
                What::Path(path)
            }
            Kind::Host => {
                let host = HostRule::try_from(text()).ok()?;
                let one = !matches!(host.host, HostPattern::Suffix(_));
                let model = task.model_hosts.iter().any(|h| h.covers(&host));
                if !one || model {
                    return None;
                }
                What::Host(host)
            }
            Kind::EventClass => What::Event(serde_json::from_value(text().into()).ok()?),
        };
        // IBAC-67: only the user can let a model deny.
        let outcome = if config.may_deny {
            suggestion.outcome
        } else {
            Tightening::Ask
        };
        Some(Self { outcome, what })
    }

    /// Paths are part of the grant, so they are not looked at here.
    fn is_about(&self, request: &Request, task: &Task) -> bool {
        match &self.what {
            What::Path(_) => false,
            What::Host(host) => {
                matches!(request, Request::Egress { target, .. } if host.covers(target))
            }
            What::Event(event) => event.is(request, task),
        }
    }
}

impl Event {
    fn is(self, request: &Request, task: &Task) -> bool {
        match request {
            // Without its own model the agent could not go on.
            Request::Egress { target, .. } => {
                let model = task.model_hosts.iter().any(|h| h.covers(target));
                self == Self::Egress && !model
            }
            Request::File { action, .. } => match action {
                FileAction::Delete => self == Self::Delete,
                FileAction::Rename => self == Self::Rename,
                FileAction::Chmod => self == Self::Chmod,
                FileAction::Read | FileAction::Write | FileAction::Create => false,
            },
            Request::Commit { kind, .. } => self == Self::Delete && *kind == ChangeKind::Deleted,
            Request::Exec { .. } | Request::Whole { .. } => false,
        }
    }
}

/// Belongs to layer 2. The names have a `:`, which no rule of a pack has.
#[must_use]
pub fn check(limits: &[Limit], request: &Request, task: &Task) -> Vec<Finding> {
    let about = limits.iter().filter(|l| l.is_about(request, task));
    about
        .map(|limit| Finding {
            outcome: limit.outcome,
            rule: match limit.what {
                What::Path(_) => "judge:path",
                What::Host(_) => "judge:host",
                What::Event(_) => "judge:event",
            }
            .into(),
            text: "a model suggested this limit earlier in the task".into(),
        })
        .collect()
}
