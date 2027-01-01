//! What decides about a sandbox besides its grant (IBAC-50, IR-11).
//!
//! The daemon knows only [`Engine`]. Everything that passes it is a value that could be sent
//! somewhere, so that the engine can move to a process of its own without any change of the
//! daemon. Until then, [`Local`] runs it in threads of the daemon, which means as root.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod local;

pub use local::Local;
pub use thrianta_ibac::evidence::{Answer, Resolution};

use serde::{Deserialize, Serialize};
use thrianta_common::{
    event::{Event, EventClass, IbacRecord},
    grant::{Added, TaskGrant},
    id::{SandboxId, TaskId},
};
use thrianta_ibac::{
    intent::{Hints, Intent, TaskClass},
    npmrc::Npmrc,
    rules::Task,
};
use thrianta_policy::slow::SlowPathDecider;

/// The longest text of a [`Declared`]. The task has 64 KiB, and twice that when it is escaped.
pub const MAX_DECLARED: usize = 256 * 1024;

/// Every reason is a refusal of what was asked.
#[derive(Debug, thiserror::Error)]
pub enum Failed {
    #[error("the task is not valid: {0}")]
    Declared(String),
    #[error("what is known about a commit is not valid: {0}")]
    Request(String),
    #[error("the engine cannot start: {0}")]
    Start(String),
    #[error("the engine did not answer in time")]
    Late,
    #[error("the engine has lost track of the sandbox")]
    Lost,
    #[error("the engine does not know the sandbox")]
    Unknown,
}

/// What the user wants the agent to do, and what follows from it for the rules. The launcher
/// makes it as the user, who has written the grant as well (IBAC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    pub intent: Intent,
    pub task: Task,
    /// Which `.npmrc` hold nothing (IR-16). Without it, all are secret.
    #[serde(default, skip_serializing_if = "Npmrc::is_empty")]
    pub npmrc: Npmrc,
}

impl Declared {
    pub fn parse(text: &str) -> Result<Self, Failed> {
        if text.len() > MAX_DECLARED {
            return Err(Failed::Declared("it is too long".into()));
        }
        let invalid = |e: &dyn std::fmt::Display| Failed::Declared(e.to_string());
        let new: Self = serde_json::from_str(text).map_err(|e| invalid(&e))?;
        // This checks the text and its size as well.
        let intent = serde_json::to_vec(&new.intent).map_err(|e| invalid(&e))?;
        Intent::parse(&intent).map_err(|e| invalid(&e))?;
        Ok(new)
    }

    /// For a grant that comes without a task: nothing is known, so nothing is outside of a
    /// scope, and no host is the one of a model.
    pub fn nothing(grant: &TaskGrant, at: u64, uid: u32) -> Result<Self, Failed> {
        let text = if grant.task.description.trim().is_empty() {
            "(not said)"
        } else {
            &grant.task.description
        };
        let intent = Intent::declare(text.to_owned(), at, uid, Hints::default());
        let fs = &grant.fs;
        Ok(Self {
            intent: intent.map_err(|e| Failed::Declared(e.to_string()))?,
            task: Task {
                class: TaskClass::General,
                forbid: Default::default(),
                hosts: grant.net.allow_hosts.clone(),
                model_hosts: Vec::new(),
                expected: fs.write.iter().chain(&fs.ask).cloned().collect(),
                declared: false,
                files: None,
                reported: Default::default(),
            },
            npmrc: Npmrc::default(),
        })
    }
}

/// A sandbox that the engine is to follow.
pub struct Start {
    pub at_ns: u64,
    pub sandbox_id: SandboxId,
    pub task_id: TaskId,
    pub uid: u32,
    /// The text of the grant.
    pub grant: String,
    /// POL-08
    pub added: Added,
    /// BPF-03
    pub generation: u32,
    pub declared: Declared,
}

/// Something happened that is no question, and the user has to look at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    pub sandbox_id: SandboxId,
    /// Escaped (SEC-14).
    pub text: String,
    /// The engine itself is the reason, so no [`Said`] tells of it.
    pub lost: bool,
}

/// For the log: a decision, an answer to one, rules that became stricter, or an alarm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub of: (SandboxId, TaskId),
    pub class: EventClass,
    pub record: IbacRecord,
}

/// [`SlowPathDecider::decide`] answers within [`local::DEADLINE`], or refuses.
pub trait Engine: SlowPathDecider {
    /// Before anything runs in the sandbox. Returns what was put in force, for the log. If
    /// it fails, there is no sandbox.
    fn start(&self, start: Start) -> Result<IbacRecord, Failed>;

    /// POL-08: the grant became stricter. If it fails, everything is refused from now on.
    fn amend(
        &self,
        at_ns: u64,
        sandbox: SandboxId,
        added: Added,
        generation: u32,
    ) -> Result<(), Failed>;

    /// In the order of the log. Never waits.
    fn observe(&self, event: &Event);

    /// The user has answered. Never waits.
    fn resolve(&self, resolution: Resolution);

    /// What it has said since the last call, in the order in which it happened to each sandbox.
    /// The log needs that order to make the decisions again (INV-4). What a call of `decide` or
    /// `amend` led to is there when that call returns.
    fn said(&self) -> Vec<Said>;

    /// Since the last call.
    fn alarms(&self) -> Vec<Alarm>;

    /// Whether it follows this sandbox and has not lost track of it.
    fn follows(&self, sandbox: SandboxId) -> bool;

    fn end(&self, sandbox: SandboxId);
}
