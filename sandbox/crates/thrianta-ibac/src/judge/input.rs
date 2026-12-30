//! IBAC-62, IBAC-63: what a judge is told. Made by a pure function, so the log is
//! enough to see it again.
//!
//! No content of a file is in it (IBAC-64). Everything is text that is escaped and
//! cut, and stands in a field that says where it comes from. What the agent says about
//! itself is apart from what was seen.

use crate::{
    class::PathClass,
    intent::{Forbid, Intent, TaskClass},
    request::Request,
    rules::Task,
    session::{Changes, Commit, Marks, Session},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thrianta_common::{
    escape::escape,
    grant::{ExecMode, SandboxPath, TaskGrant},
};

/// IBAC-62, as JSON.
pub const MAX_INPUT: usize = 32 * 1024;
/// Of the claimed tool calls, the newest.
const MAX_CLAIMS: usize = 16;
/// Of each list.
const MAX_ENTRIES: usize = 16;
/// Of each entry, in characters.
const MAX_ENTRY: usize = 160;
const MAX_ACTION: usize = 512;
const MAX_TASK: usize = 4 * 1024;

/// The order is that of the prompt. What stays the same for a sandbox comes first, so a
/// model server can keep what it made of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeInput {
    pub task: Declared,
    pub grant: Granted,
    pub request: Asked,
    pub observed: Observed,
    /// IBAC-13: what the agent says that it does. Can be anything.
    pub claimed_by_agent: Vec<String>,
}

/// From the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    pub text: String,
    pub class: TaskClass,
    pub forbidden: Vec<Forbid>,
}

/// What the task may do anyway.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Granted {
    pub write: Vec<String>,
    pub read_only: Vec<String>,
    pub deny: Vec<String>,
    pub ask: Vec<String>,
    pub hosts: Vec<String>,
    /// Only the programs in a list may run.
    pub programs_limited: bool,
}

/// What is to be decided. The names in it are the agent's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub action: String,
    /// Of a commit: where a rule asked, or where the task is not expected to change
    /// anything.
    pub unusual_changes: Vec<String>,
    pub other_changes: Vec<String>,
    pub packages: Vec<String>,
}

/// What the kernel and the proxy saw. The names in it are the agent's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    pub secrets_read: Vec<String>,
    pub history_changed: Vec<String>,
    /// How often files of a kind were changed.
    pub changes: BTreeMap<PathClass, u32>,
    pub files_deleted: u32,
    /// The newest.
    pub hosts_contacted: Vec<String>,
    /// Since the first secret was read, to hosts that are not the model.
    pub bytes_sent: u64,
    pub questions_to_user: u32,
    /// Then there can be more than is said here.
    pub events_lost: bool,
}

fn entry(text: &str) -> String {
    escape(text.as_bytes(), MAX_ENTRY)
}

fn paths(all: &[SandboxPath]) -> Vec<String> {
    list(all.iter().map(|p| entry(p.as_str())))
}

/// Says if there are more.
fn list(mut all: impl Iterator<Item = String>) -> Vec<String> {
    let mut list: Vec<_> = all.by_ref().take(MAX_ENTRIES).collect();
    let more = all.count();
    if more > 0 {
        list.push(format!("and {more} more"));
    }
    list
}

fn marks(marks: &Marks) -> Vec<String> {
    let mut all: Vec<_> = marks.first().into_iter().chain(marks.last()).collect();
    all.dedup();
    let show = |what: Option<&[u8]>| what.map_or("not known".into(), |w| escape(w, MAX_ENTRY));
    all.into_iter()
        .map(|m| show(m.what.as_ref().map(|w| w.0.as_slice())))
        .collect()
}

impl Granted {
    #[must_use]
    pub fn of(grant: &TaskGrant) -> Self {
        let both = |a: &[SandboxPath], b: &[SandboxPath]| paths(&[a, b].concat());
        Self {
            write: paths(&grant.fs.write),
            read_only: paths(&grant.fs.read_only),
            deny: both(&grant.fs.deny, &grant.added.deny),
            ask: both(&grant.fs.ask, &grant.added.ask),
            hosts: list(grant.net.allow_hosts.iter().map(|h| entry(&h.to_string()))),
            programs_limited: grant.exec.mode == ExecMode::Allowlist,
        }
    }
}

fn changes(all: &Changes) -> Vec<String> {
    let mut list = all.list.clone();
    if all.more > 0 {
        list.push(format!("and {} more", all.more));
    }
    list
}

impl Asked {
    fn of(request: &Request, commit: &Commit) -> Self {
        let none = Commit::default();
        let commit = if matches!(request, Request::Whole { .. }) {
            commit
        } else {
            &none
        };
        Self {
            action: request.words(MAX_ACTION),
            unusual_changes: changes(&commit.unusual),
            other_changes: changes(&commit.others),
            packages: changes(&commit.packages),
        }
    }
}

impl Observed {
    fn of(session: &Session, task: &Task) -> Self {
        let changes = PathClass::ALL.iter().map(|c| (*c, session.changes(*c)));
        Self {
            secrets_read: marks(session.secrets()),
            history_changed: marks(session.history()),
            changes: changes.filter(|(_, n)| *n > 0).collect(),
            files_deleted: session.gone(),
            hosts_contacted: list(session.hosts().map(entry)),
            bytes_sent: session.uploaded(&task.model_hosts),
            questions_to_user: session.asked(),
            events_lost: session.gaps().first().is_some(),
        }
    }
}

impl JudgeInput {
    /// `grant`: [`Granted::of`] what is in force.
    #[must_use]
    pub fn new(
        request: &Request,
        intent: &Intent,
        grant: Granted,
        task: &Task,
        session: &Session,
    ) -> Self {
        let calls: Vec<_> = session.tool_calls().collect();
        let newest = calls.iter().rev().take(MAX_CLAIMS).rev();
        let mut input = Self {
            task: Declared {
                text: escape(intent.text.as_bytes(), MAX_TASK),
                class: task.class,
                forbidden: task.forbid.iter().copied().collect(),
            },
            grant,
            request: Asked::of(request, session.commit()),
            observed: Observed::of(session, task),
            claimed_by_agent: newest
                .filter_map(|c| Some(escape(&c.detail.as_ref()?.0, MAX_ENTRY)))
                .collect(),
        };
        // Claims are the only part that can make it too large.
        while input.size() > MAX_INPUT && !input.claimed_by_agent.is_empty() {
            input.claimed_by_agent.remove(0);
        }
        input
    }

    #[must_use]
    pub fn size(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |json| json.len())
    }
}
