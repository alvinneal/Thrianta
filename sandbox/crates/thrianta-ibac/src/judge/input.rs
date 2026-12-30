//! IBAC-62, IBAC-63: what a judge is told. Made by a pure function, so the log is
//! enough to see it again.
//!
//! It is short, as a model without a graphics card reads about 100 words in a second.
//! Everything is text that is escaped and cut, and stands in a field that says where it
//! comes from. What the agent says about itself is not in it: it proves nothing.

use super::diff::{Diff, FileDiff};
use crate::{
    class::PathClass,
    decision::{Decision, Outcome},
    intent::{Forbid, Intent, TaskClass},
    request::Request,
    rules::Task,
    session::{Changes, Commit, Marks, Session},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thrianta_common::escape::escape;

/// IBAC-62, as JSON, with a diff.
pub const MAX_INPUT: usize = 32 * 1024;
/// Without the diff. With the instructions about 2,000 tokens at the most.
pub const MAX_TOLD: usize = 6 * 1024;
/// Of each list, except those about a commit.
const MAX_ENTRIES: usize = 8;
/// Of each entry, in characters.
const MAX_ENTRY: usize = 120;
const MAX_ACTION: usize = 300;
/// In characters and in bytes.
const MAX_TASK: usize = 1500;
const MAX_TASK_BYTES: usize = 2000;
/// Reasons of the rules.
const MAX_WHY: usize = 4;

/// The order is that of the prompt. What stays the same for a sandbox comes first, so a
/// model server can keep what it made of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeInput {
    pub task: Declared,
    #[serde(default)]
    pub seen: Seen,
    pub request: Asked,
    /// IBAC-64: only of a commit. Never in the log.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<FileDiff>,
}

/// From the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    pub text: String,
    pub class: TaskClass,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden: Vec<Forbid>,
}

/// What is to be decided. The names in it are the agent's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub action: String,
    /// Why the rules ask the user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub why: Vec<String>,
    /// Of a commit: where a rule asked, or where the task is not expected to change
    /// anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unusual_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
}

/// What the kernel and the proxy saw. The names in it are the agent's.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Seen {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets_read: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history_changed: Vec<String>,
    /// How often files of a kind were changed.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub changes: BTreeMap<PathClass, u32>,
    #[serde(skip_serializing_if = "is_none")]
    pub files_deleted: u32,
    /// The newest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts_contacted: Vec<String>,
    /// Since the first secret was read, to hosts that are not the model.
    #[serde(skip_serializing_if = "is_none")]
    pub bytes_sent: u64,
    #[serde(skip_serializing_if = "is_none")]
    pub questions_to_user: u32,
    /// Then there can be more than is said here.
    #[serde(skip_serializing_if = "is_none")]
    pub events_lost: bool,
}

/// What is not there is not said.
fn is_none<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn entry(text: &str) -> String {
    escape(text.as_bytes(), MAX_ENTRY)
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

fn changes(all: &Changes) -> Vec<String> {
    let mut list = all.list.clone();
    if all.more > 0 {
        list.push(format!("and {} more", all.more));
    }
    list
}

fn task(text: &str) -> String {
    let mut out = escape(text.as_bytes(), MAX_TASK);
    let mut ends = (0..=MAX_TASK_BYTES).rev();
    let end = ends.find(|at| *at <= out.len() && out.is_char_boundary(*at));
    out.truncate(end.unwrap_or(0));
    out
}

impl Asked {
    fn of(request: &Request, d0: Option<&Decision>, commit: &Commit) -> Self {
        let none = Commit::default();
        let commit = if matches!(request, Request::Whole { .. }) {
            commit
        } else {
            &none
        };
        let asks = d0.filter(|d| d.outcome() == Outcome::Ask);
        let reasons = asks.into_iter().flat_map(Decision::reasons);
        let why = reasons.filter(|r| r.outcome == Outcome::Ask).take(MAX_WHY);
        Self {
            action: request.words(MAX_ACTION),
            why: why
                .map(|r| r.text.chars().take(MAX_ENTRY).collect())
                .collect(),
            unusual_changes: changes(&commit.unusual),
            other_changes: changes(&commit.others),
            packages: changes(&commit.packages),
        }
    }
}

impl Seen {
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
    /// `diff` counts only if it is that of the request.
    #[must_use]
    pub fn new(
        request: &Request,
        d0: &Decision,
        intent: &Intent,
        of: &Task,
        session: &Session,
        diff: Option<&Diff>,
    ) -> Self {
        let mut input = Self {
            task: Declared {
                text: task(&intent.text),
                class: of.class,
                forbidden: of.forbid.iter().copied().collect(),
            },
            seen: Seen::of(session, of),
            request: Asked::of(request, Some(d0), session.commit()),
            diff: Vec::new(),
        };
        input.shorten();
        if let Request::Whole {
            diff: Some(facts), ..
        } = request
        {
            let ours = diff.filter(|d| d.facts() == facts);
            input.diff = ours.map(|d| d.files().to_vec()).unwrap_or_default();
        }
        input
    }

    /// With long names everywhere it can be too large. What says least goes first, and
    /// something of the task and of the request always stays.
    fn shorten(&mut self) {
        const MORE: &str = "and more, left out here";
        type Part = fn(&mut JudgeInput) -> &mut Vec<String>;
        // How many of each stay as long as there is something else to leave out.
        let parts: [(Part, usize); 9] = [
            (|i| &mut i.request.other_changes, 0),
            (|i| &mut i.seen.hosts_contacted, 1),
            (|i| &mut i.request.packages, 1),
            (|i| &mut i.request.unusual_changes, 2),
            (|i| &mut i.request.why, 1),
            (|i| &mut i.request.packages, 0),
            (|i| &mut i.seen.hosts_contacted, 0),
            (|i| &mut i.seen.history_changed, 0),
            (|i| &mut i.request.unusual_changes, 0),
        ];
        // Whoever removes one says so, and that takes room as well.
        let max = MAX_TOLD.saturating_sub(MORE.len().saturating_add(8).saturating_mul(parts.len()));
        for (part, keep) in parts {
            let mut cut = false;
            while self.size() > max && part(self).len() > keep {
                part(self).pop();
                cut = true;
            }
            if cut {
                part(self).push(MORE.into());
            }
        }
    }

    /// About nothing much, to see whether a judge answers at all.
    #[must_use]
    pub fn first(task: Declared) -> Self {
        let request = Request::Whole {
            changed: 1,
            deleted: 0,
            diff: None,
        };
        Self {
            task,
            seen: Seen::default(),
            request: Asked::of(&request, None, &Commit::default()),
            diff: Vec::new(),
        }
    }

    #[must_use]
    pub fn size(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |json| json.len())
    }
}
