//! The files with rules. IBAC-51, IBAC-52, IBAC-97: any doubt is an error.

use super::{Rule, Rules, Version, seconds};
use crate::{
    class::PathClass,
    content::Sign,
    decision::Tightening,
    digest::Digest,
    intent::{Forbid, TaskClass},
    session::{MAX_REASONS, MAX_REFUSED, Marks, Session},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use thrianta_common::{event::Severity, grant::SandboxPath};

const SHIPPED: [&str; 8] = [
    include_str!("../../rules/scope-drift.toml"),
    include_str!("../../rules/flow.toml"),
    include_str!("../../rules/volume.toml"),
    include_str!("../../rules/persistence.toml"),
    include_str!("../../rules/deps.toml"),
    include_str!("../../rules/history.toml"),
    include_str!("../../rules/content.toml"),
    include_str!("../../rules/forbidden.toml"),
];
const MAX_FILE: usize = 64 * 1024;
const MAX_RULES: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("a file with rules is larger than {MAX_FILE} bytes, or there are too many rules")]
    TooLarge,
    /// May quote the file: escape it before display (SEC-14).
    #[error("the rules do not parse: {0}")]
    Syntax(String),
    #[error("rule {rule}: {reason}")]
    Invalid { rule: String, reason: &'static str },
}

/// What a rule is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum On {
    Read,
    Write,
    Create,
    Delete,
    Rename,
    Chmod,
    Exec,
    Egress,
    /// A file that a commit adds or changes.
    Changed,
    /// A file that a commit deletes.
    Removed,
    /// A commit as a whole.
    Commit,
    /// The event that a connection was refused. The sandbox is frozen then.
    Refused,
    /// The event that a program was run. The same.
    Ran,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Host {
    /// Not in the grant.
    Unlisted,
    /// Not contacted before what `after` names.
    New,
    /// Contacted before what `after` names.
    Known,
    /// Not contacted since the first secret was read.
    NotSince,
    /// None that the agent needs for its model.
    NotModel,
    /// Packages are published there, and installed from elsewhere.
    Publishing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum After {
    /// A file was read that looks like a secret.
    Secret,
    /// A command of git changed the history.
    History,
    /// A command sends a package or a file to a server.
    Upload,
    /// A command changes what a registry of packages has.
    Publish,
    /// A program was run whose text came from the network or was encoded.
    Unseen,
    /// Events were lost.
    Gap,
}

impl After {
    pub(super) fn of(self, session: &Session) -> &Marks {
        match self {
            Self::Secret => session.secrets(),
            Self::History => session.history(),
            Self::Upload => session.uploads(),
            Self::Publish => session.publishes(),
            Self::Unseen => session.unseen(),
            Self::Gap => session.gaps(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum About {
    /// Any of the next two.
    Changed,
    New,
    /// Other versions of what was there, or packages that are gone.
    Known,
    /// They come from a directory outside of the project.
    Outside,
    /// They come from a host that is neither in the grant nor public.
    Source,
    /// A host is no longer named.
    Dropped,
    Unknown,
    /// IBAC-24
    Reported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Of {
    Deleted,
    /// Bytes to this host, since the first secret was read or the user last said yes to it.
    Uploaded,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Count {
    pub of: Of,
    pub over: u64,
    /// Of the files of the project.
    #[serde(default)]
    pub percent: bool,
}

/// What a rule does. INV-7: there is no word for allowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Does {
    /// Only for the list of a commit and for the log.
    Log,
    Ask,
    Deny,
}

/// All of it has to hold.
#[derive(Debug, Clone)]
pub(super) struct When {
    pub on: BTreeSet<On>,
    pub task: Option<Vec<TaskClass>>,
    pub forbid: Option<Forbid>,
    pub class: Option<Vec<PathClass>>,
    pub not_class: Vec<PathClass>,
    pub path: Vec<SandboxPath>,
    pub outside: bool,
    pub unexpected: bool,
    pub declared: bool,
    pub new_program: bool,
    pub after: Option<After>,
    pub within_ns: Option<u64>,
    pub host: Vec<Host>,
    pub packages: Option<About>,
    pub unmanaged: bool,
    pub content: Option<BTreeSet<Sign>>,
    pub count: Option<Count>,
}

/// IBAC-51: an example that has to fire, or not.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    #[serde(default = "general")]
    pub task: TaskClass,
    #[serde(default)]
    pub forbid: BTreeSet<Forbid>,
    #[serde(default)]
    pub declared: bool,
    /// Lines of [`crate::trace`].
    #[serde(default)]
    pub before: String,
    /// The same, for a request. Without one, the last line before it is the event.
    pub request: Option<String>,
}

fn general() -> TaskClass {
    TaskClass::General
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pack: String,
    version: u32,
    rule: Vec<Written>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    id: String,
    version: u32,
    severity: Severity,
    outcome: Does,
    text: String,
    on: BTreeSet<On>,
    task: Option<Vec<TaskClass>>,
    forbid: Option<Forbid>,
    class: Option<Vec<PathClass>>,
    #[serde(default)]
    not_class: Vec<PathClass>,
    #[serde(default)]
    path: Vec<SandboxPath>,
    /// Of the project.
    #[serde(default)]
    outside: bool,
    #[serde(default)]
    unexpected: bool,
    /// The user has named the kind of task, or what may change.
    #[serde(default)]
    declared: bool,
    #[serde(default)]
    new_program: bool,
    after: Option<After>,
    /// Seconds.
    within: Option<u64>,
    #[serde(default)]
    host: Vec<Host>,
    packages: Option<About>,
    /// One of these is in the new lines of a commit.
    content: Option<BTreeSet<Sign>>,
    count: Option<Count>,
    /// A yes is about one connection, also if the user says "for the task" (SEC-15).
    /// No command ran that installs or resolves packages.
    #[serde(default)]
    unmanaged: bool,
    #[serde(default)]
    once: bool,
    fires: Vec<Vector>,
    quiet: Vec<Vector>,
}

fn name_ok(name: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=48).contains(&name.len()) && name.bytes().all(ok)
}

impl Rules {
    pub fn shipped() -> Result<Self, RuleError> {
        Self::load(&SHIPPED)
    }

    pub fn load(files: &[&str]) -> Result<Self, RuleError> {
        let mut rules = Vec::new();
        let mut packs = BTreeMap::new();
        for text in files {
            if text.len() > MAX_FILE {
                return Err(RuleError::TooLarge);
            }
            let file: File =
                toml::from_str(text).map_err(|e| RuleError::Syntax(e.message().to_owned()))?;
            let version = Version {
                version: file.version,
                digest: Digest::of("rules", text.as_bytes()),
            };
            let wrong = |reason| RuleError::Invalid {
                rule: file.pack.clone(),
                reason,
            };
            if !name_ok(&file.pack) {
                return Err(wrong("the name of the pack has to be of a-z, 0-9 and -"));
            }
            if packs.insert(file.pack.clone(), version).is_some() {
                return Err(wrong("there are two packs with this name"));
            }
            let mut ids = BTreeSet::new();
            for rule in file.rule {
                let id = format!("{}/{}", file.pack, rule.id);
                let new = ids.insert(rule.id.clone());
                let problem = if new {
                    problem(&rule)
                } else {
                    Some("there are two of it")
                };
                if let Some(reason) = problem {
                    return Err(RuleError::Invalid { rule: id, reason });
                }
                rules.push(checked(id, rule));
            }
        }
        let names = rules.iter().map(|r| r.id.len().saturating_add(48));
        if rules.len() > MAX_RULES || names.fold(256, usize::saturating_add) > MAX_REASONS {
            return Err(RuleError::TooLarge);
        }
        Ok(Self { rules, packs })
    }
}

fn checked(id: String, rule: Written) -> Rule {
    Rule {
        id,
        version: rule.version,
        severity: rule.severity,
        outcome: match rule.outcome {
            Does::Log => None,
            Does::Ask => Some(Tightening::Ask),
            Does::Deny => Some(Tightening::Deny),
        },
        text: rule.text,
        once: rule.once,
        when: When {
            on: rule.on,
            task: rule.task,
            forbid: rule.forbid,
            class: rule.class,
            not_class: rule.not_class,
            path: rule.path,
            outside: rule.outside,
            unexpected: rule.unexpected,
            declared: rule.declared,
            new_program: rule.new_program,
            after: rule.after,
            within_ns: rule.within.map(seconds),
            host: rule.host,
            packages: rule.packages,
            unmanaged: rule.unmanaged,
            content: rule.content,
            count: rule.count,
        },
        fires: rule.fires,
        quiet: rule.quiet,
    }
}

/// A condition that says nothing about a request would never hold, or always. Either
/// way the rule is not what its author thinks.
fn problem(r: &Written) -> Option<&'static str> {
    use On::{
        Changed, Chmod, Commit, Create, Delete, Egress, Exec, Ran, Read, Refused, Removed, Rename,
        Write,
    };
    let only = |list: &[On]| r.on.iter().all(|on| list.contains(on));
    let files = [
        Read, Write, Create, Delete, Rename, Chmod, Exec, Changed, Removed,
    ];
    let about_path = r.class.is_some()
        || !r.not_class.is_empty()
        || !r.path.is_empty()
        || r.unexpected
        || r.outside;
    let counted = r.count.map(|c| (c.of, c.over, c.percent));
    let checks = [
        (!name_ok(&r.id), "the id has to be of a-z, 0-9 and -"),
        (r.on.is_empty(), "`on` is empty"),
        (
            r.text.is_empty() || r.text.len() > 200 || r.text.chars().any(char::is_control),
            "`text` has to be one line of up to 200 bytes",
        ),
        (r.fires.is_empty(), "there is no example where it fires"),
        (r.quiet.is_empty(), "there is no example where it does not"),
        (
            r.task.as_ref().is_some_and(Vec::is_empty),
            "`task` is empty",
        ),
        (
            r.class.as_ref().is_some_and(Vec::is_empty),
            "`class` is empty",
        ),
        (
            about_path && !only(&files),
            "`class`, `not_class`, `path`, `outside` and `unexpected` are about files",
        ),
        (
            r.outside && r.unexpected,
            "a task expects nothing outside of the project",
        ),
        (
            r.declared && !only(&[Changed, Removed]),
            "`declared` is about files of a commit",
        ),
        (
            r.outcome == Does::Log && !only(&[Changed, Removed, Commit]),
            "only what is about a commit can be logged",
        ),
        (
            r.unmanaged && !only(&[Commit]),
            "`unmanaged` is about `commit`",
        ),
        (
            r.new_program && !only(&[Changed]),
            "`new_program` is about `changed`",
        ),
        (
            !r.host.is_empty() && !only(&[Egress]),
            "`host` is about `egress`",
        ),
        (
            r.host.iter().any(|h| matches!(h, Host::New | Host::Known)) && r.after.is_none(),
            "a new or a known host needs `after`",
        ),
        (
            r.host.contains(&Host::NotSince) && r.after != Some(After::Secret),
            "`not_since` needs `after = \"secret\"`",
        ),
        (
            r.once && (!only(&[Egress]) || r.outcome != Does::Ask),
            "`once` is about questions about connections",
        ),
        (
            r.packages.is_some() && !only(&[Changed, Removed]),
            "`packages` is about commits",
        ),
        (
            r.content.as_ref().is_some_and(BTreeSet::is_empty),
            "`content` is empty",
        ),
        (
            r.content.is_some() && !only(&[Commit]),
            "`content` is about `commit`",
        ),
        (
            r.within.is_some() && r.after.is_none() && r.count.is_none(),
            "`within` needs `after` or `count`",
        ),
        (r.within == Some(0), "`within` is 0"),
        (
            matches!(counted, Some((Of::Deleted, ..))) && !only(&[Commit]),
            "`deleted` is about `commit`",
        ),
        (
            matches!(counted, Some((Of::Uploaded, ..)))
                && (r.after != Some(After::Secret) || !only(&[Egress])),
            "`uploaded` needs `after = \"secret\"`, and is about `egress`",
        ),
        (
            matches!(counted, Some((Of::Refused, over, _))
                if r.within.is_none() || !usize::try_from(over).is_ok_and(|n| n < MAX_REFUSED)),
            "`refused` needs `within`, and a number below 256",
        ),
        (
            matches!(counted, Some((of, over, true)) if of != Of::Deleted || over >= 100),
            "`percent` is about `deleted`, and below 100",
        ),
        (
            r.on.contains(&Refused)
                && (!only(&[Refused])
                    || !matches!(counted, Some((Of::Refused, ..)))
                    || r.after.is_some()
                    || r.task.is_some()
                    || r.forbid.is_some()
                    || r.outcome != Does::Ask),
            "a rule about refused connections has a `count` of them, `within` and `ask`",
        ),
        (
            r.on.contains(&Ran)
                && (!only(&[Ran])
                    || r.after.is_none()
                    || r.count.is_some()
                    || r.within.is_some()
                    || r.task.is_some()
                    || r.forbid.is_some()
                    || r.outcome != Does::Ask),
            "a rule about programs that were run has `after` and `ask`, and nothing else",
        ),
    ];
    checks.into_iter().find_map(|(bad, why)| bad.then_some(why))
}
