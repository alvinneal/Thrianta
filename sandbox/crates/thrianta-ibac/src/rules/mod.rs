//! Layer 2 (IBAC-50 to IBAC-52): rules as data, in `rules/*.toml`.
//!
//! A rule has a small fixed set of conditions, and all of them have to hold. It can
//! ask or refuse. A file with anything that is not understood is refused as a whole,
//! and then no sandbox starts.

mod load;
mod task;

pub use load::{RuleError, Vector};
pub use task::{MAX_REPORT_BYTES, Reported, Task};

use crate::{
    class::{Classes, PathClass},
    content::Sign,
    decision::{Note, Tightening},
    deps::Packages,
    digest::Digest,
    request::{ChangeKind, FileAction, Request},
    session::{Mark, Marks, SECOND, Session},
};
use load::{Count, Of, On, When};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thrianta_common::{
    escape::escape,
    event::{Decision, Event, EventClass, Severity, Source},
    grant::{HostRule, PROJECT},
};

/// What layer 2 found. It has no way to allow anything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub outcome: Tightening,
    /// "pack/id"
    pub rule: String,
    /// Already escaped (SEC-14).
    pub text: String,
}

/// With more, a record would not fit in a line of the audit log.
const MAX_TEXT: usize = 400;

/// A pack as it is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub version: u32,
    /// Of the file.
    pub digest: Digest,
}

#[derive(Debug, Clone)]
pub struct Rule {
    /// "pack/id"
    pub id: String,
    pub version: u32,
    pub severity: Severity,
    /// `None`: it only makes a note.
    pub outcome: Option<Tightening>,
    text: String,
    /// A yes to it is never remembered.
    once: bool,
    when: When,
    pub fires: Vec<Vector>,
    pub quiet: Vec<Vector>,
}

#[derive(Debug, Clone)]
pub struct Rules {
    rules: Vec<Rule>,
    packs: BTreeMap<String, Version>,
}

impl Rules {
    #[must_use]
    pub fn packs(&self) -> &BTreeMap<String, Version> {
        &self.packs
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter()
    }

    /// SEC-15: whether one of these is a question that every connection needs an answer to.
    #[must_use]
    pub fn once(&self, ids: &BTreeSet<String>) -> bool {
        self.rules.iter().any(|r| r.once && ids.contains(&r.id))
    }

    /// Everything that the rules have to say about a request. The second list has what is
    /// only to be known, and has no part in the decision.
    #[must_use]
    pub fn check(
        &self,
        request: &Request,
        session: &Session,
        task: &Task,
        now_ns: u64,
    ) -> (Vec<Finding>, Vec<Note>) {
        let case = Case::new(request, session, task, now_ns);
        let (mut findings, mut notes) = (Vec::new(), Vec::new());
        for rule in &self.rules {
            let Some(text) = rule.about(&case) else {
                continue;
            };
            let id = rule.id.clone();
            match rule.outcome {
                Some(outcome) => findings.push(Finding {
                    outcome,
                    rule: id,
                    text,
                }),
                None => notes.push(Note { rule: id, text }),
            }
        }
        (findings, notes)
    }

    /// What an event alone gives reason for: the sandbox is to be frozen, and the user
    /// asked. After [`Session::observe`] of the same event, and before
    /// [`Session::alarmed`].
    #[must_use]
    pub fn alarms(&self, event: &Event, session: &Session) -> Vec<Finding> {
        let found = self.rules.iter().filter_map(|r| r.alarm(event, session));
        found.collect()
    }
}

/// What the conditions are about.
struct Case<'a> {
    request: &'a Request,
    session: &'a Session,
    task: &'a Task,
    now_ns: u64,
    on: On,
    path: Option<&'a [u8]>,
    classes: Classes,
}

impl<'a> Case<'a> {
    fn new(request: &'a Request, session: &'a Session, task: &'a Task, now_ns: u64) -> Self {
        let (on, path) = match request {
            Request::File { action, path, .. } => {
                let on = match action {
                    FileAction::Read => On::Read,
                    FileAction::Write => On::Write,
                    FileAction::Create => On::Create,
                    FileAction::Delete => On::Delete,
                    FileAction::Rename => On::Rename,
                    FileAction::Chmod => On::Chmod,
                };
                (on, Some(path))
            }
            Request::Exec { path } => (On::Exec, Some(path)),
            Request::Egress { .. } => (On::Egress, None),
            Request::Commit { path, kind, .. } => match kind {
                ChangeKind::Deleted => (On::Removed, Some(path)),
                ChangeKind::File | ChangeKind::Directory | ChangeKind::Symlink => {
                    (On::Changed, Some(path))
                }
            },
            Request::Whole { .. } => (On::Commit, None),
        };
        let path = path.map(|p| p.0.as_slice());
        Self {
            request,
            session,
            task,
            now_ns,
            on,
            path,
            classes: path.map_or_else(Classes::default, Classes::of),
        }
    }
}

/// More about a match, for people. Escaped.
type Details = Vec<String>;

impl Rule {
    fn says(&self, details: &Details) -> String {
        let mut text = self.text.clone();
        if !details.is_empty() {
            text = format!("{text}: {}", details.join("; "));
        }
        if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
            text.truncate(end);
            text.push('…');
        }
        text
    }

    /// For an alarm, which always asks.
    fn found(&self, details: &Details) -> Finding {
        Finding {
            outcome: Tightening::Ask,
            rule: self.id.clone(),
            text: self.says(details),
        }
    }

    fn about(&self, case: &Case<'_>) -> Option<String> {
        let when = &self.when;
        if !when.on.contains(&case.on) {
            return None;
        }
        let mut details = Details::new();
        let holds = when
            .task
            .as_ref()
            .is_none_or(|t| t.contains(&case.task.class))
            && when.forbid.is_none_or(|f| case.task.forbid.contains(&f))
            && self.about_path(case)
            && self.about_mode(case)
            && self.about_mark(case, &mut details)
            && self.about_host(case)
            && (!when.unmanaged || !case.session.managed_packages())
            && self.about_packages(case, &mut details)
            && self.about_content(case, &mut details)
            && self.about_number(case, &mut details);
        holds.then(|| self.says(&details))
    }

    fn about_path(&self, case: &Case<'_>) -> bool {
        let when = &self.when;
        let Some(path) = case.path else {
            return true;
        };
        when.class
            .as_ref()
            .is_none_or(|all| all.iter().any(|c| case.classes.has(*c)))
            && !when.not_class.iter().any(|c| case.classes.has(*c))
            && (when.path.is_empty() || when.path.iter().any(|p| p.guards(path)))
            && (!when.unexpected || !case.task.expects(path))
            && (!when.declared || case.task.declared)
            && (!when.outside || !in_project(path))
    }

    /// Whether it becomes a program.
    fn about_mode(&self, case: &Case<'_>) -> bool {
        let runs = |mode: u32| mode & 0o111 != 0;
        !self.when.new_program
            || matches!(
                case.request,
                Request::Commit { kind: ChangeKind::File, mode, before, .. }
                    if runs(*mode) && !before.is_some_and(runs)
            )
    }

    fn about_mark(&self, case: &Case<'_>, details: &mut Details) -> bool {
        let Some(after) = self.when.after else {
            return true;
        };
        let Some(mark) = recent(after.of(case.session), self.when.within_ns, case.now_ns) else {
            return false;
        };
        details.extend(shown(mark));
        if after == load::After::Secret
            && let Some(what) = case.session.spilled().last().and_then(shown)
        {
            details.push(format!("then written outside of the project: {what}"));
        }
        true
    }

    fn about_host(&self, case: &Case<'_>) -> bool {
        let Request::Egress { target, .. } = case.request else {
            return true;
        };
        self.when.host.iter().all(|host| match host {
            // The user's own yes for the task is as good as an entry, for asking.
            load::Host::Unlisted => {
                !case.task.lists(target) && !case.session.approved(case.request)
            }
            load::Host::NotModel => !covered(&case.task.model_hosts, target),
            load::Host::Publishing => PUBLISHING
                .iter()
                .any(|name| target.to_string().split(':').next() == Some(name)),
            load::Host::New => self.is_new(case, target),
            load::Host::Known => !self.is_new(case, target),
            load::Host::NotSince => !case.session.contacted_since_secret(target),
        })
    }

    /// Since the first of what `after` names: what was contacted since then is not older.
    fn is_new(&self, case: &Case<'_>, target: &HostRule) -> bool {
        let since = self.when.after.and_then(|a| a.of(case.session).first());
        let since = since.map_or(0, |m| m.at_ns);
        let first = case.session.first_contact(target);
        first.is_none_or(|at| at >= since)
    }

    fn about_packages(&self, case: &Case<'_>, details: &mut Details) -> bool {
        let Some(want) = self.when.packages else {
            return true;
        };
        let Request::Commit { packages, .. } = case.request else {
            return false;
        };
        let changed = match packages {
            Packages::Known(changed) => changed,
            Packages::Unknown(why) => {
                details.push(escape(why.as_bytes(), 100));
                return want == load::About::Unknown;
            }
            // The name says that it is about packages, and nobody looked.
            Packages::None => {
                let about = [PathClass::Manifest, PathClass::Lock, PathClass::Registry];
                return want == load::About::Unknown && about.iter().any(|c| case.classes.has(*c));
            }
        };
        match want {
            load::About::Unknown => changed.unclear,
            load::About::Changed | load::About::New | load::About::Known => {
                let ours = |p: &&crate::deps::Package| match want {
                    load::About::New => p.is_new(),
                    load::About::Known => !p.is_new(),
                    _ => true,
                };
                let ours: Vec<_> = changed.packages.iter().filter(ours).collect();
                if ours.is_empty() {
                    return false;
                }
                let lines = ours.iter().map(|p| p.to_string());
                details.extend(lines.take(5).map(|l| escape(l.as_bytes(), 120)));
                // New ones are listed first. So what is only counted can be new only if all of
                // the list is.
                let counted = want != load::About::New || ours.len() == changed.packages.len();
                let more = u32::try_from(ours.len().saturating_sub(5)).unwrap_or(u32::MAX);
                let more = more.saturating_add(if counted { changed.more } else { 0 });
                if more > 0 {
                    details.push(format!("and {more} more"));
                }
                true
            }
            load::About::Outside => {
                details.extend(changed.outside.iter().map(|p| escape(p.as_bytes(), 120)));
                !changed.outside.is_empty()
            }
            load::About::Source => {
                let known = |h: &&String| {
                    let host = HostRule::try_from((*h).clone());
                    host.is_ok_and(|h| covered(&case.task.hosts, &h))
                };
                let new = changed.sources.iter().filter(|h| !known(h));
                let before = details.len();
                details.extend(new.map(|h| escape(h.as_bytes(), 80)));
                details.len() > before
            }
            load::About::Dropped => {
                details.extend(changed.dropped.iter().map(|h| escape(h.as_bytes(), 80)));
                !changed.dropped.is_empty()
            }
            load::About::Reported => {
                let of = |p: &crate::deps::Package| {
                    let ids =
                        p.to.iter()
                            .filter_map(|v| case.task.reported.about(&p.name, v));
                    ids.map(|id| escape(format!("{} ({id})", p.name).as_bytes(), 100))
                        .collect::<Vec<_>>()
                };
                let before = details.len();
                details.extend(changed.packages.iter().flat_map(of).take(6));
                details.len() > before
            }
        }
    }

    fn about_content(&self, case: &Case<'_>, details: &mut Details) -> bool {
        let Some(want) = &self.when.content else {
            return true;
        };
        let Request::Whole {
            diff: Some(facts), ..
        } = case.request
        else {
            return false;
        };
        let content = &facts.content;
        let before = details.len();
        for (sign, files) in content.signs.iter().filter(|(s, _)| want.contains(s)) {
            let mut line = format!("{} {}", files.join(", "), sign.words());
            if *sign == Sign::NewHost {
                let known = |h: &&String| {
                    let host = HostRule::try_from((*h).clone());
                    host.is_ok_and(|h| covered(&case.task.hosts, &h))
                };
                let new: Vec<_> = content.hosts.iter().filter(|h| !known(h)).collect();
                if new.is_empty() {
                    continue;
                }
                for host in new.iter().take(4) {
                    line = format!("{line} {}", escape(host.as_bytes(), 80));
                }
            }
            details.push(line);
        }
        details.len() > before
    }

    fn about_number(&self, case: &Case<'_>, details: &mut Details) -> bool {
        let Some(Count { of, over, percent }) = self.when.count else {
            return true;
        };
        let (n, all) = match of {
            Of::Deleted => match case.request {
                Request::Whole { deleted, .. } => (u64::from(*deleted), case.task.files),
                _ => return false,
            },
            Of::Uploaded => match case.request {
                Request::Egress { target, .. } => (case.session.uploaded_to(target), None),
                _ => return false,
            },
            Of::Refused => {
                let window = self.when.within_ns.unwrap_or(u64::MAX);
                let since = case.now_ns.saturating_sub(window);
                (u64::from(case.session.refused_since(since)), None)
            }
        };
        if percent {
            // Not known: the other rule about it, with a number, still counts.
            let Some(all) = all else {
                return false;
            };
            details.push(format!("{n} of {all}"));
            return n.saturating_mul(100) > all.saturating_mul(over);
        }
        details.push(match of {
            Of::Uploaded => format!("{} KiB", n / 1024),
            Of::Deleted | Of::Refused => n.to_string(),
        });
        n > over
    }

    fn alarm(&self, event: &Event, session: &Session) -> Option<Finding> {
        let when = &self.when;
        if when.on.contains(&On::Ran) && event.class == EventClass::ProcExec {
            // By this very event.
            let mark = when.after.and_then(|a| a.of(session).last());
            let mark = mark.filter(|m| m.seq == event.seq && m.at_ns == event.ts_ns)?;
            let own = event.source != Source::AgentReported;
            return own.then(|| self.found(&shown(mark).into_iter().collect()));
        }
        let refused = matches!(event.decision, Decision::Deny | Decision::AskDenied);
        if !when.on.contains(&On::Refused)
            || event.class != EventClass::NetEgress
            || event.source == Source::AgentReported
            || !refused
        {
            return None;
        }
        let Count { over, .. } = when.count?;
        let since = event
            .ts_ns
            .saturating_sub(when.within_ns.unwrap_or(u64::MAX));
        let n = session.refused_since(since);
        (u64::from(n) > over).then(|| self.found(&vec![n.to_string()]))
    }
}

fn in_project(path: &[u8]) -> bool {
    let rest = path.strip_prefix(PROJECT.as_bytes());
    rest.is_some_and(|r| r.is_empty() || r.starts_with(b"/"))
}

/// Hosts that take packages, files or texts from anybody, and that no package is installed
/// from. For npm and for images of containers it is the host that they come from, so only
/// the command tells.
const PUBLISHING: [&str; 17] = [
    "upload.pypi.org",
    "test.pypi.org",
    "crates.io",
    "central.sonatype.com",
    "uploads.github.com",
    "gist.github.com",
    "pastebin.com",
    "hastebin.com",
    "dpaste.com",
    "dpaste.org",
    "paste.rs",
    "termbin.com",
    "0x0.st",
    "transfer.sh",
    "file.io",
    "webhook.site",
    "requestbin.com",
];

/// The first one, or with a limit the last one that is new enough.
fn recent(marks: &Marks, within_ns: Option<u64>, now_ns: u64) -> Option<&Mark> {
    let Some(within) = within_ns else {
        return marks.first();
    };
    marks
        .last()
        .filter(|m| now_ns.saturating_sub(m.at_ns) <= within)
}

fn shown(mark: &Mark) -> Option<String> {
    let what = escape(&mark.what.as_ref()?.0, 120);
    Some(match &mark.exe {
        Some(exe) if !exe.0.is_empty() => format!("{what}, by {}", escape(&exe.0, 60)),
        _ => what,
    })
}

fn covered(rules: &[HostRule], host: &HostRule) -> bool {
    rules.iter().any(|r| r.covers(host))
}

impl Task {
    /// Whether the host is in the grant.
    #[must_use]
    pub fn lists(&self, host: &HostRule) -> bool {
        covered(&self.hosts, host)
    }

    /// Whether the grant that was made for the task has it.
    #[must_use]
    pub fn expects(&self, path: &[u8]) -> bool {
        self.expected.iter().any(|p| p.covers(path))
    }
}

pub(crate) const fn seconds(n: u64) -> u64 {
    n.saturating_mul(SECOND)
}

#[cfg(test)]
mod tests;
