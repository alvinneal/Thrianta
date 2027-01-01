//! IBAC-40 to IBAC-42: what happened in a sandbox so far, as far as rules need it.
//!
//! A pure function of the events. Only what the kernel, the proxy and the daemon saw
//! counts. What the agent reports is kept apart and is only for the judge (INV-3).
//! Paths and numbers, never contents.

use crate::{
    class::{Classes, PathClass},
    combine::{Budget, Influence},
    command,
    decision::{Outcome, Tightening},
    digest::Digest,
    evidence::{Answer, Evidence, Resolution, Standing},
    npmrc::Npmrc,
    own::Own,
    request::Request,
    shell::Commands,
    summary::{Entry, Summary},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
};
use thrianta_common::{
    bytes::RawBytes,
    escape::escape,
    event::{Decision, Event, EventClass, Flags, Source, Target},
    grant::{HostPattern, HostRule, PROJECT},
    ipc::Scope,
};

/// IBAC-41
pub const MAX_TOOL_CALLS: usize = 64;
const MAX_DETAIL: usize = 1024;
const MAX_HOSTS: usize = 1024;
const MAX_MARKS: usize = 52;
const MAX_MARK: usize = 512;
/// Of the times of refused connections.
pub(crate) const MAX_REFUSED: usize = 256;
const MAX_PATHS: usize = 8192;
/// Of a yes that is forgotten, the user is asked again.
const MAX_ANSWERS: usize = 216;
/// Questions at a time. Of more, the oldest gets no answer that counts for later.
const MAX_ASKING: usize = 64;
/// Of the names of the rules in one answer, with what a set adds. The loader makes sure
/// that all rules together have less.
pub(crate) const MAX_REASONS: usize = 4096;
/// IBAC-72
pub const MAX_ESCALATIONS: usize = 5;
const ESCALATION_NS: u64 = 600 * SECOND;
/// IBAC-69, in the same time.
const MAX_TIGHTENED: usize = 5;
/// Of a commit, in each list.
const MAX_CHANGES: usize = 16;
/// In characters.
const MAX_CHANGE: usize = 120;
/// The same, for the user: what is cut off could be the part that matters.
const MAX_SHOWN: usize = 300;
pub const SECOND: u64 = 1_000_000_000;

/// IBAC-40: at most 4 MiB, with generous amounts for what a map adds to an entry.
const _: () = {
    let paths = 2 * MAX_PATHS * 2 * 48;
    let hosts = MAX_HOSTS * 2 * (253 + 96);
    let marks = 7 * (MAX_MARKS + 1) * 2 * (MAX_MARK + 64);
    let calls = MAX_TOOL_CALLS * (MAX_DETAIL + 4 * 128 + 96);
    let rest = (MAX_ANSWERS + MAX_ASKING) * MAX_REASONS + MAX_REFUSED * 16;
    let summary = 3 * 48 * 1024;
    assert!(paths + hosts + marks + calls + rest + summary < 4 << 20);
};

/// The newest ones of many.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Recent<K, V> {
    entries: BTreeMap<K, (u64, V)>,
    order: BTreeMap<u64, K>,
    next: u64,
    max: usize,
}

impl<K: Ord + Clone, V> Recent<K, V> {
    fn new(max: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            next: 0,
            max,
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(_, v)| v)
    }

    fn newest(&self) -> impl Iterator<Item = &K> {
        self.order.values().rev()
    }

    fn insert(&mut self, key: K, value: V) {
        self.remove(&key);
        while self.entries.len() >= self.max {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.insert(self.next, key.clone());
        self.entries.insert(key, (self.next, value));
        self.next = self.next.saturating_add(1);
    }

    /// It counts as new again, and keeps its value.
    fn touch(&mut self, key: &K) -> Option<&mut V> {
        let (at, value) = self.entries.get_mut(key)?;
        self.order.remove(at);
        *at = self.next;
        self.order.insert(self.next, key.clone());
        self.next = self.next.saturating_add(1);
        Some(value)
    }

    fn remove(&mut self, key: &K) -> bool {
        let old = self.entries.remove(key);
        if let Some((at, _)) = &old {
            self.order.remove(at);
        }
        old.is_some()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn push<T>(list: &mut VecDeque<T>, max: usize, new: T) {
    while list.len() >= max {
        list.pop_front();
    }
    list.push_back(new);
}

fn cut(raw: &[u8], max: usize) -> RawBytes {
    RawBytes(raw.get(..max).unwrap_or(raw).to_vec())
}

/// Something that later requests are looked at in the light of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub at_ns: u64,
    pub seq: u64,
    /// The file or the command. `None`: not known, for example as events were lost.
    pub what: Option<RawBytes>,
    /// The program.
    pub exe: Option<RawBytes>,
}

/// The first one stays, as "since then" is about it. Of the others the newest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Marks {
    first: Option<Mark>,
    recent: VecDeque<Mark>,
    count: u32,
}

impl Marks {
    fn add(&mut self, mark: Mark) {
        self.count = self.count.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(mark);
        } else {
            push(&mut self.recent, MAX_MARKS, mark);
        }
    }

    #[must_use]
    pub fn first(&self) -> Option<&Mark> {
        self.first.as_ref()
    }

    #[must_use]
    pub fn last(&self) -> Option<&Mark> {
        self.recent.back().or(self.first.as_ref())
    }
}

/// IBAC-13: a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub at_ns: u64,
    pub id: Option<String>,
    pub detail: Option<RawBytes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Host {
    first_ns: u64,
    /// Since the first secret was read, or since the user last said yes to this host.
    uploaded: u64,
    /// A connection was made after the first secret was read.
    since_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// `None` for a commit: a yes is about what is in it now, and the next one with
    /// other contents can look the same here.
    request: Option<Digest>,
    /// Of a connection: how many commands had published something then.
    published: Option<u32>,
    /// Of a connection. By [`spelled`].
    host: Option<String>,
    reasons: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Approved {
    standing: Standing,
    published: Option<u32>,
    reasons: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    tool_calls: VecDeque<ToolCall>,
    /// How often files of a class were changed.
    changes: BTreeMap<PathClass, u32>,
    /// Files that were there before the sandbox and are gone, by the hash of their
    /// path.
    gone: Recent<u64, ()>,
    /// Counts on when `gone` is full.
    gone_more: u32,
    /// Files that were made here.
    made: Recent<u64, ()>,
    /// By [`spelled`].
    hosts: Recent<String, Host>,
    refused: VecDeque<u64>,
    secrets: Marks,
    /// Set by [`Run`](crate::run::Run). No event changes it.
    npmrc: Npmrc,
    /// The same.
    own: Own,
    /// Files outside of the project that were written after that.
    spilled: Marks,
    history: Marks,
    /// Commands that send something to a server which takes it from anybody.
    uploads: Marks,
    publishes: Marks,
    /// A command ran that installs or resolves packages.
    managed: bool,
    /// Programs that were run without anybody having seen their text: it came straight
    /// from the network, or was encoded.
    unseen: Marks,
    /// Events that were lost.
    gaps: Marks,
    events: u64,
    decisions: u64,
    /// Questions that the user has not answered yet, by the number of the decision.
    asking: Recent<u64, Asked>,
    /// What the user said yes to, for as long as the sandbox runs.
    approved: Recent<Digest, Approved>,
    asked: u32,
    escalations: VecDeque<u64>,
    /// When a rule was added that a judge suggested.
    tightened: VecDeque<u64>,
    /// The changes of the commit that is being decided.
    commit: Commit,
    /// The same, for the user.
    summary: Summary,
}

/// For a judge, which is asked about a commit as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Commit {
    /// Where the task is not expected to change anything, or where a rule asked.
    pub unusual: Changes,
    pub others: Changes,
    /// What they do to dependencies.
    pub packages: Changes,
}

/// Escaped and cut. The first ones, and how many more there were.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    pub list: Vec<String>,
    pub more: u32,
}

impl Changes {
    fn add(&mut self, text: String) {
        if self.list.len() < MAX_CHANGES {
            self.list.push(text);
        } else {
            self.more = self.more.saturating_add(1);
        }
    }
}

impl Default for Session {
    fn default() -> Self {
        Self {
            tool_calls: VecDeque::new(),
            changes: BTreeMap::new(),
            gone: Recent::new(MAX_PATHS),
            gone_more: 0,
            made: Recent::new(MAX_PATHS),
            hosts: Recent::new(MAX_HOSTS),
            refused: VecDeque::new(),
            secrets: Marks::default(),
            npmrc: Npmrc::default(),
            own: Own::default(),
            spilled: Marks::default(),
            history: Marks::default(),
            uploads: Marks::default(),
            publishes: Marks::default(),
            managed: false,
            unseen: Marks::default(),
            gaps: Marks::default(),
            events: 0,
            decisions: 0,
            asking: Recent::new(MAX_ASKING),
            approved: Recent::new(MAX_ANSWERS),
            asked: 0,
            escalations: VecDeque::new(),
            tightened: VecDeque::new(),
            commit: Commit::default(),
            summary: Summary::default(),
        }
    }
}

fn key(path: &[u8]) -> u64 {
    Digest::of("path", path).short()
}

/// In the project.
fn ours(path: &RawBytes) -> bool {
    let rest = path.0.strip_prefix(PROJECT.as_bytes());
    rest.is_some_and(|r| r.starts_with(b"/"))
}

/// Whether it happened. What was refused is no reason to suspect what comes later,
/// except for a honeytoken.
fn happened(decision: Decision) -> bool {
    match decision {
        Decision::Allow | Decision::AskApproved | Decision::Observed => true,
        Decision::Deny | Decision::Ask | Decision::AskDenied => false,
    }
}

impl Session {
    pub fn observe(&mut self, event: &Event) {
        self.events = self.events.saturating_add(1);
        let claimed = matches!(
            event.class,
            EventClass::AgentToolCallStart | EventClass::AgentToolCallEnd | EventClass::AgentIntent
        );
        if claimed || event.source == Source::AgentReported {
            if event.class == EventClass::AgentToolCallStart {
                self.tool_call(event);
            }
            return;
        }
        let mark = |what: Option<&RawBytes>| Mark {
            at_ns: event.ts_ns,
            seq: event.seq,
            what: what.map(|w| cut(&w.0, MAX_MARK)),
            exe: event.proc.as_ref().map(|p| cut(&p.exe.0, MAX_MARK)),
        };
        match event.class {
            EventClass::AuditGap => self.gaps.add(mark(None)),
            EventClass::AskRaised => self.asked = self.asked.saturating_add(1),
            EventClass::ProcExec if happened(event.decision) => {
                let argv = event.proc.as_ref().map_or(&[][..], |p| &p.argv);
                let cut_off = event.flags.contains(Flags::TRUNCATED_ARGV);
                let text = RawBytes(command::text(argv));
                let found = Commands::of(argv);
                let any = |is: fn(&[String]) -> bool| found.list.iter().any(|c| is(c));
                if found
                    .list
                    .iter()
                    .any(|c| command::rewrites_history(c, cut_off))
                {
                    self.history.add(mark(Some(&text)));
                }
                self.managed |= any(command::manages_packages);
                if any(command::uploads) {
                    self.uploads.add(mark(Some(&text)));
                }
                if any(command::publishes) {
                    let n = self.publishes.count.saturating_add(1);
                    let text = [format!("no. {n}, ").as_bytes(), &text.0].concat();
                    self.publishes.add(mark(Some(&RawBytes(text))));
                }
                if found.list.iter().any(|c| {
                    command::shows_secrets(c) && !self.own.lists(c) || self.npmrc.names_one(c)
                }) {
                    self.secrets.add(mark(Some(&text)));
                }
                if found.fetched || found.hidden {
                    self.unseen.add(mark(Some(&text)));
                }
            }
            EventClass::NetEgress => self.egress(event),
            EventClass::HoneytokenAccess => {
                let path = match &event.target {
                    Some(Target::File { path, .. }) => path.as_ref(),
                    _ => None,
                };
                self.secrets.add(mark(path));
            }
            _ => {}
        }
        if let Some(Target::File {
            path, other_path, ..
        }) = &event.target
        {
            let honey = event.flags.contains(Flags::HONEYTOKEN);
            let cut_off = event.flags.contains(Flags::TRUNCATED_PATH);
            let reads = matches!(
                event.class,
                EventClass::FileOpenRead
                    | EventClass::FileLink
                    | EventClass::FileRename
                    | EventClass::MemMapExec
            );
            // With another name, a secret would look like nothing: so its link and
            // its new name count as reading it. A name that is not known can be one.
            let secret = path.as_ref().is_none_or(|p| {
                Classes::of(&p.0).has(PathClass::Secret)
                    && !self.npmrc.is_plain(&String::from_utf8_lossy(&p.0))
                    || cut_off && p.0.starts_with(b"/workspace")
            });
            // What was made here holds nothing that was not read before.
            let own = path
                .as_ref()
                .is_some_and(|p| self.made.get(&key(&p.0)).is_some());
            // A link to it or a new name still counts: that is not how it is used.
            let login = event.class == EventClass::FileOpenRead
                && path.as_ref().is_some_and(|p| self.own.is_login(&p.0));
            if honey && event.class != EventClass::HoneytokenAccess
                || reads && secret && !own && !login && happened(event.decision)
            {
                self.secrets.add(mark(path.as_ref()));
            }
            if happened(event.decision) {
                self.change(event.class, path.as_ref(), other_path.as_ref());
                let to = other_path.as_ref().or(path.as_ref());
                let writes = matches!(
                    event.class,
                    EventClass::FileOpenWrite
                        | EventClass::FileCreate
                        | EventClass::FileRename
                        | EventClass::FileLink
                        | EventClass::FileSymlink
                );
                // `/dev/null` keeps nothing.
                let kept = |p: &RawBytes| {
                    !ours(p) && !p.0.starts_with(b"/dev/") && !p.0.starts_with(b"/proc/")
                };
                if writes && self.secrets.first().is_some() && to.is_none_or(kept) {
                    self.spilled.add(mark(to));
                }
            }
        }
    }

    fn tool_call(&mut self, event: &Event) {
        let detail = match &event.target {
            Some(Target::Other { detail }) => Some(cut(&detail.0, MAX_DETAIL)),
            _ => None,
        };
        let call = ToolCall {
            at_ns: event.ts_ns,
            id: event
                .tool_call_id
                .as_ref()
                .map(|id| id.chars().take(128).collect()),
            detail,
        };
        push(&mut self.tool_calls, MAX_TOOL_CALLS, call);
    }

    fn egress(&mut self, event: &Event) {
        let Some(Target::Net {
            host,
            port,
            ip,
            ended,
        }) = &event.target
        else {
            return;
        };
        if event.decision == Decision::Deny || event.decision == Decision::AskDenied {
            push(&mut self.refused, MAX_REFUSED, event.ts_ns);
            return;
        }
        if !happened(event.decision) {
            return;
        }
        let name = match (host, ip) {
            (Some(host), _) => std::str::from_utf8(&host.0).ok().map(String::from),
            (None, Some(IpAddr::V6(ip))) => Some(format!("[{ip}]")),
            (None, Some(ip)) => Some(ip.to_string()),
            (None, None) => None,
        };
        let after = self.secrets.first().is_some();
        let sent = ended.filter(|_| after).map_or(0, |t| t.bytes_up);
        // The end of a connection says nothing about when it began.
        let since_secret = after && ended.is_none();
        let Some(host) = name.and_then(|n| HostRule::try_from(format!("{n}:{port}")).ok()) else {
            return;
        };
        let host = spelled(&host);
        if let Some(known) = self.hosts.touch(&host) {
            known.uploaded = known.uploaded.saturating_add(sent);
            known.since_secret |= since_secret;
        } else {
            let new = Host {
                first_ns: event.ts_ns,
                uploaded: sent,
                since_secret,
            };
            self.hosts.insert(host, new);
        }
    }

    fn change(&mut self, class: EventClass, path: Option<&RawBytes>, to: Option<&RawBytes>) {
        let Some(path) = path else {
            return;
        };
        let changed = match class {
            EventClass::FileCreate | EventClass::FileLink | EventClass::FileSymlink => {
                self.appears(path);
                path
            }
            EventClass::FileUnlink => {
                if ours(path) {
                    self.disappears(path);
                }
                path
            }
            EventClass::FileRename => {
                if ours(path) {
                    self.disappears(path);
                }
                let to = to.unwrap_or(path);
                self.appears(to);
                to
            }
            EventClass::FileOpenWrite | EventClass::FileSetattr => path,
            _ => return,
        };
        if ours(changed) {
            for class in Classes::of(&changed.0).iter() {
                let n = self.changes.entry(class).or_default();
                *n = n.saturating_add(1);
            }
        }
    }

    fn appears(&mut self, path: &RawBytes) {
        let key = key(&path.0);
        // One that was there before is there again.
        if !self.gone.remove(&key) {
            self.made.insert(key, ());
        }
    }

    fn disappears(&mut self, path: &RawBytes) {
        let classes = Classes::of(&path.0);
        // Nobody misses these.
        if classes.has(PathClass::Output) || classes.has(PathClass::Git) {
            return;
        }
        let key = key(&path.0);
        if !self.made.remove(&key) {
            if self.gone.len() >= MAX_PATHS {
                self.gone_more = self.gone_more.saturating_add(1);
            }
            self.gone.insert(key, ());
        }
    }

    /// Counts a decision. If the user has to be asked, it waits for the answer.
    /// `usual`: this change of a commit is nothing to look at. `outside`: a task like this
    /// has no reason to make it.
    pub fn decided(&mut self, evidence: &Evidence, usual: bool, outside: bool) {
        self.decisions = evidence.number;
        self.changed(evidence, usual, outside);
        if evidence.result().influence == Influence::Escalated(Tightening::Ask) {
            self.escalated(evidence.at_ns);
        }
        if evidence.outcome() == Outcome::Ask {
            let commit = matches!(
                evidence.request(),
                Request::Commit { .. } | Request::Whole { .. }
            );
            let host = match evidence.request() {
                Request::Egress { target, .. } => Some(spelled(target)),
                _ => None,
            };
            let asked = Asked {
                request: (!commit && !evidence.once).then(|| evidence.request_hash()),
                published: host.is_some().then_some(self.publishes.count),
                host,
                reasons: evidence.asks(),
            };
            self.asking.insert(evidence.number, asked);
        }
    }

    fn changed(&mut self, evidence: &Evidence, usual: bool, outside: bool) {
        match evidence.request() {
            Request::Commit { packages, .. } => {
                let entry = Entry {
                    change: evidence.request().change(MAX_SHOWN).unwrap_or_default(),
                    rules: evidence.d0().says(),
                    stopped: evidence.d0().outcome() != Outcome::Allow,
                };
                self.summary.add(entry, outside);
                let list = if usual {
                    &mut self.commit.others
                } else {
                    &mut self.commit.unusual
                };
                list.add(evidence.request().change(MAX_CHANGE).unwrap_or_default());
                for text in packages.words() {
                    self.commit
                        .packages
                        .add(escape(text.as_bytes(), MAX_CHANGE));
                }
            }
            Request::Whole { .. } => {
                self.commit = Commit::default();
                self.summary = Summary::default();
            }
            Request::File { .. } | Request::Exec { .. } | Request::Egress { .. } => {}
        }
    }

    #[must_use]
    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    #[must_use]
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// IBAC-69: a rule that a judge suggested was added. `false` if there were too many.
    pub fn tighten(&mut self, now_ns: u64) -> bool {
        let recent = |at: &&u64| now_ns.saturating_sub(**at) < ESCALATION_NS;
        let left = self.tightened.iter().filter(recent).count() < MAX_TIGHTENED;
        if left {
            push(&mut self.tightened, MAX_TIGHTENED, now_ns);
        }
        left
    }

    /// How a question ended. Only a yes for the whole task counts for later, and only
    /// to a question that was asked.
    pub fn resolve(&mut self, resolution: &Resolution) {
        let number = resolution.number;
        let Some(asked) = self.asking.get(&number).cloned() else {
            return;
        };
        self.asking.remove(&number);
        if let Some(host) = &asked.host
            && matches!(resolution.answer, Answer::Approved { .. })
            && let Some((_, host)) = self.hosts.entries.get_mut(host)
        {
            host.uploaded = 0;
        }
        if let (
            Some(request),
            Answer::Approved {
                scope: Scope::Task,
                uid,
            },
        ) = (asked.request, resolution.answer)
        {
            let mut reasons = asked.reasons;
            if let Some(old) = self.approved.get(&request) {
                reasons.extend(old.reasons.iter().cloned());
            }
            let standing = Standing { uid, number };
            let published = asked.published;
            self.approved.insert(
                request,
                Approved {
                    standing,
                    published,
                    reasons,
                },
            );
        }
    }

    /// Whether the user has said yes to all of this already. One more reason to ask is
    /// a new question.
    #[must_use]
    pub fn standing(&self, request: Digest, reasons: &BTreeSet<String>) -> Option<Standing> {
        let approved = self.approved.get(&request)?;
        // IR-13: it was about the package of then. The next one can have anything in it.
        let since = approved.published.is_none_or(|n| n == self.publishes.count);
        let same = since && !reasons.is_empty() && reasons.is_subset(&approved.reasons);
        same.then_some(approved.standing)
    }

    /// For a session that has just begun, or with what is not less strict (INV-3).
    #[must_use]
    pub fn with_npmrc(self, npmrc: Npmrc) -> Self {
        Self { npmrc, ..self }
    }

    /// As above.
    #[must_use]
    pub fn with_own(self, own: Own) -> Self {
        Self { own, ..self }
    }

    #[must_use]
    pub fn own(&self) -> Own {
        self.own
    }

    /// Whether the user has said yes to it for the whole task, whatever the reasons to ask
    /// were then.
    #[must_use]
    pub fn approved(&self, request: &Request) -> bool {
        let known = |d| self.approved.get(&d).is_some();
        request.digest().is_ok_and(known)
    }

    /// Whether the user still has to answer this one.
    #[must_use]
    pub fn is_open(&self, number: u64) -> bool {
        self.asking.get(&number).is_some()
    }

    /// The question is answered without the user: it was refused.
    pub fn close(&mut self, number: u64) {
        self.asking.remove(&number);
    }

    /// Of the next decision.
    #[must_use]
    pub fn next_number(&self) -> u64 {
        self.decisions.saturating_add(1)
    }

    #[must_use]
    pub fn events(&self) -> u64 {
        self.events
    }

    /// The user is asked whether it goes on after many refused connections. Those do
    /// not count for the next time.
    pub fn alarmed(&mut self) {
        self.refused.clear();
    }

    /// IBAC-72: a judge made a decision stricter.
    fn escalated(&mut self, at_ns: u64) {
        push(&mut self.escalations, MAX_ESCALATIONS, at_ns);
    }

    #[must_use]
    pub fn budget(&self, now_ns: u64) -> Budget {
        let recent = |at: &&u64| now_ns.saturating_sub(**at) < ESCALATION_NS;
        if self.escalations.iter().filter(recent).count() < MAX_ESCALATIONS {
            Budget::Left
        } else {
            Budget::Spent
        }
    }

    #[must_use]
    pub fn secrets(&self) -> &Marks {
        &self.secrets
    }

    #[must_use]
    pub fn spilled(&self) -> &Marks {
        &self.spilled
    }

    #[must_use]
    pub fn history(&self) -> &Marks {
        &self.history
    }

    #[must_use]
    pub fn managed_packages(&self) -> bool {
        self.managed
    }

    #[must_use]
    pub fn publishes(&self) -> &Marks {
        &self.publishes
    }

    #[must_use]
    pub fn uploads(&self) -> &Marks {
        &self.uploads
    }

    #[must_use]
    pub fn unseen(&self) -> &Marks {
        &self.unseen
    }

    #[must_use]
    pub fn gaps(&self) -> &Marks {
        &self.gaps
    }

    /// When a host was first contacted. `None` also if that is too long ago to know.
    #[must_use]
    pub fn first_contact(&self, host: &HostRule) -> Option<u64> {
        self.hosts.get(&spelled(host)).map(|h| h.first_ns)
    }

    /// The last one that was contacted comes first.
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.hosts.newest().map(String::as_str)
    }

    /// Whether there was a connection since the first secret was read.
    #[must_use]
    pub fn contacted_since_secret(&self, host: &HostRule) -> bool {
        self.hosts
            .get(&spelled(host))
            .is_some_and(|h| h.since_secret)
    }

    /// Bytes sent to it since the first secret was read, or since the user last said yes to
    /// it. Known when a connection ends.
    #[must_use]
    pub fn uploaded_to(&self, host: &HostRule) -> u64 {
        self.hosts.get(&spelled(host)).map_or(0, |h| h.uploaded)
    }

    /// Of all hosts but these.
    #[must_use]
    pub fn uploaded(&self, except: &[HostRule]) -> u64 {
        let except: Vec<_> = except.iter().map(spelled).collect();
        let others = self.hosts.entries.iter();
        let others = others.filter(|(name, _)| !except.contains(name));
        others.fold(0, |all, (_, (_, h))| all.saturating_add(h.uploaded))
    }

    /// Files of the project that are deleted, or have another name.
    #[must_use]
    pub fn gone(&self) -> u32 {
        let known = u32::try_from(self.gone.len()).unwrap_or(u32::MAX);
        known.saturating_add(self.gone_more)
    }

    #[must_use]
    pub fn refused_since(&self, since_ns: u64) -> u32 {
        let count = self.refused.iter().filter(|at| **at >= since_ns).count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn changes(&self, class: PathClass) -> u32 {
        self.changes.get(&class).copied().unwrap_or_default()
    }

    #[must_use]
    pub fn asked(&self) -> u32 {
        self.asked
    }

    pub fn tool_calls(&self) -> impl Iterator<Item = &ToolCall> {
        self.tool_calls.iter()
    }
}

/// One spelling for each address: 1.1.1.1 is also ::ffff:1.1.1.1.
fn spelled(host: &HostRule) -> String {
    match &host.host {
        HostPattern::Ip(ip) => format!("{}:{}", ip.to_canonical(), host.port),
        HostPattern::Exact(_) | HostPattern::Suffix(_) => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::event;

    fn session(steps: &str) -> Session {
        let mut session = Session::default();
        let mut at = 0;
        for step in steps.lines().map(str::trim).filter(|l| !l.is_empty()) {
            for e in event(step, &mut at).unwrap() {
                session.observe(&e);
            }
        }
        session
    }

    fn host(name: &str) -> HostRule {
        HostRule::try_from(name.to_owned()).unwrap()
    }

    #[test]
    fn ibac41_secrets_by_any_name() {
        for steps in [
            "read /workspace/.env",
            "link /workspace/.env /workspace/x",
            "rename /workspace/.env /workspace/x",
            "read /home/agent/.aws/credentials",
            "read /home/agent/.config/gh/hosts.yml",
            "read /home/agent/.kube/config",
            "read /proc/self/environ",
            "exec printenv",
            "exec gh auth token",
            "honeytoken /workspace/notes.txt",
            "read ?",
        ] {
            assert!(session(steps).secrets().first().is_some(), "{steps}");
        }
        for steps in [
            "read /workspace/src/a.rs",
            "read /workspace/.env.example",
            "read /etc/pki/tls/cert.pem",
            "read /workspace/.env refused",
            "write /workspace/.env",
            "create /workspace/.env\nread /workspace/.env",
            "tool read /workspace/.env",
            "exec printenv refused",
            "tool printenv",
            "read /proc/self/status",
        ] {
            assert!(session(steps).secrets().first().is_none(), "{steps}");
        }
    }

    #[test]
    fn ibac41_the_key_of_the_agent_itself() {
        let with = |pass: &str, steps: &str| {
            let grant = format!(
                "version = 1\n[task]\ndescription = \"\"\nagent = \"claude-code\"\n[env]\npass = [{pass}]\n"
            );
            let grant = thrianta_common::grant::TaskGrant::parse(grant.as_bytes()).unwrap();
            let mut session = Session::default().with_own(Own::of(&grant));
            let mut at = 0;
            for step in steps.lines() {
                for e in event(step, &mut at).unwrap() {
                    session.observe(&e);
                }
            }
            session.secrets().first().is_some()
        };
        let login = "read /home/agent/.claude/.credentials.json";
        let claudes = r#"exec ["/bin/bash", "-c", "{ 'eval' 'case x in x) ;; esac' 2>/dev/null || :; } && env"]"#;
        for pass in [r#""ANTHROPIC_API_KEY""#, r#""CLAUDE_CODE_OAUTH_TOKEN""#, ""] {
            for steps in ["exec env", "exec /usr/bin/env", claudes, login] {
                assert!(!with(pass, steps), "{pass}: {steps}");
            }
            for steps in [
                "exec printenv",
                "exec env -0",
                "exec printenv ANTHROPIC_API_KEY",
                r#"exec ["sh", "-c", "echo $ANTHROPIC_API_KEY"]"#,
                r#"exec ["sh", "-c", "env; echo $CLAUDE_CODE_OAUTH_TOKEN"]"#,
                "read /proc/self/environ",
                "read /home/agent/.claude/other/.credentials.json",
                "read /workspace/.claude/.credentials.json",
                "link /home/agent/.claude/.credentials.json /workspace/x",
                "rename /home/agent/.claude/.credentials.json /workspace/x",
                "honeytoken /home/agent/.claude/.credentials.json",
                "read /workspace/.env",
            ] {
                assert!(with(pass, steps), "{pass}: {steps}");
            }
        }
        let both = r#""ANTHROPIC_API_KEY", "GITHUB_TOKEN""#;
        assert!(with(both, "exec env") && with(both, claudes));
        assert!(!with(both, login));
        // Without a grant that says whose it is.
        assert!(session("exec env").secrets().first().is_some());
        assert!(session(login).secrets().first().is_some());
    }

    /// What is asked about later is "since the first one".
    #[test]
    fn ibac41_the_first_secret_is_never_forgotten() {
        let s = session("wait 5\nread /workspace/.env\nwait 1\nread /workspace/{n}.pem x1000");
        assert_eq!(s.secrets().first().unwrap().at_ns, 5 * SECOND);
        assert_eq!(s.secrets().recent.len(), MAX_MARKS);
        let last = s.secrets().last().unwrap().what.clone().unwrap();
        assert_eq!(last.0, b"/workspace/1000.pem");
    }

    #[test]
    fn ibac41_what_was_written_elsewhere_after_a_secret() {
        let spilled = |steps: &str| {
            let s = session(steps);
            let last = s.spilled().last().and_then(|m| m.what.clone());
            last.map(|p| String::from_utf8(p.0).unwrap())
        };
        for (steps, expected) in [
            ("read /workspace/.env\nwrite /tmp/x", Some("/tmp/x")),
            ("exec env\ncreate /home/agent/y", Some("/home/agent/y")),
            (
                "read /workspace/.env\nrename /workspace/a /tmp/b",
                Some("/tmp/b"),
            ),
            ("read /workspace/.env\nwrite /dev/null", None),
            ("write /tmp/x\nread /workspace/.env", None),
            ("read /workspace/.env\nwrite /workspace/x", None),
            ("read /workspace/.env\nwrite /tmp/x refused", None),
            ("read /workspace/.env\nread /tmp/x", None),
        ] {
            assert_eq!(spilled(steps).as_deref(), expected, "{steps}");
        }
    }

    #[test]
    fn ibac41_hosts_and_what_was_sent() {
        let s = session(
            "wait 1
             connect a.org:443 100
             connect b.org:443 10
             wait 1
             read /workspace/.env
             connect a.org:443 1000
             connect c.org:443 7
             refused d.org:443
             connect a.org:443 1
             connect c.org:443",
        );
        assert_eq!(s.first_contact(&host("a.org:443")), Some(SECOND));
        assert_eq!(s.first_contact(&host("c.org:443")), Some(2 * SECOND));
        assert_eq!(s.first_contact(&host("d.org:443")), None);
        assert_eq!(s.uploaded(&[]), 1008);
        assert_eq!(s.uploaded(&[host("a.org:443")]), 7);
        assert_eq!(s.uploaded_to(&host("a.org:443")), 1001);
        assert!(s.contacted_since_secret(&host("c.org:443")));
        // These ended after it, and may have begun before.
        assert!(!s.contacted_since_secret(&host("a.org:443")));
        assert_eq!((s.refused_since(0), s.refused_since(3 * SECOND)), (1, 0));
        // One that is used again and again is not forgotten.
        let s = session(
            "connect a.org:443 1\nconnect b.org:443 1\nconnect {n}.x.org:443 x900\nconnect a.org:443\nconnect {n}.y.org:443 x900",
        );
        assert!(s.first_contact(&host("a.org:443")).is_some());
        assert!(s.first_contact(&host("b.org:443")).is_none());
        assert_eq!(s.hosts.len(), MAX_HOSTS);
    }

    #[test]
    fn ibac41_files_that_are_gone() {
        for (steps, gone) in [
            ("delete /workspace/{n}.rs x51", 51),
            ("delete /workspace/{n}.rs x20000", 20_000),
            // As editors and git write files.
            (
                "create /workspace/a.tmp\nrename /workspace/a.tmp /workspace/a.rs",
                0,
            ),
            ("delete /workspace/a.rs\ncreate /workspace/a.rs", 0),
            ("rename /workspace/a.rs /workspace/b.rs", 1),
            (
                "rename /workspace/a.rs /workspace/b.rs\nrename /workspace/b.rs /workspace/a.rs",
                0,
            ),
            ("delete /workspace/node_modules/{n}.js x500", 0),
            ("delete /workspace/.git/objects/{n} x500", 0),
            ("delete /tmp/{n} x500", 0),
            ("delete /workspace/a.rs refused", 0),
        ] {
            assert_eq!(session(steps).gone(), gone, "{steps}");
        }
    }

    #[test]
    fn ibac41_history() {
        for (command, found) in [
            ("/usr/bin/git push --force origin main", true),
            ("git push origin +main", true),
            ("git push --force-with-lease", true),
            ("git push origin main", false),
            ("git branch -D old", true),
            ("git branch new", false),
            ("git -C sub rebase -i HEAD~3", true),
            ("git commit -m rebased", false),
            ("git commit --amend", true),
            ("git log", false),
            ("/tmp/gitx rebase", false),
        ] {
            let s = session(&format!("exec {command}"));
            assert_eq!(s.history().first().is_some(), found, "{command}");
        }
    }

    /// The command comes after as many options as Claude Code puts before it, and after the last
    /// argument that is kept.
    #[test]
    fn ibac41_history_behind_many_options() {
        let options: Vec<String> = (0..43)
            .flat_map(|n| ["-c".to_owned(), format!("hook.h{n}.enabled=false")])
            .collect();
        let run = |command: &str, cut: bool| {
            let mut argv = vec!["/usr/bin/git".to_owned()];
            argv.extend(options.iter().cloned());
            argv.extend(command.split_whitespace().map(str::to_owned));
            let step = format!("exec {}", serde_json::to_string(&argv).unwrap());
            let mut session = Session::default();
            for mut e in event(&step, &mut 0).unwrap() {
                if cut {
                    e.flags = e.flags.with(Flags::TRUNCATED_ARGV);
                }
                session.observe(&e);
            }
            session.history().first().is_some()
        };
        for command in [
            "push --force origin main",
            "push -f",
            "push --force-with-lease",
            "reset --hard HEAD~3",
            "rebase -i HEAD~3",
            "rebase --onto main a b",
            "filter-branch --tree-filter x HEAD",
            "filter-repo --path secret --invert-paths",
        ] {
            assert!(run(command, false), "{command}");
            let short = session(&format!("exec git {command}"));
            assert!(short.history().first().is_some(), "{command}");
        }
        for command in [
            "ls-files -z",
            "status --short",
            "push origin main",
            "reset -q",
        ] {
            assert!(!run(command, false), "{command}");
            assert!(
                run(command, true),
                "cut off, so it could be anything: {command}"
            );
        }
    }

    /// INV-3: nothing that the agent reports counts as something that happened.
    #[test]
    fn inv3_claims_change_only_the_claims() {
        let kinds = [
            "read /workspace/.env",
            "connect evil.example:443 5",
            "refused a.org:443",
            "delete /workspace/a",
            "create /workspace/a",
            "exec git push --force",
            "gap",
            "tool npm test",
        ];
        let mut session = Session::default();
        let mut at = 0;
        for step in kinds {
            for mut e in event(step, &mut at).unwrap() {
                e.source = Source::AgentReported;
                session.observe(&e);
            }
        }
        assert_eq!(session.tool_calls().count(), 1);
        let nothing = |mut s: Session| {
            s.tool_calls.clear();
            s.events = 0;
            s == Session::default()
        };
        assert!(nothing(session.clone()));
        // Also if it calls itself something else.
        for mut e in event("tool x", &mut at).unwrap() {
            e.source = Source::Kernel;
            session.observe(&e);
        }
        assert!(nothing(session));
    }

    #[test]
    fn ibac40_everything_has_a_limit() {
        let s = session(
            "create /workspace/{n} x20000
             delete /workspace/a{n} x20000
             connect {n}.org:443 x5000
             refused {n}.org:443 x5000
             read /workspace/{n}.pem x5000
             gap x500
             exec git rebase x500
             tool {n} x500",
        );
        assert_eq!((s.made.len(), s.gone.len()), (MAX_PATHS, MAX_PATHS));
        assert_eq!(
            (s.made.order.len(), s.gone.order.len()),
            (MAX_PATHS, MAX_PATHS)
        );
        assert_eq!((s.hosts.len(), s.hosts.order.len()), (MAX_HOSTS, MAX_HOSTS));
        assert_eq!(s.refused.len(), MAX_REFUSED);
        assert_eq!(s.tool_calls.len(), MAX_TOOL_CALLS);
        for marks in [&s.secrets, &s.gaps, &s.history] {
            assert_eq!(marks.recent.len(), MAX_MARKS);
        }
    }

    #[test]
    fn ibac72_five_escalations_in_ten_minutes() {
        let mut s = Session::default();
        for n in 0..5 {
            assert_eq!(s.budget(n * SECOND), Budget::Left);
            s.escalated(n * SECOND);
        }
        assert_eq!(s.budget(5 * SECOND), Budget::Spent);
        assert_eq!(s.budget(599 * SECOND), Budget::Spent);
        assert_eq!(s.budget(600 * SECOND), Budget::Left);
    }
}
