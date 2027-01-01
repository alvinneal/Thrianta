//! The ask broker (DMN-13 to DMN-16).
//!
//! What the agent wants was refused by the kernel already, or is held up by the proxy. Its
//! sandbox is paused, and the user is asked. A yes can only come through the control socket
//! (DMN-14). Everything else is a no: the time is up, too many questions, a restart, the
//! end of the sandbox, or an error.

use crate::{
    Shared, disk,
    log::{lock, now_ns},
    refusals::Why,
    rules::{self, ApprovedHost, Files, Rules},
    sandboxes::Sandbox,
};
use std::{
    collections::VecDeque,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    bytes::RawBytes,
    event::{self, EventClass, Flags, Severity, Target},
    grant::{HostPattern, HostRule},
    id::{AskId, SandboxId, TaskId},
    ipc::{Ask, MAX_BODY, Noted, Paused, PeerError, Response, Scope},
    kernel::KernelEvent,
    refused::{UNLISTED, reason},
    request::{Address, FileAction, SlowPathRequest, describe},
};
use thrianta_engine::{Answer, Resolution};
use thrianta_policy::{
    Policy, Verdict,
    slow::{self, Decision, DecisionContext},
};

/// DMN-15
const MOST_IN_A_MINUTE: usize = 10;
const MINUTE: Duration = Duration::from_secs(60);
const QUIET: Duration = Duration::from_secs(5 * 60);
/// How long a yes for once waits to be used, and how long it counts after that. For files,
/// the kernel measures the second (`ONCE_NS` in `state.h`).
pub const UNUSED: Duration = Duration::from_secs(10 * 60);
const USED: Duration = Duration::from_secs(10);
/// Answers for the whole task, of each kind (SEC-19).
const MAX_REMEMBERED: usize = 64;
/// Hosts of one sandbox that are thought about at the same time. As many as the proxy has
/// connections (PRX-05), so that none of the grant is refused for this.
const MAX_THINKING: usize = 64;
/// How long others wait for the one connection that a yes was for (IR-15).
const FIRST: Duration = Duration::from_secs(10);
/// Connections that wait for the same answer. The proxy has at most 64 at all.
const MAX_HELD: usize = 64;
const MANY: &str = "too many connections wait for an answer";
/// How long the monitor may take to come to a moment that has passed.
const MAX_BEHIND: Duration = Duration::from_secs(10);

/// What a question is about. The same again is no new question.
#[derive(Debug, Clone, PartialEq, Eq)]
enum About {
    /// Changes of any kind of these files.
    Files(Files),
    Host(HostRule),
}

struct Open {
    id: AskId,
    about: About,
    requests: Vec<SlowPathRequest>,
    program: Option<RawBytes>,
    /// `None` while that is still thought about. Nobody can answer before.
    decision: Option<Decision>,
    since: Instant,
    /// Numbers of the proxy's questions that wait for this.
    held: Vec<u64>,
}

/// A yes to a host.
struct Allowed {
    host: HostRule,
    /// The reasons that the user saw. With another one, it is another question.
    rules: Vec<String>,
    /// `None`: for the task.
    until: Option<Instant>,
    uid: u32,
}

/// IR-15: other connections to a host that one connection was just allowed to. They are
/// thought about when that one is in the log, as the engine asks again until then.
struct Next {
    host: HostRule,
    held: Vec<(u64, Address)>,
    until: Instant,
}

#[derive(Default)]
pub struct Asks {
    open: Vec<Open>,
    /// Hosts that may become a question, and the numbers of the proxy that wait for that.
    thinking: Vec<(HostRule, Address, Vec<u64>)>,
    next: Vec<Next>,
    /// When the last questions came.
    recent: VecDeque<Instant>,
    /// DMN-15: refused without a question until then.
    quiet: Option<Instant>,
    /// On the kernel's clock. What the agent tried before that belongs to a question that
    /// was answered.
    settled_ns: u64,
    allowed: Vec<Allowed>,
    /// A no for the task.
    refused: Vec<About>,
    ended: bool,
}

impl Asks {
    /// After a restart, with what the last daemon has kept.
    pub fn restored(rules: Option<&Rules>) -> Self {
        let kept = rules.map(Rules::hosts).unwrap_or_default();
        let allowed = kept.iter().map(|h| Allowed {
            host: h.host.clone(),
            rules: h.rules.clone(),
            until: None,
            uid: h.uid,
        });
        Self {
            allowed: allowed.collect(),
            ..Self::default()
        }
    }

    fn is_refused(&self, about: &About, now: Instant) -> bool {
        self.ended || self.quiet.is_some_and(|q| now < q) || self.refused.contains(about)
    }

    /// Why [`Asks::is_refused`] says so.
    fn no(&self, about: &About) -> &'static str {
        if self.ended {
            "the sandbox has ended"
        } else if self.refused.contains(about) {
            "the user said no for the rest of this task"
        } else {
            "there were too many questions, so none is asked for a while"
        }
    }

    /// Counts a new question. `false`: that is one too many.
    fn count(&mut self, now: Instant) -> bool {
        self.recent
            .retain(|t| now.saturating_duration_since(*t) < MINUTE);
        self.recent.push_back(now);
        self.recent.len() <= MOST_IN_A_MINUTE
    }

    /// The user's yes to this host, if it was for all of these reasons.
    fn is_allowed(&mut self, host: &HostRule, rules: &[String], now: Instant) -> Option<Answer> {
        self.allowed.retain(|a| a.until.is_none_or(|u| now < u));
        let known = |a: &&mut Allowed| a.host == *host && rules.iter().all(|r| a.rules.contains(r));
        let allowed = self.allowed.iter_mut().find(known)?;
        let mut scope = Scope::Task;
        if let Some(until) = &mut allowed.until {
            *until = (*until).min(now.checked_add(USED).unwrap_or(now));
            scope = Scope::Once;
        }
        Some(Answer::Approved {
            uid: allowed.uid,
            scope,
        })
    }

    fn allow(&mut self, host: HostRule, rules: Vec<String>, until: Option<Instant>, uid: u32) {
        self.allowed.retain(|a| a.host != host);
        if self.allowed.len() >= MAX_REMEMBERED {
            self.allowed.remove(0);
        }
        self.allowed.push(Allowed {
            host,
            rules,
            until,
            uid,
        });
    }

    /// Everybody but the first who waits for this question waits for that connection.
    fn only_first(&mut self, id: AskId, host: HostRule) {
        let Some(open) = self.open.iter_mut().find(|o| o.id == id) else {
            return;
        };
        let address = match open.requests.first() {
            Some(SlowPathRequest::Egress { address, .. }) => *address,
            _ => Address::Unknown,
        };
        let rest = open.held.split_off(open.held.len().min(1));
        let now = Instant::now();
        self.next.push(Next {
            host,
            held: rest.into_iter().map(|n| (n, address)).collect(),
            until: now.checked_add(FIRST).unwrap_or(now),
        });
    }

    fn refuse(&mut self, about: About) {
        if self.refused.len() >= MAX_REMEMBERED {
            self.refused.remove(0);
        }
        self.refused.push(about);
    }

    /// The proxy's numbers that wait for this host, which is not thought about any more.
    fn thought(&mut self, host: &HostRule, address: Address) -> Vec<u64> {
        let same = |(h, a, _): &(HostRule, Address, _)| h == host && *a == address;
        let at = self.thinking.iter().position(same);
        at.map(|at| self.thinking.remove(at).2).unwrap_or_default()
    }
}

fn is(requests: &[SlowPathRequest], what: FileAction) -> bool {
    matches!(requests, [SlowPathRequest::File { action, .. }] if *action == what)
}

/// What the agent tried, from the kernel's event. `None` if that is not known completely:
/// nobody can say yes to something that cannot be shown.
pub fn requests(e: &KernelEvent) -> Option<Vec<SlowPathRequest>> {
    use FileAction::{Chmod, Create, Delete, Rename, Write};
    const S_IFMT: u32 = 0o170_000;
    const S_IFDIR: u32 = 0o040_000;
    let Target::File {
        path: Some(path),
        other_path,
        mode,
        ..
    } = &e.target
    else {
        return None;
    };
    if e.decision != event::Decision::Ask || e.flags.contains(Flags::TRUNCATED_PATH) {
        return None;
    }
    let one = |action, path: &RawBytes, directory| SlowPathRequest::File {
        action,
        path: path.clone(),
        directory,
        setid: false,
    };
    Some(match e.class {
        EventClass::FileOpenWrite => vec![one(Write, path, false)],
        EventClass::FileCreate | EventClass::FileSymlink => vec![one(Create, path, false)],
        EventClass::FileMkdir => vec![one(Create, path, true)],
        EventClass::FileUnlink => vec![one(Delete, path, false)],
        EventClass::FileRmdir => vec![one(Delete, path, true)],
        EventClass::FileSetattr => vec![one(Chmod, path, false)],
        EventClass::FileRename => {
            let directory = mode & S_IFMT == S_IFDIR;
            let to = other_path.as_ref()?;
            vec![one(Rename, path, directory), one(Rename, to, directory)]
        }
        EventClass::FileLink => vec![
            one(Create, path, false),
            one(Write, other_path.as_ref()?, false),
        ],
        _ => return None,
    })
}

/// The kernel has refused something that the user can allow. Called in the order of the
/// events, after this one was written down. Does not wait for anything.
pub fn refused(
    shared: &Arc<Shared>,
    s: &Arc<Sandbox>,
    when_ns: u64,
    requests: Vec<SlowPathRequest>,
    program: RawBytes,
) {
    let mut asks = lock(&s.asks);
    let files = lock(&s.rules).as_ref().and_then(|r| r.asked(&requests));
    // None for example with a name that is too long for a rule.
    let Some(files) = files else {
        return;
    };
    let about = About::Files(files);
    if when_ns <= asks.settled_ns || asks.is_refused(&about, Instant::now()) {
        return;
    }
    let new = Open {
        id: AskId::from_random_bytes([0; 16]),
        about,
        requests: requests.clone(),
        program: Some(program),
        decision: None,
        since: Instant::now(),
        held: Vec::new(),
    };
    let Some(id) = raise(shared, s, &mut asks, new) else {
        return;
    };
    // This can take as long as a model needs, and the monitor must go on.
    let (daemon, sandbox) = (shared.clone(), s.clone());
    let spawned = thread::Builder::new().name("ask".into()).spawn(move || {
        let decision = decide(&daemon, &sandbox, &requests);
        decided(&daemon, &sandbox, id, decision);
    });
    if let Err(e) = spawned {
        settle(shared, s, &mut asks, id, NOBODY, &format!("no thread: {e}"));
    }
}

/// PRX-03: the proxy asks about a host that is in no list, whose address is `Unknown`. Or,
/// before it connects, about one of the grant (IR-13). It gets its answer later, under the
/// same number. Does not wait for anything.
///
/// The proxy talks to the agent, so what it says is checked again here.
pub fn host(
    shared: &Arc<Shared>,
    s: &Arc<Sandbox>,
    number: u64,
    target: HostRule,
    address: Address,
) {
    let unlisted = address == Address::Unknown;
    let known = match target.host {
        HostPattern::Exact(_) => true,
        HostPattern::Ip(_) => !unlisted,
        HostPattern::Suffix(_) => false,
    };
    if !known {
        return refuse(shared, s, &target, &[number], "it is no name of one host");
    }
    let mut asks = lock(&s.asks);
    let about = About::Host(target);
    let open = asks.open.iter_mut().find(|o| o.about == about);
    if let Some(open) = open {
        let About::Host(target) = &about else {
            return;
        };
        return hold(shared, s, target, &mut open.held, number);
    }
    // What the grant allows is only a question if the engine has a reason.
    let refused = asks.ended || unlisted && asks.is_refused(&about, Instant::now());
    let About::Host(target) = about else {
        return;
    };
    if let Some(next) = asks.next.iter_mut().find(|n| n.host == target) {
        if next.held.len() >= MAX_HELD {
            return refuse(shared, s, &target, &[number], MANY);
        }
        return next.held.push((number, address));
    }
    let same = asks.thinking.iter_mut();
    let mut same = same.filter(|(h, a, _)| *h == target && *a == address);
    if let Some((.., held)) = same.next() {
        return hold(shared, s, &target, held, number);
    }
    if refused {
        let why = asks.no(&About::Host(target.clone()));
        return refuse(shared, s, &target, &[number], why);
    }
    if asks.thinking.len() >= MAX_THINKING {
        return refuse(shared, s, &target, &[number], MANY);
    }
    asks.thinking.push((target.clone(), address, vec![number]));
    let (daemon, sandbox, host) = (shared.clone(), s.clone(), target.clone());
    let spawned = thread::Builder::new()
        .name("ask".into())
        .spawn(move || think(&daemon, &sandbox, host, address));
    if let Err(e) = spawned {
        eprintln!("thriantad: cannot start a thread: {e}");
        let held = asks.thought(&target, address);
        refuse(
            shared,
            s,
            &target,
            &held,
            "the daemon could not start a thread",
        );
    }
}

/// PRX-06: a connection to this host is in the log.
pub fn connected(shared: &Arc<Shared>, s: &Arc<Sandbox>, to: &HostRule) {
    go_on(shared, s, |n| n.host == *to);
}

/// Those that waited for another connection are questions of their own.
fn go_on(shared: &Arc<Shared>, s: &Arc<Sandbox>, which: impl Fn(&Next) -> bool) {
    let next: Vec<_> = lock(&s.asks).next.extract_if(.., |n| which(n)).collect();
    for Next { host: to, held, .. } in next {
        for (number, address) in held {
            host(shared, s, number, to.clone(), address);
        }
    }
}

/// One more connection waits for the same answer (SEC-19).
fn hold(shared: &Shared, s: &Sandbox, to: &HostRule, held: &mut Vec<u64>, number: u64) {
    if held.len() >= MAX_HELD {
        return refuse(shared, s, to, &[number], MANY);
    }
    held.push(number);
}

/// Finds out whether a host is a question for the user.
fn think(shared: &Shared, s: &Sandbox, host: HostRule, address: Address) {
    let requests = vec![SlowPathRequest::Egress {
        target: host.clone(),
        address,
    }];
    // What the agent has read matters, so it must be known first.
    let in_time = shared.monitor_reaches(thrianta_sys::monotonic_ns(), MAX_BEHIND);
    let decision = in_time.then(|| decide(shared, s, &requests));
    let mut asks = lock(&s.asks);
    let held = asks.thought(&host, address);
    let Some(decision) = decision else {
        let id = s.meta.sandbox_id;
        eprintln!("thriantad: sandbox {id}: too many events to decide about a host");
        let why = "too much happened at once to decide about it";
        return refuse(shared, s, &host, &held, why);
    };
    let now = Instant::now();
    let about = About::Host(host.clone());
    let numbers = decision.numbers.clone();
    let (verdict, rules) = (decision.verdict, decision.rules.clone());
    let explanation = decision.explanation.clone();
    let mut said = None;
    if decision.verdict == Verdict::Ask {
        said = if asks.is_refused(&about, now) {
            Some(NOBODY)
        } else if decision.once {
            None
        } else {
            asks.is_allowed(&host, &decision.rules, now)
        };
    }
    let yes = match decision.verdict {
        Verdict::Allow => true,
        Verdict::Deny => false,
        Verdict::Ask if said.is_some() => matches!(said, Some(Answer::Approved { .. })),
        Verdict::Ask => {
            let new = Open {
                id: AskId::from_random_bytes([0; 16]),
                about,
                requests,
                program: None,
                decision: Some(decision),
                since: now,
                held,
            };
            raise(shared, s, &mut asks, new);
            return;
        }
    };
    if let Some(said) = said {
        tell(shared, s.meta.sandbox_id, &numbers, said);
    }
    if !yes {
        let (why, asked) = match verdict {
            Verdict::Ask => (asks.no(&About::Host(host.clone())), explanation.as_str()),
            _ => (explanation.as_str(), ""),
        };
        because(shared, s, &host, &rules, why, asked);
    }
    answer(s, &held, yes);
}

/// Nobody has answered, and that is a no.
pub const NOBODY: Answer = Answer::TimedOut;

/// IR-11: the engine and the log learn what became of these decisions.
pub fn tell(shared: &Shared, sandbox_id: SandboxId, numbers: &[u64], answer: Answer) {
    for number in numbers {
        let resolution = Resolution {
            at_ns: now_ns(),
            sandbox_id,
            number: *number,
            answer,
        };
        shared.engine.resolve(resolution);
    }
}

/// PRX-07: why there is no yes to this host, before the proxy hears of it. Its rule is the
/// first one that led to the question or to the no.
fn because(
    shared: &Shared,
    s: &Sandbox,
    host: &HostRule,
    rules: &[String],
    why: &str,
    asked: &str,
) {
    let rule = rules.first().map_or(UNLISTED, String::as_str);
    let why = Why {
        rule: rule.into(),
        reason: if why.is_empty() { reason(rule) } else { why }.into(),
        asked: asked.into(),
    };
    shared.refusals.because(s.meta.sandbox_id, host, why);
}

/// A no that is not about what the host is.
fn refuse(shared: &Shared, s: &Sandbox, host: &HostRule, numbers: &[u64], why: &str) {
    because(shared, s, host, &[], why, "");
    answer(s, numbers, false);
}

/// To the proxy. If this fails, or the proxy is gone, that is a no as well.
fn answer(s: &Sandbox, numbers: &[u64], yes: bool) {
    if let Some(link) = lock(&s.proxy).as_ref() {
        for number in numbers {
            link.answer(*number, yes);
        }
    }
}

/// Opens a question and pauses the sandbox, unless the same one is open. Returns the number
/// of a new one.
fn raise(shared: &Shared, s: &Sandbox, asks: &mut Asks, mut new: Open) -> Option<AskId> {
    if let Some(open) = asks.open.iter_mut().find(|o| o.about == new.about) {
        open.held.append(&mut new.held);
        // The kernel asks about making a file before it has looked whether there is one. If
        // there is, it asks about writing right after that. The user must not take the end of
        // a file for the start of a new one.
        if is(&open.requests, FileAction::Create) && is(&new.requests, FileAction::Write) {
            open.requests = new.requests;
        }
        return None;
    }
    let mut id = [0; 16];
    let random = getrandom::fill(&mut id).is_ok();
    new.id = AskId::from_random_bytes(id);
    let (id, what) = (new.id, describe(&new.requests));
    asks.open.push(new);
    let now = Instant::now();
    if !asks.count(now) || !random {
        asks.quiet = now.checked_add(QUIET);
        disk::hold(shared, s, Paused::Flood, Vec::new());
        for open in std::mem::take(&mut asks.open) {
            close(shared, s, &open, NOBODY, "too many questions");
        }
        return None;
    }
    let open = asks.open.iter().map(|o| o.id).collect();
    disk::hold(shared, s, Paused::Ask, open);
    shared.log.decided(
        s.ids(),
        EventClass::AskRaised,
        Severity::Medium,
        event::Decision::Ask,
        &format!("{id}: {what}"),
    );
    Some(id)
}

/// What the grant says about one request, and whoever else decides (POL-06). What
/// they have to say is in the log then.
pub fn judge(
    shared: &Shared,
    ids: (SandboxId, TaskId),
    policy: &Policy,
    generation: u32,
    request: SlowPathRequest,
) -> Decision {
    let context = DecisionContext {
        sandbox_id: ids.0,
        engine: &shared.policy,
        policy,
        generation,
        now_ns: now_ns(),
        through_seq: shared.log.last(),
    };
    let decision = slow::decide(shared.engine.as_ref(), request, &context);
    // IBAC-80: before anything comes of it.
    shared.log.engine();
    decision
}

/// What the grant says, and whoever else decides (POL-06): the strictest answer about any
/// of the requests, with all of its reasons. No lock is held meanwhile.
fn decide(shared: &Shared, s: &Sandbox, requests: &[SlowPathRequest]) -> Decision {
    let mut all = Decision {
        verdict: Verdict::Deny,
        rules: Vec::new(),
        explanation: String::new(),
        record: None,
        numbers: Vec::new(),
        once: false,
        noted: Noted::default(),
    };
    let Some((policy, generation)) = lock(&s.rules).as_ref().map(Rules::policy) else {
        return all;
    };
    for (n, request) in requests.iter().enumerate() {
        let one = judge(shared, s.ids(), &policy, generation, request.clone());
        all.numbers.extend(&one.numbers);
        if n == 0 || one.verdict > all.verdict {
            all.verdict = one.verdict;
            all.rules.clear();
            all.explanation.clear();
            all.once = false;
        }
        if one.verdict == all.verdict {
            all.once |= one.once;
            for rule in one.rules {
                if !all.rules.contains(&rule) {
                    all.rules.push(rule);
                }
            }
            if !all.explanation.contains(&one.explanation) {
                let gap = if all.explanation.is_empty() { "" } else { " " };
                all.explanation = format!("{}{gap}{}", all.explanation, one.explanation);
            }
        }
    }
    all
}

/// The user can answer now, or need not.
fn decided(shared: &Shared, s: &Sandbox, id: AskId, decision: Decision) {
    let mut asks = lock(&s.asks);
    if decision.verdict == Verdict::Ask {
        match asks.open.iter_mut().find(|o| o.id == id) {
            Some(open) => open.decision = Some(decision),
            // It took too long, or the sandbox has ended.
            None => tell(shared, s.meta.sandbox_id, &decision.numbers, NOBODY),
        }
        return;
    }
    // The kernel would not have refused what is allowed. So the rules have changed.
    let why = format!("the rules say so: {}", decision.rules.join(", "));
    settle(shared, s, &mut asks, id, NOBODY, &why);
}

/// Writes down what became of a question, and tells the engine and the proxy.
fn close(shared: &Shared, s: &Sandbox, open: &Open, said: Answer, why: &str) {
    let yes = matches!(said, Answer::Approved { .. });
    if let Some(decision) = &open.decision {
        // First, so that the next request finds it.
        tell(shared, s.meta.sandbox_id, &decision.numbers, said);
    }
    let (decision, word) = if yes {
        (event::Decision::AskApproved, "yes")
    } else {
        (event::Decision::AskDenied, "no")
    };
    shared.log.decided(
        s.ids(),
        EventClass::AskResolved,
        Severity::Medium,
        decision,
        &format!("{}: {word}, {why}: {}", open.id, describe(&open.requests)),
    );
    if let (false, About::Host(host)) = (yes, &open.about) {
        let decision = open.decision.as_ref();
        let rules = decision.map_or(&[][..], |d| &d.rules);
        let asked = decision.map_or("", |d| &d.explanation);
        let why = match said {
            Answer::Refused { .. } => "the user said no",
            _ => why,
        };
        because(shared, s, host, rules, why, asked);
    }
    answer(s, &open.held, yes);
}

/// Closes a question. If it was the last one, the sandbox goes on.
fn settle(shared: &Shared, s: &Sandbox, asks: &mut Asks, id: AskId, said: Answer, why: &str) {
    let Some(at) = asks.open.iter().position(|o| o.id == id) else {
        return;
    };
    close(shared, s, &asks.open.remove(at), said, why);
    if asks.open.is_empty() {
        asks.settled_ns = thrianta_sys::monotonic_ns();
        disk::release(shared, s);
    } else {
        let open = asks.open.iter().map(|o| o.id).collect();
        disk::hold(shared, s, Paused::Ask, open);
    }
}

/// The questions that can be answered, the oldest first. If they are too many for one
/// message, the others follow when these are gone.
pub fn list(sandboxes: &[Arc<Sandbox>]) -> Vec<Ask> {
    let now = Instant::now();
    let mut all = Vec::new();
    for s in sandboxes {
        let timeout = Duration::from_secs(s.meta.ask_timeout_s.into());
        for open in &lock(&s.asks).open {
            let Some(decision) = &open.decision else {
                continue;
            };
            let waited = now.saturating_duration_since(open.since);
            let left = timeout.saturating_sub(waited).as_secs();
            let ask = Ask {
                ask_id: open.id,
                sandbox_id: s.meta.sandbox_id,
                agent: s.meta.agent.clone(),
                requests: open.requests.clone(),
                program: open.program.clone(),
                rules: decision.rules.clone(),
                explanation: decision.explanation.clone(),
                seconds_left: u32::try_from(left).unwrap_or(u32::MAX),
                once: decision.once,
            };
            all.push((open.since, ask));
        }
    }
    all.sort_by_key(|(since, _)| *since);
    let mut room = MAX_BODY.saturating_sub(1024);
    let all = all.into_iter().map(|(_, ask)| ask);
    all.take_while(|ask| {
        let size = serde_json::to_vec(ask).map_or(usize::MAX, |a| a.len());
        let fits = size < room;
        room = room.saturating_sub(size.saturating_add(1));
        fits
    })
    .collect()
}

/// The user's answer. `who` has come through the control socket.
pub fn resolve(
    shared: &Shared,
    sandboxes: &[Arc<Sandbox>],
    id: AskId,
    approve: bool,
    scope: Scope,
    (uid, who): (u32, &str),
) -> Response {
    let error = |error| Response::Error { error };
    for s in sandboxes {
        let mut asks = lock(&s.asks);
        let Some(open) = asks.open.iter().find(|o| o.id == id) else {
            continue;
        };
        // Nobody has seen it yet.
        let Some(decision) = open.decision.clone() else {
            return error(PeerError::NotFound);
        };
        let about = open.about.clone();
        let task = scope == Scope::Task;
        if approve && task && decision.once {
            return error(PeerError::Denied);
        }
        let done = match (approve, about) {
            (false, about) => {
                if task {
                    asks.refuse(about);
                }
                Ok(())
            }
            // IR-15: for the connection that waited first, and no other. An earlier yes for the
            // task stays what it was.
            (true, About::Host(host)) if decision.once => {
                asks.only_first(id, host);
                Ok(())
            }
            (true, About::Files(files)) => rules::approve(shared, s, id, &files, task),
            (true, About::Host(host)) => {
                let kept = if task {
                    let new = ApprovedHost {
                        ask: id,
                        host: host.clone(),
                        rules: decision.rules.clone(),
                        uid,
                    };
                    rules::approve_host(shared, s, new)
                } else {
                    Ok(())
                };
                kept.map(|()| {
                    let until = Instant::now().checked_add(UNUSED);
                    asks.allow(host, decision.rules, until.filter(|_| !task), uid);
                })
            }
        };
        if let Err(e) = done {
            // It is still open.
            eprintln!(
                "thriantad: an answer for sandbox {}: {e}",
                s.meta.sandbox_id
            );
            return error(PeerError::Denied);
        }
        let how = if task { "for the task" } else { "once" };
        let why = format!("{how}, by {who}");
        let said = if approve {
            Answer::Approved { uid, scope }
        } else {
            Answer::Refused { uid }
        };
        settle(shared, s, &mut asks, id, said, &why);
        return Response::Done {};
    }
    error(PeerError::NotFound)
}

/// Called every second: who does not answer says no.
pub fn watch(shared: &Arc<Shared>, s: &Arc<Sandbox>) {
    let now = Instant::now();
    go_on(shared, s, |n| n.until <= now);
    let timeout = Duration::from_secs(s.meta.ask_timeout_s.into());
    let mut asks = lock(&s.asks);
    let late = asks.open.iter().filter(|o| o.since.elapsed() >= timeout);
    for id in late.map(|o| o.id).collect::<Vec<_>>() {
        settle(shared, s, &mut asks, id, NOBODY, "nobody answered in time");
    }
}

/// The processes of the sandbox are gone. Every question gets its answer in the log.
pub fn end(shared: &Shared, s: &Sandbox) {
    let mut asks = lock(&s.asks);
    asks.ended = true;
    asks.next.clear();
    for open in std::mem::take(&mut asks.open) {
        close(shared, s, &open, NOBODY, "the sandbox has ended");
    }
}

/// DMN-03: what became of the questions that were open when the last daemon ended. If it
/// had already done what the user said, only the record is missing.
pub fn after_restart(shared: &Shared, s: &Sandbox) {
    for id in &s.meta.pause.asks {
        let rules = lock(&s.rules);
        let (decision, what) = if rules.as_ref().is_some_and(|r| r.said_yes(*id)) {
            let what = "yes; the daemon was restarted before this could be recorded";
            (event::Decision::AskApproved, what)
        } else {
            (event::Decision::AskDenied, "no, the daemon was restarted")
        };
        shared.log.decided(
            s.ids(),
            EventClass::AskResolved,
            Severity::Medium,
            decision,
            &format!("{id}: {what}"),
        );
    }
    if !s.meta.pause.asks.is_empty() {
        disk::settled(shared, s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(n: usize) -> HostRule {
        HostRule::try_from(format!("h{n}.example:443")).unwrap()
    }

    #[test]
    fn dmn15_more_than_ten_in_a_minute() {
        let (mut asks, start) = (Asks::default(), Instant::now());
        let at = |s| start + Duration::from_secs(s);
        for n in 0..10 {
            assert!(asks.count(at(n)), "{n}");
        }
        assert!(!asks.count(at(59)));
        // Those of the first minute are over.
        let mut asks = Asks::default();
        for n in 0..100 {
            assert!(asks.count(at(n * 7)), "{n}");
        }
        asks.quiet = Some(at(300));
        assert!(asks.is_refused(&About::Host(target(1)), at(299)));
        assert!(!asks.is_refused(&About::Host(target(1)), at(300)));
    }

    /// PRX-03: a yes is for one host and port, and for the reasons that the user saw.
    #[test]
    fn prx03_what_a_yes_to_a_host_covers() {
        let (mut asks, now) = (Asks::default(), Instant::now());
        let later = |s| now + Duration::from_secs(s);
        let why = |r: &[&str]| r.iter().map(ToString::to_string).collect::<Vec<_>>();
        asks.allow(target(1), why(&["net.unlisted"]), Some(later(600)), 5);
        let other_port = HostRule::try_from("h1.example:80".to_owned()).unwrap();
        assert!(
            asks.is_allowed(&other_port, &why(&["net.unlisted"]), now)
                .is_none()
        );
        assert!(
            asks.is_allowed(&target(2), &why(&["net.unlisted"]), now)
                .is_none()
        );
        assert!(
            asks.is_allowed(&target(1), &why(&["net.unlisted", "new"]), now)
                .is_none()
        );
        // Until ten seconds after it was first used, and using it again adds nothing.
        assert!(
            asks.is_allowed(&target(1), &why(&["net.unlisted"]), later(500))
                .is_some()
        );
        assert!(
            asks.is_allowed(&target(1), &why(&["net.unlisted"]), later(509))
                .is_some()
        );
        assert!(
            asks.is_allowed(&target(1), &why(&["net.unlisted"]), later(510))
                .is_none()
        );
        asks.allow(target(1), why(&["net.unlisted"]), Some(later(600)), 5);
        assert!(
            asks.is_allowed(&target(1), &why(&["net.unlisted"]), later(600))
                .is_none()
        );
        asks.allow(target(1), why(&["net.unlisted"]), None, 5);
        assert!(
            asks.is_allowed(&target(1), &why(&[]), later(1 << 20))
                .is_some()
        );
    }

    #[test]
    fn sec19_what_is_remembered_has_a_limit() {
        let mut asks = Asks::default();
        for n in 0..200 {
            asks.allow(target(n), vec![], None, 5);
            asks.refuse(About::Host(target(n)));
        }
        assert_eq!((asks.allowed.len(), asks.refused.len()), (64, 64));
        assert!(asks.is_allowed(&target(199), &[], Instant::now()).is_some());
        assert!(asks.is_allowed(&target(0), &[], Instant::now()).is_none());
    }
}
