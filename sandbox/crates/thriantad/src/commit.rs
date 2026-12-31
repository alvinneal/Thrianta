//! The daemon's part of a commit: what the rules of a sandbox say about its changes
//! (CMT-07), and the record of what became of them (CMT-11).
//!
//! The daemon never touches the project, nor looks into the agent's copy (SEC-08). The
//! user's launcher reads the changes and applies them. It is outside of any sandbox, which
//! the server has checked, and what it does with the project is the user's own business.

use crate::{
    Shared,
    asks::{NOBODY, judge, tell},
    log::lock,
    rules::Rules,
};
use std::{
    collections::VecDeque,
    fmt::Write as _,
    sync::{Mutex, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{EventClass, Severity},
    id::{SandboxId, TaskId},
    ipc::{MAX_REVIEW, Outcome, PeerError, Response, Reviewed, Scope},
    request::{SlowPathRequest, Verdict},
};
use thrianta_engine::{Answer, Failed};

/// Sandboxes that have ended and that the engine still follows (SEC-19). Each takes a thread
/// and what it has seen.
const MAX_FINISHED: usize = 16;
/// Decisions of one commit that wait for the user. More than any commit can have.
const MAX_WAITING: usize = 1 << 20;

/// How long a sandbox may take to end whose launcher is gone.
const ENDING: Duration = Duration::from_secs(10);

struct Left {
    id: SandboxId,
    /// Decisions about its changes that the user has not answered yet.
    waiting: Vec<u64>,
    /// The question about all changes together was there. What comes next is a new attempt.
    complete: bool,
}

/// IR-10: the engine follows a sandbox until its changes are applied or thrown away. A new
/// one would not know what the agent has read. The oldest is the first.
#[derive(Default)]
pub struct Finished {
    left: Mutex<VecDeque<Left>>,
    /// Held while an engine starts. Never by the monitor.
    starting: Mutex<()>,
}

impl Finished {
    /// The sandbox has ended. Never waits.
    pub fn keep(&self, shared: &Shared, id: SandboxId) {
        let mut left = lock(&self.left);
        left.push_back(Left {
            id,
            waiting: Vec::new(),
            complete: false,
        });
        while left.len() > MAX_FINISHED
            && let Some(oldest) = left.pop_front()
        {
            shared.engine.end(oldest.id);
        }
    }

    /// Before anything is asked about the changes. After a restart, or with too many others,
    /// another engine starts, which has seen nothing. It has the same rules and hears that
    /// something is missing, which is a reason to ask.
    fn resume(
        &self,
        shared: &Shared,
        ids: (SandboxId, TaskId),
        owner: u32,
        rules: &Rules,
    ) -> Result<(), Failed> {
        let id = ids.0;
        let _one = lock(&self.starting);
        if shared.engine.follows(id) {
            let mut left = lock(&self.left);
            if let Some(at) = left.iter().position(|l| l.id == id)
                && let Some(this) = left.remove(at)
            {
                left.push_back(this);
                return Ok(());
            }
        }
        lock(&self.left).retain(|l| l.id != id);
        shared.engine.end(id);
        let (_, record) = rules.start(shared, ids, owner, None)?;
        shared.log.ibac(ids, EventClass::IbacContext, record);
        shared.log.daemon(
            Some(ids),
            EventClass::AuditGap,
            Severity::Medium,
            "what the agent did is not known any more to what decides about its changes",
        );
        self.keep(shared, id);
        Ok(())
    }

    /// These decisions wait for the user. `whole`: they were the last of one commit.
    fn wait(&self, shared: &Shared, id: SandboxId, numbers: &[u64], whole: bool) {
        let mut left = lock(&self.left);
        let Some(this) = left.iter_mut().find(|l| l.id == id) else {
            return;
        };
        if this.complete || this.waiting.len() > MAX_WAITING {
            tell(shared, id, &std::mem::take(&mut this.waiting), NOBODY);
        }
        this.waiting.extend(numbers);
        this.complete = whole;
    }

    /// `over`: nothing is left to decide about.
    fn answered(&self, shared: &Shared, id: SandboxId, answer: Answer, over: bool) {
        let mut left = lock(&self.left);
        if let Some(this) = left.iter_mut().find(|l| l.id == id) {
            tell(shared, id, &std::mem::take(&mut this.waiting), answer);
        }
        if over {
            left.retain(|l| l.id != id);
            // It still takes in what was sent before.
            shared.engine.end(id);
        }
        drop(left);
        shared.log.engine();
    }
}

/// What the user has said to the questions of a commit.
fn answer(outcome: Outcome, uid: u32) -> Answer {
    match outcome {
        Outcome::Approved { .. } | Outcome::Applied { .. } | Outcome::Failed { partly: true } => {
            Answer::Approved {
                uid,
                scope: Scope::Once,
            }
        }
        Outcome::Declined | Outcome::Discarded => Answer::Refused { uid },
        _ => NOBODY,
    }
}

/// Whether nothing runs in it any more, so its changes stay as they are.
fn has_ended(shared: &Shared, id: SandboxId, uid: u32) -> bool {
    let start = Instant::now();
    while shared.sandboxes.get(id, uid).is_some() {
        if start.elapsed() > ENDING {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

pub fn review(shared: &Shared, uid: u32, id: SandboxId, changes: &[SlowPathRequest]) -> Response {
    let error = |error| Response::Error { error };
    let about_commits = |c: &SlowPathRequest| {
        matches!(
            c,
            SlowPathRequest::Commit { .. } | SlowPathRequest::Whole { .. }
        )
    };
    if changes.len() > MAX_REVIEW || !changes.iter().all(about_commits) {
        return error(PeerError::InvalidRequest);
    }
    if !has_ended(shared, id, uid) {
        return error(PeerError::Denied);
    }
    let read = || -> Result<_, String> {
        let ended = shared.sandboxes.ended(id, uid);
        let Some((owner, ended)) = ended.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let rules = Rules::read(ended.rules.as_bytes(), &shared.policy)?;
        let ids = (ended.sandbox_id, ended.task_id);
        let started = shared.finished.resume(shared, ids, owner, &rules);
        started.map_err(|e| e.to_string())?;
        Ok(Some((ids, rules)))
    };
    let (ids, rules) = match read() {
        Ok(Some(both)) => both,
        // Without rules, nothing is allowed.
        Ok(None) => return error(PeerError::NotFound),
        Err(e) => {
            eprintln!("thriantad: rules of sandbox {id}, which has ended: {e}");
            return error(PeerError::Denied);
        }
    };
    let (policy, generation) = rules.policy();
    let mut waiting = Vec::new();
    let mut one = |change: &SlowPathRequest| {
        let d = judge(shared, ids, &policy, generation, change.clone());
        if d.verdict == Verdict::Ask {
            waiting.extend(&d.numbers);
        }
        Reviewed {
            verdict: d.verdict,
            rules: d.rules,
            explanation: d.explanation,
            noted: d.noted,
        }
    };
    let answers = changes.iter().map(&mut one).collect();
    let whole = matches!(changes.last(), Some(SlowPathRequest::Whole { .. }));
    shared.finished.wait(shared, id, &waiting, whole);
    Response::Reviewed { changes: answers }
}

pub fn done(
    shared: &Shared,
    uid: u32,
    id: SandboxId,
    outcome: Outcome,
    hash: Option<[u8; 32]>,
    who: &str,
) -> Response {
    let error = |error| Response::Error { error };
    if outcome == Outcome::Unchanged {
        // The launcher says so when its sandbox is just ending, and does not wait for that.
        if let Some(s) = shared.sandboxes.get(id, uid) {
            s.unchanged.store(true, Ordering::Release);
        } else if let Ok(Some(_)) = shared.sandboxes.ended(id, uid) {
            // Only its user gets here.
            shared.finished.answered(shared, id, NOBODY, true);
            if let Err(e) = shared.sandboxes.forget_ended(id, uid) {
                eprintln!("thriantad: rules of sandbox {id}, which has ended: {e}");
            }
        }
        return Response::Done {};
    }
    if !has_ended(shared, id, uid) {
        return error(PeerError::Denied);
    }
    let ended = match shared.sandboxes.ended(id, uid) {
        Ok(Some((_, ended))) => ended,
        Ok(None) => return error(PeerError::NotFound),
        Err(e) => {
            eprintln!("thriantad: rules of sandbox {id}, which has ended: {e}");
            return error(PeerError::Denied);
        }
    };
    let (class, severity, what, over) = describe(outcome);
    let hash = hash.map_or_else(|| "not known".into(), hex);
    let detail = format!("{what}, by {who}, sha256 of all changes: {hash}");
    let ids = (ended.sandbox_id, ended.task_id);
    shared.log.daemon(Some(ids), class, severity, &detail);
    shared
        .finished
        .answered(shared, id, answer(outcome, uid), over);
    if over && let Err(e) = shared.sandboxes.forget_ended(id, uid) {
        eprintln!("thriantad: rules of sandbox {id}, which has ended: {e}");
    }
    Response::Done {}
}

/// The last one is whether nothing is left that could be committed.
fn describe(outcome: Outcome) -> (EventClass, Severity, String, bool) {
    use EventClass::{CommitApplied, CommitApproved, CommitDiscarded, CommitRejected};
    let rejected = |severity, why: &str| (CommitRejected, severity, why.to_owned(), false);
    match outcome {
        Outcome::Approved { changed, approved } => {
            let what = format!("yes to {changed} changes, {approved} of which needed one");
            (CommitApproved, Severity::Info, what, false)
        }
        Outcome::Applied {
            changed,
            approved,
            all,
        } => {
            let rest = if all { "" } else { ", and some were left out" };
            let what = format!("{changed} changes applied, {approved} of them after a yes{rest}");
            (CommitApplied, Severity::Info, what, all)
        }
        Outcome::Refused => rejected(Severity::Medium, "refused by the rules or the checks"),
        Outcome::Conflict => rejected(Severity::Low, "the project was changed meanwhile"),
        Outcome::Declined => rejected(Severity::Info, "the user said no"),
        Outcome::Failed { partly: false } => {
            rejected(Severity::Medium, "failed, and the project is as it was")
        }
        Outcome::Failed { partly: true } => {
            rejected(Severity::High, "failed, and a part of it is in the project")
        }
        Outcome::Discarded => (CommitDiscarded, Severity::Info, "discarded".into(), true),
        Outcome::Unchanged => (CommitDiscarded, Severity::Info, "no changes".into(), true),
    }
}

fn hex(hash: [u8; 32]) -> String {
    hash.iter().fold(String::new(), |mut all, b| {
        let _ = write!(all, "{b:02x}");
        all
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmt11_what_the_log_says() {
        let applied = |all| Outcome::Applied {
            changed: 3,
            approved: 1,
            all,
        };
        let (class, _, what, over) = describe(applied(true));
        assert_eq!((class, over), (EventClass::CommitApplied, true));
        assert_eq!(what, "3 changes applied, 1 of them after a yes");
        assert!(!describe(applied(false)).3);
        let yes = Outcome::Approved {
            changed: 3,
            approved: 1,
        };
        let (class, _, _, over) = describe(yes);
        assert_eq!((class, over), (EventClass::CommitApproved, false));
        // The changes are still there, and can be committed later.
        for o in [
            Outcome::Refused,
            Outcome::Conflict,
            Outcome::Declined,
            Outcome::Failed { partly: true },
        ] {
            let (class, _, _, over) = describe(o);
            assert_eq!((class, over), (EventClass::CommitRejected, false));
        }
        assert!(describe(Outcome::Discarded).3);
        assert_eq!(hex([0xa0; 32]), "a0".repeat(32));
    }
}
