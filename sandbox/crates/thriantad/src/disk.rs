//! DMN-18: pauses a sandbox that takes too much disk space.
//!
//! The daemon may not look into the user's directories, so the launcher
//! measures (LCH-18). What it reports is judged here. A sandbox whose launcher
//! stops reporting is paused, too, until it does again.
//!
//! This is also the only place that pauses a sandbox or lets it go on, whatever the reason
//! is. So a question that is answered does not end a pause because of the disk, and neither
//! the other way round.

use crate::{Shared, log::lock, sandboxes::Sandbox};
use serde::{Deserialize, Serialize};
use std::{
    io,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{EventClass, Severity},
    grant::MAX_UPPER_MB,
    id::AskId,
    ipc::{Paused, PeerError, Response, Usage},
};

/// A launcher reports about twice a second.
const SILENCE: Duration = Duration::from_secs(10);

/// Why a sandbox is paused. Kept for the next daemon.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pause {
    /// `Limit`, `Space` or `Silent`.
    pub disk: Option<Paused>,
    /// `Ask`, `Flood` or `Restarted`: set by the broker (`asks.rs`). `Alarm`: by the monitor.
    pub held: Option<Paused>,
    /// The questions that are open.
    pub asks: Vec<AskId>,
}

impl Pause {
    /// The one that the user has to do something about first.
    #[must_use]
    pub fn why(&self) -> Option<Paused> {
        self.held.or(self.disk)
    }

    /// The user has seen why. What is still open needs its own answer.
    fn after_resume(&self) -> Option<Paused> {
        match self.held {
            Some(Paused::Alarm) if !self.asks.is_empty() => Some(Paused::Ask),
            held => held.filter(|h| *h == Paused::Ask),
        }
    }

    /// For a daemon that was just started. `frozen`: the sandbox is.
    fn restored(self, frozen: bool) -> Self {
        let held = match self.why() {
            // Nobody can answer it any more. The user has to know that before it goes on.
            Some(Paused::Ask) => Some(Paused::Restarted),
            // By us, and the reason could not be saved.
            None if frozen => Some(Paused::Restarted),
            _ => self.held,
        };
        Self {
            held,
            asks: Vec::new(),
            ..self
        }
    }
}

#[derive(Debug)]
pub struct Disk {
    /// `None`: there is no limit, and nobody reports.
    pub upper_mb: Option<u32>,
    pub pause: Pause,
    last: Option<Usage>,
    /// The last report. None yet: the launcher starts the agent after the
    /// first one.
    heard: Option<Instant>,
}

impl Disk {
    #[must_use]
    pub fn new(upper_mb: Option<u32>) -> Self {
        Self {
            upper_mb,
            pause: Pause::default(),
            last: None,
            heard: None,
        }
    }

    /// After a restart of the daemon. The agent is running, so the time until
    /// the next report counts from now.
    #[must_use]
    pub fn restored(upper_mb: Option<u32>, pause: Pause) -> Self {
        Self {
            pause,
            heard: Some(Instant::now()),
            ..Self::new(upper_mb)
        }
    }

    /// What the state should be after a report. Too much disk space needs a
    /// decision of the user; silence is over when it is over.
    fn after(&self, problem: Option<Paused>) -> Option<Paused> {
        match self.pause.disk {
            None | Some(Paused::Silent) => problem,
            kept => kept,
        }
    }

    fn with(&self, disk: Option<Paused>) -> Pause {
        Pause {
            disk,
            ..self.pause.clone()
        }
    }
}

fn error(error: PeerError) -> Response {
    Response::Error { error }
}

/// `None`: the launcher cannot tell just now, and it could be too much. That is a pause until
/// it can.
pub fn report(shared: &Shared, s: &Sandbox, usage: Option<Usage>) -> Response {
    let mut disk = lock(&s.disk);
    let Some(upper_mb) = disk.upper_mb else {
        return error(PeerError::InvalidRequest);
    };
    disk.last = usage.or(disk.last);
    disk.heard = Some(Instant::now());
    let problem = usage.map_or(Some(Paused::Silent), |u| u.problem(upper_mb));
    let next = disk.with(disk.after(problem));
    set(shared, s, &mut disk, next);
    Response::Disk {
        upper_mb,
        paused: disk.pause.why(),
    }
}

/// DMN-13, DMN-15: these questions are open, or there are too many. Everything in the
/// sandbox stands still when this returns, or is about to be killed.
pub fn hold(shared: &Shared, s: &Sandbox, why: Paused, asks: Vec<AskId>) {
    let mut disk = lock(&s.disk);
    // An answer to a question is none to an alarm.
    let alarm = why == Paused::Ask && disk.pause.held == Some(Paused::Alarm);
    let next = Pause {
        held: Some(if alarm { Paused::Alarm } else { why }),
        asks,
        ..disk.pause.clone()
    };
    set(shared, s, &mut disk, next);
}

/// IR-11: the engine wants the user to look at this sandbox. Questions stay open.
pub fn alarm(shared: &Shared, s: &Sandbox) {
    let mut disk = lock(&s.disk);
    let next = Pause {
        held: Some(Paused::Alarm),
        ..disk.pause.clone()
    };
    set(shared, s, &mut disk, next);
}

/// No question is open any more. After too many of them, only the user ends the pause.
pub fn release(shared: &Shared, s: &Sandbox) {
    let mut disk = lock(&s.disk);
    let next = Pause {
        held: disk.pause.held.filter(|h| *h != Paused::Ask),
        asks: Vec::new(),
        ..disk.pause.clone()
    };
    set(shared, s, &mut disk, next);
}

/// On request of the user, who may also set a new limit. A question needs an answer, and
/// this is none.
pub fn resume(shared: &Shared, s: &Sandbox, new_mb: Option<u32>) -> Response {
    if new_mb.is_some_and(|n| !(1..=MAX_UPPER_MB).contains(&n)) {
        return error(PeerError::InvalidRequest);
    }
    let mut disk = lock(&s.disk);
    // Without a limit, it can be paused for another reason.
    let old_mb = disk.upper_mb.unwrap_or(0);
    if disk.upper_mb.is_none() && new_mb.is_some() {
        return error(PeerError::InvalidRequest);
    }
    let upper_mb = new_mb.unwrap_or(old_mb);
    if upper_mb != old_mb {
        disk.upper_mb = Some(upper_mb);
        let what = format!("its user changed upper_mb from {old_mb} to {upper_mb}");
        shared.log.daemon(
            Some(s.ids()),
            EventClass::SandboxThawed,
            Severity::Info,
            &what,
        );
        save(shared, s, &disk);
    }
    let mut next = disk.pause.clone();
    next.held = next.after_resume();
    // Silence ends with a report, and not here.
    if next.disk != Some(Paused::Silent) {
        let problem = disk
            .last
            .map_or(Some(Paused::Silent), |u| u.problem(upper_mb));
        next.disk = next.disk.and(problem);
    }
    set(shared, s, &mut disk, next);
    Response::Disk {
        upper_mb,
        paused: disk.pause.why(),
    }
}

/// Called every second.
pub fn watch(shared: &Shared, s: &Sandbox) {
    let mut disk = lock(&s.disk);
    let silent = disk.heard.is_some_and(|h| h.elapsed() > SILENCE);
    if silent && disk.upper_mb.is_some() && disk.pause.disk.is_none() {
        let next = disk.with(Some(Paused::Silent));
        set(shared, s, &mut disk, next);
    }
}

fn set(shared: &Shared, s: &Sandbox, disk: &mut Disk, next: Pause) {
    if next == disk.pause {
        return;
    }
    let before = std::mem::replace(&mut disk.pause, next).why();
    let after = disk.pause.why();
    // It stops first, and it goes on last. So a daemon that is ended in between leaves it
    // paused, whatever it had saved.
    let freeze = |yes| {
        if let Err(e) = s.cgroup.freeze(yes) {
            // It must not go on. If it cannot be stopped, it ends.
            eprintln!("thriantad: sandbox {}: {e}", s.meta.sandbox_id);
            s.kill.store(true, Ordering::Release);
        }
    };
    if after.is_some() && before.is_none() {
        freeze(true);
    }
    if after != before {
        let mb = |n: u64| n >> 20;
        let (class, severity, what) = match after {
            Some(why) => (
                EventClass::SandboxFrozen,
                match why {
                    Paused::Flood | Paused::Alarm => Severity::High,
                    _ => Severity::Medium,
                },
                format!("paused: {why}"),
            ),
            None => (EventClass::SandboxThawed, Severity::Info, "goes on".into()),
        };
        let measured = disk.last.map_or(String::new(), |u| {
            format!(
                "; it takes {} MB of {}, and {} of {} MB are free",
                mb(u.used),
                disk.upper_mb.unwrap_or(0),
                mb(u.space.free),
                mb(u.space.total)
            )
        });
        shared
            .log
            .daemon(Some(s.ids()), class, severity, &format!("{what}{measured}"));
    }
    save(shared, s, disk);
    if after.is_none() {
        freeze(false);
    }
}

/// What a restarted daemon has found and written down is not said again by the next one.
pub fn settled(shared: &Shared, s: &Sandbox) {
    save(shared, s, &lock(&s.disk));
}

/// If this fails, for example on a full disk, a restarted daemon still finds
/// the cgroup frozen.
fn save(shared: &Shared, s: &Sandbox, disk: &Disk) {
    if let Err(e) = shared.sandboxes.update(s, disk) {
        eprintln!("thriantad: state of sandbox {}: {e}", s.meta.sandbox_id);
    }
}

/// What a restarted daemon starts with. What was paused stays so.
pub fn restore(s: &crate::sandboxes::Meta, cgroup: &crate::cgroup::Cgroup) -> io::Result<Disk> {
    let pause = s.pause.clone().restored(cgroup.is_frozen()?);
    if pause.why().is_some() {
        cgroup.freeze(true)?;
    }
    Ok(Disk::restored(s.upper_mb, pause))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmn18_only_silence_ends_by_itself() {
        let with = |disk| Disk {
            pause: Pause {
                disk,
                ..Pause::default()
            },
            ..Disk::new(Some(1))
        };
        let (limit, space) = (Some(Paused::Limit), Some(Paused::Space));
        for (now, problem, want) in [
            (None, None, None),
            (None, limit, limit),
            (Some(Paused::Silent), None, None),
            (Some(Paused::Silent), space, space),
            (limit, None, limit),
            (space, None, space),
            (space, limit, space),
        ] {
            assert_eq!(with(now).after(problem), want, "{now:?} {problem:?}");
        }
    }
    #[test]
    fn ir11_an_alarm_does_not_answer_a_question() {
        use Paused::{Alarm, Ask, Flood};
        let one = [AskId::from_random_bytes([1; 16])];
        for (held, asks, want) in [
            (Alarm, &one[..], Some(Ask)),
            (Alarm, &[], None),
            (Ask, &one, Some(Ask)),
            (Flood, &[], None),
        ] {
            let pause = Pause {
                disk: None,
                held: Some(held),
                asks: asks.to_vec(),
            };
            assert_eq!(pause.after_resume(), want, "{held:?}");
        }
    }

    /// Whatever it was, it stays paused. A question is not open any more.
    #[test]
    fn dmn03_a_pause_outlives_the_daemon() {
        use Paused::{Ask, Flood, Limit, Restarted, Silent};
        for (disk, held, frozen, want) in [
            (None, None, false, None),
            (None, None, true, Some(Restarted)),
            (Some(Limit), None, true, Some(Limit)),
            (Some(Silent), None, false, Some(Silent)),
            (None, Some(Ask), true, Some(Restarted)),
            (None, Some(Ask), false, Some(Restarted)),
            (Some(Limit), Some(Ask), true, Some(Restarted)),
            (None, Some(Flood), true, Some(Flood)),
            (None, Some(Restarted), true, Some(Restarted)),
        ] {
            let asks = vec![AskId::from_random_bytes([1; 16])];
            let after = Pause { disk, held, asks }.restored(frozen);
            assert_eq!(after.why(), want, "{disk:?} {held:?} {frozen}");
            assert_eq!(after.disk, disk);
            assert!(after.asks.is_empty());
        }
    }
}
