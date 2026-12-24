//! DMN-18: pauses a sandbox that takes too much disk space.
//!
//! The daemon may not look into the user's directories, so the launcher
//! measures (LCH-18). What it reports is judged here. A sandbox whose launcher
//! stops reporting is paused, too, until it does again.

use crate::{Shared, log::lock, sandboxes::Sandbox};
use std::{
    io,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{EventClass, Severity},
    grant::MAX_UPPER_MB,
    ipc::{Paused, PeerError, Response, Usage},
};

/// A launcher reports about twice a second.
const SILENCE: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Disk {
    /// `None`: there is no limit, and nobody reports.
    pub upper_mb: Option<u32>,
    pub paused: Option<Paused>,
    last: Option<Usage>,
    /// The last report. None yet: the launcher starts the agent after the
    /// first one.
    heard: Option<Instant>,
}

impl Disk {
    #[must_use]
    pub const fn new(upper_mb: Option<u32>) -> Self {
        Self {
            upper_mb,
            paused: None,
            last: None,
            heard: None,
        }
    }

    /// After a restart of the daemon. The agent is running, so the time until
    /// the next report counts from now.
    #[must_use]
    pub fn restored(upper_mb: Option<u32>, paused: Option<Paused>) -> Self {
        Self {
            paused,
            heard: Some(Instant::now()),
            ..Self::new(upper_mb)
        }
    }

    /// What the state should be after a report. Too much disk space needs a
    /// decision of the user; silence is over when it is over.
    fn after(&self, problem: Option<Paused>) -> Option<Paused> {
        match self.paused {
            None | Some(Paused::Silent) => problem,
            kept => kept,
        }
    }
}

fn error(error: PeerError) -> Response {
    Response::Error { error }
}

pub fn report(shared: &Shared, s: &Sandbox, usage: Usage) -> Response {
    let mut disk = lock(&s.disk);
    let Some(upper_mb) = disk.upper_mb else {
        return error(PeerError::InvalidRequest);
    };
    disk.last = Some(usage);
    disk.heard = Some(Instant::now());
    let next = disk.after(usage.problem(upper_mb));
    set(shared, s, &mut disk, next);
    Response::Disk {
        upper_mb,
        paused: disk.paused,
    }
}

/// On request of the user, who may also set a new limit.
pub fn resume(shared: &Shared, s: &Sandbox, new_mb: Option<u32>) -> Response {
    if new_mb.is_some_and(|n| !(1..=MAX_UPPER_MB).contains(&n)) {
        return error(PeerError::InvalidRequest);
    }
    let mut disk = lock(&s.disk);
    let Some(old_mb) = disk.upper_mb else {
        return error(PeerError::InvalidRequest);
    };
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
    // Silence ends with a report, and not here.
    if disk.paused != Some(Paused::Silent) {
        let problem = disk
            .last
            .map_or(Some(Paused::Silent), |u| u.problem(upper_mb));
        let next = disk.paused.and(problem);
        set(shared, s, &mut disk, next);
    }
    Response::Disk {
        upper_mb,
        paused: disk.paused,
    }
}

/// Called every second.
pub fn watch(shared: &Shared, s: &Sandbox) {
    let mut disk = lock(&s.disk);
    let silent = disk.heard.is_some_and(|h| h.elapsed() > SILENCE);
    if silent && disk.upper_mb.is_some() && disk.paused.is_none() {
        set(shared, s, &mut disk, Some(Paused::Silent));
    }
}

fn set(shared: &Shared, s: &Sandbox, disk: &mut Disk, next: Option<Paused>) {
    if next == disk.paused {
        return;
    }
    let result = s.cgroup.freeze(next.is_some());
    if let Err(e) = result {
        // It must not go on. If it cannot be stopped, it ends.
        eprintln!("thriantad: sandbox {}: {e}", s.meta.sandbox_id);
        s.kill.store(true, Ordering::Release);
        return;
    }
    disk.paused = next;
    let mb = |n: u64| n >> 20;
    let (class, severity, what) = match next {
        Some(why) => (
            EventClass::SandboxFrozen,
            Severity::Medium,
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
    save(shared, s, disk);
}

/// If this fails, for example on a full disk, a restarted daemon still finds
/// the cgroup frozen.
fn save(shared: &Shared, s: &Sandbox, disk: &Disk) {
    if let Err(e) = shared.sandboxes.update(s, disk) {
        eprintln!("thriantad: state of sandbox {}: {e}", s.meta.sandbox_id);
    }
}

/// What a restarted daemon starts with.
pub fn restore(s: &crate::sandboxes::Meta, cgroup: &crate::cgroup::Cgroup) -> io::Result<Disk> {
    // Frozen by us, but the reason was not saved.
    let unsaved = cgroup.is_frozen()?.then_some(Paused::Silent);
    Ok(Disk::restored(s.upper_mb, s.paused.or(unsaved)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmn18_only_silence_ends_by_itself() {
        let with = |paused| Disk {
            paused,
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
}
