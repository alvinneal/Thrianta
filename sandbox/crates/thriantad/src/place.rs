//! DMN-09: moves the launcher's waiting process into its sandbox cgroup.
//!
//! The kernel accepts only a pid for that, and a pid can pass to another
//! process. So all facts are read between two looks at the pidfd: if the
//! process still lives at the second look, its pid was its own all along.

use crate::cgroup::in_slice;
use std::{fs, io};
use thrianta_sys::pidfd::PidFd;

/// A process handle that cannot come to mean another process.
pub trait Handle {
    /// `None` when the process is gone.
    fn pid(&self) -> io::Result<Option<u32>>;
    fn alive(&self) -> io::Result<bool>;
}

impl Handle for PidFd {
    fn pid(&self) -> io::Result<Option<u32>> {
        Ok(PidFd::pid(self)?)
    }
    fn alive(&self) -> io::Result<bool> {
        Ok(PidFd::alive(self)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub ppid: u32,
    /// Real, effective, saved and file system uid.
    pub uids: [u32; 4],
    pub no_new_privs: bool,
}

/// What is known by pid number only, and so may be about another process.
pub trait ByPid {
    fn status(&self, pid: u32) -> io::Result<Status>;
    /// The cgroup v2 path.
    fn cgroup(&self, pid: u32) -> io::Result<String>;
}

pub struct Proc;

impl ByPid for Proc {
    fn status(&self, pid: u32) -> io::Result<Status> {
        parse_status(&fs::read_to_string(format!("/proc/{pid}/status"))?)
            .ok_or_else(|| io::Error::other("unexpected /proc/<pid>/status"))
    }
    fn cgroup(&self, pid: u32) -> io::Result<String> {
        let s = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        s.lines()
            .find_map(|l| l.strip_prefix("0::"))
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other("unexpected /proc/<pid>/cgroup"))
    }
}

fn parse_status(s: &str) -> Option<Status> {
    // The process chooses its own name, but the kernel escapes newlines in it.
    let field = |key: &str| s.lines().find_map(|l| l.strip_prefix(key));
    let mut uids = field("Uid:")?.split_whitespace().map(|n| n.parse().ok());
    Some(Status {
        ppid: field("PPid:")?.trim().parse().ok()?,
        uids: [uids.next()??, uids.next()??, uids.next()??, uids.next()??],
        no_new_privs: field("NoNewPrivs:")?.trim() == "1",
    })
}

/// Start time in clock ticks since boot. With the pid it identifies a process
/// across a daemon restart.
pub fn start_time(pid: u32) -> io::Result<u64> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The name in parentheses may contain anything, also spaces and ')'.
    let rest = s.rsplit_once(')').map(|(_, r)| r);
    rest.and_then(|r| r.split_whitespace().nth(19)?.parse().ok())
        .ok_or_else(|| io::Error::other("unexpected /proc/<pid>/stat"))
}

#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("the process is gone")]
    Gone,
    #[error("the process belongs to another user")]
    OtherOwner,
    #[error("the process is not a child of the requester")]
    NotAChild,
    #[error("the process is already in {0}")]
    InSlice(&'static str),
    #[error("the process can still gain privileges")]
    MayGainPrivileges,
    #[error("the process is not where it was put")]
    Misplaced,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Checks a process before it is moved, and returns its pid.
pub fn check(
    stub: &impl Handle,
    by_pid: &impl ByPid,
    peer_pid: u32,
    peer_uid: u32,
) -> Result<u32, Refusal> {
    let pid = stub.pid()?.ok_or(Refusal::Gone)?;
    let facts = by_pid
        .status(pid)
        .and_then(|s| Ok((s, by_pid.cgroup(pid)?)));
    // Look again before drawing any conclusion from what a number led to.
    if !stub.alive()? {
        return Err(Refusal::Gone);
    }
    let (status, cgroup) = facts?;
    if status.uids != [peer_uid; 4] {
        return Err(Refusal::OtherOwner);
    }
    if status.ppid != peer_pid {
        return Err(Refusal::NotAChild);
    }
    if in_slice(&cgroup) {
        return Err(Refusal::InSlice(crate::cgroup::SLICE));
    }
    if !status.no_new_privs {
        return Err(Refusal::MayGainPrivileges);
    }
    Ok(pid)
}

/// Checks after the move that this process, and no other, was moved. On an
/// error the caller must kill the sandbox.
pub fn check_moved(
    stub: &impl Handle,
    by_pid: &impl ByPid,
    pid: u32,
    target: &str,
) -> Result<(), Refusal> {
    let now = by_pid.cgroup(pid);
    if !stub.alive()? || stub.pid()? != Some(pid) {
        return Err(Refusal::Gone);
    }
    if now? != target {
        return Err(Refusal::Misplaced);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const PEER: (u32, u32) = (100, 1000);

    /// A process with pid 7 that dies at the `dies_at`-th look, after which
    /// pid 7 belongs to someone else.
    struct World {
        looks: Cell<u32>,
        dies_at: u32,
        mine: (Status, &'static str),
        other: (Status, &'static str),
    }
    impl World {
        fn dead(&self) -> bool {
            self.looks.get() >= self.dies_at
        }
        fn look(&self) -> bool {
            self.looks.set(self.looks.get() + 1);
            self.dead()
        }
        fn who(&self) -> &(Status, &'static str) {
            if self.look() { &self.other } else { &self.mine }
        }
    }
    impl Handle for World {
        fn pid(&self) -> io::Result<Option<u32>> {
            Ok((!self.look()).then_some(7))
        }
        fn alive(&self) -> io::Result<bool> {
            Ok(!self.look())
        }
    }
    impl ByPid for World {
        fn status(&self, _: u32) -> io::Result<Status> {
            Ok(self.who().0.clone())
        }
        fn cgroup(&self, _: u32) -> io::Result<String> {
            Ok(self.who().1.into())
        }
    }

    fn status(ppid: u32, uid: u32) -> Status {
        Status {
            ppid,
            uids: [uid; 4],
            no_new_privs: true,
        }
    }
    fn world(dies_at: u32) -> World {
        World {
            looks: Cell::new(0),
            dies_at,
            mine: (status(PEER.0, PEER.1), "/user.slice"),
            other: (status(1, 0), "/system.slice"),
        }
    }
    fn run(w: &World) -> Result<u32, Refusal> {
        check(w, w, PEER.0, PEER.1)
    }

    #[test]
    fn e26_e27_only_the_requesters_own_child() {
        assert_eq!(run(&world(99)).unwrap(), 7);
        let with = |s: Status, cg| {
            let mut w = world(99);
            w.mine = (s, cg);
            run(&w).unwrap_err()
        };
        assert!(matches!(with(status(100, 1001), "/"), Refusal::OtherOwner));
        assert!(matches!(with(status(100, 0), "/"), Refusal::OtherOwner));
        for i in 0..4 {
            let mut s = status(100, 1000);
            s.uids[i] = 0;
            assert!(matches!(with(s, "/"), Refusal::OtherOwner), "uid {i}");
        }
        assert!(matches!(with(status(1, 1000), "/"), Refusal::NotAChild));
        assert!(matches!(
            with(status(100, 1000), "/thrianta.slice/sbx-1"),
            Refusal::InSlice(_)
        ));
        let s = Status {
            no_new_privs: false,
            ..status(100, 1000)
        };
        assert!(matches!(with(s, "/"), Refusal::MayGainPrivileges));
    }

    #[test]
    fn e28_pid_reuse_is_noticed_at_every_step() {
        // The new owner of the pid would pass every check itself.
        for dies_at in 1..=4 {
            let mut w = world(dies_at);
            w.other = w.mine.clone();
            assert!(
                matches!(run(&w), Err(Refusal::Gone)),
                "died at look {dies_at}"
            );
        }
        // A stranger is in the target cgroup in place of the stub.
        for dies_at in 1..=3 {
            let mut w = world(dies_at);
            w.mine.1 = "/t";
            w.other.1 = "/t";
            assert!(
                matches!(check_moved(&w, &w, 7, "/t"), Err(Refusal::Gone)),
                "died at look {dies_at}"
            );
        }
        let w = world(99);
        assert!(matches!(
            check_moved(&w, &w, 7, "/t"),
            Err(Refusal::Misplaced)
        ));
    }

    #[test]
    fn status_parsing() {
        let me = Proc.status(std::process::id()).unwrap();
        assert_eq!(me.ppid, std::os::unix::process::parent_id());
        assert!(parse_status("Name:\tx\nPPid:\t1\nUid:\t1\t1\t1\n").is_none());
        assert!(start_time(std::process::id()).unwrap() > 0);
    }
}
