//! The unprivileged launcher (spec §5.4) and the client of the daemon.
//!
//! Phase 1 can start an agent that is observed but not isolated. Namespaces
//! and mounts follow in phase 2.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use std::{
    ffi::OsString,
    io,
    os::{
        fd::{AsFd as _, BorrowedFd},
        unix::{net::UnixStream, process::CommandExt as _},
    },
    process::Command,
    time::Duration,
};
use thrianta_common::{
    grant::{GrantError, TaskGrant},
    id::SandboxId,
    ipc::{self, IpcError, PeerError, Request, Response},
};
use thrianta_sys::{self as sys, fdstream::FdStream, pidfd::PidFd, stub};

pub const SOCKET: &str = "/run/thrianta/thriantad.sock";

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("cannot reach thriantad at {SOCKET}: {0}")]
    Connect(io::Error),
    #[error("the program behind {SOCKET} is not running as root; not trusting it")]
    NotTheDaemon,
    #[error("the daemon answered: {0}")]
    Refused(&'static str),
    #[error("unexpected answer from the daemon")]
    Unexpected,
    #[error("protocol: {0}")]
    Ipc(#[from] IpcError),
    #[error("grant: {0}")]
    Grant(#[from] GrantError),
    #[error("refusing to run as root: start agents as a normal user")]
    Root,
    #[error("{0}")]
    Io(#[from] io::Error),
}

pub struct Client {
    stream: FdStream,
    next: u64,
}

impl Client {
    pub fn connect() -> Result<Self, RunError> {
        let stream = UnixStream::connect(SOCKET).map_err(RunError::Connect)?;
        if sys::peer_uid(&stream).map_err(io::Error::from)? != 0 {
            return Err(RunError::NotTheDaemon);
        }
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        Ok(Self {
            stream: FdStream::new(stream),
            next: 1,
        })
    }

    /// Sends a request and waits for its answer. An error answer is an `Err`.
    pub fn request(
        &mut self,
        r: &Request,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Response, RunError> {
        let mut frame = Vec::new();
        ipc::write_frame(&mut frame, &ipc::encode(self.next, r)?)?;
        let sent = match fd {
            Some(fd) => self.stream.send_with_fd(&frame, fd),
            None => io::Write::write_all(&mut self.stream, &frame),
        };
        match sent {
            // The daemon refused and hung up; the reason may still be waiting.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                return self.read().and(Err(RunError::Unexpected));
            }
            other => other?,
        }
        let answer = self.read()?.ok_or(RunError::Unexpected)?;
        self.next = self.next.saturating_add(1);
        Ok(answer)
    }

    fn read(&mut self) -> Result<Option<Response>, RunError> {
        let Some(body) = ipc::read_frame(&mut self.stream)? else {
            return Ok(None);
        };
        let (id, answer) = ipc::decode::<Response>(&body)?;
        if let Response::Error { error } = answer {
            return Err(RunError::Refused(match error {
                PeerError::InvalidRequest => "invalid request",
                PeerError::NotFound => "not found",
                PeerError::Denied => "denied (the reason is in the daemon's log)",
            }));
        }
        if id == self.next {
            Ok(Some(answer))
        } else {
            Err(RunError::Unexpected)
        }
    }

    /// Calls `f` for every event until the sandbox ends.
    pub fn follow(
        mut self,
        sandbox_id: SandboxId,
        mut f: impl FnMut(Response),
    ) -> Result<(), RunError> {
        let id = self.next;
        self.request(
            &Request::Subscribe {
                sandbox_id,
                classes: vec![],
            },
            None,
        )?;
        self.next = id; // events carry the id of the subscription
        self.stream.stream().set_read_timeout(None)?;
        while let Some(event) = self.read()? {
            f(event);
        }
        Ok(())
    }
}

/// LCH-06, without the proxy variables, which exist only with isolation.
const ENV: [&str; 6] = ["PATH", "HOME", "USER", "LANG", "TERM", "TZ"];

fn environment(
    pass: &[String],
    all: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    all.filter(|(name, _)| {
        name.to_str()
            .is_some_and(|n| ENV.contains(&n) || pass.iter().any(|p| p == n))
    })
}

/// LCH-02, steps 1 to 3: runs `command` in a cgroup that the daemon observes.
/// Returns its exit status. Nothing the command does is prevented.
pub fn run_observed(grant: &str, command: &[OsString]) -> Result<u8, RunError> {
    // LCH-01
    if sys::euid() == 0 {
        return Err(RunError::Root);
    }
    let (program, args) = command.split_first().ok_or(RunError::Unexpected)?;
    // The daemon parses it again; this is for a useful error message.
    let parsed = TaskGrant::parse(grant.as_bytes())?;
    // Inherited by the stub. The daemon insists on it.
    sys::no_new_privs().map_err(io::Error::from)?;

    let mut stub = stub::fork_stub(|cgroup| {
        // LCH-02 step 3: trust the kernel, not the launcher's word.
        let own = std::fs::read("/proc/self/cgroup").unwrap_or_default();
        if own.strip_prefix(b"0::").and_then(|c| c.strip_suffix(b"\n")) != Some(cgroup) {
            eprintln!("thrianta-sandbox: not in the sandbox cgroup, not starting the agent");
            return 125;
        }
        if let Err(e) = sys::stub::close_fds_on_exec() {
            eprintln!("thrianta-sandbox: {e}");
            return 125;
        }
        let e = Command::new(program)
            .args(args)
            .env_clear()
            .envs(environment(&parsed.env.pass, std::env::vars_os()))
            .exec();
        eprintln!("thrianta-sandbox: cannot start the agent: {e}");
        if e.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        }
    })
    .map_err(io::Error::from)?;

    // The stub is our child and not waited for, so its pid is still its own.
    let pidfd = PidFd::open(stub.pid()).map_err(io::Error::from)?;
    let mut daemon = Client::connect()?;
    let request = Request::CreateSandbox {
        grant: grant.to_owned(),
    };
    let Response::Created { sandbox_id, cgroup } = daemon.request(&request, Some(pidfd.as_fd()))?
    else {
        return Err(RunError::Unexpected);
    };
    eprintln!("thrianta-sandbox: sandbox {sandbox_id}: observed only, nothing is blocked");
    sys::stub::ignore_terminal_signals();
    stub.release(&cgroup)?;
    drop(daemon);
    Ok(stub.wait().map_err(io::Error::from)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lch06_only_named_variables_pass() {
        let all = [
            "PATH",
            "HOME",
            "SSH_AUTH_SOCK",
            "GITHUB_TOKEN",
            "MY_KEY",
            "LD_PRELOAD",
            "HOMEX",
        ];
        let vars = || all.iter().map(|n| (OsString::from(n), OsString::from("v")));
        let names = |pass: &[String]| -> Vec<String> {
            environment(pass, vars())
                .map(|(n, _)| n.into_string().unwrap())
                .collect()
        };
        assert_eq!(names(&[]), ["PATH", "HOME"]);
        assert_eq!(names(&["MY_KEY".into()]), ["PATH", "HOME", "MY_KEY"]);
    }

    #[test]
    fn lch02_a_stub_that_is_not_released_runs_nothing() {
        // Single-threaded only: refused here, where the test harness has threads.
        assert!(stub::fork_stub(|_| 0).is_err());
    }
}
