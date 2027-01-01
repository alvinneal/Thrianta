//! The client of the daemon's control socket.

use crate::RunError;
use std::{
    io,
    os::{fd::BorrowedFd, unix::net::UnixStream},
    time::Duration,
};
use thrianta_common::{
    event::EventClass,
    id::SandboxId,
    ipc::{self, PeerError, Request, Response, Tighten},
};
use thrianta_sys::{self as sys, fdstream::FdStream};

pub const SOCKET: &str = "/run/thrianta/thriantad.sock";

pub struct Client {
    stream: FdStream,
    next: u64,
}

/// POL-09: a connection for a local model, or anything else that decides without a person.
/// It can make rules stricter, and there is nothing else that it could ask for.
pub struct Tightener(Client);

impl Tightener {
    pub fn connect() -> Result<Self, RunError> {
        Client::connect().map(Self)
    }

    /// The answer is the number of the rules that are in force now.
    pub fn tighten(&mut self, sandbox_id: SandboxId, change: Tighten) -> Result<u32, RunError> {
        let request = Request::TightenPolicy { sandbox_id, change };
        match self.0.request(&request, None)? {
            Response::Tightened { generation } => Ok(generation),
            _ => Err(RunError::Unexpected),
        }
    }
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

    /// From now on, this gets every event of these classes, or of all if there are
    /// none here.
    pub fn subscribe(
        &mut self,
        sandbox_id: SandboxId,
        classes: Vec<EventClass>,
    ) -> Result<(), RunError> {
        let id = self.next;
        self.request(
            &Request::Subscribe {
                sandbox_id,
                classes,
            },
            None,
        )?;
        self.next = id; // events carry the id of the subscription
        Ok(self.stream.stream().set_read_timeout(None)?)
    }

    /// Calls `f` for every event until the sandbox ends.
    pub fn follow(mut self, mut f: impl FnMut(Response)) -> Result<(), RunError> {
        while let Some(event) = self.read()? {
            f(event);
        }
        Ok(())
    }
}
