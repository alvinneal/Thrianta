//! The engine's side of the socket to `thrianta-judge` (IBAC-70, IBAC-73). The engine
//! itself has no network (IBAC-98).
//!
//! Whatever goes wrong here is no answer, and changes nothing (INV-5).

// A deadline needs a clock. Nothing here is part of a decision.
#![allow(clippy::disallowed_methods)]

use super::{Answer, Judge, JudgeError, JudgeId, JudgeInput, MAX_OUTPUT};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};
use thrianta_common::{
    bytes::RawBytes,
    ipc::{IpcError, read_frame, write_frame},
};

/// IBAC-70: what whoever asks has to know of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub deadline: Duration,
    /// IBAC-64
    pub diff: bool,
}

impl Default for Settings {
    /// A model of 4 GB on a laptop without a graphics card takes some seconds.
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(10),
            diff: true,
        }
    }
}

/// For the judge to say that it had no answer in time.
const GRACE: Duration = Duration::from_millis(100);

/// To the judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// Comes back with the answer.
    pub number: u64,
    pub deadline_ms: u32,
    pub input: JudgeInput,
}

/// From the judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub number: u64,
    pub id: JudgeId,
    pub result: Said,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Said {
    Answer(RawBytes),
    Failed(JudgeError),
}

/// Reading and writing until a point in time, for everything together.
#[derive(Debug)]
pub struct Until<'a, S> {
    stream: &'a S,
    end: Instant,
}

/// A stream that can stop waiting.
pub trait Patient {
    fn wait(&self, at_most: Duration) -> io::Result<()>;
}

impl Patient for UnixStream {
    fn wait(&self, at_most: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(at_most))?;
        self.set_write_timeout(Some(at_most))
    }
}

impl<'a, S: Patient> Until<'a, S> {
    pub fn new(stream: &'a S, end: Instant) -> Self {
        Self { stream, end }
    }

    fn wait(&self) -> io::Result<()> {
        let left = self.end.saturating_duration_since(Instant::now());
        // Less than this counts as "forever" for the kernel.
        if left < Duration::from_micros(1) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.wait(left)
    }
}

fn late(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::WouldBlock {
        io::ErrorKind::TimedOut.into()
    } else {
        e
    }
}

impl<S: Patient> Read for Until<'_, S>
where
    for<'s> &'s S: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.wait()?;
        let mut stream = self.stream;
        stream.read(buf).map_err(late)
    }
}

impl<S: Patient> Write for Until<'_, S>
where
    for<'s> &'s S: Write,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.wait()?;
        let mut stream = self.stream;
        stream.write(buf).map_err(late)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Waits only that long, also if many others want to connect.
pub fn connect(path: &Path, at_most: Duration) -> io::Result<UnixStream> {
    let flags = SocketFlags::CLOEXEC;
    let socket = net::socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_timeout(&socket, sockopt::Timeout::Send, Some(at_most))?;
    net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket.into())
}

/// A connection. One question at a time.
#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
    number: u64,
    broken: bool,
}

impl From<UnixStream> for Client {
    fn from(stream: UnixStream) -> Self {
        Self {
            stream,
            number: 0,
            broken: false,
        }
    }
}

impl Client {
    pub fn connect(path: &Path, at_most: Duration) -> io::Result<Self> {
        connect(path, at_most).map(Self::from)
    }

    fn exchange(&mut self, input: &JudgeInput, deadline: Duration) -> Result<Reply, IpcError> {
        self.number = self.number.saturating_add(1);
        let question = Question {
            number: self.number,
            deadline_ms: u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX),
            input: input.clone(),
        };
        let question = serde_json::to_vec(&question).map_err(|_| IpcError::Malformed)?;
        let end = Instant::now()
            .checked_add(deadline.saturating_add(GRACE))
            .ok_or(IpcError::Malformed)?;
        let mut stream = Until::new(&self.stream, end);
        write_frame(&mut stream, &question)?;
        loop {
            let reply = read_frame(&mut stream)?.ok_or(IpcError::Truncated)?;
            let reply: Reply = serde_json::from_slice(&reply).map_err(|_| IpcError::Malformed)?;
            // An answer to an earlier question, which came too late.
            if reply.number == self.number {
                return Ok(reply);
            }
            if reply.number > self.number {
                return Err(IpcError::Malformed);
            }
        }
    }
}

impl Judge for Client {
    fn judge(&mut self, input: &JudgeInput, deadline: Duration) -> Answer {
        let failed = |e| Answer {
            id: JudgeId::unknown(),
            raw: Err(e),
        };
        if self.broken {
            return failed(JudgeError::Unavailable);
        }
        match self.exchange(input, deadline) {
            Ok(Reply { id, result, .. }) => Answer {
                id,
                raw: match result {
                    Said::Answer(raw) if raw.0.len() <= MAX_OUTPUT => Ok(raw.0),
                    Said::Answer(_) => Err(JudgeError::TooLong),
                    Said::Failed(e) => Err(e),
                },
            },
            Err(e) => {
                // It may have stopped in the middle of a frame.
                self.broken = true;
                failed(match e {
                    IpcError::Io(e) if e.kind() == io::ErrorKind::TimedOut => JudgeError::Timeout,
                    IpcError::Io(_) | IpcError::Truncated => JudgeError::Unavailable,
                    IpcError::TooLarge => JudgeError::TooLong,
                    IpcError::Malformed | IpcError::Version => JudgeError::Malformed,
                })
            }
        }
    }
}
