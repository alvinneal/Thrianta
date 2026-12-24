//! LCH-07, LCH-10: carries bytes between the user's descriptors 0 to 2 and the
//! sandbox's own terminal or pipes.
//!
//! The sandbox never gets a descriptor of the user's. Not even a harmless
//! looking one: through `/proc/self/fd/0`, a file that was opened for reading
//! can be opened again for writing.

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::OFlags,
    io::{Errno, read, write},
};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    rc::Rc,
};
use thrianta_common::terminal::Filter;
use thrianta_sys::{
    pidfd::PidFd,
    signals::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH, Signals},
    tty::{self, Raw},
};

/// A pipe that poll calls writable takes this much without blocking
/// (`PIPE_BUF`).
const PIECE: usize = 4096;

/// What the stub sent: the outer ends of what the sandbox has as 0 to 2.
#[derive(Debug, Default)]
pub struct Ends {
    pub terminal: Option<OwnedFd>,
    pub pipes: [Option<OwnedFd>; 3],
}

#[derive(Clone)]
enum End {
    Users(BorrowedFd<'static>),
    Sandbox(Rc<OwnedFd>),
}

impl AsFd for End {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Users(fd) => fd.as_fd(),
            Self::Sandbox(fd) => fd.as_fd(),
        }
    }
}

/// One direction. Dropping it closes the sandbox's end of a pipe.
struct Pump {
    from: End,
    to: End,
    /// Read and not yet written. Nothing more is read before this is gone.
    held: Vec<u8>,
    filter: Option<Filter>,
}

impl Pump {
    fn new(from: End, to: End) -> Self {
        Self {
            from,
            to,
            held: Vec::new(),
            filter: None,
        }
    }

    fn is_input(&self) -> bool {
        matches!(self.from, End::Users(_))
    }

    fn waits_for(&self) -> PollFd<'_> {
        if self.held.is_empty() {
            PollFd::new(&self.from, PollFlags::IN)
        } else {
            PollFd::new(&self.to, PollFlags::OUT)
        }
    }

    /// Does what it waited for. `false` when this direction has ended.
    fn step(&mut self) -> Result<bool, Errno> {
        if self.held.is_empty() {
            let mut piece = [0u8; PIECE];
            return match read(&self.from, &mut piece) {
                Err(Errno::INTR | Errno::AGAIN) => Ok(true),
                // A terminal that nobody has open any more answers EIO. And
                // what cannot be read, such as a directory, has no content.
                Ok(0) | Err(_) => Ok(false),
                Ok(n) => {
                    let piece = piece.get(..n).unwrap_or_default();
                    match &mut self.filter {
                        Some(f) => f.feed(piece, &mut self.held),
                        None => self.held.extend_from_slice(piece),
                    }
                    Ok(true)
                }
            };
        }
        let piece = self.held.get(..PIECE).unwrap_or(&self.held);
        match write(&self.to, piece) {
            Ok(n) => {
                self.held.drain(..n.min(self.held.len()));
                Ok(true)
            }
            Err(Errno::INTR | Errno::AGAIN) => Ok(true),
            // Nobody reads it any more. The other side will notice, too.
            Err(Errno::PIPE | Errno::IO) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Why the sandbox must end before the agent does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    Signal(i32),
    /// Nobody measures its disk space any more (LCH-18).
    Unmeasured,
}

/// Runs until `stub` has ended and all its output is written, or until there
/// is a reason to stop before that. `gauge` closes when that process ends.
pub fn relay(ends: Ends, stub: &PidFd, gauge: impl AsFd) -> io::Result<Option<Stopped>> {
    let signals = Signals::take(&[SIGWINCH, SIGTERM, SIGHUP, SIGINT, SIGQUIT])?;
    let users = tty::standard();
    let terminals = tty::which();
    let mut pumps = Vec::new();
    for (n, (pipe, user)) in ends.pipes.into_iter().zip(users).enumerate() {
        let Some(pipe) = pipe else { continue };
        rustix::fs::fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
        let (pipe, user) = (End::Sandbox(Rc::new(pipe)), End::Users(user));
        pumps.push(if n == 0 {
            Pump::new(user, pipe)
        } else {
            Pump::new(pipe, user)
        });
    }
    let [stdin, stdout, stderr] = users;
    let [keys, out, err] = terminals;
    let mut window = None;
    // Without a terminal to read from, Ctrl-C keeps its usual meaning.
    let mut raw = None;
    if let Some(control) = ends.terminal {
        rustix::fs::fcntl_setfl(&control, OFlags::NONBLOCK)?;
        let control = Rc::new(control);
        let screen = match (out, err) {
            (true, _) => stdout,
            (_, true) => stderr,
            _ => stdin,
        };
        // The window may have changed since the stub looked.
        let _ = tty::copy_size(screen, &control);
        window = Some((screen, Rc::clone(&control)));
        if keys {
            raw = Some(Raw::new(stdin)?);
            let control = End::Sandbox(Rc::clone(&control));
            pumps.push(Pump::new(End::Users(stdin), control));
        }
        pumps.push(Pump {
            filter: Some(Filter::default()),
            ..Pump::new(End::Sandbox(control), End::Users(screen))
        });
    }
    let result = run(&mut pumps, &signals, stub, gauge.as_fd(), || {
        if let Some((screen, control)) = &window {
            let _ = tty::copy_size(screen, control);
        }
    });
    // Whatever happened: the terminal is the user's again.
    if let Some((screen, _)) = window {
        for filter in pumps.iter_mut().filter_map(|p| p.filter.as_mut()) {
            let _ = write_all(screen, &filter.reset());
        }
    }
    drop(raw);
    result
}

fn run(
    pumps: &mut Vec<Pump>,
    signals: &Signals,
    stub: &PidFd,
    gauge: BorrowedFd<'_>,
    resized: impl Fn(),
) -> io::Result<Option<Stopped>> {
    const NOW: Timespec = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut ended = false;
    loop {
        // Once the sandbox is gone, only what it wrote is left to do.
        let wait = !ended || pumps.iter().any(|p| !p.held.is_empty());
        let mut fds = vec![PollFd::new(signals, PollFlags::IN)];
        fds.extend(pumps.iter().map(Pump::waits_for));
        if !ended {
            fds.push(PollFd::new(stub, PollFlags::IN));
            fds.push(PollFd::new(&gauge, PollFlags::IN));
        }
        let events = match poll(&mut fds, (!wait).then_some(&NOW)) {
            Ok(n) => n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        };
        if events == 0 {
            return Ok(None);
        }
        let mut ready = fds
            .iter()
            .skip(1)
            .map(|f| !f.revents().is_empty())
            .collect::<Vec<_>>()
            .into_iter();
        drop(fds);

        while let Some(signal) = signals.next()? {
            if signal != SIGWINCH {
                return Ok(Some(Stopped::Signal(signal)));
            }
            resized();
        }
        pumps.retain_mut(|p| {
            if !ready.next().unwrap_or(false) {
                return true;
            }
            p.step().unwrap_or_else(|e| {
                eprintln!("thrianta-sandbox: cannot pass on the agent's output: {e}\r");
                false
            })
        });
        if !ended && ready.next().unwrap_or(false) {
            ended = true;
            pumps.retain(|p| !p.is_input());
        }
        // It also ends when the stub does, which may show a moment later.
        if !ended && ready.next().unwrap_or(false) && stub.alive()? {
            return Ok(Some(Stopped::Unmeasured));
        }
    }
}

fn write_all(to: BorrowedFd<'_>, mut bytes: &[u8]) -> Result<(), Errno> {
    while !bytes.is_empty() {
        match write(to, bytes) {
            Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
