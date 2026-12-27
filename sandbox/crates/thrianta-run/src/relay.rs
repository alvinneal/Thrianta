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
    cell::RefCell,
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    rc::Rc,
    time::{Duration, Instant},
};
use thrianta_common::terminal::Filter;
use thrianta_sys::{
    mnt,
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
    /// For the user's terminal. Outlives this direction, as it knows what has
    /// to be put back.
    screen: Option<Rc<RefCell<Screen>>>,
}

/// LCH-10: what the sandbox does to the user's terminal.
struct Screen {
    terminal: BorrowedFd<'static>,
    filter: Filter,
    /// Whether it may ask something. Answers are typed into the terminal that
    /// shows the question, so this must be the one whose keys are read.
    may_ask: bool,
    /// When there was room for more questions, and when the last one passed.
    refilled: Option<Instant>,
    asked: Option<Instant>,
}

/// More than any program needs. Without a limit, answers could pile up in the
/// terminal faster than anyone reads them.
const QUESTIONS_PER_SECOND: u32 = 50;
/// By then every answer has come, also over a slow connection.
const ANSWERED: Duration = Duration::from_secs(10);

impl Pump {
    fn new(from: End, to: End) -> Self {
        Self {
            from,
            to,
            held: Vec::new(),
            screen: None,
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
                    match &self.screen {
                        Some(s) => s.borrow_mut().feed(piece, &mut self.held),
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

impl Screen {
    fn feed(&mut self, piece: &[u8], out: &mut Vec<u8>) {
        let now = Instant::now();
        if self.may_ask
            && self
                .refilled
                .is_none_or(|r| now.duration_since(r) >= Duration::from_secs(1))
        {
            self.filter.questions = QUESTIONS_PER_SECOND;
            self.refilled = Some(now);
        }
        let before = self.filter.questions;
        self.filter.feed(piece, out);
        if self.filter.questions != before {
            self.asked = Some(now);
        }
    }

    /// Whatever happened: the terminal is the user's again.
    fn put_back(&self, keys: BorrowedFd<'_>) {
        let _ = write_all(self.terminal, &self.filter.reset());
        if self.asked.is_some_and(|a| a.elapsed() < ANSWERED) {
            swallow_answers(self.terminal, keys);
        }
    }
}

/// Waits until the terminal has answered everything the sandbox asked, or the
/// rest would be typed into the user's shell. For that, this asks a question of
/// its own, which the sandbox cannot ask. Answers come in order. A terminal
/// that does not know it costs a second.
fn swallow_answers(screen: BorrowedFd<'_>, keys: BorrowedFd<'_>) {
    const WORKING: (&[u8], &[u8]) = (b"\x1b[5n", b"\x1b[0n");
    let begun = Instant::now();
    let mut seen = Vec::<u8>::new();
    if write_all(screen, WORKING.0).is_err() {
        return;
    }
    while let Some(left) = Duration::from_secs(1).checked_sub(begun.elapsed()) {
        let left = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(0),
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut piece = [0u8; PIECE];
        match poll(&mut [PollFd::new(&keys, PollFlags::IN)], Some(&left)) {
            Ok(1..) => {}
            Err(Errno::INTR) => continue,
            Ok(0) | Err(_) => return,
        }
        match read(keys, &mut piece) {
            Err(Errno::INTR) => {}
            Ok(0) | Err(_) => return,
            Ok(n) => seen.extend(piece.get(..n).unwrap_or_default()),
        }
        if seen.windows(WORKING.1.len()).any(|w| w == WORKING.1) {
            return;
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

/// Those that [`relay`] handles. Threads must be started after this, or one of them
/// gets a signal and ends the launcher.
pub fn signals() -> io::Result<Signals> {
    Ok(Signals::take(&[
        SIGWINCH, SIGTERM, SIGHUP, SIGINT, SIGQUIT,
    ])?)
}

/// Runs until `stub` has ended and all its output is written, or until there
/// is a reason to stop before that. `gauge` closes when that process ends.
pub fn relay(
    ends: Ends,
    stub: &PidFd,
    gauge: impl AsFd,
    signals: &Signals,
) -> io::Result<Option<Stopped>> {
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
        if keys {
            raw = Some(Raw::new(stdin)?);
            let control = End::Sandbox(Rc::clone(&control));
            pumps.push(Pump::new(End::Users(stdin), control));
        }
        let shown = Rc::new(RefCell::new(Screen {
            terminal: screen,
            filter: Filter::default(),
            may_ask: keys && mnt::identity(stdin)? == mnt::identity(screen)?,
            refilled: None,
            asked: None,
        }));
        window = Some((Rc::clone(&control), Rc::clone(&shown)));
        pumps.push(Pump {
            screen: Some(shown),
            ..Pump::new(End::Sandbox(control), End::Users(screen))
        });
    }
    let result = run(&mut pumps, signals, stub, gauge.as_fd(), || {
        if let Some((control, screen)) = &window {
            let _ = tty::copy_size(screen.borrow().terminal, control);
        }
    });
    if let Some((_, screen)) = window {
        screen.borrow().put_back(stdin);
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
