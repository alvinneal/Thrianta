//! Terminals: the user's own, and the one a sandbox gets instead (LCH-10).

use crate::ns;
use rustix::{
    fs::{self, CWD, Mode, OFlags},
    io,
    pty::{OpenptFlags, ioctl_tiocgptpeer, unlockpt},
    stdio,
    termios::{
        OptionalActions, OutputModes, Termios, isatty, tcgetattr, tcgetwinsize, tcsetattr,
        tcsetwinsize,
    },
};
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
};

/// Descriptors 0, 1 and 2.
pub fn standard() -> [BorrowedFd<'static>; 3] {
    [stdio::stdin(), stdio::stdout(), stdio::stderr()]
}

/// Which of descriptors 0 to 2 are terminals.
pub fn which() -> [bool; 3] {
    standard().map(isatty)
}

/// A new terminal from the devpts at `ptmx`: the side that controls it, and
/// the side for programs. It starts with the size and settings of `like`. If
/// that one will not be [`Raw`], it converts line ends, and this one must not.
pub fn create(ptmx: &Path, like: impl AsFd, raw: bool) -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let control = fs::openat(CWD, ptmx, flags, Mode::empty())?;
    unlockpt(&control)?;
    let program = ioctl_tiocgptpeer(
        &control,
        OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
    )?;
    let mut settings = tcgetattr(&like)?;
    if !raw {
        settings.output_modes.remove(OutputModes::OPOST);
    }
    tcsetattr(&program, OptionalActions::Now, &settings)?;
    copy_size(&like, &control)?;
    Ok((control, program))
}

pub fn copy_size(from: impl AsFd, to: impl AsFd) -> io::Result<()> {
    tcsetwinsize(to, tcgetwinsize(from)?)
}

/// Starts a session on `terminal`.
pub fn use_as_own(terminal: impl AsFd) -> io::Result<()> {
    ns::leave_terminal()?;
    rustix::process::ioctl_tiocsctty(&terminal)
}

/// Replaces descriptors 0, 1 and 2.
pub fn replace_standard(new: [BorrowedFd<'_>; 3]) -> io::Result<()> {
    let [stdin, stdout, stderr] = new;
    stdio::dup2_stdin(stdin)?;
    stdio::dup2_stdout(stdout)?;
    stdio::dup2_stderr(stderr)
}

/// The user's terminal while it only passes keys on. Dropping it restores the
/// settings, and throws away what was typed and not read.
pub struct Raw<'a> {
    terminal: BorrowedFd<'a>,
    before: Termios,
}

impl<'a> Raw<'a> {
    pub fn new(terminal: BorrowedFd<'a>) -> io::Result<Self> {
        let before = tcgetattr(terminal)?;
        let mut raw = before.clone();
        raw.make_raw();
        tcsetattr(terminal, OptionalActions::Now, &raw)?;
        Ok(Self { terminal, before })
    }
}

impl Drop for Raw<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal, OptionalActions::Flush, &self.before);
    }
}
