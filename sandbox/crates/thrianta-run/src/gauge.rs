//! LCH-18: measures how much disk space a sandbox takes, and reports it to the
//! daemon, which pauses the sandbox when that is too much (DMN-18).
//!
//! A process of its own, started by the launcher, outside of the sandbox. Each
//! measurement is a child of it that joins the sandbox's user namespace: the
//! agent can lock directories, and only there this does not hold for its user.

use crate::{Client, RunError, tree};
use rustix::{
    fs::{AtFlags, CWD, FileType, OFlags, StatxFlags, fstatvfs, statx},
    io::Errno,
    process::{Pid, Signal},
};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    process::{Child, ChildStdout, Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use thrianta_common::{
    id::SandboxId,
    ipc::{Paused, Request, Response, Room, Usage},
};
use thrianta_sys::{self as sys, caps::Caps, fsmagic, ns, pidfd::PidFd, stub};

/// The role's name, for the launcher only.
pub const ROLE: &str = "__gauge";
/// Between two reports.
const TICK: Duration = Duration::from_millis(500);
/// Between two measurements, or 20 times as long as one took.
const PAUSE: Duration = Duration::from_secs(1);
const DUTY: u32 = 20;
/// A measurement that shows no progress for this long has failed.
const STUCK: Duration = Duration::from_secs(5);
/// Nothing takes less, not even an empty file.
const SMALLEST: u64 = 4096;
/// Files with several names that are remembered. Those above count each time.
const MAX_LINKED: usize = 1 << 20;

/// The launcher's side. Ends the process on drop.
#[derive(Debug)]
pub struct Gauge {
    process: Child,
    /// Ends when the process does.
    pub alive: ChildStdout,
}

impl Gauge {
    /// Returns after the daemon has the first measurement.
    pub fn start(state: OwnedFd, id: SandboxId, stub: u32, cgroup: &str) -> Result<Self, RunError> {
        let mut process = Command::new("/proc/self/exe")
            .arg(ROLE)
            .args([std::process::id().to_string(), id.to_string()])
            .args([&stub.to_string(), cgroup])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(state))
            .stdout(Stdio::piped())
            .spawn()?;
        let alive = process.stdout.take().ok_or(RunError::Unexpected)?;
        let mut gauge = Self { process, alive };
        // If it fails, it has said why.
        gauge
            .alive
            .read_exact(&mut [0u8; 1])
            .map_err(|_| RunError::Unmeasured)?;
        Ok(gauge)
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The room on the file system of `dir`.
pub fn room(dir: impl AsFd) -> io::Result<(Room, Room)> {
    let s = fstatvfs(dir)?;
    let bytes = |blocks: u64| blocks.saturating_mul(s.f_frsize);
    let space = Room {
        total: bytes(s.f_blocks),
        free: bytes(s.f_bavail),
    };
    let files = Room {
        total: s.f_files,
        free: s.f_favail,
    };
    Ok((space, files))
}

/// The role: `PARENT SANDBOX STUB CGROUP`, and the state directory as
/// descriptor 0.
pub fn main(args: &[OsString]) -> ExitCode {
    let args: Option<Vec<_>> = args.iter().map(|a| a.to_str()).collect();
    match args.as_deref() {
        Some([parent, id, stub, cgroup]) => {
            let run = || Reporter::new(parent, id, stub, cgroup)?.run();
            match run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    say(&format!("{CANNOT}: {e}"));
                    ExitCode::FAILURE
                }
            }
        }
        _ => ExitCode::from(2),
    }
}

const CANNOT: &str = "cannot measure how much disk space the sandbox takes";

/// The user's terminal may be passing keys on just now, and then a line feed
/// alone does not return to the left.
fn say(text: &str) {
    let text = text.replace('\n', "\r\n");
    eprint!("\r\nthrianta-sandbox: {text}\r\n");
}

struct Reporter {
    dir: OwnedFd,
    id: SandboxId,
    stub: PidFd,
    cgroup: String,
    client: Option<Client>,
    walk: Option<Walk>,
    /// The last measurement: how much, and how much was free then. None if it
    /// failed.
    last: Option<(u64, u64)>,
    /// When to measure again, if the disk fills up and if not.
    earliest: Instant,
    next: Instant,
    reported: Option<Instant>,
    complained: bool,
    /// What the daemon answered.
    upper_mb: Option<u32>,
    paused: Option<Paused>,
}

impl Reporter {
    fn new(parent: &str, id: &str, stub: &str, cgroup: &str) -> Result<Self, RunError> {
        let number = |s: &str| s.parse::<u32>().map_err(|_| RunError::Unexpected);
        // Ctrl-C is for the launcher to decide about.
        stub::ignore_terminal_signals();
        ns::die_with_parent().map_err(io::Error::from)?;
        if std::os::unix::process::parent_id() != number(parent)? {
            return Err(RunError::Unexpected);
        }
        let now = Instant::now();
        Ok(Self {
            dir: io::stdin().as_fd().try_clone_to_owned()?,
            id: id.parse().map_err(|_| RunError::Unexpected)?,
            // Not waited for by its parent, so the number is still its own.
            stub: PidFd::open(number(stub)?).map_err(io::Error::from)?,
            cgroup: cgroup.to_owned(),
            client: None,
            walk: None,
            last: None,
            earliest: now,
            next: now,
            reported: None,
            complained: false,
            upper_mb: None,
            paused: None,
        })
    }

    fn run(&mut self) -> Result<(), RunError> {
        while self.stub.alive().map_err(io::Error::from)? {
            let (space, files) = room(&self.dir)?;
            self.measure(space.free)?;
            if let Some(used) = self.used()
                && (self.over(used) || self.reported.is_none_or(|r| r.elapsed() >= TICK))
            {
                self.report(&Usage { used, space, files })?;
                if self.reported.replace(Instant::now()).is_none() {
                    // The agent may start.
                    io::stdout().write_all(b"1")?;
                    io::stdout().flush()?;
                }
            }
            let progress = self.walk.as_ref().map(|w| w.out.as_fd());
            self.stub.wait_or(progress, TICK).map_err(io::Error::from)?;
        }
        Ok(())
    }

    /// More than allowed, and the daemon does not know yet.
    fn over(&self, used: u64) -> bool {
        let limit = self.upper_mb.map(|mb| u64::from(mb) << 20);
        self.paused.is_none() && limit.is_some_and(|l| used > l)
    }

    /// The last measurement, or the one that is running if it is higher.
    fn used(&self) -> Option<u64> {
        let so_far = self.walk.as_ref().map_or(0, |w| w.so_far);
        match self.last {
            Some((used, _)) => Some(used.max(so_far)),
            None => Some(so_far).filter(|n| self.over(*n)),
        }
    }

    fn measure(&mut self, free: u64) -> Result<(), RunError> {
        let now = Instant::now();
        let Some(walk) = &mut self.walk else {
            // Between measurements, a disk that fills up is the first sign.
            let fills = self.last.is_some_and(|(used, then)| {
                self.over(used.saturating_add(then.saturating_sub(free)))
            });
            if now >= self.next || fills && now >= self.earliest {
                self.walk = Some(Walk::start(self)?);
            }
            return Ok(());
        };
        let result = match walk.progress() {
            Ok(None) => return Ok(()),
            Ok(Some(used)) => Ok((used, free)),
            Err(e) => Err(e),
        };
        let took = walk.begun.elapsed();
        self.walk = None;
        if let Err(e) = &result
            && !std::mem::replace(&mut self.complained, true)
        {
            say(&format!("{CANNOT}: {e}"));
        }
        // Without one there is no report, and then the daemon pauses it.
        self.last = result.ok();
        let after = |times| now.checked_add(took.saturating_mul(times).max(PAUSE));
        self.earliest = after(2).unwrap_or(now);
        self.next = after(DUTY).unwrap_or(now);
        Ok(())
    }

    fn report(&mut self, usage: &Usage) -> Result<(), RunError> {
        let request = Request::ReportUsage {
            sandbox_id: self.id,
            usage: *usage,
        };
        let answer = match &mut self.client {
            Some(c) => c.request(&request, None),
            none => Client::connect().and_then(|c| none.insert(c).request(&request, None)),
        };
        match answer {
            Ok(Response::Disk { upper_mb, paused }) => {
                if let Some(why) = paused.filter(|_| self.paused != paused) {
                    self.explain(why, usage, upper_mb);
                }
                (self.upper_mb, self.paused) = (Some(upper_mb), paused);
                Ok(())
            }
            Ok(_) => Err(RunError::Unexpected),
            Err(e @ RunError::Refused(_)) => {
                // It is over for the daemon, and in a moment for the stub.
                self.stub.wait_or(None, STUCK).map_err(io::Error::from)?;
                match self.stub.alive() {
                    Ok(false) => Ok(()),
                    _ => Err(e),
                }
            }
            Err(e) => {
                self.client = None;
                let Some(upper_mb) = self.upper_mb else {
                    return Err(e);
                };
                // The daemon is restarting, and nobody can pause the sandbox.
                // One that takes too much ends (fail closed).
                if let Some(why) = usage.problem(upper_mb).filter(|_| self.paused.is_none()) {
                    say(&format!(
                        "ending the sandbox: {why}, and the daemon does not answer, which could pause it"
                    ));
                    self.stub.kill().map_err(io::Error::from)?;
                }
                Ok(())
            }
        }
    }

    fn explain(&self, why: Paused, usage: &Usage, upper_mb: u32) {
        let id = self.id;
        let (numbers, how) = match why {
            Paused::Limit => (
                format!(" ({} MB of {upper_mb})", usage.used >> 20),
                format!("resume {id} --upper-mb N   lets it go on, with a higher limit"),
            ),
            Paused::Space | Paused::Silent => (
                format!(" ({} MB)", usage.space.free >> 20),
                format!("resume {id}   lets it go on, once there is room"),
            ),
            // DMN-14: this says where to answer, and nothing reads an answer here. What is
            // asked stands only there, too, or the agent could imitate it.
            Paused::Ask => (
                String::new(),
                "approve   shows the question, and takes your answer".into(),
            ),
            Paused::Flood | Paused::Restarted => {
                (String::new(), format!("resume {id}   lets it go on"))
            }
        };
        say(&format!(
            "the agent is PAUSED: {why}{numbers}. In another terminal,\n\
             \x20   thrianta-sandbox {how}\n\
             \x20   thrianta-sandbox kill {id}   ends it; what it changed is kept"
        ));
    }
}

/// One measurement, in a child of this process. Ends it on drop.
struct Walk {
    child: Pid,
    out: File,
    text: Vec<u8>,
    so_far: u64,
    begun: Instant,
    sign_of_life: Instant,
}

impl Walk {
    fn start(r: &Reporter) -> io::Result<Self> {
        let (read, write) = io::pipe()?;
        let child = ns::fork_child(|| {
            let mut sum = Sum::new(File::from(OwnedFd::from(write)));
            let (line, code) = match sum.everything(r) {
                Ok(()) => (format!("={}\n", sum.total), 0),
                Err(e) => (format!("!{e}\n"), 1),
            };
            let _ = sum.out.write_all(line.as_bytes());
            code
        })?;
        let out = File::from(OwnedFd::from(read));
        rustix::fs::fcntl_setfl(&out, OFlags::NONBLOCK)?;
        let now = Instant::now();
        Ok(Self {
            child,
            out,
            text: Vec::new(),
            so_far: 0,
            begun: now,
            sign_of_life: now,
        })
    }

    /// The result, once it is there.
    fn progress(&mut self) -> io::Result<Option<u64>> {
        let mut piece = [0u8; 4096];
        match self.out.read(&mut piece) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                self.text.extend(piece.get(..n).unwrap_or_default());
                self.sign_of_life = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if self.sign_of_life.elapsed() > STUCK {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        while let Some(end) = self.text.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.text.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end();
            if let Some(why) = line.strip_prefix('!') {
                return Err(io::Error::other(why.to_owned()));
            }
            let number = |s: &str| s.parse().map_err(io::Error::other);
            if let Some(total) = line.strip_prefix('=') {
                return number(total).map(Some);
            }
            self.so_far = number(line)?;
        }
        Ok(None)
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        // Not waited for yet, so the number is still its own.
        let _ = rustix::process::kill_process(self.child, Signal::KILL);
        let _ = ns::wait_for(self.child);
    }
}

/// In the child: adds up what the sandbox's files take.
struct Sum {
    total: u64,
    /// Seen before, under another name.
    linked: HashSet<(u64, u64)>,
    out: File,
    told: Instant,
}

impl Sum {
    fn new(out: File) -> Self {
        Self {
            total: 0,
            linked: HashSet::new(),
            out,
            told: Instant::now(),
        }
    }

    fn everything(&mut self, r: &Reporter) -> io::Result<()> {
        const READ_ANY_FILE: u64 = 1 << 2;
        const PTRACE: u64 = 1 << 19;
        ns::join_user_namespace(&r.stub)?;
        Caps(READ_ANY_FILE | PTRACE).restrict()?;
        // overlayfs prepares files in `work`.
        for part in ["upper", "work"] {
            let top = sys::open_dir_beneath(&r.dir, Path::new(part))?;
            tree::walk(
                &top,
                |e| {
                    let s = &e.stat;
                    let links = s.st_nlink;
                    let many = links > 1 && e.kind() != FileType::Directory;
                    let blocks = u64::try_from(s.st_blocks).unwrap_or(0);
                    self.add(many.then_some((s.st_dev, s.st_ino)), blocks)?;
                    Ok(true)
                },
                |_, e| match Errno::from_io_error(&e) {
                    // Removed or replaced since its directory was read.
                    Some(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(()),
                    _ => Err(e),
                },
            )?;
        }
        self.open_without_a_name(&r.cgroup)
    }

    fn add(&mut self, identity: Option<(u64, u64)>, blocks: u64) -> io::Result<()> {
        if let Some(i) = identity {
            if self.linked.contains(&i) {
                return Ok(());
            }
            if self.linked.len() < MAX_LINKED {
                self.linked.insert(i);
            }
        }
        // A block of `stat` has 512 bytes, whatever the file system uses.
        let bytes = blocks.saturating_mul(512).max(SMALLEST);
        self.total = self.total.saturating_add(bytes);
        self.sign_of_life()
    }

    fn sign_of_life(&mut self) -> io::Result<()> {
        if self.told.elapsed() >= Duration::from_millis(200) {
            self.told = Instant::now();
            writeln!(self.out, "{}", self.total)?;
        }
        Ok(())
    }

    /// Deleted files take space for as long as they are open. This finds the
    /// usual ones. There are ways to hide one, which only the free space of
    /// the disk shows.
    fn open_without_a_name(&mut self, cgroup: &str) -> io::Result<()> {
        for process in numbered("/proc") {
            let Ok(of) = fs::read_to_string(format!("{process}/cgroup")) else {
                continue;
            };
            if !of.lines().any(|l| is_in(l, cgroup)) {
                continue;
            }
            // Threads can have descriptors of their own.
            for thread in numbered(&format!("{process}/task")) {
                for fd in numbered(&format!("{thread}/fd")) {
                    self.sign_of_life()?;
                    // Asks no server, should it be on a network.
                    let flags = AtFlags::STATX_DONT_SYNC;
                    if let Ok(s) = statx(CWD, &fd, flags, StatxFlags::BASIC_STATS)
                        && s.stx_nlink == 0
                        && FileType::from_raw_mode(s.stx_mode.into()) == FileType::RegularFile
                        && sys::fs_magic(Path::new(&fd)).is_ok_and(|m| m == fsmagic::OVERLAY)
                    {
                        let dev = u64::from(s.stx_dev_major) << 32 | u64::from(s.stx_dev_minor);
                        self.add(Some((dev, s.stx_ino)), s.stx_blocks)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// The entries of a directory in /proc that are numbers. None if it is gone.
fn numbered(dir: &str) -> Vec<String> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        .map(|n| format!("{dir}/{n}"))
        .collect()
}

/// Whether a line of `/proc/PID/cgroup` names `cgroup` or one inside it.
fn is_in(line: &str, cgroup: &str) -> bool {
    line.strip_prefix("0::")
        .and_then(|l| l.strip_prefix(cgroup))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lch18_which_processes_count() {
        let own = "/thrianta.slice/sbx-1";
        for (line, want) in [
            ("0::/thrianta.slice/sbx-1", true),
            ("0::/thrianta.slice/sbx-1/tc-2", true),
            ("0::/thrianta.slice/sbx-12", false),
            ("0::/x/thrianta.slice/sbx-1", false),
            ("1:cpu:/thrianta.slice/sbx-1", false),
            ("0::/", false),
            ("", false),
        ] {
            assert_eq!(is_in(line, own), want, "{line}");
        }
    }

    #[test]
    fn lch18_every_file_counts_once_and_at_least_a_block() {
        let (_read, write) = io::pipe().unwrap();
        let mut s = Sum::new(File::from(OwnedFd::from(write)));
        s.add(None, 0).unwrap();
        s.add(None, 16).unwrap();
        assert_eq!(s.total, 4096 + 8192);
        s.add(Some((1, 1)), 8).unwrap();
        s.add(Some((1, 1)), 8).unwrap();
        s.add(Some((2, 1)), 8).unwrap();
        assert_eq!(s.total, 5 * 4096);
        s.add(None, u64::MAX).unwrap();
        s.add(None, 1).unwrap();
        assert_eq!(s.total, u64::MAX);
    }
}
