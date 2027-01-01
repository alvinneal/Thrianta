//! LCH-18: measures how much disk space a sandbox takes, and reports it to the
//! daemon, which pauses the sandbox when that is too much (DMN-18).
//!
//! A process of its own, started by the launcher, outside of the sandbox. Each
//! measurement is a child of it that joins the sandbox's user namespace: the
//! agent can lock directories, and only there this does not hold for its user.
//!
//! Only children touch the disk. While an agent keeps it busy, whoever asks it something
//! can stand still for many seconds, and cannot even be ended. This process must go on
//! then, to say that nobody can tell how much it is.

use crate::{Client, RunError, tree};
use rustix::{
    fs::{AtFlags, CWD, FileType, OFlags, StatxFlags, fstatvfs, statx},
    io::Errno,
    process::{Pid, Signal, WaitOptions, waitpid},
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
    refused::Refused,
};
use thrianta_sys::{self as sys, caps::Caps, fsmagic, ns, pidfd::PidFd, stub};

/// The role's name, for the launcher only.
pub const ROLE: &str = "__gauge";
/// Between two reports.
const TICK: Duration = Duration::from_millis(500);
/// Between two looks at whether the disk fills up.
const LOOK: Duration = Duration::from_millis(100);
/// Between two measurements, or 20 times as long as one took.
const PAUSE: Duration = Duration::from_secs(1);
const DUTY: u32 = 20;
/// A measurement that shows no progress for this long has failed.
const STUCK: Duration = Duration::from_secs(5);
/// For so long, the signs may say that the limit is passed without a measurement that says
/// how it is. An agent that writes a lot can slow down whoever reads the same disk, and must
/// not gain time with that.
const HELD_UP: Duration = Duration::from_secs(1);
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

/// PRX-07: a line for each connection that was refused and that nobody was told about.
pub fn refused(client: &mut Client, sandbox_id: SandboxId) -> Vec<String> {
    match client.request(&Request::TakeRefused { sandbox_id }, None) {
        Ok(Response::Refused { refused }) => refused.iter().map(Refused::line).collect(),
        _ => Vec::new(),
    }
}

/// The user's terminal may be passing keys on just now, and then a line feed
/// alone does not return to the left.
fn say(text: &str) {
    let text = text.replace('\n', "\r\n");
    eprint!("\r\nthrianta-sandbox: {text}\r\n");
}

#[derive(Clone, Copy)]
struct Measured {
    used: u64,
    /// When that was begun: the free space of the disk, and what the sandbox had written that was
    /// still in memory only. Not every file system counts that as used.
    free: u64,
    waiting: u64,
    /// Since it began. btrfs says only twice a minute how much is free.
    written: u64,
}

struct Reporter {
    dir: OwnedFd,
    id: SandboxId,
    stub: PidFd,
    cgroup: String,
    client: Option<Client>,
    /// How much room there is, again and again.
    look: Helper,
    room: Option<(Room, Room)>,
    walk: Option<Walk>,
    /// Was told to end, and has not yet.
    leaving: Option<(Pid, Instant)>,
    /// The last measurement. None if it failed.
    last: Option<Measured>,
    /// Since when the signs say that it takes too much.
    filling: Option<Instant>,
    /// The last measurement failed.
    failed: bool,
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
        let dir = io::stdin().as_fd().try_clone_to_owned()?;
        Ok(Self {
            look: Helper::start(|out| look(&dir, out))?,
            dir,
            id: id.parse().map_err(|_| RunError::Unexpected)?,
            // Not waited for by its parent, so the number is still its own.
            stub: PidFd::open(number(stub)?).map_err(io::Error::from)?,
            cgroup: cgroup.to_owned(),
            client: None,
            room: None,
            walk: None,
            leaving: None,
            last: None,
            filling: None,
            failed: false,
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
            for line in self.look.lines()? {
                let room = parse_room(&line).ok_or(RunError::Unexpected)?;
                self.room = Some(room);
                // xfs sets much aside for new files, and gives it back a moment later. A
                // measurement that began just then must not hide what is taken afterwards.
                let befores = [
                    self.last.as_mut(),
                    self.walk.as_mut().map(|w| &mut w.before),
                ];
                for before in befores.into_iter().flatten() {
                    before.free = before.free.max(room.0.free);
                }
            }
            if let Some((space, _)) = self.room {
                self.measure(space.free)?;
            }
            let due = self.reported.is_none_or(|r| r.elapsed() >= TICK);
            if self.blind() {
                if due || self.paused.is_none() {
                    self.report(None)?;
                    self.reported = Some(Instant::now());
                }
            } else if let (Some(used), Some((space, files))) = (self.used(), self.room)
                && let usage = (Usage { used, space, files })
                && (self.is_news(&usage) || due)
            {
                self.report(Some(&usage))?;
                if self.reported.replace(Instant::now()).is_none() {
                    // The agent may start.
                    io::stdout().write_all(b"1")?;
                    io::stdout().flush()?;
                }
            }
            let progress = self.walk.as_ref().map(|w| w.helper.out.as_fd());
            self.stub.wait_or(progress, LOOK).map_err(io::Error::from)?;
        }
        Ok(())
    }

    /// A reason to pause, and the daemon does not know yet. A disk can go from almost full to
    /// full between two reports.
    fn is_news(&self, usage: &Usage) -> bool {
        let problem = self.upper_mb.and_then(|mb| usage.problem(mb));
        self.paused.is_none() && problem.is_some()
    }

    /// More than allowed, and the daemon does not know yet.
    fn over(&self, used: u64) -> bool {
        self.paused.is_none() && self.too_much(used)
    }

    fn too_much(&self, used: u64) -> bool {
        let limit = self.upper_mb.map(|mb| u64::from(mb) << 20);
        limit.is_some_and(|l| used > l)
    }

    /// Whether nobody can tell how much it takes now. Not before the agent has started.
    fn blind(&self) -> bool {
        let now = Instant::now();
        let since = [
            Some(self.look.sign_of_life),
            self.walk.as_ref().map(|w| w.helper.sign_of_life),
            self.leaving.map(|(_, since)| since),
        ];
        let still = since.into_iter().flatten();
        let still = still.map(|s| now.saturating_duration_since(s)).max();
        let stuck = still.is_some_and(|s| s > STUCK);
        let late = self.filling.is_some_and(|f| f.elapsed() > HELD_UP);
        self.reported.is_some() && (self.failed || stuck || late)
    }

    /// Between measurements, a disk or a memory that fills up is the first sign. Of these,
    /// only the free space comes from the disk itself.
    fn fills(&self) -> bool {
        self.last.is_some_and(|last| {
            let free = self.room.map_or(last.free, |(space, _)| space.free);
            let more = last.free.saturating_sub(free);
            let more = more.max(written(&self.cgroup).saturating_sub(last.written));
            let more = more.saturating_add(waiting(&self.cgroup).saturating_sub(last.waiting));
            // A measurement that is above the limit says it all.
            !self.too_much(last.used) && self.too_much(last.used.saturating_add(more))
        })
    }

    /// The last measurement, or the one that is running if it is higher.
    fn used(&self) -> Option<u64> {
        let so_far = self.walk.as_ref().map_or(0, |w| w.so_far);
        match self.last {
            Some(last) => Some(last.used.max(so_far)),
            None => Some(so_far).filter(|n| self.over(*n)),
        }
    }

    fn measure(&mut self, free: u64) -> Result<(), RunError> {
        let now = Instant::now();
        self.filling = self.fills().then(|| self.filling.unwrap_or(now));
        if let Some((child, _)) = self.leaving {
            if waitpid(Some(child), WaitOptions::NOHANG)
                .map_err(io::Error::from)?
                .is_none()
            {
                return Ok(());
            }
            self.leaving = None;
        }
        let fills = matches!(self.paused, None | Some(Paused::Silent)) && self.filling.is_some();
        // It is paused, or will be in a moment, so do not wait any longer.
        let blind = self.blind();
        let Some(walk) = &mut self.walk else {
            if now >= self.next || fills && (blind || now >= self.earliest) {
                self.walk = Some(Walk::start(self, free)?);
            }
            return Ok(());
        };
        let result = match walk.progress() {
            Ok(None) => return Ok(()),
            Ok(Some(used)) => Ok(Measured {
                used,
                ..walk.before
            }),
            Err(e) => Err(e),
        };
        let took = walk.begun.elapsed();
        if let Some(walk) = self.walk.take() {
            self.leaving = Some((walk.helper.end(), now));
        }
        self.failed = result.is_err();
        if let Err(e) = &result
            && !std::mem::replace(&mut self.complained, true)
        {
            say(&format!("{CANNOT}: {e}"));
        }
        self.last = result.ok();
        // What is written quickly is missing in a measurement, and then the signs stay. That it
        // takes one after the other must not start the time again.
        self.filling = self.filling.filter(|_| self.fills());
        let after = |times, least| now.checked_add(took.saturating_mul(times).max(least));
        self.earliest = after(2, LOOK).unwrap_or(now);
        self.next = after(DUTY, PAUSE).unwrap_or(now);
        Ok(())
    }

    /// `None`: it is not known just now, and could be too much.
    fn report(&mut self, usage: Option<&Usage>) -> Result<(), RunError> {
        let request = Request::ReportUsage {
            sandbox_id: self.id,
            usage: usage.copied(),
        };
        let answer = match &mut self.client {
            Some(c) => c.request(&request, None),
            none => Client::connect().and_then(|c| none.insert(c).request(&request, None)),
        };
        match answer {
            Ok(Response::Disk { upper_mb, paused }) => {
                // PRX-07: if this fails, the log has them, and the next report says what is wrong.
                let client = self.client.as_mut();
                for line in client.map(|c| refused(c, self.id)).unwrap_or_default() {
                    say(&line);
                }
                // Without a measurement, the pause is over or has another reason in a moment.
                if let (Some(why), Some(usage)) = (paused.filter(|_| self.paused != paused), usage)
                {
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
                let problem = usage.map_or(Some(Paused::Silent), |u| u.problem(upper_mb));
                if let Some(why) = problem.filter(|_| self.paused.is_none()) {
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
            Paused::Flood | Paused::Alarm | Paused::Restarted => {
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

/// The first child's work, until nobody listens.
fn look(dir: &OwnedFd, mut out: File) -> u8 {
    loop {
        let line = match room(dir) {
            Ok((s, f)) => format!("{} {} {} {}\n", s.total, s.free, f.total, f.free),
            Err(e) => format!("!{e}\n"),
        };
        if out.write_all(line.as_bytes()).is_err() || line.starts_with('!') {
            return 1;
        }
        std::thread::sleep(LOOK);
    }
}

fn parse_room(line: &str) -> Option<(Room, Room)> {
    let mut numbers = line.split(' ').map(|n| n.parse().ok());
    let mut one = || {
        Some(Room {
            total: numbers.next()??,
            free: numbers.next()??,
        })
    };
    Some((one()?, one()?))
}

/// A child of this process that writes lines. A line that begins with `!` is an error.
struct Helper {
    child: Pid,
    out: File,
    text: Vec<u8>,
    sign_of_life: Instant,
}

impl Helper {
    fn start(work: impl FnOnce(File) -> u8) -> io::Result<Self> {
        let (read, write) = io::pipe()?;
        let child = ns::fork_child(|| {
            // The launcher takes the end of this output for the end of this process, and a
            // child can outlive it.
            match rustix::stdio::dup2_stdout(io::stderr()) {
                Ok(()) => work(File::from(OwnedFd::from(write))),
                Err(_) => 1,
            }
        })?;
        let out = File::from(OwnedFd::from(read));
        rustix::fs::fcntl_setfl(&out, OFlags::NONBLOCK)?;
        Ok(Self {
            child,
            out,
            text: Vec::new(),
            sign_of_life: Instant::now(),
        })
    }

    /// What it has written since the last time. An error if it has ended before that.
    fn lines(&mut self) -> io::Result<Vec<String>> {
        let mut piece = [0u8; 4096];
        match self.out.read(&mut piece) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                self.text.extend(piece.get(..n).unwrap_or_default());
                self.sign_of_life = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        let mut all = Vec::new();
        while let Some(end) = self.text.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.text.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line).trim_end().to_owned();
            if let Some(why) = line.strip_prefix('!') {
                return Err(io::Error::other(why.to_owned()));
            }
            all.push(line);
        }
        Ok(all)
    }

    /// Does not wait for it: that can take as long as the disk does.
    fn end(self) -> Pid {
        // Not waited for yet, so the number is still its own.
        let _ = rustix::process::kill_process(self.child, Signal::KILL);
        self.child
    }
}

/// One measurement.
struct Walk {
    helper: Helper,
    /// What is written from then on, it may miss.
    before: Measured,
    so_far: u64,
    begun: Instant,
}

impl Walk {
    fn start(r: &Reporter, free: u64) -> io::Result<Self> {
        let before = Measured {
            used: 0,
            free,
            waiting: waiting(&r.cgroup),
            written: written(&r.cgroup),
        };
        let helper = Helper::start(|out| {
            let mut sum = Sum::new(out);
            let (line, code) = match sum.everything(r) {
                Ok(()) => (format!("={}\n", sum.total), 0),
                Err(e) => (format!("!{e}\n"), 1),
            };
            let _ = sum.out.write_all(line.as_bytes());
            code
        })?;
        Ok(Self {
            helper,
            before,
            so_far: 0,
            begun: Instant::now(),
        })
    }

    /// The result, once it is there.
    fn progress(&mut self) -> io::Result<Option<u64>> {
        for line in self.helper.lines()? {
            let number = |s: &str| s.parse().map_err(io::Error::other);
            if let Some(total) = line.strip_prefix('=') {
                return number(total).map(Some);
            }
            self.so_far = number(&line)?;
        }
        if self.helper.sign_of_life.elapsed() > STUCK {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(None)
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

/// What the sandbox has written that is not on the disk yet. Only a sign, so without the
/// file it is nothing.
fn waiting(cgroup: &str) -> u64 {
    let stat = fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/memory.stat"));
    let stat = stat.unwrap_or_default();
    let of = |name: &str| {
        let line = stat.lines().find_map(|l| l.strip_prefix(name));
        line.and_then(|n| n.trim().parse().ok()).unwrap_or(0u64)
    };
    of("file_dirty ").saturating_add(of("file_writeback "))
}

/// To the disk that got the most: what goes to an encrypted one is counted again for the
/// disk below it. Also only a sign.
fn written(cgroup: &str) -> u64 {
    let stat = fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/io.stat"));
    let stat = stat.unwrap_or_default();
    let of = stat
        .split_whitespace()
        .filter_map(|w| w.strip_prefix("wbytes=")?.parse().ok());
    of.max().unwrap_or(0)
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
    fn lch18_the_room_as_a_line() {
        let room = |total, free| Room { total, free };
        assert_eq!(parse_room("4 3 2 1"), Some((room(4, 3), room(2, 1))));
        for bad in ["", "4 3 2", "4 3 2 x", "4  3 2 1", "-4 3 2 1"] {
            assert_eq!(parse_room(bad), None, "{bad}");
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
