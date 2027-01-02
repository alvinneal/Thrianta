//! The unprivileged launcher (spec §5.4) and the client of the daemon.
//!
//! Three processes: the launcher, which stays outside; its stub, which the
//! daemon puts into the sandbox's cgroup and which then creates the
//! namespaces; and the stub's child, the first process of the sandbox, which
//! builds the view, gives up its privileges and becomes `init`.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod advice;
mod client;
mod commit;
pub mod gauge;
mod looked;
mod paths;
mod relay;
mod state;
mod view;

pub use client::{Client, SOCKET, Tightener};
pub use commit::{Facts, Interrupted, Refusal, Review, discard, finish_interrupted, lines, review};
pub use state::{Meta, Snapshot};
pub use thrianta_commit::{
    apply::{Applied, Failed},
    diff::{Change, What},
    set::{Choice, Item, Problem, Set, To},
};

use advice::Advice;
use gauge::Gauge;
use paths::Secrets;
use relay::{Ends, Stopped};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::FileType,
    io::Errno,
    process::Pid,
};
use state::State;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read as _},
    net::TcpListener,
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::{net::UnixStream, process::CommandExt as _},
    },
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};
use thrianta_commit::{diff, tree};
use thrianta_common::{
    escape::{escape, escape_str},
    grant::{
        AGENT_HOME, Exec, ExecMode, GrantError, HostPath, MAX_GRANT_BYTES, PROJECT, TaskGrant,
        TaskKind,
    },
    id::SandboxId,
    ipc::{IpcError, Paused, Request, Response, Usage},
};
use thrianta_sys::{
    self as sys, caps,
    fdstream::FdStream,
    mnt, net, ns,
    pidfd::PidFd,
    seccomp::Refusals,
    stub::{self, Channel, Stub},
    tty,
};
use view::{ID, PROGRAM, PTMX, View, ViewError};

/// Exit status when the sandbox failed, as opposed to the agent.
const FAILED: u8 = 125;

// What the stub sends. First the outer ends of descriptors 0 to 2:
const TERMINAL: u8 = b'T';
const PIPES: [u8; 3] = *b"012";
/// All of them were sent and are in use.
const READY: u8 = b'R';
/// The proxy's listener (LCH-15). The stub waits until a proxy has it.
const LISTENER: u8 = b'L';
/// The listener for tool calls (ADP-01). The stub waits until the daemon has it.
const INTENT: u8 = b'I';
/// A program that the grant lists (BPF-09), as it is in the sandbox.
const LISTED: u8 = b'X';
/// The same, and it is in `exec.jit`.
const JIT: u8 = b'J';
/// The project's file system in the sandbox (DMN-19). The stub waits until the
/// rules for it are in force.
const PROJECT_FILES: u8 = b'P';
/// A program was refused a user namespace (INI-05).
const NAMESPACE: u8 = b'N';

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("cannot reach the daemon at {SOCKET}: {0}")]
    Connect(io::Error),
    #[error("the program behind {SOCKET} is not running as root; not trusting it")]
    NotTheDaemon,
    #[error("the daemon answered: {0}")]
    Refused(&'static str),
    #[error("unexpected answer from the daemon")]
    Unexpected,
    #[error(
        "cannot connect the sandbox to its proxy: {0}. Is thrianta-proxy.socket running? See: systemctl status thrianta-proxy.socket"
    )]
    Network(Box<RunError>),
    #[error("the daemon does not take reports about tool calls: {0}")]
    Intent(Box<RunError>),
    #[error("cannot put the rules of the grant in force: {0}")]
    Rules(Box<RunError>),
    #[error("protocol: {0}")]
    Ipc(#[from] IpcError),
    #[error("grant: {0}")]
    Grant(#[from] GrantError),
    #[error("refusing to run as root: start agents as a normal user")]
    Root,
    #[error(
        "the grant {0} lies in the project, or is reached through it. An earlier agent could have written it. Keep grants elsewhere, for example in ~/.config/thrianta"
    )]
    GrantInProject(String),
    #[error("{0} would show {1} to the agent; choose a smaller directory")]
    Exposes(String, String),
    #[error(
        "{1} is mounted inside {0}. The kernel does not let a sandbox show a directory without the file systems in it. Unmount it, or choose another directory"
    )]
    Mounted(String, String),
    #[error("HOME must name your home directory")]
    Home,
    #[error(
        "{Space} with {0}, so no sandbox can start there. Remove something first; `thrianta-sandbox diff` lists what earlier sandboxes left",
        Space = Paused::Space
    )]
    Full(String),
    #[error("not starting the agent, as nobody would notice if it filled the disk")]
    Unmeasured,
    #[error("{0}")]
    View(#[from] ViewError),
    #[error("{0}: {1}")]
    File(String, io::Error),
    #[error(
        "the daemon does not have the rules of sandbox {0} any more, and without them nothing is applied. `thrianta-sandbox diff {0}` lists the changes. They are in {1}, if you want to copy some of them yourself"
    )]
    NoRules(SandboxId, String),
    #[error(
        "a commit of sandbox {0} to this project is not complete: {1}. So the project may have only a part of it, and no agent starts there. `thrianta-sandbox commit {0}` tries it again, and `thrianta-sandbox discard {0}` gives up the rest"
    )]
    Interrupted(SandboxId, String),
    #[error("none of the changes is in {0}")]
    NoChange(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// What to run, and how.
#[derive(Debug)]
pub struct Task<'a> {
    pub grant: String,
    /// Becomes `/workspace`.
    pub project: &'a Path,
    pub command: &'a [OsString],
    /// IR-11: `Declared` of `thrianta-engine`.
    pub declared: String,
}

/// How it ended.
#[derive(Debug)]
pub struct Outcome {
    pub code: u8,
    pub sandbox_id: SandboxId,
}

/// LCH-11: reads a grant, unless an agent could have written it.
pub fn read_grant(path: &Path, project: &Path) -> Result<String, RunError> {
    let failed = |e: io::Error| RunError::File(path.display().to_string(), e);
    let project = mnt::locate(project)
        .and_then(mnt::identity)
        .map_err(|e| RunError::File(project.display().to_string(), e.into()))?;
    let real = paths::avoiding(path, project)
        .map_err(failed)?
        .ok_or_else(|| RunError::GrantInProject(path.display().to_string()))?;
    // One more byte than allowed, so that a longer file is refused, not cut.
    let limit = u64::try_from(MAX_GRANT_BYTES)
        .unwrap_or(0)
        .saturating_add(1);
    let mut s = String::new();
    File::open(real)
        .and_then(|f| f.take(limit).read_to_string(&mut s))
        .map_err(failed)?;
    Ok(s)
}

/// The start of every run: checks that need nothing but the grant.
fn prepare(grant: &str) -> Result<TaskGrant, RunError> {
    // LCH-01
    if sys::euid() == 0 {
        return Err(RunError::Root);
    }
    // The daemon parses it again; this is for a useful error message.
    let parsed = TaskGrant::parse(grant.as_bytes())?;
    // Inherited by the stub. The daemon insists on it.
    sys::no_new_privs().map_err(io::Error::from)?;
    Ok(parsed)
}

/// LCH-02, step 2: asks the daemon to put the stub into a sandbox.
fn create(
    client: &mut Client,
    stub: &Stub,
    grant: &str,
    // `None`: the kernel only observes.
    declared: Option<&str>,
) -> Result<(SandboxId, String), RunError> {
    // The stub is our child and not waited for, so its pid is still its own.
    let pidfd = PidFd::open(stub.pid()).map_err(io::Error::from)?;
    let request = Request::CreateSandbox {
        grant: grant.to_owned(),
        isolated: declared.is_some(),
        task: declared.map(str::to_owned),
    };
    match client.request(&request, Some(pidfd.as_fd()))? {
        Response::Created { sandbox_id, cgroup } => Ok((sandbox_id, cgroup)),
        _ => Err(RunError::Unexpected),
    }
}

/// LCH-02, step 3: trust the kernel, not the launcher's word.
fn in_cgroup(name: &[u8]) -> io::Result<()> {
    let own = std::fs::read("/proc/self/cgroup")?;
    // The agent's processes are in a cgroup of their own within it (DMN-09).
    let inside = own.strip_prefix(b"0::").and_then(|c| c.strip_prefix(name));
    if inside == Some(b"/run\n") {
        Ok(())
    } else {
        Err(io::Error::other("not in the cgroup of the sandbox"))
    }
}

/// For a process that must not go on. Shown on the user's own terminal.
fn refuse(e: &dyn std::fmt::Display) -> u8 {
    eprintln!(
        "thrianta-sandbox: {}; not starting the agent",
        escape_str(&e.to_string())
    );
    FAILED
}

/// Runs a command in a sandbox and waits for it.
pub fn run(task: &Task<'_>) -> Result<Outcome, RunError> {
    let grant = prepare(&task.grant)?;
    let home = home()?;
    if grant.options.nested_userns {
        // LCH-16
        eprintln!(
            "thrianta-sandbox: WARNING: this grant sets nested_userns. The agent can reach much more\n\
             of the kernel, such as mounting and network configuration, where most escapes from\n\
             sandboxes were found. Remove it unless a tool does not work without it."
        );
    }
    if grant.fs.write.is_empty() && grant.fs.ask.is_empty() {
        let how = match grant.task.kind {
            Some(TaskKind::Review) => ", as this is a review.",
            _ => {
                ". To allow changes,\n\
                 use a grant with [fs] write = [\"/workspace/\"], or with single directories of it."
            }
        };
        eprintln!("thrianta-sandbox: the agent can read the project, but not change it{how}");
    }
    let base = state::base(&home)?;
    let project = check(&home, &base, task.project, &grant.fs.extra_ro_binds)?;
    // An agent would take half of a commit for the project (CMT-09).
    for half in finish_interrupted(Some(&project))? {
        if let Err(why) = half.result {
            return Err(RunError::Interrupted(half.id, why));
        }
    }
    if let Err(e) = state::tidy(&base) {
        eprintln!("thrianta-sandbox: cleaning up {}: {e}", base.display());
    }
    // LCH-18
    let (space, files) = gauge::room(sys::open_trusted_dir(&base).map_err(io::Error::from)?)?;
    let nothing = Usage {
        used: 0,
        space,
        files,
    };
    if nothing.problem(grant.limits.upper_mb).is_some() {
        return Err(RunError::Full(base.display().to_string()));
    }
    let from = open_project(&home, &base, &project)?;
    let mut state = State::prepare(&base, &task.grant, &project, &from).map_err(|e| {
        RunError::File(
            format!("cannot copy the project into {}", base.display()),
            e,
        )
    })?;
    if state.snapshot == Snapshot::Live
        && let Some(mount) = paths::mounted_inside(&project)?
    {
        return Err(RunError::Mounted(
            project.display().to_string(),
            mount.display().to_string(),
        ));
    }
    explain(&state);

    let plan = Plan {
        grant: &grant,
        home: &home,
        project: &project,
        base: &base,
        copied: state.snapshot != Snapshot::Live,
        command: task.command,
        environment: environment(&grant, &home, std::env::vars_os()),
    };
    let mut stub = stub::fork_stub(|message, channel| plan.stub(message, channel))?;
    let mut client = Client::connect()?;
    let (sandbox_id, cgroup) = create(&mut client, &stub, &task.grant, Some(&task.declared))?;
    state.name(sandbox_id)?;
    eprintln!("thrianta-sandbox: sandbox {sandbox_id}");
    let pidfd = PidFd::open(stub.pid()).map_err(io::Error::from)?;
    stub.release(&format!("{cgroup} {sandbox_id}"))?;

    let mut ends = Ends::default();
    let mut advice = None;
    let stopped = loop {
        match stub.receive()? {
            Some((LISTENER, Some(fd))) => {
                // LCH-15. If this fails, the stub never starts the agent.
                let request = Request::SetListener { sandbox_id };
                client
                    .request(&request, Some(fd.as_fd()))
                    .map_err(|e| RunError::Network(Box::new(e)))?;
                stub.go_on()?;
            }
            Some((INTENT, Some(fd))) => {
                let request = Request::SetIntent { sandbox_id };
                client
                    .request(&request, Some(fd.as_fd()))
                    .map_err(|e| RunError::Intent(Box::new(e)))?;
                stub.go_on()?;
            }
            Some((tag @ (LISTED | JIT), Some(fd))) => {
                let jit = tag == JIT;
                let request = Request::SetProgram { sandbox_id, jit };
                client
                    .request(&request, Some(fd.as_fd()))
                    .map_err(|e| RunError::Rules(Box::new(e)))?;
            }
            Some((PROJECT_FILES, Some(fd))) => {
                // If this fails, the stub never starts the agent, and the kernel
                // would not let it.
                let request = Request::SetProject { sandbox_id };
                client
                    .request(&request, Some(fd.as_fd()))
                    .map_err(|e| RunError::Rules(Box::new(e)))?;
                stub.go_on()?;
            }
            Some((TERMINAL, fd @ Some(_))) => ends.terminal = fd,
            Some((READY, None)) => {
                drop(client);
                let gauge = Gauge::start(state.open()?, sandbox_id, stub.pid(), &cgroup)?;
                let signals = relay::signals()?;
                if grant.exec.strict() {
                    advice = Some(Advice::watch(sandbox_id)?);
                }
                stub.go_on()?;
                break relay::relay(ends, &pidfd, &gauge.alive, &signals)?;
            }
            Some((n, fd @ Some(_))) => {
                let mut pipes = ends.pipes.iter_mut().zip(PIPES);
                let (pipe, _) = pipes
                    .find(|(_, tag)| *tag == n)
                    .ok_or(RunError::Unexpected)?;
                *pipe = fd;
            }
            // It failed, and has said why.
            None => break None,
            Some(_) => return Err(RunError::Unexpected),
        }
    };
    if let Some(stopped) = stopped {
        // The stub dies with this process, and the sandbox with the stub.
        // Wait for the daemon to see it before the directory is judged.
        let _ = pidfd.kill();
        stub.wait().map_err(io::Error::from)?;
        if let Some(advice) = advice {
            advice.tell();
        }
        finish(&mut state, sandbox_id);
        let code = match stopped {
            Stopped::Signal(n) => u8::try_from(n).unwrap_or(0).saturating_add(128),
            Stopped::Unmeasured => {
                eprintln!(
                    "thrianta-sandbox: ended the sandbox, as nobody would notice if it filled the disk"
                );
                FAILED
            }
        };
        return Ok(Outcome { code, sandbox_id });
    }
    if matches!(stub.receive()?, Some((NAMESPACE, _))) {
        eprintln!(
            "thrianta-sandbox: a program in the sandbox wanted a user namespace of its own, and was\n\
             refused. If the task needs it, set nested_userns = true under [options] in the grant.\n\
             That opens much more of the kernel to the agent; see docs/GUIDE.md first."
        );
    }
    let code = stub.wait().map_err(io::Error::from)?;
    if let Some(advice) = advice {
        advice.tell();
    }
    finish(&mut state, sandbox_id);
    Ok(Outcome { code, sandbox_id })
}

/// LCH-08: what the user has to know about the copy.
fn explain(state: &State) {
    if state.snapshot == Snapshot::Live {
        eprintln!(
            "thrianta-sandbox: this file system cannot make an instant copy, so the agent sees the\n\
             project itself, read-only. Do not change it while the agent works: the agent might\n\
             see half of a change."
        );
    }
    if let Some((path, why)) = &state.skipped.first {
        eprintln!(
            "thrianta-sandbox: {} files of the project are not shown to the agent. The first: {}: {}",
            state.skipped.count,
            escape(tree::bytes(path), 200),
            escape_str(why)
        );
    }
}

/// Keeps what the agent changed, or removes the directory if that is nothing. Before that,
/// what was refused since the gauge has looked: many programs end right after it (PRX-07).
fn finish(state: &mut State, id: SandboxId) {
    if let Ok(mut client) = Client::connect() {
        for line in gauge::refused(&mut client, id) {
            eprintln!("thrianta-sandbox: {line}");
        }
    }
    if state.changed() {
        state.keep();
        eprintln!(
            "thrianta-sandbox: the agent changed files, and the project is as it was. To see them:\n\
             \x20   thrianta-sandbox diff {id}\n\
             \x20   thrianta-sandbox commit {id}      shows them, and applies them if you say yes\n\
             \x20   thrianta-sandbox discard {id}     removes them"
        );
    } else {
        commit::unchanged(id);
    }
}

/// LCH-12: reports what the agent changed, and for a sensitive file why it is
/// one (CMT-06).
pub fn changes(
    id: SandboxId,
    mut report: impl FnMut(&Change, Option<&str>),
) -> Result<Meta, RunError> {
    let kept = state::Kept::open(&state::base(&home()?)?, id)
        .map_err(|e| RunError::File(id.to_string(), e))?;
    diff::changes(&kept.trees(), &|_| true, |c| {
        report(&c, c.sensitive(&kept.commit.extra_sensitive));
    })?;
    Ok(kept.meta)
}

/// All sandboxes of this user that left changes.
pub fn kept() -> Result<Vec<Meta>, RunError> {
    Ok(state::all_kept(&state::base(&home()?)?)?)
}

/// Repeated by the stub on what it really mounts. Here it is for an answer
/// before anything is created.
fn check(
    home: &Path,
    base: &Path,
    project: &Path,
    binds: &[HostPath],
) -> Result<PathBuf, RunError> {
    let secrets = Secrets::of(home, &[base])?;
    let look = |path: &Path| -> Result<PathBuf, RunError> {
        let name = || path.display().to_string();
        let fd = mnt::locate(path).map_err(|e| RunError::File(name(), e.into()))?;
        match secrets.exposed_by(&fd)? {
            Some(secret) => Err(RunError::Exposes(name(), secret.display().to_string())),
            None => Ok(paths::real_path(&fd)?),
        }
    };
    for bind in binds {
        let path = bind
            .resolve(home.to_str().ok_or(RunError::Home)?)
            .map_err(|e| {
                RunError::File(bind.inside().display().to_string(), io::Error::other(e))
            })?;
        let path = look(&path)?;
        // On /usr it is a bind mount, for which this does not matter.
        if !path.starts_with("/usr")
            && let Some(mount) = paths::mounted_inside(&path)?
        {
            return Err(RunError::Mounted(
                path.display().to_string(),
                mount.display().to_string(),
            ));
        }
    }
    let project = look(project)?;
    if project.is_dir() {
        Ok(project)
    } else {
        Err(RunError::File(
            project.display().to_string(),
            io::ErrorKind::NotADirectory.into(),
        ))
    }
}

/// What is copied never reaches the check of the stub, so this checks the
/// directory itself and not again its path.
fn open_project(home: &Path, base: &Path, project: &Path) -> Result<OwnedFd, RunError> {
    let name = || project.display().to_string();
    let fd = sys::open_trusted_dir(project).map_err(|e| RunError::File(name(), e.into()))?;
    match Secrets::of(home, &[base])?.exposed_by(&fd)? {
        Some(secret) => Err(RunError::Exposes(name(), secret.display().to_string())),
        None => Ok(fd),
    }
}

fn home() -> Result<PathBuf, RunError> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute() && h.is_dir() && h.to_str().is_some())
        .ok_or(RunError::Home)
}

/// Everything the stub needs, collected before it is forked.
struct Plan<'a> {
    grant: &'a TaskGrant,
    home: &'a Path,
    project: &'a Path,
    base: &'a Path,
    copied: bool,
    command: &'a [OsString],
    environment: Vec<(OsString, OsString)>,
}

impl Plan<'_> {
    /// LCH-02, step 5, in the stub.
    fn stub(&self, message: &[u8], mut channel: Channel) -> u8 {
        let mut start = || -> io::Result<_> {
            let text = std::str::from_utf8(message).map_err(io::Error::other)?;
            let (cgroup, id) = text.split_once(' ').ok_or(io::ErrorKind::InvalidData)?;
            in_cgroup(cgroup.as_bytes())?;
            let id: SandboxId = id.parse().map_err(io::Error::other)?;
            let (uid, gid) = (sys::euid(), sys::egid());
            ns::unshare_all()?;
            ns::map_ids(ID, uid, gid)?;
            if !self.grant.options.nested_userns {
                ns::no_more_user_namespaces()?;
            }
            ns::set_hostname("sandbox")?;
            // LCH-15. This copy is closed here, and the launcher closes its
            // own, so no process in the sandbox ever has one.
            net::loopback_up()?;
            channel.send(LISTENER, TcpListener::bind(net::PROXY_ADDRESS)?.as_fd())?;
            channel.wait()?;
            Ok(self.base.join(id.to_string()))
        };
        let state = match start() {
            Ok(s) => s,
            Err(e) => return refuse(&format_args!("cannot set up the sandbox: {e}")),
        };
        let mut start = || -> io::Result<u8> {
            let (ours, theirs) = UnixStream::pair()?;
            let first = ns::fork_child(|| match self.first(&state, &mut channel, &theirs) {
                Ok(never) => match never {},
                Err(e) => refuse(&e),
            })?;
            drop(theirs);
            caps::drop_all()?;
            refuse_namespaces(first, ours, &mut channel)?;
            Ok(ns::wait_for(first)?)
        };
        start().unwrap_or_else(|e| refuse(&e))
    }

    /// The first process of the sandbox. Returns only if something failed.
    fn first(
        &self,
        state: &Path,
        channel: &mut Channel,
        report: &UnixStream,
    ) -> Result<std::convert::Infallible, RunError> {
        let intent = View {
            home: self.home,
            project: self.project,
            state,
            copied: self.copied,
            binds: &self.grant.fs.extra_ro_binds,
            tmp_mb: self.grant.limits.tmp_mb,
        }
        .enter()?;
        // Closed here, as with LCH-15: no process in the sandbox ever has it.
        channel.send(INTENT, intent.as_fd())?;
        drop(intent);
        channel.wait()?;
        let project = mnt::locate(Path::new(PROJECT)).map_err(io::Error::from)?;
        if self.grant.exec.mode == ExecMode::Allowlist {
            programs(&self.grant.exec, &project, channel)?;
        }
        channel.send(PROJECT_FILES, project.as_fd())?;
        drop(project);
        channel.wait()?;
        standard(channel)?;
        // LCH-18: until its disk space is being measured.
        channel.wait()?;
        ns::no_core_dumps().map_err(io::Error::from)?;
        let mut init = Command::new(PROGRAM);
        init.arg("init");
        stub::close_fds_on_exec().map_err(io::Error::from)?; // LCH-07
        if self.grant.options.nested_userns {
            init.arg("--nested-userns");
        } else {
            let fd = stub::keep_on_exec(report.as_fd()).map_err(io::Error::from)?;
            init.arg("--report").arg(fd.to_string());
        }
        init.arg("--").args(self.command);
        init.env_clear().envs(self.environment.iter().cloned());
        caps::drop_all().map_err(io::Error::from)?;
        Err(RunError::File(PROGRAM.into(), init.exec()))
    }
}

/// BPF-09: hands over the programs that may be started, and `thrianta-init`, which
/// starts the first one. What is not there now can never be started.
fn programs(exec: &Exec, project: &OwnedFd, channel: &mut Channel) -> io::Result<()> {
    for path in &exec.allow {
        // A link in the project was not made by the user, perhaps, and could lead
        // to a program that the grant does not name.
        let found = match Path::new(path.as_str()).strip_prefix(PROJECT) {
            Ok(below) => mnt::locate_beneath(project, below),
            Err(_) => mnt::locate(Path::new(path.as_str())),
        };
        let why = match found.and_then(|file| Ok((view::kind(&file)?, file))) {
            Ok((FileType::RegularFile, file)) => {
                let tag = if exec.jit.contains(path) { JIT } else { LISTED };
                channel.send(tag, file.as_fd())?;
                continue;
            }
            Ok(_) => "not a regular file".to_owned(),
            Err(e) => e.to_string(),
        };
        eprintln!(
            "thrianta-sandbox: exec.allow: {}: {why}; the agent cannot start it",
            escape_str(path.as_str())
        );
    }
    let init = mnt::locate(Path::new(PROGRAM)).map_err(io::Error::from)?;
    channel.send(LISTED, init.as_fd())
}

/// LCH-07, LCH-10: descriptors 0 to 2 of the sandbox. A terminal of its own
/// where the user has one, and pipes for the rest. Their outer ends go to the
/// launcher.
fn standard(channel: &mut Channel) -> io::Result<()> {
    let users = tty::standard();
    let terminals = tty::which();
    let terminal = match users.into_iter().zip(terminals).find(|(_, yes)| *yes) {
        Some((like, _)) => {
            let (control, program) =
                tty::create(Path::new(PTMX), like, terminals.first() == Some(&true))?;
            channel.send(TERMINAL, control.as_fd())?;
            tty::use_as_own(&program)?;
            Some(program)
        }
        None => {
            // Nor may /dev/tty lead to the terminal the launcher runs in.
            ns::leave_terminal()?;
            None
        }
    };
    let mut new: Vec<Rc<OwnedFd>> = Vec::new();
    let mut identities = Vec::new();
    let terminal = terminal.map(Rc::new);
    for (n, (user, is_terminal)) in users.into_iter().zip(terminals).enumerate() {
        identities.push(mnt::identity(user)?);
        let same_as_output = n == 2 && identities.get(1) == identities.get(2);
        let end = match (&terminal, new.get(1)) {
            (Some(t), _) if is_terminal => Rc::clone(t),
            // `2>&1`: one pipe for both, or their order would be lost.
            (_, Some(output)) if same_as_output => Rc::clone(output),
            _ => {
                let (read, write) = io::pipe()?;
                let (read, write) = (OwnedFd::from(read), OwnedFd::from(write));
                let (inside, outside) = if n == 0 { (read, write) } else { (write, read) };
                let tag = PIPES.get(n).copied().ok_or(io::ErrorKind::InvalidInput)?;
                channel.send(tag, outside.as_fd())?;
                Rc::new(inside)
            }
        };
        new.push(end);
    }
    let [stdin, stdout, stderr] = new.as_slice() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    tty::replace_standard([stdin.as_fd(), stdout.as_fd(), stderr.as_fd()])?;
    // Last, so that an error is seen either way: up to here on the user's own
    // descriptors, and from here on through the launcher.
    channel.tell(READY)
}

/// INI-05, in the stub: refuses user namespaces for as long as `first` runs,
/// and tells the launcher about the first one.
fn refuse_namespaces(first: Pid, from_init: UnixStream, channel: &mut Channel) -> io::Result<()> {
    let first = PidFd::open(first.as_raw_nonzero().get().unsigned_abs())?;
    let mut from_init = FdStream::new(from_init);
    // Ends without a descriptor if init failed, or if nesting is allowed.
    let _ = from_init.read(&mut [0u8; 1]);
    let Some(refusals) = from_init.take_fd() else {
        return Ok(());
    };
    let refusals = Refusals::new(refusals)?;
    let mut told = false;
    loop {
        let mut fds = [
            PollFd::new(&first, PollFlags::IN),
            PollFd::new(&refusals, PollFlags::IN),
        ];
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let [ended, waiting] = fds.map(|f| f.revents());
        if !ended.is_empty() {
            return Ok(());
        }
        if waiting.contains(PollFlags::IN) {
            if refusals.refuse_one()? && !told {
                told = true;
                channel.tell(NAMESPACE)?;
            }
        } else if !waiting.is_empty() {
            // No filtered process is left. The end of `first` follows.
            return Ok(());
        }
    }
}

/// Where programs look for a proxy. There is no agreement about the case.
/// Servers that the agent starts itself are reached directly.
fn proxy_variables() -> impl Iterator<Item = (&'static str, OsString)> {
    let (ip, port) = net::PROXY_ADDRESS;
    let proxy = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
    let proxy = proxy.map(|n| (n, OsString::from(format!("http://{ip}:{port}"))));
    let direct = ["NO_PROXY", "no_proxy"].map(|n| (n, "localhost,127.0.0.1,::1".into()));
    proxy.into_iter().chain(direct)
}

/// npm 9, which Debian and Ubuntu have, runs as many install scripts at once as `/proc/stat`
/// lists CPUs. In the sandbox that is none (LCH-05), and npm fails. With this, it is one.
const ONE_SCRIPT: (&str, &str) = ("npm_config_foreground_scripts", "true");

/// Variables that pass without being named in the grant.
const PASS: [&str; 3] = ["LANG", "TERM", "TZ"];

/// LCH-06. What the grant names cannot replace what is set here.
fn environment(
    grant: &TaskGrant,
    home: &Path,
    all: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let all: Vec<_> = all.collect();
    let get = |name: &str| all.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    let host_path = get("PATH").cloned().unwrap_or_default();
    let set: Vec<(OsString, OsString)> = [
        ("HOME", AGENT_HOME.into()),
        ("USER", "agent".into()),
        ("LOGNAME", "agent".into()),
        (
            "PATH",
            search_path(&host_path, home, &grant.fs.extra_ro_binds),
        ),
    ]
    .into_iter()
    .chain(proxy_variables())
    .chain([(ONE_SCRIPT.0, ONE_SCRIPT.1.into())])
    .map(|(n, v): (&str, OsString)| (n.into(), v))
    .collect();
    let passed = all.iter().filter(|(name, _)| {
        name.to_str()
            .is_some_and(|n| PASS.contains(&n) || grant.env.pass.iter().any(|p| p == n))
            && !set.iter().any(|(n, _)| n == name)
    });
    let passed: Vec<_> = passed.cloned().collect();
    let mut all: Vec<_> = set.into_iter().chain(passed).collect();
    if grant.task.kind == Some(TaskKind::Review) {
        for (name, value) in SCRATCH {
            // The user's own wins.
            if !all.iter().any(|(n, _)| n == name) {
                all.push((name.into(), value.into()));
            }
        }
    }
    all
}

/// LCH-19: in a review, the project cannot be written, and tests have to run. What tools
/// would write there goes here instead. Of those that have a variable for it.
const SCRATCH: [(&str, &str); 9] = [
    ("CARGO_TARGET_DIR", "/tmp/build/cargo"),
    // Of `cargo test` with coverage.
    ("LLVM_PROFILE_FILE", "/tmp/build/coverage/%p-%m.profraw"),
    ("GOCACHE", "/tmp/build/go"),
    ("npm_config_cache", "/tmp/build/npm"),
    ("PYTHONPYCACHEPREFIX", "/tmp/build/python"),
    ("PYTEST_ADDOPTS", "-o cache_dir=/tmp/build/pytest"),
    // `coverage` makes no directory for it.
    ("COVERAGE_FILE", "/tmp/python.coverage"),
    ("MYPY_CACHE_DIR", "/tmp/build/mypy"),
    ("RUFF_CACHE_DIR", "/tmp/build/ruff"),
];

/// The user's `PATH` as far as it leads to something in the sandbox.
fn search_path(host: &OsStr, home: &Path, binds: &[HostPath]) -> OsString {
    let shown: Vec<PathBuf> = binds.iter().map(HostPath::inside).collect();
    let mut path: Vec<PathBuf> = Vec::new();
    let users = std::env::split_paths(host).map(|p| match p.strip_prefix(home) {
        Ok(rest) => Path::new(AGENT_HOME).join(rest),
        Err(_) => p,
    });
    let always = ["/usr/local/bin", "/usr/bin", "/bin"].map(PathBuf::from);
    let system = ["/usr", "/bin", "/sbin"];
    for p in users.chain(always) {
        let there =
            system.iter().any(|s| p.starts_with(s)) || shown.iter().any(|b| p.starts_with(b));
        if there && !path.contains(&p) {
            path.push(p);
        }
    }
    // Fails only for a name with a colon, which split_paths cannot produce.
    std::env::join_paths(path).unwrap_or_else(|_| "/usr/bin:/bin".into())
}

/// LCH-02, steps 1 to 3 only: runs `command` in a cgroup that the daemon
/// observes. Returns its exit status. Nothing the command does is prevented.
pub fn run_observed(grant: &str, command: &[OsString]) -> Result<u8, RunError> {
    let parsed = prepare(grant)?;
    let (program, args) = command.split_first().ok_or(RunError::Unexpected)?;
    let mut stub = stub::fork_stub(|cgroup, _| {
        if let Err(e) = in_cgroup(cgroup).and_then(|()| Ok(stub::close_fds_on_exec()?)) {
            return refuse(&e);
        }
        let own = ["PATH", "HOME", "USER", "LANG", "TERM", "TZ"];
        let pass = |name: &OsString| {
            let name = name.to_str();
            name.is_some_and(|n| own.contains(&n) || parsed.env.pass.iter().any(|p| p == n))
        };
        let e = Command::new(program)
            .args(args)
            .env_clear()
            .envs(std::env::vars_os().filter(|(name, _)| pass(name)))
            .exec();
        eprintln!("thrianta-sandbox: cannot start the agent: {e}");
        if e.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        }
    })?;
    let (sandbox_id, cgroup) = create(&mut Client::connect()?, &stub, grant, None)?;
    eprintln!("thrianta-sandbox: sandbox {sandbox_id}: observed only, nothing is blocked");
    stub::ignore_terminal_signals();
    stub.release(&cgroup)?;
    Ok(stub.wait().map_err(io::Error::from)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n";

    fn environment_of(extra: &str, path: &str) -> Vec<(String, String)> {
        let grant = TaskGrant::parse(format!("{GRANT}{extra}").as_bytes()).unwrap();
        let all = [
            ("PATH", path),
            ("HOME", "/home/alice"),
            ("USER", "alice"),
            ("TERM", "xterm"),
            ("SSH_AUTH_SOCK", "v"),
            ("GITHUB_TOKEN", "v"),
            ("MY_KEY", "v"),
            ("LD_PRELOAD", "v"),
            ("DBUS_SESSION_BUS_ADDRESS", "v"),
            ("XDG_RUNTIME_DIR", "v"),
            ("TERMX", "v"),
            ("GOCACHE", "v"),
            ("https_proxy", "http://other:1"),
        ];
        environment(
            &grant,
            Path::new("/home/alice"),
            all.iter().map(|(n, v)| (n.into(), v.into())),
        )
        .into_iter()
        .map(|(n, v)| (n.into_string().unwrap(), v.into_string().unwrap()))
        .collect()
    }

    #[test]
    fn e01_a_project_swapped_after_the_check_is_not_copied() {
        let top = std::env::temp_dir().join(format!("thr-swap-{}", std::process::id()));
        let (home, base) = (top.join("home"), top.join("state"));
        for d in [&home.join(".ssh/keys"), &home.join("work"), &base] {
            std::fs::create_dir_all(d).unwrap();
        }
        let project = check(&home, &base, &home.join("work"), &[]).unwrap();
        assert!(open_project(&home, &base, &project).is_ok());
        for secret in [".ssh", ".ssh/keys", "."] {
            let _ = std::fs::remove_dir(&project);
            let _ = std::fs::remove_file(&project);
            std::os::unix::fs::symlink(home.join(secret), &project).unwrap();
            let refused = open_project(&home, &base, &project);
            assert!(matches!(refused, Err(RunError::Exposes(..))), "{secret}");
        }
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn lch06_only_named_variables_pass() {
        let names = |extra: &str| -> Vec<String> {
            let e = environment_of(extra, "/usr/bin");
            e.into_iter().map(|(n, _)| n).collect()
        };
        let own: Vec<_> = ["HOME", "USER", "LOGNAME", "PATH"]
            .map(String::from)
            .into_iter()
            .chain(proxy_variables().map(|(n, _)| n.to_owned()))
            .chain([ONE_SCRIPT.0.to_owned(), "TERM".to_owned()])
            .collect();
        assert_eq!(names(""), own);
        let with = names("[env]\npass = [\"MY_KEY\", \"HOME\"]\n");
        assert_eq!(with, [own, vec!["MY_KEY".into()]].concat());
        let e = environment_of(
            "[env]\npass = [\"HOME\", \"PATH\", \"https_proxy\"]\n",
            "/usr/bin",
        );
        assert!(e.contains(&("https_proxy".into(), "http://127.0.0.1:3128".into())));
        assert!(e.contains(&("HOME".into(), AGENT_HOME.into())), "{e:?}");
        assert!(e.contains(&("USER".into(), "agent".into())));
    }

    #[test]
    fn lch19_a_review_builds_outside_of_the_project() {
        let get = |extra: &str, name: &str| {
            let e = environment_of(extra, "/usr/bin");
            let all: Vec<_> = e.into_iter().filter(|(n, _)| n == name).collect();
            assert!(all.len() < 2, "{all:?}");
            all.into_iter().next().map(|(_, v)| v)
        };
        // GRANT ends in the table [task].
        for (name, value) in SCRATCH {
            assert!(!value.contains(PROJECT), "{name}");
            let review = get("kind = \"review\"\n", name);
            assert_eq!(review.as_deref(), Some(value));
            assert_eq!(get("kind = \"change\"\n", name), None);
        }
        let own = "kind = \"review\"\n[env]\npass = [\"GOCACHE\"]\n";
        assert_eq!(get(own, "GOCACHE").as_deref(), Some("v"));
    }

    #[test]
    fn lch06_the_search_path_names_only_what_is_there() {
        let host = "/home/alice/.cargo/bin:/home/alice/bin:/usr/bin:/opt/x/bin:.:/sbin:/usrx:/usr/bin:/srv/t/bin";
        let path = |extra: &str| {
            let e = environment_of(extra, host);
            e.into_iter().find(|(n, _)| n == "PATH").unwrap().1
        };
        assert_eq!(path(""), "/usr/bin:/sbin:/usr/local/bin:/bin");
        assert_eq!(
            path("[fs]\nextra_ro_binds = [\"~/.cargo/bin\", \"/srv/t\"]\n"),
            "/home/agent/.cargo/bin:/usr/bin:/sbin:/srv/t/bin:/usr/local/bin:/bin"
        );
    }

    #[test]
    fn lch02_a_stub_that_is_not_released_runs_nothing() {
        // Single-threaded only: refused here, where the test harness has threads.
        assert!(stub::fork_stub(|_, _| 0).is_err());
    }
}
