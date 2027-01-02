//! DMN-09: from a request to a process under observation.

use crate::{
    Shared,
    disk::{Disk, Pause},
    log::now,
    place::{self, Proc, Refusal},
    rules::Rules,
    sandboxes::{META, Meta, Sandbox},
};
use std::{
    io,
    os::fd::OwnedFd,
    sync::{Arc, Mutex, atomic::Ordering},
};
use thrianta_bpf::BpfError;
use thrianta_common::{
    event::{EventClass, Severity},
    grant::{GrantError, Net, TaskGrant},
    id::{SandboxId, TaskId},
};
use thrianta_policy::PolicyError;
use thrianta_sys::pidfd::PidFd;

/// Details are for the daemon's log only (IPC-05).
#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    #[error("grant: {0}")]
    Grant(#[from] GrantError),
    /// POL-05
    #[error("policy: {0}")]
    Policy(#[from] PolicyError),
    #[error("no usable pidfd came with the request")]
    NoPidfd,
    #[error("root may not create sandboxes")]
    Root,
    #[error("too many sandboxes")]
    TooMany,
    #[error("refused: {0}")]
    Refused(#[from] Refusal),
    #[error("kernel programs: {0}")]
    Bpf(#[from] BpfError),
    #[error("the descriptor is not the project's file system in the sandbox")]
    Project,
    #[error("the descriptor is not a program that the grant lists")]
    Program,
    #[error("engine: {0}")]
    Engine(#[from] thrianta_engine::Failed),
    #[error("no random numbers")]
    Random,
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
}

/// What the connection that created a sandbox still has to hand over. Each only
/// once, so that nobody can replace it later.
pub struct Created {
    pub sandbox: Arc<Sandbox>,
    /// For the listener of LCH-15.
    pub net: Option<Net>,
    /// For the listener of ADP-01. `None` without isolation, as it is made in the
    /// view of the sandbox.
    pub intent: Option<()>,
    /// For the project's file system. `None` if nothing is to be enforced.
    pub rules: Option<Rules>,
}

fn random() -> Result<[u8; 16], CreateError> {
    let mut b = [0; 16];
    getrandom::fill(&mut b).map_err(|_| CreateError::Random)?;
    Ok(b)
}

pub fn create(
    shared: &Shared,
    peer_pid: u32,
    peer_uid: u32,
    text: &str,
    isolated: bool,
    task: Option<&str>,
    pidfd: Option<OwnedFd>,
) -> Result<Created, CreateError> {
    if peer_uid == 0 {
        return Err(CreateError::Root);
    }
    let sandbox_id = SandboxId::from_random_bytes(random()?);
    let peer = (peer_pid, peer_uid);
    let created = create_as(shared, sandbox_id, peer, text, isolated, task, pidfd);
    // If a process is in it already, the monitor ends it.
    created.inspect_err(|_| shared.engine.end(sandbox_id))
}

fn create_as(
    shared: &Shared,
    sandbox_id: SandboxId,
    (peer_pid, peer_uid): (u32, u32),
    text: &str,
    isolated: bool,
    task: Option<&str>,
    pidfd: Option<OwnedFd>,
) -> Result<Created, CreateError> {
    let grant = TaskGrant::parse(text.as_bytes())?;
    let stub = PidFd::from_received(pidfd.ok_or(CreateError::NoPidfd)?)
        .map_err(|_| CreateError::NoPidfd)?;
    // Before anything is created. Repeated right before the move.
    let pid = place::check(&stub, &Proc, peer_pid, peer_uid)?;

    // POL-05
    let policy = shared.policy.compile(&grant)?;

    // IR-11, and before anything can happen in it.
    let rules = Rules::new(text, grant.clone(), policy);
    let task_id = TaskId::from_random_bytes(random()?);
    let context = isolated
        .then(|| rules.start(shared, (sandbox_id, task_id), peer_uid, task))
        .transpose()?;
    let (rules, context) = match context {
        Some((declared, context)) => (Some(rules.of_task(declared)), Some(context)),
        None => (None, None),
    };

    let cgroup = shared.slice.create(sandbox_id, &grant.limits)?;
    let undo_cgroup = |e: CreateError| {
        let _ = cgroup.remove();
        e
    };
    // The kernel must know the cgroup before a process can be in it.
    shared
        .observer
        .add(cgroup.id, isolated)
        .map_err(|e| undo_cgroup(e.into()))?;
    let undo_observe = |e: CreateError| {
        let _ = shared.observer.remove(cgroup.id);
        undo_cgroup(e)
    };
    let meta = Meta {
        v: META,
        sandbox_id,
        task_id,
        uid: peer_uid,
        agent: grant.task.agent.clone(),
        created: now().as_secs(),
        wall_clock_min: grant.limits.wall_clock_min,
        cgroup_id: cgroup.id,
        pid,
        start_time: place::start_time(pid).map_err(|e| undo_observe(e.into()))?,
        upper_mb: isolated.then_some(grant.limits.upper_mb),
        pause: Pause::default(),
        ask_timeout_s: grant.options.ask_timeout_s,
    };
    let disk = Disk::new(meta.upper_mb);
    let sandbox = Arc::new(Sandbox {
        meta,
        cgroup: cgroup.clone(),
        agent: Some(stub),
        placed: false.into(),
        kill: false.into(),
        ending: false.into(),
        unchanged: false.into(),
        proxy: Mutex::default(),
        intent: Mutex::default(),
        disk: Mutex::new(disk),
        rules: Mutex::default(),
        asks: Mutex::default(),
    });
    match shared.sandboxes.insert(sandbox.clone()) {
        Ok(true) => {}
        Ok(false) => return Err(undo_observe(CreateError::TooMany)),
        Err(e) => return Err(undo_observe(e.into())),
    }
    if let Some(context) = context {
        shared
            .log
            .ibac(sandbox.ids(), EventClass::IbacContext, context);
    }
    // SEC-12: the names of passed variables, never their values.
    let detail = format!(
        "uid {peer_uid}, agent {}, {}, environment passed: [{}]",
        grant.task.agent,
        if isolated {
            "grant enforced"
        } else {
            "kernel rules only observe"
        },
        grant.env.pass.join(" ")
    );
    shared.log.daemon(
        Some(sandbox.ids()),
        EventClass::SandboxCreated,
        Severity::Info,
        &detail,
    );

    let placed = place_agent(&sandbox, peer_pid, peer_uid);
    if placed.is_err() {
        // Whoever is in there now, it is not a sandbox we can vouch for. The
        // monitor kills and removes it.
        sandbox.kill.store(true, Ordering::Release);
    }
    sandbox.placed.store(true, Ordering::Release);
    placed?;
    Ok(Created {
        sandbox,
        net: Some(grant.net.clone()),
        intent: isolated.then_some(()),
        rules,
    })
}

fn place_agent(s: &Sandbox, peer_pid: u32, peer_uid: u32) -> Result<(), Refusal> {
    let stub = s.agent.as_ref().ok_or(Refusal::Gone)?;
    let pid = place::check(stub, &Proc, peer_pid, peer_uid)?;
    s.cgroup.add(pid)?;
    place::check_moved(stub, &Proc, pid, &s.cgroup.name_inside())
}
