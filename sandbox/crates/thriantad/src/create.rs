//! DMN-09: from a request to a process under observation, and DMN-19: to rules
//! that are in force.

use crate::{
    Shared,
    disk::Disk,
    log::now,
    place::{self, Proc, Refusal},
    sandboxes::{Meta, Sandbox},
};
use std::{
    collections::BTreeMap,
    io,
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex, atomic::Ordering},
};
use thrianta_bpf::BpfError;
use thrianta_common::{
    event::{EventClass, Severity},
    grant::{GrantError, Net, TaskGrant},
    id::{SandboxId, TaskId},
    rules::ProgramRules,
};
use thrianta_policy::{KernelRules, PolicyError};
use thrianta_sys::{fs_magic_of, fsmagic, pidfd::PidFd};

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

/// The rules of a grant, before they are in force.
pub struct Rules {
    kernel: KernelRules,
    /// The programs of `exec.allow`: device and inode number, and whether it is in
    /// `exec.jit`.
    programs: BTreeMap<(u32, u64), bool>,
}

impl Rules {
    /// BPF-19: one of the programs that the grant lists, or `thrianta-init`. The
    /// launcher looked them up, as only it sees the sandbox. It belongs to the
    /// user, who also wrote the grant.
    pub fn add_program(
        &mut self,
        shared: &Shared,
        file: impl AsFd,
        jit: bool,
    ) -> Result<(), CreateError> {
        let listed = self.kernel.programs.as_ref().ok_or(CreateError::Program)?;
        let stat = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        if kind != rustix::fs::FileType::RegularFile
            || self.programs.len() > listed.allow.len()
            || (jit && listed.jit.is_empty())
        {
            return Err(CreateError::Program);
        }
        // Two names can lead to one file.
        let known = self.programs.entry(shared.observer.identify(file)?);
        *known.or_default() |= jit;
        Ok(())
    }
}

/// DMN-19: puts the rules in force.
pub fn enforce(
    shared: &Shared,
    sandbox: &Sandbox,
    rules: Rules,
    project: impl AsFd,
) -> Result<(), CreateError> {
    let stat = rustix::fs::fstat(&project).map_err(io::Error::from)?;
    let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
    if kind != rustix::fs::FileType::Directory
        || fs_magic_of(project).map_err(io::Error::from)? != fsmagic::OVERLAY
    {
        return Err(CreateError::Project);
    }
    let device = kernel_device(stat.st_dev).ok_or(CreateError::Project)?;
    let programs = match rules.kernel.programs {
        None => ProgramRules::Any,
        Some(p) => ProgramRules::Only {
            files: rules.programs,
            writable: p.writable,
        },
    };
    shared
        .observer
        .enforce(sandbox.cgroup.id, device, &rules.kernel.files, &programs)
        .map_err(Into::into)
}

/// `st_dev` in the form that the kernel uses inside, with 20 bits for the minor
/// number. An overlay has no real device, and only the minor.
fn kernel_device(st_dev: u64) -> Option<u32> {
    let (major, minor) = (rustix::fs::major(st_dev), rustix::fs::minor(st_dev));
    (major == 0 && minor != 0 && minor < 1 << 20).then_some(minor)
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
    grant: &str,
    isolated: bool,
    pidfd: Option<OwnedFd>,
) -> Result<Created, CreateError> {
    if peer_uid == 0 {
        return Err(CreateError::Root);
    }
    let grant = TaskGrant::parse(grant.as_bytes())?;
    let stub = PidFd::from_received(pidfd.ok_or(CreateError::NoPidfd)?)
        .map_err(|_| CreateError::NoPidfd)?;
    // Before anything is created. Repeated right before the move.
    let pid = place::check(&stub, &Proc, peer_pid, peer_uid)?;

    // POL-05
    let policy = shared.policy.compile(&grant)?;

    let sandbox_id = SandboxId::from_random_bytes(random()?);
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
        v: 1,
        sandbox_id,
        task_id: TaskId::from_random_bytes(random().map_err(undo_observe)?),
        uid: peer_uid,
        agent: grant.task.agent.clone(),
        created: now().as_secs(),
        wall_clock_min: grant.limits.wall_clock_min,
        cgroup_id: cgroup.id,
        pid,
        start_time: place::start_time(pid).map_err(|e| undo_observe(e.into()))?,
        upper_mb: isolated.then_some(grant.limits.upper_mb),
        paused: None,
    };
    let disk = Disk::new(meta.upper_mb);
    let sandbox = Arc::new(Sandbox {
        meta,
        cgroup: cgroup.clone(),
        agent: Some(stub),
        placed: false.into(),
        kill: false.into(),
        ending: false.into(),
        proxy: Mutex::default(),
        intent: Mutex::default(),
        disk: Mutex::new(disk),
    });
    match shared.sandboxes.insert(sandbox.clone()) {
        Ok(true) => {}
        Ok(false) => return Err(undo_observe(CreateError::TooMany)),
        Err(e) => return Err(undo_observe(e.into())),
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
        net: Some(grant.net),
        intent: isolated.then_some(()),
        rules: isolated.then_some(Rules {
            kernel: policy.kernel,
            programs: BTreeMap::new(),
        }),
    })
}

fn place_agent(s: &Sandbox, peer_pid: u32, peer_uid: u32) -> Result<(), Refusal> {
    let stub = s.agent.as_ref().ok_or(Refusal::Gone)?;
    let pid = place::check(stub, &Proc, peer_pid, peer_uid)?;
    s.cgroup.add(pid)?;
    place::check_moved(stub, &Proc, pid, &s.cgroup.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmn19_device_numbers_as_the_kernel_has_them() {
        // Three hundred, as `stat` gives it: the lower 8 bits, and the rest above.
        assert_eq!(kernel_device(rustix::fs::makedev(0, 300)), Some(300));
        assert_eq!(kernel_device(rustix::fs::makedev(0, 77)), Some(77));
        for other in [(8, 1), (0, 0), (0, 1 << 20)] {
            assert_eq!(kernel_device(rustix::fs::makedev(other.0, other.1)), None);
        }
    }
}
