//! The control socket (DMN-05 to DMN-08, spec section 8).

use crate::{
    Shared, asks,
    cgroup::in_slice,
    commit,
    create::{CreateError, Created, create},
    disk, intent,
    log::lock,
    place::{ByPid as _, Handle, Proc},
    proxy, rules,
    sandboxes::Sandbox,
};
use std::{
    collections::HashMap,
    io,
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex, atomic::Ordering, mpsc::RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    escape::escape_str,
    id::SandboxId,
    ipc::{self, IpcError, PeerError, Request, Response, SandboxInfo},
};
use thrianta_sys::{fdstream::FdStream, pidfd::PidFd};

/// IPC-04. Requests on one connection are handled one after another, so there
/// is never more than one in flight.
const IDLE: Duration = Duration::from_secs(30);
const SEND: Duration = Duration::from_secs(10);
/// Every running sandbox has one, for its reports (DMN-18).
const MAX_CONNECTIONS: usize = 384;
const MAX_PER_USER: usize = 96;

/// Open connections by uid (SEC-19).
#[derive(Default)]
struct Slots(Mutex<HashMap<u32, usize>>);

struct Slot {
    slots: Arc<Slots>,
    uid: u32,
}

impl Slots {
    fn take(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut m = lock(&self.0);
        if m.values().fold(0, |a: usize, b| a.saturating_add(*b)) >= MAX_CONNECTIONS {
            return None;
        }
        let n = m.entry(uid).or_default();
        if *n >= MAX_PER_USER {
            return None;
        }
        *n = n.saturating_add(1);
        Some(Slot {
            slots: self.clone(),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = lock(&self.slots.0);
        if let Some(n) = m.get_mut(&self.uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.uid);
            }
        }
    }
}

struct Peer {
    uid: u32,
    process: PidFd,
}

#[derive(Debug, thiserror::Error)]
enum PeerRefusal {
    #[error("the peer is gone")]
    Gone,
    #[error("the peer is inside a sandbox")]
    Sandboxed,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Peer {
    fn of(stream: &UnixStream) -> io::Result<Self> {
        Ok(Self {
            uid: thrianta_sys::peer_uid(stream)?,
            process: PidFd::of_peer(stream)?,
        })
    }

    /// DMN-07. Also proves that the pid was the peer's when it was used.
    fn check(&self) -> Result<u32, PeerRefusal> {
        let pid = Handle::pid(&self.process)?.ok_or(PeerRefusal::Gone)?;
        let cgroup = Proc.cgroup(pid);
        if !Handle::alive(&self.process)? {
            return Err(PeerRefusal::Gone);
        }
        if in_slice(&cgroup?) {
            Err(PeerRefusal::Sandboxed)
        } else {
            Ok(pid)
        }
    }
}

pub fn serve(listener: &UnixListener, shared: &Arc<Shared>) -> ! {
    let slots = Arc::new(Slots::default());
    loop {
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                // Out of descriptors, for example. Do not spin.
                eprintln!("thriantad: accept: {e}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Ok(uid) = thrianta_sys::peer_uid(&stream) else {
            continue;
        };
        let Some(slot) = slots.take(uid) else {
            eprintln!("thriantad: uid {uid} has too many connections");
            continue;
        };
        let shared = shared.clone();
        let spawned = thread::Builder::new()
            .name("connection".into())
            .spawn(move || {
                let slot = slot;
                if let Err(e) = connection(stream, &shared) {
                    eprintln!(
                        "thriantad: connection of uid {}: {}",
                        slot.uid,
                        escape_str(&e.to_string())
                    );
                }
            });
        if let Err(e) = spawned {
            eprintln!("thriantad: cannot start a thread: {e}");
        }
    }
}

fn connection(stream: UnixStream, shared: &Arc<Shared>) -> Result<(), Box<dyn std::error::Error>> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_write_timeout(Some(SEND))?;
    let peer = Peer::of(&stream)?;
    let mut stream = FdStream::new(stream);
    // Before reading anything from it.
    if let Err(e) = peer.check() {
        reply(
            &mut stream,
            0,
            &Response::Error {
                error: PeerError::Denied,
            },
        )?;
        return Err(e.into());
    }
    // DMN-17, DMN-19: only who created a sandbox may complete it.
    let mut created: Option<Created> = None;
    loop {
        let body = match ipc::read_frame(&mut stream) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(()),
            Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let fd = stream.take_fd();
        let (id, request) = match ipc::decode::<Request>(&body) {
            Ok(r) => r,
            Err(e) => {
                reply(
                    &mut stream,
                    0,
                    &Response::Error {
                        error: PeerError::InvalidRequest,
                    },
                )?;
                return Err(e.into());
            }
        };
        // Again for every request: the peer may have changed since.
        let pid = peer.check()?;
        if let Request::Subscribe {
            sandbox_id,
            classes,
        } = request
        {
            let events = shared
                .sandboxes
                .get(sandbox_id, peer.uid)
                .and_then(|_| shared.log.subscribe(sandbox_id, classes));
            let Some(events) = events else {
                reply(
                    &mut stream,
                    id,
                    &Response::Error {
                        error: PeerError::NotFound,
                    },
                )?;
                continue;
            };
            reply(&mut stream, id, &Response::Done {})?;
            loop {
                match events.recv_timeout(IDLE) {
                    Ok(event) => reply(
                        &mut stream,
                        id,
                        &Response::Event {
                            event: Box::new(event),
                        },
                    )?,
                    Err(RecvTimeoutError::Timeout) if peer.process.alive()? => {}
                    Err(_) => return Ok(()),
                }
            }
        }
        let answer = match request {
            Request::CreateSandbox {
                grant,
                isolated,
                task,
            } => match create(shared, pid, peer.uid, &grant, isolated, task.as_deref(), fd) {
                Ok(new) => {
                    let answer = Response::Created {
                        sandbox_id: new.sandbox.meta.sandbox_id,
                        cgroup: new.sandbox.cgroup.name.clone(),
                    };
                    created = Some(new);
                    answer
                }
                Err(e) => {
                    eprintln!(
                        "thriantad: sandbox for uid {}: {}",
                        peer.uid,
                        escape_str(&e.to_string())
                    );
                    let error = match e {
                        CreateError::Grant(_) | CreateError::NoPidfd => PeerError::InvalidRequest,
                        _ => PeerError::Denied,
                    };
                    Response::Error { error }
                }
            },
            Request::SetListener { sandbox_id } => {
                match (completes(&mut created, sandbox_id, |c| c.net.take()), fd) {
                    (Some((sandbox, net)), Some(fd)) => {
                        match proxy::start(shared, &sandbox, &net, fd) {
                            Ok(()) => Response::Done {},
                            Err(e) => {
                                eprintln!("thriantad: network of sandbox {sandbox_id}: {e}");
                                Response::Error {
                                    error: PeerError::Denied,
                                }
                            }
                        }
                    }
                    _ => Response::Error {
                        error: PeerError::InvalidRequest,
                    },
                }
            }
            Request::SetIntent { sandbox_id } => {
                match (completes(&mut created, sandbox_id, |c| c.intent.take()), fd) {
                    (Some((sandbox, ())), Some(fd)) => match intent::start(shared, &sandbox, fd) {
                        Ok(()) => Response::Done {},
                        Err(e) => {
                            eprintln!("thriantad: tool calls of sandbox {sandbox_id}: {e}");
                            Response::Error {
                                error: PeerError::Denied,
                            }
                        }
                    },
                    _ => Response::Error {
                        error: PeerError::InvalidRequest,
                    },
                }
            }
            Request::SetProgram { sandbox_id, jit } => {
                // Put back only if all is well. Without rules, nothing can start.
                match (completes(&mut created, sandbox_id, |c| c.rules.take()), fd) {
                    (Some((_, mut rules)), Some(fd)) => match rules.add_program(shared, &fd, jit) {
                        Ok(()) => {
                            if let Some(c) = &mut created {
                                c.rules = Some(rules);
                            }
                            Response::Done {}
                        }
                        Err(e) => {
                            eprintln!("thriantad: programs of sandbox {sandbox_id}: {e}");
                            Response::Error {
                                error: PeerError::Denied,
                            }
                        }
                    },
                    _ => Response::Error {
                        error: PeerError::InvalidRequest,
                    },
                }
            }
            Request::SetProject { sandbox_id } => {
                match (completes(&mut created, sandbox_id, |c| c.rules.take()), fd) {
                    (Some((sandbox, new)), Some(fd)) => {
                        match rules::enforce(shared, &sandbox, new, &fd) {
                            Ok(()) => Response::Done {},
                            Err(e) => {
                                eprintln!("thriantad: rules of sandbox {sandbox_id}: {e}");
                                Response::Error {
                                    error: PeerError::Denied,
                                }
                            }
                        }
                    }
                    _ => Response::Error {
                        error: PeerError::InvalidRequest,
                    },
                }
            }
            Request::TightenPolicy { sandbox_id, change } => {
                match shared.sandboxes.get(sandbox_id, peer.uid) {
                    Some(s) => {
                        let who = format!("uid {}, pid {pid}", peer.uid);
                        rules::tighten(shared, &s, &change, &who)
                    }
                    None => Response::Error {
                        error: PeerError::NotFound,
                    },
                }
            }
            // DMN-14: not from a sandbox (`check`), and only about the peer's own.
            Request::ResolveAsk {
                ask_id,
                approve,
                scope,
            } => {
                let of_peer = shared.sandboxes.visible_to(peer.uid);
                let who = format!("uid {}, pid {pid}", peer.uid);
                asks::resolve(shared, &of_peer, ask_id, approve, scope, (peer.uid, &who))
            }
            Request::CommitDone {
                sandbox_id,
                outcome,
                hash,
            } => {
                let who = format!("uid {}, pid {pid}", peer.uid);
                commit::done(shared, peer.uid, sandbox_id, outcome, hash, &who)
            }
            other => simple(shared, &peer, &other),
        };
        reply(&mut stream, id, &answer)?;
    }
}

/// The sandbox of this connection, and what `take` still finds there. A request
/// for another sandbox uses it up as well.
fn completes<T>(
    created: &mut Option<Created>,
    id: SandboxId,
    take: impl FnOnce(&mut Created) -> Option<T>,
) -> Option<(Arc<Sandbox>, T)> {
    let created = created.as_mut()?;
    let part = take(created)?;
    (created.sandbox.meta.sandbox_id == id).then(|| (created.sandbox.clone(), part))
}

fn reply(stream: &mut FdStream, id: u64, r: &Response) -> Result<(), IpcError> {
    ipc::write_frame(stream, &ipc::encode(id, r)?)
}

fn simple(shared: &Shared, peer: &Peer, request: &Request) -> Response {
    let error = |error| Response::Error { error };
    match request {
        Request::Health {} => Response::Healthy {
            version: env!("CARGO_PKG_VERSION").into(),
            warning: crate::renew::warning(std::path::Path::new(crate::STATE)),
        },
        Request::ListSandboxes {} => Response::Sandboxes {
            sandboxes: shared
                .sandboxes
                .visible_to(peer.uid)
                .iter()
                .map(|s| info(shared, s))
                .collect(),
        },
        Request::KillSandbox { sandbox_id } => {
            let Some(s) = shared.sandboxes.get(*sandbox_id, peer.uid) else {
                return error(PeerError::NotFound);
            };
            s.kill.store(true, Ordering::Release);
            // Answer when it is gone, not when it was asked to go.
            let start = Instant::now();
            while shared.sandboxes.get(*sandbox_id, 0).is_some() {
                if start.elapsed() > SEND {
                    return error(PeerError::Denied);
                }
                thread::sleep(Duration::from_millis(5));
            }
            Response::Done {}
        }
        Request::ReportUsage { sandbox_id, usage } => {
            match shared.sandboxes.get(*sandbox_id, peer.uid) {
                Some(s) => disk::report(shared, &s, *usage),
                None => error(PeerError::NotFound),
            }
        }
        Request::TakeRefused { sandbox_id } => Response::Refused {
            refused: shared.refusals.take(*sandbox_id, peer.uid),
        },
        Request::ExplainRefused { number } => match shared.refusals.explain(*number, peer.uid) {
            Some(e) => Response::Explained {
                explained: Box::new(e),
            },
            None => error(PeerError::NotFound),
        },
        Request::ResumeSandbox {
            sandbox_id,
            upper_mb,
        } => match shared.sandboxes.get(*sandbox_id, peer.uid) {
            Some(s) => disk::resume(shared, &s, *upper_mb),
            None => error(PeerError::NotFound),
        },
        Request::ReviewCommit {
            sandbox_id,
            changes,
        } => commit::review(shared, peer.uid, *sandbox_id, changes),
        Request::ListAsks {} => Response::Asks {
            asks: asks::list(&shared.sandboxes.visible_to(peer.uid)),
        },
        Request::CreateSandbox { .. }
        | Request::SetListener { .. }
        | Request::SetIntent { .. }
        | Request::SetProgram { .. }
        | Request::SetProject { .. }
        | Request::TightenPolicy { .. }
        | Request::ResolveAsk { .. }
        | Request::CommitDone { .. }
        | Request::Subscribe { .. } => error(PeerError::InvalidRequest),
    }
}

fn info(shared: &Shared, s: &crate::sandboxes::Sandbox) -> SandboxInfo {
    let counters = shared
        .observer
        .counters(s.cgroup.id)
        .ok()
        .flatten()
        .unwrap_or_default();
    SandboxInfo {
        sandbox_id: s.meta.sandbox_id,
        uid: s.meta.uid,
        agent: s.meta.agent.clone(),
        created: s.meta.created,
        events: counters.emitted,
        dropped: counters.dropped,
        paused: lock(&s.disk).pause.why(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec19_connections_are_limited_per_user_and_in_total() {
        let slots = Arc::new(Slots::default());
        let mut held: Vec<_> = (0..MAX_PER_USER).map(|_| slots.take(1).unwrap()).collect();
        assert!(slots.take(1).is_none());
        held.pop();
        held.push(slots.take(1).unwrap());
        for uid in 2..=4 {
            held.extend((0..MAX_PER_USER).map(|_| slots.take(uid).unwrap()));
        }
        assert!(slots.take(5).is_none());
        drop(held);
        assert!(slots.take(5).is_some());
    }
}
