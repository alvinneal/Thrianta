//! DMN-17: hands a sandbox's listener to a proxy of its own, and writes down
//! what that proxy reports (PRX-06).
//!
//! systemd starts the proxy when the daemon connects, so the daemon needs no
//! privilege to become another user.

use crate::{
    Shared, asks,
    log::{lock, now_ns},
    sandboxes::Sandbox,
    store,
};
use rustix::{
    io::Errno,
    net::{
        Shutdown, shutdown,
        sockopt::{Timeout, set_socket_timeout},
    },
};
use std::{
    io,
    os::fd::OwnedFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, Severity, Source, Target,
    },
    grant::{HostRule, Net, Unlisted},
    proxy::{Egress, FromProxy, MAX_REPORT, MAX_SETUP, SOCKET, Setup, ToProxy, decode},
    refused::{Explained, Refused},
};
use thrianta_sys::net::{
    connect_packets, receive_packet, sandbox_listener, send_packet, send_packet_now,
};

const START: Duration = Duration::from_secs(5);
/// How long the last reports may take when a sandbox ends.
const END: Duration = Duration::from_secs(3);

/// The daemon's end of the connection to a proxy.
pub struct Link {
    socket: OwnedFd,
    /// The proxy has closed its end, and everything it said is written down.
    done: AtomicBool,
}

impl Link {
    /// PRX-03. Never waits. A proxy that does not read its answers, or is gone, says no.
    pub fn answer(&self, id: u64, allowed: bool) {
        if let Ok(packet) = serde_json::to_vec(&ToProxy::Answer { id, allowed }) {
            let _ = send_packet_now(&self.socket, &packet);
        }
    }
}

/// Returns when the proxy serves the sandbox.
pub fn start(
    shared: &Arc<Shared>,
    sandbox: &Arc<Sandbox>,
    net: &Net,
    listener: OwnedFd,
) -> io::Result<()> {
    let setup = serde_json::to_vec(&Setup {
        sandbox_id: sandbox.meta.sandbox_id,
        allow_hosts: net.allow_hosts.clone(),
        allow_private: net.allow_private.clone(),
        ask_unlisted: net.unlisted == Unlisted::Ask,
        ask_s: sandbox.meta.ask_timeout_s,
    })?;
    if setup.len() > MAX_SETUP {
        return Err(Errno::MSGSIZE.into());
    }
    let socket = connect_packets(Path::new(SOCKET))
        .map_err(|e| io::Error::other(format!("cannot reach the proxy at {SOCKET}: {e}")))?;
    let listener = sandbox_listener(listener, &socket)
        .map_err(|_| io::Error::other("the listener is not one in the sandbox's network"))?;
    set_socket_timeout(&socket, Timeout::Send, Some(START))?;
    set_socket_timeout(&socket, Timeout::Recv, Some(START))?;
    send_packet(&socket, &setup, Some(std::os::fd::AsFd::as_fd(&listener)))?;
    // The network of the sandbox lasts for as long as someone has it.
    drop(listener);
    let mut buf = [0u8; MAX_REPORT];
    let (n, _) = receive_packet(&socket, &mut buf)?;
    if decode(buf.get(..n).unwrap_or_default()) != Some(FromProxy::Ready {}) {
        return Err(io::Error::other("the proxy did not start"));
    }
    let id = sandbox.meta.sandbox_id;
    if let Err(e) = store::save(store::Kind::Proxy, id, &socket) {
        eprintln!("thriantad: a restart of the daemon will end the network of {id}: {e}");
    }
    follow(shared, sandbox, socket).inspect_err(|_| store::forget(store::Kind::Proxy, id))
}

/// Reads the reports of a proxy in a thread, until the proxy ends.
pub fn follow(shared: &Arc<Shared>, sandbox: &Arc<Sandbox>, socket: OwnedFd) -> io::Result<()> {
    set_socket_timeout(&socket, Timeout::Recv, None)?;
    let link = Arc::new(Link {
        socket,
        done: false.into(),
    });
    {
        let mut slot = lock(&sandbox.proxy);
        // `end` looks at both under the same lock. Without this, a proxy that
        // starts while the sandbox is being killed would stay forever.
        if slot.is_some() || sandbox.ending.load(Ordering::Acquire) {
            return Err(io::Error::other("the sandbox has ended"));
        }
        *slot = Some(link.clone());
    }
    let (shared, sandbox) = (shared.clone(), sandbox.clone());
    thread::Builder::new().name("proxy".into()).spawn(move || {
        let why = reports(&shared, &sandbox, &link);
        // Whatever the reason was: without records there is no network.
        let _ = shutdown(&link.socket, Shutdown::Both);
        if !sandbox.ending.load(Ordering::Acquire) {
            let what = format!("the proxy ended, the sandbox has no network any more: {why}");
            shared.log.daemon(
                Some(sandbox.ids()),
                EventClass::AuditGap,
                Severity::Medium,
                &what,
            );
        }
        link.done.store(true, Ordering::Release);
    })?;
    Ok(())
}

fn reports(shared: &Arc<Shared>, sandbox: &Arc<Sandbox>, link: &Link) -> String {
    loop {
        let mut buf = [0u8; MAX_REPORT];
        let packet = match receive_packet(&link.socket, &mut buf) {
            Ok((0, _)) => return "it closed the connection".into(),
            Ok((n, None)) => buf.get(..n).unwrap_or_default(),
            Err(Errno::INTR) => continue,
            Ok(_) => return "it sent a descriptor".into(),
            Err(e) => return e.to_string(),
        };
        let mut report = match decode(packet) {
            Some(FromProxy::Egress(report)) => report,
            Some(FromProxy::Ask {
                id,
                target,
                address,
            }) => {
                asks::host(shared, sandbox, id, target, address);
                continue;
            }
            Some(FromProxy::Ready {}) | None => {
                return "it sent something else than a report".into();
            }
        };
        let (id, ended) = (report.id, report.ended.is_some());
        let to = report.target.clone().filter(|_| !ended);
        let meta = &sandbox.meta;
        let refusal = (!report.allowed && !ended).then(|| {
            let target = report.target.as_ref();
            let why = (shared.refusals).of(meta.sandbox_id, target, &report.rule);
            report.rule.clone_from(&why.rule);
            let target = target.map(HostRule::to_string);
            (target.unwrap_or_else(|| "a request".into()), why)
        });
        let number = shared.log.record(event(sandbox, report));
        let refused = refusal.map(|(target, why)| {
            let new = Explained {
                refused: Refused {
                    number,
                    target,
                    rule: why.rule,
                    reason: why.reason,
                },
                sandbox_id: meta.sandbox_id,
                ts_ns: now_ns(),
                asked: why.asked,
            };
            (shared.refusals).refused(meta.sandbox_id, meta.uid, new, Instant::now())
        });
        shared.log.flush();
        if let Some(to) = to {
            asks::connected(shared, sandbox, &to);
        }
        if ended {
            continue;
        }
        let Ok(answer) = serde_json::to_vec(&ToProxy::Recorded { id, refused }) else {
            return "no answer".into();
        };
        match send_packet(&link.socket, &answer, None) {
            Ok(()) => {}
            // The daemon has closed this side, and collects the rest.
            Err(Errno::PIPE) if sandbox.ending.load(Ordering::Acquire) => {}
            Err(e) => return e.to_string(),
        }
    }
}

fn event(sandbox: &Sandbox, r: Egress) -> Event {
    let (sandbox_id, task_id) = sandbox.ids();
    Event {
        v: EVENT_VERSION,
        seq: 0,
        ts_ns: now_ns(),
        ts_mono_ns: thrianta_sys::monotonic_ns(),
        sandbox_id,
        task_id,
        tool_call_id: None,
        attribution: Attribution::None,
        source: Source::Proxy,
        class: EventClass::NetEgress,
        proc: None,
        target: Some(Target::Net {
            port: r.target.as_ref().map_or(0, |t| t.port),
            host: r.target.map(|t| RawBytes(t.host.to_string().into_bytes())),
            ip: r.ip,
            ended: r.ended,
        }),
        decision: if r.allowed {
            Decision::Allow
        } else {
            Decision::Deny
        },
        rule_id: Some(r.rule).filter(|r| !r.is_empty()),
        severity: if r.allowed {
            Severity::Info
        } else {
            Severity::Low
        },
        flags: Flags::default(),
        ibac: None,
    }
}

/// Closes the network of a sandbox whose processes are gone. `false` while
/// its last reports are still arriving. Never waits.
pub fn end(sandbox: &Sandbox, since: Instant) -> bool {
    let (link, first) = {
        let slot = lock(&sandbox.proxy);
        (slot.clone(), !sandbox.ending.swap(true, Ordering::AcqRel))
    };
    let Some(link) = link else {
        return true;
    };
    let late = since.elapsed() >= END;
    if first {
        let _ = shutdown(&link.socket, Shutdown::Write);
    } else if late {
        let _ = shutdown(&link.socket, Shutdown::Both);
    }
    let done = link.done.load(Ordering::Acquire) || late;
    if done {
        store::forget(store::Kind::Proxy, sandbox.meta.sandbox_id);
    }
    done
}
