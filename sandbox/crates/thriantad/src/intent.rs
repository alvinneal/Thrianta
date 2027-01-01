//! ADP-01: writes down what the agent's hook says about its tool calls.
//!
//! The socket is made in the sandbox, like the proxy's listener. The kernel lets
//! the agent connect only to sockets of its own sandbox (BPF-10), so this needs
//! no exception there. Nothing that is said here changes what the agent may do.

use crate::{
    Shared,
    log::{lock, now_ns},
    sandboxes::Sandbox,
    store,
};
use rustix::net::{Shutdown, shutdown};
use std::{
    io::{self, Read as _, Write as _},
    os::{
        fd::OwnedFd,
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, Severity, Source, Target,
    },
    intent::{Claim, MAX_LINE, Message, RECORDED},
};
use thrianta_sys::net::is_unix_listener;

/// One connection is served at a time, so none may take long.
const PATIENCE: Duration = Duration::from_millis(500);
/// Messages in a second. More have to wait.
const RATE: u32 = 100;

/// Takes the listener of a new sandbox.
pub fn start(shared: &Arc<Shared>, sandbox: &Arc<Sandbox>, listener: OwnedFd) -> io::Result<()> {
    if !is_unix_listener(&listener) {
        return Err(io::Error::other("the descriptor is not a listener"));
    }
    let id = sandbox.meta.sandbox_id;
    if let Err(e) = store::save(store::Kind::Intent, id, &listener) {
        eprintln!("thriantad: a restart of the daemon will end the tool calls of {id}: {e}");
    }
    follow(shared, sandbox, listener).inspect_err(|_| store::forget(store::Kind::Intent, id))
}

/// Reads messages in a thread, until the sandbox ends.
pub fn follow(shared: &Arc<Shared>, sandbox: &Arc<Sandbox>, listener: OwnedFd) -> io::Result<()> {
    let listener = Arc::new(UnixListener::from(listener));
    {
        let mut slot = lock(&sandbox.intent);
        // `end` takes the same lock after it was set.
        if slot.is_some() || sandbox.ending.load(Ordering::Acquire) {
            return Err(io::Error::other("the sandbox has ended"));
        }
        *slot = Some(listener.clone());
    }
    let (shared, sandbox) = (shared.clone(), sandbox.clone());
    thread::Builder::new()
        .name("intent".into())
        .spawn(move || serve(&shared, &sandbox, &listener))?;
    Ok(())
}

/// To be called when `ending` is set. Wakes the thread, whatever the launcher,
/// which can have a copy of the listener, did with it.
pub fn end(sandbox: &Sandbox) {
    if let Some(listener) = lock(&sandbox.intent).take() {
        let _ = shutdown(&*listener, Shutdown::Both);
        store::forget(store::Kind::Intent, sandbox.meta.sandbox_id);
    }
}

fn serve(shared: &Shared, sandbox: &Sandbox, listener: &UnixListener) {
    let mut rate = Rate::default();
    let mut unusable = 0u64;
    loop {
        let stream = listener.accept();
        if sandbox.ending.load(Ordering::Acquire) {
            return;
        }
        let Ok((stream, _)) = stream else {
            // Out of descriptors, for example. Do not spin.
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        let good = conversation(stream, |message| {
            rate.wait();
            let event = event(sandbox, message.claim());
            shared.log.record(event);
            shared.log.flush();
        });
        if good.is_err() {
            unusable = unusable.saturating_add(1);
            // 1, 2, 4, 8: a flood of them does not fill the log.
            if unusable.is_power_of_two() {
                let what = format!("{unusable} reports about tool calls could not be used so far");
                shared.log.daemon(
                    Some(sandbox.ids()),
                    EventClass::AuditGap,
                    Severity::Low,
                    &what,
                );
            }
        }
    }
}

/// It said something that is no message, or not all of it in time.
#[derive(Debug, PartialEq, Eq)]
struct Unusable;

fn conversation(mut stream: UnixStream, mut record: impl FnMut(Message)) -> Result<(), Unusable> {
    let begun = Instant::now();
    let _ = stream.set_write_timeout(Some(PATIENCE));
    let (mut line, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        let end = if line.is_empty() {
            Ok(())
        } else {
            Err(Unusable)
        };
        // For all of it, or one byte at a time could take forever.
        let left = PATIENCE.saturating_sub(begun.elapsed());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return end;
        }
        let n = match stream.read(&mut buf) {
            Ok(0) => return end,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return end,
        };
        for byte in buf.get(..n).unwrap_or_default() {
            if *byte != b'\n' {
                if line.len() >= MAX_LINE {
                    return Err(Unusable);
                }
                line.push(*byte);
                continue;
            }
            record(Message::parse(&line).ok_or(Unusable)?);
            line.clear();
            // Whoever does not listen does not get it.
            let _ = stream.write_all(RECORDED);
        }
    }
}

struct Rate {
    since: Instant,
    count: u32,
}

impl Default for Rate {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            count: 0,
        }
    }
}

impl Rate {
    /// Counts one, and waits if there were too many in this second.
    fn wait(&mut self) {
        const SECOND: Duration = Duration::from_secs(1);
        let gone = self.since.elapsed();
        if self.count >= RATE && gone < SECOND {
            thread::sleep(SECOND.saturating_sub(gone));
        }
        if self.count >= RATE || gone >= SECOND {
            *self = Self::default();
        }
        self.count = self.count.saturating_add(1);
    }
}

fn event(sandbox: &Sandbox, claim: Claim) -> Event {
    let (sandbox_id, task_id) = sandbox.ids();
    Event {
        v: EVENT_VERSION,
        seq: 0,
        ts_ns: now_ns(),
        ts_mono_ns: thrianta_sys::monotonic_ns(),
        sandbox_id,
        task_id,
        tool_call_id: claim.tool_call_id,
        attribution: Attribution::None,
        source: Source::AgentReported, // ADP-05
        class: claim.class,
        proc: None,
        target: Some(Target::Other {
            detail: claim.detail,
        }),
        decision: Decision::Observed,
        rule_id: None,
        severity: Severity::Info,
        flags: if claim.masked {
            Flags::MASKED_ARGV
        } else {
            Flags::default()
        },
        ibac: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTENT: &str = "{\"type\":\"intent\",\"text\":\"x\"}\n";

    /// What was recorded, how it ended and what came back.
    fn talk(client: impl FnOnce(&mut UnixStream)) -> (usize, Result<(), Unusable>, String) {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let mut n = 0;
        let (result, answer) = thread::scope(|s| {
            let server = s.spawn(|| conversation(theirs, |_| n += 1));
            client(&mut ours);
            let _ = ours.shutdown(std::net::Shutdown::Write);
            let mut answer = String::new();
            let _ = ours.read_to_string(&mut answer);
            (server.join().unwrap(), answer)
        });
        (n, result, answer)
    }

    #[test]
    fn adp01_lines_are_answered_once_recorded() {
        let two = talk(|c| c.write_all(INTENT.repeat(2).as_bytes()).unwrap());
        assert_eq!(two, (2, Ok(()), "ok\nok\n".into()));
        assert_eq!(talk(|_| ()), (0, Ok(()), String::new()));
        for bad in ["{}\n", "\n", &INTENT[..9]] {
            let (n, result, answer) = talk(|c| c.write_all(bad.as_bytes()).unwrap());
            assert_eq!(
                (n, result, answer.as_str()),
                (0, Err(Unusable), ""),
                "{bad}"
            );
        }
        let long = talk(|c| {
            let _ = c.write_all(&vec![b'x'; MAX_LINE + 9000]);
        });
        assert_eq!((long.0, long.1), (0, Err(Unusable)));
    }

    #[test]
    fn adp01_nobody_can_hold_the_line() {
        let begun = Instant::now();
        let slow = talk(|c| {
            for _ in 0..30 {
                let _ = c.write_all(b" ");
                thread::sleep(Duration::from_millis(50));
            }
        });
        assert_eq!((slow.0, slow.1), (0, Err(Unusable)));
        assert!(begun.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn adp01_e19_a_flood_has_to_wait() {
        let begun = Instant::now();
        let mut rate = Rate::default();
        for _ in 0..RATE {
            rate.wait();
        }
        assert!(begun.elapsed() < Duration::from_millis(900));
        rate.wait();
        assert!(begun.elapsed() >= Duration::from_secs(1));
    }
}
