//! The audit log and its live subscribers.

use std::sync::Arc;
use std::{
    path::{Path, PathBuf},
    process,
    sync::{
        Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thrianta_audit::{AuditError, Signer, Writer, verify_each};
use thrianta_common::{
    bytes::RawBytes,
    escape::escape_str,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, IbacRecord, Severity,
        Source, Target,
    },
    id::{SandboxId, TaskId},
    ipc::Response,
};
use thrianta_engine::Engine;

use crate::renew::{renew, warning};

/// A subscriber further behind than this is cut off (SEC-19).
const SUBSCRIBER_QUEUE: usize = 4096;
const MAX_SUBSCRIBERS: usize = 64;
/// How often the journal of the system gets a note of what is signed. Whoever
/// has the key can sign another log, but would have to change that too.
const NOTE: Duration = Duration::from_secs(60);

struct Subscriber {
    sandbox: SandboxId,
    /// Empty means all.
    classes: Vec<EventClass>,
    to: SyncSender<Event>,
}

pub struct Log(Mutex<Inner>, Arc<dyn Engine>, Mutex<()>);

/// A subscriber that does not take it is behind, and is cut off anyway.
fn tell_all(inner: &mut Inner, event: &Event) {
    let all = &mut inner.subscribers;
    all.retain(|s| s.to.try_send(event.clone()).is_ok());
}

struct Inner {
    dir: PathBuf,
    writer: Writer,
    subscribers: Vec<Subscriber>,
    noted: (Instant, u64),
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Without a record of what agents do, the daemon must not go on as if there
/// were one. Observation resumes from the kernel buffer after a restart.
fn fatal(e: &AuditError) -> ! {
    eprintln!("thriantad: cannot write the audit log, stopping: {e}");
    process::exit(1)
}

impl Log {
    /// `begun`: there was a log here before, as there was a key for it.
    pub fn open(
        dir: &Path,
        signer: Signer,
        engine: Arc<dyn Engine>,
        begun: bool,
    ) -> Result<Self, AuditError> {
        eprintln!(
            "thriantad: the audit log is signed with {}",
            signer.public()
        );
        let (mut writer, opened) = Writer::open(dir, signer, now().as_secs())?;
        // AUD-05: signed from the start, so that a log with nothing in it is always one that
        // somebody has emptied, and not one of a daemon that had nothing to record.
        if writer.last() == 0 && begun {
            let what = "there was none when the daemon started, although one was begun before";
            eprintln!("thriantad: THE AUDIT LOG IS GONE: {what}");
            writer = renew(dir, writer.signer(), what, None)?.0;
        } else if writer.last() == 0 {
            writer.checkpoint(now_ns(), thrianta_sys::monotonic_ns())?;
            writer.sync()?;
        }
        let log = Self(
            Mutex::new(Inner {
                dir: dir.into(),
                writer,
                subscribers: Vec::new(),
                noted: (Instant::now(), 0),
            }),
            engine,
            Mutex::default(),
        );
        if opened.torn_bytes > 0 {
            let what = format!(
                "an unfinished record of {} bytes was set aside",
                opened.torn_bytes
            );
            log.daemon(None, EventClass::AuditGap, Severity::Medium, &what);
        }
        Ok(log)
    }

    /// Writes the event and passes it on, to the engine too.
    pub fn record(&self, event: Event) {
        let mut inner = lock(&self.0);
        let event = inner
            .writer
            .append(event, now().as_secs())
            .unwrap_or_else(|e| fatal(&e));
        // IR-11: under the lock, so the engine sees everything in the order of the log.
        self.1.observe(&event);
        inner.subscribers.retain(|s| {
            s.sandbox != event.sandbox_id
                || !(s.classes.is_empty() || s.classes.contains(&event.class))
                || s.to.try_send(event.clone()).is_ok()
        });
    }

    /// An event the daemon itself reports. Without a sandbox, the ids are zero.
    pub fn daemon(
        &self,
        of: Option<(SandboxId, TaskId)>,
        class: EventClass,
        severity: Severity,
        detail: &str,
    ) {
        let of = of.unwrap_or((
            SandboxId::from_random_bytes([0; 16]),
            TaskId::from_random_bytes([0; 16]),
        ));
        self.own(of, class, severity, Decision::Observed, Some(detail), None);
    }

    /// A question of a sandbox, or its answer (DMN-13).
    pub fn decided(
        &self,
        of: (SandboxId, TaskId),
        class: EventClass,
        severity: Severity,
        decision: Decision,
        detail: &str,
    ) {
        self.own(of, class, severity, decision, Some(detail), None);
    }

    /// IBAC-80: what a decider has to say about its decision.
    pub fn ibac(&self, of: (SandboxId, TaskId), class: EventClass, record: IbacRecord) {
        let observed = Decision::Observed;
        self.own(of, class, Severity::Info, observed, None, Some(record));
    }

    /// IR-11: writes down what the engine has said. When this returns, everything that it had
    /// said before the call is in the log, in its order.
    pub fn engine(&self) {
        // Whoever takes something out writes it down before the next one looks.
        let _in_order = lock(&self.2);
        for said in self.1.said() {
            self.ibac(said.of, said.class, said.record);
        }
    }

    fn own(
        &self,
        of: (SandboxId, TaskId),
        class: EventClass,
        severity: Severity,
        decision: Decision,
        detail: Option<&str>,
        ibac: Option<IbacRecord>,
    ) {
        self.record(Event {
            decision,
            target: detail.map(target),
            ibac,
            ..own_event(of, class, severity, "")
        });
        self.sync();
    }

    /// The number of the last event.
    pub fn last(&self) -> u64 {
        lock(&self.0).writer.last()
    }

    /// AUD-07, about once a second. What was recorded between the change and this can be lost.
    pub fn check(&self) {
        let inner = &mut *lock(&self.0);
        let what = match inner.writer.changed() {
            Ok(None) => return,
            Ok(Some(what)) => what,
            Err(e) => fatal(&e.into()),
        };
        eprintln!(
            "thriantad: THE AUDIT LOG WAS TAMPERED WITH: {}",
            escape_str(&what)
        );
        // So that as much as possible is in what is set aside.
        let _ = inner.writer.sync();
        let last = inner.writer.head().clone();
        let (writer, event) = renew(&inner.dir, inner.writer.signer(), &what, Some(&last))
            .unwrap_or_else(|e| fatal(&e));
        inner.writer = writer;
        inner.noted = (Instant::now(), 0);
        self.1.observe(&event);
        tell_all(inner, &event);
    }

    /// To be called after each batch of [`Log::record`].
    pub fn flush(&self) {
        lock(&self.0).writer.flush().unwrap_or_else(|e| fatal(&e));
    }

    /// To be called about once a second, as it also signs (AUD-03).
    pub fn sync(&self) {
        let inner = &mut *lock(&self.0);
        let writer = &mut inner.writer;
        let signed = if writer.checkpoint_due() {
            writer.checkpoint(now_ns(), thrianta_sys::monotonic_ns())
        } else {
            Ok(())
        };
        signed
            .and_then(|()| writer.sync())
            .unwrap_or_else(|e| fatal(&e));
        let (at, last) = inner.noted;
        if let Some(head) = writer.signed()
            && head.seq != last
            && at.elapsed() >= NOTE
        {
            let (seq, hash) = (head.seq, &head.line_hash);
            eprintln!("thriantad: the audit log is signed up to record {seq}, {hash}");
            inner.noted = (Instant::now(), seq);
        }
    }

    /// AUD-05, for `VerifyLog`. The daemon knows how its log has to end, so here it shows
    /// if the end is missing. `None`: it could not be read, or somebody else is asking.
    pub fn verify(&self, seen: Option<u64>) -> Option<Response> {
        // It reads everything, so once at a time (SEC-19).
        static ONE: Mutex<()> = Mutex::new(());
        let _one = ONE.try_lock().ok()?;
        self.flush();
        let (dir, key, end) = lock(&self.0).writer.known();
        let (mut good, mut hash, mut seen_hash, mut ends) = (0, String::new(), None, false);
        let found = verify_each(&dir, &key, &mut |head| {
            good = head.seq;
            hash.clone_from(&head.line_hash);
            ends |= *head == end;
            if Some(head.seq) == seen {
                seen_hash = Some(head.line_hash.clone());
            }
        });
        let found = match found {
            Ok(_) if !ends => Err(AuditError::End(end.seq)),
            other => other,
        };
        let (signed, broken) = match found {
            // AUD-07: the new log is good, but it is not the one from before.
            Ok(v) => (v.signed.seq, warning(dir.parent().unwrap_or(&dir))),
            Err(AuditError::Io(e)) => {
                eprintln!("thriantad: the audit log cannot be checked: {e}");
                return None;
            }
            Err(e) => {
                eprintln!("thriantad: THE AUDIT LOG WAS CHANGED OR IS DAMAGED: {e}");
                (0, Some(e.to_string()))
            }
        };
        Some(Response::Log {
            good,
            hash,
            broken,
            key: key.to_string(),
            signed,
            seen: seen_hash,
        })
    }

    /// `None` when there are too many. The channel closes when the sandbox
    /// ends or the receiver falls behind.
    pub fn subscribe(
        &self,
        sandbox: SandboxId,
        classes: Vec<EventClass>,
    ) -> Option<Receiver<Event>> {
        let mut inner = lock(&self.0);
        if inner.subscribers.len() >= MAX_SUBSCRIBERS {
            return None;
        }
        let (to, from) = sync_channel(SUBSCRIBER_QUEUE);
        inner.subscribers.push(Subscriber {
            sandbox,
            classes,
            to,
        });
        Some(from)
    }

    pub fn end_subscriptions(&self, sandbox: SandboxId) {
        lock(&self.0).subscribers.retain(|s| s.sandbox != sandbox);
    }
}

fn target(detail: &str) -> Target {
    Target::Other {
        detail: RawBytes(detail.as_bytes().to_vec()),
    }
}

/// An event that the daemon itself reports.
pub fn own_event(
    (sandbox_id, task_id): (SandboxId, TaskId),
    class: EventClass,
    severity: Severity,
    detail: &str,
) -> Event {
    Event {
        v: EVENT_VERSION,
        seq: 0,
        ts_ns: now_ns(),
        ts_mono_ns: thrianta_sys::monotonic_ns(),
        sandbox_id,
        task_id,
        tool_call_id: None,
        attribution: Attribution::None,
        source: Source::Daemon,
        class,
        proc: None,
        target: Some(target(detail)),
        decision: Decision::Observed,
        rule_id: None,
        severity,
        flags: Flags::default(),
        ibac: None,
    }
}

pub fn now_ns() -> u64 {
    u64::try_from(now().as_nanos()).unwrap_or(u64::MAX)
}
