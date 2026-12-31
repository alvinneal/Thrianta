//! The audit log and its live subscribers.

use std::sync::Arc;
use std::{
    path::Path,
    process,
    sync::{
        Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thrianta_audit::{AuditError, Writer};
use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, IbacRecord, Severity,
        Source, Target,
    },
    id::{SandboxId, TaskId},
};
use thrianta_engine::Engine;

/// A subscriber further behind than this is cut off (SEC-19).
const SUBSCRIBER_QUEUE: usize = 4096;
const MAX_SUBSCRIBERS: usize = 64;

struct Subscriber {
    sandbox: SandboxId,
    /// Empty means all.
    classes: Vec<EventClass>,
    to: SyncSender<Event>,
}

pub struct Log(Mutex<Inner>, Arc<dyn Engine>, Mutex<()>);

struct Inner {
    writer: Writer,
    subscribers: Vec<Subscriber>,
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
    pub fn open(dir: &Path, engine: Arc<dyn Engine>) -> Result<Self, AuditError> {
        let (writer, opened) = Writer::open(dir, now().as_secs())?;
        let log = Self(
            Mutex::new(Inner {
                writer,
                subscribers: Vec::new(),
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
        (sandbox_id, task_id): (SandboxId, TaskId),
        class: EventClass,
        severity: Severity,
        decision: Decision,
        detail: Option<&str>,
        ibac: Option<IbacRecord>,
    ) {
        self.record(Event {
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
            target: detail.map(|d| Target::Other {
                detail: RawBytes(d.as_bytes().to_vec()),
            }),
            decision,
            rule_id: None,
            severity,
            flags: Flags::default(),
            ibac,
        });
        self.sync();
    }

    /// The number of the last event.
    pub fn last(&self) -> u64 {
        lock(&self.0).writer.last()
    }

    /// To be called after each batch of [`Log::record`].
    pub fn flush(&self) {
        lock(&self.0).writer.flush().unwrap_or_else(|e| fatal(&e));
    }

    pub fn sync(&self) {
        lock(&self.0).writer.sync().unwrap_or_else(|e| fatal(&e));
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

pub fn now_ns() -> u64 {
    u64::try_from(now().as_nanos()).unwrap_or(u64::MAX)
}
