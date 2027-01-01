//! The engine in threads of the daemon: one for each sandbox, so that one that takes long
//! holds up no other.
//!
//! A thread cannot be ended from outside. So one that hangs keeps its memory until the
//! daemon ends, and whatever is asked about its sandbox is refused.

use crate::{Alarm, Engine, Failed, Resolution, Said, Start};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    sync::{
        Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel},
    },
    thread,
    time::Duration,
};
use thrianta_common::{
    event::{Event, EventClass, IbacRecord},
    grant::{Added, PROJECT},
    id::{SandboxId, TaskId},
    ipc::Noted,
    request::SlowPathRequest,
};
use thrianta_ibac::{
    combine::Config,
    decide::Decider,
    decision::Outcome,
    deps::{Packages, reads},
    evidence::Evidence,
    request::Request,
    rules::Rules,
    run::{Context, Run},
    summary::Summary,
};
use thrianta_policy::{
    Verdict,
    slow::{Decision, DecisionContext, SlowPathDecider},
};

/// For one decision. The slowest measured one takes milliseconds.
pub const DEADLINE: Duration = Duration::from_secs(5);
/// Compiling a grant and proving things about it takes longer.
const START: Duration = Duration::from_secs(20);
/// Events that the engine has not seen yet. With more, it has lost track.
const QUEUE: usize = 16 * 1024;
/// Cedar refuses to decide with little stack left.
const STACK: usize = 8 << 20;

enum Message {
    Event(Box<Event>),
    Decide {
        request: Request,
        now_ns: u64,
        to: SyncSender<Option<Decision>>,
    },
    Amend {
        at_ns: u64,
        added: Added,
        generation: u32,
        to: SyncSender<Result<(), Failed>>,
    },
    Resolve(Resolution),
}

struct Worker {
    to: SyncSender<Message>,
    /// Something is missing from what the engine knows. This never ends.
    lost: bool,
}

/// What is the same for all sandboxes.
struct Shipped {
    decider: Decider,
    rules: Rules,
}

pub struct Local {
    shipped: &'static Shipped,
    workers: Mutex<HashMap<SandboxId, Worker>>,
    alarm: Mutex<Sender<Alarm>>,
    alarms: Mutex<Receiver<Alarm>>,
    saying: Mutex<Sender<Said>>,
    said: Mutex<Receiver<Said>>,
}

/// Where the thread of one sandbox puts what it has to say.
struct Out {
    of: (SandboxId, TaskId),
    said: Sender<Said>,
    alarm: Sender<Alarm>,
}

impl Out {
    /// INV-4: what cannot be written down has not happened.
    fn say(&self, class: EventClass, what: &impl Serialize) -> Result<(), Failed> {
        let record = record(what)?;
        let of = self.of;
        let said = self.said.send(Said { of, class, record });
        said.map_err(|_| Failed::Lost)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Local {
    /// IBAC-52: without its rules, there is no engine. Needs [`STACK`], as Cedar does.
    pub fn new() -> Result<Self, Failed> {
        let start = |e: String| Failed::Start(e);
        let shipped = Shipped {
            decider: Decider::new().map_err(|e| start(e.to_string()))?,
            rules: Rules::shipped().map_err(|e| start(e.to_string()))?,
        };
        let (alarm, alarms) = channel();
        let (saying, said) = channel();
        Ok(Self {
            // For threads that nobody can wait for. There is one engine in a process.
            shipped: Box::leak(Box::new(shipped)),
            workers: Mutex::default(),
            alarm: Mutex::new(alarm),
            alarms: Mutex::new(alarms),
            saying: Mutex::new(saying),
            said: Mutex::new(said),
        })
    }

    /// Never waits, so no sandbox can hold up the monitor.
    fn send(&self, id: SandboxId, message: Message) -> Result<(), Failed> {
        let mut workers = lock(&self.workers);
        let worker = workers.get_mut(&id).ok_or(Failed::Unknown)?;
        if worker.lost {
            return Err(Failed::Lost);
        }
        let Err(e) = worker.to.try_send(message) else {
            return Ok(());
        };
        let why = match e {
            TrySendError::Full(_) => "more happened than the engine could follow",
            TrySendError::Disconnected(_) => "the engine has ended",
        };
        self.lose(id, worker, why);
        Err(Failed::Lost)
    }

    fn lose(&self, id: SandboxId, worker: &mut Worker, why: &str) {
        if std::mem::replace(&mut worker.lost, true) {
            return;
        }
        let alarm = Alarm {
            sandbox_id: id,
            text: format!("{why}; whatever needs a decision is refused from now on"),
            lost: true,
        };
        let _ = lock(&self.alarm).send(alarm);
    }

    /// An answer that did not come, or could not be written down. What the engine counts
    /// and what the log says are not the same any more (INV-4).
    fn failed(&self, id: SandboxId, why: &str) {
        if let Some(worker) = lock(&self.workers).get_mut(&id) {
            self.lose(id, worker, why);
        }
    }

    fn ask(
        &self,
        id: SandboxId,
        request: &SlowPathRequest,
        now_ns: u64,
        deadline: Duration,
    ) -> Result<Decision, Failed> {
        let (to, from) = sync_channel(1);
        let request = request_of(request)?;
        let message = Message::Decide {
            request,
            now_ns,
            to,
        };
        self.send(id, message)?;
        match from.recv_timeout(deadline) {
            Ok(Some(decision)) => Ok(decision),
            Ok(None) => {
                self.failed(id, "a decision could not be made or written down");
                Err(Failed::Lost)
            }
            Err(_) => {
                self.failed(id, "a decision took too long");
                Err(Failed::Late)
            }
        }
    }
}

impl SlowPathDecider for Local {
    fn decide(&self, request: &SlowPathRequest, context: &DecisionContext<'_>) -> Decision {
        self.ask(context.sandbox_id, request, context.now_ns, DEADLINE)
            .unwrap_or_else(|e| Decision {
                verdict: Verdict::Deny,
                rules: vec!["engine:failed".into()],
                explanation: e.to_string(),
                record: None,
                numbers: Vec::new(),
                once: false,
                noted: Noted::default(),
            })
    }
}

impl Engine for Local {
    fn start(&self, start: Start) -> Result<IbacRecord, Failed> {
        let Start {
            at_ns,
            sandbox_id,
            task_id,
            uid,
            grant,
            added,
            generation,
            declared,
        } = start;
        // The task says what follows from the grant and the user. Only the daemon knows both.
        if declared.intent.uid != uid {
            return Err(Failed::Declared("it is of another user".into()));
        }
        let parsed = thrianta_common::grant::TaskGrant::parse(grant.as_bytes())
            .map_err(|e| Failed::Start(e.to_string()))?;
        let mut task = declared.task;
        task.hosts.clone_from(&parsed.net.allow_hosts);
        task.model_hosts.retain(|h| task.hosts.contains(h));
        let mut context = Context::new(
            at_ns,
            sandbox_id,
            declared.intent,
            grant,
            task,
            Config::default(),
        );
        context.npmrc = declared.npmrc;
        context.added = added;
        context.generation = generation;

        let (to, queue) = sync_channel(QUEUE);
        let (ready, started) = sync_channel(1);
        let shipped = self.shipped;
        let out = Out {
            of: (sandbox_id, task_id),
            said: lock(&self.saying).clone(),
            alarm: lock(&self.alarm).clone(),
        };
        thread::Builder::new()
            .name("engine".into())
            .stack_size(STACK)
            .spawn(move || {
                let run = Run::new(&shipped.decider, &shipped.rules, context);
                let run = run.map_err(|e| Failed::Start(e.to_string()));
                let run = run.and_then(|run| Ok((record(run.context())?, run)));
                match run {
                    Ok((record, run)) => {
                        // Before the answer, nobody has the other end of the queue.
                        if ready.send(Ok(record)).is_ok() {
                            work(run, &queue, &out);
                        }
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e));
                    }
                }
            })
            .map_err(|e| Failed::Start(e.to_string()))?;
        let record = started.recv_timeout(START).map_err(|_| Failed::Late)??;
        lock(&self.workers).insert(sandbox_id, Worker { to, lost: false });
        Ok(record)
    }

    fn amend(
        &self,
        at_ns: u64,
        sandbox: SandboxId,
        added: Added,
        generation: u32,
    ) -> Result<(), Failed> {
        let (to, from) = sync_channel(1);
        let message = Message::Amend {
            at_ns,
            added,
            generation,
            to,
        };
        self.send(sandbox, message)?;
        let done = from.recv_timeout(START).map_err(|_| Failed::Late);
        done.and_then(|r| r)
            .inspect_err(|_| self.failed(sandbox, "the engine did not take new rules"))
    }

    fn observe(&self, event: &Event) {
        // Its own records are nothing that happened.
        if event.ibac.is_none() {
            let _ = self.send(event.sandbox_id, Message::Event(Box::new(event.clone())));
        }
    }

    fn resolve(&self, resolution: Resolution) {
        // If this fails, it is lost, and that is an alarm.
        let _ = self.send(resolution.sandbox_id, Message::Resolve(resolution));
    }

    fn said(&self) -> Vec<Said> {
        lock(&self.said).try_iter().collect()
    }

    fn alarms(&self) -> Vec<Alarm> {
        lock(&self.alarms).try_iter().collect()
    }

    fn follows(&self, sandbox: SandboxId) -> bool {
        lock(&self.workers).get(&sandbox).is_some_and(|w| !w.lost)
    }

    fn end(&self, sandbox: SandboxId) {
        lock(&self.workers).remove(&sandbox);
    }
}

fn record(what: &impl Serialize) -> Result<IbacRecord, Failed> {
    let value = serde_json::to_value(what).map_err(|e| Failed::Start(e.to_string()))?;
    IbacRecord::new(value).ok_or_else(|| Failed::Start("the record is too long".into()))
}

/// Until the sandbox has ended and nothing is left to read.
fn work(mut run: Run<'_>, queue: &Receiver<Message>, out: &Out) {
    for message in queue {
        match message {
            Message::Event(event) => {
                for found in run.observe(&event) {
                    let lost = out.say(EventClass::IbacAlarm, &found).is_err();
                    let _ = out.alarm.send(Alarm {
                        sandbox_id: found.sandbox_id,
                        text: format!("{}: {}", found.finding.rule, found.finding.text),
                        lost,
                    });
                }
            }
            Message::Decide {
                request,
                now_ns,
                to,
            } => {
                let decision = run.decide(request, now_ns, None).ok();
                let decision = decision.and_then(|e| {
                    out.say(EventClass::IbacDecision, &e).ok()?;
                    Some(told(&e))
                });
                let _ = to.send(decision);
            }
            Message::Amend {
                at_ns,
                added,
                generation,
                to,
            } => {
                let mut context = run.context().clone();
                (context.at_ns, context.added, context.generation) = (at_ns, added, generation);
                let done = run.amend(context).map_err(|e| Failed::Start(e.to_string()));
                let _ =
                    to.send(done.and_then(|()| out.say(EventClass::IbacContext, run.context())));
            }
            Message::Resolve(resolution) => {
                run.resolve(&resolution);
                // A number, a user and a time always fit.
                let _ = out.say(EventClass::IbacResolution, &resolution);
            }
        }
    }
}

/// For the daemon and the user.
fn told(evidence: &Evidence) -> Decision {
    let d0 = evidence.d0();
    Decision {
        verdict: match evidence.outcome() {
            Outcome::Allow => Verdict::Allow,
            Outcome::Ask => Verdict::Ask,
            Outcome::Deny => Verdict::Deny,
        },
        // Those of the grant by the names that it has for them itself.
        rules: d0
            .rule_ids()
            .map(|r| r.strip_prefix("grant:").unwrap_or(r).to_owned())
            .collect(),
        explanation: {
            let of_rules = d0.reasons().iter().filter(|r| r.outcome == d0.outcome());
            let of_rules = of_rules.filter(|r| !r.rule.starts_with("grant:"));
            let texts: Vec<_> = of_rules.map(|r| r.text.as_str()).collect();
            texts.join("; ")
        },
        // It is among what the engine has said.
        record: None,
        numbers: vec![evidence.number],
        once: evidence.once,
        noted: Noted {
            notes: (d0.notes().iter())
                .map(|n| format!("{}: {}", n.rule, n.text))
                .collect(),
            // The others are in the list of changes already, with their reasons.
            outside: evidence.changes.as_ref().map_or_else(String::new, |all| {
                let only = Summary {
                    outside: all.outside.clone(),
                    ..Summary::default()
                };
                only.to_string()
            }),
            look: evidence.changes.as_ref().is_some_and(|c| c.needs_a_look()),
        },
    }
}

/// Also a name that is no text: nobody knows what it is.
fn about_packages(path: &[u8]) -> bool {
    let below = path.strip_prefix(PROJECT.as_bytes()).unwrap_or(path);
    std::str::from_utf8(below).map_or(true, |p| reads(p.trim_start_matches('/')))
}

/// IR-10: what the launcher has found out. It is the user's, but nothing is guessed if it does
/// not fit.
fn found<T: DeserializeOwned>(record: &IbacRecord) -> Result<T, Failed> {
    T::deserialize(record.get()).map_err(|e| Failed::Request(e.to_string()))
}

/// The two types differ where a commit needs more than its path.
fn request_of(request: &SlowPathRequest) -> Result<Request, Failed> {
    Ok(match request.clone() {
        SlowPathRequest::File {
            action,
            path,
            directory,
            setid,
        } => Request::File {
            action,
            path,
            directory,
            setid,
        },
        SlowPathRequest::Exec { path } => Request::Exec { path },
        SlowPathRequest::Egress { target, address } => Request::Egress { target, address },
        SlowPathRequest::Commit {
            path,
            kind,
            size,
            mode,
            before,
            runs,
            packages,
        } => Request::Commit {
            packages: match packages {
                _ if !about_packages(&path.0) => Packages::None,
                Some(packages) => match found(&packages)? {
                    // Its name says that it is.
                    Packages::None => Packages::Unknown("nobody has looked at it".into()),
                    known => known,
                },
                None => Packages::Unknown("nobody has looked at it".into()),
            },
            path,
            kind,
            size,
            mode,
            before,
            runs,
        },
        SlowPathRequest::Whole {
            changed,
            deleted,
            diff,
        } => Request::Whole {
            changed,
            deleted,
            diff: diff.as_ref().map(found).transpose()?,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Answer, Declared};
    use std::time::Instant;
    use thrianta_common::{
        bytes::RawBytes,
        event::{Attribution, Decision as Decided, EVENT_VERSION, Flags, Severity, Source, Target},
        grant::{HostRule, TaskGrant},
        ipc::Scope,
        request::Address,
    };

    const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n[net]\nallow_hosts = [\"example.org:443\"]\nunlisted = \"ask\"\n";

    fn id(n: u8) -> SandboxId {
        SandboxId::from_random_bytes([n; 16])
    }

    fn local() -> Local {
        let make = || Local::new().unwrap();
        thread::Builder::new()
            .stack_size(STACK)
            .spawn(make)
            .unwrap()
            .join()
            .unwrap()
    }

    fn start(n: u8, uid: u32) -> Start {
        let grant = TaskGrant::parse(GRANT.as_bytes()).unwrap();
        Start {
            at_ns: 1,
            sandbox_id: id(n),
            task_id: TaskId::from_random_bytes([n; 16]),
            uid,
            grant: GRANT.into(),
            added: Added::default(),
            generation: 1,
            declared: Declared::nothing(&grant, 1, 1000).unwrap(),
        }
    }

    fn egress(to: &str) -> SlowPathRequest {
        SlowPathRequest::Egress {
            target: HostRule::try_from(to.to_owned()).unwrap(),
            address: Address::Unknown,
        }
    }

    fn refused(n: u8, seq: u64) -> Event {
        Event {
            v: EVENT_VERSION,
            seq,
            ts_ns: seq,
            ts_mono_ns: seq,
            sandbox_id: id(n),
            task_id: TaskId::from_random_bytes([1; 16]),
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Proxy,
            class: EventClass::NetEgress,
            proc: None,
            target: Some(Target::Net {
                host: Some(RawBytes(format!("h{seq}.example").into_bytes())),
                port: 443,
                ip: None,
                ended: None,
            }),
            decision: Decided::Deny,
            rule_id: None,
            severity: Severity::Low,
            flags: Flags::default(),
            ibac: None,
        }
    }

    fn wait(engine: &Local) -> Vec<Alarm> {
        let start = Instant::now();
        loop {
            let found = engine.alarms();
            if !found.is_empty() || start.elapsed() > Duration::from_secs(10) {
                return found;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// A yes for the task counts for the same question, by the names that the grant has for
    /// its reasons. A yes for once is not remembered.
    #[test]
    fn ir11_a_question_and_its_answer() {
        let engine = local();
        engine.start(start(1, 1000)).unwrap();
        let host = egress("example.com:443");
        let ask = || engine.ask(id(1), &host, 5, DEADLINE).unwrap();
        let answer = |number, scope| {
            engine.resolve(Resolution {
                at_ns: 6,
                sandbox_id: id(1),
                number,
                answer: Answer::Approved { uid: 1000, scope },
            })
        };
        let first = ask();
        assert_eq!((first.verdict, &first.numbers), (Verdict::Ask, &vec![1]));
        assert!(first.rules.contains(&"net.unlisted".into()), "{first:?}");
        answer(1, Scope::Once);
        assert_eq!(ask().verdict, Verdict::Ask);
        answer(2, Scope::Task);
        assert_eq!(ask().verdict, Verdict::Allow);
        // POL-08: other rules, and the number of the decisions goes on.
        let added = Added::default();
        assert!(engine.amend(7, id(1), added.clone(), 2).is_ok());
        assert_eq!(ask().numbers, [4]);
        // INV-4: in the order in which it happened.
        let said: Vec<_> = engine.said().iter().map(|s| (s.of.0, s.class)).collect();
        let (made, answered) = (EventClass::IbacDecision, EventClass::IbacResolution);
        let other = EventClass::IbacContext;
        let expected = [made, answered, made, answered, made, other, made];
        assert_eq!(said, expected.map(|class| (id(1), class)));
        assert!(engine.alarms().is_empty());
        // A number that does not go up is a fault, and from then on the answer is no.
        assert!(engine.amend(7, id(1), added, 2).is_err());
        assert!(engine.ask(id(1), &host, 5, DEADLINE).is_err());
        assert_eq!(engine.alarms().len(), 1);
    }

    /// Fail closed: no engine, no answer in time, and more events than it can follow.
    #[test]
    fn ir11_without_an_answer_it_is_a_no() {
        let engine = local();
        let host = egress("example.com:443");
        let ask = |n, time| engine.ask(id(n), &host, 5, time);
        assert!(matches!(ask(1, DEADLINE), Err(Failed::Unknown)));
        // Another user's task.
        assert!(matches!(
            engine.start(start(1, 1001)),
            Err(Failed::Declared(_))
        ));
        assert!(matches!(ask(1, DEADLINE), Err(Failed::Unknown)));
        let broken = Start {
            grant: "version = 1\n".into(),
            ..start(1, 1000)
        };
        assert!(engine.start(broken).is_err());

        engine.start(start(1, 1000)).unwrap();
        assert!(matches!(ask(1, Duration::ZERO), Err(Failed::Late)));
        // It stays like that, though the engine is there again.
        assert!(matches!(ask(1, DEADLINE), Err(Failed::Lost)));
        assert_eq!(engine.alarms().len(), 1);

        // One that hangs: nobody reads its queue. The others go on.
        let (to, _queue) = sync_channel(QUEUE);
        lock(&engine.workers).insert(id(2), Worker { to, lost: false });
        for seq in 0..=u64::try_from(QUEUE).unwrap() {
            engine.observe(&refused(2, seq));
        }
        assert!(matches!(ask(2, DEADLINE), Err(Failed::Lost)));
        let alarms = engine.alarms();
        assert_eq!(alarms.len(), 1);
        assert!(alarms[0].sandbox_id == id(2) && alarms[0].lost);
        engine.start(start(3, 1000)).unwrap();
        assert_eq!(ask(3, DEADLINE).unwrap().verdict, Verdict::Ask);
        engine.end(id(3));
        assert!(matches!(ask(3, DEADLINE), Err(Failed::Unknown)));
    }

    /// What happens can be a reason by itself.
    #[test]
    fn ir11_many_refused_connections_are_an_alarm() {
        let engine = local();
        engine.start(start(1, 1000)).unwrap();
        for seq in 1..=20 {
            engine.observe(&refused(1, seq));
        }
        // It has seen them all when it has answered.
        engine
            .ask(id(1), &egress("a.example:1"), 30, DEADLINE)
            .unwrap();
        assert!(engine.alarms().is_empty());
        engine.observe(&refused(1, 21));
        let alarms = wait(&engine);
        assert_eq!(alarms.len(), 1);
        assert!(!alarms[0].lost, "{alarms:?}");
        assert_eq!(engine.said().last().unwrap().class, EventClass::IbacAlarm);
    }

    #[test]
    fn ir11_what_a_launcher_can_send() {
        let grant = TaskGrant::parse(GRANT.as_bytes()).unwrap();
        let ok = Declared::nothing(&grant, 1, 1000).unwrap();
        let text = serde_json::to_string(&ok).unwrap();
        assert_eq!(Declared::parse(&text).unwrap(), ok);
        for (from, to) in [
            ("{\"intent\"", "{\"x\":1,\"intent\""),
            ("(not said)", &"a".repeat(5000)),
            ("(not said)", &"a".repeat(crate::MAX_DECLARED)),
            ("general", "all"),
        ] {
            assert!(text.contains(from), "{from}");
            assert!(Declared::parse(&text.replacen(from, to, 1)).is_err());
        }
    }
}
