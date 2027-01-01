//! One thread that reads kernel events, writes them down, and ends sandboxes.
//! Doing both in one place keeps the order right: everything a sandbox did is
//! recorded before the record that it ended.

use crate::{
    Shared, asks, disk, intent,
    log::{lock, now, now_ns},
    proxy,
    sandboxes::Sandbox,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
use thrianta_bpf::BpfError;
use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, ProcInfo, Severity, Source,
        Target,
    },
    kernel::{self, BadRecord, Fork, KernelEvent, Record},
};

/// Records handled before looking at the sandboxes again, so that a flood of
/// events cannot postpone a time limit or a kill.
const BATCH: usize = 4096;
const TICK: Duration = Duration::from_millis(20);
const IDLE_TICK: Duration = Duration::from_millis(100);
/// Known processes. More than all sandboxes can have at once by default.
const MAX_PROCESSES: usize = 65536;
/// AUD-04: less is not worth a record.
const CLOCK_JUMP_NS: u64 = 1_000_000_000;
/// Killed processes that take longer than this are worth a message.
const SLOW_END: Duration = Duration::from_secs(5);

type Batch = Vec<Result<Record, BadRecord>>;

/// Which program each process runs.
#[derive(Default)]
struct Processes(HashMap<(u64, u32), (u64, RawBytes)>);

impl Processes {
    /// The program of the process behind `e`, learning from `e` first.
    fn exe(&mut self, e: &KernelEvent) -> RawBytes {
        let key = (e.sandbox_cgroup, e.tgid);
        if e.class == EventClass::ProcExec && !e.flags.contains(Flags::EXEC_CHECK) {
            let exe = match &e.target {
                Target::File { path: Some(p), .. } => p.clone(),
                _ => RawBytes::default(),
            };
            self.learn(key, e.start_time, exe.clone());
            return exe;
        }
        let known = self.0.get(&key).filter(|(start, _)| *start == e.start_time);
        let exe = match known {
            Some((_, exe)) => exe.clone(),
            None => {
                // Forked and not executed anything yet: still the parent's.
                let parent = self
                    .0
                    .get(&(e.sandbox_cgroup, e.ppid))
                    .filter(|(start, _)| *start <= e.start_time);
                let exe = parent.map(|(_, exe)| exe.clone()).unwrap_or_default();
                self.learn(key, e.start_time, exe.clone());
                exe
            }
        };
        if e.class == EventClass::ProcExit {
            self.0.remove(&key);
        }
        exe
    }

    /// A new process runs its parent's program until it executes another.
    fn forked(&mut self, f: &Fork) {
        let parent = self.0.get(&(f.sandbox_cgroup, f.parent.0));
        if let Some((_, exe)) = parent.filter(|(start, _)| *start == f.parent.1) {
            let exe = exe.clone();
            self.learn((f.sandbox_cgroup, f.child.0), f.child.1, exe);
        }
    }

    fn learn(&mut self, key: (u64, u32), start: u64, exe: RawBytes) {
        if self.0.len() >= MAX_PROCESSES {
            // Exits were lost. Unknown programs are better than wrong ones.
            self.0.clear();
        }
        self.0.insert(key, (start, exe));
    }

    fn forget_sandbox(&mut self, cgroup: u64) {
        self.0.retain(|(c, _), _| *c != cgroup);
    }
}

/// The time of day minus the time that the machine has been running. It only
/// changes when somebody sets the clock, or the machine sleeps.
fn clock() -> i128 {
    i128::from(now_ns()).wrapping_sub(i128::from(thrianta_sys::monotonic_ns()))
}

/// AUD-04: what to record if the clock is now at `clock` and was at `before`.
fn clock_jump(before: i128, clock: i128) -> Option<(Severity, String)> {
    let by = before.abs_diff(clock);
    if by < u128::from(CLOCK_JUMP_NS) {
        return None;
    }
    let by = Duration::from_nanos(u64::try_from(by).unwrap_or(u64::MAX));
    Some(if clock < before {
        (
            Severity::Medium,
            format!("the clock was set back by {by:.1?}"),
        )
    } else {
        let what = format!("the clock went ahead by {by:.1?}: it was set, or the machine slept");
        (Severity::Low, what)
    })
}

const fn severity(class: EventClass, decision: Decision) -> Severity {
    match class {
        EventClass::ProcPtrace
        | EventClass::SysMount
        | EventClass::SysBpf
        | EventClass::SysModule => Severity::Medium,
        // Programs try many things that they do not need.
        _ if matches!(decision, Decision::Deny | Decision::Ask) => Severity::Low,
        _ => Severity::Info,
    }
}

/// BPF-24. The launcher shows this too, if the program fails. It has the condition as
/// an attack causes the same: nobody should add a program only because of this.
fn refused_code(program: &RawBytes) -> Target {
    const REFUSED: &[u8] = b" was refused to make code in memory. If it compiles code while \
        it runs, add it to exec.jit";
    let program = match program.0.as_slice() {
        [] => b"a program",
        path => path,
    };
    Target::Other {
        detail: RawBytes([program, REFUSED].concat()),
    }
}

struct Monitor<'a> {
    shared: &'a Arc<Shared>,
    processes: Processes,
    /// Lost events already reported, by cgroup.
    reported: HashMap<u64, u64>,
    /// Sandboxes being killed, by cgroup.
    ending: HashMap<u64, Ending>,
    unusable: u64,
}

struct Ending {
    why: &'static str,
    since: Instant,
    complained: bool,
}

pub fn run(shared: &Arc<Shared>) -> Result<(), BpfError> {
    let batch: RefCell<Batch> = RefCell::default();
    let ring = shared
        .observer
        .records(|raw| batch.borrow_mut().push(kernel::decode(raw)))?;
    let mut m = Monitor {
        shared,
        processes: Processes::default(),
        reported: HashMap::new(),
        ending: HashMap::new(),
        unusable: 0,
    };
    let mut synced = Instant::now();
    let mut time = clock();
    loop {
        let live = shared.sandboxes.all();
        let now_ns = thrianta_sys::monotonic_ns();
        let read = ring.consume_raw_n(BATCH);
        m.write(batch.take(), &live);
        if usize::try_from(read).is_ok_and(|n| n < BATCH) {
            shared.reached_ns.store(now_ns, Ordering::Release);
        }
        alarms(shared, &live);
        for s in &live {
            if let Some(why) = s.ended(now().as_secs()) {
                m.end(s, why, || {
                    // Up to one full buffer; the sandbox can add no more.
                    let n = ring.consume_raw_n(BATCH);
                    (n, batch.take())
                });
            }
        }
        if synced.elapsed() >= Duration::from_secs(1) {
            m.report_losses(&live);
            // Compared with the last jump, not the last second, so that many
            // small steps are noticed too.
            if let Some((severity, what)) = clock_jump(time, clock()) {
                time = clock();
                shared
                    .log
                    .daemon(None, EventClass::AuditGap, severity, &what);
            }
            for s in &live {
                disk::watch(shared, s);
                asks::watch(shared, s);
            }
            shared.log.check();
            shared.log.sync();
            if let Err(e) = shared.observer.check() {
                // Stop: the next start loads them again, and ends the
                // sandboxes that went unobserved.
                let what = "the kernel programs were removed; nothing was recorded since";
                for of in std::iter::once(None).chain(live.iter().map(|s| Some(s.ids()))) {
                    shared
                        .log
                        .daemon(of, EventClass::AuditGap, Severity::High, what);
                }
                return Err(e);
            }
            synced = Instant::now();
        }
        if read == 0 {
            thread::sleep(if live.is_empty() { IDLE_TICK } else { TICK });
        }
    }
}

/// IR-11: the sandbox stands still until its user has looked.
fn alarms(shared: &Shared, live: &[Arc<Sandbox>]) {
    shared.log.engine();
    for alarm in shared.engine.alarms() {
        let Some(s) = live.iter().find(|s| s.meta.sandbox_id == alarm.sandbox_id) else {
            continue;
        };
        if alarm.lost {
            shared.log.daemon(
                Some(s.ids()),
                EventClass::AuditGap,
                Severity::High,
                &alarm.text,
            );
        }
        disk::alarm(shared, s);
    }
}

impl Monitor<'_> {
    fn write(&mut self, batch: Batch, live: &[Arc<Sandbox>]) {
        for record in batch {
            let of = |e: &KernelEvent| live.iter().find(|s| s.cgroup.id == e.sandbox_cgroup);
            match record {
                // An unknown parent has an unknown program, so nothing is
                // learned about cgroups that are no sandbox.
                Ok(Record::Fork(f)) => self.processes.forked(&f),
                Ok(Record::Event(e)) if e.sandbox_cgroup == self.shared.self_test_cgroup => {}
                Ok(Record::Event(e)) => {
                    match of(&e).cloned().or_else(|| self.newest(e.sandbox_cgroup)) {
                        Some(s) => self.write_one(&s, *e),
                        None => self.unusable = self.unusable.saturating_add(1),
                    }
                }
                Err(BadRecord) => self.unusable = self.unusable.saturating_add(1),
            }
        }
        self.shared.log.flush();
    }

    /// A sandbox registered after the caller made its list.
    fn newest(&self, cgroup: u64) -> Option<Arc<Sandbox>> {
        self.shared
            .sandboxes
            .all()
            .into_iter()
            .find(|s| s.cgroup.id == cgroup)
    }

    fn write_one(&mut self, s: &Arc<Sandbox>, e: KernelEvent) {
        let exe = self.processes.exe(&e);
        let asked = asks::requests(&e).map(|requests| (requests, exe.clone()));
        // From here on, `e.argv` must not be used (SEC-12).
        let recorded = self.shared.argv_key.record(&e);
        let (sandbox_id, task_id) = s.ids();
        let target = match (e.class, e.decision) {
            (EventClass::MemWx, Decision::Deny) => refused_code(&exe),
            _ => e.target,
        };
        self.shared.log.record(Event {
            v: EVENT_VERSION,
            seq: 0,
            ts_ns: now_ns(),
            ts_mono_ns: e.ts_mono_ns,
            sandbox_id,
            task_id,
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Kernel,
            class: e.class,
            proc: Some(ProcInfo {
                pid: e.pid,
                ppid: e.ppid,
                tgid: e.tgid,
                uid: e.uid,
                exe,
                argv: recorded.argv,
                argv_hash: recorded.hash,
                start_time: e.start_time,
            }),
            target: Some(target),
            decision: e.decision,
            rule_id: e.rule.map(str::to_owned),
            severity: severity(e.class, e.decision),
            flags: recorded.flags,
            ibac: None,
        });
        // DMN-13
        if let Some((requests, program)) = asked {
            asks::refused(self.shared, s, e.ts_mono_ns, requests, program);
        }
    }

    /// AUD-04: says explicitly what is missing from the log.
    fn report_losses(&mut self, live: &[Arc<Sandbox>]) {
        for s in live {
            let id = s.cgroup.id;
            let lost = match self.shared.observer.counters(id) {
                Ok(Some(c)) => c.dropped,
                // Ended meanwhile, or the map cannot be read; the latter
                // shows up when the sandbox is removed.
                Ok(None) | Err(_) => continue,
            };
            let before = self.reported.insert(id, lost).unwrap_or(0);
            if lost > before {
                let what = format!("{} kernel events were lost", lost.saturating_sub(before));
                self.shared.log.daemon(
                    Some(s.ids()),
                    EventClass::AuditGap,
                    Severity::Medium,
                    &what,
                );
            }
        }
        if self.unusable > 0 {
            let what = format!("{} kernel records could not be used", self.unusable);
            // Nobody knows whose they were, so it counts for each (IR-18). The engine takes
            // nothing without the name of a sandbox.
            for of in std::iter::once(None).chain(live.iter().map(|s| Some(s.ids()))) {
                self.shared
                    .log
                    .daemon(of, EventClass::AuditGap, Severity::Medium, &what);
            }
            self.unusable = 0;
        }
    }

    /// DMN-11. Called on every tick until the sandbox is gone. It never waits:
    /// one process that will not die must not stop the others from being
    /// recorded.
    fn end(&mut self, s: &Arc<Sandbox>, why: &'static str, read: impl FnMut() -> (i32, Batch)) {
        let id = s.cgroup.id;
        let ending = self.ending.entry(id).or_insert_with(|| Ending {
            why,
            since: Instant::now(),
            complained: false,
        });
        let (why, since) = (ending.why, ending.since);
        let slow = since.elapsed() >= SLOW_END;
        let problem = match self.try_end(s, why, since, read) {
            Ok(true) => {
                self.ending.remove(&id);
                return;
            }
            Ok(false) if slow => "its processes or its proxy do not end".into(),
            Ok(false) => return,
            Err(e) => e.to_string(),
        };
        if let Some(ending) = self.ending.get_mut(&id).filter(|e| !e.complained) {
            ending.complained = true;
            eprintln!(
                "thriantad: cannot remove sandbox {} yet: {problem}",
                s.meta.sandbox_id
            );
        }
    }

    /// `false` while something in it is still alive.
    fn try_end(
        &mut self,
        s: &Arc<Sandbox>,
        why: &str,
        since: Instant,
        mut read: impl FnMut() -> (i32, Batch),
    ) -> Result<bool, Box<dyn std::error::Error>> {
        // Again on every call: nothing that joined since the last one stays.
        s.cgroup.kill()?;
        if s.cgroup.populated()? {
            return Ok(false);
        }
        asks::end(self.shared, s);
        if !proxy::end(s, since) {
            return Ok(false);
        }
        intent::end(s);
        let live = self.shared.sandboxes.all();
        // A full buffer holds fewer records than this many batches.
        for _ in 0..64 {
            let (n, batch) = read();
            self.write(batch, &live);
            if n <= 0 {
                break;
            }
        }
        self.report_losses(std::slice::from_ref(s));
        // First, or a change of the rules could come after the end of them.
        let rules = lock(&s.rules).take();
        self.shared.observer.remove(s.cgroup.id)?;
        let why = format!("{why}{}", s.cgroup.limits_reached());
        s.cgroup.remove()?;
        self.processes.forget_sandbox(s.cgroup.id);
        self.reported.remove(&s.cgroup.id);
        self.shared.log.daemon(
            Some(s.ids()),
            EventClass::SandboxKilled,
            Severity::Info,
            &why,
        );
        self.shared.log.end_subscriptions(s.meta.sandbox_id);
        let now = std::time::Instant::now();
        self.shared.refusals.ended(s.meta.sandbox_id, now);
        let id = s.meta.sandbox_id;
        let rules = rules.filter(|_| !s.unchanged.load(Ordering::Acquire));
        match rules.map(|r| self.shared.sandboxes.retire(&s.meta, &r)) {
            // What the agent has read and done matters for its changes too (IR-10).
            Some(Ok(())) => self.shared.finished.keep(self.shared, id),
            Some(Err(e)) => {
                eprintln!(
                    "thriantad: cannot keep the rules of sandbox {id}, so its changes cannot be \
                     committed: {e}"
                );
                self.shared.engine.end(id);
            }
            None => self.shared.engine.end(id),
        }
        // From here on it is over. A state file left behind is cleaned up at
        // the next start.
        if let Err(e) = self.shared.sandboxes.remove(s.meta.sandbox_id) {
            eprintln!("thriantad: cannot remove a state file: {e}");
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(class: EventClass, tgid: u32, ppid: u32, start: u64, path: &str) -> KernelEvent {
        KernelEvent {
            class,
            flags: Flags::default(),
            decision: Decision::Observed,
            rule: None,
            ts_mono_ns: 0,
            sandbox_cgroup: 1,
            cgroup: 1,
            start_time: start,
            pid: tgid,
            tgid,
            ppid,
            uid: 0,
            target: Target::File {
                path: Some(path.as_bytes().into()),
                other_path: None,
                xattr: None,
                dev: 0,
                ino: 0,
                mode: 0,
            },
            argv: vec![],
            raw_argv: vec![],
        }
    }

    #[test]
    fn bpf24_a_refusal_names_the_program_and_the_way_out() {
        let text = |program: &str| match refused_code(&program.as_bytes().into()) {
            Target::Other { detail } => String::from_utf8(detail.0).unwrap(),
            other => panic!("{other:?}"),
        };
        let java = text("/usr/bin/java");
        assert!(java.starts_with("/usr/bin/java was refused"), "{java}");
        assert!(java.ends_with("add it to exec.jit"), "{java}");
        // The record of its start was lost.
        assert!(text("").starts_with("a program was refused"));
    }

    #[test]
    fn aud04_jumps_of_the_clock() {
        let s = 1_000_000_000;
        for quiet in [0, s - 1, 1 - s] {
            assert_eq!(clock_jump(5, 5 + quiet), None);
        }
        let (severity, what) = clock_jump(0, -3600 * s).unwrap();
        assert_eq!(severity, Severity::Medium);
        assert_eq!(what, "the clock was set back by 3600.0s");
        assert!(clock_jump(0, 90 * s).unwrap().1.contains("ahead by 90.0s"));
        assert!(clock_jump(i128::MIN, i128::MAX).is_some());
        assert_eq!(clock_jump(clock(), clock()), None);
    }

    #[test]
    fn evt_events_name_the_right_program() {
        use EventClass::{FileOpenRead as Open, ProcExec as Exec, ProcExit as Exit};
        let mut p = Processes::default();
        let mut exe = |e: KernelEvent| String::from_utf8(p.exe(&e).0).unwrap();
        assert_eq!(exe(event(Open, 5, 1, 10, "/x")), "", "not known yet");
        assert_eq!(exe(event(Exec, 5, 1, 10, "/bin/sh")), "/bin/sh");
        assert_eq!(exe(event(Open, 5, 1, 10, "/x")), "/bin/sh");
        // A check is not an exec.
        let mut check = event(Exec, 5, 1, 10, "/bin/no");
        check.flags = Flags::EXEC_CHECK;
        assert_eq!(exe(check), "/bin/sh");
        assert_eq!(
            exe(event(Open, 6, 5, 11, "/x")),
            "/bin/sh",
            "a fork runs its parent's program"
        );
        assert_eq!(exe(event(Exit, 6, 5, 11, "")), "/bin/sh");
        // Pid 6 again, but another process with an unknown parent.
        assert_eq!(exe(event(Open, 6, 99, 20, "/x")), "");
        // Pid 8 is known only from its fork; its child acts first.
        let fork = |parent, child| Fork {
            sandbox_cgroup: 1,
            parent,
            child,
        };
        p.forked(&fork((5, 10), (8, 30)));
        p.forked(&fork((8, 30), (9, 31)));
        p.forked(&fork((5, 99), (11, 32))); // not the same pid 5
        let mut exe = |e: KernelEvent| String::from_utf8(p.exe(&e).0).unwrap();
        assert_eq!(exe(event(Open, 9, 1, 31, "/x")), "/bin/sh");
        assert_eq!(exe(event(Open, 11, 99, 32, "/x")), "");
        // Pid 5 as parent, but a younger process than its "child".
        assert_eq!(exe(event(Open, 7, 5, 9, "/x")), "");
    }
}
