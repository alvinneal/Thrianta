//! IBAC-82, INV-4: makes every decision of a log again, and compares.

use crate::{
    decide::Decider,
    evidence::{Evidence, Opinion, Resolution},
    rules::Rules,
    run::{Alarm, Context, Run},
};
use serde::{
    Deserialize, Serialize,
    de::{DeserializeOwned, IgnoredAny},
};
use std::collections::{BTreeMap, VecDeque};
use thrianta_common::event::{Event, EventClass, IbacRecord};

/// One line of a log, in the order in which the engine saw it. A decision can come later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Record {
    Context(Box<Context>),
    Event(Box<Event>),
    Alarm(Alarm),
    Decision(Box<Evidence>),
    Opinion(Box<Opinion>),
    Resolution(Resolution),
}

/// A line as the daemon writes it (AUD-02). `thrianta audit verify` looks at the hashes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    #[serde(rename = "prev_hash")]
    _before: IgnoredAny,
    event: Box<Event>,
    #[serde(rename = "hash")]
    _hash: IgnoredAny,
}

impl Record {
    /// A line of the daemon's audit log, or of a log that `policy eval` wrote.
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let not_understood = |e: serde_json::Error| format!("not understood: {e}");
        if raw.trim_ascii_start().starts_with(br#"{"prev_hash""#) {
            let line: Line = serde_json::from_slice(raw).map_err(not_understood)?;
            return Self::of_daemon(line.event);
        }
        serde_json::from_slice(raw).map_err(not_understood)
    }

    /// IR-4: our records are in events of their own.
    fn of_daemon(mut event: Box<Event>) -> Result<Self, String> {
        fn read<T: DeserializeOwned>(record: &IbacRecord) -> Result<T, String> {
            T::deserialize(record.get()).map_err(|e| format!("the record is not understood: {e}"))
        }
        let ours = matches!(
            event.class,
            EventClass::IbacContext
                | EventClass::IbacDecision
                | EventClass::IbacAlarm
                | EventClass::IbacResolution
        );
        let record = match (ours, event.ibac.take()) {
            (false, None) => return Ok(Self::Event(event)),
            (true, Some(record)) => record,
            (true, None) => return Err("the record is missing".into()),
            (false, Some(_)) => return Err("a record in an event of another kind".into()),
        };
        let (id, record) = match event.class {
            EventClass::IbacContext => {
                let context: Box<Context> = read(&record)?;
                (context.sandbox_id, Self::Context(context))
            }
            EventClass::IbacDecision => {
                let evidence: Box<Evidence> = read(&record)?;
                (evidence.sandbox_id, Self::Decision(evidence))
            }
            EventClass::IbacAlarm => {
                let alarm: Alarm = read(&record)?;
                (alarm.sandbox_id, Self::Alarm(alarm))
            }
            _ => {
                let resolution: Resolution = read(&record)?;
                (resolution.sandbox_id, Self::Resolution(resolution))
            }
        };
        if id != event.sandbox_id {
            return Err("the record is about another sandbox than its event".into());
        }
        Ok(record)
    }
}

/// Longer lines are refused.
pub const MAX_LINE: usize = 512 * 1024;
/// Sandboxes of one log that run at the same time.
const MAX_RUNS: usize = 256;
/// The others are counted.
const MAX_SHOWN: usize = 100;
/// So many lines of a sandbox can stand between where a decision was made and its record.
const MAX_WAITING: usize = 4096;
const NO_REASON: &str = "the events give no reason for this alarm";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Replay {
    /// Decisions and alarms that are the same.
    pub same: u64,
    /// Made with other rules, so they cannot be made again.
    pub other_rules: u64,
    pub wrong: u64,
    /// The line and what is wrong. The first ones. Several files count as one.
    pub problems: Vec<(u64, String)>,
}

impl Replay {
    fn wrong(&mut self, line: u64, what: impl Into<String>) {
        self.wrong = self.wrong.saturating_add(1);
        if self.problems.len() < MAX_SHOWN {
            self.problems.push((line, what.into()));
        }
    }

    /// An empty log shows nothing.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.wrong == 0 && self.other_rules == 0 && self.same > 0
    }
}

/// What waits for its turn, with its line.
enum Waiting {
    Event(Box<Event>),
    Context(Box<Context>),
    Opinion(Box<Opinion>),
    Resolution(Resolution),
}

/// The daemon does not lock the log while the engine thinks. So a decision can stand a few
/// events later than where it was made. How many it knew says where that was.
struct Sandbox<'a> {
    run: Run<'a>,
    /// Read, and not yet seen by `run`.
    waiting: VecDeque<(u64, Waiting)>,
    /// Alarms that the events give a reason for, and that the log has to have.
    expected: Vec<(u64, Alarm)>,
    /// Alarms of the log whose events wait.
    early: Vec<(u64, Alarm)>,
}

impl<'a> Sandbox<'a> {
    fn new(run: Run<'a>) -> Self {
        Self {
            run,
            waiting: VecDeque::new(),
            expected: Vec::new(),
            early: Vec::new(),
        }
    }

    fn wait(&mut self, line: u64, what: Waiting, found: &mut Replay) {
        self.waiting.push_back((line, what));
        if self.waiting.len() > MAX_WAITING {
            self.next(found);
        }
    }

    /// The first one that waits takes effect.
    fn next(&mut self, found: &mut Replay) {
        let Some((line, what)) = self.waiting.pop_front() else {
            return;
        };
        match what {
            Waiting::Event(event) => {
                for alarm in self.run.observe(&event) {
                    if take(&mut self.early, &alarm) {
                        found.same = found.same.saturating_add(1);
                    } else {
                        self.expected.push((line, alarm));
                    }
                }
            }
            Waiting::Context(context) => {
                if let Err(e) = self.run.amend(*context) {
                    found.wrong(line, e.to_string());
                }
            }
            Waiting::Opinion(old) => {
                if self.run.opine(old.number, old.at_ns, old.judge.clone()) == *old {
                    found.same = found.same.saturating_add(1);
                } else {
                    let number = old.number;
                    found.wrong(
                        line,
                        format!(
                            "decision {number}: what a judge said later has another effect here"
                        ),
                    );
                }
            }
            Waiting::Resolution(resolution) => self.run.resolve(&resolution),
        }
    }

    /// Up to where this decision was made.
    fn until(&mut self, decision: &Evidence, found: &mut Replay) {
        while let Some((_, what)) = self.waiting.front() {
            let later = match what {
                Waiting::Event(_) => self.run.session().events() >= decision.basis.events,
                Waiting::Context(context) => context.generation > decision.basis.generation,
                Waiting::Opinion(_) | Waiting::Resolution(_) => false,
            };
            if later {
                return;
            }
            self.next(found);
        }
    }

    fn alarm(&mut self, line: u64, alarm: &Alarm, found: &mut Replay) {
        if take(&mut self.expected, alarm) {
            found.same = found.same.saturating_add(1);
            return;
        }
        let waits =
            |(_, w): &(u64, Waiting)| matches!(w, Waiting::Event(e) if e.ts_ns == alarm.at_ns);
        if self.waiting.iter().any(waits) {
            self.early.push((line, alarm.clone()));
        } else {
            found.wrong(line, NO_REASON);
        }
    }

    /// Nothing more comes for this run.
    fn end(&mut self, found: &mut Replay) {
        while !self.waiting.is_empty() {
            self.next(found);
        }
        for (line, _) in self.early.drain(..) {
            found.wrong(line, NO_REASON);
        }
        for (line, alarm) in self.expected.drain(..) {
            found.wrong(line, format!("an alarm is missing: {}", alarm.finding.rule));
        }
    }
}

fn take(alarms: &mut Vec<(u64, Alarm)>, alarm: &Alarm) -> bool {
    let at = alarms.iter().position(|(_, a)| a == alarm);
    at.map(|at| alarms.remove(at)).is_some()
}

pub struct Replayer<'a> {
    decider: &'a Decider,
    rules: &'a Rules,
    runs: BTreeMap<String, Sandbox<'a>>,
    line: u64,
    found: Replay,
}

impl<'a> Replayer<'a> {
    #[must_use]
    pub fn new(decider: &'a Decider, rules: &'a Rules) -> Self {
        Self {
            decider,
            rules,
            runs: BTreeMap::new(),
            line: 0,
            found: Replay::default(),
        }
    }

    /// The next line. One that is not understood is a problem, as a decision after it
    /// could depend on it.
    pub fn line(&mut self, raw: &[u8]) {
        self.line = self.line.saturating_add(1);
        if raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        if raw.len() > MAX_LINE {
            self.found.wrong(self.line, "the line is too long");
            return;
        }
        if let Err(what) = Record::parse(raw).and_then(|r| self.record(r)) {
            self.found.wrong(self.line, what);
        }
    }

    fn record(&mut self, record: Record) -> Result<(), String> {
        const UNKNOWN: &str = "the log does not say what was in force";
        let id = match &record {
            Record::Context(context) => return self.context(context),
            Record::Event(event) => event.sandbox_id,
            Record::Alarm(alarm) => alarm.sandbox_id,
            Record::Decision(old) => old.sandbox_id,
            Record::Opinion(old) => old.sandbox_id,
            Record::Resolution(resolution) => resolution.sandbox_id,
        };
        let (line, found) = (self.line, &mut self.found);
        let Some(sandbox) = self.runs.get_mut(&id.to_string()) else {
            // Events of sandboxes that run without the engine are none of ours.
            let event = matches!(record, Record::Event(_));
            return if event { Ok(()) } else { Err(UNKNOWN.into()) };
        };
        match record {
            Record::Context(_) => {}
            Record::Event(event) => sandbox.wait(line, Waiting::Event(event), found),
            Record::Opinion(old) => sandbox.wait(line, Waiting::Opinion(old), found),
            Record::Resolution(r) => sandbox.wait(line, Waiting::Resolution(r), found),
            Record::Alarm(alarm) => sandbox.alarm(line, &alarm, found),
            Record::Decision(old) => {
                sandbox.until(&old, found);
                return decision(sandbox, &old, self.rules, found);
            }
        }
        Ok(())
    }

    fn context(&mut self, context: &Context) -> Result<(), String> {
        let id = context.sandbox_id.to_string();
        if let Some(sandbox) = self.runs.get_mut(&id) {
            let last = sandbox.waiting.iter().rev().find_map(|(_, w)| match w {
                Waiting::Context(c) => Some(c.as_ref()),
                _ => None,
            });
            let last = last.unwrap_or(sandbox.run.context());
            if !context.starts_again(last) {
                let context = Waiting::Context(Box::new(context.clone()));
                sandbox.wait(self.line, context, &mut self.found);
                return Ok(());
            }
            if !context.same_rules(last) {
                return Err("the daemon started again with other rules".into());
            }
            sandbox.end(&mut self.found);
        } else if self.runs.len() >= MAX_RUNS {
            return Err(format!("the log has more than {MAX_RUNS} sandboxes"));
        }
        let run = Run::new(self.decider, self.rules, context.clone()).map_err(|e| e.to_string())?;
        self.runs.insert(id, Sandbox::new(run));
        Ok(())
    }

    #[must_use]
    pub fn finish(mut self) -> Replay {
        for sandbox in self.runs.values_mut() {
            sandbox.end(&mut self.found);
        }
        self.found
    }
}

fn decision(
    sandbox: &mut Sandbox<'_>,
    old: &Evidence,
    rules: &Rules,
    found: &mut Replay,
) -> Result<(), String> {
    let new = sandbox
        .run
        .decide(old.request().clone(), old.at_ns, old.judge().cloned())
        .map_err(|e| e.to_string())?;
    if !old.holds() {
        return Err("the record does not agree with itself".into());
    }
    if old.basis.rule_packs != *rules.packs() {
        found.other_rules = found.other_rules.saturating_add(1);
        return Ok(());
    }
    if let Some(what) = difference(old, &new) {
        return Err(what);
    }
    found.same = found.same.saturating_add(1);
    Ok(())
}

/// `None` if the decision is the same in every way.
fn difference(old: &Evidence, new: &Evidence) -> Option<String> {
    if old == new {
        return None;
    }
    let rules = |e: &Evidence| e.d0().rule_ids().collect::<Vec<_>>().join(", ");
    Some(if old.number != new.number {
        format!("decision {} is number {} here", old.number, new.number)
    } else if old.basis.events != new.basis.events {
        format!(
            "decision {}: {} events were known, and the log has {}",
            old.number, old.basis.events, new.basis.events
        )
    } else if old.basis != new.basis {
        format!("decision {}: something else was in force", old.number)
    } else if old.outcome() != new.outcome() {
        format!(
            "decision {}: {:?} ({}), and here {:?} ({})",
            old.number,
            old.outcome(),
            rules(old),
            new.outcome(),
            rules(new)
        )
    } else {
        format!(
            "decision {}: the same outcome for other reasons: {}, and here {}",
            old.number,
            rules(old),
            rules(new)
        )
    })
}
