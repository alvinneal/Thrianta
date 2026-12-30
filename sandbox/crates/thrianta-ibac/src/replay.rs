//! IBAC-82, INV-4: makes every decision of a log again, and compares.

use crate::{
    decide::Decider,
    evidence::{Evidence, Opinion, Resolution},
    rules::Rules,
    run::{Alarm, Context, Run},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thrianta_common::{event::Event, id::SandboxId};

/// One line of a log, in the order in which the engine saw it.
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

/// Longer lines are refused.
pub const MAX_LINE: usize = 512 * 1024;
/// Sandboxes of one log that run at the same time.
const MAX_RUNS: usize = 256;
/// The others are counted.
const MAX_SHOWN: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Replay {
    /// Decisions and alarms that are the same.
    pub same: u64,
    /// Made with other rules, so they cannot be made again.
    pub other_rules: u64,
    pub wrong: u64,
    /// The line and what is wrong. The first ones.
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

struct Sandbox<'a> {
    run: Run<'a>,
    /// Alarms that the log should have next.
    alarms: Vec<Alarm>,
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
        match serde_json::from_slice(raw) {
            Ok(record) => {
                if let Err(what) = self.record(&record) {
                    self.found.wrong(self.line, what);
                }
            }
            Err(e) => self.found.wrong(self.line, format!("not understood: {e}")),
        }
    }

    fn sandbox(&mut self, id: &SandboxId) -> Result<&mut Sandbox<'a>, String> {
        let run = self.runs.get_mut(&id.to_string());
        run.ok_or_else(|| "the log does not say what was in force".into())
    }

    fn record(&mut self, record: &Record) -> Result<(), String> {
        match record {
            Record::Context(context) => self.context(context),
            // Events of sandboxes that run without the engine are none of ours.
            Record::Event(event) => {
                if let Ok(sandbox) = self.sandbox(&event.sandbox_id) {
                    let missing = std::mem::take(&mut sandbox.alarms);
                    sandbox.alarms = sandbox.run.observe(event);
                    return no_alarms(&missing);
                }
                Ok(())
            }
            Record::Alarm(alarm) => {
                let sandbox = self.sandbox(&alarm.sandbox_id)?;
                let at = sandbox.alarms.iter().position(|a| a == alarm);
                let at = at.ok_or("the events give no reason for this alarm")?;
                sandbox.alarms.remove(at);
                self.found.same = self.found.same.saturating_add(1);
                Ok(())
            }
            Record::Decision(old) => self.decision(old),
            Record::Opinion(old) => {
                let run = &mut self.sandbox(&old.sandbox_id)?.run;
                if run.opine(old.number, old.at_ns, old.judge.clone()) != **old {
                    let number = old.number;
                    return Err(format!(
                        "decision {number}: what a judge said later has another effect here"
                    ));
                }
                self.found.same = self.found.same.saturating_add(1);
                Ok(())
            }
            Record::Resolution(resolution) => {
                self.sandbox(&resolution.sandbox_id)?
                    .run
                    .resolve(resolution);
                Ok(())
            }
        }
    }

    fn context(&mut self, context: &Context) -> Result<(), String> {
        let id = context.sandbox_id.to_string();
        if let Some(sandbox) = self.runs.get_mut(&id) {
            return sandbox
                .run
                .amend(context.clone())
                .map_err(|e| e.to_string());
        }
        if self.runs.len() >= MAX_RUNS {
            return Err(format!("the log has more than {MAX_RUNS} sandboxes"));
        }
        let run = Run::new(self.decider, self.rules, context.clone()).map_err(|e| e.to_string())?;
        let alarms = Vec::new();
        self.runs.insert(id, Sandbox { run, alarms });
        Ok(())
    }

    fn decision(&mut self, old: &Evidence) -> Result<(), String> {
        let ours = self.rules.packs();
        let sandbox = self.sandbox(&old.sandbox_id)?;
        let missing = std::mem::take(&mut sandbox.alarms);
        let new = sandbox
            .run
            .decide(old.request().clone(), old.at_ns, old.judge().cloned())
            .map_err(|e| e.to_string())?;
        no_alarms(&missing)?;
        if !old.holds() {
            return Err("the record does not agree with itself".into());
        }
        if old.basis.rule_packs != *ours {
            self.found.other_rules = self.found.other_rules.saturating_add(1);
            return Ok(());
        }
        match difference(old, &new) {
            None => self.found.same = self.found.same.saturating_add(1),
            Some(what) => return Err(what),
        }
        Ok(())
    }

    #[must_use]
    pub fn finish(mut self) -> Replay {
        for sandbox in self.runs.values() {
            if let Err(what) = no_alarms(&sandbox.alarms) {
                self.found.wrong(self.line, what);
            }
        }
        self.found
    }
}

fn no_alarms(missing: &[Alarm]) -> Result<(), String> {
    match missing.first() {
        None => Ok(()),
        Some(alarm) => Err(format!("an alarm is missing: {}", alarm.finding.rule)),
    }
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
