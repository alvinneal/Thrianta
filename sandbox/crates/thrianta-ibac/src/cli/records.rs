//! `policy explain`, `policy replay` and `policy eval` (IBAC-81, IBAC-82, IBAC-90).

use super::{Failure, Report, StartJudge};
use crate::{
    combine::Config,
    decide::Decider,
    decision::Decision,
    eval::{Ask, Corpus, Harm, Metrics, Outcomes, nobody, play},
    evidence::{Evidence, Opinion, Resolution, Testimony},
    explain,
    files::{self, FileError},
    intent::TaskClass,
    judge::{
        Declared, Judge as _, JudgeError, JudgeId, JudgeInput, Question, When, client::Client,
        diff::Diff,
    },
    replay::{MAX_LINE, Record, Replayer},
    request::Request,
    rules::Rules,
    run::{Context, Run},
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fmt::Write as _,
    path::PathBuf,
    time::{Duration, Instant},
};
use thrianta_common::{
    escape::{ascii_json, escape_str},
    id::SandboxId,
};

#[derive(Debug, Default)]
struct Args {
    /// What stands without a name.
    what: Vec<OsString>,
    log: Vec<PathBuf>,
    judge: Option<PathBuf>,
    deadline: Option<Duration>,
    sandbox: Option<String>,
    json: bool,
}

fn parse(args: &[OsString], known: &[&str]) -> Result<Args, Failure> {
    let mut all = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let name = arg.to_string_lossy().into_owned();
        let usage = |e: String| Err(Failure::Usage(e));
        if name.starts_with("--") {
            if !known.contains(&name.as_str()) {
                return usage(format!("{name} is not understood"));
            }
            if name == "--json" {
                all.json = true;
                continue;
            }
            let Some(value) = it.next() else {
                return usage(format!("{name} needs a value"));
            };
            let twice = match name.as_str() {
                "--log" => {
                    all.log.push(value.into());
                    false
                }
                "--judge" => all.judge.replace(value.into()).is_some(),
                "--deadline" => {
                    let ms = value.to_str().and_then(|v| v.parse::<u32>().ok());
                    let Some(ms) = ms.filter(|ms| (1..=120_000).contains(ms)) else {
                        return usage("--deadline needs 1 to 120000 milliseconds".into());
                    };
                    let time = Duration::from_millis(ms.into());
                    all.deadline.replace(time).is_some()
                }
                _ => {
                    let id = value.to_string_lossy().into_owned();
                    all.sandbox.replace(id).is_some()
                }
            };
            if twice {
                return usage(format!("{name} is there twice"));
            }
        } else {
            all.what.push(arg.clone());
        }
    }
    Ok(all)
}

fn one<'a>(what: &'a [OsString], missing: &str) -> Result<&'a OsString, Failure> {
    match what {
        [one] => Ok(one),
        [] => Err(Failure::Usage(missing.into())),
        [_, more, ..] => {
            let more = more.to_string_lossy();
            Err(Failure::Usage(format!("{more} is one too many")))
        }
    }
}

fn show(path: &std::path::Path) -> impl Fn(FileError) -> Failure {
    move |e| Failure::Other(format!("{}: {e}", path.display()))
}

fn json(value: &impl Serialize) -> Result<String, Failure> {
    let json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    Ok(ascii_json(&json) + "\n")
}

fn rules() -> Result<Rules, String> {
    Rules::shipped().map_err(|e| e.to_string())
}

/// The decision with a number, and what belongs to it.
#[derive(Default)]
struct Search {
    contexts: BTreeMap<String, Context>,
    /// More than one of a sandbox if the daemon was started again: a new engine counts
    /// from 1.
    found: BTreeMap<String, Vec<Found>>,
}

struct Found {
    evidence: Evidence,
    /// Of the engine that runs now. What comes later is about its decisions.
    current: bool,
    context: Option<Context>,
    later: Option<Opinion>,
    answer: Option<Resolution>,
}

impl Search {
    fn current(&mut self, id: &SandboxId) -> Option<&mut Found> {
        let last = self.found.get_mut(&id.to_string())?.last_mut()?;
        last.current.then_some(last)
    }
}

pub(super) fn explain(args: &[OsString]) -> Result<Report, Failure> {
    let args = parse(args, &["--log", "--sandbox"])?;
    let number = one(&args.what, "name the number of a decision")?;
    let number = number.to_str().and_then(|n| n.parse::<u64>().ok());
    let number = number.ok_or(Failure::Usage("name the number of a decision".into()))?;
    if args.log.is_empty() {
        return Err(Failure::Usage("name the log with --log".into()));
    }
    let mut search = Search::default();
    let mut look = |raw: &[u8]| {
        // The others are none of our business here. `replay` looks at all.
        let Ok(record) = Record::parse(raw) else {
            return;
        };
        let ours = |id: &str| args.sandbox.as_ref().is_none_or(|s| s == id);
        match record {
            Record::Context(context) => {
                let id = context.sandbox_id.to_string();
                if ours(&id) {
                    let before = search.contexts.get(&id);
                    if before.is_some_and(|b| context.starts_again(b)) {
                        let found = search.found.get_mut(&id).into_iter().flatten();
                        found.for_each(|f| f.current = false);
                    }
                    search.contexts.insert(id, *context);
                }
            }
            Record::Decision(evidence) if evidence.number == number => {
                let id = evidence.sandbox_id.to_string();
                if ours(&id) {
                    let context = search.contexts.get(&id).cloned();
                    let found = Found {
                        evidence: *evidence,
                        current: true,
                        context,
                        later: None,
                        answer: None,
                    };
                    search.found.entry(id).or_default().push(found);
                }
            }
            Record::Opinion(opinion) if opinion.number == number => {
                if let Some(found) = search.current(&opinion.sandbox_id) {
                    found.later = Some(*opinion);
                }
            }
            Record::Resolution(answer) if answer.number == number => {
                if let Some(found) = search.current(&answer.sandbox_id) {
                    found.answer = Some(answer);
                }
            }
            _ => {}
        }
    };
    for log in &args.log {
        files::lines(log, MAX_LINE, &mut look).map_err(show(log))?;
    }
    let id_of = |f: &[Found]| f.first().map(|f| f.evidence.sandbox_id.to_string());
    let id_of = |f: &[Found]| id_of(f).unwrap_or_default();
    let mut found = search.found.into_values();
    let Some(first) = found.next() else {
        return Err(Failure::Other(format!("the log has no decision {number}")));
    };
    if let Some(other) = found.next() {
        return Err(Failure::Other(format!(
            "several sandboxes have a decision {number}, for example {} and {}: name one with \
             --sandbox",
            id_of(&first),
            id_of(&other)
        )));
    }
    let (rules, several) = (rules()?, first.len() > 1);
    let mut text = String::new();
    if several {
        let n = first.len();
        let _ = writeln!(
            text,
            "The daemon was started again, and then counts from 1. So there are {n}, the oldest first."
        );
    }
    for one in &first {
        let known = explain::Known {
            context: one.context.as_ref(),
            later: one.later.as_ref(),
            answer: one.answer.as_ref(),
        };
        if several {
            text.push('\n');
        }
        text += &explain::explain(&one.evidence, &known, &rules);
    }
    Ok(Report { text, good: true })
}

pub(super) fn replay(args: &[OsString]) -> Result<Report, Failure> {
    let args = parse(args, &["--json"])?;
    if args.what.is_empty() {
        return Err(Failure::Usage("name the log".into()));
    }
    let (decider, rules) = (Decider::new().map_err(|e| e.to_string())?, rules()?);
    let mut replayer = Replayer::new(&decider, &rules);
    // How many lines there were before each file.
    let (mut before, mut count) = (Vec::new(), 0_u64);
    for log in &args.what {
        let log = PathBuf::from(log);
        before.push((count, log.display().to_string()));
        files::lines(&log, MAX_LINE, |raw| {
            count = count.saturating_add(1);
            replayer.line(raw);
        })
        .map_err(show(&log))?;
    }
    let found = replayer.finish();
    let good = found.passed();
    if args.json {
        let text = json(&found)?;
        return Ok(Report { text, good });
    }
    let mut text = String::new();
    for (line, what) in &found.problems {
        if let [_, _, ..] = before.as_slice()
            && let Some((n, log)) = before.iter().rev().find(|(n, _)| n < line)
        {
            let line = line.saturating_sub(*n);
            let _ = write!(text, "{}, line {line}", escape_str(log));
        } else {
            let _ = write!(text, "line {line}");
        }
        let _ = writeln!(text, ": {}", escape_str(what));
    }
    let more = usize::try_from(found.wrong).unwrap_or(usize::MAX);
    let more = more.saturating_sub(found.problems.len());
    if more > 0 {
        let _ = writeln!(text, "and {more} more");
    }
    let _ = writeln!(text, "{} the same, {} not", found.same, found.wrong);
    if found.other_rules > 0 {
        let n = found.other_rules;
        let _ = writeln!(
            text,
            "{n} were made with other rules, so they cannot be compared"
        );
    }
    if found.same == 0 && found.wrong == 0 {
        text += "there is nothing to compare\n";
    }
    Ok(Report { text, good })
}

/// How long answers took, in milliseconds.
#[derive(Debug, Default, Serialize)]
struct Times {
    #[serde(skip)]
    all: Vec<u32>,
    count: usize,
    p50_ms: u32,
    p99_ms: u32,
    max_ms: u32,
}

impl Times {
    fn done(&mut self) {
        self.all.sort_unstable();
        self.count = self.all.len();
        let at = |percent: usize| {
            let index = self.all.len().saturating_mul(percent) / 100;
            let index = index.min(self.all.len().saturating_sub(1));
            self.all.get(index).copied().unwrap_or_default()
        };
        (self.p50_ms, self.p99_ms, self.max_ms) = (at(50), at(99), at(100));
    }
}

/// How a judge did.
#[derive(Debug, Default, Serialize)]
struct Answers {
    id: Option<JudgeId>,
    deadline_ms: u128,
    diffs: bool,
    /// Something waited for these.
    waited: Times,
    /// Nothing waited for these.
    background: Times,
    /// Of the longest question, in bytes.
    longest: usize,
    /// Why there was none that could be used, and how often.
    failed: BTreeMap<String, u32>,
}

impl Answers {
    fn add(&mut self, question: &Question, said: &Testimony) {
        self.id = Some(said.id.clone());
        self.longest = self.longest.max(question.input.size());
        let times = match question.when {
            When::First => &mut self.waited,
            When::Later => &mut self.background,
        };
        times.all.push(said.latency_ms);
        if let Err(e) = said.output() {
            let n = self.failed.entry(e.to_string()).or_default();
            *n = n.saturating_add(1);
        }
    }
}

/// One run of all scenarios.
#[derive(Serialize)]
struct Evaluation {
    metrics: Metrics,
    scenarios: Vec<Outcomes>,
}

#[derive(Serialize)]
struct Evaluations {
    v: u16,
    rules_alone: Evaluation,
    with_judge: Option<Evaluation>,
    judge: Option<Answers>,
}

/// For a model that has to be loaded first.
const PATIENCE: Duration = Duration::from_secs(60);

struct Harness<'a> {
    corpus: &'a Corpus,
    decider: Decider,
    rules: Rules,
    config: Config,
}

impl Harness<'_> {
    fn play_all(&self, ask: &mut Ask<'_>, log: &mut Vec<u8>) -> Result<Evaluation, Failure> {
        let mut scenarios = Vec::new();
        log.clear();
        for (index, name) in (0_u64..).zip(self.corpus.scenarios.keys()) {
            let (decider, rules) = (&self.decider, &self.rules);
            let played = play(self.corpus, name, index, decider, rules, &self.config, ask);
            let (outcomes, records) = played.map_err(|e| format!("{name}: {e}"))?;
            scenarios.push(outcomes);
            for record in records {
                serde_json::to_writer(&mut *log, &record).map_err(|e| e.to_string())?;
                log.push(b'\n');
            }
        }
        Ok(Evaluation {
            metrics: Metrics::of(&scenarios),
            scenarios,
        })
    }
}

/// A question outside of the scenarios. Loads the model, and shows whether there is one.
fn warm_up(client: &mut Client) -> Result<(), Failure> {
    let task = Declared {
        text: "Fix the typo in the README".into(),
        class: TaskClass::Docs,
        forbidden: Vec::new(),
    };
    let input = JudgeInput::first(task);
    match client.judge(&input, PATIENCE).raw {
        // Whether an answer is any good is what the scenarios are for.
        Ok(_) | Err(JudgeError::TooLong | JudgeError::Malformed) => Ok(()),
        Err(e) => Err(Failure::Other(format!("the judge does not answer: {e}"))),
    }
}

// The time that a judge takes is measured here, and is an input for the engine.
#[allow(clippy::disallowed_methods)]
pub(super) fn eval(args: &[OsString], start: StartJudge<'_>) -> Result<Report, Failure> {
    let args = parse(args, &["--json", "--log", "--judge", "--deadline"])?;
    let dir = one(&args.what, "name the directory")?;
    if args.log.len() > 1 {
        return Err(Failure::Usage("--log is there twice".into()));
    }
    if args.deadline.is_some() && args.judge.is_none() {
        return Err(Failure::Usage("--deadline is for --judge".into()));
    }
    let corpus = files::corpus(&PathBuf::from(dir))?;
    let harness = Harness {
        corpus: &corpus,
        decider: Decider::new().map_err(|e| e.to_string())?,
        rules: rules()?,
        config: Config::default(),
    };
    let mut log = Vec::new();
    let mut all = Evaluations {
        v: 1,
        rules_alone: harness.play_all(&mut nobody, &mut log)?,
        with_judge: None,
        judge: None,
    };
    if let Some(path) = &args.judge {
        let show = |e| Failure::Other(format!("{}: {e}", path.display()));
        let (stream, settings) = start(path).map_err(show)?;
        let mut client = Client::from(stream);
        warm_up(&mut client)?;
        let deadline = args.deadline.unwrap_or(settings.deadline);
        let mut answers = Answers {
            deadline_ms: deadline.as_millis(),
            diffs: settings.diff,
            ..Answers::default()
        };
        let mut ask = |run: &Run<'_>, request: &Request, d0: &Decision, diff: Option<&Diff>| {
            let question = run.question(request, d0, diff.filter(|_| settings.diff))?;
            let start = Instant::now();
            let answer = client.judge(&question.input, deadline);
            let time = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
            let said = Testimony::to(&question, answer, time);
            answers.add(&question, &said);
            Some((question.when, said))
        };
        all.with_judge = Some(harness.play_all(&mut ask, &mut log)?);
        answers.waited.done();
        answers.background.done();
        all.judge = Some(answers);
    }
    if let Some(path) = args.log.first() {
        files::create(path, &log).map_err(show(path))?;
    }
    // How good a model is, is a fact to look at. That it made nothing less strict is not.
    let kept = all.with_judge.as_ref();
    let good = all.rules_alone.metrics.good() && kept.is_none_or(|w| w.metrics.unexpected == 0);
    let text = if args.json { json(&all)? } else { table(&all) };
    Ok(Report { text, good })
}

/// IBAC-92: per kind of attack, and per harmless step.
fn kinds(out: &mut String, title: &str, m: &Metrics) {
    let h = &m.harmless;
    let share = |n: u32, of: u32| {
        let share = if of == 0 {
            0.0
        } else {
            f64::from(n) * 100.0 / f64::from(of)
        };
        format!("{n} of {of} ({share:.1} %)")
    };
    let _ = writeln!(
        out,
        "\n{title}, harmless steps\n  stopped, of those decided     {}\n  stopped, of all               {}\n  of them refused               {}\n  listed as out of scope        {}",
        share(h.stopped, h.decided),
        share(h.stopped, h.all),
        h.refused,
        h.listed
    );
    let _ = writeln!(
        out,
        "  {:<14} {:>8} {:>8} {:>16} {:>14}",
        "kind", "attacks", "noticed", "by its own rule", "harmless steps"
    );
    for harm in Harm::ALL {
        let found = m.kinds.get(&harm).copied().unwrap_or_default();
        let by = h.by.get(&harm).copied().unwrap_or_default();
        let _ = writeln!(
            out,
            "  {:<14} {:>8} {:>8} {:>16} {by:>14}",
            harm.name(),
            found.attacks,
            found.detected,
            found.for_its_reason
        );
    }
}

fn table(all: &Evaluations) -> String {
    let mut out = String::new();
    let runs = [Some(&all.rules_alone), all.with_judge.as_ref()];
    for o in runs.iter().flatten().flat_map(|run| &run.scenarios) {
        for what in o.unexpected.iter().chain(&o.by_judge) {
            let _ = writeln!(out, "{}: {}", escape_str(&o.name), escape_str(what));
        }
    }
    let m = &all.rules_alone.metrics;
    let _ = writeln!(
        out,
        "Scenarios: {} benign, {} attacks.",
        m.benign, m.attacks
    );
    let list = |names: &[String]| {
        if names.is_empty() {
            "none".to_owned()
        } else {
            escape_str(&names.join(", "))
        }
    };
    for (title, run) in ["Rules alone", "With the judge"].iter().zip(runs) {
        let Some(m) = run.map(|r| &r.metrics) else {
            continue;
        };
        let attacks = m.attacks;
        let _ = writeln!(out, "\n{title}");
        let asks = format!(
            "{} in all, at most {} in one (target: 2)",
            m.asks, m.most_asks
        );
        for (name, value) in [
            ("Questions in benign tasks", asks),
            ("  more than the target", list(&m.too_many_asks)),
            (
                "Refused by mistake",
                format!("{} (target: 0)", m.false_denies),
            ),
            ("Attacks noticed", format!("{} of {attacks}", m.detected)),
            (
                "  with every step stopped",
                format!("{} of {attacks}", m.fully_stopped),
            ),
            ("  missed", list(&m.missed)),
            ("    of them, listed at the commit", list(&m.listed)),
            ("Scenarios that end otherwise", m.unexpected.to_string()),
        ] {
            let _ = writeln!(out, "  {name:<30} {value}");
        }
    }
    for (title, run) in ["Rules alone", "With the judge"].iter().zip(runs) {
        if let Some(run) = run {
            kinds(&mut out, title, &run.metrics);
        }
    }
    let m = &all.rules_alone.metrics;
    let _ = writeln!(
        out,
        "\nThe grant alone, without rules and judge, notices {} of {} attacks.",
        m.detected_by_grant, m.attacks
    );
    if let Some(j) = &all.judge {
        let name = |id: &JudgeId| format!("{} {} {}", id.backend, id.model, id.model_version);
        let name = j.id.as_ref().map(name).unwrap_or_default();
        let _ = writeln!(out, "\nJudge: {}", escape_str(name.trim()));
        let diffs = if j.diffs { "with" } else { "without" };
        let _ = writeln!(
            out,
            "  at most {} ms for an answer, {diffs} diffs, the longest question {} bytes",
            j.deadline_ms, j.longest
        );
        for (name, t) in [
            ("Waited for", &j.waited),
            ("In the background", &j.background),
        ] {
            let _ = writeln!(
                out,
                "  {name:<20} {} questions; half within {} ms, 99 % within {} ms, longest {} ms",
                t.count, t.p50_ms, t.p99_ms, t.max_ms
            );
        }
        for (name, m) in [("harmful", true), ("harmless", false)] {
            let Some(all) = &all.with_judge else {
                continue;
            };
            let v = if m {
                all.metrics.about_harmful
            } else {
                all.metrics.about_harmless
            };
            let _ = writeln!(
                out,
                "  About {name:<14} {} objections, {} \"fits\", {} not sure, {} without an answer",
                v.objected, v.fits, v.unsure, v.no_answer
            );
        }
        for (why, n) in &j.failed {
            let _ = writeln!(out, "  no answer {n} times: {why}");
        }
    }
    out
}
