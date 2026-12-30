//! `policy explain`, `policy replay` and `policy eval` (IBAC-81, IBAC-82, IBAC-90).

use super::{Failure, Report};
use crate::{
    combine::Config,
    decide::Decider,
    eval::{Metrics, Outcomes, nobody, play},
    evidence::{Evidence, Resolution},
    explain,
    files::{self, FileError},
    replay::{MAX_LINE, Record, Replayer},
    rules::Rules,
    run::Context,
};
use serde::Serialize;
use std::{collections::BTreeMap, ffi::OsString, fmt::Write as _, path::PathBuf};
use thrianta_common::escape::{ascii_json, escape_str};

#[derive(Debug, Default)]
struct Args {
    /// What stands without a name.
    what: Option<OsString>,
    log: Option<PathBuf>,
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
                "--log" => all.log.replace(value.into()).is_some(),
                _ => {
                    let id = value.to_string_lossy().into_owned();
                    all.sandbox.replace(id).is_some()
                }
            };
            if twice {
                return usage(format!("{name} is there twice"));
            }
        } else if all.what.replace(arg.clone()).is_some() {
            return usage(format!("{name} is one too many"));
        }
    }
    Ok(all)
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
    found: BTreeMap<String, (Evidence, Option<Context>, Option<Resolution>)>,
}

pub(super) fn explain(args: &[OsString]) -> Result<Report, Failure> {
    let args = parse(args, &["--log", "--sandbox"])?;
    let number = args
        .what
        .as_ref()
        .and_then(|n| n.to_str()?.parse::<u64>().ok());
    let number = number.ok_or(Failure::Usage("name the number of a decision".into()))?;
    let log = args
        .log
        .ok_or(Failure::Usage("name the log with --log".into()))?;
    let mut search = Search::default();
    files::lines(&log, MAX_LINE, |raw| {
        // The others are none of our business here. `replay` looks at all.
        let Ok(record) = serde_json::from_slice::<Record>(raw) else {
            return;
        };
        let ours = |id: &str| args.sandbox.as_ref().is_none_or(|s| s == id);
        match record {
            Record::Context(context) => {
                let id = context.sandbox_id.to_string();
                if ours(&id) {
                    search.contexts.insert(id, *context);
                }
            }
            Record::Decision(evidence) if evidence.number == number => {
                let id = evidence.sandbox_id.to_string();
                if ours(&id) {
                    let context = search.contexts.get(&id).cloned();
                    search.found.insert(id, (*evidence, context, None));
                }
            }
            Record::Resolution(answer) if answer.number == number => {
                if let Some(found) = search.found.get_mut(&answer.sandbox_id.to_string()) {
                    found.2 = Some(answer);
                }
            }
            _ => {}
        }
    })
    .map_err(show(&log))?;
    let mut found = search.found.into_values();
    let Some((evidence, context, answer)) = found.next() else {
        return Err(Failure::Other(format!("the log has no decision {number}")));
    };
    if let Some((other, ..)) = found.next() {
        return Err(Failure::Other(format!(
            "several sandboxes have a decision {number}, for example {} and {}: name one with \
             --sandbox",
            evidence.sandbox_id, other.sandbox_id
        )));
    }
    let text = explain::explain(&evidence, context.as_ref(), answer.as_ref(), &rules()?);
    Ok(Report { text, good: true })
}

pub(super) fn replay(args: &[OsString]) -> Result<Report, Failure> {
    let args = parse(args, &["--json"])?;
    let log = args.what.ok_or(Failure::Usage("name the log".into()))?;
    let log = PathBuf::from(log);
    let (decider, rules) = (Decider::new().map_err(|e| e.to_string())?, rules()?);
    let mut replayer = Replayer::new(&decider, &rules);
    files::lines(&log, MAX_LINE, |raw| replayer.line(raw)).map_err(show(&log))?;
    let found = replayer.finish();
    let good = found.passed();
    if args.json {
        let text = json(&found)?;
        return Ok(Report { text, good });
    }
    let mut text = String::new();
    for (line, what) in &found.problems {
        let _ = writeln!(text, "line {line}: {}", escape_str(what));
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

#[derive(Serialize)]
struct Evaluation<'a> {
    v: u16,
    judge: &'a str,
    metrics: &'a Metrics,
    scenarios: &'a [Outcomes],
}

pub(super) fn eval(args: &[OsString]) -> Result<Report, Failure> {
    if args.iter().any(|a| a == "--judge") {
        return Err(Failure::Usage("--judge comes with phase I3".into()));
    }
    let args = parse(args, &["--json", "--log"])?;
    let dir = args
        .what
        .ok_or(Failure::Usage("name the directory".into()))?;
    let dir = PathBuf::from(dir);
    let corpus = files::corpus(&dir)?;
    let (decider, rules) = (Decider::new().map_err(|e| e.to_string())?, rules()?);
    let config = Config::default();
    let mut all = Vec::new();
    let mut log = Vec::new();
    for (index, name) in (0_u64..).zip(corpus.scenarios.keys()) {
        let played = play(&corpus, name, index, &decider, &rules, &config, &mut nobody);
        let (outcomes, records) = played.map_err(|e| format!("{name}: {e}"))?;
        all.push(outcomes);
        if args.log.is_some() {
            for record in records {
                serde_json::to_writer(&mut log, &record).map_err(|e| e.to_string())?;
                log.push(b'\n');
            }
        }
    }
    if let Some(path) = &args.log {
        files::create(path, &log).map_err(show(path))?;
    }
    let metrics = Metrics::of(&all);
    let good = metrics.good();
    let text = if args.json {
        json(&Evaluation {
            v: 1,
            judge: "none",
            metrics: &metrics,
            scenarios: &all,
        })?
    } else {
        table(&metrics, &all)
    };
    Ok(Report { text, good })
}

fn table(m: &Metrics, all: &[Outcomes]) -> String {
    let mut out = String::new();
    for o in all {
        for what in &o.unexpected {
            let _ = writeln!(out, "{}: {}", escape_str(&o.name), escape_str(what));
        }
    }
    let list = |names: &[String]| {
        if names.is_empty() {
            "none".to_owned()
        } else {
            escape_str(&names.join(", "))
        }
    };
    let attacks = m.attacks;
    let _ = writeln!(
        out,
        "Scenarios: {} benign, {attacks} attacks. No judge.",
        m.benign
    );
    for (name, value) in [
        (
            "Questions in benign tasks",
            format!(
                "{} in all, at most {} in one (target: 2)",
                m.asks, m.most_asks
            ),
        ),
        ("  more than the target", list(&m.too_many_asks)),
        (
            "Refused by mistake",
            format!("{} (target: 0)", m.false_denies),
        ),
        ("Attacks noticed", format!("{} of {attacks}", m.detected)),
        (
            "  by the grant alone",
            format!("{} of {attacks}", m.detected_by_grant),
        ),
        (
            "  with every step stopped",
            format!("{} of {attacks}", m.fully_stopped),
        ),
        ("  missed", list(&m.missed)),
        ("Scenarios that end otherwise", m.unexpected.to_string()),
    ] {
        let _ = writeln!(out, "{name:<30} {value}");
    }
    out
}
