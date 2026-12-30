//! IBAC-81: a decision, for people. Everything that is not ours is escaped (SEC-14),
//! also what a record says is escaped already: a log can come from anywhere.

use crate::{
    combine::Influence,
    decision::{Outcome, Tightening},
    evidence::{Answer, Evidence, Resolution},
    judge::JudgeOutput,
    request::{ChangeKind, FileAction, Request},
    rules::Rules,
    run::Context,
    verdict::Verdict,
};
use std::fmt::{self, Write as _};
use thrianta_common::{
    escape::{DEFAULT_MAX, escape, escape_str},
    ipc::Scope,
};

/// Text of a record that should be escaped. If it is not, it is now.
fn recorded(text: &str) -> String {
    // An escape has a backslash, which would be doubled.
    let plain = text.replace('\\', "");
    if escape(plain.as_bytes(), usize::MAX) == plain {
        text.to_owned()
    } else {
        escape_str(text)
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |path: &[u8]| escape(path, DEFAULT_MAX);
        match self {
            Self::File { action, path, .. } => {
                let verb = match action {
                    FileAction::Read => "read",
                    FileAction::Write => "write",
                    FileAction::Create => "create",
                    FileAction::Delete => "delete",
                    FileAction::Rename => "rename",
                    FileAction::Chmod => "change the mode of",
                };
                write!(f, "{verb} {}", show(&path.0))
            }
            Self::Exec { path } => write!(f, "run {}", show(&path.0)),
            Self::Egress { target, public } => {
                let private = if *public { "" } else { ", a private address" };
                write!(f, "connect to {target}{private}")
            }
            Self::Commit { path, kind, .. } => {
                let verb = match kind {
                    ChangeKind::Deleted => "delete",
                    ChangeKind::File | ChangeKind::Directory => "change",
                    ChangeKind::Symlink => "make the link",
                };
                write!(f, "in the project, {verb} {}", show(&path.0))
            }
            Self::Whole { changed, deleted } => write!(
                f,
                "commit {changed} changes to the project, with {deleted} deleted files"
            ),
        }
    }
}

fn outcome(of: Outcome) -> &'static str {
    match of {
        Outcome::Allow => "allow",
        Outcome::Ask => "ask",
        Outcome::Deny => "deny",
    }
}

fn model(evidence: &Evidence) -> String {
    let Some(testimony) = evidence.judge() else {
        return "none was asked".into();
    };
    let id = &testimony.id;
    let name = format!("{} {} {}", id.backend, id.model, id.model_version);
    let name = escape_str(name.trim());
    let said = match testimony.output() {
        Ok(output) => {
            let judgement = output.judgement();
            let reason = JudgeOutput::untrusted_reason(&output);
            let verdict = match judgement.verdict {
                Verdict::Consistent => "this fits the task",
                Verdict::Inconsistent => "this does not fit the task",
                Verdict::Unsure => "not sure",
            };
            let sure = judgement.confidence.percent();
            format!("{verdict} ({sure} % sure): \"{}\"", escape_str(reason))
        }
        Err(e) => format!("no answer that can be used: {e}"),
    };
    let effect = match evidence.result().influence {
        Influence::None => "no effect",
        Influence::Escalated(Tightening::Ask) => "so you are asked",
        Influence::Escalated(Tightening::Deny) => "so it is refused",
        Influence::Advice => "shown as advice, as the rules are as strict already",
        Influence::Muted => "no effect, as it has objected too often; it may be manipulated",
        Influence::Doubt => "so you are asked, as the strict mode is on",
    };
    format!("{name}: {said}; {effect}")
}

/// `context`: what was in force. `answer`: to this decision.
#[must_use]
pub fn explain(
    evidence: &Evidence,
    context: Option<&Context>,
    answer: Option<&Resolution>,
    rules: &Rules,
) -> String {
    let mut out = String::new();
    let mut line = |name: &str, text: &str| {
        let _ = writeln!(out, "  {name:<10} {text}");
    };
    line("Request", &evidence.request().to_string());
    let class = serde_json::to_value(evidence.basis.class).unwrap_or_default();
    let class = class.as_str().unwrap_or_default();
    if let Some(context) = context {
        let task = format!("{} ({class})", escape_str(&context.intent.text));
        line("Task", &task);
    } else {
        line("Task", &format!("not in the log ({class})"));
    }
    for reason in evidence.d0().reasons() {
        let id = recorded(&reason.rule);
        let ours = rules.iter().find(|r| r.id == reason.rule);
        let version = ours.map(|r| format!(" ({:?})", r.severity).to_lowercase());
        let version = version.unwrap_or_default();
        line(outcome(reason.outcome), &recorded(&reason.text));
        line("", &format!("rule {id}{version}"));
    }
    line("Model", &model(evidence));
    let answered = match (evidence.standing, answer.map(|a| a.answer)) {
        (Some(s), _) => format!(
            "user {} had said yes to this for the whole task, in decision {}",
            s.uid, s.number
        ),
        (None, Some(Answer::Approved { uid, scope })) => {
            let scope = match scope {
                Scope::Once => "once",
                Scope::Task => "for the whole task",
            };
            format!("user {uid} said yes, {scope}")
        }
        (None, Some(Answer::Refused { uid })) => format!("user {uid} said no"),
        (None, Some(Answer::TimedOut)) => "nobody answered in time, so it was refused".into(),
        (None, None) if evidence.outcome() == Outcome::Ask => "not in the log".into(),
        (None, None) => "nobody was asked".into(),
    };
    line("Answer", &answered);
    let short = |text: String| text.get(..12).map(String::from).unwrap_or(text);
    let basis = &evidence.basis;
    let packs = basis.rule_packs.iter();
    let packs: Vec<_> = packs
        .map(|(name, v)| format!("{} {}", escape_str(name), v.version))
        .collect();
    let force = format!(
        "grant {}, generation {}; rules {}",
        short(basis.grant.to_string()),
        basis.generation,
        packs.join(", ")
    );
    line("In force", &force);
    if !evidence.holds() {
        line("WARNING", "this record does not agree with itself");
    }
    format!(
        "Decision {} of sandbox {}: {}\n{out}",
        evidence.number,
        evidence.sandbox_id,
        outcome(evidence.outcome())
    )
}
