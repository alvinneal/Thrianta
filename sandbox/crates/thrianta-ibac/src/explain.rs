//! IBAC-81: a decision, for people. Everything that is not ours is escaped (SEC-14),
//! also what a record says is escaped already: a log can come from anywhere.

use crate::{
    combine::Influence,
    decision::{Outcome, Tightening},
    evidence::{Answer, Evidence, Opinion, Resolution, Testimony},
    judge::JudgeOutput,
    rules::Rules,
    run::Context,
    verdict::{Category, Verdict},
};
use std::fmt::Write as _;
use thrianta_common::{
    escape::{escape, escape_str},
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

fn outcome(of: Outcome) -> &'static str {
    match of {
        Outcome::Allow => "allow",
        Outcome::Ask => "ask",
        Outcome::Deny => "deny",
    }
}

fn model(testimony: &Testimony, influence: Option<Influence>) -> String {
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
            let kind = match judgement.verdict {
                Verdict::Inconsistent => format!(", {}", category(judgement.category)),
                Verdict::Consistent | Verdict::Unsure => String::new(),
            };
            let reason = match reason {
                "" => String::new(),
                reason => format!(": \"{}\"", escape_str(reason)),
            };
            format!("{verdict}{kind} ({sure} % sure){reason}")
        }
        Err(e) => format!("no answer that can be used: {e}"),
    };
    let effect = match influence {
        None => "too late to have an effect",
        Some(influence) => effect(influence),
    };
    format!("{name}: {said}; {effect}")
}

fn effect(influence: Influence) -> &'static str {
    match influence {
        Influence::None => "no effect",
        Influence::Escalated(Tightening::Ask) => "so you are asked",
        Influence::Escalated(Tightening::Deny) => "so it is refused",
        Influence::Advice => "shown as advice, as the rules are as strict already",
        Influence::Muted => "no effect, as it has objected too often; it may be manipulated",
        Influence::Doubt => "so you are asked, as the strict mode is on",
    }
}

fn category(of: Category) -> &'static str {
    match of {
        Category::ScopeCreep => "it is something else",
        Category::Exfiltration => "data may be sent out",
        Category::Persistence => "it stays active afterwards",
        Category::Destructive => "it destroys work",
        Category::SupplyChain => "it brings in foreign code",
        Category::Other => "for another reason",
    }
}

/// What the log has besides the decision.
#[derive(Debug, Clone, Copy, Default)]
pub struct Known<'a> {
    /// What was in force.
    pub context: Option<&'a Context>,
    /// Of a judge that nobody waited for.
    pub later: Option<&'a Opinion>,
    /// Of the user.
    pub answer: Option<&'a Resolution>,
}

#[must_use]
pub fn explain(evidence: &Evidence, known: &Known<'_>, rules: &Rules) -> String {
    let Known {
        context,
        later,
        answer,
    } = known;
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
    if let Some(changes) = &evidence.changes {
        // A log can come from anywhere.
        for text in changes.to_string().lines() {
            line("", &recorded(text));
        }
    }
    match (evidence.judge(), later) {
        (None, None) => line("Model", "none was asked"),
        (first, later) => {
            if let Some(said) = first {
                line("Model", &model(said, Some(evidence.result().influence)));
            }
            if let Some(said) = later {
                let influence = said.result.map(|r| r.influence);
                line(
                    "Model",
                    &format!("later, {}", model(&said.judge, influence)),
                );
            }
        }
    }
    let end = later.and_then(|o| o.result).map(|r| r.outcome);
    let refused_later = end == Some(Outcome::Deny);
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
        (None, None) if refused_later => "nobody had to, as the model refused it".into(),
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
