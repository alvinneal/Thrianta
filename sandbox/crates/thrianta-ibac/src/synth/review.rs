//! IBAC-36: a proposal for people, and what differs between two grants.

use super::{Line, Proposal, Source, Why, render::binds};
use crate::classify::Because;
use serde::Serialize;
use std::fmt::Write as _;
use thrianta_common::{
    escape::escape_str,
    grant::{Net, TaskGrant, Unlisted},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub field: &'static str,
    /// Escape it before display (SEC-14).
    pub value: String,
    pub added: bool,
    /// The new grant could allow something that the old one does not.
    pub widens: bool,
}

/// What `new` has and `old` does not, and the other way round. `task` does not count.
#[must_use]
pub fn changes(old: &TaskGrant, new: &TaskGrant) -> Vec<Change> {
    let mut all = Vec::new();
    let mut list = |field, old: Vec<String>, new: Vec<String>, added_widens, removed_widens| {
        let gone = old.iter().filter(|v| !new.contains(v));
        let come = new.iter().filter(|v| !old.contains(v));
        let change = |value: &String, added, widens| Change {
            field,
            value: value.clone(),
            added,
            widens,
        };
        all.extend(gone.map(|v| change(v, false, removed_widens)));
        all.extend(come.map(|v| change(v, true, added_widens)));
    };
    let text = |all: &[thrianta_common::grant::SandboxPath]| -> Vec<String> {
        all.iter().map(|p| p.as_str().to_owned()).collect()
    };
    let names = |all: &[thrianta_common::grant::HostRule]| -> Vec<String> {
        all.iter().map(ToString::to_string).collect()
    };
    let (a, b) = (&old.fs, &new.fs);
    list("fs.read", text(&a.read), text(&b.read), true, false);
    list("fs.write", text(&a.write), text(&b.write), true, false);
    // An entry of these two gives something where nothing else does, and takes
    // something where more was allowed. So both directions count.
    list("fs.ask", text(&a.ask), text(&b.ask), true, true);
    list(
        "fs.read_only",
        text(&a.read_only),
        text(&b.read_only),
        true,
        true,
    );
    list("fs.deny", text(&a.deny), text(&b.deny), false, true);
    // What cannot be written down is refused elsewhere.
    let shown = |g| binds(g).unwrap_or_default();
    list("fs.extra_ro_binds", shown(old), shown(new), true, true);
    let (a, b) = (&old.exec, &new.exec);
    let mode = |e: &thrianta_common::grant::Exec| vec![format!("{:?}", e.mode).to_lowercase()];
    list("exec.mode", mode(a), mode(b), true, false);
    list("exec.allow", text(&a.allow), text(&b.allow), true, false);
    let one = |v: &dyn ToString| vec![v.to_string()];
    list(
        "exec.allow_workspace",
        one(&a.allow_workspace),
        one(&b.allow_workspace),
        b.allow_workspace,
        false,
    );
    list("exec.jit", text(&a.jit), text(&b.jit), true, false);
    let (a, b) = (&old.net, &new.net);
    list(
        "net.allow_hosts",
        names(&a.allow_hosts),
        names(&b.allow_hosts),
        true,
        false,
    );
    list(
        "net.allow_private",
        names(&a.allow_private),
        names(&b.allow_private),
        true,
        false,
    );
    let unlisted = |n: &Net| vec![format!("{:?}", n.unlisted).to_lowercase()];
    let asks = b.unlisted == Unlisted::Ask;
    list("net.unlisted", unlisted(a), unlisted(b), asks, false);
    list(
        "env.pass",
        old.env.pass.clone(),
        new.env.pass.clone(),
        true,
        false,
    );
    let (a, b) = (&old.limits, &new.limits);
    for (field, a, b) in [
        ("limits.memory_mb", a.memory_mb, b.memory_mb),
        ("limits.pids", a.pids, b.pids),
        ("limits.cpu_pct", a.cpu_pct, b.cpu_pct),
        ("limits.wall_clock_min", a.wall_clock_min, b.wall_clock_min),
        ("limits.tmp_mb", a.tmp_mb, b.tmp_mb),
        ("limits.upper_mb", a.upper_mb, b.upper_mb),
        (
            "commit.max_files",
            old.commit.max_files,
            new.commit.max_files,
        ),
    ] {
        list(field, one(&a), one(&b), b > a, false);
    }
    let (a, b) = (&old.commit, &new.commit);
    list(
        "commit.max_bytes",
        one(&a.max_bytes),
        one(&b.max_bytes),
        b.max_bytes > a.max_bytes,
        false,
    );
    list(
        "commit.extra_sensitive",
        a.extra_sensitive.clone(),
        b.extra_sensitive.clone(),
        false,
        true,
    );
    let (a, b) = (&old.options, &new.options);
    list(
        "options.nested_userns",
        one(&a.nested_userns),
        one(&b.nested_userns),
        b.nested_userns,
        false,
    );
    let token = |o: &thrianta_common::grant::Options| {
        vec![format!("{:?}", o.honeytoken_action).to_lowercase()]
    };
    let alert = b.honeytoken_action == thrianta_common::grant::HoneytokenAction::Alert;
    list(
        "options.honeytoken_action",
        token(a),
        token(b),
        alert,
        false,
    );
    list(
        "options.ask_timeout_s",
        one(&a.ask_timeout_s),
        one(&b.ask_timeout_s),
        b.ask_timeout_s > a.ask_timeout_s,
        false,
    );
    all
}

fn reasons(why: &[Why]) -> String {
    let mut all: Vec<String> = Vec::new();
    for w in why {
        let who = match w.source {
            Source::Template => "",
            Source::Fact => "project: ",
            Source::Hint => "you: ",
            Source::Forbid => "forbidden: ",
            Source::Default | Source::Ceiling | Source::Limit => "limit: ",
            Source::Profile => "agent: ",
        };
        let text = format!("{who}{}", escape_str(&w.text));
        if !all.contains(&text) {
            all.push(text);
        }
    }
    all.join("; ")
}

fn section(out: &mut String, title: &str, lines: &[Line]) {
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title}");
    let value = |l: &Line| escape_str(&l.value);
    let width = |s: String| s.chars().count();
    let wide = lines
        .iter()
        .map(|l| width(value(l)))
        .filter(|w| *w <= 44)
        .max();
    let wide = wide.unwrap_or_default();
    for l in lines {
        let _ = writeln!(
            out,
            "  {:<22} {:<wide$}  {}",
            l.field,
            value(l),
            reasons(&l.why)
        );
    }
}

impl Proposal {
    /// For a terminal, and safe for it (SEC-14). `default` is what it is compared
    /// with.
    #[must_use]
    pub fn review(&self, default: &TaskGrant) -> String {
        let mut out = String::new();
        let class = format!("{:?}", self.class).to_lowercase();
        let because = match &self.because {
            Because::Named => "you named it".to_owned(),
            Because::Words => "by the words of the task".to_owned(),
            Because::Unsure(guess) => {
                let guess = format!("{guess:?}").to_lowercase();
                format!(
                    "not clear: it could be {guess}, and what {guess} does not need is listed when \
                     you commit; --class or --kind settles it"
                )
            }
            Because::Nothing => "nothing in the task speaks for another".to_owned(),
        };
        let _ = writeln!(out, "Task class: {class} ({because})");
        section(&mut out, "The agent gets:", &self.lines);
        let writes = !self.grant.fs.write.is_empty() || !self.grant.fs.ask.is_empty();
        if !writes {
            out.push_str("  It can read the project and change nothing in it.\n");
        }
        section(
            &mut out,
            "The scope of the task. Changes outside of it are listed apart when you commit:",
            &self.scope,
        );
        section(&mut out, "It does not get:", &self.left_out);

        let (flagged, plain): (Vec<_>, Vec<_>) = self.offers.iter().partition(|o| o.flagged);
        for (title, offers) in [
            ("It may need, and your ceiling allows:", plain),
            (
                "Named by files, not by you. Say yes only if you know the host (--yes does not):",
                flagged,
            ),
        ] {
            let line = |o: &&super::Offer| Line {
                field: "net.allow_hosts",
                value: o.host.to_string(),
                why: o.why.clone(),
            };
            section(
                &mut out,
                title,
                &offers.iter().map(line).collect::<Vec<_>>(),
            );
        }

        let changes = changes(default, &self.grant);
        if !changes.is_empty() {
            out.push_str("\nCompared with the default grant:\n");
        }
        for c in changes {
            let sign = if c.added { '+' } else { '-' };
            let _ = writeln!(out, "  {sign} {} {}", c.field, escape_str(&c.value));
        }
        out
    }
}
