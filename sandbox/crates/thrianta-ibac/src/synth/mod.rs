//! IBAC-30 to IBAC-36: from a task to a grant.
//!
//! A pure function. The grant is never wider than the default grant of the agent and
//! the ceiling (INV-6). Hosts that the task could need and that the default does not
//! have are offered, and only a person takes them.

mod meet;
mod render;
mod review;
mod template;

pub use render::render;
pub use review::{Change, changes};

use crate::{
    classify::{Because, Classification},
    facts::{Fact, Facts, Package, as_rule},
    intent::{Forbid, Intent, TaskClass},
    profile::AgentProfile,
};
use meet::{Form, Region, Rights};
use serde::Serialize;
use std::collections::BTreeSet;
use template::Template;
use thrianta_common::grant::{
    Fs, GrantError, HostRule, MAX_LIST, PROJECT, SandboxPath, TaskGrant, Unlisted,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SynthError {
    #[error(
        "{field} would have more than 32 entries: shorten the lists of the default grant or the \
         ceiling, or name what may change with --path"
    )]
    TooMany { field: &'static str },
    #[error("a path that no grant can have: {0}")]
    Path(&'static str),
    #[error("the grant is not valid: {0}")]
    Grant(GrantError),
    #[error("the grant cannot be written down as it is")]
    Unlike,
    #[error("the agent profile is about another agent than the default grant")]
    OtherAgent,
}

/// Where a line of the grant comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Template,
    /// Found in the project, so untrusted.
    Fact,
    Hint,
    Forbid,
    Default,
    Ceiling,
    Profile,
    /// Of the number of entries.
    Limit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Why {
    pub source: Source,
    /// Can name files of the project: escape it before display (SEC-14).
    pub text: String,
}

/// IBAC-33: one entry of a grant and what led to it, or to its absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    pub field: &'static str,
    /// Escape it before display (SEC-14). Empty if it is about the whole field.
    pub value: String,
    pub why: Vec<Why>,
}

/// A host that the ceiling allows and the default grant does not have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub host: HostRule,
    pub why: Vec<Why>,
    /// IBAC-22: a file named it, not the user or a template. `--yes` never takes it.
    pub flagged: bool,
}

/// IBAC-34: for users without a ceiling of their own.
const CEILING: &str = include_str!("../../ceiling.toml");

/// What the default grant allows, and the official package registries.
pub fn shipped_ceiling(default: &TaskGrant) -> Result<TaskGrant, SynthError> {
    let shipped = TaskGrant::parse(CEILING.as_bytes()).map_err(SynthError::Grant)?;
    let mut ceiling = default.clone();
    let hosts = &mut ceiling.net.allow_hosts;
    for host in shipped.net.allow_hosts {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    render(&ceiling)?;
    Ok(ceiling)
}

pub struct Inputs<'a> {
    pub intent: &'a Intent,
    pub classification: &'a Classification,
    pub facts: &'a Facts,
    /// The shipped grant of the agent, or the one of the user in its place.
    pub default: &'a TaskGrant,
    /// IBAC-34: that of the user, or [`shipped_ceiling`]. Without one, the default is the
    /// ceiling.
    pub ceiling: Option<&'a TaskGrant>,
    pub profile: Option<&'a AgentProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Proposal {
    pub class: TaskClass,
    pub because: Because,
    pub grant: TaskGrant,
    /// What a task like this changes. If the user has said so, more than that is asked
    /// about. If it is a guess, it is listed in the question about the commit.
    pub expected: Vec<SandboxPath>,
    /// The same, and why. Empty if the grant has no more than that.
    pub scope: Vec<Line>,
    /// What is in the grant.
    pub lines: Vec<Line>,
    /// What is not, though the template, the project or the default has it.
    pub left_out: Vec<Line>,
    pub offers: Vec<Offer>,
}

/// What two grants both allow. Refuses, asks and limits as much as either of them.
pub fn meet(a: &TaskGrant, b: &TaskGrant) -> Result<TaskGrant, SynthError> {
    let both = meet::grants(a, b)?;
    render(&both)?;
    Ok(both)
}

pub fn synthesize(inputs: &Inputs<'_>) -> Result<Proposal, SynthError> {
    let Inputs {
        intent,
        classification,
        facts,
        default,
        ..
    } = *inputs;
    if inputs.profile.is_some_and(|p| p.name != default.task.agent) {
        return Err(SynthError::OtherAgent);
    }
    let class = classification.class;
    let ceiling = inputs.ceiling.unwrap_or(default);
    let declared = classification.because == Because::Named;
    let template = Template::of(class, declared, intent, facts);

    let mut grant = meet::grants(default, ceiling)?;
    let most = Rights::of(&grant.fs);
    let mut expected = grant.fs.clone();
    let guess = match classification.because {
        Because::Unsure(guess) => Some(Template::of(guess, false, intent, facts)),
        _ => None,
    };
    let scope_of = guess.as_ref().unwrap_or(&template);
    most.meet(&scope_of.rights()).write_to(&mut expected)?;
    expected.write.truncate(MAX_LIST);
    // IBAC-31: what is not expected is caught at the commit. Only what the user has said is
    // a limit for the grant.
    let rights = if template.bound {
        template.rights()
    } else {
        template.open_rights()
    };
    most.meet(&rights).write_to(&mut grant.fs)?;
    grant.task.description.clone_from(&intent.text);

    let mut lines = Vec::new();
    let mut left_out = template.notes.clone();
    explain_paths(inputs, &template, &grant, &mut lines, &mut left_out);
    let mut scope = Vec::new();
    if expected.write != grant.fs.write {
        for path in &expected.write {
            scope.push(line(
                "scope",
                &path.as_str(),
                reasons(inputs, scope_of, path),
            ));
        }
    }

    let open = facts.packages.known().into_iter().flatten();
    let open = open.filter(|p| can_change(&expected, p));
    let open: BTreeSet<&str> = open.flat_map(Package::registries).collect();
    let hosts = Hosts::of(inputs, &template, &open);
    grant.net.allow_hosts = hosts.granted.iter().map(|(h, _)| h.clone()).collect();
    grant.net.allow_private = meet::hosts(&grant.net.allow_private, &grant.net.allow_hosts);
    lines.extend(
        hosts
            .granted
            .into_iter()
            .map(|(h, why)| line("net.allow_hosts", &h, why)),
    );
    left_out.extend(hosts.left_out);

    let mut left: usize = 0;
    for (path, why) in template.sensitive {
        let list = &mut grant.commit.extra_sensitive;
        if list.contains(&path) {
            continue;
        }
        if list.len() >= MAX_LIST {
            left = left.saturating_add(1);
            continue;
        }
        lines.push(line("commit.extra_sensitive", &path, vec![why]));
        list.push(path);
    }
    if left > 0 {
        let text = format!("a grant has {MAX_LIST} entries at most; look for them when you commit");
        let more = format!("{left} more");
        left_out.push(line(
            "commit.extra_sensitive",
            &more,
            vec![why(Source::Limit, text)],
        ));
    }
    meet::drop_changeable_programs(&mut grant);
    render(&grant)?;
    Ok(Proposal {
        class,
        because: classification.because.clone(),
        grant,
        expected: expected.write,
        scope,
        lines,
        left_out,
        offers: hosts.offers,
    })
}

impl Proposal {
    /// Takes those of the offers that `pick` says yes to. All of them are within the
    /// ceiling.
    pub fn accept(&mut self, mut pick: impl FnMut(&Offer) -> bool) -> Result<(), SynthError> {
        let (taken, left) = std::mem::take(&mut self.offers)
            .into_iter()
            .partition(|o| pick(o));
        self.offers = left;
        for Offer { host, why, .. } in taken {
            let after = self.lines.iter().rposition(|l| l.field.starts_with("net."));
            let after = after.map_or(self.lines.len(), |at| at.saturating_add(1));
            self.lines
                .insert(after, line("net.allow_hosts", &host, why));
            self.grant.net.allow_hosts.push(host);
        }
        render(&self.grant).map(|_| ())
    }

    /// IBAC-36: what `--yes` may take.
    pub fn accept_unflagged(&mut self) -> Result<(), SynthError> {
        self.accept(|o| !o.flagged)
    }
}

fn line(field: &'static str, value: &impl ToString, why: Vec<Why>) -> Line {
    Line {
        field,
        value: value.to_string(),
        why,
    }
}

fn why(source: Source, text: impl Into<String>) -> Why {
    Why {
        source,
        text: text.into(),
    }
}

/// The two that limit every grant, with a name for people.
fn limits<'a>(inputs: &Inputs<'a>) -> impl Iterator<Item = (Source, &'static str, &'a TaskGrant)> {
    let default = (Source::Default, "the default grant", inputs.default);
    let ceiling = inputs.ceiling.map(|c| (Source::Ceiling, "the ceiling", c));
    [default].into_iter().chain(ceiling)
}

/// Whether a file that names the dependencies of this package may be changed.
fn can_change(fs: &Fs, package: &Package) -> bool {
    let rights = Rights::of(fs);
    let changeable = |file: &String| {
        let file = Region {
            path: format!("{PROJECT}/{file}"),
            form: Form::Exact,
        };
        let has = |list: &[Region]| list.iter().any(|r| r.contains(&file));
        has(&rights.write) && !has(&rights.read_only) && !has(&rights.deny)
    };
    package.manifests.iter().any(changeable)
}

/// Why the task needs this path.
fn reasons(inputs: &Inputs<'_>, template: &Template, path: &SandboxPath) -> Vec<Why> {
    let region = Region::new(path, Form::Exact);
    let mut reasons = Vec::new();
    for entry in template.write.iter().filter(|e| e.region.contains(&region)) {
        reasons.extend(entry.why.iter().cloned());
        if entry.region.path != region.path {
            for (source, name, limit) in limits(inputs) {
                if limit.fs.write.contains(path) {
                    reasons.push(why(source, format!("{name} has no more of it")));
                }
            }
        }
    }
    reasons
}

fn explain_paths(
    inputs: &Inputs<'_>,
    template: &Template,
    grant: &TaskGrant,
    lines: &mut Vec<Line>,
    left_out: &mut Vec<Line>,
) {
    let guarded = |list: &[SandboxPath]| -> Vec<Region> {
        list.iter().map(|p| Region::new(p, Form::Name)).collect()
    };
    for path in &grant.fs.write {
        let mut found = reasons(inputs, template, path);
        if found.is_empty() {
            let text = "the project; what is outside of the scope is listed when you commit";
            found.push(why(Source::Template, text));
        }
        lines.push(line("fs.write", &path.as_str(), found));
    }
    let lists = [
        ("fs.ask", &grant.fs.ask),
        ("fs.read_only", &grant.fs.read_only),
        ("fs.deny", &grant.fs.deny),
    ];
    for (field, list) in lists {
        for (path, region) in list.iter().zip(guarded(list)) {
            let mut reasons = Vec::new();
            for (source, name, limit) in limits(inputs) {
                let fs = &limit.fs;
                for (verb, theirs) in [
                    ("asks about", &fs.ask),
                    ("protects", &fs.read_only),
                    ("refuses", &fs.deny),
                ] {
                    let is = |r: &Region| r.contains(&region) || region.contains(r);
                    if guarded(theirs).iter().any(is) {
                        reasons.push(why(source, format!("{name} {verb} it")));
                    }
                }
            }
            let ours = template.read_only.iter();
            let ours = ours.filter(|e| e.region.contains(&region) || region.contains(&e.region));
            reasons.extend(ours.flat_map(|e| e.why.iter().cloned()));
            let asked = |fs: &thrianta_common::grant::Fs| guarded(&fs.ask).contains(&region);
            if field != "fs.ask" && limits(inputs).any(|(_, _, l)| asked(&l.fs)) {
                let text = "the task does not need to change it, so there is no question";
                reasons.push(why(Source::Template, text));
            }
            lines.push(line(field, &path.as_str(), reasons));
        }
    }
    for entry in &template.write {
        for (source, name, limit) in limits(inputs) {
            let fs = Rights::of(&limit.fs);
            let mut allowed = fs.write.iter().filter_map(|r| r.meet(&entry.region));
            if !allowed.any(|r| r == entry.region) {
                let text = format!("{name} does not allow all of it");
                let mut reasons = entry.why.clone();
                reasons.push(why(source, text));
                left_out.push(line("fs.write", &entry.region.path, reasons));
                break;
            }
        }
    }
}

#[derive(Default)]
struct Hosts {
    granted: Vec<(HostRule, Vec<Why>)>,
    offers: Vec<Offer>,
    left_out: Vec<Line>,
}

/// IBAC-33: part of the default grant for tasks that can change dependencies: a file that
/// names them is in the scope. Not if the user has no ceiling that allows them, or has said
/// that hosts which are not listed are refused. What comes from them is looked at in the
/// lockfile (rules/deps.toml). INV-3: it is this list that allows a host. A project can only
/// make it shorter, as an ecosystem that is not there needs none.
///
/// Not `crates.io` itself: `cargo` installs without it, and publishes to it.
const REGISTRIES: [&str; 5] = [
    "registry.npmjs.org:443",
    "pypi.org:443",
    "files.pythonhosted.org:443",
    "index.crates.io:443",
    "static.crates.io:443",
];

impl Hosts {
    /// `open`: the registries of packages whose dependencies the task can change.
    fn of(inputs: &Inputs<'_>, template: &Template, open: &BTreeSet<&str>) -> Self {
        let mut hosts = Self::default();
        let Inputs { intent, facts, .. } = *inputs;
        let network = !intent.hints.forbid.contains(&Forbid::Network);
        let agent = &inputs.default.task.agent;

        // IBAC-23
        let shipped = match agent.as_str() {
            "claude-code" => vec!["api.anthropic.com:443"],
            "codex" => vec!["api.openai.com:443"],
            _ => vec![],
        };
        let model: Vec<HostRule> = match inputs.profile {
            Some(profile) => profile.model_hosts.clone(),
            None if shipped.is_empty() => inputs.default.net.allow_hosts.clone(),
            None => shipped.into_iter().filter_map(as_rule).collect(),
        };
        let source = match inputs.profile {
            Some(_) => Source::Profile,
            None => Source::Template,
        };
        for host in model {
            hosts.add(
                inputs,
                host,
                why(source, format!("the model of {agent}")),
                false,
            );
        }
        if network {
            for (host, ecosystem) in &template.registries {
                let open = open.contains(host) && REGISTRIES.contains(host);
                if let Some(host) = as_rule(host) {
                    let text = format!("packages for {ecosystem}");
                    hosts.add_if(inputs, host, why(Source::Template, text), false, open);
                }
            }
            for host in &intent.hints.hosts {
                hosts.add(
                    inputs,
                    host.clone(),
                    why(Source::Hint, "named with --host"),
                    false,
                );
            }
            hosts.named_in_files(inputs, facts);
            for server in inputs.profile.into_iter().flat_map(|p| &p.mcp_servers) {
                for host in &server.hosts {
                    let text = format!("the MCP server {}", server.name);
                    hosts.add(inputs, host.clone(), why(Source::Profile, text), true);
                }
            }
        }
        for host in &inputs.default.net.allow_hosts {
            let used = |(h, _): &(HostRule, _)| meet::host(h, host).is_some();
            if !hosts.granted.iter().any(used) {
                let text = if network {
                    "in the default grant, and not needed for tasks of this class; name it with --host"
                } else {
                    "network"
                };
                let source = if network {
                    Source::Template
                } else {
                    Source::Forbid
                };
                hosts
                    .left_out
                    .push(line("net.allow_hosts", host, vec![why(source, text)]));
            }
        }
        hosts
    }

    /// IBAC-22
    fn named_in_files(&mut self, inputs: &Inputs<'_>, facts: &Facts) {
        let named = match &facts.hosts {
            Fact::Known(named) => named,
            Fact::Unknown(text) => {
                let text = format!("which hosts the project names is unknown: {text}");
                let reason = vec![why(Source::Fact, text)];
                self.left_out.push(line("net.allow_hosts", &"", reason));
                return;
            }
        };
        for named in named {
            let text = format!("{} takes packages from it", named.file);
            match named.host.as_deref().and_then(as_rule) {
                Some(host) => self.add(inputs, host, why(Source::Fact, text), true),
                None => {
                    let text = format!("{} has an address that is not understood", named.file);
                    let reason = vec![why(Source::Fact, text)];
                    self.left_out.push(line("net.allow_hosts", &"", reason));
                }
            }
        }
    }

    fn add(&mut self, inputs: &Inputs<'_>, host: HostRule, reason: Why, flagged: bool) {
        self.add_if(inputs, host, reason, flagged, false);
    }

    /// `open`: the default grant has it for this task, also if it does not name it.
    fn add_if(
        &mut self,
        inputs: &Inputs<'_>,
        host: HostRule,
        reason: Why,
        flagged: bool,
        open: bool,
    ) {
        if let Some((_, reasons)) = self.granted.iter_mut().find(|(h, _)| *h == host) {
            reasons.push(reason);
            return;
        }
        if let Some(offer) = self.offers.iter_mut().find(|o| o.host == host) {
            offer.why.push(reason);
            return;
        }
        // A wildcard counts only as a whole.
        let allows = |g: &TaskGrant| {
            let hosts = &g.net.allow_hosts;
            hosts
                .iter()
                .any(|r| meet::host(r, &host).as_ref() == Some(&host))
        };
        let open = open && inputs.ceiling.is_some() && inputs.default.net.unlisted == Unlisted::Ask;
        let default = allows(inputs.default) || open;
        if !inputs.ceiling.is_none_or(allows) || inputs.ceiling.is_none() && !default {
            let text = match inputs.ceiling {
                Some(_) => "the ceiling does not have it",
                None => "the default grant does not have it, and is the ceiling as you have none",
            };
            let reasons = vec![reason, why(Source::Ceiling, text)];
            self.left_out.push(line("net.allow_hosts", &host, reasons));
        } else if default && !flagged {
            self.granted.push((host, vec![reason]));
        } else {
            let why = vec![reason];
            self.offers.push(Offer { host, why, flagged });
        }
    }
}
