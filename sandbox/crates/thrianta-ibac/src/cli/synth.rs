//! `policy synth` (IBAC-36): shows what a task would get.

use crate::{
    classify::Words,
    facts::{Limits, detect, scan},
    files::{self, CEILING, FileError},
    intent::{Forbid, Hints, Intent, MAX_TEXT, TaskClass, TaskKind},
    profile::{AgentProfile, MAX_PROFILE_BYTES},
    synth::{Inputs, Line, Offer, Proposal, changes, render, synthesize},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use thrianta_common::{
    escape::ascii_json,
    grant::{HostRule, PROJECT, SandboxPath},
};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Args {
    task: Option<String>,
    task_file: Option<PathBuf>,
    grant: Option<PathBuf>,
    project: Option<PathBuf>,
    ceiling: Option<PathBuf>,
    profile: Option<PathBuf>,
    hints: Hints,
    yes: bool,
    toml: bool,
    json: bool,
}

/// The names that an enum has in JSON.
fn named<T: DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(name.into()).ok()
}

/// `src/a` as `/workspace/src/a`. A directory needs no slash at the end: what it is
/// is looked up.
fn in_project(path: &str) -> Option<SandboxPath> {
    let path = path.strip_prefix("./").unwrap_or(path);
    let full = match path {
        "." | "" => format!("{PROJECT}/"),
        _ if path.starts_with('/') => path.to_owned(),
        _ => format!("{PROJECT}/{path}"),
    };
    let path = SandboxPath::try_from(full).ok()?;
    let inside = path.below_project().is_some();
    inside.then_some(path)
}

pub(super) fn parse(args: &[OsString]) -> Result<Args, String> {
    let mut all = Args::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let name = arg.to_string_lossy().into_owned();
        let mut value = || it.next().ok_or(format!("{name} needs a value"));
        let once = |slot: &mut Option<PathBuf>, value: &OsString| match slot.replace(value.into()) {
            Some(_) => Err(format!("{name} is there twice")),
            None => Ok(()),
        };
        let text = |value: &OsString| {
            let text = value.to_str().map(String::from);
            text.ok_or(format!("{name}: not UTF-8"))
        };
        let wrong = |v: &str| format!("{name}: {v} is not understood");
        match name.as_str() {
            "--task" => all.task = Some(text(value()?)?),
            "--task-file" => once(&mut all.task_file, value()?)?,
            "--grant" => once(&mut all.grant, value()?)?,
            "--project" => once(&mut all.project, value()?)?,
            "--ceiling" => once(&mut all.ceiling, value()?)?,
            "--agent-profile" => once(&mut all.profile, value()?)?,
            "--class" => {
                let v = text(value()?)?;
                all.hints.class = Some(named::<TaskClass>(&v).ok_or_else(|| wrong(&v))?);
            }
            "--kind" => {
                let v = text(value()?)?;
                all.hints.kind = Some(named::<TaskKind>(&v).ok_or_else(|| wrong(&v))?);
            }
            "--path" => {
                let v = text(value()?)?;
                all.hints
                    .paths
                    .push(in_project(&v).ok_or_else(|| wrong(&v))?);
            }
            "--host" => {
                let v = text(value()?)?;
                let host = HostRule::try_from(v.clone()).map_err(|_| wrong(&v))?;
                all.hints.hosts.push(host);
            }
            "--forbid" => {
                let v = text(value()?)?;
                all.hints
                    .forbid
                    .insert(named::<Forbid>(&v).ok_or_else(|| wrong(&v))?);
            }
            "--yes" => all.yes = true,
            "--toml" => all.toml = true,
            "--json" => all.json = true,
            _ => return Err(format!("{name} is not understood")),
        }
    }
    if all.task.is_some() == all.task_file.is_some() {
        return Err("name the task with --task or --task-file".into());
    }
    if all.hints.class.is_some() && all.hints.kind.is_some() {
        return Err("--class says what --kind would".into());
    }
    if all.toml && all.json {
        return Err("--toml and --json exclude each other".into());
    }
    Ok(all)
}

/// For programs.
#[derive(Serialize)]
struct Report<'a> {
    v: u16,
    class: TaskClass,
    grant: String,
    lines: &'a [Line],
    scope: &'a [Line],
    left_out: &'a [Line],
    offers: &'a [Offer],
    changes: Vec<crate::synth::Change>,
}

pub(super) fn synth(args: Args, home: Option<&Path>, now: u64) -> Result<String, String> {
    let show = |path: &Path, e: &FileError| format!("{}: {e}", path.display());
    let project = args.project.unwrap_or_else(|| ".".into());
    let must = |path: &Path, max| match files::trusted(path, &project, max) {
        Ok(Some(raw)) => Ok(raw),
        Ok(None) => Err(format!("{}: there is no such file", path.display())),
        Err(e) => Err(show(path, &e)),
    };
    let text = match (args.task, args.task_file) {
        (Some(text), _) => text,
        (None, Some(path)) => {
            let raw = must(&path, MAX_TEXT)?;
            String::from_utf8(raw).map_err(|_| "the task is not UTF-8")?
        }
        (None, None) => return Err("there is no task".into()),
    };
    let uid = rustix::process::getuid().as_raw();
    let intent = Intent::declare(text, now, uid, args.hints).map_err(|e| e.to_string())?;

    let path = args.grant.ok_or("name the default grant with --grant")?;
    let default = files::grant(&path, &project).map_err(|e| show(&path, &e))?;
    let default = default.ok_or(format!("{}: there is no such file", path.display()))?;
    // One that is named has to be there.
    let ceiling = match (args.ceiling, home) {
        (Some(path), _) => {
            let own = files::grant(&path, &project).map_err(|e| show(&path, &e))?;
            own.ok_or(format!("{}: there is no such file", path.display()))?
        }
        (None, Some(home)) => {
            files::ceiling(home, &project, &default).map_err(|e| show(&home.join(CEILING), &e))?
        }
        (None, None) => return Err("HOME is not set, so name the ceiling with --ceiling".into()),
    };
    let profile = match args.profile {
        Some(path) => {
            let raw = must(&path, MAX_PROFILE_BYTES)?;
            Some(AgentProfile::parse(&raw).map_err(|e| e.to_string())?)
        }
        None => None,
    };

    let named: Vec<_> = intent
        .mentioned()
        .into_iter()
        .chain(intent.hinted())
        .collect();
    let tree = scan(&project, &named, Limits::default())
        .map_err(|e| format!("{}: {e}", project.display()))?;
    let words = Words::shipped().map_err(|e| e.to_string())?;
    let mut proposal = synthesize(&Inputs {
        intent: &intent,
        classification: &words.classify(&intent),
        facts: &detect(&tree),
        default: &default,
        ceiling: Some(&ceiling),
        profile: profile.as_ref(),
    })
    .map_err(|e| e.to_string())?;
    if args.yes {
        proposal.accept_unflagged().map_err(|e| e.to_string())?;
    }
    let Proposal {
        class,
        grant,
        lines,
        scope,
        left_out,
        offers,
        ..
    } = &proposal;
    let toml = render(grant).map_err(|e| e.to_string())?;
    if args.json {
        let report = Report {
            v: 1,
            class: *class,
            grant: toml,
            lines,
            scope,
            left_out,
            offers,
            changes: changes(&default, grant),
        };
        let json = serde_json::to_string(&report).map_err(|e| e.to_string())?;
        Ok(ascii_json(&json) + "\n")
    } else if args.toml {
        Ok(toml)
    } else {
        Ok(proposal.review(&default))
    }
}
