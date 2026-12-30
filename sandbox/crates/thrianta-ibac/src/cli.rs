//! `policy synth`: shows what a task would get, and starts nothing. The program of
//! the sandbox calls [`main`] (IR-8 in `docs/INTERFACE_REQUESTS.md`).

use crate::{
    classify::Words,
    facts::{Limits, detect, scan},
    files::{self, CEILING, FileError},
    intent::{Forbid, Hints, Intent, MAX_TEXT, TaskClass},
    profile::{AgentProfile, MAX_PROFILE_BYTES},
    synth::{Inputs, Line, Offer, Proposal, changes, render, synthesize},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use thrianta_common::{
    escape::{ascii_json, escape_str},
    grant::{HostRule, PROJECT, SandboxPath},
};

pub const USAGE: &str = "\
policy synth --task TEXT --grant FILE [OPTION...]
    Shows which grant a task would get. Starts nothing and writes nothing.

    --task TEXT, --task-file FILE   what the agent is to do
    --grant FILE                    the default grant of the agent
    --project DIR                   default: this directory
    --ceiling FILE                  default: ~/.config/thrianta/ceiling.toml
    --agent-profile FILE            from thrianta's discovery
    --class CLASS                   review, docs, test, fix, refactor, feature, deps, general
    --path PATH                     may be changed; more than once
    --host HOST:PORT                may be connected to; more than once
    --forbid WHAT                   network, dependency_changes, deletes, ci_changes,
                                    git_history_rewrite; more than once
    --yes                           with the hosts that the ceiling allows, except those
                                    that only a file of the project names
    --toml, --json                  the grant alone, or everything, for programs
";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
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

fn parse(args: &[OsString]) -> Result<Args, String> {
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
    left_out: &'a [Line],
    offers: &'a [Offer],
    changes: Vec<crate::synth::Change>,
}

fn synth(args: Args, home: Option<&Path>, now: u64) -> Result<String, String> {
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
            let ceiling = files::grant(&path, &project).map_err(|e| show(&path, &e))?;
            Some(ceiling.ok_or(format!("{}: there is no such file", path.display()))?)
        }
        (None, Some(home)) => {
            let path = home.join(CEILING);
            files::grant(&path, &project).map_err(|e| show(&path, &e))?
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
        ceiling: ceiling.as_ref(),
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

/// The arguments after `policy`.
// This is where time and environment become inputs.
#[allow(clippy::disallowed_methods)]
pub fn main(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.map_or(0, |t| t.as_secs());
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let result = match args.split_first() {
        Some((command, rest)) if command == "synth" => match parse(rest) {
            Ok(args) => synth(args, home.as_deref(), now),
            Err(e) => {
                let _ = write!(err, "{}\n\n{USAGE}", escape_str(&e));
                return ExitCode::from(2);
            }
        },
        _ => {
            let _ = err.write_all(USAGE.as_bytes());
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(text) if out.write_all(text.as_bytes()).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(e) => {
            let _ = writeln!(err, "thrianta-sandbox: {}", escape_str(&e));
            ExitCode::from(1)
        }
    }
}
