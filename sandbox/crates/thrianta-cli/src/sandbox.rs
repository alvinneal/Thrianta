//! `run`, `ls`, `events`, `kill`, `tighten`, `resume` and `diff`.

use crate::{
    commit::{below, lines},
    kind, preset, print,
};
use rustix::fs::FileType;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use thrianta_common::{
    escape::{ascii_json, escape, escape_str},
    grant::{MAX_UPPER_MB, SandboxPath, TaskGrant, TaskKind},
    ipc::{Request, Response, Tighten},
};
use thrianta_engine::Declared;
use thrianta_run::{Client, Snapshot, Task, Tightener, What, read_grant, run_observed};

/// POL-02: read the project, and nothing else.
const DEFAULT_GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"unnamed\"\n";

/// The arguments of `run`.
#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs<'a> {
    isolate: bool,
    grant: Option<PathBuf>,
    kind: Option<TaskKind>,
    project: PathBuf,
    command: &'a [OsString],
}

/// Everything after `--` belongs to the command.
pub fn run_args(args: &[OsString]) -> Option<RunArgs<'_>> {
    let end = args.iter().position(|a| a == "--")?;
    let (options, rest) = args.split_at_checked(end)?;
    let command = rest.get(1..).filter(|c| !c.is_empty())?;
    let (mut isolate, mut grant, mut project, mut kind) = (true, None, None, None);
    let mut it = options.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--no-isolate") if isolate => isolate = false,
            Some("--grant") if grant.is_none() => grant = Some(PathBuf::from(it.next()?)),
            Some("--project") if project.is_none() => project = Some(PathBuf::from(it.next()?)),
            Some("--kind") if kind.is_none() => {
                kind = Some(TaskKind::named(it.next()?.to_str()?)?);
            }
            _ => return None,
        }
    }
    // Nothing is blocked then, so it would promise too much.
    if !isolate && kind.is_some() {
        return None;
    }
    Some(RunArgs {
        isolate,
        grant,
        kind,
        project: project.unwrap_or_else(|| ".".into()),
        command,
    })
}

/// Isolated or not at all: if the sandbox cannot be built, the agent does not
/// start. Only `--no-isolate` runs it without one.
pub fn run(args: &RunArgs<'_>) -> ExitCode {
    // `--no-isolate` enforces nothing, so there is nothing to choose.
    let preset = match args.grant {
        None if args.isolate => preset::of(args.command).transpose(),
        _ => Ok(None),
    };
    let preset = match preset {
        Ok(preset) => preset,
        Err(e) => {
            eprintln!("thrianta-sandbox: {}", e);
            return ExitCode::from(125);
        }
    };
    let (grant, command) = match (preset, &args.grant) {
        (Some(p), _) => {
            eprintln!(
                "thrianta-sandbox: with the rules for Claude Code that come with this program. To see or\n\
                 change them: thrianta-sandbox grant"
            );
            (Ok(p.grant), p.command)
        }
        (None, Some(path)) => (read_grant(path, &args.project), args.command.to_vec()),
        (None, None) => (Ok(DEFAULT_GRANT.to_owned()), args.command.to_vec()),
    };
    let result = grant.map_err(|e| e.to_string()).and_then(|grant| {
        if args.isolate {
            let grant = kind::settle(grant, args.kind)?;
            let outcome = thrianta_run::run(&Task {
                declared: declared(&grant)?,
                grant,
                project: &args.project,
                command: &command,
            });
            outcome.map(|o| o.code).map_err(|e| e.to_string())
        } else {
            run_observed(&grant, args.command).map_err(|e| e.to_string())
        }
    });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("thrianta-sandbox: {}", escape_str(&e));
            ExitCode::from(125)
        }
    }
}

/// IR-11: what the engine has to know besides the grant. Without a declared task, only which
/// hosts are the agent's model: what goes there is the work itself.
fn declared(grant: &str) -> Result<String, String> {
    let read = |text: &str| TaskGrant::parse(text.as_bytes()).map_err(|e| e.to_string());
    let (grant, shipped) = (read(grant)?, read(preset::CLAUDE_CODE)?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let uid = thrianta_sys::euid();
    let new = Declared::nothing(&grant, now.map_or(0, |n| n.as_secs()), uid);
    let mut new = new.map_err(|e| e.to_string())?;
    let mut models = shipped.net.allow_hosts;
    models.retain(|h| new.task.hosts.contains(h));
    new.task.model_hosts = models;
    serde_json::to_string(&new).map_err(|e| e.to_string())
}

pub fn ask(r: &Request) -> Result<Response, String> {
    Client::connect()
        .and_then(|mut c| c.request(r, None))
        .map_err(|e| e.to_string())
}

/// AUD-07: what the daemon wants everybody to know. Nothing, if it does not run: then the command
/// itself says so.
pub fn warning() -> Option<String> {
    match ask(&Request::Health {}) {
        Ok(Response::Healthy { warning, .. }) => warning,
        _ => None,
    }
}

pub fn warn(text: &str) {
    eprintln!("thrianta-sandbox: WARNING: {}", escape_str(text));
}

pub fn list() -> Result<ExitCode, String> {
    let Response::Sandboxes { sandboxes } = ask(&Request::ListSandboxes {})? else {
        return Err("unexpected answer from the daemon".into());
    };
    for s in sandboxes {
        print(&format!(
            "{}  uid {}  {}  {} events, {} lost{}\n",
            s.sandbox_id,
            s.uid,
            escape_str(&s.agent),
            s.events,
            s.dropped,
            s.paused
                .map_or(String::new(), |why| format!("  PAUSED: {why}"))
        ));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn events(id: &str) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let mut client = Client::connect().map_err(|e| e.to_string())?;
    client
        .subscribe(id, vec![])
        .and_then(|()| {
            client.follow(|r| {
                if let Response::Event { event } = r
                    && let Ok(json) = serde_json::to_string(&event)
                {
                    // SEC-14: paths and arguments are the agent's.
                    print(&format!("{}\n", ascii_json(&json)));
                }
            })
        })
        .map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

pub fn kill(id: &str) -> Result<ExitCode, String> {
    let sandbox_id = id.parse().map_err(|_| "that is not a sandbox id")?;
    match ask(&Request::KillSandbox { sandbox_id })? {
        Response::Done {} => Ok(ExitCode::SUCCESS),
        _ => Err("unexpected answer from the daemon".into()),
    }
}

/// POL-08
pub fn tighten(
    id: &str,
    path: &str,
    change: fn(SandboxPath) -> Tighten,
) -> Result<ExitCode, String> {
    let sandbox_id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let path = SandboxPath::try_from(path.to_owned())?;
    if path.below_project().is_none() {
        return Err("name a place in /workspace, as the agent sees it".into());
    }
    let mut to = Tightener::connect().map_err(|e| e.to_string())?;
    let n = to
        .tighten(sandbox_id, change(path))
        .map_err(|e| e.to_string())?;
    print(&format!("version {n} of its rules is in force\n"));
    Ok(ExitCode::SUCCESS)
}

/// DMN-18
pub fn resume(id: &str, upper_mb: Option<&str>) -> Result<ExitCode, String> {
    let sandbox_id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let upper_mb = match upper_mb.map(str::parse) {
        None => None,
        Some(Ok(n)) if (1..=MAX_UPPER_MB).contains(&n) => Some(n),
        Some(_) => {
            return Err(format!(
                "--upper-mb takes a number from 1 to {MAX_UPPER_MB}"
            ));
        }
    };
    let request = Request::ResumeSandbox {
        sandbox_id,
        upper_mb,
    };
    match ask(&request)? {
        Response::Disk { paused: None, .. } => Ok(ExitCode::SUCCESS),
        Response::Disk {
            paused: Some(why),
            upper_mb,
        } => Err(format!(
            "it stays paused: {why}. Its limit is {upper_mb} MB"
        )),
        _ => Err("unexpected answer from the daemon".into()),
    }
}

/// Longest path that is printed. The kernel's limit, with room for escapes.
const MAX_PATH: usize = 16 * 1024;

/// LCH-12. Without an id: which sandboxes left changes. With a path: also what changed in
/// the files there.
pub fn diff(id: Option<&str>, path: Option<&Path>) -> Result<ExitCode, String> {
    let Some(id) = id else {
        for m in thrianta_run::kept().map_err(|e| e.to_string())? {
            let project = escape(&m.project.0, MAX_PATH);
            print(&format!("{}  {project}\n", m.sandbox_id));
        }
        return Ok(ExitCode::SUCCESS);
    };
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let only = path.map(below).transpose()?;
    let mut any = false;
    let mut failed = None;
    let mut sensitive: BTreeMap<String, usize> = BTreeMap::new();
    let meta = thrianta_run::changes(id, |c, why| {
        let changed = Path::new(OsStr::from_bytes(&c.path));
        if only.as_ref().is_some_and(|p| !changed.starts_with(p)) {
            return;
        }
        any = true;
        let what = match c.what {
            What::Added => "added",
            What::Changed => "changed",
            What::Deleted => "deleted",
            What::Mode => "mode",
            What::Other => "special",
        };
        // SEC-14: names and targets are the agent's.
        let (path, note) = (escape(&c.path, MAX_PATH), escape(&c.note, MAX_PATH));
        let gap = if note.is_empty() { "" } else { "  " };
        let mark = if why.is_some() { "!" } else { "" };
        print(&format!(
            "{:8} {path}{gap}{note}\n",
            format!("{what}{mark}")
        ));
        let is_file = c.now.is_some_and(|n| n.kind == FileType::RegularFile);
        if only.is_some() && is_file && c.what != What::Mode {
            match lines(id, changed) {
                Ok(text) => print(&text),
                Err(e) => failed = Some(e),
            }
        }
        if let Some(why) = why {
            let n = sensitive.entry(escape_str(why)).or_default();
            *n = n.saturating_add(1);
        }
    })
    .map_err(|e| e.to_string())?;
    if let Some(e) = failed {
        return Err(e);
    }
    if !any {
        eprintln!("thrianta-sandbox: no changes");
    }
    if !sensitive.is_empty() {
        // By name, so that many of one kind do not hide a single other one.
        let all: Vec<_> = sensitive.iter().map(|(k, n)| format!("{k} {n}")).collect();
        eprintln!(
            "thrianta-sandbox: with a !: files that can make your machine run something, such as git\n\
             hooks and build files. `commit` asks you about each. {}",
            all.join(", ")
        );
    }
    if meta.snapshot == Snapshot::Live {
        eprintln!(
            "thrianta-sandbox: compared with the project as it is now, which you may have changed"
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_isolates_unless_told_otherwise() {
        let args = |s: &str| s.split(' ').map(OsString::from).collect::<Vec<_>>();
        let of = |s: &str| {
            let a = args(s);
            run_args(&a).map(|r| (r.isolate, r.grant, r.project, r.command.to_vec()))
        };
        let (isolate, grant, project, command) = of("-- claude --no-isolate -- x").unwrap();
        assert!(isolate && grant.is_none() && project == Path::new("."));
        assert_eq!(command, args("claude --no-isolate -- x"));
        let r = of("--grant g --no-isolate --project p -- a").unwrap();
        assert_eq!(r, (false, Some("g".into()), "p".into(), args("a")));
        for bad in [
            "a",
            "--no-isolate",
            "--",
            "--no-isolate --",
            "--no-isolate --no-isolate -- a",
            "--no-isolate a -- b",
            "--grant -- a",
            "--grant g --grant h -- a",
            "--isolate -- a",
            "--kind -- a",
            "--kind both -- a",
            "--kind review --kind review -- a",
            "--no-isolate --kind review -- a",
        ] {
            assert!(of(bad).is_none(), "{bad}");
        }
        let a = args("--kind review -- a");
        assert_eq!(run_args(&a).unwrap().kind, Some(TaskKind::Review));
        thrianta_common::grant::TaskGrant::parse(DEFAULT_GRANT.as_bytes()).unwrap();
    }
}
