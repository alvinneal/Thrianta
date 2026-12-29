//! `run`, `ls`, `events`, `kill`, `resume`, `diff`, `commit` and `discard`.

use crate::print;
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, process::ExitCode};
use thrianta_commit::{Refused, Sandbox, Terminal, apply, confirm, review};
use thrianta_common::{
    escape::{ascii_json, escape, escape_str},
    grant::MAX_UPPER_MB,
    ipc::{Request, Response},
};
use thrianta_run::{Client, Snapshot, Task, What, read_grant, run_observed};

const DEFAULT_GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"unnamed\"\n";

/// The arguments of `run`.
#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs<'a> {
    isolate: bool,
    grant: Option<PathBuf>,
    project: PathBuf,
    command: &'a [OsString],
}

/// Everything after `--` belongs to the command.
pub fn run_args(args: &[OsString]) -> Option<RunArgs<'_>> {
    let end = args.iter().position(|a| a == "--")?;
    let (options, rest) = args.split_at_checked(end)?;
    let command = rest.get(1..).filter(|c| !c.is_empty())?;
    let (mut isolate, mut grant, mut project) = (true, None, None);
    let mut it = options.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--no-isolate") if isolate => isolate = false,
            Some("--grant") if grant.is_none() => grant = Some(PathBuf::from(it.next()?)),
            Some("--project") if project.is_none() => project = Some(PathBuf::from(it.next()?)),
            _ => return None,
        }
    }
    Some(RunArgs {
        isolate,
        grant,
        project: project.unwrap_or_else(|| ".".into()),
        command,
    })
}

/// Isolated or not at all: if the sandbox cannot be built, the agent does not
/// start. Only `--no-isolate` runs it without one.
pub fn run(args: &RunArgs<'_>) -> ExitCode {
    let grant = match &args.grant {
        None => Ok(DEFAULT_GRANT.to_owned()),
        Some(path) => read_grant(path, &args.project),
    };
    let result = grant.and_then(|grant| {
        if args.isolate {
            let outcome = thrianta_run::run(&Task {
                grant,
                project: &args.project,
                command: args.command,
            });
            outcome.map(|o| o.code)
        } else {
            run_observed(&grant, args.command)
        }
    });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("thrianta-sandbox: {}", escape_str(&e.to_string()));
            ExitCode::from(125)
        }
    }
}

fn ask(r: &Request) -> Result<Response, String> {
    Client::connect()
        .and_then(|mut c| c.request(r, None))
        .map_err(|e| e.to_string())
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

/// LCH-12. Without an id: which sandboxes left changes.
pub fn diff(id: Option<&str>) -> Result<ExitCode, String> {
    let Some(id) = id else {
        for m in thrianta_run::kept().map_err(|e| e.to_string())? {
            let project = escape(&m.project.0, MAX_PATH);
            print(&format!("{}  {project}\n", m.sandbox_id));
        }
        return Ok(ExitCode::SUCCESS);
    };
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let mut any = false;
    let mut sensitive: BTreeMap<String, usize> = BTreeMap::new();
    let meta = thrianta_run::changes(id, |c, why| {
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
        if let Some(why) = why {
            let n = sensitive.entry(escape_str(why)).or_default();
            *n = n.saturating_add(1);
        }
    })
    .map_err(|e| e.to_string())?;
    if !any {
        eprintln!("thrianta-sandbox: no changes");
    }
    if !sensitive.is_empty() {
        // By name, so that many of one kind do not hide a single other one.
        let all: Vec<_> = sensitive.iter().map(|(k, n)| format!("{k} {n}")).collect();
        eprintln!(
            "thrianta-sandbox: with a !: files that can make your machine run something, such as git\n\
             hooks and build files. Read them before you copy them. {}",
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

/// CMT-10. All of it or nothing.
pub fn commit(id: &str) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let mut terminal = Terminal::open()
        .map_err(|e| format!("only a person at a terminal can say yes to this: {e}"))?;
    let ended = thrianta_run::ended(id).map_err(|e| e.to_string())?;
    let sandbox = Sandbox::from(&ended);
    let review = match review(&sandbox) {
        Ok(r) => r,
        Err(refused) => {
            // Its paths are escaped, and it has a line for each.
            eprintln!(
                "thrianta-sandbox: nothing can be applied:\n{refused}\n\
                 The changes are still in {}",
                ended.upper.display()
            );
            return Ok(ExitCode::FAILURE);
        }
    };
    if review.changes.is_empty() {
        eprintln!("thrianta-sandbox: no changes");
        return Ok(ExitCode::SUCCESS);
    }
    let yes = confirm(&review, &ended.path, &ended.upper, &mut terminal);
    if !yes.map_err(|e| e.to_string())? {
        eprintln!("thrianta-sandbox: nothing was applied");
        return Ok(ExitCode::FAILURE);
    }
    // Ctrl-C does nothing from here on, or half of it could be applied.
    let _held = thrianta_run::signals().map_err(|e| e.to_string())?;
    match apply(&sandbox, &review.changes) {
        Ok(stage) => {
            print(&format!("applied {} changes\n", review.changes.len()));
            if let Some(stage) = stage {
                eprintln!("thrianta-sandbox: this can be deleted: {}", stage.display());
            }
            eprintln!(
                "thrianta-sandbox: the agent's copy is still there. To remove it: \
                 thrianta-sandbox discard {id}"
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(failed) => {
            eprintln!("thrianta-sandbox: failed:\n{}", failed.why);
            if failed.left.is_empty() {
                eprintln!("Nothing was applied. The project is as it was.");
            } else {
                eprintln!(
                    "NOT everything could be put back:\n{}",
                    Refused(failed.left)
                );
            }
            if let Some(old) = failed.old {
                eprintln!("The old files are in {}", old.display());
            }
            Ok(ExitCode::FAILURE)
        }
    }
}

pub fn discard(id: &str) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    thrianta_run::discard(id).map_err(|e| e.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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
        ] {
            assert!(of(bad).is_none(), "{bad}");
        }
        thrianta_common::grant::TaskGrant::parse(DEFAULT_GRANT.as_bytes()).unwrap();
    }
}
