//! `run`, `ls`, `events` and `kill`.

use crate::print;
use std::{ffi::OsString, path::PathBuf, process::ExitCode};
use thrianta_common::{
    escape::{ascii_json, escape_str},
    ipc::{Request, Response},
};
use thrianta_run::{Client, Task, read_grant, run_observed};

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
            "{}  uid {}  {}  {} events, {} lost\n",
            s.sandbox_id,
            s.uid,
            escape_str(&s.agent),
            s.events,
            s.dropped
        ));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn events(id: &str) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let client = Client::connect().map_err(|e| e.to_string())?;
    client
        .follow(id, |r| {
            if let Response::Event { event } = r
                && let Ok(json) = serde_json::to_string(&event)
            {
                // SEC-14: paths and arguments are the agent's.
                print(&format!("{}\n", ascii_json(&json)));
            }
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
