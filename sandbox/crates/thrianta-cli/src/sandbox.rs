//! `run`, `ls`, `events` and `kill`.

use crate::print;
use std::{ffi::OsString, fs::File, io::Read as _, path::PathBuf, process::ExitCode};
use thrianta_common::{
    escape::{ascii_json, escape_str},
    grant::MAX_GRANT_BYTES,
    ipc::{Request, Response},
};
use thrianta_run::{Client, run_observed};

const DEFAULT_GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"unnamed\"\n";

/// Everything after `--` belongs to the command.
pub fn run_args(args: &[OsString]) -> Option<(Option<PathBuf>, &[OsString])> {
    let end = args.iter().position(|a| a == "--")?;
    let (options, rest) = args.split_at_checked(end)?;
    let command = rest.get(1..).filter(|c| !c.is_empty())?;
    let (mut acknowledged, mut grant) = (false, None);
    let mut it = options.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--no-isolate") if !acknowledged => acknowledged = true,
            Some("--grant") if grant.is_none() => grant = Some(PathBuf::from(it.next()?)),
            _ => return None,
        }
    }
    acknowledged.then_some((grant, command))
}

pub fn run(grant: Option<PathBuf>, command: &[OsString]) -> ExitCode {
    let grant = match grant {
        None => Ok(DEFAULT_GRANT.to_owned()),
        Some(path) => read_grant(&path),
    };
    match grant.and_then(|g| run_observed(&g, command).map_err(|e| e.to_string())) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("thrianta-sandbox: {}", escape_str(&e));
            ExitCode::from(125)
        }
    }
}

fn read_grant(path: &std::path::Path) -> Result<String, String> {
    let mut s = String::new();
    // One more byte than allowed, so that a longer file is refused, not cut.
    let limit = u64::try_from(MAX_GRANT_BYTES)
        .unwrap_or(0)
        .saturating_add(1);
    File::open(path)
        .and_then(|f| f.take(limit).read_to_string(&mut s))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(s)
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

    #[test]
    fn run_needs_an_explicit_no_isolate() {
        let args = |s: &str| s.split(' ').map(OsString::from).collect::<Vec<_>>();
        let ok = args("--no-isolate -- claude --no-isolate -- x");
        assert_eq!(run_args(&ok).unwrap().1, args("claude --no-isolate -- x"));
        assert_eq!(
            run_args(&args("--grant g --no-isolate -- a")).unwrap().0,
            Some("g".into())
        );
        for bad in [
            "-- a",
            "--grant g -- a",
            "--no-isolate",
            "--no-isolate --",
            "--no-isolate a -- b",
            "--no-isolate --grant -- a",
        ] {
            assert!(run_args(&args(bad)).is_none(), "{bad}");
        }
        thrianta_common::grant::TaskGrant::parse(DEFAULT_GRANT.as_bytes()).unwrap();
    }
}
