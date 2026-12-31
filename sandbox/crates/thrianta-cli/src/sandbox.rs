//! `run`, `ls`, `events`, `kill`, `tighten`, `resume`, `diff`, `commit` and `discard`.

use crate::print;
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf, process::ExitCode};
use thrianta_commit::{
    Ask as _, Change, Refused, Sandbox, Terminal, apply, changeset, confirm, list, review,
};
use thrianta_common::{
    changes::Outcome,
    escape::{ascii_json, escape, escape_str},
    grant::{MAX_UPPER_MB, SandboxPath},
    id::SandboxId,
    ipc::{Request, Response, Tighten},
};
use thrianta_run::{Client, Snapshot, Task, Tightener, What, read_grant, run_observed};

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

pub fn ask(r: &Request) -> Result<Response, String> {
    Client::connect()
        .and_then(|mut c| c.request(r, None))
        .map_err(|e| e.to_string())
}

pub fn running() -> Result<ExitCode, String> {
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

/// CMT-11: tells the daemon for its log.
fn report(
    sandbox_id: SandboxId,
    outcome: Outcome,
    changes: Option<&[Change]>,
) -> Result<(), String> {
    let request = Request::ReportChanges {
        sandbox_id,
        outcome,
        count: changes.map_or(0, |c| u32::try_from(c.len()).unwrap_or(u32::MAX)),
        changeset: changes.map(changeset),
    };
    match ask(&request)? {
        Response::Done {} => Ok(()),
        _ => Err("unexpected answer from the daemon".into()),
    }
}

/// For what has happened already, so that it can only be said.
fn report_after(id: SandboxId, outcome: Outcome, changes: Option<&[Change]>) {
    if let Err(e) = report(id, outcome, changes) {
        eprintln!("thrianta-sandbox: NOT in the audit log: {}", escape_str(&e));
    }
}

/// CMT-10. All of it or nothing.
pub fn commit(id: &str) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    let mut terminal = Terminal::open()
        .map_err(|e| format!("only a person at a terminal can say yes to this: {e}"))?;
    let ended = thrianta_run::ended(id).map_err(|e| e.to_string())?;
    // Before the user reads and answers for nothing.
    ask(&Request::Health {}).map_err(|e| format!("nothing is applied without a log: {e}"))?;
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
            report_after(id, Outcome::Refused, list(&sandbox).ok().as_deref());
            return Ok(ExitCode::FAILURE);
        }
    };
    let changes = &review.changes;
    if changes.is_empty() {
        eprintln!("thrianta-sandbox: no changes");
        return Ok(ExitCode::SUCCESS);
    }
    let yes = confirm(&review, &ended.path, &ended.upper, &mut terminal);
    if !yes.map_err(|e| e.to_string())? {
        eprintln!("thrianta-sandbox: nothing was applied");
        report_after(id, Outcome::Declined, Some(changes));
        return Ok(ExitCode::FAILURE);
    }
    report(id, Outcome::Approved, Some(changes))
        .map_err(|e| format!("nothing was applied, as it cannot be logged: {e}"))?;
    // Ctrl-C does nothing from here on, or half of it could be applied.
    let held = thrianta_run::signals();
    let _held = held.map_err(|e| format!("nothing was applied: {e}"))?;
    match apply(&sandbox, changes) {
        Ok(stage) => {
            print(&format!(
                "applied {} changes, sha256 {}\n",
                changes.len(),
                changeset(changes)
            ));
            report_after(id, Outcome::Applied, Some(changes));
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
            let outcome = if failed.left.is_empty() {
                eprintln!("Nothing was applied. The project is as it was.");
                Outcome::Undone
            } else {
                eprintln!(
                    "NOT everything could be put back:\n{}",
                    Refused(failed.left)
                );
                Outcome::Broken
            };
            if let Some(old) = failed.old {
                eprintln!("The old files are in {}", old.display());
            }
            report_after(id, outcome, Some(changes));
            Ok(ExitCode::FAILURE)
        }
    }
}

/// CMT-11. `sure` is for scripts: unlike with `commit`, nothing reaches the
/// project.
pub fn discard(id: &str, sure: bool) -> Result<ExitCode, String> {
    let id = id.parse().map_err(|_| "that is not a sandbox id")?;
    // Its lock is free again after this, for the removal. What cannot be listed
    // can be removed as well.
    let changes = match thrianta_run::ended(id) {
        Ok(ended) => list(&Sandbox::from(&ended)).ok(),
        Err(_) => None,
    };
    if !sure {
        let mut terminal =
            Terminal::open().map_err(|e| format!("no terminal to ask at, see --yes: {e}"))?;
        let what = changes
            .as_ref()
            .map_or("all changes".into(), |c| format!("{} changes", c.len()));
        let question = format!(
            "Delete {what} of this sandbox? They are in no other place unless you applied \
             them. Type yes, or press Enter to keep them: "
        );
        if !terminal.yes(&question).map_err(|e| e.to_string())? {
            eprintln!("thrianta-sandbox: nothing was deleted");
            return Ok(ExitCode::FAILURE);
        }
    }
    thrianta_run::discard(id).map_err(|e| e.to_string())?;
    report_after(id, Outcome::Discarded, changes.as_deref());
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
