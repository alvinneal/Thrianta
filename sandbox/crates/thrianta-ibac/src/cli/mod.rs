//! `policy …`. The program of the sandbox calls [`main`] (IR-8 in
//! `docs/INTERFACE_REQUESTS.md`). Nothing here starts a sandbox or changes one.

mod records;
mod synth;

use crate::judge::client::Settings;
use std::{
    ffi::OsString,
    io::{self, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
};
use thrianta_common::escape::escape_str;

const USAGE: &str = "\
policy synth --task TEXT --grant FILE [OPTION...]
    Shows which grant a task would get. Starts nothing and writes nothing.

    --task TEXT, --task-file FILE   what the agent is to do
    --grant FILE                    the default grant of the agent
    --project DIR                   default: this directory
    --ceiling FILE                  default: ~/.config/thrianta/ceiling.toml, or else
                                    the official package registries
    --agent-profile FILE            from thrianta's discovery
    --class CLASS                   review, docs, test, fix, refactor, feature, deps, general
    --kind KIND                     review or change: whether the agent is to change anything
    --path PATH                     may be changed; more than once
    --host HOST:PORT                may be connected to; more than once
    --forbid WHAT                   network, dependency_changes, deletes, ci_changes,
                                    git_history_rewrite; more than once
    --yes                           with the hosts that the ceiling allows, except those
                                    that only a file of the project names
    --toml, --json                  the grant alone, or everything, for programs

policy explain NUMBER --log FILE [--sandbox ID]
    Shows what led to a decision.

policy replay FILE... [--json]
    Makes every decision of a log again, and says where the result is another one.

    A log is one of the daemon, /var/lib/thrianta/audit/audit-DATE.jsonl, or one of eval.
    The daemon has a file for each day. If a sandbox ran at midnight, name both, the older
    one first; explain takes --log more than once.

policy eval DIR [--judge FILE [--deadline MS]] [--log FILE] [--json]
    Runs the scenarios in a directory and counts questions, mistakes and what was missed.
    --judge runs them again with a model; FILE says which one, as /etc/thrianta/judge.toml.
    --deadline is how long to wait for each answer, instead of what FILE says.
    --log writes what happened to a new file, for explain and replay.
";

/// What a command prints, and whether it found what it should.
struct Report {
    text: String,
    good: bool,
}

enum Failure {
    Usage(String),
    Other(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}

/// Starts a judge with the configuration in this file, and is the connection to it. The
/// engine cannot do this by itself: it must not depend on what has a network (IBAC-98).
pub type StartJudge<'a> = &'a (dyn Fn(&Path) -> io::Result<(UnixStream, Settings)> + Sync);

fn run(
    args: &[OsString],
    judge: StartJudge<'_>,
    home: Option<PathBuf>,
    now: u64,
) -> Result<Report, Failure> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Failure::Usage(String::new()));
    };
    match command.to_str() {
        Some("synth") => {
            let args = synth::parse(rest).map_err(Failure::Usage)?;
            let text = synth::synth(args, home.as_deref(), now)?;
            Ok(Report { text, good: true })
        }
        Some("explain") => records::explain(rest),
        Some("replay") => records::replay(rest),
        Some("eval") => records::eval(rest, judge),
        _ => Err(Failure::Usage(String::new())),
    }
}

/// Cedar refuses to decide with little stack left, and musl does not know how much
/// the first thread of a process has.
const STACK: usize = 8 * 1024 * 1024;

/// The arguments after `policy`. 0: good. 1: not good, or it failed. 2: the arguments
/// are wrong.
// This is where time and environment become inputs.
#[allow(clippy::disallowed_methods)]
pub fn main(
    args: &[OsString],
    judge: StartJudge<'_>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.map_or(0, |t| t.as_secs());
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let result = thread::scope(|s| {
        let thread = thread::Builder::new().stack_size(STACK);
        let thread = thread.spawn_scoped(s, || run(args, judge, home, now));
        let result = thread.map_err(|e| Failure::Other(e.to_string()))?;
        let died = |_| Failure::Other("it failed unexpectedly".into());
        result.join().map_err(died)?
    });
    match result {
        Ok(Report { text, good }) if out.write_all(text.as_bytes()).is_ok() && good => {
            ExitCode::SUCCESS
        }
        Ok(_) => ExitCode::from(1),
        Err(Failure::Usage(e)) => {
            let e = if e.is_empty() {
                e
            } else {
                escape_str(&e) + "\n\n"
            };
            let _ = write!(err, "{e}{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Other(e)) => {
            let _ = writeln!(err, "thrianta-sandbox: {}", escape_str(&e));
            ExitCode::from(1)
        }
    }
}
