//! `thrianta-sandbox`: the only program of the sandbox. The first argument
//! picks the role; every role runs as a process of its own (PKG-03).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod asks;
mod audit;
mod channel;
mod commit;
mod doctor;
mod kind;
mod live;
mod preset;
mod sandbox;
mod task;

use std::{
    ffi::OsString,
    io::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
};
use thrianta_common::ipc::{Scope, Tighten};

const USAGE: &str = "\
Usage: thrianta-sandbox doctor [--json] [--project DIR]
       thrianta-sandbox doctor --probe-bpf [--json]
       thrianta-sandbox doctor --unload
       thrianta-sandbox run [--grant FILE] [--kind KIND] [--project DIR] [--task TEXT
                        [TASK OPTIONS]] -- COMMAND [ARG...]
       thrianta-sandbox grant
       thrianta-sandbox approve [ID [--task] | --wait]
       thrianta-sandbox deny ID [--task]
       thrianta-sandbox ls
       thrianta-sandbox events ID
       thrianta-sandbox kill ID
       thrianta-sandbox tighten ID (--ask | --deny) PATH
       thrianta-sandbox resume ID [--upper-mb N]
       thrianta-sandbox diff [ID [PATH]]
       thrianta-sandbox commit ID [PATH...] [--yes]
       thrianta-sandbox discard ID [--yes]
       thrianta-sandbox audit verify [--key KEY] [PATH]
       thrianta-sandbox audit archive

  doctor        Check whether this machine can run the sandbox. Run it as your
                normal user. It needs no privileges and changes no settings; it
                creates one temporary directory and removes it again.
  --project     Project directory to check (default: current directory).
  --json        Print the report as JSON.
  --probe-bpf   Root only. Briefly loads harmless BPF programs and creates one
                empty cgroup to measure what the kernel supports, then removes
                them.
  --unload      Root only. Removes all Thrianta BPF programs and maps, for
                development. Stop the daemon first: a running one notices,
                loads them again and ends the sandboxes it could not observe.

  run           Start an agent in a sandbox. It sees the project as /workspace,
                programs of the system, and nothing else of this machine. Its
                changes stay in the sandbox. Needs the running daemon.
  --grant       Task grant (TOML), kept outside of the project. Without one, `claude`
                gets the rules that `grant` prints, and any other command can
                only read the project.
  --kind        `review`: the agent changes nothing in the project, whatever the
                grant allows. What tests and builds write goes to /tmp in the
                sandbox. `change`: as the grant says. Without this option, `run`
                asks once. In a script it does not start.
  --task        What the agent is to do, in your words. The rules are made for it,
                from the grant, and never allow more than it but for package
                registries. They are shown, and you say yes or no. The agent
                does not get the text: tell it yourself.
  --task-file   The same, from a file outside of the project.
                With one of these two:
    --path PATH     The agent changes only this. Can be repeated.
    --host H:PORT   It needs this host. Can be repeated. Your ceiling limits it:
                    ~/.config/thrianta/ceiling.toml
    --forbid WHAT   network, dependency_changes, deletes, ci_changes or
                    git_history_rewrite. Can be repeated.
    --class CLASS   Instead of --kind and of a guess: review, docs, test, fix,
                    refactor, feature, deps or general.
    --yes           Start without the question.
  --project     Project directory (default: current directory).
  --no-isolate  No sandbox: everything the agent does is recorded, and nothing
                is blocked.
  grant         Print the rules for Claude Code that come with this program. Save
                them outside of the project to change them.
  approve       Answer what the agents ask. While a question is open, its
                sandbox is paused. Without an ID, it shows one question after
                the other and takes your answer. No answer in time is a no.
  deny          Say no to one question.
  --task        The answer holds until the sandbox ends. Without it, a yes is
                for one change: it ends 10 seconds after it was first used, or
                after 10 minutes. The agent has to try again, most do.
  --wait        Stay, and show each new question as it comes.
  ls            List your running sandboxes.
  events        Print a sandbox's events as JSON, one per line, until it ends.
  kill          End a sandbox and every process in it.
  tighten       Make the rules of a running sandbox stricter. PATH is in
                /workspace, and stands for everything in it. --ask: changes that
                the grant allows need your answer. --deny: no access at all.
                Files that are open stay open. This cannot be taken back. A yes
                to a question about something in PATH ends.
  resume        Let a sandbox go on that was paused because of disk space, if
                there is enough now, or because of too many questions.
                --upper-mb sets a new limit for its disk space.
  diff          List what the agent added, changed and deleted. Without an ID,
                list the sandboxes that left changes. Changes nothing. A !
                marks what can make your machine run something. With a PATH in the
                project, show the changed lines of the files there.
  commit        Apply the changes of a sandbox that has ended to the project, all
                or none. It shows them first and takes your answer. With PATH,
                only the changes there; the others stay for later.
  --yes         Do not ask. If one of the changes needs your answer, such as a git
                hook or a line that looks like a key, nothing is applied.
  discard       Remove a sandbox that has ended, with all its changes.
  audit verify  Root only. Check that nobody changed the log of the daemon, or
                removed or added something, and name the first record that is
                wrong. PATH is a copy of the log, or one file of it.
  --key         The public key to check with (default: the one of this machine).
                The daemon writes it into the journal when it starts.
  audit archive  Root only, and only while the daemon does not run. Set a log aside
                that has no signatures, from a version before there were any, and
                start a new one that says so.

The roles daemon, proxy and init are started by systemd and by `run`.

Exit status of doctor: 0 full, 3 fallback, 4 unsupported, 1 error, 2 wrong
usage. `run` returns the command's own status, or 125 if it was not started.
";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<&str> = args
        .iter()
        .map(|a| a.to_str().unwrap_or("\u{fffd}"))
        .collect();
    if matches!(
        words.as_slice(),
        ["run" | "ls" | "diff" | "commit" | "discard", ..]
    ) {
        commit::finish_interrupted();
        if let Some(text) = sandbox::warning() {
            sandbox::warn(&text);
        }
    }
    let result = match words.as_slice() {
        ["daemon", ..] => return thriantad::main(args.get(1..).unwrap_or_default()),
        ["proxy"] => return thrianta_proxy::main(),
        // Internal: started by the daemon, one for each sandbox.
        [thriantad::HOLD] => return thriantad::holder(),
        ["init", ..] => return thrianta_init::main(args.get(1..).unwrap_or_default()),
        // Internal: started by `run`.
        [thrianta_run::gauge::ROLE, ..] => {
            return thrianta_run::gauge::main(args.get(1..).unwrap_or_default());
        }
        // Internal: started in the VM on a Mac, for the app there.
        ["channel"] => channel::run(),
        // Internal: `doctor` runs itself again to test in a throwaway process.
        ["__probe-userns"] => return doctor::userns::child(),
        ["__probe-caps", mask, tracepoints] => return doctor::bpf::child(mask, tracepoints),
        ["doctor", "--unload"] => doctor::bpf::unload(),
        ["doctor", "--probe-bpf"] => doctor::bpf::run(false),
        ["doctor", "--probe-bpf", "--json"] | ["doctor", "--json", "--probe-bpf"] => {
            doctor::bpf::run(true)
        }
        ["doctor", ..] => match doctor_args(args.get(1..).unwrap_or_default()) {
            Some((json, project)) => doctor::run(json, project),
            None => return usage(),
        },
        ["run", ..] => match sandbox::run_args(args.get(1..).unwrap_or_default()) {
            Some(args) => return sandbox::run(&args),
            None => return usage(),
        },
        ["grant"] => {
            print(preset::CLAUDE_CODE);
            return ExitCode::SUCCESS;
        }
        ["approve"] => asks::answer(false),
        ["approve", "--wait"] => asks::answer(true),
        ["approve", id] => asks::resolve(id, true, Scope::Once),
        ["approve", id, "--task"] => asks::resolve(id, true, Scope::Task),
        ["deny", id] => asks::resolve(id, false, Scope::Once),
        ["deny", id, "--task"] => asks::resolve(id, false, Scope::Task),
        ["ls"] => sandbox::list(),
        ["events", id] => sandbox::events(id),
        ["kill", id] => sandbox::kill(id),
        ["tighten", id, "--ask", path] => sandbox::tighten(id, path, Tighten::AddAsk),
        ["tighten", id, "--deny", path] => sandbox::tighten(id, path, Tighten::AddDeny),
        ["resume", id] => sandbox::resume(id, None),
        ["resume", id, "--upper-mb", mb] => sandbox::resume(id, Some(mb)),
        ["diff"] => sandbox::diff(None, None),
        ["diff", id] => sandbox::diff(Some(id), None),
        ["diff", id, _] => sandbox::diff(Some(id), args.get(2).map(Path::new)),
        ["commit", _, ..] => commit::commit_args(args.get(1..).unwrap_or_default())
            .and_then(|args| commit::commit(&args)),
        ["discard", id] => commit::discard(id, false),
        ["discard", id, "--yes"] => commit::discard(id, true),
        ["--version" | "-V"] => {
            print(concat!(
                "thrianta-sandbox ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            ));
            return ExitCode::SUCCESS;
        }
        ["audit", "verify", ..] => match audit::args(args.get(2..).unwrap_or_default()) {
            Some(args) => audit::run(args),
            None => return usage(),
        },
        ["audit", "archive"] => audit::archive(),
        ["--help" | "-h" | "help"] => {
            print(USAGE);
            return ExitCode::SUCCESS;
        }
        _ => return usage(),
    };
    result.unwrap_or_else(|e| {
        eprintln!(
            "thrianta-sandbox: {}",
            thrianta_common::escape::escape_str(&e)
        );
        ExitCode::FAILURE
    })
}

fn doctor_args(args: &[OsString]) -> Option<(bool, PathBuf)> {
    let (mut json, mut project) = (false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--json") if !json => json = true,
            Some("--project") if project.is_none() => project = Some(PathBuf::from(it.next()?)),
            _ => return None,
        }
    }
    Some((json, project.unwrap_or_else(|| PathBuf::from("."))))
}

fn usage() -> ExitCode {
    eprint!("{USAGE}");
    ExitCode::from(2)
}

/// A closed pipe is not worth a panic.
fn print(s: &str) {
    let mut out = std::io::stdout().lock();
    // A question for the user does not end with a new line.
    let _ = out.write_all(s.as_bytes()).and_then(|()| out.flush());
}
