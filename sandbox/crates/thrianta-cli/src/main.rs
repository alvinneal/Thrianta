//! `thrianta-sandbox`: the only program of the sandbox. The first argument
//! picks the role; every role runs as a process of its own (PKG-03).

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod asks;
mod audit;
mod commit;
mod doctor;
mod explain;
mod help;
mod kind;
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

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<&str> = args
        .iter()
        .map(|a| a.to_str().unwrap_or("\u{fffd}"))
        .collect();
    if let Some(text) = help::asked(&words) {
        print(text);
        return ExitCode::SUCCESS;
    }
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
            None => return usage(&words),
        },
        ["run", ..] => match sandbox::run_args(args.get(1..).unwrap_or_default()) {
            Some(args) => return sandbox::run(&args),
            None => return usage(&words),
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
            None => return usage(&words),
        },
        ["audit", "archive"] => audit::archive(),
        ["policy", "explain", number] => explain::explain(number),
        _ => return usage(&words),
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

fn usage(words: &[&str]) -> ExitCode {
    eprint!("{}", help::usage(words));
    ExitCode::from(2)
}

/// A closed pipe is not worth a panic.
fn print(s: &str) {
    let mut out = std::io::stdout().lock();
    // A question for the user does not end with a new line.
    let _ = out.write_all(s.as_bytes()).and_then(|()| out.flush());
}
