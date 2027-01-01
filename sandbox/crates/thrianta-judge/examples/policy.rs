//! `policy …` and `judge` until the program of the sandbox has them (IR-7, IR-8).

use std::{ffi::OsString, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.split_first() {
        Some((first, rest)) if first == "judge" => thrianta_judge::main(rest),
        _ => thrianta_ibac::cli::main(
            &args,
            &thrianta_judge::start,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ),
    }
}
