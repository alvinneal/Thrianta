//! `policy …` until the program of the sandbox has it (IR-8).

use std::{ffi::OsString, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    thrianta_ibac::cli::main(&args, &mut std::io::stdout(), &mut std::io::stderr())
}
