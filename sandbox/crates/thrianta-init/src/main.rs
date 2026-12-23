//! PID 1 inside the sandbox
//!
//! Skeleton: implemented in phase 2 (spec §11). Until then it refuses to
//! run, so nothing can mistake it for a working sandbox component.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("thrianta-init: not implemented yet (phase 2)");
    ExitCode::FAILURE
}
