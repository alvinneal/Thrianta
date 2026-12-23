//! Privileged daemon of the Thrianta sandbox
//!
//! Skeleton: implemented in phase 1 (spec §11). Until then it refuses to
//! run, so nothing can mistake it for a working sandbox component.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("thriantad: not implemented yet (phase 1)");
    ExitCode::FAILURE
}
