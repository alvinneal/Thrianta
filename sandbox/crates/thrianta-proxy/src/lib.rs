//! Egress proxy of the Thrianta sandbox
//!
//! Skeleton: implemented in phase 2 (spec §11). Until then it refuses to
//! run, so nothing can mistake it for a working sandbox component.

use std::process::ExitCode;

pub fn main() -> ExitCode {
    eprintln!("thrianta-proxy: not implemented yet (phase 2)");
    ExitCode::FAILURE
}
