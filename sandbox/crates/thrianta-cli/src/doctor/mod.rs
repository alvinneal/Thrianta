//! `doctor` (spec §5.1): can this machine run the sandbox, and if not, what
//! exactly has to change. It never changes anything itself (DOC-03).

pub mod bpf;
mod facts;
mod program;
mod report;
pub mod userns;

use crate::print;
use std::{path::PathBuf, process::ExitCode};

pub fn run(json: bool, project: PathBuf) -> Result<ExitCode, String> {
    let report = report::evaluate(&facts::gather(&project));
    print(&if json {
        to_json(&report)?
    } else {
        report.human()
    });
    Ok(ExitCode::from(report.tier.exit_code()))
}

fn to_json(value: &impl serde::Serialize) -> Result<String, String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    Ok(thrianta_common::escape::ascii_json(&text) + "\n")
}
