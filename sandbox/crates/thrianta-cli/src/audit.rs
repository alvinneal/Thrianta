//! `audit verify` (AUD-05) and `audit archive`.

use crate::print;
use std::{ffi::OsString, fmt::Write as _, io, path::PathBuf, process::ExitCode};
use thrianta_audit::{AuditError, PublicKey, Verified, verify};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    key: Option<String>,
    log: Option<PathBuf>,
}

pub fn args(args: &[OsString]) -> Option<Args> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--key") if out.key.is_none() => out.key = Some(it.next()?.to_str()?.into()),
            Some(o) if o.starts_with('-') => return None,
            _ if out.log.is_none() => out.log = Some(a.into()),
            _ => return None,
        }
    }
    Some(out)
}

pub fn run(args: Args) -> Result<ExitCode, String> {
    let root = |e: &io::Error| match e.kind() {
        io::ErrorKind::PermissionDenied => format!("{e}. The log and its key are only for root"),
        _ => e.to_string(),
    };
    let key: PublicKey = match args.key {
        Some(key) => key.parse()?,
        None => thriantad::audit_key().map_err(|e| format!("the key: {}", root(&e)))?,
    };
    let log = args.log.unwrap_or_else(|| thriantad::AUDIT.into());
    let found = verify(&log, &key).map_err(|e| match e {
        AuditError::Io(e) => format!("{}: {}", log.display(), root(&e)),
        AuditError::Broken { .. } => format!("THE LOG WAS CHANGED OR IS DAMAGED: {e}"),
        e => format!("{}: {e}", log.display()),
    })?;
    print(&report(&found, &key));
    Ok(ExitCode::SUCCESS)
}

/// Sets a log without signatures aside.
pub fn archive() -> Result<ExitCode, String> {
    let done = thriantad::archive::run().map_err(|e| e.to_string())?;
    print(&format!(
        "The old log is in {}. The new one says so.\nNow start the daemon: sudo systemctl restart thriantad\n",
        done.display()
    ));
    Ok(ExitCode::SUCCESS)
}

fn report(v: &Verified, key: &PublicKey) -> String {
    let signed = &v.signed;
    let mut out = format!(
        "No change was found in {} records.\n\
         Signed: up to record {}, {}\n\
         Key:    {key}\n",
        v.last, signed.seq, signed.line_hash
    );
    // The last checkpoint itself is one of those.
    let newer = v.last.saturating_sub(signed.seq).saturating_sub(1);
    if newer > 0 {
        let _ = writeln!(
            out,
            "The {newer} newest have no signature yet, so root could have changed them unnoticed.\n\
             The daemon signs every minute."
        );
    }
    if v.unfinished {
        out.push_str("The last line is not complete: it is being written, or was when the machine stopped.\n");
    }
    out.push_str(
        "Records missing at the end, or a log signed anew with a stolen key, show only in the\n\
         journal: journalctl -u thriantad | grep 'audit log is signed'\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aud05_arguments() {
        let parse = |a: &[&str]| args(&a.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(parse(&[]), Some(Args::default()));
        let all = Args {
            key: Some("ab".into()),
            log: Some("x".into()),
        };
        assert_eq!(parse(&["x", "--key", "ab"]), Some(all));
        for bad in [&["--key"][..], &["a", "b"], &["--keys", "a"]] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
