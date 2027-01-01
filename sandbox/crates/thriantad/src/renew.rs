//! AUD-07: what happens if somebody deletes, shortens or replaces the audit log. What is left of
//! it is set aside, a new log starts and says so, and every client is told.

use crate::log;
use rustix::{
    fs::{CWD, RenameFlags, renameat_with},
    io::Errno,
};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};
use thrianta_audit::{AuditError, Head, Signer, Writer};
use thrianta_common::{
    event::{Event, EventClass, Severity},
    id::{SandboxId, TaskId},
};

/// The warning stays for as long as there is a directory with such a name.
const ASIDE: &str = "audit-changed-";

/// Starts a new log in the place of `audit`. `last`: of the old one, as far as it is known.
pub fn renew(
    audit: &Path,
    signer: Signer,
    what: &str,
    last: Option<&Head>,
) -> Result<(Writer, Event), AuditError> {
    let now = log::now().as_secs();
    let state = audit.parent().unwrap_or(Path::new("/"));
    let aside = new_directory(state, now)?;
    let known = last.map_or(String::new(), |h| {
        format!(". Its last record was {}, {}", h.seq, h.line_hash)
    });
    let what = format!(
        "the audit log was tampered with: {what}{known}. What was left of it is in {}",
        aside.display()
    );
    let nobody = (
        SandboxId::from_random_bytes([0; 16]),
        TaskId::from_random_bytes([0; 16]),
    );
    // Made under the name that the old one gets, so there is never a new log that does not
    // say so.
    let (mut writer, _) = Writer::open(&aside, signer, now)?;
    let event = log::own_event(nobody, EventClass::AuditGap, Severity::High, &what);
    let event = writer.append(event, now)?;
    writer.checkpoint(log::now_ns(), thrianta_sys::monotonic_ns())?;
    writer.sync()?;
    File::open(&aside)?.sync_all()?;
    match renameat_with(CWD, &aside, CWD, audit, RenameFlags::EXCHANGE) {
        // The whole directory is gone.
        Err(Errno::NOENT) => {
            renameat_with(CWD, &aside, CWD, audit, RenameFlags::NOREPLACE)
                .map_err(io::Error::from)?;
            fs::create_dir(&aside)?;
        }
        other => other.map_err(io::Error::from)?,
    }
    File::open(state)?.sync_all()?;
    writer.moved_to(audit);
    Ok((writer, event))
}

fn new_directory(state: &Path, now: u64) -> io::Result<PathBuf> {
    let mut n = 0u32;
    loop {
        let path = match n {
            0 => state.join(format!("{ASIDE}{now}")),
            _ => state.join(format!("{ASIDE}{now}-{n}")),
        };
        match fs::create_dir(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 1000 => {
                n = n.saturating_add(1);
            }
            other => return other.map(|()| path),
        }
    }
}

/// What clients show until root has looked and has removed the directory. Also after a restart.
pub fn warning(state: &Path) -> Option<String> {
    let names = fs::read_dir(state).and_then(|all| {
        let names = all.map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()));
        names.collect::<io::Result<Vec<_>>>()
    });
    let mut names = match names {
        Ok(names) => names,
        Err(e) => {
            return Some(format!(
                "cannot tell whether the audit log was changed: {e}"
            ));
        }
    };
    names.retain(|n| n.starts_with(ASIDE));
    names.sort();
    let newest = names.last()?;
    let times = match names.len() {
        1 => String::new(),
        n => format!(" {n} times, the last one"),
    };
    Some(format!(
        "somebody has deleted, replaced or changed the audit log{times}. What was left of it is in \
         {}, and the first records of the new log say what was found. This warning ends when \
         root removes or moves that directory",
        state.join(newest).display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_audit::verify;

    #[test]
    fn aud07_a_new_log_takes_the_place_of_the_old() {
        let state = std::env::temp_dir().join(format!("thr-renew-{}", std::process::id()));
        let audit = state.join("audit");
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&audit).unwrap();
        let signer = || Signer::new(&[7; 32]);
        fs::write(audit.join("audit-2026-01-01.jsonl"), "x").unwrap();
        assert_eq!(warning(&state), None);
        for (n, gone) in [(1, false), (2, true)] {
            if gone {
                fs::remove_dir_all(&audit).unwrap();
            }
            let (mut w, event) = renew(&audit, signer(), "it is gone", None).unwrap();
            // After the signature with which each file begins.
            assert_eq!(event.seq, 2);
            assert_eq!(w.changed().unwrap(), None);
            let again = log::own_event(
                (event.sandbox_id, event.task_id),
                EventClass::AuditGap,
                Severity::Low,
                "x",
            );
            w.append(again, log::now().as_secs()).unwrap();
            drop(w);
            assert_eq!(verify(&audit, &signer().public()).unwrap().last, 4);
            let said = warning(&state).unwrap();
            assert_eq!(said.contains(" 2 times"), n == 2, "{said}");
        }
        let kept = fs::read_dir(&state).unwrap().filter(|e| {
            let path = e.as_ref().unwrap().path();
            fs::read(path.join("audit-2026-01-01.jsonl")).is_ok_and(|c| c == b"x")
        });
        assert_eq!(kept.count(), 1);
        fs::remove_dir_all(&state).unwrap();
    }
}
