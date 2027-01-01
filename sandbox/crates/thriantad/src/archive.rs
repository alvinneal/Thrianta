//! `audit archive`: sets a log aside that is from before there were signatures (AUD-03).
//! The daemon does not go on with one, and does not do this by itself.

use crate::{AUDIT, AUDIT_KEY, KEYS, STATE, explain, keys, log, only_one, private_dir};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    error::Error,
    fs::File,
    path::{Path, PathBuf},
};
use thrianta_audit::{AuditError, Old, Signer, Writer, old};
use thrianta_common::{
    event::{EventClass, Severity},
    id::{SandboxId, TaskId},
};

/// Returns where the old log is now. For root, while no daemon runs.
pub fn run() -> Result<PathBuf, Box<dyn Error>> {
    if thrianta_sys::euid() != 0 {
        return Err("only for root".into());
    }
    thrianta_sys::umask(0o077); // DMN-02
    let state = Path::new(STATE);
    private_dir(state, 0o700)?;
    let _lock = only_one().map_err(|e| format!("{e}. First: sudo systemctl stop thriantad"))?;
    for dir in [AUDIT, KEYS] {
        private_dir(Path::new(dir), 0o700)?;
    }
    let signer = Signer::new(&*keys::open(Path::new(KEYS), AUDIT_KEY)?);
    archive(state, Path::new(AUDIT), signer, log::now().as_secs())
}

fn archive(
    state: &Path,
    audit: &Path,
    signer: Signer,
    now: u64,
) -> Result<PathBuf, Box<dyn Error>> {
    let Some(found) = old(audit)? else {
        return Err("nothing was moved: there is no log without signatures here".into());
    };
    // The new log is made under the name that the old one gets. Then they change places in
    // one step, so there is always one of the two, and a complete one.
    let aside = state.join(format!("audit-unsigned-{now}"));
    std::fs::create_dir(&aside)?;
    let made = start(&aside, &found, signer, now).map_err(explain);
    let swapped = made.and_then(|()| {
        File::open(&aside)?.sync_all()?;
        renameat_with(CWD, &aside, CWD, audit, RenameFlags::EXCHANGE)?;
        Ok(File::open(state)?.sync_all()?)
    });
    if let Err(e) = swapped {
        return Err(format!(
            "{e}. The old log is where it was, or in {}",
            aside.display()
        )
        .into());
    }
    Ok(aside)
}

fn start(aside: &Path, found: &Old, signer: Signer, now: u64) -> Result<(), AuditError> {
    let (mut writer, _) = Writer::open(aside, signer, now)?;
    let what = format!(
        "an older log without signatures was set aside in {}: {} files, {} records, sha256 of all \
         files in order {}",
        aside.display(),
        found.files,
        found.lines,
        found.sha256
    );
    let nobody = (
        SandboxId::from_random_bytes([0; 16]),
        TaskId::from_random_bytes([0; 16]),
    );
    let event = log::own_event(nobody, EventClass::AuditGap, Severity::High, &what);
    writer.append(event, now)?;
    writer.checkpoint(log::now_ns(), thrianta_sys::monotonic_ns())?;
    writer.sync()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use thrianta_audit::verify;

    #[test]
    fn aud03_an_old_log_is_set_aside_and_recorded() {
        let base = std::env::temp_dir().join(format!("thr-archive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let audit = base.join("audit");
        fs::create_dir_all(&audit).unwrap();
        let signer = || Signer::new(&[7; 32]);
        let to = || archive(&base, &audit, signer(), 86_400);
        assert!(to().is_err(), "there is no log");
        let old = "{\"prev_hash\":\"0\",\"event\":{},\"hash\":\"0\"}\n";
        // Not one of ours: refused, and nothing moves.
        fs::write(audit.join("audit-1970-01-01.jsonl"), old).unwrap();
        assert!(to().is_err());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);

        // One as the version before wrote it: the same without its signature.
        fs::remove_dir_all(&audit).unwrap();
        fs::create_dir(&audit).unwrap();
        let (mut w, _) = Writer::open(&audit, signer(), 1).unwrap();
        let nobody = (
            SandboxId::from_random_bytes([0; 16]),
            TaskId::from_random_bytes([0; 16]),
        );
        let e = log::own_event(nobody, EventClass::AuditGap, Severity::Low, "x");
        w.append(e, 1).unwrap();
        w.sync().unwrap();
        drop(w);
        let file = audit.join("audit-1970-01-01.jsonl");
        let text = fs::read_to_string(&file).unwrap();
        let (_, rest) = text.split_once('\n').unwrap();
        fs::write(&file, rest).unwrap();
        assert!(matches!(
            Writer::open(&audit, signer(), 1),
            Err(AuditError::Unsigned)
        ));
        let aside = to().unwrap();
        assert_eq!(aside, base.join("audit-unsigned-86400"));
        let kept = fs::read_to_string(aside.join("audit-1970-01-01.jsonl")).unwrap();
        assert_eq!(kept, rest);
        // The new log is good, says where the old one is, and goes on.
        let new = fs::read_to_string(audit.join("audit-1970-01-02.jsonl")).unwrap();
        assert!(
            new.contains("audit-unsigned-86400: 1 files, 1 records"),
            "{new}"
        );
        assert_eq!(verify(&audit, &signer().public()).unwrap().last, 3);
        assert!(Writer::open(&audit, signer(), 86_400).is_ok());
        // Not a second time.
        assert!(to().is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
