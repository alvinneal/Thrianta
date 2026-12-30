//! Append-only audit log (AUD-01, AUD-02): one JSON object per line, each
//! naming the hash of the line before it. The chain continues across the
//! daily files. Signed checkpoints (AUD-03) follow in phase 5; until then a
//! root user could rewrite the whole chain unnoticed.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};
use thrianta_common::event::Event;

/// Longer lines are never written, and refused when reading.
/// More than an event with the largest `ibac` record that there can be.
const MAX_LINE: u64 = 512 * 1024;
const MAX_PENDING: usize = 256 * 1024;
/// How a serialized record ends before its hash is known.
const EMPTY_HASH: &[u8] = br#""hash":""}"#;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit log i/o: {0}")]
    Io(#[from] io::Error),
    #[error("{file}, line {line}: {reason}")]
    Broken {
        file: String,
        line: u64,
        reason: &'static str,
    },
    #[error("an event is too large for the audit log")]
    TooLarge,
    #[error("an event cannot be written as JSON")]
    Json,
    #[error("an earlier write failed, so the end of the log is unknown")]
    Failed,
}

/// `hash` covers the record serialized with an empty `hash`; `prev_hash` is
/// the hash of the previous line's bytes.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    prev_hash: String,
    /// `event.seq` is the record's number: it starts at 1 and never resets.
    event: Event,
    hash: String,
}

fn sha256(data: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in Sha256::digest(data) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Tail {
    seq: u64,
    line_hash: String,
}

/// Checks one line against the one before it.
fn check_line(line: &[u8], prev: &Tail) -> Result<Tail, &'static str> {
    let mut rec: Record = serde_json::from_slice(line).map_err(|_| "not a valid record")?;
    let hash = std::mem::take(&mut rec.hash);
    let body = serde_json::to_vec(&rec).map_err(|_| "not a valid record")?;
    if sha256(&body) != hash {
        return Err("the record was changed");
    }
    if rec.prev_hash != prev.line_hash {
        return Err("does not follow the previous record");
    }
    if Some(rec.event.seq) != prev.seq.checked_add(1) {
        return Err("a record is missing");
    }
    rec.hash = hash;
    // One spelling only: no extra spaces, no reordered or repeated keys.
    if serde_json::to_vec(&rec).ok().as_deref() != Some(line) {
        return Err("not in canonical form");
    }
    Ok(Tail {
        seq: rec.event.seq,
        line_hash: sha256(line),
    })
}

/// The log files in order. ISO dates sort by time.
fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let name = e?.file_name();
        if name
            .to_str()
            .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
        {
            out.push(dir.join(name));
        }
    }
    out.sort();
    Ok(out)
}

/// Verifies the whole chain and returns the number of records.
pub fn verify(dir: &Path) -> Result<u64, AuditError> {
    let mut tail = Tail {
        seq: 0,
        line_hash: GENESIS.into(),
    };
    for path in files(dir)? {
        tail = verify_file(&path, tail)?.0;
    }
    Ok(tail.seq)
}

/// Returns the new tail and the length of the complete lines.
fn verify_file(path: &Path, mut tail: Tail) -> Result<(Tail, u64), AuditError> {
    let mut reader = BufReader::new(File::open(path)?);
    let (mut line, mut number, mut length) = (Vec::new(), 0u64, 0u64);
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok((tail, length));
        }
        number = number.saturating_add(1);
        let broken = |reason| AuditError::Broken {
            file: path.display().to_string(),
            line: number,
            reason,
        };
        let Some(body) = line.strip_suffix(b"\n") else {
            return Err(broken("incomplete last line"));
        };
        tail = check_line(body, &tail).map_err(broken)?;
        length = length.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

pub struct Writer {
    dir: PathBuf,
    file: File,
    date: String,
    tail: Tail,
    /// Appended, not yet written.
    pending: Vec<u8>,
    /// Written, not yet synced.
    dirty: bool,
    /// Set while writing. Stays set after an error: part of a line may be in
    /// the file, and writing anything after it would break the chain.
    failed: bool,
}

/// Dropping the writer loses nothing that was appended.
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// What [`Writer::open`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// Bytes of an unfinished last line (a crash while writing). They were
    /// moved to a `.torn` file next to the log.
    pub torn_bytes: u64,
}

impl Writer {
    /// Opens the log in `dir`, which must exist and be private to root, and
    /// verifies the newest file. Refuses to extend a broken log, so tampering
    /// cannot be buried under new records.
    pub fn open(dir: &Path, now_secs: u64) -> Result<(Self, Opened), AuditError> {
        let mut tail = Tail {
            seq: 0,
            line_hash: GENESIS.into(),
        };
        let mut opened = Opened::default();
        if let Some(last) = files(dir)?.pop() {
            opened.torn_bytes = cut_torn_line(&last)?;
            // The first line states what it follows; `verify` checks that
            // link against the older files.
            tail = match first_line(&last)? {
                Some(rec) => {
                    let before = Tail {
                        seq: rec.event.seq.saturating_sub(1),
                        line_hash: rec.prev_hash,
                    };
                    verify_file(&last, before)?.0
                }
                // Created, then crashed before the first line.
                None => {
                    fs::remove_file(&last)?;
                    return Self::open(dir, now_secs).map(|(w, _)| (w, opened));
                }
            };
        }
        let date = utc_date(now_secs);
        let file = append_to(dir, &date)?;
        Ok((
            Self {
                dir: dir.into(),
                file,
                date,
                tail,
                pending: Vec::new(),
                dirty: false,
                failed: false,
            },
            opened,
        ))
    }

    /// Numbers the event and links it to the one before. Call
    /// [`Writer::flush`] or [`Writer::sync`] to write it.
    pub fn append(&mut self, mut event: Event, now_secs: u64) -> Result<Event, AuditError> {
        if self.failed {
            return Err(AuditError::Failed);
        }
        let date = utc_date(now_secs);
        // Never go back to an older file if the clock is set back.
        if date > self.date {
            self.sync()?;
            self.file = append_to(&self.dir, &date)?;
            self.date = date;
        }
        event.seq = self.tail.seq.checked_add(1).ok_or(AuditError::TooLarge)?;
        let rec = Record {
            prev_hash: self.tail.line_hash.clone(),
            event,
            hash: String::new(),
        };
        let mut line = serde_json::to_vec(&rec).map_err(|_| AuditError::Json)?;
        let hash = sha256(&line);
        // `hash` is the last field, so it can be filled in without
        // serializing everything again.
        if !line.ends_with(EMPTY_HASH) {
            return Err(AuditError::Json);
        }
        line.truncate(line.len().saturating_sub(2));
        line.extend_from_slice(hash.as_bytes());
        line.extend_from_slice(b"\"}");
        let line_hash = sha256(&line);
        line.push(b'\n');
        if u64::try_from(line.len()).map_or(true, |n| n > MAX_LINE) {
            return Err(AuditError::TooLarge);
        }
        self.pending.extend_from_slice(&line);
        self.tail = Tail {
            seq: rec.event.seq,
            line_hash,
        };
        if self.pending.len() >= MAX_PENDING {
            self.flush()?;
        }
        Ok(rec.event)
    }

    /// The number of the last event.
    #[must_use]
    pub fn last(&self) -> u64 {
        self.tail.seq
    }

    /// Hands everything appended so far to the kernel. After this, a crash of
    /// this process loses nothing.
    pub fn flush(&mut self) -> Result<(), AuditError> {
        if self.failed {
            return Err(AuditError::Failed);
        }
        if !self.pending.is_empty() {
            self.failed = true;
            self.file.write_all(&self.pending)?;
            self.failed = false;
            self.pending.clear();
            self.dirty = true;
        }
        Ok(())
    }

    /// Makes everything appended so far survive a power failure.
    pub fn sync(&mut self) -> Result<(), AuditError> {
        self.flush()?;
        if self.dirty {
            // A second attempt can succeed without the data being on disk.
            self.failed = true;
            self.file.sync_data()?;
            self.failed = false;
            self.dirty = false;
        }
        Ok(())
    }
}

/// AUD-01: root only, append only. Mode is set at creation (SEC-06).
fn append_to(dir: &Path, date: &str) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join(format!("audit-{date}.jsonl")))
}

fn first_line(path: &Path) -> Result<Option<Record>, AuditError> {
    let mut line = Vec::new();
    BufReader::new(File::open(path)?)
        .take(MAX_LINE)
        .read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(&line)
        .map(Some)
        .map_err(|_| AuditError::Broken {
            file: path.display().to_string(),
            line: 1,
            reason: "not a valid record",
        })
}

/// Moves an unfinished last line to a side file and returns its length.
fn cut_torn_line(path: &Path) -> io::Result<u64> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let len = f.metadata()?.len();
    let from = len.saturating_sub(MAX_LINE);
    f.seek(SeekFrom::Start(from))?;
    let mut end = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take(MAX_LINE)
        .read_to_end(&mut end)?;
    let keep = end
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i.saturating_add(1));
    let torn = end.get(keep..).unwrap_or_default();
    if torn.is_empty() {
        return Ok(0);
    }
    if keep == 0 && from > 0 {
        return Err(io::Error::other("the last line is too long"));
    }
    let size = u64::try_from(torn.len()).unwrap_or(u64::MAX);
    let side = path.with_extension(format!("{len}.torn"));
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(side)?
        .write_all(torn)?;
    f.set_len(len.saturating_sub(size))?;
    f.sync_all()?;
    Ok(size)
}

/// `YYYY-MM-DD` in UTC (Howard Hinnant's civil-from-days algorithm).
fn utc_date(secs: u64) -> String {
    #[allow(clippy::arithmetic_side_effects)] // bounded by the clamp
    let (y, m, d) = {
        let z = (secs / 86_400).min(3_000_000) + 719_468;
        let (era, doe) = (z / 146_097, z % 146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (
            yoe + era * 400 + u64::from(m <= 2),
            m,
            doy - (153 * mp + 2) / 5 + 1,
        )
    };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::{
        bytes::RawBytes,
        event::{
            Attribution, Decision, EVENT_VERSION, EventClass, Flags, IbacRecord, Severity, Source,
            Target,
        },
        id::{SandboxId, TaskId},
    };

    const DAY: u64 = 86_400;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("thrianta-audit-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn file(&self) -> PathBuf {
            files(&self.0).unwrap().pop().unwrap()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn event() -> Event {
        Event {
            v: EVENT_VERSION,
            seq: 0,
            ts_ns: 1,
            ts_mono_ns: 1,
            sandbox_id: SandboxId::from_random_bytes([1; 16]),
            task_id: TaskId::from_random_bytes([1; 16]),
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Daemon,
            class: EventClass::SandboxCreated,
            proc: None,
            target: None,
            decision: Decision::Observed,
            rule_id: None,
            severity: Severity::Info,
            flags: Flags::default(),
            ibac: None,
        }
    }

    fn write(dir: &Dir, n: usize, now: u64) {
        let (mut w, _) = Writer::open(&dir.0, now).unwrap();
        for _ in 0..n {
            w.append(event(), now).unwrap();
        }
        w.sync().unwrap();
    }

    #[test]
    fn aud02_chain_continues_across_restarts_and_days() {
        let d = Dir::new("chain");
        write(&d, 3, DAY);
        write(&d, 2, DAY);
        write(&d, 2, 2 * DAY);
        let (mut w, _) = Writer::open(&d.0, 2 * DAY).unwrap();
        w.append(event(), 3 * DAY).unwrap();
        // The clock going back must not reopen an old file.
        assert_eq!(w.append(event(), DAY).unwrap().seq, 9);
        drop(w);
        assert_eq!(files(&d.0).unwrap().len(), 3);
        assert_eq!(verify(&d.0).unwrap(), 9);
    }

    /// A record that does not fit would end the daemon.
    #[test]
    fn ibac80_the_largest_record_fits() {
        let d = Dir::new("largest");
        let (mut w, _) = Writer::open(&d.0, DAY).unwrap();
        // Everything else in an event is limited where it comes from.
        let long = || Some(RawBytes(vec![0xff; 4096]));
        let mut e = event();
        e.ibac = IbacRecord::new("a".repeat(IbacRecord::MAX - 2).into());
        e.target = Some(Target::File {
            path: long(),
            other_path: long(),
            xattr: long(),
            dev: u64::MAX,
            ino: u64::MAX,
            mode: u32::MAX,
        });
        assert!(e.ibac.is_some());
        w.append(e, DAY).unwrap();
        w.append(event(), DAY).unwrap();
        drop(w);
        // It is found again as the last line, or in front of it.
        let (mut w, opened) = Writer::open(&d.0, DAY).unwrap();
        assert_eq!(opened.torn_bytes, 0);
        assert_eq!(w.append(event(), DAY).unwrap().seq, 3);
        w.sync().unwrap();
        assert_eq!(verify(&d.0).unwrap(), 3);
    }

    #[test]
    fn aud02_every_kind_of_tampering_is_found() {
        type Edit = fn(Vec<&str>) -> String;
        let edits: [Edit; 5] = [
            |l| [l[0], &l[1].replace("info", "high"), l[2]].join("\n") + "\n",
            |l| [l[0], l[2]].join("\n") + "\n",
            |l| [l[1], l[0], l[2]].join("\n") + "\n",
            |l| [l[0], l[1], l[1], l[2]].join("\n") + "\n",
            |l| [l[0], &l[1].replacen(':', ": ", 1), l[2]].join("\n") + "\n",
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let d = Dir::new(&format!("tamper{i}"));
            write(&d, 3, DAY);
            let text = fs::read_to_string(d.file()).unwrap();
            fs::write(d.file(), edit(text.lines().collect())).unwrap();
            assert!(
                matches!(verify(&d.0), Err(AuditError::Broken { .. })),
                "edit {i}"
            );
            assert!(
                Writer::open(&d.0, DAY).is_err(),
                "a broken log must not be extended ({i})"
            );
        }
    }

    #[test]
    fn aud02_a_deleted_day_is_found() {
        let d = Dir::new("day");
        for day in 1..=3 {
            write(&d, 1, day * DAY);
        }
        fs::remove_file(&files(&d.0).unwrap()[1]).unwrap();
        assert!(verify(&d.0).is_err());
    }

    #[test]
    fn aud01_a_crash_while_writing_loses_only_that_line() {
        let d = Dir::new("torn");
        write(&d, 2, DAY);
        let mut f = OpenOptions::new().append(true).open(d.file()).unwrap();
        f.write_all(b"{\"prev_hash\":\"ab").unwrap();
        let (mut w, opened) = Writer::open(&d.0, DAY).unwrap();
        assert_eq!(opened.torn_bytes, 16);
        assert_eq!(w.append(event(), DAY).unwrap().seq, 3);
        drop(w);
        assert_eq!(verify(&d.0).unwrap(), 3);

        // A file created but never written to.
        fs::write(d.0.join("audit-1970-01-09.jsonl"), b"").unwrap();
        let (mut w, _) = Writer::open(&d.0, 8 * DAY).unwrap();
        assert_eq!(w.append(event(), 8 * DAY).unwrap().seq, 4);
        drop(w);
        assert_eq!(verify(&d.0).unwrap(), 4);
    }

    #[test]
    fn aud02_nothing_is_written_after_a_failed_write() {
        let d = Dir::new("full");
        write(&d, 2, DAY);
        let (mut w, _) = Writer::open(&d.0, DAY).unwrap();
        w.file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        w.append(event(), DAY).unwrap();
        assert!(matches!(w.flush(), Err(AuditError::Io(_))));
        // The disk has room again, but nobody knows how the file ends.
        w.file = append_to(&d.0, "1970-01-02").unwrap();
        assert!(matches!(w.flush(), Err(AuditError::Failed)));
        assert!(matches!(w.sync(), Err(AuditError::Failed)));
        assert!(matches!(w.append(event(), DAY), Err(AuditError::Failed)));
        assert!(matches!(
            w.append(event(), 2 * DAY),
            Err(AuditError::Failed)
        ));
        drop(w);
        assert_eq!(files(&d.0).unwrap().len(), 1);
        assert_eq!(verify(&d.0).unwrap(), 2);
    }

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_798_070_400), "2026-12-24");
    }
}
