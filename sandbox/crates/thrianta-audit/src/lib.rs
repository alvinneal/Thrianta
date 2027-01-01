//! Append-only audit log (AUD-01, AUD-02): one JSON object per line, each
//! naming the hash of the line before it. The chain continues across the
//! daily files.
//!
//! AUD-03: every file starts with a checkpoint, a record with a signature over
//! everything before it, and at most [`EVERY`] records follow until the next
//! one. So a log without its signatures is a broken log, not an old one.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod sign;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use thrianta_common::{
    bytes::RawBytes,
    event::{
        Attribution, Decision, EVENT_VERSION, Event, EventClass, Flags, Severity, Source, Target,
    },
    id::{SandboxId, TaskId},
};

pub use sign::{PublicKey, Signer};

/// AUD-03: a checkpoint is written after so many records, or so much time.
const EVERY: u64 = 1000;
const INTERVAL: Duration = Duration::from_secs(60);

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
    #[error("there is no complete record")]
    Empty,
    #[error("the log has no signatures")]
    Unsigned,
    #[error("records at the end are missing or others: number {0} is not the one that was written")]
    End(u64),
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
    sign::hex(&Sha256::digest(data))
}

/// The last record, and with it everything before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    /// SHA-256 of its line. The next record has it as `prev_hash`.
    pub line_hash: String,
}

impl Head {
    /// Before the first record.
    fn genesis() -> Self {
        Self {
            seq: 0,
            line_hash: GENESIS.into(),
        }
    }
}

#[derive(Debug, Clone)]
struct Tail {
    head: Head,
    /// What the last checkpoint vouches for. `None` before the first one.
    signed: Option<Head>,
    /// Records after the last checkpoint.
    unsigned: u64,
}

impl From<Head> for Tail {
    fn from(head: Head) -> Self {
        Self {
            head,
            signed: None,
            unsigned: 0,
        }
    }
}

/// Checks one line against the one before it.
fn check_line(
    line: &[u8],
    tail: &Tail,
    first: bool,
    key: &PublicKey,
) -> Result<Tail, &'static str> {
    let prev = &tail.head;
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
    let head = Head {
        seq: rec.event.seq,
        line_hash: sha256(line),
    };
    if rec.event.class == EventClass::AuditCheckpoint {
        let Some(Target::Other { detail }) = &rec.event.target else {
            return Err("not a valid signature");
        };
        key.check(prev, &detail.0)?;
        return Ok(Tail {
            head,
            signed: Some(prev.clone()),
            unsigned: 0,
        });
    }
    let unsigned = tail.unsigned.saturating_add(1);
    if first || unsigned > EVERY {
        return Err("a signature is missing");
    }
    Ok(Tail {
        head,
        signed: tail.signed.clone(),
        unsigned,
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

/// Whether any file starts with a signature, as all do in a log of this version. If none
/// does, the log is older, or somebody has removed them all.
fn is_signed(dir: &Path) -> Result<bool, AuditError> {
    for path in files(dir)? {
        // What cannot be read is no old log.
        if first_line(&path)?.is_some_and(|r| r.event.class == EventClass::AuditCheckpoint) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An old log without signatures, for the record of where it went.
#[derive(Debug, PartialEq, Eq)]
pub struct Old {
    pub files: usize,
    pub lines: u64,
    /// SHA-256 of all its files, one after the other in the order of their names.
    pub sha256: String,
}

/// `None` if there is no log, or one with signatures.
pub fn old(dir: &Path) -> Result<Option<Old>, AuditError> {
    let all = files(dir)?;
    if all.is_empty() || is_signed(dir)? {
        return Ok(None);
    }
    let (mut hash, mut lines, mut part) = (Sha256::new(), 0u64, vec![0u8; 64 * 1024]);
    for path in &all {
        let mut file = File::open(path)?;
        loop {
            let n = file.read(&mut part)?;
            let Some(read) = part.get(..n).filter(|r| !r.is_empty()) else {
                break;
            };
            hash.update(read);
            let ends = read.iter().filter(|b| **b == b'\n').count();
            lines = lines.saturating_add(u64::try_from(ends).unwrap_or(u64::MAX));
        }
    }
    Ok(Some(Old {
        files: all.len(),
        lines,
        sha256: sign::hex(&hash.finalize()),
    }))
}

/// What [`verify`] found in a log without errors.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    /// The number of the last record.
    pub last: u64,
    /// The last record that a signature covers.
    pub signed: Head,
    /// The last line is not complete: it is being written, or the machine
    /// stopped while it was.
    pub unfinished: bool,
}

/// AUD-05: checks the chain and the signatures of a log, or of one file of it.
/// Nothing in the log tells that records at its very end are missing.
pub fn verify(path: &Path, key: &PublicKey) -> Result<Verified, AuditError> {
    verify_each(path, key, &mut |_| ())
}

/// The same, and `good` gets each record that is as it was written, until the first that is
/// not. So who remembers one can tell whether it is still there.
pub fn verify_each(
    path: &Path,
    key: &PublicKey,
    good: &mut dyn FnMut(&Head),
) -> Result<Verified, AuditError> {
    let (files, mut tail) = if fs::metadata(path)?.is_dir() {
        (files(path)?, Head::genesis().into())
    } else {
        // What came before this file is known from its first line, which is
        // a signature over exactly that.
        let first = first_line(path)?.ok_or(AuditError::Empty)?;
        (vec![path.into()], before(first))
    };
    let mut unfinished = false;
    for (i, path) in files.iter().enumerate() {
        (tail, unfinished) = verify_file(path, tail, key, good)?;
        if unfinished && i.saturating_add(1) < files.len() {
            return Err(AuditError::Broken {
                file: path.display().to_string(),
                line: 0,
                reason: "its last line is not complete, and another file follows",
            });
        }
    }
    Ok(Verified {
        last: tail.head.seq,
        signed: tail.signed.ok_or(AuditError::Empty)?,
        unfinished,
    })
}

/// What `rec`, the first record of a file, says about the one before it.
fn before(rec: Record) -> Tail {
    Head {
        seq: rec.event.seq.saturating_sub(1),
        line_hash: rec.prev_hash,
    }
    .into()
}

/// Returns the new tail, and whether the file ends with half a line.
fn verify_file(
    path: &Path,
    mut tail: Tail,
    key: &PublicKey,
    good: &mut dyn FnMut(&Head),
) -> Result<(Tail, bool), AuditError> {
    let mut reader = BufReader::new(File::open(path)?);
    let (mut line, mut number) = (Vec::new(), 0u64);
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok((tail, false));
        }
        number = number.saturating_add(1);
        let broken = |reason| AuditError::Broken {
            file: path.display().to_string(),
            line: number,
            reason,
        };
        let Some(body) = line.strip_suffix(b"\n") else {
            if u64::try_from(n).is_ok_and(|n| n < MAX_LINE) {
                return Ok((tail, true));
            }
            return Err(broken("the line is too long"));
        };
        tail = check_line(body, &tail, number == 1, key).map_err(broken)?;
        good(&tail.head);
    }
}

pub struct Writer {
    dir: PathBuf,
    signer: Signer,
    signed_at: Instant,
    /// The file has no record yet, and has to start with a checkpoint.
    empty: bool,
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
    /// AUD-07: the file as it was after the last write, and the older ones.
    seen: Seen,
    older: BTreeMap<OsString, Seen>,
    /// Somebody else wrote to the file between two writes.
    touched: bool,
}

/// Enough to notice that a file is another one, or that somebody else has changed it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    file: (u64, u64),
    size: u64,
    written: (i64, i64),
}

impl From<&Metadata> for Seen {
    fn from(m: &Metadata) -> Self {
        Self {
            file: (m.dev(), m.ino()),
            size: m.size(),
            written: (m.mtime(), m.mtime_nsec()),
        }
    }
}

fn name_of(path: &Path) -> OsString {
    path.file_name().unwrap_or_default().to_owned()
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
    pub fn open(dir: &Path, signer: Signer, now_secs: u64) -> Result<(Self, Opened), AuditError> {
        let mut tail = Head::genesis().into();
        let mut opened = Opened::default();
        let mut date = utc_date(now_secs);
        if let Some(last) = files(dir)?.pop() {
            opened.torn_bytes = cut_torn_line(&last)?;
            // The first line states what it follows; `verify` checks that
            // link against the older files.
            tail = match first_line(&last)? {
                Some(rec) => match verify_file(&last, before(rec), &signer.public(), &mut |_| ()) {
                    Ok((tail, _)) => tail,
                    Err(e) if is_signed(dir)? => return Err(e),
                    Err(_) => return Err(AuditError::Unsigned),
                },
                // Created, then crashed before the first line.
                None => {
                    fs::remove_file(&last)?;
                    return Self::open(dir, signer, now_secs).map(|(w, _)| (w, opened));
                }
            };
            // The clock can have been set back. The files must stay in order.
            date = date.max(date_of(&last));
        }
        let file = append_to(dir, &date)?;
        let found = file.metadata()?;
        let mut older = BTreeMap::new();
        for path in files(dir)? {
            let name = name_of(&path);
            if name != file_name(&date) {
                older.insert(name, Seen::from(&fs::symlink_metadata(path)?));
            }
        }
        Ok((
            Self {
                dir: dir.into(),
                signer,
                signed_at: Instant::now(),
                empty: found.len() == 0,
                seen: Seen::from(&found),
                older,
                touched: false,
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

    /// Numbers the event and links it to the one before, after a checkpoint if
    /// one is needed here. Call [`Writer::flush`] or [`Writer::sync`] to write it.
    pub fn append(&mut self, event: Event, now_secs: u64) -> Result<Event, AuditError> {
        if self.failed {
            return Err(AuditError::Failed);
        }
        let date = utc_date(now_secs);
        // Never go back to an older file if the clock is set back.
        if date > self.date {
            self.sync()?;
            let file = append_to(&self.dir, &date)?;
            let new = Seen::from(&file.metadata()?);
            // It should not have been there.
            self.touched |= new.size != 0;
            let old = std::mem::replace(&mut self.seen, new);
            self.older.insert(file_name(&self.date), old);
            self.file = file;
            self.date = date;
            self.empty = true;
        }
        if self.empty || self.tail.unsigned >= EVERY {
            self.checkpoint(event.ts_ns, event.ts_mono_ns)?;
        }
        self.add(event)
    }

    /// Whether records have been without a signature for too long.
    #[must_use]
    pub fn checkpoint_due(&self) -> bool {
        self.tail.unsigned > 0 && self.signed_at.elapsed() >= INTERVAL
    }

    /// AUD-03: signs everything up to here.
    pub fn checkpoint(&mut self, ts_ns: u64, ts_mono_ns: u64) -> Result<(), AuditError> {
        let covered = self.tail.head.clone();
        let detail = RawBytes(self.signer.sign(&covered).into_bytes());
        self.add(Event {
            v: EVENT_VERSION,
            seq: 0,
            ts_ns,
            ts_mono_ns,
            sandbox_id: SandboxId::from_random_bytes([0; 16]),
            task_id: TaskId::from_random_bytes([0; 16]),
            tool_call_id: None,
            attribution: Attribution::None,
            source: Source::Daemon,
            class: EventClass::AuditCheckpoint,
            proc: None,
            target: Some(Target::Other { detail }),
            decision: Decision::Observed,
            rule_id: None,
            severity: Severity::Info,
            flags: Flags::default(),
            ibac: None,
        })?;
        self.tail.signed = Some(covered);
        self.tail.unsigned = 0;
        self.signed_at = Instant::now();
        Ok(())
    }

    /// What is needed to check this log: where it is, who signs it, and how it ends.
    #[must_use]
    pub fn known(&self) -> (PathBuf, PublicKey, Head) {
        (
            self.dir.clone(),
            self.signer.public(),
            self.tail.head.clone(),
        )
    }

    /// The last record with a signature, for a note outside of the log.
    #[must_use]
    pub fn signed(&self) -> Option<&Head> {
        self.tail.signed.as_ref()
    }

    fn add(&mut self, mut event: Event) -> Result<Event, AuditError> {
        if self.failed {
            return Err(AuditError::Failed);
        }
        let seq = self.tail.head.seq.checked_add(1);
        event.seq = seq.ok_or(AuditError::TooLarge)?;
        let rec = Record {
            prev_hash: self.tail.head.line_hash.clone(),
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
        self.empty = false;
        self.tail.head = Head {
            seq: rec.event.seq,
            line_hash,
        };
        self.tail.unsigned = self.tail.unsigned.saturating_add(1);
        if self.pending.len() >= MAX_PENDING {
            self.flush()?;
        }
        Ok(rec.event)
    }

    /// AUD-07: what somebody else did to the files of the log since it was opened. `None`:
    /// nothing. Only [`verify`] can tell for sure: root can hide a change from this.
    pub fn changed(&self) -> io::Result<Option<String>> {
        let own = file_name(&self.date);
        let expected = || self.older.iter().chain([(&own, &self.seen)]);
        let say = |name: &OsString, what| Some(format!("{} {what}", name.to_string_lossy()));
        let mut now = BTreeMap::new();
        let found = files(&self.dir).and_then(|all| {
            for path in all {
                match fs::symlink_metadata(&path) {
                    Ok(m) => now.insert(name_of(&path), Seen::from(&m)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e),
                };
            }
            Ok(())
        });
        match found {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(Some("its directory is gone".into()));
            }
            other => other?,
        }
        for (name, was) in expected() {
            let what = match now.remove(name) {
                None => "was deleted",
                Some(is) if is.file != was.file => "was replaced",
                Some(is) if is.size < was.size => "was cut short",
                Some(is) if is != *was => "was changed",
                Some(_) if self.touched && *name == own => "was changed",
                Some(_) => continue,
            };
            return Ok(say(name, what));
        }
        Ok(now.keys().next().and_then(|name| say(name, "was added")))
    }

    /// The last record, for a note in the log that follows this one.
    #[must_use]
    pub fn head(&self) -> &Head {
        &self.tail.head
    }

    #[must_use]
    pub fn signer(&self) -> Signer {
        self.signer.clone()
    }

    /// The directory of the log has another name now.
    pub fn moved_to(&mut self, dir: &Path) {
        self.dir = dir.into();
    }

    /// The number of the last event.
    #[must_use]
    pub fn last(&self) -> u64 {
        self.tail.head.seq
    }

    /// Hands everything appended so far to the kernel. After this, a crash of
    /// this process loses nothing.
    pub fn flush(&mut self) -> Result<(), AuditError> {
        if self.failed {
            return Err(AuditError::Failed);
        }
        if !self.pending.is_empty() {
            self.failed = true;
            self.touched |= Seen::from(&self.file.metadata()?) != self.seen;
            self.file.write_all(&self.pending)?;
            let old = std::mem::replace(&mut self.seen, Seen::from(&self.file.metadata()?));
            let new = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
            self.touched |= self.seen.size != old.size.saturating_add(new);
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
        .open(dir.join(file_name(date)))
}

fn file_name(date: &str) -> OsString {
    format!("audit-{date}.jsonl").into()
}

/// The date in the name of one of our [`files`].
fn date_of(path: &Path) -> String {
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    name.trim_start_matches("audit-").into()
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
    use thrianta_common::event::IbacRecord;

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

    fn signer() -> Signer {
        Signer::new(&[7; 32])
    }

    fn open(dir: &Dir, now: u64) -> Result<(Writer, Opened), AuditError> {
        Writer::open(&dir.0, signer(), now)
    }

    /// The number of records, checkpoints included.
    fn verify(dir: &Path) -> Result<u64, AuditError> {
        super::verify(dir, &signer().public()).map(|v| v.last)
    }

    fn write(dir: &Dir, n: usize, now: u64) {
        let (mut w, _) = open(dir, now).unwrap();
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
        let (mut w, _) = open(&d, 2 * DAY).unwrap();
        w.append(event(), 3 * DAY).unwrap();
        // The clock going back must not reopen an old file.
        assert_eq!(w.append(event(), DAY).unwrap().seq, 9 + 3);
        drop(w);
        assert_eq!(files(&d.0).unwrap().len(), 3);
        assert_eq!(verify(&d.0).unwrap(), 9 + 3);
    }

    #[test]
    fn aud07_a_running_writer_notices_what_others_do() {
        type Do = fn(&Path, &Path);
        let cases: [(Do, &str); 9] = [
            (|_, now| fs::remove_file(now).unwrap(), "was deleted"),
            (|old, _| fs::remove_file(old).unwrap(), "was deleted"),
            (
                |_, now| {
                    let copy = now.with_extension("tmp");
                    fs::copy(now, &copy).unwrap();
                    fs::rename(copy, now).unwrap();
                },
                "was replaced",
            ),
            (
                |_, now| {
                    File::options()
                        .write(true)
                        .open(now)
                        .unwrap()
                        .set_len(0)
                        .unwrap()
                },
                "was cut short",
            ),
            (|old, _| fs::write(old, "").unwrap(), "was cut short"),
            (
                |_, now| {
                    let text = fs::read_to_string(now).unwrap().replace("info", "high");
                    fs::write(now, text).unwrap();
                },
                "was changed",
            ),
            (
                |_, now| {
                    let mut f = File::options().append(true).open(now).unwrap();
                    f.write_all(b"{}\n").unwrap();
                },
                "was changed",
            ),
            (
                |_, now| fs::write(now.with_file_name("audit-2999-01-01.jsonl"), "").unwrap(),
                "was added",
            ),
            (
                |_, now| fs::remove_dir_all(now.parent().unwrap()).unwrap(),
                "directory is gone",
            ),
        ];
        for (what, expected) in cases {
            // Noticed at once, and also if more is written before anybody looks.
            for writes in [false, true] {
                let d = Dir::new("noticed");
                write(&d, 2, DAY);
                let (mut w, _) = open(&d, DAY).unwrap();
                w.append(event(), DAY).unwrap();
                w.append(event(), 2 * DAY).unwrap();
                w.sync().unwrap();
                let all = files(&d.0).unwrap();
                assert_eq!(w.changed().unwrap(), None);
                // The clock of the file system is not finer than this.
                std::thread::sleep(Duration::from_millis(20));
                what(&all[0], &all[1]);
                if writes {
                    w.append(event(), 2 * DAY).unwrap();
                    w.sync().unwrap();
                }
                let said = w.changed().unwrap().expect(expected);
                assert!(
                    said.contains(expected) || writes && said.contains("was changed"),
                    "{said}"
                );
                fs::create_dir_all(&d.0).unwrap();
            }
        }
    }

    /// A record that does not fit would end the daemon.
    #[test]
    fn ibac80_the_largest_record_fits() {
        let d = Dir::new("largest");
        let (mut w, _) = open(&d, DAY).unwrap();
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
        let (mut w, opened) = open(&d, DAY).unwrap();
        assert_eq!(opened.torn_bytes, 0);
        assert_eq!(w.append(event(), DAY).unwrap().seq, 4);
        w.sync().unwrap();
        assert_eq!(verify(&d.0).unwrap(), 4);
    }

    #[test]
    fn aud02_every_kind_of_tampering_is_found() {
        type Edit = fn(Vec<&str>) -> String;
        let edits: [Edit; 7] = [
            |l| [l[1], l[2]].join("\n") + "\n",
            |l| [&l[0].replace("ed25519 ", "ed25519  "), l[1], l[2]].join("\n") + "\n",
            |l| [l[0], &l[1].replace("info", "high"), l[2]].join("\n") + "\n",
            |l| [l[0], l[2]].join("\n") + "\n",
            |l| [l[1], l[0], l[2]].join("\n") + "\n",
            |l| [l[0], l[1], l[1], l[2]].join("\n") + "\n",
            |l| [l[0], &l[1].replacen(':', ": ", 1), l[2]].join("\n") + "\n",
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let d = Dir::new(&format!("tamper{i}"));
            write(&d, 2, DAY);
            let text = fs::read_to_string(d.file()).unwrap();
            fs::write(d.file(), edit(text.lines().collect())).unwrap();
            assert!(
                matches!(verify(&d.0), Err(AuditError::Broken { .. })),
                "edit {i}"
            );
            assert!(
                open(&d, DAY).is_err(),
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
        let (mut w, opened) = open(&d, DAY).unwrap();
        assert_eq!(opened.torn_bytes, 16);
        assert_eq!(w.append(event(), DAY).unwrap().seq, 4);
        drop(w);
        assert_eq!(verify(&d.0).unwrap(), 4);

        // A file created but never written to.
        fs::write(d.0.join("audit-1970-01-09.jsonl"), b"").unwrap();
        let (mut w, _) = open(&d, 8 * DAY).unwrap();
        assert_eq!(w.append(event(), 8 * DAY).unwrap().seq, 6);
        drop(w);
        assert_eq!(verify(&d.0).unwrap(), 6);
    }

    #[test]
    fn aud02_nothing_is_written_after_a_failed_write() {
        let d = Dir::new("full");
        write(&d, 2, DAY);
        let (mut w, _) = open(&d, DAY).unwrap();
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
        assert_eq!(verify(&d.0).unwrap(), 3);
    }

    /// Writes the chain anew, as someone can who has no key.
    fn rehash(path: &Path, prev: &str, mut seq: u64, change: impl Fn(&mut Vec<Record>)) {
        let text = fs::read_to_string(path).unwrap();
        let mut all: Vec<Record> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        change(&mut all);
        let (mut prev, mut out) = (prev.to_owned(), String::new());
        for mut rec in all {
            rec.prev_hash = prev;
            rec.event.seq = seq;
            rec.hash = String::new();
            rec.hash = sha256(&serde_json::to_vec(&rec).unwrap());
            let line = serde_json::to_string(&rec).unwrap();
            prev = sha256(line.as_bytes());
            seq += 1;
            out += &(line + "\n");
        }
        fs::write(path, out).unwrap();
    }

    fn reason(r: Result<u64, AuditError>) -> (u64, &'static str) {
        match r {
            Err(AuditError::Broken { line, reason, .. }) => (line, reason),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn aud03_a_new_chain_without_the_key_is_found() {
        type Change = fn(&mut Vec<Record>);
        let cases: [(Change, u64, &str); 5] = [
            // Nothing changed: the same log again.
            (|_| (), 0, ""),
            (
                |a| a[1].event.severity = Severity::High,
                1002,
                "the signature is wrong",
            ),
            (|a| drop(a.remove(5)), 1001, "the signature is wrong"),
            (
                |a| a.retain(|r| r.event.class != EventClass::AuditCheckpoint),
                1,
                "a signature is missing",
            ),
            (|a| drop(a.remove(1001)), 1002, "a signature is missing"),
        ];
        for (i, (change, line, why)) in cases.into_iter().enumerate() {
            let d = Dir::new(&format!("rehash{i}"));
            write(&d, 1005, DAY);
            rehash(&d.file(), GENESIS, 1, change);
            if why.is_empty() {
                assert_eq!(verify(&d.0).unwrap(), 1007);
            } else {
                assert_eq!(reason(verify(&d.0)), (line, why), "{i}");
                assert!(open(&d, DAY).is_err(), "{i}");
            }
        }
    }

    #[test]
    fn aud03_a_log_of_another_key_is_told_from_a_changed_one() {
        let d = Dir::new("key");
        write(&d, 2, DAY);
        let other = Signer::new(&[8; 32]);
        let r = super::verify(&d.0, &other.public()).map(|v| v.last);
        assert_eq!(reason(r), (1, "signed with another key"));
        // A new key after the old one was lost must not go on with the log.
        assert!(Writer::open(&d.0, other, DAY).is_err());
        // The name of the right key with the signature of another one.
        let forged = Signer::new(&[8; 32]).sign(&Head::genesis());
        let (_, signature) = forged.rsplit_once(' ').unwrap();
        let text = format!("ed25519 {} {signature}", signer().public());
        rehash(&d.file(), GENESIS, 1, |all| {
            let detail = RawBytes(text.clone().into_bytes());
            all[0].event.target = Some(Target::Other { detail });
        });
        assert_eq!(reason(verify(&d.0)), (1, "the signature is wrong"));
    }

    #[test]
    fn aud03_signs_after_1000_records_and_after_a_minute() {
        let d = Dir::new("every");
        let (mut w, _) = open(&d, DAY).unwrap();
        assert!(!w.checkpoint_due(), "nothing to sign");
        for _ in 0..2500 {
            w.append(event(), DAY).unwrap();
        }
        // Records 1, 1002 and 2003 are checkpoints.
        assert_eq!(w.signed().unwrap().seq, 2002);
        assert!(!w.checkpoint_due());
        w.signed_at = Instant::now().checked_sub(INTERVAL).unwrap();
        assert!(w.checkpoint_due());
        w.checkpoint(1, 1).unwrap();
        assert!(!w.checkpoint_due());
        let head = w.signed().unwrap().clone();
        drop(w);
        let found = super::verify(&d.0, &signer().public()).unwrap();
        assert_eq!((found.last, found.signed.seq), (2504, 2503));
        assert_eq!(found.signed, head);
        // `prev_hash` of the checkpoint, so it can be looked up.
        let text = fs::read_to_string(d.file()).unwrap();
        assert!(text.contains(&format!("{{\"prev_hash\":\"{}\"", head.line_hash)));
    }

    #[test]
    fn aud05_the_end_is_missing() {
        let d = Dir::new("end");
        let (mut w, _) = open(&d, DAY).unwrap();
        for _ in 0..5 {
            w.append(event(), DAY).unwrap();
        }
        w.flush().unwrap();
        let (dir, key, head) = w.known();
        let find = || {
            let (mut last, mut found) = (0, false);
            let r = verify_each(&dir, &key, &mut |h| {
                last = h.seq;
                found |= *h == head;
            });
            (r.is_ok(), last, found)
        };
        assert_eq!(find(), (true, 6, true));
        let text = fs::read_to_string(d.file()).unwrap();
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        fs::write(d.file(), lines[..4].concat()).unwrap();
        assert_eq!(find(), (true, 4, false), "only who remembers can tell");
        fs::write(d.file(), text.replacen("\"seq\":3", "\"seq\":9", 1)).unwrap();
        assert_eq!(find(), (false, 2, false));
    }

    #[test]
    fn aud05_one_file_and_an_unfinished_line() {
        let d = Dir::new("file");
        write(&d, 3, DAY);
        write(&d, 2, 2 * DAY);
        let key = signer().public();
        let found = super::verify(&d.file(), &key).unwrap();
        assert_eq!((found.last, found.signed.seq), (7, 4));
        // Numbered as if there had been more before it. In the whole log, the
        // files before show that.
        let text = fs::read_to_string(d.file()).unwrap();
        let first: Record = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        rehash(&d.file(), &first.prev_hash, 50, |_| ());
        let r = super::verify(&d.file(), &key).map(|v| v.last);
        assert_eq!(reason(r), (1, "the signature is wrong"));
        rehash(&d.file(), &first.prev_hash, 5, |_| ());
        assert_eq!(fs::read_to_string(d.file()).unwrap(), text);
        let half = || {
            let mut f = OpenOptions::new().append(true).open(d.file()).unwrap();
            f.write_all(b"{\"prev").unwrap();
        };
        half();
        let found = super::verify(&d.0, &key).unwrap();
        assert!(found.unfinished && found.last == 7);
        // Not at the end.
        fs::write(d.0.join("audit-1970-01-09.jsonl"), b"").unwrap();
        assert!(super::verify(&d.0, &key).is_err());
        let none = Dir::new("none");
        assert!(matches!(
            super::verify(&none.0, &key),
            Err(AuditError::Empty)
        ));
    }

    #[test]
    fn aud03_the_clock_can_go_back_while_the_daemon_is_down() {
        let d = Dir::new("back");
        write(&d, 1, 3 * DAY);
        write(&d, 1, DAY);
        assert_eq!(files(&d.0).unwrap().len(), 1);
        assert_eq!(verify(&d.0).unwrap(), 3);
    }

    #[test]
    fn aud03_a_log_without_any_signature_is_named() {
        let d = Dir::new("old");
        assert_eq!(old(&d.0).unwrap(), None, "no log");
        write(&d, 3, DAY);
        write(&d, 2, 2 * DAY);
        assert_eq!(old(&d.0).unwrap(), None, "signed");
        assert!(!matches!(open(&d, DAY), Err(AuditError::Unsigned)));
        let strip = |path: &Path| {
            rehash(path, GENESIS, 1, |a| {
                a.retain(|r| r.event.class != EventClass::AuditCheckpoint);
            });
        };
        let all = files(&d.0).unwrap();
        // One signature is enough to know that this is no old log.
        strip(&all[1]);
        assert!(matches!(open(&d, DAY), Err(AuditError::Broken { .. })));
        assert_eq!(old(&d.0).unwrap(), None);
        strip(&all[0]);
        assert!(matches!(open(&d, DAY), Err(AuditError::Unsigned)));
        let text = fs::read_to_string(&all[0]).unwrap() + &fs::read_to_string(&all[1]).unwrap();
        let expected = Old {
            files: 2,
            lines: 5,
            sha256: sha256(text.as_bytes()),
        };
        assert_eq!(old(&d.0).unwrap(), Some(expected));
    }

    #[test]
    fn aud03_the_signature_is_ed25519() {
        // RFC 8032, 7.1, test 1.
        let expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let secret = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let public = Signer::new(&secret).public();
        assert_eq!(public.to_string(), expected);
        assert_eq!(expected.parse::<PublicKey>().unwrap(), public);
        for bad in ["", "d7", &expected.to_uppercase(), &format!("{expected}00")] {
            assert!(bad.parse::<PublicKey>().is_err(), "{bad}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_798_070_400), "2026-12-24");
    }
}
