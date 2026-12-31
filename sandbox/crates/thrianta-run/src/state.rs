//! LCH-08, LCH-09: what is kept about a sandbox on the user's side, and the
//! copy of the project that the agent works on.

use rustix::{
    fs::{FlockOperation, Mode, OFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, DirBuilder, File},
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::{
            ffi::OsStringExt as _,
            fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thrianta_commit::{
    diff::Trees,
    project::{Note, Since},
    tree::{self, Skipped},
};
use thrianta_common::{
    bytes::RawBytes,
    grant::{Commit, MAX_GRANT_BYTES, TaskGrant},
    id::SandboxId,
};
use thrianta_sys::{self as sys, btrfs, fsmagic};

/// `upper` holds the agent's changes, `lower` the project as it was, `work`
/// belongs to overlayfs, `root` is where the new root is mounted, and `empty`
/// stays empty.
const PARTS: [&str; 4] = ["upper", "work", "root", "empty"];
const LOWER: &str = "lower";
/// Locked for as long as the launcher or the stub lives.
const LOCK: &str = "lock";
/// How the name of a directory begins whose sandbox has no id yet, and of one that
/// is being removed. So it holds nothing that anyone wants to keep.
const UNNAMED: &str = "new-";
const META: &str = "meta.json";
const MAX_META: u64 = 64 * 1024;
/// The copy of the grant (POL-03).
const GRANT: &str = "grant.toml";
/// The clock of the file system can be this much behind. A change that is taken for a later
/// one is only a conflict that is none.
const TICK: Duration = Duration::from_millis(20);
/// What [`Kept::moved`] gives.
const MOVED: &str = "moved.json";
const MAX_MOVED: u64 = 16 << 20;
/// CMT-09: there from the user's yes until everything is in the project.
const BEGUN: &str = "commit.json";
/// Eight million changes.
const MAX_BEGUN: u64 = 1 << 30;
const MAX_GRANT: u64 = MAX_GRANT_BYTES as u64 + 1;

/// How the project was preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Snapshot {
    /// A read-only btrfs snapshot.
    Btrfs,
    /// A copy that shares its content with the original.
    Reflink,
    /// None: the agent sees the project itself, read-only.
    Live,
}

/// `meta.json`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub version: u32,
    pub sandbox_id: SandboxId,
    pub project: RawBytes,
    pub snapshot: Snapshot,
    /// Seconds since 1970. For a live project, what changed later may be a
    /// conflict (CMT-08).
    pub started: u64,
    /// Of that second.
    #[serde(default)]
    pub started_ns: u32,
}

/// `commit.json`: what the user said yes to, for the next command if this one is killed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Begun {
    pub version: u32,
    /// What was chosen, and what it was chosen with.
    pub only: Vec<RawBytes>,
    pub without_git: bool,
    pub umask: u32,
    /// For the record of the end.
    pub hash: [u8; 32],
    pub approved: u32,
    pub all: bool,
    /// Of each change. With a live project, those that are applied are none any more.
    pub changes: Vec<[u8; 32]>,
    /// Of the files that this commit removes, so that nothing else goes that looks like it.
    /// Also those of earlier attempts.
    #[serde(default)]
    pub old: HashSet<Note>,
}

/// The directory of all sandboxes of this user, created if it is missing.
pub fn base(home: &Path) -> io::Result<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/state"));
    let base = state.join("thrianta/sandboxes");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)?;
    let base = base.canonicalize()?;
    let m = fs::metadata(&base)?;
    if m.uid() == sys::euid() && m.mode() & 0o077 == 0 {
        Ok(base)
    } else {
        Err(io::Error::other(format!(
            "{} must be yours alone (mode 0700)",
            base.display()
        )))
    }
}

/// The directory of one sandbox. Removed on drop until [`State::keep`].
#[derive(Debug)]
pub struct State {
    dir: PathBuf,
    keep: bool,
    project: RawBytes,
    pub snapshot: Snapshot,
    pub skipped: Skipped,
    /// Inherited by the stub, so the lock lasts as long as the sandbox.
    _lock: File,
}

impl State {
    /// Before the sandbox has an id. `from` is the project, opened and checked:
    /// its path alone could lead somewhere else by now.
    pub fn prepare(base: &Path, grant: &str, project: &Path, from: &OwnedFd) -> io::Result<Self> {
        let dir = base.join(unnamed());
        let entrance = entrance(base)?;
        DirBuilder::new().mode(0o700).create(&dir)?;
        let lock = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(LOCK))?;
        if !sys::try_lock(&lock)? {
            return Err(Errno::BUSY.into());
        }
        drop(entrance);
        let mut state = Self {
            dir,
            keep: false,
            project: tree::bytes(project).into(),
            snapshot: Snapshot::Live,
            skipped: Skipped::default(),
            _lock: lock,
        };
        for part in PARTS {
            fs::create_dir(state.dir.join(part))?;
        }
        // The mode of `upper` is the one of `/workspace`.
        let mode = rustix::fs::fstat(from)?.st_mode & 0o755 | 0o700;
        fs::set_permissions(state.dir.join("upper"), fs::Permissions::from_mode(mode))?;
        fs::write(state.dir.join(GRANT), grant)?; // POL-03
        state.preserve(from)?;
        Ok(state)
    }

    /// LCH-08: the best that the file system can do.
    fn preserve(&mut self, from: &OwnedFd) -> io::Result<()> {
        let dir = sys::open_trusted_dir(&self.dir)?;
        let btrfs = sys::fs_magic_of(from)? == fsmagic::BTRFS;
        // 256 is the top of a subvolume, and only a whole one has snapshots.
        if btrfs
            && rustix::fs::fstat(from)?.st_ino == 256
            && matches!(btrfs::has_nested(from.as_fd()), Ok(false))
            && btrfs::snapshot(from.as_fd(), dir.as_fd(), LOWER).is_ok()
        {
            self.snapshot = Snapshot::Btrfs;
            return Ok(());
        }
        fs::create_dir(self.dir.join(LOWER))?;
        let to = sys::open_dir_beneath(&dir, Path::new(LOWER))?;
        if let Some(skipped) = tree::copy(from, &to)? {
            self.snapshot = Snapshot::Reflink;
            self.skipped = skipped;
        } else {
            tree::empty(&to)?;
            fs::remove_dir(self.dir.join(LOWER))?;
        }
        Ok(())
    }

    /// Gives it its final name.
    pub fn name(&mut self, id: SandboxId) -> io::Result<()> {
        let now = now();
        let meta = Meta {
            version: 1,
            sandbox_id: id,
            project: self.project.clone(),
            snapshot: self.snapshot,
            started: now.as_secs(),
            started_ns: now.subsec_nanos(),
        };
        let mut file = File::create_new(self.dir.join(META))?;
        serde_json::to_writer(&mut file, &meta)?;
        file.write_all(b"\n")?;
        let to = self.dir.with_file_name(id.to_string());
        // Never over an existing one; a random id does not repeat.
        if fs::symlink_metadata(&to).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(&self.dir, &to)?;
        self.dir = to;
        Ok(())
    }

    pub fn open(&self) -> io::Result<OwnedFd> {
        Ok(sys::open_trusted_dir(&self.dir)?)
    }

    /// Whether the agent changed anything in the project.
    pub fn changed(&self) -> bool {
        changed(&self.dir)
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.keep
            && let Err(e) = remove(&self.dir)
        {
            eprintln!("thrianta-sandbox: {}: {e}", self.dir.display());
        }
    }
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Yes, if in doubt: the agent may have made it unreadable, and what this says
/// no to is deleted.
fn changed(dir: &Path) -> bool {
    fs::read_dir(dir.join("upper")).map_or(true, |mut d| d.next().is_some())
}

fn remove(dir: &Path) -> io::Result<()> {
    let top = sys::open_trusted_dir(dir)?;
    match sys::open_dir_beneath(&top, Path::new(LOWER)) {
        Ok(lower) => {
            // A subvolume of its own, from which nothing can be moved out.
            if sys::fs_magic_of(&lower)? == fsmagic::BTRFS
                && rustix::fs::fstat(&lower)?.st_ino == 256
            {
                btrfs::make_writable(lower.as_fd())?;
            }
            rustix::fs::fchmod(&lower, Mode::RWXU)?;
            // Only a snapshot can hold directories of someone else.
            tree::empty(&lower).map_err(|e| {
                io::Error::other(format!(
                    "the copy of the project in {0}/{LOWER} holds directories that are not yours, \
                     and cannot be removed: {e}. If it is a btrfs snapshot, this removes it: \
                     sudo btrfs subvolume delete {0}/{LOWER}",
                    dir.display()
                ))
            })?;
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    // If this process is killed from here on, `tidy` does the rest. The lock goes
    // last, so that nobody else begins with it meanwhile.
    let gone = dir.with_file_name(unnamed());
    fs::rename(dir, &gone)?;
    tree::empty_except(&top, Some(LOCK))?;
    let _entrance = entrance(gone.parent().unwrap_or(dir))?;
    tree::empty(&top)?;
    fs::remove_dir(gone)
}

fn unnamed() -> String {
    format!("{UNNAMED}{}-{}", std::process::id(), sys::monotonic_ns())
}

fn is_unnamed(dir: &Path) -> bool {
    let name = dir.file_name().unwrap_or_default();
    name.as_encoded_bytes().starts_with(UNNAMED.as_bytes())
}

/// Held for the moments in which a directory in `base` exists without its lock.
fn entrance(base: &Path) -> io::Result<OwnedFd> {
    let dir = sys::open_trusted_dir(base)?;
    loop {
        match rustix::fs::flock(&dir, FlockOperation::LockExclusive) {
            Ok(()) => return Ok(dir),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// The directory of an earlier sandbox, for reading.
#[derive(Debug)]
pub struct Kept {
    pub meta: Meta,
    pub upper: OwnedFd,
    /// The project as it was, or for a live one as it is now.
    pub lower: OwnedFd,
    /// Of its grant.
    pub commit: Commit,
    top: OwnedFd,
}

impl Kept {
    pub fn open(base: &Path, id: SandboxId) -> io::Result<Self> {
        let path = base.join(id.to_string());
        let top = sys::open_trusted_dir(&path)?;
        let meta = meta(&top)?;
        let upper = sys::open_dir_beneath(&top, Path::new("upper")).map_err(|e| match e {
            Errno::ACCESS => io::Error::other(format!(
                "the agent took away your permission to read its changes. To get it back: \
                 chmod 700 {}/upper",
                path.display()
            )),
            e => e.into(),
        })?;
        let lower = match meta.snapshot {
            Snapshot::Live => {
                let path: &std::ffi::OsStr =
                    std::os::unix::ffi::OsStrExt::from_bytes(&meta.project.0);
                sys::open_trusted_dir(Path::new(path))?
            }
            _ => sys::open_dir_beneath(&top, Path::new(LOWER))?,
        };
        let mut grant = Vec::new();
        tree::open_file(&top, GRANT)?
            .take(MAX_GRANT)
            .read_to_end(&mut grant)?;
        let grant = TaskGrant::parse(&grant)
            .map_err(|e| io::Error::other(format!("the copy of its grant: {e}")))?;
        Ok(Self {
            meta,
            upper,
            lower,
            commit: grant.commit,
            top,
        })
    }

    pub fn trees(&self) -> Trees<'_> {
        Trees {
            upper: &self.upper,
            lower: &self.lower,
        }
    }

    /// CMT-08: the files that the agent moved, as an earlier commit found. In doubt none.
    pub fn moved(&self) -> BTreeSet<PathBuf> {
        let mut text = Vec::new();
        let read = tree::open_file(&self.top, MOVED)
            .and_then(|f| f.take(MAX_MOVED).read_to_end(&mut text));
        let all: Vec<RawBytes> = match read {
            Ok(_) => serde_json::from_slice(&text).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let path = |p: RawBytes| PathBuf::from(std::ffi::OsString::from_vec(p.0));
        all.into_iter().map(path).collect()
    }

    pub fn remember_moved(&self, all: &BTreeSet<PathBuf>) -> io::Result<()> {
        let all: Vec<RawBytes> = all.iter().map(|p| tree::bytes(p).into()).collect();
        self.put(MOVED, &serde_json::to_vec(&all)?)
    }

    /// Whole or not at all, and on the disk when this returns.
    fn put(&self, name: &str, content: &[u8]) -> io::Result<()> {
        let new = format!("{name}.new");
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(&self.top, &new, flags, Mode::RUSR | Mode::WUSR)?;
        let mut file = File::from(file);
        file.write_all(content)?;
        file.sync_all()?;
        rustix::fs::renameat(&self.top, &new, &self.top, name)?;
        Ok(rustix::fs::fsync(&self.top)?)
    }

    pub fn begin(&self, begun: &Begun) -> io::Result<()> {
        self.put(BEGUN, &serde_json::to_vec(begun)?)
    }

    /// The commit that was interrupted, if there is one.
    pub fn begun(&self) -> io::Result<Option<Begun>> {
        let mut text = Vec::new();
        match tree::open_file(&self.top, BEGUN) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?.take(MAX_BEGUN).read_to_end(&mut text)?,
        };
        let begun: Begun = serde_json::from_slice(&text)?;
        if begun.version == 1 {
            Ok(Some(begun))
        } else {
            Err(io::Error::other("an unknown version of commit.json"))
        }
    }

    pub fn over(&self) -> io::Result<()> {
        match rustix::fs::unlinkat(&self.top, BEGUN, rustix::fs::AtFlags::empty()) {
            Err(Errno::NOENT) | Ok(()) => Ok(rustix::fs::fsync(&self.top)?),
            Err(e) => Err(e.into()),
        }
    }

    /// CMT-08: how to tell whether the project was changed meanwhile.
    pub fn since(&self) -> Since {
        if self.meta.snapshot != Snapshot::Live {
            return Since::Copy;
        }
        let started = Duration::new(self.meta.started, self.meta.started_ns);
        let before = started.saturating_sub(TICK);
        let seconds = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
        Since::Start(seconds, before.subsec_nanos().into())
    }
}

fn meta(top: &OwnedFd) -> io::Result<Meta> {
    let mut text = String::new();
    tree::open_file(top, META)?
        .take(MAX_META)
        .read_to_string(&mut text)?;
    Ok(serde_json::from_str(&text)?)
}

/// All sandboxes that left changes behind, the oldest first.
pub fn all_kept(base: &Path) -> io::Result<Vec<Meta>> {
    let mut all = Vec::new();
    for entry in fs::read_dir(base)? {
        let dir = entry?.path();
        if let Ok(top) = sys::open_trusted_dir(&dir)
            && let Ok(meta) = meta(&top)
            && changed(&dir)
        {
            all.push(meta);
        }
    }
    all.sort_by_key(|m| (m.started, m.sandbox_id));
    Ok(all)
}

/// Whether a launcher or a sandbox still uses this directory. If not, holding
/// the result keeps others from removing it at the same time.
fn unused(dir: &Path) -> io::Result<Option<File>> {
    let top = sys::open_trusted_dir(dir)?;
    let mut flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // Its launcher may have been killed before it made the lock.
    let _entrance = match dir.parent() {
        Some(base) if is_unnamed(dir) => {
            flags |= OFlags::CREATE;
            Some(entrance(base)?)
        }
        _ => None,
    };
    let lock = File::from(rustix::fs::openat(
        &top,
        LOCK,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?);
    Ok(sys::try_lock(&lock)?.then_some(lock))
}

/// The directory of a sandbox that has ended. While this exists, nobody else changes or
/// removes it.
#[derive(Debug)]
pub struct Ended {
    dir: PathBuf,
    _lock: File,
}

impl Ended {
    pub fn of(base: &Path, id: SandboxId) -> io::Result<Self> {
        let dir = base.join(id.to_string());
        let lock = unused(&dir).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::other(
                "there is no such sandbox, or it left no changes; `diff` lists those that did",
            ),
            _ => e,
        })?;
        match lock {
            Some(lock) => Ok(Self { dir, _lock: lock }),
            None => Err(io::Error::other(
                "it is still running; end it with `kill` first",
            )),
        }
    }

    /// With everything the agent did.
    pub fn remove(self) -> io::Result<()> {
        remove(&self.dir)
    }
}

/// Sandboxes whose commit was interrupted, or is being made now. Only names are looked at, as
/// every command asks for this.
pub fn all_begun(base: &Path) -> io::Result<Vec<SandboxId>> {
    let mut all = Vec::new();
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let id = entry.file_name().to_str().and_then(|n| n.parse().ok());
        if let Some(id) = id
            && fs::symlink_metadata(entry.path().join(BEGUN)).is_ok()
        {
            all.push(id);
        }
    }
    Ok(all)
}

/// Removes what launchers left behind that were killed, unless it holds
/// changes.
pub fn tidy(base: &Path) -> io::Result<()> {
    for entry in fs::read_dir(base)? {
        let dir = entry?.path();
        if (is_unnamed(&dir) || !changed(&dir))
            && let Ok(Some(_lock)) = unused(&dir)
        {
            remove(&dir)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lch08_what_killed_launchers_leave_is_removed() {
        let base = std::env::temp_dir().join(format!("thr-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let make = |name: &str, parts: &[&str]| {
            let dir = base.join(name);
            fs::create_dir_all(&dir).unwrap();
            for p in parts {
                match p.strip_suffix('/') {
                    Some(d) => fs::create_dir_all(dir.join(d)).unwrap(),
                    None => fs::write(dir.join(p), "").unwrap(),
                }
            }
            dir
        };
        // Killed at every moment of a start, and while removing one with changes.
        make("new-1-1", &[]);
        make("new-1-2", &["lock"]);
        make("new-1-3", &["lock", "upper/", "work/"]);
        make("new-1-4", &["lock", "upper/x/"]);
        make("new-1-5", &["upper/x/", "upper/f"]);
        make("aa", &["lock", "upper/", "work/", "meta.json"]);
        // Changes, or perhaps.
        make("bb", &["lock", "upper/x/", "meta.json"]);
        make("cc", &["lock", "meta.json"]);
        // In use.
        let dirs = ["new-1-6", "dd"].map(|n| make(n, &["lock", "upper/"]));
        let held = dirs.map(|d| File::options().write(true).open(d.join(LOCK)).unwrap());
        assert!(held.iter().all(|f| sys::try_lock(f).unwrap()));
        let left = || {
            let all = fs::read_dir(&base).unwrap();
            let mut all: Vec<_> = all.map(|e| e.unwrap().file_name()).collect();
            all.sort();
            all
        };
        tidy(&base).unwrap();
        assert_eq!(left(), ["bb", "cc", "dd", "new-1-6"]);
        drop(held);
        tidy(&base).unwrap();
        assert_eq!(left(), ["bb", "cc"]);

        // Many starts and clean-ups at the same time, and none disturbs another.
        let project = base.with_extension("project");
        fs::create_dir_all(&project).unwrap();
        let from = sys::open_trusted_dir(&project).unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..50 {
                        let new = State::prepare(&base, "", &project, &from);
                        tidy(&base).unwrap();
                        assert!(new.unwrap().dir.join("upper").is_dir());
                    }
                });
            }
        });
        assert_eq!(left(), ["bb", "cc"]);
        for dir in [base, project] {
            fs::remove_dir_all(dir).unwrap();
        }
    }
}
