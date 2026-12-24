//! LCH-08, LCH-09: what is kept about a sandbox on the user's side, and the
//! copy of the project that the agent works on.

use crate::tree::{self, Skipped};
use rustix::{
    fs::{Mode, OFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File},
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::fs::{
            DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
        },
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thrianta_common::{
    bytes::RawBytes,
    grant::{MAX_GRANT_BYTES, TaskGrant},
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
const META: &str = "meta.json";
const MAX_META: u64 = 64 * 1024;
/// The copy of the grant (POL-03).
const GRANT: &str = "grant.toml";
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
        let name = format!("new-{}-{}", std::process::id(), sys::monotonic_ns());
        let dir = base.join(name);
        DirBuilder::new().mode(0o700).create(&dir)?;
        let lock = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(LOCK))?;
        if !sys::try_lock(&lock)? {
            return Err(Errno::BUSY.into());
        }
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
        let meta = Meta {
            version: 1,
            sandbox_id: id,
            project: self.project.clone(),
            snapshot: self.snapshot,
            started: now().as_secs(),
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
    tree::empty(&top)?;
    fs::remove_dir(dir)
}

/// The directory of an earlier sandbox, for reading.
#[derive(Debug)]
pub struct Kept {
    pub meta: Meta,
    pub upper: OwnedFd,
    /// The project as it was, or for a live one as it is now.
    pub lower: OwnedFd,
    /// `commit.extra_sensitive` of its grant.
    pub extra_sensitive: Vec<String>,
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
            extra_sensitive: grant.commit.extra_sensitive,
        })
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
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let lock = File::from(rustix::fs::openat(&top, LOCK, flags, Mode::empty())?);
    Ok(sys::try_lock(&lock)?.then_some(lock))
}

/// Removes a sandbox's directory, with everything the agent did.
pub fn discard(base: &Path, id: SandboxId) -> io::Result<()> {
    let dir = base.join(id.to_string());
    match unused(&dir)? {
        Some(_lock) => remove(&dir),
        None => Err(io::Error::other(
            "it is still running; end it with `kill` first",
        )),
    }
}

/// Removes what launchers left behind that were killed, unless it holds
/// changes.
pub fn tidy(base: &Path) -> io::Result<()> {
    for entry in fs::read_dir(base)? {
        let dir = entry?.path();
        if !changed(&dir)
            && let Ok(Some(_lock)) = unused(&dir)
        {
            remove(&dir)?;
        }
    }
    Ok(())
}

/// LCH-12: whether overlayfs marked this directory as hiding the one below.
pub fn is_opaque(dir: &OwnedFd) -> io::Result<bool> {
    let mut value = [0u8; 1];
    match rustix::fs::fgetxattr(dir, c"user.overlay.opaque", &mut value) {
        Ok(_) => Ok(value == *b"y"),
        // Another value means something else and is longer.
        Err(Errno::NODATA | Errno::RANGE | Errno::NOTSUP) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
