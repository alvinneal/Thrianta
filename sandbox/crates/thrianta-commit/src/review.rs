//! CMT-06 to CMT-08: whether the changes may be applied, and what the user has
//! to look at before saying yes.

use crate::{
    git,
    read::{Change, Kind, Limits, Refused, digest, directory, kind_of, read, reason, status},
    secrets,
};
use rustix::fs::{self, FileType};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read as _},
    os::{fd::OwnedFd, unix::ffi::OsStrExt as _},
    path::{Path, PathBuf},
};
use thrianta_common::{
    escape::escape_str,
    grant::{PROJECT, TaskGrant},
    sensitive,
};
use thrianta_policy::{ChangeKind, Engine, Request, Verdict};
use thrianta_run::{Ended, Snapshot, tree};

/// Lines with a secret that are named in one file.
const MAX_LINES: usize = 10;
const MAX_CONFIG: u64 = 1024 * 1024;

/// What an ended sandbox left. Its lock must be held.
pub struct Sandbox<'a> {
    pub upper: &'a OwnedFd,
    /// The project as it was.
    pub lower: &'a OwnedFd,
    /// The project as it is now, and its path.
    pub project: &'a OwnedFd,
    pub path: &'a Path,
    pub home: &'a Path,
    /// The copy of the grant.
    pub grant: &'a [u8],
    /// If `lower` is the project itself: when the sandbox started, in seconds
    /// since 1970.
    pub live_since: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Review {
    pub changes: Vec<Change>,
    /// What needs a yes of its own. A path can have several.
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// Can make the user's machine run something (CMT-06).
    Runs,
    Grant,
    /// The grant says to ask.
    Rule,
    Secret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub topic: Topic,
    /// Bytes of the agent's.
    pub path: Vec<u8>,
    /// Safe to print, and the same for all that are asked about together.
    pub why: String,
}

impl<'a> From<&'a Ended> for Sandbox<'a> {
    fn from(e: &'a Ended) -> Self {
        let meta = &e.kept.meta;
        Self {
            upper: &e.kept.upper,
            lower: &e.kept.lower,
            project: &e.project,
            path: &e.path,
            home: &e.home,
            grant: &e.kept.grant,
            live_since: (meta.snapshot == Snapshot::Live).then_some(meta.started),
        }
    }
}

/// Of the thread that checks. The usual size.
const STACK: usize = 8 << 20;

/// All changes, unless one of them must not reach any project (CMT-01 to CMT-05).
pub fn list(s: &Sandbox<'_>) -> Result<Vec<Change>, Refused> {
    let grant = parse(s)?;
    let limits = Limits {
        max_files: grant.commit.max_files,
        max_bytes: grant.commit.max_bytes,
    };
    read(s.upper, s.lower, limits)
}

fn parse(s: &Sandbox<'_>) -> Result<TaskGrant, Refused> {
    TaskGrant::parse(s.grant).map_err(|e| Refused(vec![reason(b"", format!("the grant: {e}"))]))
}

/// Refuses what the grant does not allow, and everything if one file was
/// changed in the project meanwhile.
///
/// Cedar refuses everything if it finds little room on the stack. The main thread
/// of a static program seems to have next to none, so this needs its own.
pub fn review(s: &Sandbox<'_>) -> Result<Review, Refused> {
    let failed = |why: &str| Refused(vec![reason(b"", why.into())]);
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(STACK);
        match thread.spawn_scoped(scope, || check(s)) {
            Ok(t) => t.join().unwrap_or_else(|_| Err(failed("the check failed"))),
            Err(e) => Err(failed(&format!("the check cannot start: {e}"))),
        }
    })
}

fn check(s: &Sandbox<'_>) -> Result<Review, Refused> {
    let failed = |why: String| Refused(vec![reason(b"", why)]);
    let mut grant = parse(s)?;
    let changes = list(s)?;

    let mut everything = false;
    for dir in hook_directories(s) {
        if dir.as_os_str().is_empty() {
            everything = true;
        } else if let Some(dir) = dir.to_str() {
            grant.commit.extra_sensitive.push(dir.to_owned());
        } else {
            let why = "git takes hooks from it, and its name is not UTF-8";
            return Err(Refused(vec![reason(tree::bytes(&dir), why.into())]));
        }
    }
    let engine = Engine::new().map_err(|e| failed(e.to_string()))?;
    let policy = engine.compile(&grant).map_err(|e| failed(e.to_string()))?;
    let grant_hash: [u8; 32] = Sha256::digest(s.grant).into();

    let (mut refused, mut warnings) = (Vec::new(), Vec::new());
    for c in &changes {
        let mut warn = |topic, why| {
            let path = c.path.clone();
            warnings.push(Warning { topic, path, why });
        };
        let path = [PROJECT.as_bytes(), b"/", &c.path].concat();
        let ruling = engine.decide(&policy, &request(&path, &c.kind));
        let extra = &grant.commit.extra_sensitive;
        let directory = matches!(c.kind, Kind::Directory { .. });
        if ruling.verdict == Verdict::Deny {
            let why = format!("the grant does not allow it: {}", ruling.rule);
            refused.push(reason(&c.path, why));
        } else if let Some(entry) = sensitive::kind(&c.path, directory, extra) {
            // It can come from the agent's git config.
            let entry = escape_str(entry);
            warn(
                Topic::Runs,
                format!("can make your computer run something ({entry})"),
            );
        } else if everything {
            let why = "can be a git hook: the project's own directory is where git looks for them";
            warn(Topic::Runs, why.into());
        } else if ruling.verdict == Verdict::Ask {
            let why = format!("the grant asks about it: {}", ruling.rule);
            warn(Topic::Rule, why);
        }
        match conflict(s, c) {
            Ok((None, old)) => {
                if matches!(old, State::File { sha256, .. } if sha256 == grant_hash) {
                    let why = "is the grant, which says what the agent may do";
                    warn(Topic::Grant, why.into());
                }
            }
            Ok((Some(why), _)) => refused.push(reason(&c.path, why.into())),
            Err(e) => refused.push(reason(&c.path, format!("cannot be compared: {e}"))),
        }
        match find_secrets(s, c, grant.commit.max_bytes) {
            Ok(found) => found.into_iter().for_each(|why| warn(Topic::Secret, why)),
            Err(e) => refused.push(reason(&c.path, format!("cannot be read: {e}"))),
        }
    }
    if refused.is_empty() {
        Ok(Review { changes, warnings })
    } else {
        Err(Refused(refused))
    }
}

fn request<'a>(path: &'a [u8], kind: &Kind) -> Request<'a> {
    let (kind, size, mode) = match kind {
        Kind::File { size, mode, .. } => (ChangeKind::File, *size, *mode),
        Kind::Directory { mode } => (ChangeKind::Directory, 0, *mode),
        Kind::Symlink { .. } => (ChangeKind::Symlink, 0, 0),
        Kind::Deleted => (ChangeKind::Deleted, 0, 0),
    };
    Request::Commit {
        path,
        kind,
        size,
        mode,
    }
}

/// CMT-06: below the project, where git takes hooks from: by the config as it
/// is on the host, and as the agent left it.
fn hook_directories(s: &Sandbox<'_>) -> Vec<PathBuf> {
    let host = |path: &Path| {
        // A pipe would block.
        let is_file = path.metadata().is_ok_and(|m| m.is_file());
        is_file.then(|| all_of(File::open(path).ok()?))?
    };
    let agent = |path: &Path| {
        let path = path.strip_prefix(s.path).ok()?;
        let (dir, name) = (path.parent()?, path.file_name()?);
        for top in [s.upper, s.lower] {
            let Ok(Some(dir)) = directory(top, dir) else {
                continue;
            };
            if status(&dir, name).ok()?.is_some() {
                return all_of(tree::open_file(&dir, name).ok()?);
            }
        }
        None
    };
    let user = [
        s.home.join(".gitconfig"),
        s.home.join(".config/git/config"),
        PathBuf::from("/etc/gitconfig"),
    ];
    let mut all = git::hook_directories(s.path, s.home, &user, &host);
    // A link leads to where the hooks really are.
    let real: Vec<_> = all.iter().filter_map(|d| d.canonicalize().ok()).collect();
    all.extend(real);
    all.extend(git::hook_directories(s.path, s.home, &[], &agent));
    let real_project = s.path.canonicalize().unwrap_or_else(|_| s.path.into());
    let inside = |d: PathBuf| {
        let below = d.strip_prefix(s.path).or(d.strip_prefix(&real_project));
        below.ok().map(Path::to_path_buf)
    };
    all.into_iter().filter_map(inside).collect()
}

fn all_of(file: File) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    file.take(MAX_CONFIG).read_to_end(&mut text).ok()?;
    Some(text)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State {
    Absent,
    Directory,
    File { mode: u32, sha256: [u8; 32] },
    Symlink(Vec<u8>),
    Other,
}

/// What is at `path`, and when it was last changed in any way.
pub(crate) fn state(top: &OwnedFd, path: &Path) -> io::Result<(State, i64)> {
    let (parent, name) = split(path);
    let Some(dir) = directory(top, parent)? else {
        return Ok((State::Absent, 0));
    };
    let Some(stat) = status(&dir, name)? else {
        return Ok((State::Absent, 0));
    };
    let state = match kind_of(&stat) {
        FileType::Directory => State::Directory,
        FileType::Symlink => {
            State::Symlink(fs::readlinkat(&dir, name, Vec::new())?.as_bytes().to_vec())
        }
        FileType::RegularFile => {
            let mut file = tree::open_file(&dir, name)?;
            let size = u64::try_from(fs::fstat(&file)?.st_size).unwrap_or(u64::MAX);
            State::File {
                mode: stat.st_mode & 0o777,
                sha256: digest(&mut file, size)?,
            }
        }
        _ => State::Other,
    };
    // The types of this field differ per architecture.
    #[allow(clippy::unnecessary_cast)]
    Ok((state, stat.st_ctime as i64))
}

pub(crate) fn path_of(bytes: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(bytes))
}

pub(crate) fn split(path: &Path) -> (&Path, &std::ffi::OsStr) {
    let parent = path.parent().unwrap_or(Path::new(""));
    (parent, path.file_name().unwrap_or_default())
}

/// CMT-08: why the change cannot be applied over what is in the project now, and
/// what was there before the agent.
pub(crate) fn conflict(s: &Sandbox<'_>, c: &Change) -> io::Result<(Option<&'static str>, State)> {
    const CHANGED: &str = "was changed in the project since the agent started";
    let path = path_of(&c.path);
    let (parent, _) = split(path);
    let (old, _) = state(s.lower, path)?;
    let (now, changed) = state(s.project, path)?;
    let why = |yes: bool| yes.then_some(CHANGED);
    if let Some(since) = s.live_since {
        // Nothing says what was there before, only when it was changed.
        let since = i64::try_from(since).unwrap_or(i64::MAX);
        if now != State::Absent {
            return Ok((why(changed >= since), old));
        }
        // The user may have deleted it. If so, its directory was changed.
        #[allow(clippy::unnecessary_cast)]
        let touched = match directory(s.project, parent)? {
            Some(dir) => fs::fstat(&dir)?.st_ctime as i64 >= since,
            None => false,
        };
        let why = "is new, but the directory that it goes into was changed in the project \
                   since the agent started";
        return Ok((touched.then_some(why), old));
    }
    if old != now {
        return Ok((Some(CHANGED), old));
    }
    // The directory is gone, so there is nowhere to put it.
    if directory(s.lower, parent)?.is_some() && directory(s.project, parent)?.is_none() {
        return Ok((Some(CHANGED), old));
    }
    // What the user put into a directory that is to go.
    if c.was == Some(FileType::Directory) && !matches!(c.kind, Kind::Directory { .. }) {
        let names = |top| -> io::Result<HashSet<_>> {
            let dir = directory(top, path)?;
            Ok(dir
                .map_or(Ok(Vec::new()), |d| tree::names(&d))?
                .into_iter()
                .collect())
        };
        let more = names(s.project)?.difference(&names(s.lower)?).count();
        return Ok((why(more != 0), old));
    }
    Ok((None, old))
}

/// CMT-07: in lines that were not there before.
fn find_secrets(s: &Sandbox<'_>, c: &Change, max: u64) -> io::Result<Vec<String>> {
    let Kind::File { sha256, .. } = c.kind else {
        return Ok(Vec::new());
    };
    let (parent, name) = split(path_of(&c.path));
    let content = |top| -> io::Result<Vec<u8>> {
        let mut text = Vec::new();
        if let Some(dir) = directory(top, parent)?
            && let Some(stat) = status(&dir, name)?
            && kind_of(&stat) == FileType::RegularFile
        {
            let file = tree::open_file(&dir, name)?;
            file.take(max).read_to_end(&mut text)?;
        }
        Ok(text)
    };
    let new = content(s.upper)?;
    if <[u8; 32]>::from(Sha256::digest(&new)) != sha256 {
        return Err(io::Error::other("it was changed after it was checked"));
    }
    // Not text.
    if new.iter().take(8192).any(|b| *b == 0) {
        return Ok(Vec::new());
    }
    let old = content(s.lower)?;
    let old: HashSet<&[u8]> = old.split(|b| *b == b'\n').collect();
    let mut found = Vec::new();
    for (n, line) in new.split(|b| *b == b'\n').enumerate() {
        if old.contains(line) {
            continue;
        }
        let Some(what) = secrets::find(line) else {
            continue;
        };
        if found.len() >= MAX_LINES {
            found.push("more lines look like secrets".into());
            break;
        }
        found.push(format!("line {} looks like {what}", n.saturating_add(1)));
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests;
