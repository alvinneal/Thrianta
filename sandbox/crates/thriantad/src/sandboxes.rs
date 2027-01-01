//! The registry of live sandboxes and its copy on disk (DMN-03).

use crate::{
    asks::Asks,
    cgroup::Cgroup,
    disk::{Disk, Pause},
    log::lock,
    place,
    proxy::Link,
    rules::Rules,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::{
        fs::{DirBuilderExt as _, OpenOptionsExt as _},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use thrianta_common::{
    escape::escape_str,
    id::{SandboxId, TaskId},
};
use thrianta_policy::Engine;
use thrianta_sys::pidfd::PidFd;

/// The kernel map has room for this many.
pub const MAX_SANDBOXES: usize = 256;
/// What the names of the two files of a sandbox end with.
const STATE: &str = "json";
const RULES: &str = "rules";
/// Where the rules of sandboxes are that have ended, for their changes (CMT-07).
const ENDED: &str = "ended";
/// Of one user. The oldest go.
const MAX_ENDED: usize = 256;
/// So that one user cannot use up the room of all others.
const MAX_PER_USER: usize = 32;

/// Version of [`Meta`]. Since 2, the rules are kept in a file next to it. Since 3, a pause
/// can have more than one reason.
pub const META: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub v: u32,
    pub sandbox_id: SandboxId,
    pub task_id: TaskId,
    pub uid: u32,
    pub agent: String,
    /// Seconds since 1970.
    pub created: u64,
    pub wall_clock_min: u32,
    pub cgroup_id: u64,
    /// The agent's first process.
    pub pid: u32,
    pub start_time: u64,
    /// `None` for `run --no-isolate`, whose agent works on the project itself.
    pub upper_mb: Option<u32>,
    pub pause: Pause,
    /// DMN-13
    pub ask_timeout_s: u32,
}

pub struct Sandbox {
    pub meta: Meta,
    pub cgroup: Cgroup,
    /// `None` if it had already exited when the daemon restarted.
    pub agent: Option<PidFd>,
    /// Set once the agent is in the cgroup. Before that, an empty cgroup does
    /// not mean that the sandbox has ended.
    pub placed: AtomicBool,
    pub kill: AtomicBool,
    /// Its processes are gone, and its network is being closed.
    pub ending: AtomicBool,
    /// Its launcher says that the agent changed nothing, so nothing is kept for a commit.
    pub unchanged: AtomicBool,
    /// Set once it has a network (DMN-17).
    pub proxy: Mutex<Option<Arc<Link>>>,
    /// Set once its hook can report tool calls (ADP-01).
    pub intent: Mutex<Option<Arc<UnixListener>>>,
    /// Its limit and state now. Those in `meta` are from the start.
    pub disk: Mutex<Disk>,
    /// `None` before they are in force, after the end, and with `run --no-isolate`.
    pub rules: Mutex<Option<Rules>>,
    /// Its open questions. Of all locks of a sandbox, this one is taken first.
    pub asks: Mutex<Asks>,
}

impl Sandbox {
    #[must_use]
    pub fn ids(&self) -> (SandboxId, TaskId) {
        (self.meta.sandbox_id, self.meta.task_id)
    }

    /// Why the sandbox must end now (DMN-11).
    pub fn ended(&self, now_secs: u64) -> Option<&'static str> {
        if !self.placed.load(Ordering::Acquire) {
            return None;
        }
        let limit = u64::from(self.meta.wall_clock_min).saturating_mul(60);
        if self.kill.load(Ordering::Acquire) {
            Some("killed on request")
        } else if now_secs >= self.meta.created.saturating_add(limit) {
            Some("time limit reached")
        } else if !self
            .agent
            .as_ref()
            .is_some_and(|a| a.alive().unwrap_or(false))
        {
            Some("the agent exited")
        } else {
            None
        }
    }
}

pub struct Registry {
    dir: PathBuf,
    live: Mutex<HashMap<SandboxId, Arc<Sandbox>>>,
}

impl Registry {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            live: Mutex::new(HashMap::new()),
        }
    }

    /// Writes the state file, then registers. `false` when a limit is reached.
    pub fn insert(&self, s: Arc<Sandbox>) -> io::Result<bool> {
        let mut live = lock(&self.live);
        let of_user = live.values().filter(|o| o.meta.uid == s.meta.uid).count();
        if live.len() >= MAX_SANDBOXES || of_user >= MAX_PER_USER {
            return Ok(false);
        }
        self.save(&s.meta)?;
        live.insert(s.meta.sandbox_id, s);
        Ok(true)
    }

    /// Registers a sandbox found at startup.
    pub fn resume(&self, s: Arc<Sandbox>) {
        lock(&self.live).insert(s.meta.sandbox_id, s);
    }

    /// Writes the state file again. The caller holds the lock of `disk`.
    pub fn update(&self, s: &Sandbox, disk: &Disk) -> io::Result<()> {
        // One at a time, and not after it was removed.
        let live = lock(&self.live);
        if !live.contains_key(&s.meta.sandbox_id) {
            return Ok(());
        }
        self.save(&Meta {
            upper_mb: disk.upper_mb,
            pause: disk.pause.clone(),
            ..s.meta.clone()
        })
    }

    /// Keeps the rules for the next daemon.
    pub fn save_rules(&self, id: SandboxId, rules: &[u8]) -> io::Result<()> {
        let live = lock(&self.live);
        if !live.contains_key(&id) {
            return Err(io::Error::other("the sandbox has ended"));
        }
        self.write(&self.file(id, RULES), rules)
    }

    /// The state file goes first, but the sandbox is gone either way.
    pub fn remove(&self, id: SandboxId) -> io::Result<()> {
        let r = self.forget(id);
        lock(&self.live).remove(&id);
        r
    }

    #[must_use]
    pub fn all(&self) -> Vec<Arc<Sandbox>> {
        lock(&self.live).values().cloned().collect()
    }

    /// DMN-08: a sandbox of another user looks the same as none at all.
    #[must_use]
    pub fn get(&self, id: SandboxId, uid: u32) -> Option<Arc<Sandbox>> {
        lock(&self.live)
            .get(&id)
            .filter(|s| visible(s, uid))
            .cloned()
    }

    #[must_use]
    pub fn visible_to(&self, uid: u32) -> Vec<Arc<Sandbox>> {
        let mut v: Vec<_> = lock(&self.live)
            .values()
            .filter(|s| visible(s, uid))
            .cloned()
            .collect();
        v.sort_by_key(|s| (s.meta.created, s.meta.sandbox_id));
        v
    }

    fn file(&self, id: SandboxId, end: &str) -> PathBuf {
        self.dir.join(format!("{id}.{end}"))
    }

    fn save(&self, meta: &Meta) -> io::Result<()> {
        let file = self.file(meta.sandbox_id, STATE);
        self.write(&file, &serde_json::to_vec(meta)?)
    }

    /// The caller holds the lock of `live`, as there is only one name for a new file.
    fn write(&self, path: &Path, content: &[u8]) -> io::Result<()> {
        let tmp = self.dir.join("new.tmp");
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(path.parent().unwrap_or(&self.dir))?.sync_all()
    }

    /// CMT-07: keeps the rules of a sandbox that ends, as its changes are still to be judged
    /// by them. Before [`Registry::remove`].
    pub fn retire(&self, meta: &Meta, rules: &Rules) -> io::Result<()> {
        let _live = lock(&self.live);
        let ended = Ended {
            v: META,
            sandbox_id: meta.sandbox_id,
            task_id: meta.task_id,
            rules: rules.for_commit()?,
        };
        let dir = self.dir.join(ENDED);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let name = ended_name(meta.uid, meta.sandbox_id);
        self.write(&dir.join(name), &serde_json::to_vec(&ended)?)?;
        let mut all = Vec::new();
        for (uid, id, path) in self.all_ended()? {
            if uid == meta.uid && id != meta.sandbox_id {
                all.push((fs::metadata(&path)?.modified()?, path));
            }
        }
        all.sort();
        let more = all.len().saturating_add(1).saturating_sub(MAX_ENDED);
        for (_, path) in all.into_iter().take(more) {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn all_ended(&self) -> io::Result<Vec<(u32, SandboxId, PathBuf)>> {
        let dir = match fs::read_dir(self.dir.join(ENDED)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            other => other?,
        };
        let mut all = Vec::new();
        for entry in dir {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str());
            if let Some((uid, id)) = name.and_then(|n| n.split_once('-'))
                && let (Ok(uid), Ok(id)) = (uid.parse(), id.parse())
            {
                all.push((uid, id, path));
            }
        }
        Ok(all)
    }

    /// DMN-08: one of another user looks the same as none at all.
    /// The number is the user whose sandbox it was.
    pub fn ended(&self, id: SandboxId, uid: u32) -> io::Result<Option<(u32, Ended)>> {
        let mut all = self.all_ended()?.into_iter();
        let Some((owner, _, path)) = all.find(|(of, i, _)| *i == id && (uid == 0 || *of == uid))
        else {
            return Ok(None);
        };
        let ended: Ended = serde_json::from_slice(&read(&path)?)?;
        if ended.v != META || ended.sandbox_id != id {
            return Err(io::Error::other("unknown version"));
        }
        Ok(Some((owner, ended)))
    }

    /// Nothing is left to commit.
    pub fn forget_ended(&self, id: SandboxId, uid: u32) -> io::Result<()> {
        for (of, i, path) in self.all_ended()? {
            if i == id && (uid == 0 || of == uid) {
                match fs::remove_file(path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    pub fn forget(&self, id: SandboxId) -> io::Result<()> {
        for end in [STATE, RULES] {
            match fs::remove_file(self.file(id, end)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// What is known from before a restart. `alive` says whether anything still runs in a
    /// sandbox. If so, state that cannot be read is an error: the daemon must not guess
    /// which rules are to be in force. Nothing depends on that of the others.
    pub fn saved(
        &self,
        engine: &Engine,
        alive: impl Fn(SandboxId) -> bool,
    ) -> io::Result<Vec<Saved>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.file_name().is_some_and(|n| n == ENDED) {
                continue;
            }
            let end = path.extension().and_then(|e| e.to_str());
            let id = path.file_stem().and_then(|s| s.to_str()?.parse().ok());
            match (end, id) {
                (Some("tmp"), None) => {}
                (Some(STATE), Some(id)) => match self.load(id, engine) {
                    Ok(saved) => out.push(saved),
                    Err(why) if alive(id) => {
                        return Err(io::Error::other(format!(
                            "{}: not a valid state file, and the sandbox is running: {}. Put the \
                             version from before back, or end that sandbox first",
                            path.display(),
                            escape_str(&why)
                        )));
                    }
                    Err(_) => {
                        eprintln!(
                            "thriantad: removing the unreadable state of sandbox {id}, which has ended"
                        );
                        self.forget(id)?;
                    }
                },
                // Of a sandbox that was being removed.
                (Some(RULES), Some(id)) if !self.file(id, STATE).exists() => self.forget(id)?,
                (Some(RULES), Some(_)) => {}
                _ => {
                    let e = format!("{}: not a file of the daemon", path.display());
                    return Err(io::Error::other(e));
                }
            }
        }
        Ok(out)
    }

    fn load(&self, id: SandboxId, engine: &Engine) -> Result<Saved, String> {
        let read = |end| read(&self.file(id, end));
        let meta = read(STATE).map_err(|e| e.to_string())?;
        let meta: Meta = serde_json::from_slice(&meta).map_err(|e| e.to_string())?;
        if meta.v != META || meta.sandbox_id != id {
            return Err("unknown version".into());
        }
        let rules = match read(RULES) {
            Ok(raw) => Some(Rules::read(&raw, engine)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        Ok(Saved { meta, rules })
    }
}

/// What is known about a sandbox from before a restart.
pub struct Saved {
    pub meta: Meta,
    /// `None` if they never came in force, and with `run --no-isolate`.
    pub rules: Option<Rules>,
}

impl Saved {
    /// Whether everything is there that a sandbox of its kind needs.
    #[must_use]
    pub fn complete(&self) -> bool {
        let isolated = self.meta.upper_mb.is_some();
        self.rules.is_some() == isolated
    }
}

/// What is kept of a sandbox that has ended.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    v: u32,
    pub sandbox_id: SandboxId,
    pub task_id: TaskId,
    /// As [`Rules::read`] takes them.
    pub rules: String,
}

fn ended_name(uid: u32, id: SandboxId) -> String {
    format!("{uid}-{id}")
}

fn visible(s: &Sandbox, uid: u32) -> bool {
    uid == 0 || s.meta.uid == uid
}

/// At most what the daemon itself writes, as JSON: a grant of 64 KB, lists of rules, and 64
/// names of files, which can each be six times as long as 4 KB there.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    const MAX: u64 = 4 << 20;
    let mut raw = Vec::new();
    File::open(path)?.take(MAX).read_to_end(&mut raw)?;
    Ok(raw)
}

/// The agent's first process, if it is still the same one (SEC-10).
pub fn find_agent(meta: &Meta) -> Option<PidFd> {
    let fd = PidFd::open(meta.pid).ok()?;
    let same = place::start_time(meta.pid).ok()? == meta.start_time;
    (same && fd.alive().ok()?).then_some(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::{id::AskId, ipc::Paused};

    fn sandbox(n: u8, uid: u32) -> Arc<Sandbox> {
        let meta = Meta {
            v: META,
            sandbox_id: SandboxId::from_random_bytes([n; 16]),
            task_id: TaskId::from_random_bytes([n; 16]),
            uid,
            agent: "a".into(),
            created: 100,
            wall_clock_min: 1,
            cgroup_id: 1,
            pid: 1,
            start_time: 1,
            upper_mb: Some(5),
            pause: Pause::default(),
            ask_timeout_s: 1,
        };
        let cgroup = Cgroup::for_test();
        Arc::new(Sandbox {
            meta,
            cgroup,
            agent: PidFd::open(std::process::id()).ok(),
            placed: true.into(),
            kill: false.into(),
            ending: false.into(),
            unchanged: false.into(),
            proxy: Mutex::default(),
            intent: Mutex::default(),
            disk: Mutex::new(Disk::new(Some(5))),
            rules: Mutex::default(),
            asks: Mutex::default(),
        })
    }

    #[test]
    fn dmn08_users_see_only_their_own() {
        let dir = std::env::temp_dir().join(format!("thrianta-reg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let r = Registry::new(dir.clone());
        let (a, b) = (sandbox(1, 1000), sandbox(2, 1001));
        assert!(r.insert(a.clone()).unwrap() && r.insert(b.clone()).unwrap());
        assert!(r.get(b.meta.sandbox_id, 1000).is_none());
        assert!(r.get(a.meta.sandbox_id, 1000).is_some());
        assert_eq!(r.visible_to(1000).len(), 1);
        assert_eq!(r.visible_to(0).len(), 2);
        assert_eq!(r.visible_to(65534).len(), 0);

        // DMN-03: what a restarted daemon reads back.
        let engine = Engine::new().unwrap();
        let saved = |alive: bool| Registry::new(dir.clone()).saved(&engine, |_| alive);
        let metas = || {
            let mut all: Vec<_> = saved(true).unwrap().into_iter().map(|s| s.meta).collect();
            all.sort_by_key(|m| m.uid);
            all
        };
        assert!(metas() == [a.meta.clone(), b.meta.clone()]);
        // Its rules never came in force, so it is not to be trusted.
        assert!(saved(true).unwrap().iter().all(|s| !s.complete()));
        // DMN-18: a new limit survives a restart.
        let mut disk = Disk::new(Some(7));
        disk.pause.disk = Some(Paused::Limit);
        disk.pause.asks = vec![AskId::from_random_bytes([1; 16])];
        r.update(&a, &disk).unwrap();
        let changed = metas().remove(0);
        assert_eq!(
            (changed.upper_mb, changed.pause),
            (Some(7), disk.pause.clone())
        );
        // Unreadable rules: an error only if they are needed.
        r.save_rules(a.meta.sandbox_id, b"{").unwrap();
        assert!(saved(true).is_err());
        assert_eq!(saved(false).unwrap().len(), 1);
        assert_eq!(metas(), std::slice::from_ref(&b.meta));
        r.remove(a.meta.sandbox_id).unwrap();
        r.update(&a, &disk).unwrap();
        assert!(r.save_rules(a.meta.sandbox_id, b"{").is_err());
        assert_eq!(metas().len(), 1);
        fs::write(r.file(a.meta.sandbox_id, RULES), "{").unwrap();
        assert_eq!(metas().len(), 1);
        assert!(!r.file(a.meta.sandbox_id, RULES).exists());
        fs::write(dir.join("x.json"), "{}").unwrap();
        assert!(saved(false).is_err());

        // SEC-19: one user cannot take every slot.
        for n in 10..=40 {
            assert!(r.insert(sandbox(n, 1001)).unwrap());
        }
        assert!(!r.insert(sandbox(41, 1001)).unwrap());
        assert!(r.insert(sandbox(42, 1002)).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// CMT-07: what a commit is judged by, after the end of its sandbox.
    #[test]
    fn cmt07_rules_of_ended_sandboxes() {
        const TEXT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n";
        let dir = std::env::temp_dir().join(format!("thrianta-ended-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let r = Registry::new(dir.clone());
        let engine = Engine::new().unwrap();
        let grant = thrianta_common::grant::TaskGrant::parse(TEXT.as_bytes()).unwrap();
        let policy = engine.compile(&grant).unwrap();
        let rules = Rules::new(TEXT, grant, policy);
        let end = |n: u8, uid| {
            let s = sandbox(n, uid);
            r.retire(&s.meta, &rules).unwrap();
            s.meta.sandbox_id
        };
        let (a, b) = (end(1, 1000), end(2, 1001));
        let has = |id, uid| r.ended(id, uid).unwrap().is_some();
        assert!(has(a, 1000) && has(b, 1001) && has(a, 0));
        assert!(!has(a, 1001) && !has(b, 1000));
        // It is no sandbox of a daemon that starts.
        let after = Registry::new(dir.clone());
        assert!(after.saved(&engine, |_| true).unwrap().is_empty());
        r.forget_ended(a, 1001).unwrap();
        assert!(has(a, 1000));
        r.forget_ended(a, 1000).unwrap();
        r.forget_ended(a, 1000).unwrap();
        assert!(!has(a, 0) && has(b, 0));
        // SEC-19: one user has so many, and the oldest go. Those of others stay.
        let first = end(1, 1000);
        let path = dir.join(ENDED).join(ended_name(1000, first));
        let old = std::time::UNIX_EPOCH;
        File::open(path).unwrap().set_modified(old).unwrap();
        for n in 0..u16::try_from(MAX_ENDED).unwrap() {
            let mut meta = sandbox(9, 1000).meta.clone();
            let mut id = [7; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            meta.sandbox_id = SandboxId::from_random_bytes(id);
            r.retire(&meta, &rules).unwrap();
        }
        assert!(!has(first, 0) && has(b, 0));
        assert_eq!(r.all_ended().unwrap().len(), MAX_ENDED + 1);
        // What cannot be read is an error, and not the same as no rules.
        fs::write(dir.join(ENDED).join(ended_name(1001, b)), "{").unwrap();
        assert!(r.ended(b, 1001).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dmn11_reasons_to_end() {
        let s = sandbox(1, 1);
        assert_eq!(s.ended(159), None);
        assert!(s.ended(160).is_some());
        s.placed.store(false, Ordering::Release);
        assert_eq!(s.ended(999), None);
        s.placed.store(true, Ordering::Release);
        s.kill.store(true, Ordering::Release);
        assert_eq!(s.ended(100), Some("killed on request"));
    }
}
