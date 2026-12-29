//! The registry of live sandboxes and its copy on disk (DMN-03).

use crate::{cgroup::Cgroup, disk::Disk, log::lock, place, proxy::Link};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::{fs::OpenOptionsExt as _, net::UnixListener},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use thrianta_common::{
    id::{SandboxId, TaskId},
    ipc::Paused,
};
use thrianta_sys::pidfd::PidFd;

/// The kernel map has room for this many.
pub const MAX_SANDBOXES: usize = 256;
/// So that one user cannot use up the room of all others.
const MAX_PER_USER: usize = 32;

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
    pub paused: Option<Paused>,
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
    /// Set once it has a network (DMN-17).
    pub proxy: Mutex<Option<Arc<Link>>>,
    /// Set once its hook can report tool calls (ADP-01).
    pub intent: Mutex<Option<Arc<UnixListener>>>,
    /// Its limit and state now. Those in `meta` are from the start.
    pub disk: Mutex<Disk>,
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
            paused: disk.paused,
            ..s.meta.clone()
        })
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

    fn file(&self, id: SandboxId) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save(&self, meta: &Meta) -> io::Result<()> {
        let (path, tmp) = (self.file(meta.sandbox_id), self.dir.join("new.tmp"));
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(meta)?)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(&self.dir)?.sync_all()
    }

    pub fn forget(&self, id: SandboxId) -> io::Result<()> {
        match fs::remove_file(self.file(id)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    /// State files from before a restart. An unreadable one is an error: the
    /// daemon must not guess what is running.
    pub fn saved(&self) -> io::Result<Vec<Meta>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let bad = || io::Error::other(format!("{} is not a valid state file", path.display()));
            let meta = load(&path).map_err(|_| bad())?;
            if meta.v != 1 || self.file(meta.sandbox_id) != path {
                return Err(bad());
            }
            out.push(meta);
        }
        Ok(out)
    }
}

fn visible(s: &Sandbox, uid: u32) -> bool {
    uid == 0 || s.meta.uid == uid
}

fn load(path: &Path) -> io::Result<Meta> {
    let mut raw = Vec::new();
    File::open(path)?.take(1 << 20).read_to_end(&mut raw)?;
    Ok(serde_json::from_slice(&raw)?)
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

    fn sandbox(n: u8, uid: u32) -> Arc<Sandbox> {
        let meta = Meta {
            v: 1,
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
            paused: None,
        };
        let cgroup = Cgroup::for_test();
        Arc::new(Sandbox {
            meta,
            cgroup,
            agent: PidFd::open(std::process::id()).ok(),
            placed: true.into(),
            kill: false.into(),
            ending: false.into(),
            proxy: Mutex::default(),
            intent: Mutex::default(),
            disk: Mutex::new(Disk::new(Some(5))),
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
        let mut saved = Registry::new(dir.clone()).saved().unwrap();
        saved.sort_by_key(|m| m.uid);
        assert_eq!(saved, [a.meta.clone(), b.meta.clone()]);
        // DMN-18: a new limit survives a restart.
        let mut disk = Disk::new(Some(7));
        disk.paused = Some(Paused::Limit);
        r.update(&a, &disk).unwrap();
        let saved = Registry::new(dir.clone()).saved().unwrap();
        let of_a = saved.iter().find(|m| m.uid == 1000).unwrap();
        assert_eq!((of_a.upper_mb, of_a.paused), (Some(7), disk.paused));
        r.remove(a.meta.sandbox_id).unwrap();
        r.update(&a, &disk).unwrap();
        assert_eq!(r.saved().unwrap().len(), 1);
        fs::write(dir.join("x.json"), "{}").unwrap();
        assert!(r.saved().is_err());

        // SEC-19: one user cannot take every slot.
        for n in 10..=40 {
            assert!(r.insert(sandbox(n, 1001)).unwrap());
        }
        assert!(!r.insert(sandbox(41, 1001)).unwrap());
        assert!(r.insert(sandbox(42, 1002)).unwrap());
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
