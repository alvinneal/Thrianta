//! `thrianta.slice` and the sandbox cgroups in it (DMN-09, DMN-10, DMN-11).

use std::{
    fs::{self, File},
    io::{self, Write as _},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{grant::Limits, id::SandboxId};

const ROOT: &str = "/sys/fs/cgroup";
pub const SLICE: &str = "thrianta.slice";
const PREFIX: &str = "sbx-";
const SELF_TEST: &str = "selftest";
const CONTROLLERS: &str = "+cpu +io +memory +pids";

pub struct Slice {
    path: PathBuf,
    pub file: File,
}

/// One cgroup directly below the slice. Only the daemon creates these, from
/// generated names, so the paths are not influenced by anyone else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    path: PathBuf,
    /// As in `/proc/<pid>/cgroup`.
    pub name: String,
    pub id: u64,
}

impl Slice {
    pub fn open() -> io::Result<Self> {
        let root = Path::new(ROOT);
        if thrianta_sys::fs_magic(root)? != thrianta_sys::fsmagic::CGROUP2 {
            return Err(io::Error::other(
                "cgroup v2 is not mounted on /sys/fs/cgroup",
            ));
        }
        let path = root.join(SLICE);
        // The unit creates it: that takes CAP_DAC_OVERRIDE, which the daemon
        // does not have.
        if !path.exists() {
            return Err(io::Error::other(
                "/sys/fs/cgroup/thrianta.slice does not exist; the systemd unit creates it",
            ));
        }
        // DMN-10: never work in a cgroup that someone else controls.
        let m = fs::symlink_metadata(&path)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "thrianta.slice is not owned by root alone",
            ));
        }
        for dir in [root, &path] {
            write(&dir.join("cgroup.subtree_control"), CONTROLLERS)?;
        }
        Ok(Self {
            file: File::open(&path)?,
            path,
        })
    }

    fn get(&self, name: &str) -> io::Result<Cgroup> {
        let path = self.path.join(name);
        Ok(Cgroup {
            id: fs::metadata(&path)?.ino(),
            name: format!("/{SLICE}/{name}"),
            path,
        })
    }

    pub fn create(&self, id: SandboxId, limits: &Limits) -> io::Result<Cgroup> {
        let name = format!("{PREFIX}{id}");
        fs::create_dir(self.path.join(&name))?;
        let cg = self.get(&name)?;
        if let Err(e) = cg.limit(limits) {
            let _ = fs::remove_dir(&cg.path);
            return Err(e);
        }
        Ok(cg)
    }

    /// For proving at startup that the programs run.
    pub fn self_test(&self) -> io::Result<Cgroup> {
        make_dir(&self.path.join(SELF_TEST))?;
        self.get(SELF_TEST)
    }

    /// Existing sandbox cgroups. `None` for a name we would never create.
    pub fn list(&self) -> io::Result<Vec<(Option<SandboxId>, Cgroup)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::other("unexpected cgroup name"))?;
            out.push((
                name.strip_prefix(PREFIX).and_then(|n| n.parse().ok()),
                self.get(name)?,
            ));
        }
        Ok(out)
    }
}

impl Cgroup {
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self {
            path: "/nonexistent".into(),
            name: "/none".into(),
            id: 1,
        }
    }

    fn limit(&self, l: &Limits) -> io::Result<()> {
        let bytes = u64::from(l.memory_mb).saturating_mul(1 << 20);
        write(&self.path.join("memory.max"), &bytes.to_string())?;
        write(&self.path.join("memory.swap.max"), "0")?;
        write(&self.path.join("pids.max"), &l.pids.to_string())?;
        // Microseconds of CPU time per 100 ms: 100 % is one full CPU.
        let quota = u64::from(l.cpu_pct).saturating_mul(1000);
        write(&self.path.join("cpu.max"), &format!("{quota} 100000"))
    }

    pub fn add(&self, pid: u32) -> io::Result<()> {
        write(&self.path.join("cgroup.procs"), &pid.to_string())
    }

    pub fn populated(&self) -> io::Result<bool> {
        match fs::read_to_string(self.path.join("cgroup.events")) {
            Ok(s) => Ok(!s.lines().any(|l| l == "populated 0")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// DMN-11. A killed process still needs some processor time to end, and gets
    /// none for as long as the sandbox has used up its share. After a pause of a
    /// virtual machine, which counts as used, that can take minutes. So the
    /// limit ends as well, once nothing in there can run its own code any more.
    pub fn kill(&self) -> io::Result<()> {
        gone_is_fine(write(&self.path.join("cgroup.kill"), "1"))?;
        gone_is_fine(write(&self.path.join("cpu.max"), "max"))
    }

    /// DMN-18. Stops everything inside, or lets it go on. Killing works on a
    /// frozen cgroup, too.
    pub fn freeze(&self, yes: bool) -> io::Result<()> {
        let value = if yes { "1" } else { "0" };
        gone_is_fine(write(&self.path.join("cgroup.freeze"), value))
    }

    pub fn is_frozen(&self) -> io::Result<bool> {
        Ok(fs::read_to_string(self.path.join("cgroup.freeze"))?.trim() != "0")
    }

    /// Kills everything inside and waits until it is gone.
    pub fn kill_and_wait(&self) -> io::Result<()> {
        self.kill()?;
        let deadline = Instant::now().checked_add(Duration::from_secs(5));
        while self.populated()? {
            if deadline.is_none_or(|d| Instant::now() >= d) {
                return Err(io::Error::other("processes did not die"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    /// What the kernel refused because of `limit`, for the record of the
    /// sandbox's end (E16, E17). Empty if nothing was.
    pub fn limits_reached(&self) -> String {
        let mut out = String::new();
        for (file, key, what) in [
            (
                "pids.events",
                "max",
                "new processes refused at the process limit",
            ),
            (
                "memory.events",
                "oom_kill",
                "processes killed at the memory limit",
            ),
        ] {
            match fs::read_to_string(self.path.join(file)) {
                Ok(s) => match event_count(&s, key) {
                    Some(0) => {}
                    Some(n) => out.push_str(&format!("; {n} {what}")),
                    None => out.push_str(&format!("; {file} is not understood")),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => out.push_str(&format!("; {file}: {e}")),
            }
        }
        out
    }

    /// Removes the empty cgroup and the tool-call cgroups in it.
    pub fn remove(&self) -> io::Result<()> {
        gone_is_fine(self.remove_existing())
    }

    fn remove_existing(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                fs::remove_dir(entry.path())?;
            }
        }
        fs::remove_dir(&self.path)
    }
}

/// One number of a file such as `memory.events`.
fn event_count(text: &str, key: &str) -> Option<u64> {
    let mut words = text.lines().filter_map(|l| l.split_once(' '));
    words.find(|(k, _)| *k == key)?.1.parse().ok()
}

/// So that ending a sandbox can be repeated after any step of it failed.
fn gone_is_fine(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Whether a path from `/proc/<pid>/cgroup` is the slice or below it.
#[must_use]
pub fn in_slice(cgroup: &str) -> bool {
    cgroup.split('/').nth(1) == Some(SLICE)
}

fn make_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// Cgroup files take each value in a single write.
fn write(path: &Path, value: &str) -> io::Result<()> {
    let r = File::options()
        .write(true)
        .open(path)
        .and_then(|mut f| f.write_all(value.as_bytes()));
    r.map_err(|e| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        io::Error::new(e.kind(), format!("{name}: {e}"))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn e17_event_files() {
        let memory = "low 0\nhigh 0\nmax 97\noom 2\noom_kill 1\noom_group_kill 0\n";
        assert_eq!(super::event_count(memory, "oom_kill"), Some(1));
        assert_eq!(super::event_count("max 12\n", "max"), Some(12));
        for bad in ["", "max", "max x\n", "maximum 1\n", "max -1\n"] {
            assert_eq!(super::event_count(bad, "max"), None, "{bad:?}");
        }
    }

    #[test]
    fn dmn07_slice_membership() {
        for inside in [
            "/thrianta.slice",
            "/thrianta.slice/sbx-1",
            "/thrianta.slice/sbx-1/tc-1",
        ] {
            assert!(super::in_slice(inside), "{inside}");
        }
        for outside in [
            "/",
            "",
            "/user.slice/thrianta.slice",
            "/thrianta.slicer/x",
            "/user.slice",
        ] {
            assert!(!super::in_slice(outside), "{outside}");
        }
    }
}
