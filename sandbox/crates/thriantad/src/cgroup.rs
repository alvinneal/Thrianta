//! `thrianta.slice` and the sandbox cgroups in it (DMN-09, DMN-10, DMN-11).
//!
//! ```text
//! thrianta.slice/              the kernel programs are attached here
//!   sbx-<id>.scope/            has the limits; the kernel knows the sandbox by this one
//!     <one process of ours>    keeps it there until we have read what was counted in it
//!     run/                     the agent
//! ```
//!
//! systemd makes the scope and sets the limits (`systemd.rs`). Only where no systemd runs,
//! which is so in the small test VMs, the daemon does.

use crate::{
    log::lock,
    place::{ByPid as _, Proc},
    systemd::{self, Value},
};
use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{grant::Limits, id::SandboxId};

const ROOT: &str = "/sys/fs/cgroup";
pub const SLICE: &str = "thrianta.slice";
const PREFIX: &str = "sbx-";
const SUFFIX: &str = ".scope";
const AGENT: &str = "run";
/// `thrianta-sandbox hold`: the process that keeps a scope.
pub const HOLD: &str = "hold";
/// The launcher's stub waits 5 s in all.
const SCOPE_TIMEOUT: Duration = Duration::from_secs(4);
const SELF_TEST: &str = "selftest";
const CONTROLLERS: &str = "+cpu +io +memory +pids";

pub struct Slice {
    path: PathBuf,
    pub file: File,
    id: u64,
    systemd: bool,
    /// To be waited for once they ended.
    holders: Mutex<Vec<Child>>,
}

/// One cgroup directly below the slice. Only the daemon creates these, from
/// generated names, so the paths are not influenced by anyone else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup {
    path: PathBuf,
    /// Where its processes are: `path`, or `run` in it.
    inner: PathBuf,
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
        let systemd = systemd::runs();
        if !path.exists() {
            return Err(io::Error::other(
                "/sys/fs/cgroup/thrianta.slice does not exist; the unit thriantad.service starts it",
            ));
        }
        // DMN-10: never work in a cgroup that someone else controls.
        let m = fs::symlink_metadata(&path)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "thrianta.slice is not owned by root alone",
            ));
        }
        // systemd does this itself, for as long as a scope needs it.
        if !systemd {
            for dir in [root, &path] {
                write(&dir.join("cgroup.subtree_control"), CONTROLLERS)?;
            }
        }
        let file = File::open(&path)?;
        Ok(Self {
            id: file.metadata()?.ino(),
            file,
            path,
            systemd,
            holders: Mutex::default(),
        })
    }

    fn get(&self, name: &str) -> io::Result<Cgroup> {
        let path = self.path.join(name);
        Ok(Cgroup {
            id: fs::metadata(&path)?.ino(),
            name: format!("/{SLICE}/{name}"),
            inner: if name == SELF_TEST {
                path.clone()
            } else {
                path.join(AGENT)
            },
            path,
        })
    }

    /// The cgroup with its limits in force, and no process in it that is not ours. So the
    /// kernel can be told about it before the agent's first process gets there.
    pub fn create(&self, id: SandboxId, limits: &Limits) -> io::Result<Cgroup> {
        let mut holder = hold()?;
        let made = self.create_with(id, limits, holder.id());
        if made.is_err() {
            // An empty scope ends by itself.
            let _ = holder.kill();
        }
        let mut holders = lock(&self.holders);
        holders.retain_mut(|h| !matches!(h.try_wait(), Ok(Some(_))));
        holders.push(holder);
        made
    }

    fn create_with(&self, id: SandboxId, limits: &Limits, holder: u32) -> io::Result<Cgroup> {
        let name = format!("{PREFIX}{id}{SUFFIX}");
        let limits = Values::new(limits);
        let path = self.path.join(&name);
        if self.systemd {
            limits.scope(&name, &id, holder)?;
            wait_until_in(holder, &format!("/{SLICE}/{name}"))?;
        } else {
            fs::create_dir(&path)?;
            readable(&path)?;
            for (file, value) in limits.files() {
                write(&path.join(file), &value)?;
            }
            write(&path.join("cgroup.procs"), &holder.to_string())?;
        }
        // If someone stopped the slice, this one is another, and none of our programs is
        // attached to it.
        if fs::metadata(&self.path)?.ino() != self.id {
            return Err(io::Error::other(
                "thrianta.slice is not the one from the start",
            ));
        }
        // Whoever set them: what counts is what the kernel has.
        for (file, value) in limits.files() {
            let now = fs::read_to_string(path.join(file))?;
            if now.trim() != value {
                return Err(io::Error::other(format!("{file} is not {value}")));
            }
        }
        fs::create_dir(path.join(AGENT))?;
        self.get(&name)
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
                name.strip_prefix(PREFIX)
                    .and_then(|n| n.strip_suffix(SUFFIX)?.parse().ok()),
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
            inner: "/nonexistent".into(),
            name: "/none".into(),
            id: 1,
        }
    }

    pub fn add(&self, pid: u32) -> io::Result<()> {
        write(&self.inner.join("cgroup.procs"), &pid.to_string())
    }

    /// Where [`Cgroup::add`] puts a process, as in `/proc/<pid>/cgroup`.
    pub fn name_inside(&self) -> String {
        format!("{}/{AGENT}", self.name)
    }

    pub fn populated(&self) -> io::Result<bool> {
        populated(&self.inner)
    }

    /// DMN-11. A killed process still needs some processor time to end, and gets
    /// none for as long as the sandbox has used up its share. After a pause of a
    /// virtual machine, which counts as used, that can take minutes. So the
    /// limit ends as well, once nothing in there can run its own code any more.
    pub fn kill(&self) -> io::Result<()> {
        gone_is_fine(write(&self.inner.join("cgroup.kill"), "1"))?;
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
        wait_until_empty(&self.inner)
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
                Err(e) if is_gone(&e) => {}
                Err(e) => out.push_str(&format!("; {file}: {e}")),
            }
        }
        out
    }

    /// Removes the cgroup, once nothing but our own process is in it. That one ends at
    /// once: it does nothing. systemd may be faster with the rest.
    pub fn remove(&self) -> io::Result<()> {
        gone_is_fine(write(&self.path.join("cgroup.kill"), "1"))?;
        wait_until_empty(&self.path)?;
        gone_is_fine(self.remove_existing())
    }

    fn remove_existing(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                gone_is_fine(fs::remove_dir(entry.path()))?;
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
        Err(e) if is_gone(&e) => Ok(()),
        r => r,
    }
}

/// Also when a cgroup goes away between opening a file in it and using that.
fn is_gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
        || e.raw_os_error() == Some(rustix::io::Errno::NODEV.raw_os_error())
}

fn populated(cgroup: &Path) -> io::Result<bool> {
    match fs::read_to_string(cgroup.join("cgroup.events")) {
        Ok(s) => Ok(!s.lines().any(|l| l == "populated 0")),
        Err(e) if is_gone(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn wait_until_empty(cgroup: &Path) -> io::Result<()> {
    let begun = Instant::now();
    while populated(cgroup)? {
        if begun.elapsed() >= Duration::from_secs(5) {
            return Err(io::Error::other("processes did not die"));
        }
        thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

/// The limits, in the units of the kernel and of systemd.
struct Values {
    memory: u64,
    /// One more than the grant says, for our own process.
    pids: u64,
    cpu_pct: u64,
}

impl Values {
    fn new(l: &Limits) -> Self {
        Self {
            memory: u64::from(l.memory_mb).saturating_mul(1 << 20),
            pids: u64::from(l.pids).saturating_add(1),
            cpu_pct: l.cpu_pct.into(),
        }
    }

    fn files(&self) -> [(&'static str, String); 4] {
        // Microseconds of CPU time per 100 ms: 100 % is one full CPU.
        let quota = self.cpu_pct.saturating_mul(1000);
        [
            ("memory.max", self.memory.to_string()),
            ("memory.swap.max", "0".into()),
            ("pids.max", self.pids.to_string()),
            ("cpu.max", format!("{quota} 100000")),
        ]
    }

    fn scope(&self, name: &str, id: &SandboxId, holder: u32) -> io::Result<()> {
        let of = format!("Thrianta sandbox {id}");
        let per_second = self.cpu_pct.saturating_mul(10_000);
        let properties = [
            ("Description", Value::Text(&of)),
            ("PIDs", Value::Pid(holder)),
            ("Slice", Value::Text(SLICE)),
            // What is inside is ours: systemd changes nothing there.
            ("Delegate", Value::Yes),
            ("MemoryMax", Value::Number(self.memory)),
            ("MemorySwapMax", Value::Number(0)),
            ("TasksMax", Value::Number(self.pids)),
            ("CPUQuotaPerSecUSec", Value::Number(per_second)),
            // One process that needed too much memory does not end the sandbox.
            ("OOMPolicy", Value::Text("continue")),
            ("TimeoutStopUSec", Value::Number(5_000_000)),
            ("CollectMode", Value::Text("inactive-or-failed")),
        ];
        systemd::start_scope(name, &properties)
            .map_err(|e| io::Error::new(e.kind(), format!("a scope from systemd: {e}")))
    }
}

/// Starts the process that keeps a scope. It returns when that process has nothing left to
/// do, or the kernel would see its last steps as the sandbox's first.
fn hold() -> io::Result<Child> {
    let mut child = Command::new("/proc/self/exe")
        .arg(HOLD)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let ready = child
        .stdout
        .take()
        .map(|mut out| out.read_exact(&mut [0u8]));
    match ready {
        Some(Ok(())) => Ok(child),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            Err(io::Error::other("the process that keeps the scope failed"))
        }
    }
}

/// The main function of that process. It ends when the daemon kills it, also a later
/// daemon: until then, what the kernel counted for the sandbox can be read.
pub fn holder() -> ExitCode {
    let ready = thrianta_sys::caps::Caps(0)
        .restrict()
        .map_err(io::Error::from)
        .and_then(|()| io::stdout().write_all(b"+"))
        .and_then(|()| io::stdout().flush());
    if ready.is_err() {
        return ExitCode::FAILURE;
    }
    loop {
        thread::park();
    }
}

/// systemd answers before the scope is there. It moves the process last, when the limits
/// are set.
fn wait_until_in(pid: u32, cgroup: &str) -> io::Result<()> {
    let begun = Instant::now();
    // The process is our child and not waited for, so the number stays its own.
    while Proc.cgroup(pid)? != cgroup {
        if begun.elapsed() >= SCOPE_TIMEOUT {
            return Err(io::Error::other("systemd did not start the scope in time"));
        }
        thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}

/// Whether a path from `/proc/<pid>/cgroup` is the slice or below it.
#[must_use]
pub fn in_slice(cgroup: &str) -> bool {
    cgroup.split('/').nth(1) == Some(SLICE)
}

/// As systemd makes them. The launcher reads there how much the sandbox writes (LCH-18), and
/// our umask would hide it.
fn readable(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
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
        let kind = if is_gone(&e) {
            io::ErrorKind::NotFound
        } else {
            e.kind()
        };
        io::Error::new(kind, format!("{name}: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmn11_a_cgroup_that_goes_away() {
        let gone = |e: rustix::io::Errno| is_gone(&e.into());
        assert!(gone(rustix::io::Errno::NODEV) && gone(rustix::io::Errno::NOENT));
        assert!(!gone(rustix::io::Errno::BUSY) && !gone(rustix::io::Errno::ACCESS));
    }

    #[test]
    fn dmn09_limits() {
        let l = Limits {
            memory_mb: 64,
            pids: 20,
            cpu_pct: 50,
            ..Limits::default()
        };
        let want = ["67108864", "0", "21", "50000 100000"];
        assert_eq!(Values::new(&l).files().map(|(_, v)| v), want);
    }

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
