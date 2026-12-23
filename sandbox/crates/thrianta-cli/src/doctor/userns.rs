//! Tests what the launcher will do later (LCH-02, LCH-04): create a user
//! namespace without privileges and mount an overlay in it. Settings files
//! alone cannot answer this, because AppArmor, SELinux or a container can
//! still refuse.
//!
//! The test runs in a child process. Its mounts exist only in the child's own
//! namespace and vanish with it.

use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use thrianta_sys as sys;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProbeResult {
    Done(Outcome),
    /// Not tested, with the reason.
    #[default]
    Unknown,
    Skipped(&'static str),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub userns: Result<(), String>,
    pub overlay: Result<(), String>,
}

const TIMEOUT: Duration = Duration::from_secs(10);

pub fn probe() -> ProbeResult {
    if sys::euid() == 0 {
        return ProbeResult::Skipped(
            "running as root; run doctor as the user who will use the sandbox",
        );
    }
    match run_child() {
        Ok(o) => ProbeResult::Done(o),
        Err(e) => ProbeResult::Failed(e.to_string()),
    }
}

/// The overlay's writable layer will live in the state directory (LCH-09), so
/// the test uses the same file system: the nearest parent that exists.
fn state_parent() -> Option<PathBuf> {
    let absolute = |v: &str| {
        std::env::var_os(v)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let want =
        absolute("XDG_STATE_HOME").or_else(|| Some(absolute("HOME")?.join(".local/state")))?;
    want.ancestors().find(|p| p.is_dir()).map(Path::to_path_buf)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        let base = state_parent().ok_or_else(|| io::Error::other("no home directory"))?;
        let dir = base.join(format!(".thrianta-doctor-{}", std::process::id()));
        // Fails if the name exists, so a planted directory is never reused.
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let s = Self(dir);
        for sub in ["lower", "upper", "work", "merged"] {
            fs::create_dir(s.0.join(sub))?;
        }
        fs::write(s.0.join("lower/file"), b"x")?;
        Ok(s)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // overlayfs leaves files in work/work, which has mode 000.
        let _ = fs::set_permissions(self.0.join("work/work"), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_child() -> io::Result<Outcome> {
    let dir = Scratch::new()?;
    let mut child = Command::new("/proc/self/exe")
        .arg("__probe-userns")
        .env_clear()
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        if start.elapsed() > TIMEOUT {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("the namespace test did not finish"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output()?;
    serde_json::from_slice(&out.stdout)
        .map_err(|_| io::Error::other("the namespace test gave no result"))
}

/// Entry point of the child process. Works on its current directory.
pub fn child() -> ExitCode {
    let userns = enter().map_err(|e| e.to_string());
    let overlay = match &userns {
        Ok(()) => overlay().map_err(|e| e.to_string()),
        Err(_) => Err("needs a user namespace".to_owned()),
    };
    match serde_json::to_string(&Outcome { userns, overlay }) {
        Ok(s) => {
            crate::print(&s);
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

/// LCH-03: one id, mapped to 1000, with setgroups denied.
fn enter() -> io::Result<()> {
    let (uid, gid) = (sys::euid(), sys::egid());
    sys::no_new_privs()?;
    sys::unshare_user_and_mount()?;
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("1000 {uid} 1"))?;
    fs::write("/proc/self/gid_map", format!("1000 {gid} 1"))
}

fn overlay() -> io::Result<()> {
    let options = c"lowerdir=lower,upperdir=upper,workdir=work,userxattr";
    sys::mount_fs(c"overlay", Path::new("merged"), options)?;
    fs::write("merged/new", b"y")?;
    fs::remove_file("merged/file")?;
    if !Path::new("upper/new").is_file() {
        return Err(io::Error::other("a write did not reach the upper layer"));
    }
    // CMT-02 relies on this form of a deleted file.
    let whiteout = fs::symlink_metadata("upper/file")?;
    if !whiteout.file_type().is_char_device() || whiteout.rdev() != 0 {
        return Err(io::Error::other(
            "a deletion is not recorded as a 0/0 device",
        ));
    }
    Ok(())
}
