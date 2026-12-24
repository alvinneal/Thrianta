//! LCH-09: what is kept about a sandbox on the user's side.

use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};
use thrianta_common::id::SandboxId;

/// `upper` holds the agent's changes, `work` belongs to overlayfs, `root` is
/// where the new root is mounted, and `empty` stays empty.
const PARTS: [&str; 4] = ["upper", "work", "root", "empty"];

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
    if m.uid() == thrianta_sys::euid() && m.mode() & 0o077 == 0 {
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
}

impl State {
    /// Before the sandbox has an id. `project` lends its mode to `upper`,
    /// whose mode is the one of `/workspace`.
    pub fn prepare(base: &Path, grant: &str, project: &Path) -> io::Result<Self> {
        let name = format!(
            "new-{}-{}",
            std::process::id(),
            thrianta_sys::monotonic_ns()
        );
        let dir = base.join(name);
        DirBuilder::new().mode(0o700).create(&dir)?;
        let state = Self { dir, keep: false };
        for part in PARTS {
            fs::create_dir(state.dir.join(part))?;
        }
        let mode = fs::metadata(project)?.mode() & 0o755 | 0o700;
        fs::set_permissions(state.dir.join("upper"), fs::Permissions::from_mode(mode))?;
        fs::write(state.dir.join("grant.toml"), grant)?; // POL-03
        Ok(state)
    }

    /// Gives it its final name.
    pub fn name(&mut self, id: SandboxId) -> io::Result<()> {
        let to = self.dir.with_file_name(id.to_string());
        // Never over an existing one; a random id does not repeat.
        if fs::symlink_metadata(&to).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(&self.dir, &to)?;
        self.dir = to;
        Ok(())
    }

    /// Whether the agent changed anything in the project.
    pub fn changed(&self) -> io::Result<bool> {
        Ok(fs::read_dir(self.dir.join("upper"))?.next().is_some())
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.keep {
            // overlayfs leaves an empty directory of mode 000 there.
            let work = self.dir.join("work/work");
            let _ = fs::set_permissions(work, fs::Permissions::from_mode(0o700));
            if let Err(e) = fs::remove_dir_all(&self.dir) {
                eprintln!("thrianta-sandbox: {}: {e}", self.dir.display());
            }
        }
    }
}
