//! Reads the machine's state. No judgement here; see `report`.

use super::userns::{self, ProbeResult};
use std::{fs, io::Read as _, os::unix::fs::MetadataExt as _, path::Path};
use thrianta_sys as sys;

/// What was found. `None` means "could not be read", never "fine".
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub osrelease: Option<String>,
    pub arch: &'static str,
    pub distro: Option<String>,
    pub btf: bool,
    pub lsm: Option<String>,
    /// `CONFIG_BPF_LSM` from the kernel's config file.
    pub config_bpf_lsm: Option<bool>,
    pub cgroup2: bool,
    pub controllers: Option<String>,
    pub seccomp_actions: Option<String>,
    pub max_user_namespaces: Option<String>,
    /// Debian and Ubuntu only.
    pub userns_clone: Option<String>,
    /// Ubuntu only.
    pub apparmor_userns: Option<String>,
    pub io_uring_disabled: Option<String>,
    pub openat2: Option<Result<(), String>>,
    pub probe: ProbeResult,
    pub project: String,
    pub project_fs: Option<u64>,
    /// btrfs can only snapshot a subvolume, and its root is always inode 256.
    pub project_is_subvolume: bool,
    pub exe: Option<String>,
}

pub fn gather(project: &Path) -> Facts {
    let osrelease = read("/proc/sys/kernel/osrelease");
    let config = osrelease.as_deref().and_then(|r| {
        read(&format!("/lib/modules/{r}/config")).or_else(|| read(&format!("/boot/config-{r}")))
    });
    Facts {
        arch: std::env::consts::ARCH,
        distro: read("/etc/os-release").and_then(|s| distro(&s)),
        btf: Path::new("/sys/kernel/btf/vmlinux").is_file(),
        lsm: read("/sys/kernel/security/lsm"),
        config_bpf_lsm: config.map(|c| c.lines().any(|l| l == "CONFIG_BPF_LSM=y")),
        osrelease,
        cgroup2: sys::fs_magic(Path::new("/sys/fs/cgroup")) == Ok(sys::fsmagic::CGROUP2),
        controllers: read("/sys/fs/cgroup/cgroup.controllers"),
        seccomp_actions: read("/proc/sys/kernel/seccomp/actions_avail"),
        max_user_namespaces: read("/proc/sys/user/max_user_namespaces"),
        userns_clone: read("/proc/sys/kernel/unprivileged_userns_clone"),
        apparmor_userns: read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        io_uring_disabled: read("/proc/sys/kernel/io_uring_disabled"),
        openat2: Some(sys::openat2_works().map_err(|e| e.to_string())),
        probe: userns::probe(),
        project_fs: sys::fs_magic(project).ok(),
        project_is_subvolume: fs::metadata(project).is_ok_and(|m| m.is_dir() && m.ino() == 256),
        project: fs::canonicalize(project)
            .unwrap_or_else(|_| project.into())
            .to_string_lossy()
            .into_owned(),
        exe: std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned)),
    }
}

/// Reads a small system file. 1 MiB is far above any kernel config.
fn read(path: &str) -> Option<String> {
    let mut s = String::new();
    fs::File::open(path)
        .ok()?
        .take(1 << 20)
        .read_to_string(&mut s)
        .ok()?;
    Some(s.trim().to_owned())
}

fn distro(os_release: &str) -> Option<String> {
    let field = |key: &str| {
        let line = os_release
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))?;
        Some(line.trim_matches('"').to_owned())
    };
    // ID_LIKE lets derivatives get their parent's instructions.
    Some(
        format!("{} {}", field("ID")?, field("ID_LIKE").unwrap_or_default())
            .trim()
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn distro_ids() {
        assert_eq!(super::distro("NAME=x\nID=fedora\n").unwrap(), "fedora");
        assert_eq!(
            super::distro("ID=pop\nID_LIKE=\"ubuntu debian\"").unwrap(),
            "pop ubuntu debian"
        );
        assert_eq!(super::distro("NAME=x"), None);
    }
}
