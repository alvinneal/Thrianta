//! Reads the machine's state. No judgement here; see `report`.

use super::{
    program,
    userns::{self, ProbeResult},
};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _},
    os::unix::fs::MetadataExt as _,
    path::Path,
};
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
    /// openSUSE only: `LOADER_TYPE`, which says how the kernel gets its options.
    pub loader: Option<String>,
    /// `CONFIG_SECURITY_PATH`: the kernel calls the `path_*` hooks.
    pub security_path: Option<bool>,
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
    /// What is wrong with the program file (DOC-06).
    pub exe_problems: Option<Vec<String>>,
    pub crashes_stay_inside: Option<bool>,
    /// Where the sandbox shows it.
    pub git: bool,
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
        config_bpf_lsm: config.as_deref().map(|c| has_line(c, "CONFIG_BPF_LSM=y")),
        loader: read("/etc/sysconfig/bootloader").and_then(|s| field(&s, "LOADER_TYPE")),
        security_path: config
            .as_deref()
            .map(|c| has_line(c, "CONFIG_SECURITY_PATH=y"))
            .or_else(|| {
                fs::File::open("/proc/kallsyms")
                    .ok()
                    .and_then(security_path_symbol)
            }),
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
        git: ["/usr/bin/git", "/usr/local/bin/git"]
            .iter()
            .any(|p| Path::new(p).is_file()),
        crashes_stay_inside: thrianta_sys::ns::crashes_stay_inside().ok(),
        exe_problems: std::env::current_exe()
            .and_then(|p| program::problems(&p))
            .ok(),
        exe: std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned)),
    }
}

fn has_line(config: &str, line: &str) -> bool {
    config.lines().any(|l| l == line)
}

/// For kernels without a readable config file: this function is built in only
/// with `CONFIG_SECURITY_PATH`. Its name is visible to every user.
fn security_path_symbol(kallsyms: impl std::io::Read) -> Option<bool> {
    let mut any = false;
    for line in BufReader::new(kallsyms.take(256 << 20)).lines() {
        if line.ok()?.split(' ').nth(2) == Some("security_path_mknod") {
            return Some(true);
        }
        any = true;
    }
    any.then_some(false)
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

/// From a file of lines such as `KEY="value"`.
fn field(text: &str, key: &str) -> Option<String> {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))?;
    Some(line.trim_matches('"').to_owned())
}

fn distro(os_release: &str) -> Option<String> {
    let field = |key| field(os_release, key);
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
    fn doc01_security_path_symbol() {
        let f = |s: &str| super::security_path_symbol(s.as_bytes());
        assert_eq!(f("0 T a\n0 T security_path_mknod\n"), Some(true));
        assert_eq!(f("0 T bpf_lsm_x\n0 T security_path_mknod2\n"), Some(false));
        assert_eq!(f(""), None, "unreadable is not a no");
    }

    #[test]
    fn doc03_the_loader_of_opensuse() {
        let text = "# LOADER_TYPE=x\nLOADER_TYPE=\"grub2-bls\"\n";
        assert_eq!(super::field(text, "LOADER_TYPE").unwrap(), "grub2-bls");
        assert_eq!(super::field("LOADER=1", "LOADER_TYPE"), None);
    }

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
