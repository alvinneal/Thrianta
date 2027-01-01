//! `doctor --probe-bpf` (DOC-04, BPF-16) and `doctor --unload` (DOC-05).

use serde::Serialize;
use std::{
    fmt::Write as _,
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};
use thrianta_bpf::probe::{self, DPath, HookReport, SPEC_HOOKS, Tracepoints};
use thrianta_common::escape::escape_str;
use thrianta_sys::{self as sys, caps::Caps};

/// The result of `--probe-bpf` in the test VMs, recorded in DECISIONS.md. The
/// VM tests fail if a kernel needs anything else.
pub const RECORDED_CAPS: &[&str] = &["CAP_NET_ADMIN", "CAP_PERFMON", "CAP_BPF"];

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const BPF_ROOT: &str = "/sys/fs/bpf";

#[derive(Debug, Serialize)]
struct BpfReport {
    report_version: u32,
    kernel: String,
    hooks: Vec<HookReport>,
    /// Hooks from the spec this kernel lacks or cannot load.
    missing_spec_hooks: Vec<String>,
    /// With `tp/…` tracepoints, as the spec lists them.
    capabilities_classic_tracepoints: Measured,
    /// With `tp_btf/…` tracepoints.
    capabilities_btf_tracepoints: Measured,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Measured {
    /// Removing any one of these makes loading or attaching fail.
    Minimum(Vec<String>),
    /// Fails even with every capability.
    Failed(String),
}

fn require_root() -> Result<(), String> {
    if sys::euid() == 0 {
        Ok(())
    } else {
        Err("this needs root".into())
    }
}

pub fn unload() -> Result<ExitCode, String> {
    require_root()?;
    let done = thrianta_bpf::unload::unload().map_err(|e| e.to_string())?;
    crate::print(&format!("Removed {} pinned objects.\n", done.pins_removed));
    if done.still_loaded.is_empty() {
        crate::print("No Thrianta BPF programs are loaded.\n");
        return Ok(ExitCode::SUCCESS);
    }
    let names: Vec<String> = done.still_loaded.iter().map(|n| escape_str(n)).collect();
    Err(format!(
        "still loaded because a process holds them (stop thriantad): {}",
        names.join(", ")
    ))
}

/// An empty cgroup that is removed again.
struct TempCgroup(PathBuf);

impl TempCgroup {
    fn new() -> Result<Self, String> {
        let p = temp_path(CGROUP_ROOT, std::process::id());
        fs::create_dir(&p).map_err(|e| format!("create a test cgroup: {e}"))?;
        Ok(Self(p))
    }
}

impl Drop for TempCgroup {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn temp_path(root: &str, id: u32) -> PathBuf {
    Path::new(root).join(format!("thrianta-doctor-{id}"))
}

pub fn run(json: bool) -> Result<ExitCode, String> {
    require_root()?;
    if sys::fs_magic(Path::new(BPF_ROOT)) != Ok(sys::fsmagic::BPF) {
        return Err("mount the bpf file system on /sys/fs/bpf first".into());
    }
    let hooks = probe::hooks().map_err(|e| e.to_string())?;
    let missing = |h: &&HookReport| SPEC_HOOKS.contains(&h.hook.as_str()) && !h.loads;
    let _cgroup = TempCgroup::new()?;
    let report = BpfReport {
        report_version: 1,
        kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_owned(),
        missing_spec_hooks: hooks
            .iter()
            .filter(missing)
            .map(|h| h.hook.clone())
            .collect(),
        hooks,
        capabilities_classic_tracepoints: measure("classic")?,
        capabilities_btf_tracepoints: measure("btf")?,
    };
    crate::print(&if json {
        super::to_json(&report)?
    } else {
        report.human()
    });
    Ok(ExitCode::SUCCESS)
}

/// Finds the smallest set by trying real loads in child processes.
fn measure(tracepoints: &str) -> Result<Measured, String> {
    let all = Caps::permitted().map_err(|e| e.to_string())?;
    if let Err(e) = attempt(all, tracepoints)? {
        return Ok(Measured::Failed(e));
    }
    let mut error = None;
    let min = minimize(all, |c| match attempt(c, tracepoints) {
        Ok(r) => r.is_ok(),
        Err(e) => {
            error = Some(e);
            false
        }
    });
    match error {
        Some(e) => Err(e),
        None => Ok(Measured::Minimum(min.names())),
    }
}

/// Drops every capability that is not needed. `start` must work. In the
/// result, each remaining capability was seen to be necessary.
///
/// Such a set is not unique: the kernel accepts `CAP_SYS_ADMIN` in place of
/// several narrow capabilities. It is nearly root, so it is dropped first and
/// kept only if nothing narrower works.
fn minimize(start: Caps, mut works: impl FnMut(Caps) -> bool) -> Caps {
    let mut set = start;
    // First without everything unlikely to matter, which saves most attempts.
    let likely = Caps(start.0 & LIKELY);
    if works(likely) {
        set = likely;
    }
    let mut order = set.numbers();
    order.sort_by_key(|n| *n != SYS_ADMIN);
    for n in order {
        let smaller = set.without(n);
        if works(smaller) {
            set = smaller;
        }
    }
    set
}

const SYS_ADMIN: u32 = 21;
/// DAC_OVERRIDE, NET_ADMIN, SYS_ADMIN, SYS_RESOURCE, PERFMON, BPF.
const LIKELY: u64 = 1 << 1 | 1 << 12 | 1 << 21 | 1 << 24 | 1 << 38 | 1 << 39;

/// Outer error: could not test. Inner error: tested and refused.
fn attempt(caps: Caps, tracepoints: &str) -> Result<Result<(), String>, String> {
    let out = Command::new("/proc/self/exe")
        .args(["__probe-caps", &format!("{:x}", caps.0), tracepoints])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("run the capability test: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(Ok(())),
        Some(3) => Ok(Err(String::from_utf8_lossy(&out.stdout).into_owned())),
        _ => Err("the capability test ended unexpectedly".into()),
    }
}

/// Entry point of the child: give up everything but `mask`, then load.
pub fn child(mask: &str, tracepoints: &str) -> ExitCode {
    let tp = match tracepoints {
        "classic" => Tracepoints::Classic,
        "btf" => Tracepoints::Btf,
        _ => return ExitCode::FAILURE,
    };
    let Ok(mask) = u64::from_str_radix(mask, 16) else {
        return ExitCode::FAILURE;
    };
    let parent = std::os::unix::process::parent_id();
    let Ok(cgroup) = File::open(temp_path(CGROUP_ROOT, parent)) else {
        return ExitCode::FAILURE;
    };
    if sys::no_new_privs().is_err() || Caps(mask).restrict().is_err() {
        return ExitCode::FAILURE;
    }
    match probe::attach_all(&SPEC_HOOKS, &cgroup, &temp_path(BPF_ROOT, parent), tp) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            crate::print(&e.to_string());
            ExitCode::from(3)
        }
    }
}

impl BpfReport {
    fn human(&self) -> String {
        let mut o = format!(
            "Kernel {}\n\n{:<22} {:<7} {:<7} {:<10} bpf_d_path\n",
            escape_str(&self.kernel),
            "hook",
            "exists",
            "loads",
            "sleepable"
        );
        let yn = |b: bool| if b { "yes" } else { "no" };
        for h in &self.hooks {
            let d = match h.d_path {
                DPath::Allowed => "allowed",
                DPath::Rejected => "rejected",
                DPath::NoPathArgument => "no path argument",
                DPath::HookMissing => "-",
            };
            let _ = writeln!(
                o,
                "{:<22} {:<7} {:<7} {:<10} {d}",
                h.hook,
                yn(h.exists),
                yn(h.loads),
                yn(h.sleepable)
            );
        }
        for (what, m) in [
            ("tp/", &self.capabilities_classic_tracepoints),
            ("tp_btf/", &self.capabilities_btf_tracepoints),
        ] {
            let _ = match m {
                Measured::Minimum(c) => writeln!(
                    o,
                    "\nMinimum capabilities with {what} tracepoints: {}",
                    c.join(", ")
                ),
                Measured::Failed(e) => writeln!(
                    o,
                    "\nWith {what} tracepoints loading fails: {}",
                    escape_str(e)
                ),
            };
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc04_search_finds_the_minimum() {
        let start = Caps((1 << 41) - 1);
        for need in [1 << 39 | 1 << 38, 1 << 12, 1 << 30 | 1 << 39, 0] {
            assert_eq!(minimize(start, |c| c.0 & need == need), Caps(need));
        }
        // Narrow capabilities win over CAP_SYS_ADMIN when both would do.
        let narrow = 1 << 39 | 1 << 38 | 1 << 12;
        let works = |c: Caps| c.contains(SYS_ADMIN) || c.0 & narrow == narrow;
        assert_eq!(minimize(start, works), Caps(narrow));
    }
}
