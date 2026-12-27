//! Asks the running kernel, instead of its version number, what it supports.

use crate::BpfError;
use libbpf_rs::{
    Link, MapCore as _, MapFlags, Object, ObjectBuilder, OpenObject,
    btf::{Btf, types::Func},
};
use serde::{Deserialize, Serialize};
use std::{fs::File, os::fd::AsRawFd as _, path::Path};

/// libbpf reads ELF structures in place, so the object must be aligned.
#[repr(C, align(16))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/probe.bpf.o")));

/// The hooks spec §5.3 relies on.
pub const SPEC_HOOKS: [&str; 24] = [
    "file_open",
    "inode_create",
    "inode_mkdir",
    "inode_link",
    "inode_symlink",
    "inode_unlink",
    "inode_rmdir",
    "inode_rename",
    "inode_setattr",
    "bprm_check_security",
    "bprm_committing_creds",
    "task_alloc",
    "socket_connect",
    "socket_create",
    "sb_mount",
    "move_mount",
    "sb_pivotroot",
    "ptrace_access_check",
    "ptrace_traceme",
    "mmap_file",
    "file_mprotect",
    "bpf",
    "perf_event_open",
    "kernel_module_request",
];

/// Alternatives and gap closers, reported but not required.
pub const EXTRA_HOOKS: [&str; 18] = [
    "path_mknod",
    "path_mkdir",
    "path_link",
    "path_symlink",
    "path_unlink",
    "path_rmdir",
    "path_rename",
    "path_truncate",
    "path_chmod",
    "path_chown",
    "inode_mknod",
    "inode_setxattr",
    "inode_removexattr",
    "file_truncate",
    "unix_stream_connect",
    "unix_may_send",
    "unix_find",
    "userns_create",
];

const CGROUP_PROGS: [&str; 4] = [
    "thr_c_connect4",
    "thr_c_connect6",
    "thr_c_sendmsg4",
    "thr_c_sendmsg6",
];
const TRACEPOINTS: [&str; 2] = ["thr_t_exec", "thr_t_exit"];
const BTF_TRACEPOINTS: [&str; 2] = ["thr_r_exec", "thr_r_exit"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DPath {
    /// The verifier accepts `bpf_d_path` in this hook.
    Allowed,
    Rejected,
    /// The hook has no `struct path` or `struct file` argument to pass.
    NoPathArgument,
    HookMissing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookReport {
    pub hook: String,
    /// The kernel has this hook at all.
    pub exists: bool,
    pub loads: bool,
    pub sleepable: bool,
    pub d_path: DPath,
}

fn open() -> Result<OpenObject, BpfError> {
    // Silences libbpf's own printing; errors still carry the reason.
    Ok(ObjectBuilder::default()
        .debug(false)
        .open_memory(&OBJECT.0)?)
}

/// Loads exactly the named programs without attaching them. Missing names are
/// an error, so a typo cannot read as "not supported".
pub fn load(names: &[&str]) -> Result<Object, BpfError> {
    let mut obj = open()?;
    let mut found: usize = 0;
    for mut p in obj.progs_mut() {
        let wanted = p.name().to_str().is_some_and(|n| names.contains(&n));
        p.set_autoload(wanted);
        found = found.saturating_add(usize::from(wanted));
    }
    if found != names.len() {
        return Err(BpfError::Other("program missing from the probe object"));
    }
    Ok(obj.load()?)
}

fn has_program(name: &str) -> Result<bool, BpfError> {
    Ok(open()?.progs().any(|p| p.name() == name))
}

/// DOC-04 and BPF-16: tests every hook, one program at a time.
pub fn hooks() -> Result<Vec<HookReport>, BpfError> {
    let btf = Btf::from_vmlinux()?;
    SPEC_HOOKS
        .iter()
        .chain(&EXTRA_HOOKS)
        .map(|hook| {
            let exists = btf
                .type_by_name::<Func<'_>>(&format!("bpf_lsm_{hook}"))
                .is_some();
            let ok = |prefix: &str| exists && load(&[&format!("thr_{prefix}_{hook}")]).is_ok();
            let d_path = if !exists {
                DPath::HookMissing
            } else if !has_program(&format!("thr_d_{hook}"))? {
                DPath::NoPathArgument
            } else if ok("d") || ok("x") {
                DPath::Allowed
            } else {
                DPath::Rejected
            };
            Ok(HookReport {
                hook: (*hook).to_owned(),
                exists,
                loads: ok("b"),
                sleepable: ok("s"),
                d_path,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tracepoints {
    /// `tp/…`, as in the spec. Attaches through tracefs and perf events.
    Classic,
    /// `tp_btf/…`, which needs neither.
    Btf,
}

/// Loads and attaches everything in spec §5.3 at once, pins one link, checks
/// that the LSM hook really runs, then removes it all.
///
/// Attaching can succeed while the hooks never run (`bpf` missing from the
/// `lsm=` list), so success is judged by a counted file open.
pub fn attach_all(
    hooks: &[&str],
    cgroup: &File,
    pin: &Path,
    tp: Tracepoints,
) -> Result<(), BpfError> {
    let lsm: Vec<String> = hooks.iter().map(|h| format!("thr_b_{h}")).collect();
    let traces = match tp {
        Tracepoints::Classic => TRACEPOINTS,
        Tracepoints::Btf => BTF_TRACEPOINTS,
    };
    let names: Vec<&str> = lsm
        .iter()
        .map(String::as_str)
        .chain(CGROUP_PROGS)
        .chain(traces)
        .collect();
    let obj = load(&names)?;

    let map = obj
        .maps()
        .find(|m| m.name() == "thr_probe")
        .ok_or(BpfError::Other("probe map missing"))?;
    map.update(
        &0u32.to_ne_bytes(),
        &u64::from(std::process::id()).to_ne_bytes(),
        MapFlags::ANY,
    )?;

    let mut links: Vec<Link> = Vec::new();
    for p in obj.progs_mut().filter(|p| p.autoload()) {
        let is_cgroup = p.name().to_str().is_some_and(|n| CGROUP_PROGS.contains(&n));
        links.push(if is_cgroup {
            p.attach_cgroup(cgroup.as_raw_fd())?
        } else {
            p.attach()?
        });
    }
    if links.len() != names.len() {
        return Err(BpfError::Other("not every program was attached"));
    }

    let first = links
        .first_mut()
        .ok_or(BpfError::Other("nothing was attached"))?;
    first.pin(pin)?;
    let reopened = Link::open(pin).map(drop);
    first.unpin()?;
    reopened?;

    File::open("/dev/null").map_err(|e| BpfError::Io("open /dev/null", e))?;
    let hits = map
        .lookup(&1u32.to_ne_bytes(), MapFlags::ANY)?
        .unwrap_or_default();
    if hits.iter().all(|b| *b == 0) {
        return Err(BpfError::Other(
            "programs attached but the LSM hooks do not run (is bpf in the lsm= list?)",
        ));
    }
    Ok(())
}
