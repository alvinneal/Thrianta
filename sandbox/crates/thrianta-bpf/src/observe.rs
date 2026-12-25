//! Loads the programs, pins them, and finds them again after a
//! daemon restart (DMN-03).

use crate::{BpfError, PIN_ROOT, unload};
use libbpf_rs::{
    Link, MapCore as _, MapFlags, MapHandle, MapType, ObjectBuilder, PrintLevel, Program,
    RingBuffer, RingBufferBuilder,
    btf::{Btf, types::Func},
    libbpf_sys::bpf_map_create_opts,
    query::LinkTypeInfo,
    set_print,
};
use sha2::{Digest as _, Sha256};
use std::{
    fmt::Write as _,
    fs::{DirBuilder, File},
    os::{
        fd::{AsFd, AsRawFd as _, OwnedFd},
        unix::fs::{DirBuilderExt as _, MetadataExt as _},
    },
    path::{Path, PathBuf},
};
use thrianta_common::rules::{FileRules, KEY_SIZE, ProgramRules, VALUE_SIZE};

#[repr(C, align(16))]
struct Aligned<T: ?Sized>(T);
static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/observe.bpf.o")));

const SANDBOXES: &str = "thr_sandboxes";
const EVENTS: &str = "thr_events";
const RULES: &str = "thr_rules";
const PROJECTS: &str = "thr_projects";
/// Attached to nothing. The daemon runs it itself.
const IDENTIFY: &str = "thr_identify";
/// Programs in `observe.bpf.c` that are attached on every kernel.
const PROGRAMS: usize = 34;
/// Programs for hooks that only newer kernels have, with the hook.
const OPTIONAL: [(&str, &str); 2] = [
    ("thr_set_acl", "bpf_lsm_inode_set_acl"),
    ("thr_remove_acl", "bpf_lsm_inode_remove_acl"),
];
const CGROUP_PROGRAMS: [&str; 4] = [
    "thr_connect4",
    "thr_connect6",
    "thr_sendmsg4",
    "thr_sendmsg6",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Loaded,
    /// Programs from before the restart were still pinned and are kept.
    Reattached,
}

pub struct Observer {
    sandboxes: MapHandle,
    events: MapHandle,
    rules: MapHandle,
    projects: MapHandle,
    identify: OwnedFd,
    dir: PathBuf,
    slice_id: u64,
    /// How many must be attached. Fewer pins mean an interrupted load.
    programs: usize,
}

/// The optional programs that this kernel can run.
fn optional() -> Result<Vec<&'static str>, BpfError> {
    let btf = Btf::from_vmlinux()?;
    Ok(OPTIONAL
        .iter()
        .filter(|(_, hook)| btf.type_by_name::<Func<'_>>(hook).is_some())
        .map(|(program, _)| *program)
        .collect())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub emitted: u64,
    pub dropped: u64,
    /// An LSM program ran for this cgroup. Attaching alone proves nothing: it
    /// also succeeds on kernels that never call BPF LSM programs (DOC-02).
    pub lsm_ran: bool,
}

fn name_of(name: &std::ffi::OsStr) -> String {
    name.to_string_lossy().into_owned()
}

impl Observer {
    /// `slice` is the opened `thrianta.slice` cgroup. If other programs are
    /// pinned (another version, or half a load) they are replaced, but only
    /// when no sandbox is alive.
    pub fn start(slice: &File, live_sandboxes: bool) -> Result<(Self, Start), BpfError> {
        // One directory per build, so programs and daemon always match.
        let mut name = String::from("observe-");
        for b in Sha256::digest(&OBJECT.0).iter().take(8) {
            let _ = write!(name, "{b:02x}");
        }
        let root = Path::new(PIN_ROOT);
        let dir = root.join(name);
        if root.exists() {
            check_owner(root)?;
            if let Ok(found) = Self::reattach(&dir, slice) {
                return Ok((found, Start::Reattached));
            }
            if live_sandboxes {
                return Err(BpfError::Other(
                    "other Thrianta programs are loaded and sandboxes are running; stop those sandboxes first",
                ));
            }
            unload::unload()?;
        }
        Self::load(root, &dir, slice).map(|o| (o, Start::Loaded))
    }

    fn reattach(dir: &Path, slice: &File) -> Result<Self, BpfError> {
        let found = Self::open(dir, slice)?;
        found.check()?;
        Ok(found)
    }

    /// Whether every program is still attached. Root can remove them at any
    /// time (DOC-05); reading an empty buffer would then look like an agent
    /// that does nothing.
    pub fn check(&self) -> Result<(), BpfError> {
        let links = std::fs::read_dir(self.dir.join("links"))
            .map_err(|e| BpfError::Io("pinned links", e))?;
        let mut count: usize = 0;
        for entry in links {
            let link = Link::open(entry.map_err(|e| BpfError::Io("pinned links", e))?.path())?;
            // Removing a cgroup silently detaches its programs.
            if let LinkTypeInfo::Cgroup(c) = link.info()?.info
                && c.cgroup_id != self.slice_id
            {
                return Err(BpfError::Other(
                    "programs are not attached to thrianta.slice",
                ));
            }
            count = count.saturating_add(1);
        }
        if count != self.programs {
            return Err(BpfError::Other("not every program is pinned"));
        }
        Ok(())
    }

    fn open(dir: &Path, slice: &File) -> Result<Self, BpfError> {
        let slice_id = slice
            .metadata()
            .map_err(|e| BpfError::Io("thrianta.slice", e))?
            .ino();
        Ok(Self {
            dir: dir.into(),
            slice_id,
            programs: PROGRAMS.saturating_add(optional()?.len()),
            sandboxes: MapHandle::from_pinned_path(dir.join(SANDBOXES))?,
            events: MapHandle::from_pinned_path(dir.join(EVENTS))?,
            rules: MapHandle::from_pinned_path(dir.join(RULES))?,
            projects: MapHandle::from_pinned_path(dir.join(PROJECTS))?,
            identify: Program::fd_from_pinned_path(dir.join(IDENTIFY))?,
        })
    }

    fn load(root: &Path, dir: &Path, slice: &File) -> Result<Self, BpfError> {
        let mkdir = |p: &Path| {
            DirBuilder::new()
                .mode(0o700)
                .create(p)
                .map_err(|e| BpfError::Io("create pin directory", e))
        };
        mkdir(root)?;
        mkdir(dir)?;
        mkdir(&dir.join("links"))?;
        let mut obj = ObjectBuilder::default()
            .debug(false)
            .open_memory(&OBJECT.0)?;
        let optional = optional()?;
        for mut prog in obj.progs_mut() {
            if prog.name().to_str().is_some_and(|n| optional.contains(&n)) {
                prog.set_autoload(true);
            }
        }
        // `libbpf: Invalid argument` alone says nothing about what a kernel
        // did not like.
        set_print(Some((PrintLevel::Warn, |_, text| eprint!("{text}"))));
        let loaded = obj.load();
        set_print(None);
        let mut obj = loaded?;
        for mut map in obj.maps_mut() {
            // The compiler's own, for constants. The programs keep it, nobody
            // else needs it, and bpffs takes no name with a dot.
            if map.name().as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let path = dir.join(map.name());
            map.pin(path)
                .map_err(|e| BpfError::Step("pin", name_of(map.name()), e))?;
        }
        let mut count: usize = 0;
        for mut prog in obj.progs_mut().filter(|p| p.autoload()) {
            if prog.name() == IDENTIFY {
                prog.pin(dir.join(IDENTIFY))
                    .map_err(|e| BpfError::Step("pin", name_of(prog.name()), e))?;
                continue;
            }
            let is_cgroup = prog
                .name()
                .to_str()
                .is_some_and(|n| CGROUP_PROGRAMS.contains(&n));
            let link = if is_cgroup {
                prog.attach_cgroup(slice.as_raw_fd())
            } else {
                prog.attach()
            };
            let mut link = link.map_err(|e| BpfError::Step("attach", name_of(prog.name()), e))?;
            let pin: PathBuf = dir.join("links").join(prog.name());
            link.pin(pin)
                .map_err(|e| BpfError::Step("pin the link of", name_of(prog.name()), e))?;
            count = count.saturating_add(1);
        }
        let loaded = Self::open(dir, slice)?;
        if count != loaded.programs {
            return Err(BpfError::Other("unexpected number of programs"));
        }
        Ok(loaded)
    }

    /// Starts observing a cgroup. Must happen before a process enters it.
    /// Without `isolated`, nothing at all is blocked in it. With it, no program
    /// can be started before [`Observer::enforce`].
    pub fn add(&self, cgroup: u64, isolated: bool) -> Result<(), BpfError> {
        // struct sandbox: five numbers, all zero, and the flags.
        let mut value = [0; 48];
        if let Some(flags) = value.last_chunk_mut() {
            *flags = u64::from(isolated).to_ne_bytes();
        }
        Ok(self
            .sandboxes
            .update(&cgroup.to_ne_bytes(), &value, MapFlags::NO_EXIST)?)
    }

    /// Puts rules in force, all of them in the same moment (BPF-03). `project`
    /// is the device number of the project's file system, as the kernel has it.
    pub fn enforce(
        &self,
        cgroup: u64,
        project: u32,
        files: &FileRules,
        programs: &ProgramRules,
    ) -> Result<(), BpfError> {
        let entries: Vec<_> = files.entries().chain(programs.entries()).collect();
        let size = |n: usize| u32::try_from(n).map_err(|_| BpfError::Other("too many rules"));
        let new = MapHandle::create(
            MapType::Hash,
            Some("thr_rules_of"),
            size(KEY_SIZE)?,
            size(VALUE_SIZE)?,
            size(entries.len())?,
            &bpf_map_create_opts {
                sz: size_of::<bpf_map_create_opts>(),
                ..Default::default()
            },
        )?;
        for (key, value) in entries {
            new.update(&key, &value, MapFlags::NO_EXIST)?;
        }
        // Before the rules: without it, they are taken to be about everything.
        self.projects
            .update(&cgroup.to_ne_bytes(), &project.to_ne_bytes(), MapFlags::ANY)?;
        let fd = new.as_fd().as_raw_fd().to_ne_bytes();
        Ok(self
            .rules
            .update(&cgroup.to_ne_bytes(), &fd, MapFlags::ANY)?)
    }

    /// Device and inode number of an open file, as the kernel's programs see
    /// them (BPF-19). On btrfs, `stat` reports another device.
    pub fn identify(&self, file: impl AsFd) -> Result<(u32, u64), BpfError> {
        // struct identify
        let mut asked = [0u8; 16];
        let fd = file.as_fd().as_raw_fd().to_ne_bytes();
        for (to, from) in asked.iter_mut().zip(fd) {
            *to = from;
        }
        let failed = |e| BpfError::Io("ask the kernel which file this is", e);
        let answer = thrianta_sys::bpf::run(self.identify.as_fd(), &mut asked)
            .map_err(|e| failed(e.into()))?;
        let [_, _, _, _, a, b, c, d, inode @ ..] = asked;
        match (answer, u32::from_ne_bytes([a, b, c, d])) {
            (0, device @ 1..) => Ok((device, u64::from_ne_bytes(inode))),
            _ => Err(failed(std::io::ErrorKind::InvalidData.into())),
        }
    }

    /// Only when nothing runs in the cgroup any more. Also fine if it is not
    /// observed any more, so it can be repeated.
    pub fn remove(&self, cgroup: u64) -> Result<(), BpfError> {
        for map in [&self.sandboxes, &self.rules, &self.projects] {
            match map.delete(&cgroup.to_ne_bytes()) {
                Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => {}
                r => r?,
            }
        }
        Ok(())
    }

    /// `None` if the cgroup is not observed.
    pub fn counters(&self, cgroup: u64) -> Result<Option<Counters>, BpfError> {
        let Some(raw) = self
            .sandboxes
            .lookup(&cgroup.to_ne_bytes(), MapFlags::ANY)?
        else {
            return Ok(None);
        };
        let at = |r: std::ops::Range<usize>| {
            raw.get(r)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_ne_bytes)
        };
        match (at(0..8), at(8..16), at(32..40)) {
            (Some(emitted), Some(dropped), Some(ran)) => Ok(Some(Counters {
                emitted,
                dropped,
                lsm_ran: ran != 0,
            })),
            _ => Err(BpfError::Other("unexpected map layout")),
        }
    }

    /// Every observed cgroup.
    #[must_use]
    pub fn observed(&self) -> Vec<u64> {
        self.sandboxes
            .keys()
            .filter_map(|k| k.try_into().ok())
            .map(u64::from_ne_bytes)
            .collect()
    }

    /// Calls `f` for each record when the returned buffer is polled.
    pub fn records<'a>(
        &'a self,
        mut f: impl FnMut(&[u8]) + 'a,
    ) -> Result<RingBuffer<'a>, BpfError> {
        let mut b = RingBufferBuilder::new();
        b.add(&self.events, move |raw| {
            f(raw);
            0
        })?;
        Ok(b.build()?)
    }
}

fn check_owner(root: &Path) -> Result<(), BpfError> {
    let m = std::fs::symlink_metadata(root).map_err(|e| BpfError::Io(PIN_ROOT, e))?;
    if m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(BpfError::Other(
            "/sys/fs/bpf/thrianta is not a private directory of root",
        ))
    }
}
