//! Loads the programs, pins them, and finds them again after a daemon restart, also
//! when that is another version of the daemon (DMN-03).
//!
//! Each build has a directory of its own below [`PIN_ROOT`]:
//! - `observe-BUILD` is complete: every program in it is attached and was proven to run.
//! - `load-BUILD` is one that is being made. Whatever is in it counts for nothing.
//! - `old-BUILD` is one that is being removed.
//!
//! One name changes to the next in a single step. So a daemon that is ended at any
//! moment leaves at least one complete set, for as long as a sandbox needs it.

use crate::{BpfError, PIN_ROOT, unload};
use libbpf_rs::{
    Link, MapCore as _, MapFlags, MapHandle, MapType, ObjectBuilder, OpenMapMut, PrintLevel,
    Program, RingBuffer, RingBufferBuilder,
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
    time::Duration,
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
const APPROVALS: &str = "thr_approvals";
/// `FOR_THE_TASK` in `state.h`.
const FOR_THE_TASK: u64 = u64::MAX;
/// Attached to nothing. The daemon runs it itself.
const IDENTIFY: &str = "thr_identify";
/// The one map that is not shared with other builds (`state.h`).
const RAN: &str = "thr_ran";
const COMPLETE: &str = "observe-";
const NEW: &str = "load-";
const OLD: &str = "old-";
/// Programs in `observe.bpf.c` that are attached on every kernel.
const PROGRAMS: usize = 38;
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
    /// The programs of another build were replaced under running sandboxes.
    Replaced,
}

pub struct Observer {
    sandboxes: MapHandle,
    events: MapHandle,
    rules: MapHandle,
    projects: MapHandle,
    approvals: MapHandle,
    ran: MapHandle,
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
}

fn name_of(name: &std::ffi::OsStr) -> String {
    name.to_string_lossy().into_owned()
}

fn entries(root: &Path) -> Result<Vec<String>, BpfError> {
    let failed = |e| BpfError::Io(PIN_ROOT, e);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(root).map_err(failed)? {
        names.push(name_of(&entry.map_err(failed)?.file_name()));
    }
    Ok(names)
}

fn rename(from: &Path, to: &Path) -> Result<(), BpfError> {
    std::fs::rename(from, to).map_err(|e| BpfError::Io("rename pinned programs", e))
}

/// Removes a complete set. From the first step on, nobody takes it for one.
fn retire(root: &Path, name: &str) -> Result<(), BpfError> {
    let old = name.replacen(COMPLETE, OLD, 1);
    rename(&root.join(name), &root.join(&old))?;
    unload::remove(&old)
}

impl Observer {
    /// `slice` is the opened `thrianta.slice` cgroup. `prove` has to find out whether
    /// the programs run (DOC-02), before anything relies on them.
    ///
    /// The programs of another build are replaced. While sandboxes are alive, the new
    /// ones work with the same maps and are attached beside the old ones, which go last.
    pub fn start<E: From<BpfError>>(
        slice: &File,
        live_sandboxes: bool,
        prove: impl Fn(&Self) -> Result<(), E>,
    ) -> Result<(Self, Start), E> {
        let mut build = String::new();
        for b in Sha256::digest(&OBJECT.0).iter().take(8) {
            let _ = write!(build, "{b:02x}");
        }
        let root = Path::new(PIN_ROOT);
        let [name, new] = [COMPLETE, NEW].map(|kind| format!("{kind}{build}"));
        let mut others = Vec::new();
        if root.exists() {
            check_owner(root)?;
            for entry in entries(root)? {
                if !entry.starts_with(COMPLETE) {
                    unload::remove(&entry)?; // left by a daemon that was ended
                } else if entry != name {
                    others.push(entry);
                }
            }
            if let Ok(found) = Self::reattach(&root.join(&name), slice) {
                prove(&found)?;
                for other in others {
                    retire(root, &other)?;
                }
                return Ok((found, Start::Reattached));
            }
        }
        let start = if live_sandboxes && root.join(&name).exists() {
            return Err(BpfError::Other(
                "sandboxes are running, and the kernel programs that guard them are not complete; end the sandboxes first",
            )
            .into());
        } else if live_sandboxes && !others.is_empty() {
            Start::Replaced
        } else {
            // There is no sandbox that could lose a rule. If one is alive, somebody has
            // removed the programs, and it is ended.
            if root.exists() {
                unload::unload()?;
            }
            others.clear();
            Start::Loaded
        };
        let old = others.first().map(|other| root.join(other));
        let ready = Self::load(root, &root.join(&new), old.as_deref(), slice)
            .map_err(E::from)
            .and_then(|o| prove(&o).map(|()| o))
            .and_then(|o| {
                rename(&root.join(&new), &root.join(&name))?;
                Ok(o)
            });
        let mut ready = match ready {
            Ok(ready) => ready,
            Err(e) => {
                // The old ones were not touched.
                if let Err(e) = unload::remove(&new) {
                    eprintln!("thriantad: programs that do not work are still there: {e}");
                }
                return Err(e);
            }
        };
        ready.dir = root.join(&name);
        for other in others {
            retire(root, &other)?;
        }
        Ok((ready, start))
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
            approvals: MapHandle::from_pinned_path(dir.join(APPROVALS))?,
            ran: MapHandle::from_pinned_path(dir.join(RAN))?,
            identify: Program::fd_from_pinned_path(dir.join(IDENTIFY))?,
        })
    }

    /// Loads the programs and attaches them. With `old`, they work with the maps in that
    /// directory, so they know every rule before the first of them is attached.
    fn load(root: &Path, dir: &Path, old: Option<&Path>, slice: &File) -> Result<Self, BpfError> {
        let mkdir = |p: &Path| {
            DirBuilder::new()
                .mode(0o700)
                .create(p)
                .map_err(|e| BpfError::Io("create pin directory", e))
        };
        if old.is_none() {
            mkdir(root)?;
        }
        let mut obj = ObjectBuilder::default()
            .debug(false)
            .open_memory(&OBJECT.0)?;
        if let Some(old) = old {
            for mut map in obj.maps_mut().filter(|m| is_shared(m.name())) {
                let kept = kept_map(old, &map)?;
                map.reuse_fd(kept.as_fd())?;
            }
        }
        mkdir(dir)?;
        mkdir(&dir.join("links"))?;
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
            // The programs keep it, and nobody else needs it. bpffs takes no name
            // with a dot.
            if of_compiler(map.name()) {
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
        // struct sandbox: four numbers, all zero, and the flags.
        let mut value = [0; 40];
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

    /// DMN-13: how long a yes counts that the rules name by its number. Not at all before
    /// this. `None`: for as long as the sandbox runs. Otherwise until it was not used for
    /// that long, and the kernel ends it soon after it was.
    pub fn approve(
        &self,
        cgroup: u64,
        number: u16,
        wait: Option<Duration>,
    ) -> Result<(), BpfError> {
        let until = match wait {
            None => FOR_THE_TASK,
            Some(d) => u64::try_from(d.as_nanos())
                .unwrap_or(0)
                .saturating_add(thrianta_sys::monotonic_ns())
                .min(FOR_THE_TASK.saturating_sub(1)),
        };
        let key = approval(cgroup, number);
        Ok(self
            .approvals
            .update(&key, &until.to_ne_bytes(), MapFlags::ANY)?)
    }

    /// Whether it counts now.
    pub fn approved(&self, cgroup: u64, number: u16) -> Result<bool, BpfError> {
        let until = self
            .approvals
            .lookup(&approval(cgroup, number), MapFlags::ANY)?;
        let until = until.and_then(|u| u.try_into().ok());
        Ok(until.map_or(0, u64::from_ne_bytes) > thrianta_sys::monotonic_ns())
    }

    /// Takes a yes back.
    pub fn unapprove(&self, cgroup: u64, number: u16) -> Result<(), BpfError> {
        gone_is_fine(self.approvals.delete(&approval(cgroup, number)))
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
            gone_is_fine(map.delete(&cgroup.to_ne_bytes()))?;
        }
        let of_it = |key: &Vec<u8>| key.starts_with(&cgroup.to_ne_bytes());
        for key in self.approvals.keys().filter(of_it).collect::<Vec<_>>() {
            gone_is_fine(self.approvals.delete(&key))?;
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
        match (at(0..8), at(8..16)) {
            (Some(emitted), Some(dropped)) => Ok(Some(Counters { emitted, dropped })),
            _ => Err(BpfError::Other("unexpected map layout")),
        }
    }

    /// Calls `f`, and says whether an LSM program of this build ran meanwhile, for `f` or
    /// a sandbox. Attaching alone proves nothing: it also succeeds on kernels that never
    /// call BPF LSM programs (DOC-02).
    pub fn ran_during<T>(&self, f: impl FnOnce() -> T) -> Result<(T, bool), BpfError> {
        let (key, no) = ([0; 4], [0; 4]);
        self.ran.update(&key, &no, MapFlags::ANY)?;
        let result = f();
        let ran = self.ran.lookup(&key, MapFlags::ANY)?;
        Ok((result, ran.is_some_and(|r| r != no)))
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

/// `struct approval`
fn approval(cgroup: u64, number: u16) -> Vec<u8> {
    [cgroup, number.into()].map(u64::to_ne_bytes).concat()
}

fn gone_is_fine(r: libbpf_rs::Result<()>) -> Result<(), BpfError> {
    match r {
        Err(e) if e.kind() != libbpf_rs::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Of the compiler, for constants.
fn of_compiler(map: &std::ffi::OsStr) -> bool {
    map.as_encoded_bytes().starts_with(b".")
}

/// Maps that hold what is known about sandboxes, and that every build uses.
fn is_shared(map: &std::ffi::OsStr) -> bool {
    !of_compiler(map) && map != RAN
}

/// The map of another build, if this one would have made the same. The number of the
/// layout is the size of a map too, so this compares it as well.
fn kept_map(old: &Path, new: &OpenMapMut<'_>) -> Result<MapHandle, BpfError> {
    let differs = || BpfError::Layout(name_of(new.name()));
    let kept = MapHandle::from_pinned_path(old.join(new.name())).map_err(|_| differs())?;
    let info = kept.info()?.info;
    let is = (
        info.type_,
        info.key_size,
        info.value_size,
        info.max_entries,
        info.map_flags,
    );
    let wanted = (
        new.map_type() as u32,
        new.key_size(),
        new.value_size(),
        new.max_entries(),
        new.map_flags(),
    );
    if is == wanted {
        Ok(kept)
    } else {
        Err(differs())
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

#[cfg(test)]
mod tests {
    use super::*;

    /// DMN-03: nobody changes by accident what another version finds in the kernel.
    #[test]
    fn dmn03_the_layout_has_not_changed() {
        const STATE: &[u8] = include_bytes!("../bpf/state.h");
        let sum: String = Sha256::digest(STATE)
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            sum, "ee88657e06542b58",
            "state.h has changed. Could a version from before misunderstand what is in the \
             maps, or this one what is there from before? Then raise LAYOUT. After that, put \
             the new checksum here."
        );
    }
}
