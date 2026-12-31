//! DOC-05: the developer kill switch.

use crate::{BpfError, PIN_ROOT, PROG_PREFIX};
use libbpf_rs::query::ProgInfoIter;
use rustix::fs::{AtFlags, Dir, FileType, unlinkat};
use std::time::{Duration, Instant};
use std::{
    ffi::CString,
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
};
use thrianta_sys as sys;

/// Deeper than anything the daemon creates.
const MAX_DEPTH: u32 = 8;

const SETTLE: Duration = Duration::from_secs(3);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unloaded {
    pub pins_removed: u32,
    /// Programs still loaded because a process holds them open.
    pub still_loaded: Vec<String>,
}

/// Removes everything pinned under [`PIN_ROOT`]. Removing the last pin of a
/// link detaches its program, unless a running daemon also holds the link.
pub fn unload() -> Result<Unloaded, BpfError> {
    let root = Path::new(PIN_ROOT);
    let mut out = Unloaded::default();
    let parent = root.parent().ok_or(BpfError::Other("bad pin path"))?;
    let name = root.file_name().ok_or(BpfError::Other("bad pin path"))?;
    // Never delete from a directory that only looks like a bpf file system.
    if sys::fs_magic(parent).map_err(|e| BpfError::Io("/sys/fs/bpf", e.into()))?
        != sys::fsmagic::BPF
    {
        return Err(BpfError::Other("/sys/fs/bpf is not a bpf file system"));
    }
    let parent =
        sys::open_trusted_dir(parent).map_err(|e| BpfError::Io("/sys/fs/bpf", e.into()))?;
    match sys::open_dir_beneath(&parent, Path::new(name)) {
        Ok(dir) => {
            clear(&dir, 0, &mut out.pins_removed).map_err(|e| BpfError::Io(PIN_ROOT, e))?;
            unlinkat(&parent, name, AtFlags::REMOVEDIR)
                .map_err(|e| BpfError::Io(PIN_ROOT, e.into()))?;
        }
        Err(e) if e == rustix::io::Errno::NOENT => {}
        Err(e) => return Err(BpfError::Io(PIN_ROOT, e.into())),
    }
    // The kernel frees programs after their last reference is gone, on some
    // kernels one by one. Give up only when that has stopped.
    out.still_loaded = loaded();
    let mut progress = Instant::now();
    while !out.still_loaded.is_empty() && progress.elapsed() < SETTLE {
        std::thread::sleep(Duration::from_millis(50));
        let now = loaded();
        if now.len() < out.still_loaded.len() {
            progress = Instant::now();
        }
        out.still_loaded = now;
    }
    Ok(out)
}

/// Removes one directory below [`PIN_ROOT`], if it is there, with everything in it.
pub fn remove(name: &str) -> Result<(), BpfError> {
    let failed = |e: io::Error| BpfError::Io("remove pinned programs", e);
    let root = sys::open_trusted_dir(Path::new(PIN_ROOT)).map_err(|e| failed(e.into()))?;
    if sys::fs_magic_of(&root).map_err(|e| failed(e.into()))? != sys::fsmagic::BPF {
        return Err(BpfError::Other("/sys/fs/bpf is not a bpf file system"));
    }
    match sys::open_dir_beneath(&root, Path::new(name)) {
        Ok(dir) => clear(&dir, 0, &mut 0).map_err(failed)?,
        Err(e) if e == rustix::io::Errno::NOENT => return Ok(()),
        Err(e) => return Err(failed(e.into())),
    }
    unlinkat(&root, name, AtFlags::REMOVEDIR).map_err(|e| failed(e.into()))
}

fn loaded() -> Vec<String> {
    ProgInfoIter::default()
        .map(|p| p.name.to_string_lossy().into_owned())
        .filter(|n| n.starts_with(PROG_PREFIX))
        .collect()
}

fn clear(dir: &OwnedFd, depth: u32, removed: &mut u32) -> io::Result<()> {
    if depth >= MAX_DEPTH {
        return Err(io::Error::other("nested too deeply"));
    }
    let mut entries: Vec<(CString, bool)> = Vec::new();
    for entry in Dir::read_from(dir.as_fd())? {
        let entry = entry?;
        if entry.file_name() != c"." && entry.file_name() != c".." {
            entries.push((
                entry.file_name().to_owned(),
                entry.file_type() == FileType::Directory,
            ));
        }
    }
    for (name, is_dir) in entries {
        if is_dir {
            use std::os::unix::ffi::OsStrExt as _;
            let path = Path::new(std::ffi::OsStr::from_bytes(name.as_bytes()));
            clear(
                &sys::open_dir_beneath(dir, path)?,
                depth.saturating_add(1),
                removed,
            )?;
            unlinkat(dir, &name, AtFlags::REMOVEDIR)?;
        } else {
            unlinkat(dir, &name, AtFlags::empty())?;
            *removed = removed.saturating_add(1);
        }
    }
    Ok(())
}
