//! IBAC-01, IBAC-34: files that the user has outside of the project, read in the
//! launcher.

// Reading files is what this is for.
#![allow(clippy::disallowed_methods)]

use rustix::{
    fs::{self, CWD, FileType, Mode, OFlags},
    io::Errno,
};
use std::{
    ffi::OsString,
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
};
use thrianta_common::grant::{GrantError, MAX_GRANT_BYTES, TaskGrant};

/// Below the home directory.
pub const CEILING: &str = ".config/thrianta/ceiling.toml";

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("cannot read it: {0}")]
    Io(#[from] std::io::Error),
    #[error("it is not a file")]
    NoFile,
    #[error("it belongs to another user")]
    Owner,
    #[error("others can write to it; use chmod 600")]
    Writable,
    #[error("it lies in the project, which the agent can change")]
    InProject,
    #[error("it is larger than {0} bytes")]
    TooLarge(usize),
    #[error("{0}")]
    Grant(#[from] GrantError),
}

impl From<Errno> for FileError {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

/// LCH-11: where `path` leads. An error if any step of it is looked up in the project:
/// what is there is chosen by whoever changed the project last.
fn outside(path: &Path, project: &Path) -> Result<PathBuf, FileError> {
    let project = project.canonicalize()?;
    let mut at = std::env::current_dir()?;
    let parts = |p: &Path| -> Vec<OsString> {
        p.components().rev().map(|c| c.as_os_str().into()).collect()
    };
    let mut todo = parts(path);
    let mut links: u32 = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        if at.starts_with(&project) && part != "." && part != "/" {
            return Err(FileError::InProject);
        }
        let next = at.join(part);
        match next.read_link() {
            Ok(target) => {
                links = links.saturating_add(1);
                if links > 40 {
                    return Err(Errno::LOOP.into());
                }
                todo.extend(parts(&target));
            }
            Err(_) => at = next,
        }
    }
    Ok(at)
}

/// A file that says what an agent may do. Only the user or root can have written it.
/// `None` if there is none; everything else that is wrong with it is an error, so a
/// ceiling is never left out by mistake.
pub fn trusted(path: &Path, project: &Path, max: usize) -> Result<Option<Vec<u8>>, FileError> {
    let real = outside(path, project)?;
    // A pipe must not block. No symlink is left in it.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let flags = flags | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match fs::openat(CWD, &real, flags, Mode::empty()) {
        Ok(file) => file,
        // A symlink that leads nowhere is not the same as no file.
        Err(Errno::NOENT) if path.symlink_metadata().is_err() => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let stat = fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(FileError::NoFile);
    }
    if stat.st_uid != 0 && stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(FileError::Owner);
    }
    if Mode::from_raw_mode(stat.st_mode).intersects(Mode::WGRP | Mode::WOTH) {
        return Err(FileError::Writable);
    }
    let mut raw = Vec::new();
    let most = u64::try_from(max).unwrap_or(u64::MAX);
    File::from(file)
        .take(most.saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > max {
        return Err(FileError::TooLarge(max));
    }
    Ok(Some(raw))
}

pub fn grant(path: &Path, project: &Path) -> Result<Option<TaskGrant>, FileError> {
    let raw = trusted(path, project, MAX_GRANT_BYTES)?;
    Ok(raw.map(|raw| TaskGrant::parse(&raw)).transpose()?)
}
