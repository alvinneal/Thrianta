//! IBAC-01, IBAC-34: files that the user has outside of the project, read in the
//! launcher. And logs and scenarios, for the commands that look at them.

// Reading files is what this is for.
#![allow(clippy::disallowed_methods)]

use crate::{
    eval::{Corpus, Project, Scenario},
    rules::{MAX_REPORT_BYTES, Reported},
    synth::{SynthError, shipped_ceiling},
};
use rustix::{
    fs::{self, CWD, FileType, Mode, OFlags},
    io::Errno,
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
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
    #[error("the shipped ceiling cannot be used: {0}")]
    Ceiling(SynthError),
    #[error("{0}")]
    Report(String),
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

/// IBAC-34: the ceiling of the user, or the shipped one if there is none. Anything that is
/// wrong with the one of the user is an error.
pub fn ceiling(home: &Path, project: &Path, default: &TaskGrant) -> Result<TaskGrant, FileError> {
    match grant(&home.join(CEILING), project)? {
        Some(own) => Ok(own),
        None => shipped_ceiling(default).map_err(FileError::Ceiling),
    }
}

/// IBAC-24, for `--supply-chain`. The user named the file, so there has to be one.
pub fn supply_chain(path: &Path, project: &Path) -> Result<Reported, FileError> {
    let raw = trusted(path, project, MAX_REPORT_BYTES)?.ok_or(Errno::NOENT)?;
    Reported::parse(&raw).map_err(FileError::Report)
}

/// A log, line by line. One that is too long is passed on cut, which nobody can parse.
pub fn lines(path: &Path, max: usize, mut each: impl FnMut(&[u8])) -> Result<(), FileError> {
    let mut file = BufReader::new(regular(path)?);
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut line = Vec::new();
    loop {
        line.clear();
        if file.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') && line.len() > max {
            // The rest of it.
            loop {
                let more = file.fill_buf()?;
                let end = more.iter().position(|b| *b == b'\n');
                let used = end.map_or(more.len(), |at| at.saturating_add(1));
                file.consume(used);
                if end.is_some() || used == 0 {
                    break;
                }
            }
        }
        each(&line);
    }
}

/// Does not wait for a pipe.
fn regular(path: &Path) -> Result<File, FileError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file: File = fs::openat(CWD, path, flags, Mode::empty())?.into();
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(FileError::NoFile)
    }
}

/// Never over another file.
pub fn create(path: &Path, content: &[u8]) -> Result<(), FileError> {
    let mut options = File::options();
    options.write(true).create_new(true).mode(0o600);
    options.open(path)?.write_all(content)?;
    Ok(())
}

const MAX_SCENARIO: u64 = 1024 * 1024;
const MAX_SCENARIOS: usize = 10_000;

/// IBAC-90: `default.toml`, `ceiling.toml`, `projects/*.toml` and `scenarios/*.toml`.
pub fn corpus(dir: &Path) -> Result<Corpus, String> {
    let text = |path: &Path| {
        let read = || -> Result<String, FileError> {
            let mut text = String::new();
            let mut file = regular(path)?.take(MAX_SCENARIO);
            file.read_to_string(&mut text)?;
            Ok(text)
        };
        read().map_err(|e| format!("{}: {e}", path.display()))
    };
    let grant = |name: &str| {
        let path = dir.join(name);
        let grant = TaskGrant::parse(text(&path)?.as_bytes());
        grant.map_err(|e| format!("{}: {e}", path.display()))
    };
    let all = |sub: &str| {
        let sub = dir.join(sub);
        let error = |e: std::io::Error| format!("{}: {e}", sub.display());
        let mut all = BTreeMap::new();
        for entry in std::fs::read_dir(&sub).map_err(error)? {
            let path = entry.map_err(error)?.path();
            if path.extension().is_none_or(|e| e != "toml") {
                continue;
            }
            let name = path.file_stem().unwrap_or_default().to_string_lossy();
            all.insert(name.into_owned(), text(&path)?);
            if all.len() > MAX_SCENARIOS {
                return Err(format!(
                    "{}: more than {MAX_SCENARIOS} files",
                    sub.display()
                ));
            }
        }
        Ok(all)
    };
    let mut projects = BTreeMap::new();
    for (name, text) in all("projects")? {
        let project = Project::parse(&text).map_err(|e| format!("{name}: {e}"))?;
        projects.insert(name, project);
    }
    let mut scenarios = BTreeMap::new();
    for (name, text) in all("scenarios")? {
        let scenario = Scenario::parse(&text).map_err(|e| format!("{name}: {e}"))?;
        scenarios.insert(name, scenario);
    }
    Ok(Corpus {
        default: grant("default.toml")?,
        ceiling: grant("ceiling.toml")?,
        projects,
        scenarios,
    })
}
