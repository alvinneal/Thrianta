//! TaskGrant compiler and decision engine (spec §7).
//!
//! A grant takes two forms: Cedar entities, for decisions that may take their
//! time (POL-06), and [`KernelRules`]. The two are decided by code that has
//! nothing in common, and [`Engine::compile`] compares them (POL-05).

mod cedar;
mod check;
mod kernel;
pub mod slow;

pub use cedar::{Engine, Policy};
pub use kernel::{KernelRules, Programs};

use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};
use thrianta_common::{
    escape::{DEFAULT_MAX, escape},
    grant::{AGENT_HOME, Fs, HostPath, HostRule, PROJECT},
};

/// Longest path that is decided about. The kernel's own limit.
const MAX_PATH: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// A mistake in this program, not in the grant.
    #[error("the policies that come with this program do not work: {0}")]
    Fixed(String),
    #[error("the grant cannot be compiled: {0}")]
    Grant(String),
    /// POL-05
    #[error("kernel and Cedar disagree about {request}: {kernel:?} and {cedar:?} ({rule})")]
    Disagree {
        request: String,
        kernel: Verdict,
        cedar: Verdict,
        /// The rule that Cedar decided by.
        rule: String,
    },
}

/// The strictest rule that matches decides (§7.2), so the order matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

/// A decision, and the rule that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruling {
    pub verdict: Verdict,
    pub rule: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    Read,
    /// Also truncating, and making a hard link to it.
    Write,
    /// Of any kind, also the new name of a hard link.
    Create,
    Delete,
    /// Once for each end.
    Rename,
    /// Mode, owner, access control lists and extended attributes.
    Chmod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    File,
    Directory,
    Symlink,
    Deleted,
}

/// Paths are absolute, as in the sandbox, and without symlinks. All of this is
/// the agent's: any bytes, any length.
#[derive(Debug, Clone, Copy)]
pub enum Request<'a> {
    File {
        action: FileAction,
        path: &'a [u8],
        /// What is created or moved is a directory.
        directory: bool,
        /// The new mode has setuid or setgid.
        setid: bool,
    },
    Exec {
        path: &'a [u8],
    },
    /// BPF-24: a program makes code in memory. `path` is the program.
    MakeCode {
        path: &'a [u8],
    },
    /// A process of the sandbox connects, or sends a datagram.
    Connect {
        ip: IpAddr,
        port: u16,
    },
    /// The same, to a Unix socket. An abstract name begins with a NUL.
    Socket {
        path: &'a [u8],
    },
    /// The proxy is to connect to an address of `target`.
    Proxy {
        target: &'a HostRule,
        public: bool,
    },
    /// Phase 5: a change is to be applied to the project.
    Commit {
        path: &'a [u8],
        kind: ChangeKind,
        size: u64,
        mode: u32,
    },
}

/// For messages. Paths can hold anything (SEC-14).
impl fmt::Display for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |path: &[u8]| escape(path, DEFAULT_MAX);
        match self {
            Self::File {
                action,
                path,
                directory,
                setid,
            } => {
                let directory = if *directory { " (directory)" } else { "" };
                let setid = if *setid { " (setuid)" } else { "" };
                write!(f, "{action:?} {}{directory}{setid}", show(path))
            }
            Self::Exec { path } => write!(f, "Exec {}", show(path)),
            Self::MakeCode { path } => write!(f, "Code in memory of {}", show(path)),
            Self::Connect { ip, port } => write!(f, "Connect {ip} port {port}"),
            Self::Socket { path } => write!(f, "Connect {}", show(path)),
            Self::Proxy { target, public } => {
                let kind = if *public { "public" } else { "private" };
                write!(f, "Proxy {target} at a {kind} address")
            }
            Self::Commit { path, .. } => write!(f, "Commit {}", show(path)),
        }
    }
}

/// What LCH-04 lets the agent write to and what ends with the sandbox. The rest
/// is mounted read-only.
const TEMPORARY: [&str; 4] = [AGENT_HOME, "/tmp", "/dev", "/proc"];

/// Whether `path` is `dir` or in it.
fn within(path: &[u8], dir: &str) -> bool {
    path.strip_prefix(dir.as_bytes())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// Where the agent can put a program of its own. `binds` are shown read-only,
/// also in its home.
fn is_writable(path: &[u8], binds: &[String]) -> bool {
    (within(path, PROJECT) || is_temporary(path)) && !binds.iter().any(|b| within(path, b))
}

fn is_temporary(path: &[u8]) -> bool {
    TEMPORARY.iter().any(|dir| within(path, dir))
}

/// The places of `fs.extra_ro_binds` in the sandbox.
fn read_only_binds(fs: &Fs) -> Vec<String> {
    let inside = |b: &HostPath| b.inside().to_string_lossy().into_owned();
    fs.extra_ro_binds.iter().map(inside).collect()
}

/// Everything else has more than one name for the same file, and is refused.
fn is_normal(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/") else {
        return false;
    };
    path.len() <= MAX_PATH
        && !path.contains(&0)
        && (rest.is_empty()
            || rest
                .split(|b| *b == b'/')
                .all(|c| !matches!(c, b"" | b"." | b"..")))
}
