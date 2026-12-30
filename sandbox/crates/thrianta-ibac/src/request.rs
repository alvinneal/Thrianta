//! What the sandbox asks: a question that the kernel or the proxy left open, or a
//! change that is to be applied to the project.
//!
//! Changes of the policy are none of these. Only the user can widen it, and what
//! makes it stricter needs no decision.

use crate::{
    class::{Classes, PathClass},
    deps::Packages,
    digest::Digest,
    judge::diff::{Diff, Facts},
};
use serde::{Deserialize, Serialize};
use std::fmt;
use thrianta_common::{
    bytes::RawBytes,
    escape::{DEFAULT_MAX, escape},
    grant::{HostRule, PROJECT},
};
#[cfg(feature = "policy")]
use thrianta_policy as policy;

/// Longer paths are cut to one byte more, which no policy allows. So a record has
/// a limit, and the decision about it stays the same.
const MAX_PATH: usize = 4096;

/// As `FileAction` in `thrianta-policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    Read,
    Write,
    Create,
    Delete,
    Rename,
    Chmod,
}

/// As `ChangeKind` in `thrianta-policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    File,
    Directory,
    Symlink,
    Deleted,
}

/// Paths are absolute, as in the sandbox. All of it is the agent's (§9.2 of the
/// sandbox's specification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    File {
        action: FileAction,
        path: RawBytes,
        /// What is created or moved is a directory.
        directory: bool,
        /// The new mode has setuid or setgid.
        setid: bool,
    },
    Exec {
        path: RawBytes,
    },
    /// Through the proxy.
    Egress {
        target: HostRule,
        /// The address is a public one.
        public: bool,
    },
    /// One change that is to be applied to the project.
    Commit {
        path: RawBytes,
        kind: ChangeKind,
        size: u64,
        mode: u32,
        /// The mode that the file has in the project. `None`: there is none.
        before: Option<u32>,
        /// From [`crate::deps::compare`].
        packages: Packages,
    },
    /// All changes of a commit together, once, besides the question about each. Made
    /// by [`Request::whole`].
    Whole {
        changed: u32,
        /// Files. Those of a deleted directory count one by one.
        deleted: u32,
        /// What is known of the contents. `None` if nobody looked at them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diff: Option<Facts>,
    },
}

impl Request {
    #[must_use]
    pub fn bounded(mut self) -> Self {
        match &mut self {
            Self::File { path, .. } | Self::Exec { path } | Self::Commit { path, .. } => {
                path.0.truncate(MAX_PATH.saturating_add(1));
            }
            Self::Egress { .. } | Self::Whole { .. } => {}
        }
        self
    }

    /// `deleted`: each path with the number of files that go with it. What is built or
    /// downloaded does not count, nor does the inside of `.git`.
    #[must_use]
    pub fn whole<'a>(
        changed: u32,
        deleted: impl IntoIterator<Item = (&'a [u8], u32)>,
        diff: Option<&Diff>,
    ) -> Self {
        let missed = deleted.into_iter().filter(|(path, _)| {
            let classes = Classes::of(path);
            !classes.has(PathClass::Output) && !classes.has(PathClass::Git)
        });
        Self::Whole {
            changed,
            deleted: missed.fold(0, |all, (_, files)| all.saturating_add(files)),
            diff: diff.map(|d| d.facts().clone()),
        }
    }

    pub fn digest(&self) -> Result<Digest, serde_json::Error> {
        Digest::of_json("request", self)
    }

    /// Of what it is about, if that is a file or a program.
    #[must_use]
    pub fn path(&self) -> Option<&[u8]> {
        match self {
            Self::File { path, .. } | Self::Exec { path } | Self::Commit { path, .. } => {
                Some(&path.0)
            }
            Self::Egress { .. } | Self::Whole { .. } => None,
        }
    }

    /// The question for layer 1. `None` for the whole of a commit, as the grant is
    /// about each change of it.
    #[cfg(feature = "policy")]
    #[must_use]
    pub fn as_policy(&self) -> Option<policy::Request<'_>> {
        Some(match self {
            Self::File {
                action,
                path,
                directory,
                setid,
            } => policy::Request::File {
                action: match action {
                    FileAction::Read => policy::FileAction::Read,
                    FileAction::Write => policy::FileAction::Write,
                    FileAction::Create => policy::FileAction::Create,
                    FileAction::Delete => policy::FileAction::Delete,
                    FileAction::Rename => policy::FileAction::Rename,
                    FileAction::Chmod => policy::FileAction::Chmod,
                },
                path: &path.0,
                directory: *directory,
                setid: *setid,
            },
            Self::Exec { path } => policy::Request::Exec { path: &path.0 },
            Self::Egress { target, public } => policy::Request::Proxy {
                target,
                public: *public,
            },
            Self::Commit {
                path,
                kind,
                size,
                mode,
                before: _,
                packages: _,
            } => policy::Request::Commit {
                path: &path.0,
                kind: match kind {
                    ChangeKind::File => policy::ChangeKind::File,
                    ChangeKind::Directory => policy::ChangeKind::Directory,
                    ChangeKind::Symlink => policy::ChangeKind::Symlink,
                    ChangeKind::Deleted => policy::ChangeKind::Deleted,
                },
                size: *size,
                mode: *mode,
            },
            Self::Whole { .. } => return None,
        })
    }
}

impl Request {
    /// One change of a commit, for a list of them.
    #[must_use]
    pub fn change(&self, max: usize) -> Option<String> {
        let Self::Commit {
            path,
            kind,
            before,
            mode,
            ..
        } = self
        else {
            return None;
        };
        let what = match kind {
            ChangeKind::Deleted => "delete",
            ChangeKind::Symlink => "link",
            ChangeKind::File | ChangeKind::Directory if before.is_none() => "new",
            ChangeKind::File | ChangeKind::Directory => "change",
        };
        let below = path.0.strip_prefix(PROJECT.as_bytes());
        let below = below.and_then(|p| p.strip_prefix(b"/")).unwrap_or(&path.0);
        let runs = |mode: u32| mode & 0o111 != 0;
        let file = matches!(kind, ChangeKind::File);
        let program = file && runs(*mode) && !before.is_some_and(runs);
        let more = if program { ", now a program" } else { "" };
        Some(format!("{what} {}{more}", escape(below, max)))
    }

    /// In words. Names are escaped, and cut to `max` characters (SEC-14).
    #[must_use]
    pub fn words(&self, max: usize) -> String {
        let show = |path: &[u8]| escape(path, max);
        match self {
            Self::File { action, path, .. } => {
                let verb = match action {
                    FileAction::Read => "read",
                    FileAction::Write => "write",
                    FileAction::Create => "create",
                    FileAction::Delete => "delete",
                    FileAction::Rename => "rename",
                    FileAction::Chmod => "change the mode of",
                };
                format!("{verb} {}", show(&path.0))
            }
            Self::Exec { path } => format!("run {}", show(&path.0)),
            Self::Egress { target, public } => {
                let private = if *public { "" } else { ", a private address" };
                format!("connect to {target}{private}")
            }
            Self::Commit { path, kind, .. } => {
                let verb = match kind {
                    ChangeKind::Deleted => "delete",
                    ChangeKind::File | ChangeKind::Directory => "change",
                    ChangeKind::Symlink => "make the link",
                };
                format!("in the project, {verb} {}", show(&path.0))
            }
            Self::Whole {
                changed,
                deleted,
                diff,
            } => {
                let mut out = format!("commit {changed} changes to the project");
                if *deleted > 0 {
                    out += &format!(", {deleted} files deleted");
                }
                if let Some(d) = diff {
                    out += &format!(", {} lines added, {} removed", d.added, d.removed);
                }
                out
            }
        }
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words(DEFAULT_MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_survive_a_round_trip_and_unknown_fields_do_not() {
        let path = RawBytes::from(&b"/workspace/\xff"[..]);
        let target = HostRule::try_from("example.org:443".to_owned()).unwrap();
        let change = crate::judge::diff::Change {
            path: b"/workspace/a.rs",
            unusual: false,
            before: None,
            after: Some(b"x"),
        };
        let diff = Diff::of(&[change]).unwrap().unwrap();
        for request in [
            Request::File {
                action: FileAction::Rename,
                path: path.clone(),
                directory: true,
                setid: false,
            },
            Request::Exec { path: path.clone() },
            Request::Egress {
                target,
                public: true,
            },
            Request::Commit {
                path,
                kind: ChangeKind::Deleted,
                size: u64::MAX,
                mode: 0,
                before: Some(0o644),
                packages: Packages::Unknown("x".into()),
            },
            Request::whole(
                3,
                [(&b"/workspace/a"[..], 2), (b"/workspace/target/x", 9)],
                None,
            ),
            Request::whole(1, [], Some(&diff)),
        ] {
            let mut json = serde_json::to_value(&request).unwrap();
            assert_eq!(
                serde_json::from_value::<Request>(json.clone()).unwrap(),
                request
            );
            json["extra"] = 1.into();
            assert!(serde_json::from_value::<Request>(json).is_err());
        }
    }

    #[test]
    fn sec19_long_paths_are_cut_to_what_is_refused() {
        let path = |n: usize| RawBytes([b"/workspace/", &vec![b'a'; n][..]].concat());
        let length = |r: &Request| match r {
            Request::Exec { path } => path.0.len(),
            _ => 0,
        };
        let long = Request::Exec {
            path: path(100_000),
        };
        assert_eq!(length(&long.bounded()), MAX_PATH + 1);
        let fits = Request::Exec {
            path: path(MAX_PATH - 11),
        };
        assert_eq!(fits.clone().bounded(), fits);
    }
}
