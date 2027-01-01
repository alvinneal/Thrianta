//! What something may still wait for an answer to (POL-06, IBAC spec §13): a question that
//! the kernel or the proxy left open, or a change that is to be applied to the project.

use crate::{
    bytes::RawBytes,
    event::IbacRecord,
    grant::{HostPattern, HostRule},
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Longest path that is decided about. The kernel's own limit.
pub const MAX_PATH: usize = 4096;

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

/// The strictest rule that matches decides (§7.2), so the order matters here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

/// Where the address of a host is. Its name is not looked up before somebody has said yes
/// to it: a name can carry data to whoever answers for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Address {
    Unknown,
    Public,
    /// All others.
    Private,
}

/// NET-03: a service that gives a machine in a cloud its credentials. No grant opens it.
#[must_use]
pub fn is_metadata(host: &HostPattern) -> bool {
    match host {
        HostPattern::Exact(name) => matches!(
            name.as_str(),
            "metadata"
                | "metadata.google.internal"
                | "metadata.goog"
                | "instance-data"
                | "instance-data.ec2.internal"
        ),
        HostPattern::Ip(ip) => is_metadata_address(*ip),
        HostPattern::Suffix(_) => false,
    }
}

#[must_use]
pub fn is_metadata_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => matches!(
            ip.octets(),
            // Most clouds; also the credentials of containers on AWS.
            [169, 254, 169 | 170, _]
                // Azure, Alibaba, Oracle.
                | [168, 63, 129, 16]
                | [100, 100, 100, 200]
                | [192, 0, 0, 192]
        ),
        IpAddr::V6(ip) => match ip.segments() {
            // AWS and Google.
            [0xfd00, 0xec2, ..] | [0xfd20, 0xce, ..] => true,
            // The way to IPv4 in networks that have only IPv6.
            [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
                is_metadata_address(IpAddr::from([a, b, c, d]))
            }
            _ => false,
        },
    }
}

/// NET-09: whether the user can be asked about a host at this port that the grant does not
/// have. Only for HTTP and HTTPS.
#[must_use]
pub fn can_be_asked(port: u16) -> bool {
    matches!(port, 80 | 443)
}

/// Paths are absolute, as in the sandbox. All of it is the agent's: any bytes. Whoever
/// decides names every kind, so a new one cannot be overlooked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlowPathRequest {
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
        address: Address,
    },
    /// CMT-07: one change that is to be applied to the project.
    Commit {
        path: RawBytes,
        kind: ChangeKind,
        size: u64,
        mode: u32,
        /// The mode that the file has in the project. `None`: there is none.
        before: Option<u32>,
        runs: Runs,
        /// IR-10: what it changes about packages, as whoever decides wants it. The launcher
        /// has compared the contents, as the daemon does not read them (SEC-08).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packages: Option<IbacRecord>,
    },
    /// CMT-07: all changes of a commit together, once, besides the question about each.
    /// The grant is about each of them, so it says nothing about this.
    Whole {
        changed: u32,
        /// Files. Those of a deleted directory count one by one.
        deleted: u32,
        /// IR-10: what is in all contents together. Numbers, names of files and of hosts, and
        /// never a line (SEC-12).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diff: Option<IbacRecord>,
    },
}

/// CMT-06: whether a changed file makes a machine run something. Most files say so by their
/// names. This is what only the project or the content tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Runs {
    #[default]
    ByPath,
    /// It is where the project's git looks for hooks.
    Hooks,
    /// The parts of this file that name commands are what they were. Only counts for files
    /// that are sensitive because of such parts.
    SameParts,
}

impl SlowPathRequest {
    /// Cuts a path that is too long to one byte more than what any policy allows. So a
    /// record of it has a limit, and the decision stays the same.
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
}

/// What a question is about, in one line for people (SEC-14, SEC-15). Nothing is left out,
/// so there is no part of a name that the user could not see.
#[must_use]
pub fn describe(requests: &[SlowPathRequest]) -> String {
    use FileAction::{Chmod, Create, Delete, Read, Rename, Write};
    use SlowPathRequest::{Commit, Egress, Exec, File, Whole};
    const TREE: &str = "move the directory, with everything in it,";
    let show = |path: &RawBytes| crate::escape::escape(&path.0, usize::MAX);
    match requests {
        [
            File {
                action: Rename,
                path: from,
                directory,
                ..
            },
            File {
                action: Rename,
                path: to,
                ..
            },
        ] => {
            let what = if *directory { TREE } else { "move" };
            format!("{what} {} to {}", show(from), show(to))
        }
        [
            File {
                action: Create,
                path: name,
                ..
            },
            File {
                action: Write,
                path: file,
                ..
            },
        ] => format!("make {} a second name of {}", show(name), show(file)),
        [one] => match one {
            File {
                action,
                path,
                directory,
                ..
            } => {
                let what = match (action, directory) {
                    (Read, _) => "read",
                    (Write, _) => "write to",
                    (Create, false) => "create",
                    (Create, true) => "create the directory",
                    (Delete, false) => "delete",
                    (Delete, true) => "delete the directory",
                    (Rename, false) => "move",
                    (Rename, true) => TREE,
                    (Chmod, _) => "change the permissions or attributes of",
                };
                format!("{what} {}", show(path))
            }
            Exec { path } => format!("start {}", show(path)),
            Egress { target, .. } => format!("connect to {target}"),
            Commit { path, .. } => format!("apply the change of {} to your project", show(path)),
            Whole {
                changed, deleted, ..
            } => {
                format!("apply {changed} changes to your project, {deleted} of them deletions")
            }
        },
        many => {
            let all: Vec<_> = many
                .iter()
                .map(|r| describe(std::slice::from_ref(r)))
                .collect();
            all.join(", and ")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net03_services_with_credentials() {
        let is = |h: &str| is_metadata(&HostRule::try_from(h.to_owned()).unwrap().host);
        for bad in [
            "169.254.169.254:80",
            "169.254.170.2:80",
            "[::ffff:169.254.169.254]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[fd00:ec2::254]:80",
            "[fd20:ce::254]:80",
            "168.63.129.16:80",
            "Metadata.Google.Internal:443",
        ] {
            assert!(is(bad), "{bad}");
        }
        for good in [
            "169.254.1.1:80",
            "10.0.0.1:80",
            "metadata.example:80",
            "*.google.internal:80",
            "[fd00::1]:80",
        ] {
            assert!(!is(good), "{good}");
        }
    }

    #[test]
    fn sec15_questions_show_the_whole_escaped_name() {
        let file = |action, path: &[u8]| SlowPathRequest::File {
            action,
            path: path.into(),
            directory: false,
            setid: false,
        };
        let (from, to) = (b"/workspace/a\x1b[2K\r".as_slice(), "/workspace/\u{202e}b");
        let text = describe(&[
            file(FileAction::Rename, from),
            file(FileAction::Rename, to.as_bytes()),
        ]);
        assert_eq!(
            text,
            r"move /workspace/a\x1b[2K\x0d to /workspace/\u{202e}b"
        );
        let long = [b"/workspace/".as_slice(), &[b'a'; 4000], b"/z"].concat();
        assert!(describe(&[file(FileAction::Write, &long)]).ends_with("a/z"));
        let host = HostRule::try_from("Example.org:443".to_owned()).unwrap();
        let egress = SlowPathRequest::Egress {
            target: host,
            address: Address::Unknown,
        };
        assert_eq!(describe(&[egress]), "connect to example.org:443");
        let link = [
            file(FileAction::Create, b"/workspace/x"),
            file(FileAction::Write, b"/workspace/y"),
        ];
        assert_eq!(
            describe(&link),
            "make /workspace/x a second name of /workspace/y"
        );
    }
}
