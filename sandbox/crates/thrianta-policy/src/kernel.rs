//! What the kernel is told, and what it answers.

use crate::{
    FileAction, PROJECT, PolicyError, Request, Verdict, is_normal, is_temporary, is_writable,
    read_only_binds,
};
use thrianta_common::{
    grant::{Added, ExecMode, Fs, SandboxPath, TaskGrant},
    rules::{FileRules, mark},
};

/// The part of a grant that the kernel enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRules {
    /// For the project. The rest of the sandbox has no rules of its own.
    pub files: FileRules,
    /// `None`: every program may run.
    pub programs: Option<Programs>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Programs {
    /// The daemon turns these into (device, inode).
    pub allow: Vec<SandboxPath>,
    /// Also programs where the agent can write.
    pub writable: bool,
    /// Those that may make code in memory.
    pub jit: Vec<SandboxPath>,
    read_only_binds: Vec<String>,
}

fn files(fs: &Fs, added: &Added) -> Option<FileRules> {
    let mut files = FileRules::default();
    let lists = [
        (&fs.read, mark::READ, mark::READ_ALL, 0),
        (&fs.write, mark::WRITE, mark::WRITE_ALL, 0),
        (&fs.ask, mark::ASK, mark::ASK, mark::ABOVE_ASK),
        (
            &fs.read_only,
            mark::READ_ONLY,
            mark::READ_ONLY,
            mark::ABOVE_REFUSAL,
        ),
        (&fs.deny, mark::DENY, mark::DENY, mark::ABOVE_REFUSAL),
        (&added.deny, mark::DENY, mark::DENY, mark::ABOVE_REFUSAL),
        (
            &added.ask,
            mark::ADDED_ASK,
            mark::ADDED_ASK,
            mark::ABOVE_ASK,
        ),
    ];
    for (rules, one, all, above) in lists {
        for rule in rules {
            let marks = if rule.as_str().ends_with('/') {
                one | all
            } else {
                one
            };
            if !files.add(rule, marks, above) {
                return None;
            }
        }
    }
    Some(files)
}

impl KernelRules {
    pub(crate) fn of(grant: &TaskGrant) -> Result<Self, PolicyError> {
        let exec = &grant.exec;
        // Refused when the grant was parsed, so this never happens.
        let files = files(&grant.fs, &grant.added)
            .ok_or_else(|| PolicyError::Grant("a file rule outside of the project".into()))?;
        Ok(Self {
            files,
            programs: match exec.mode {
                ExecMode::Observe => None,
                ExecMode::Allowlist => Some(Programs {
                    allow: exec.allow.clone(),
                    writable: exec.allow_workspace,
                    jit: exec.jit.clone(),
                    read_only_binds: read_only_binds(&grant.fs),
                }),
            },
        })
    }

    /// What the BPF programs must answer. `None` for what they do not decide.
    /// They are tested against the same vectors as this.
    #[must_use]
    pub fn decide(&self, request: &Request<'_>) -> Option<Verdict> {
        Some(match *request {
            Request::File {
                action,
                path,
                directory,
                setid,
            } => self.file(action, path, directory, setid),
            Request::Exec { path } => self.exec(path),
            Request::MakeCode { path } => self.make_code(path),
            // D9: any port. The sandbox's network has nobody else in it.
            Request::Connect { ip, .. } => allow_if(ip.to_canonical().is_loopback()),
            // An abstract name is known only in the sandbox's own network.
            Request::Socket { path: [0, ..] } => Verdict::Allow,
            Request::Socket { path } => allow_if(is_normal(path) && !self.denied(path)),
            Request::Proxy { .. } | Request::Commit { .. } => return None,
        })
    }

    /// `None` outside of the project.
    fn marks(&self, path: &[u8]) -> Option<u32> {
        let below = path.strip_prefix(PROJECT.as_bytes())?;
        (below.is_empty() || below.starts_with(b"/")).then(|| {
            let names = below.split(|b| *b == b'/').filter(|n| !n.is_empty());
            self.files.marks(names)
        })
    }

    fn denied(&self, path: &[u8]) -> bool {
        self.marks(path).is_some_and(|m| m & mark::DENY != 0)
    }

    fn file(&self, action: FileAction, path: &[u8], directory: bool, setid: bool) -> Verdict {
        if !is_normal(path) {
            return Verdict::Deny;
        }
        // BPF-08
        let setid = setid && matches!(action, FileAction::Create | FileAction::Chmod);
        match self.marks(path) {
            Some(marks) if !setid => judge(marks, action, directory),
            None if action == FileAction::Read => Verdict::Allow,
            None if !setid => allow_if(is_temporary(path)),
            _ => Verdict::Deny,
        }
    }

    /// Where the agent's own programs run, refusing it to others stops nothing.
    fn make_code(&self, path: &[u8]) -> Verdict {
        let listed = |p: &Programs| p.writable || p.jit.iter().any(|r| r.covers(path));
        allow_if(is_normal(path) && !self.denied(path) && self.programs.as_ref().is_none_or(listed))
    }

    fn exec(&self, path: &[u8]) -> Verdict {
        if !is_normal(path) || self.denied(path) {
            return Verdict::Deny;
        }
        allow_if(self.programs.as_ref().is_none_or(|p| {
            p.allow.iter().any(|r| r.covers(path))
                || (p.writable && is_writable(path, &p.read_only_binds))
        }))
    }
}

/// The same as `judge` in `rules.h`, line by line.
fn judge(marks: u32, action: FileAction, directory: bool) -> Verdict {
    use FileAction::{Chmod, Create, Read, Rename};
    let has = |m: u32| marks & m != 0;
    if has(mark::DENY) {
        return Verdict::Deny;
    }
    if action == Read {
        return allow_if(has(mark::READ
            | mark::READ_ALL
            | mark::WRITE
            | mark::WRITE_ALL
            | mark::ASK
            | mark::READ_ONLY));
    }
    if has(mark::READ_ONLY) {
        return Verdict::Deny;
    }
    // BPF-07: whoever takes a directory away takes what is in it away from its
    // rule. Its permissions can change, and a missing one can be made.
    let above = has(mark::ABOVE_ASK | mark::ABOVE_REFUSAL);
    let harmless = action == Chmod || (action == Create && directory);
    if above && !harmless && (action != Rename || has(mark::ABOVE_REFUSAL)) {
        return Verdict::Deny;
    }
    if has(mark::ASK) {
        return Verdict::Ask;
    }
    // A directory is moved with all that is in it.
    let only_itself = has(mark::WRITE) && !(action == Rename && directory);
    if !has(mark::WRITE_ALL) && !only_itself {
        return Verdict::Deny;
    }
    if (above && action == Rename) || has(mark::ADDED_ASK) {
        return Verdict::Ask;
    }
    Verdict::Allow
}

fn allow_if(yes: bool) -> Verdict {
    if yes { Verdict::Allow } else { Verdict::Deny }
}
