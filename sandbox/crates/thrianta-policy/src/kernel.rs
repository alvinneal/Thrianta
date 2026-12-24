//! What the kernel is told, and what it answers.

use crate::{FileAction, PROJECT, Request, TEMPORARY, Verdict, is_normal, within};
use thrianta_common::grant::{ExecMode, SandboxPath, TaskGrant};

/// The part of a grant that the kernel enforces. How a rule finds its files
/// there is open (D8); a path is always the one in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRules {
    pub read: Vec<SandboxPath>,
    pub write: Vec<SandboxPath>,
    pub ask: Vec<SandboxPath>,
    pub deny: Vec<SandboxPath>,
    /// `None`: every program may run.
    pub programs: Option<Programs>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Programs {
    /// The daemon turns these into (device, inode).
    pub allow: Vec<SandboxPath>,
    /// Also programs where the agent can write.
    pub writable: bool,
}

impl KernelRules {
    pub(crate) fn of(grant: &TaskGrant) -> Self {
        let (fs, exec) = (&grant.fs, &grant.exec);
        Self {
            read: fs.read.clone(),
            write: fs.write.clone(),
            ask: fs.ask.clone(),
            deny: fs.deny.clone(),
            programs: match exec.mode {
                ExecMode::Observe => None,
                ExecMode::Allowlist => Some(Programs {
                    allow: exec.allow.clone(),
                    writable: exec.allow_workspace,
                }),
            },
        }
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
            // D9: any port. The sandbox's network has nobody else in it.
            Request::Connect { ip, .. } => allow_if(ip.to_canonical().is_loopback()),
            Request::Socket { path } => allow_if(is_normal(path) && !guarded(&self.deny, path)),
            Request::Proxy { .. } | Request::Commit { .. } => return None,
        })
    }

    fn file(&self, action: FileAction, path: &[u8], directory: bool, setid: bool) -> Verdict {
        use FileAction::{Chmod, Create, Read};
        if !is_normal(path) || guarded(&self.deny, path) {
            return Verdict::Deny;
        }
        if action == Read {
            let shown = !within(path, PROJECT)
                || covered(&self.read, path)
                || covered(&self.write, path)
                || guarded(&self.ask, path);
            return allow_if(shown);
        }
        // BPF-08
        if setid && matches!(action, Create | Chmod) {
            return Verdict::Deny;
        }
        // BPF-07
        let harmless = action == Chmod || (action == Create && directory);
        let mut guards = self.deny.iter().chain(&self.ask);
        if !harmless && guards.any(|rule| leads_to(path, rule)) {
            return Verdict::Deny;
        }
        if guarded(&self.ask, path) {
            return Verdict::Ask;
        }
        allow_if(covered(&self.write, path) || is_temporary(path))
    }

    fn exec(&self, path: &[u8]) -> Verdict {
        if !is_normal(path) || guarded(&self.deny, path) {
            return Verdict::Deny;
        }
        allow_if(self.programs.as_ref().is_none_or(|p| {
            covered(&p.allow, path) || (p.writable && (within(path, PROJECT) || is_temporary(path)))
        }))
    }
}

fn allow_if(yes: bool) -> Verdict {
    if yes { Verdict::Allow } else { Verdict::Deny }
}

fn covered(rules: &[SandboxPath], path: &[u8]) -> bool {
    rules.iter().any(|r| r.covers(path))
}

fn guarded(rules: &[SandboxPath], path: &[u8]) -> bool {
    rules.iter().any(|r| r.guards(path))
}

fn is_temporary(path: &[u8]) -> bool {
    TEMPORARY.iter().any(|dir| within(path, dir))
}

/// Whether `path` is a directory above the one that `rule` names.
fn leads_to(path: &[u8], rule: &SandboxPath) -> bool {
    let rule = rule.as_str().trim_end_matches('/').as_bytes();
    rule.strip_prefix(path).is_some_and(|r| r.starts_with(b"/"))
}
