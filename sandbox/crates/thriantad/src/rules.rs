//! The rules of one sandbox: put in force (DMN-19), kept for the next daemon (DMN-03), and
//! made stricter while it runs (POL-08 to POL-10).

use crate::{Shared, create::CreateError, log::lock, sandboxes::Sandbox};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, os::fd::AsFd};
use thrianta_bpf::{BpfError, observe::Observer};
use thrianta_common::{
    event::{EventClass, Severity},
    grant::{Added, TaskGrant},
    ipc::{PeerError, Response, Tighten},
    rules::ProgramRules,
};
use thrianta_policy::{Engine, Policy};
use thrianta_sys::{fs_magic_of, fsmagic};

/// Everything that the rules are made from. The rules themselves are not kept: another
/// version may have to write them in another way, and should not have to read them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    v: u32,
    /// Goes up with every change (BPF-03).
    generation: u32,
    /// The text of the grant.
    grant: String,
    added: Added,
    /// The device number of the project's file system.
    project: u32,
    programs: Vec<Program>,
}

const VERSION: u32 = 1;

/// One of `exec.allow`, by the numbers that the kernel has for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    device: u32,
    inode: u64,
    /// It is in `exec.jit`.
    jit: bool,
}

pub struct Rules {
    source: Source,
    grant: TaskGrant,
    policy: Policy,
}

impl Rules {
    /// Not in force before [`enforce`].
    pub fn new(text: &str, grant: TaskGrant, policy: Policy) -> Self {
        let source = Source {
            v: VERSION,
            generation: 1,
            grant: text.to_owned(),
            added: Added::default(),
            project: 0,
            programs: Vec::new(),
        };
        Self {
            source,
            grant,
            policy,
        }
    }

    /// What an earlier daemon kept. Compiled and checked like a new grant (POL-05).
    pub fn read(raw: &[u8], engine: &Engine) -> Result<Self, String> {
        let source: Source = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        if source.v != VERSION || source.project == 0 {
            return Err("unknown version".into());
        }
        let grant = TaskGrant::parse_with(source.grant.as_bytes(), source.added.clone())
            .map_err(|e| e.to_string())?;
        let policy = engine.compile(&grant).map_err(|e| e.to_string())?;
        Ok(Self {
            source,
            grant,
            policy,
        })
    }

    /// BPF-19: one of the programs that the grant lists, or `thrianta-init`. The
    /// launcher looked them up, as only it sees the sandbox. It belongs to the
    /// user, who also wrote the grant.
    pub fn add_program(
        &mut self,
        shared: &Shared,
        file: impl AsFd,
        jit: bool,
    ) -> Result<(), CreateError> {
        let listed = self.policy.kernel.programs.as_ref();
        let listed = listed.ok_or(CreateError::Program)?;
        let stat = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        if kind != rustix::fs::FileType::RegularFile
            || self.source.programs.len() > listed.allow.len()
            || (jit && listed.jit.is_empty())
        {
            return Err(CreateError::Program);
        }
        let (device, inode) = shared.observer.identify(file)?;
        self.source.programs.push(Program { device, inode, jit });
        Ok(())
    }

    /// Puts all of it in force in the same moment.
    pub fn apply(&self, observer: &Observer, cgroup: u64) -> Result<(), BpfError> {
        let programs = match &self.policy.kernel.programs {
            None => ProgramRules::Any,
            Some(p) => {
                // Two names can lead to one file.
                let mut files = BTreeMap::new();
                for p in &self.source.programs {
                    *files.entry((p.device, p.inode)).or_default() |= p.jit;
                }
                ProgramRules::Only {
                    files,
                    writable: p.writable,
                }
            }
        };
        let files = &self.policy.kernel.files;
        observer.enforce(cgroup, self.source.project, files, &programs)
    }

    /// Kept before it is in force. A daemon that is ended in between puts it in force at
    /// its next start: then the rules are stricter than they were, and never less strict.
    fn keep_and_apply(&self, shared: &Shared, s: &Sandbox) -> Result<(), CreateError> {
        let kept = serde_json::to_vec(&self.source).map_err(io::Error::from)?;
        shared.sandboxes.save_rules(s.meta.sandbox_id, &kept)?;
        Ok(self.apply(&shared.observer, s.cgroup.id)?)
    }
}

/// DMN-19: puts the rules in force.
pub fn enforce(
    shared: &Shared,
    sandbox: &Sandbox,
    mut rules: Rules,
    project: impl AsFd,
) -> Result<(), CreateError> {
    let stat = rustix::fs::fstat(&project).map_err(io::Error::from)?;
    let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
    if kind != rustix::fs::FileType::Directory
        || fs_magic_of(project).map_err(io::Error::from)? != fsmagic::OVERLAY
    {
        return Err(CreateError::Project);
    }
    rules.source.project = kernel_device(stat.st_dev).ok_or(CreateError::Project)?;
    let mut in_force = lock(&sandbox.rules);
    rules.keep_and_apply(shared, sandbox)?;
    *in_force = Some(rules);
    Ok(())
}

/// POL-08. Whoever asks can only take something away. What is open or runs already is not
/// closed or ended by this.
pub fn tighten(shared: &Shared, s: &Sandbox, change: &Tighten, who: &str) -> Response {
    let denied = Response::Error {
        error: PeerError::Denied,
    };
    // Held until the end, so that no change is lost when two come at once.
    let mut in_force = lock(&s.rules);
    // Not yet, no more, or never: `run --no-isolate`.
    let Some(old) = in_force.as_ref() else {
        return denied;
    };
    let failed = |e: String| {
        let e = thrianta_common::escape::escape_str(&e);
        eprintln!("thriantad: new rules of sandbox {}: {e}", s.meta.sandbox_id);
    };
    let grant = match change {
        Tighten::AddDeny(path) => old.grant.add_deny(path.clone()),
        Tighten::AddAsk(path) => old.grant.add_ask(path.clone()),
    };
    let grant = match grant {
        Ok(Some(grant)) => grant,
        // It is like that already.
        Ok(None) => {
            return Response::Tightened {
                generation: old.source.generation,
            };
        }
        Err(e) => {
            failed(e.to_string());
            return denied;
        }
    };
    let policy = match shared.policy.compile(&grant) {
        Ok(policy) => policy,
        Err(e) => {
            failed(e.to_string());
            return denied;
        }
    };
    let generation = old.source.generation.saturating_add(1);
    let new = Rules {
        source: Source {
            generation,
            added: grant.added.clone(),
            ..old.source.clone()
        },
        grant,
        policy,
    };
    if let Err(e) = new.keep_and_apply(shared, s) {
        failed(e.to_string());
        return denied;
    }
    *in_force = Some(new);
    let what = match change {
        Tighten::AddDeny(path) => format!("no access to {}", path.as_str()),
        Tighten::AddAsk(path) => format!("changes of {} are asked about", path.as_str()),
    };
    // POL-10
    shared.log.daemon(
        Some(s.ids()),
        EventClass::PolicyChanged,
        Severity::Low,
        &format!("generation {generation}, by {who}: {what}"),
    );
    Response::Tightened { generation }
}

/// `st_dev` in the form that the kernel uses inside, with 20 bits for the minor
/// number. An overlay has no real device, and only the minor.
fn kernel_device(st_dev: u64) -> Option<u32> {
    let (major, minor) = (rustix::fs::major(st_dev), rustix::fs::minor(st_dev));
    (major == 0 && minor != 0 && minor < 1 << 20).then_some(minor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::grant::SandboxPath;

    #[test]
    fn dmn19_device_numbers_as_the_kernel_has_them() {
        // Three hundred, as `stat` gives it: the lower 8 bits, and the rest above.
        assert_eq!(kernel_device(rustix::fs::makedev(0, 300)), Some(300));
        assert_eq!(kernel_device(rustix::fs::makedev(0, 77)), Some(77));
        for other in [(8, 1), (0, 0), (0, 1 << 20)] {
            assert_eq!(kernel_device(rustix::fs::makedev(other.0, other.1)), None);
        }
    }

    /// DMN-03: the next daemon makes the same rules from it, with what was added.
    #[test]
    fn dmn03_kept_rules_come_back() {
        const TEXT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n[fs]\nwrite = [\"/workspace/\"]\n";
        let engine = Engine::new().unwrap();
        let grant = TaskGrant::parse(TEXT.as_bytes()).unwrap();
        let path = |s: &str| SandboxPath::try_from(s.to_owned()).unwrap();
        let grant = grant.add_ask(path("/workspace/a")).unwrap().unwrap();
        let grant = grant.add_deny(path("/workspace/b/")).unwrap().unwrap();
        let policy = engine.compile(&grant).unwrap();
        let mut rules = Rules::new(TEXT, grant.clone(), policy);
        rules.source.added = grant.added.clone();
        rules.source.project = 7;
        rules.source.programs.push(Program {
            device: 1,
            inode: u64::MAX,
            jit: true,
        });
        let kept = serde_json::to_string(&rules.source).unwrap();
        let read = Rules::read(kept.as_bytes(), &engine).unwrap();
        assert_eq!((&read.source, &read.grant), (&rules.source, &grant));
        assert_eq!(read.policy.kernel, rules.policy.kernel);
        for (from, to) in [
            ("\"v\":1", "\"v\":2"),
            ("\"v\":1", "\"v\":1,\"new\":1"),
            ("\"project\":7", "\"project\":0"),
            ("\"/workspace/a\"", "\"/tmp/a\""),
            ("[fs]", "[new]"),
        ] {
            assert!(kept.contains(from), "{from}");
            assert!(
                Rules::read(kept.replacen(from, to, 1).as_bytes(), &engine).is_err(),
                "{to}"
            );
        }
        assert!(Rules::read(&kept.as_bytes()[..kept.len() - 1], &engine).is_err());
    }
}
