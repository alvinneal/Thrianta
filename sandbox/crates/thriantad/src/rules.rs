//! The rules of one sandbox: put in force (DMN-19), kept for the next daemon (DMN-03), and
//! made stricter while it runs (POL-08 to POL-10). Also what the user has said yes to
//! (DMN-13), which changes no rule: it answers a question that the rules ask.

use crate::{
    Shared, asks,
    create::CreateError,
    log::{lock, now_ns},
    sandboxes::Sandbox,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, os::fd::AsFd, sync::Arc};
use thrianta_bpf::{BpfError, observe::Observer};
use thrianta_common::{
    bytes::RawBytes,
    event::{EventClass, IbacRecord, Severity},
    grant::{Added, HostRule, PROJECT, SandboxPath, TaskGrant},
    id::{AskId, SandboxId, TaskId},
    ipc::{PeerError, Response, Tighten},
    request::{FileAction, SlowPathRequest},
    rules::ProgramRules,
};
use thrianta_engine::{Declared, Failed, Start};
use thrianta_policy::{Engine, Policy, Request, Verdict};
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
    /// IR-11
    declared: Option<Declared>,
    added: Added,
    /// The device number of the project's file system.
    project: u32,
    programs: Vec<Program>,
    /// What the user said yes to, the oldest first.
    approved: Vec<Approved>,
    /// Hosts, for the task. A yes for once ends with the daemon.
    hosts: Vec<ApprovedHost>,
    /// The number of the last yes to a file. None is used again, so what the kernel may
    /// still have of an old one never counts for another.
    last_yes: u16,
}

/// Since 3 with `declared`.
const VERSION: u32 = 3;
/// Of each kind. `thr_approvals` has room for this many (`state.h`).
const MAX_APPROVED: usize = 64;

/// DMN-13: changes of any kind of one file, and not of what is in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approved {
    ask: AskId,
    /// Absolute, as in the sandbox.
    path: RawBytes,
    /// For `thr_approvals`, which says until when.
    number: u16,
    /// Until the sandbox ends.
    task: bool,
    /// Also for moving it as a directory, with what is in it.
    tree: bool,
}

/// What a question about files is for, by their absolute names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    pub names: Vec<RawBytes>,
    /// A directory is moved. What is in it comes along, and nobody is asked about that. So
    /// a yes to anything else is no yes to this.
    pub tree: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedHost {
    pub ask: AskId,
    pub host: HostRule,
    /// The reasons that the user saw. With another one, it is another question.
    pub rules: Vec<String>,
    /// Who said it.
    pub uid: u32,
}

/// The names that lead to a file of the project from its top.
fn names(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let below = path.strip_prefix(PROJECT.as_bytes()).unwrap_or_default();
    below.split(|b| *b == b'/').filter(|n| !n.is_empty())
}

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
    policy: Arc<Policy>,
}

impl Rules {
    /// Not in force before [`enforce`].
    pub fn new(text: &str, grant: TaskGrant, policy: Policy) -> Self {
        let source = Source {
            v: VERSION,
            generation: 1,
            grant: text.to_owned(),
            declared: None,
            added: Added::default(),
            project: 0,
            programs: Vec::new(),
            approved: Vec::new(),
            hosts: Vec::new(),
            last_yes: 0,
        };
        Self {
            source,
            grant,
            policy: Arc::new(policy),
        }
    }

    /// IR-11: the engine follows this sandbox from now on. Returns what the user wants done,
    /// and the record for the log.
    pub fn start(
        &self,
        shared: &Shared,
        (sandbox_id, task_id): (SandboxId, TaskId),
        uid: u32,
        task: Option<&str>,
    ) -> Result<(Declared, IbacRecord), Failed> {
        let declared = match (&self.source.declared, task) {
            (Some(kept), _) => kept.clone(),
            (None, Some(text)) => Declared::parse(text)?,
            (None, None) => Declared::nothing(&self.grant, now_ns() / 1_000_000_000, uid)?,
        };
        let record = shared.engine.start(Start {
            at_ns: now_ns(),
            sandbox_id,
            task_id,
            uid,
            grant: self.source.grant.clone(),
            added: self.source.added.clone(),
            generation: self.source.generation,
            declared: declared.clone(),
        })?;
        Ok((declared, record))
    }

    #[must_use]
    pub fn of_task(mut self, declared: Declared) -> Self {
        self.source.declared = Some(declared);
        self
    }

    /// DMN-03: the engine of the last daemon is gone, with what it had seen. The new one has
    /// the same rules, by the same number: that is how the log shows that it is another one.
    /// The caller then writes down that events may be missing, about which rules ask.
    pub fn start_again(&self, shared: &Shared, s: &Sandbox) {
        match self.start(shared, s.ids(), s.meta.uid, None) {
            Ok((_, record)) => shared.log.ibac(s.ids(), EventClass::IbacContext, record),
            Err(e) => {
                // It refuses everything about a sandbox that it does not know.
                let e = thrianta_common::escape::escape_str(&e.to_string());
                let what = format!("whatever needs a decision is refused from now on: {e}");
                shared
                    .log
                    .daemon(Some(s.ids()), EventClass::AuditGap, Severity::High, &what);
            }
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
            policy: Arc::new(policy),
        })
    }

    /// CMT-07: what is needed to judge the changes after the end. Without what the user said
    /// yes to while the agent worked: that was about its copy, and not about the project.
    pub fn for_commit(&self) -> io::Result<String> {
        let source = Source {
            programs: Vec::new(),
            approved: Vec::new(),
            hosts: Vec::new(),
            ..self.source.clone()
        };
        Ok(serde_json::to_string(&source)?)
    }

    /// For a decision that takes its time, with the number of these rules.
    pub fn policy(&self) -> (Arc<Policy>, u32) {
        (self.policy.clone(), self.source.generation)
    }

    /// The files that the kernel would allow to be changed like this after a yes. `None` if
    /// that is not enough, or if a yes could not name them all.
    pub fn asked(&self, requests: &[SlowPathRequest]) -> Option<Files> {
        let mut files = Files {
            names: Vec::new(),
            tree: false,
        };
        let mut rules = self.policy.kernel.files.clone();
        for request in requests {
            let SlowPathRequest::File {
                action,
                path,
                directory,
                ..
            } = request
            else {
                return None;
            };
            files.tree |= *action == FileAction::Rename && *directory;
            match Request::of(request).and_then(|r| self.policy.kernel.decide(&r)) {
                Some(Verdict::Allow) => {}
                Some(Verdict::Ask) if rules.approve(names(&path.0), 1, false) => {
                    if !files.names.contains(path) {
                        files.names.push(path.clone());
                    }
                }
                _ => return None,
            }
        }
        (!files.names.is_empty()).then_some(files)
    }

    pub fn hosts(&self) -> &[ApprovedHost] {
        &self.source.hosts
    }

    /// Whether the last daemon has already done what the answer to this question says.
    pub fn said_yes(&self, ask: AskId) -> bool {
        let files = self.source.approved.iter().map(|a| a.ask);
        files
            .chain(self.source.hosts.iter().map(|h| h.ask))
            .any(|a| a == ask)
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
        let mut files = self.policy.kernel.files.clone();
        for yes in &self.source.approved {
            // If it cannot be named, there was no yes either (`asked`).
            let _ = files.approve(names(&yes.path.0), yes.number, yes.tree);
        }
        observer.enforce(cgroup, self.source.project, &files, &programs)
    }

    /// After a restart: the same rules, in the words of this version (BPF-03). A yes for
    /// once has its time from the kernel's map. If it is not there, it is over.
    pub fn apply_again(&self, observer: &Observer, cgroup: u64) -> Result<(), BpfError> {
        for yes in self.source.approved.iter().filter(|a| a.task) {
            observer.approve(cgroup, yes.number, None)?;
        }
        self.apply(observer, cgroup)
    }

    /// Kept before it is in force. A daemon that is ended in between puts it in force at
    /// its next start: then the rules are stricter than they were, and never less strict.
    fn keep_and_apply(&self, shared: &Shared, s: &Sandbox) -> Result<(), CreateError> {
        self.keep(shared, s)?;
        Ok(self.apply(&shared.observer, s.cgroup.id)?)
    }

    fn keep(&self, shared: &Shared, s: &Sandbox) -> Result<(), CreateError> {
        let kept = serde_json::to_vec(&self.source).map_err(io::Error::from)?;
        Ok(shared.sandboxes.save_rules(s.meta.sandbox_id, &kept)?)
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
    let (Tighten::AddDeny(path) | Tighten::AddAsk(path)) = change;
    // Whoever wants to be asked, wants that also where they once said yes.
    let (ended, approved): (Vec<_>, Vec<_>) = old
        .source
        .approved
        .iter()
        .cloned()
        .partition(|a| is_within(&a.path, path));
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
        Ok(None) if !ended.is_empty() => old.grant.clone(),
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
            approved,
            ..old.source.clone()
        },
        grant,
        policy: Arc::new(policy),
    };
    if let Err(e) = new.keep_and_apply(shared, s) {
        failed(e.to_string());
        return denied;
    }
    forget(shared, s, &ended);
    let added = new.source.added.clone();
    *in_force = Some(new);
    // If the engine cannot follow, it refuses everything from now on, and says so.
    let amended = shared
        .engine
        .amend(now_ns(), s.meta.sandbox_id, added, generation);
    if let Err(e) = amended {
        failed(e.to_string());
    }
    shared.log.engine();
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

/// Whether a rule for `rule` is also about `path`.
fn is_within(path: &RawBytes, rule: &SandboxPath) -> bool {
    let rule = rule.as_str().trim_end_matches('/').as_bytes();
    let rest = path.0.strip_prefix(rule);
    rest.is_some_and(|r| r.is_empty() || r.starts_with(b"/"))
}

/// Without its rule, a yes counts for nothing. This only makes room for others.
fn forget(shared: &Shared, s: &Sandbox, ended: &[Approved]) {
    for yes in ended {
        if let Err(e) = shared.observer.unapprove(s.cgroup.id, yes.number) {
            eprintln!("thriantad: sandbox {}: {e}", s.meta.sandbox_id);
        }
    }
}

/// DMN-13: the user said yes to changes of these files, which [`Rules::asked`] has named.
/// The rules stay as they are, and so does their number.
pub fn approve(
    shared: &Shared,
    s: &Sandbox,
    ask: AskId,
    files: &Files,
    task: bool,
) -> Result<(), CreateError> {
    let ended = || io::Error::other("the sandbox has ended");
    let mut in_force = lock(&s.rules);
    let old = in_force.as_mut().ok_or_else(ended)?;
    let mut source = old.source.clone();
    let counts = |a: &Approved| {
        let known = shared.observer.approved(s.cgroup.id, a.number);
        !files.names.contains(&a.path) && (a.task || known.unwrap_or(false))
    };
    // Those that are over make room, and then the oldest. They are asked about again.
    let (mut kept, mut over): (Vec<_>, Vec<_>) = source.approved.into_iter().partition(counts);
    let excess = kept
        .len()
        .saturating_add(files.names.len())
        .saturating_sub(MAX_APPROVED);
    over.extend(kept.drain(..excess.min(kept.len())));
    source.approved = kept;
    let mut new = Vec::new();
    for path in &files.names {
        source.last_yes = source
            .last_yes
            .checked_add(1)
            .ok_or_else(|| io::Error::other("too many answers for one sandbox"))?;
        new.push(Approved {
            ask,
            path: path.clone(),
            number: source.last_yes,
            task,
            tree: files.tree,
        });
    }
    source.approved.extend(new.iter().cloned());
    // Whatever happens now, these numbers are used up.
    old.source.last_yes = source.last_yes;
    let rules = Rules {
        source,
        grant: old.grant.clone(),
        policy: old.policy.clone(),
    };
    forget(shared, s, &over);
    let wait = (!task).then_some(asks::UNUSED);
    let done = new
        .iter()
        .try_for_each(|a| shared.observer.approve(s.cgroup.id, a.number, wait))
        .map_err(CreateError::from)
        .and_then(|()| rules.keep_and_apply(shared, s));
    if let Err(e) = done {
        forget(shared, s, &new);
        // If this fails as well, a restarted daemon finds a yes, which the user has said.
        let _ = old.keep_and_apply(shared, s);
        return Err(e);
    }
    *old = rules;
    Ok(())
}

/// PRX-03: the user said yes to a host, for the task. Kept for the next daemon. Whether it
/// may be used is not decided here.
pub fn approve_host(shared: &Shared, s: &Sandbox, new: ApprovedHost) -> Result<(), CreateError> {
    let mut in_force = lock(&s.rules);
    let ended = || io::Error::other("the sandbox has ended");
    let rules = in_force.as_mut().ok_or_else(ended)?;
    let before = rules.source.hosts.clone();
    rules.source.hosts.retain(|h| h.host != new.host);
    if rules.source.hosts.len() >= MAX_APPROVED {
        rules.source.hosts.remove(0);
    }
    rules.source.hosts.push(new);
    rules
        .keep(shared, s)
        .inspect_err(|_| rules.source.hosts = before)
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
        rules.source.declared = Some(Declared::nothing(&grant, 1, 1).unwrap());
        rules.source.project = 7;
        rules.source.programs.push(Program {
            device: 1,
            inode: u64::MAX,
            jit: true,
        });
        let ask = |n| AskId::from_random_bytes([n; 16]);
        rules.source.approved.push(Approved {
            ask: ask(1),
            path: b"/workspace/\xff\"a".as_slice().into(),
            number: 9,
            task: true,
            tree: false,
        });
        rules.source.hosts.push(ApprovedHost {
            ask: ask(2),
            host: HostRule::try_from("example.org:443".to_owned()).unwrap(),
            rules: vec!["net.unlisted".into()],
            uid: 1,
        });
        rules.source.last_yes = 9;
        assert!(rules.said_yes(ask(1)) && rules.said_yes(ask(2)) && !rules.said_yes(ask(3)));
        let kept = serde_json::to_string(&rules.source).unwrap();
        let read = Rules::read(kept.as_bytes(), &engine).unwrap();
        assert_eq!((&read.source, &read.grant), (&rules.source, &grant));
        assert_eq!(read.policy.kernel, rules.policy.kernel);
        for (from, to) in [
            ("\"v\":3", "\"v\":4"),
            ("\"v\":3", "\"v\":3,\"new\":1"),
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

    /// DMN-13: only what a yes would make possible is a question, and all of it.
    #[test]
    fn dmn13_what_can_be_asked() {
        use thrianta_common::request::FileAction::{Create, Delete, Rename, Write};
        const TEXT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n[fs]\nwrite = [\"/workspace/src/\"]\nask = [\"/workspace/ask/\"]\ndeny = [\"/workspace/ask/no\"]\n";
        let engine = Engine::new().unwrap();
        let grant = TaskGrant::parse(TEXT.as_bytes()).unwrap();
        let policy = engine.compile(&grant).unwrap();
        let rules = Rules::new(TEXT, grant, policy);
        let asked = |requests: &[(_, &str)]| {
            let all: Vec<_> = requests
                .iter()
                .map(|(action, path)| SlowPathRequest::File {
                    action: *action,
                    path: path.as_bytes().into(),
                    directory: false,
                    setid: false,
                })
                .collect();
            let files = rules.asked(&all).map(|f| {
                assert!(!f.tree);
                f.names
            });
            let files = files.unwrap_or_default().into_iter();
            files
                .map(|f| String::from_utf8(f.0).unwrap())
                .collect::<Vec<_>>()
        };
        let (a, b) = ("/workspace/ask/a", "/workspace/ask/b");
        assert_eq!(asked(&[(Write, a)]), [a]);
        assert_eq!(asked(&[(Rename, a), (Rename, b)]), [a, b]);
        assert_eq!(asked(&[(Rename, a), (Rename, a)]), [a]);
        assert_eq!(asked(&[(Rename, "/workspace/src/x"), (Rename, b)]), [b]);
        let long = format!("/workspace/ask/{}", "x".repeat(128));
        for none in [
            &[(Write, "/workspace/src/x")][..],
            &[(Write, "/workspace/ask/no")],
            &[(Create, a), (Write, "/workspace/ask/no")],
            &[(Rename, a), (Rename, "/workspace/other")],
            &[(Delete, "/etc/passwd")],
            &[(Write, "/workspace/ask/../src/x")],
            &[(Write, a), (Write, &long)],
            &[(Write, &long)],
            &[],
        ] {
            assert!(asked(none).is_empty(), "{none:?}");
        }
        // Moving a directory is another question than making it.
        let directory = |action| {
            let request = SlowPathRequest::File {
                action,
                path: a.as_bytes().into(),
                directory: true,
                setid: false,
            };
            rules.asked(&[request]).unwrap()
        };
        assert!(directory(Rename).tree && !directory(Create).tree && !directory(Delete).tree);
        assert_ne!(directory(Rename), directory(Create));
    }

    #[test]
    fn pol08_a_new_rule_ends_what_was_said_about_it() {
        let rule = |s: &str| SandboxPath::try_from(s.to_owned()).unwrap();
        for (path, by, want) in [
            ("/workspace/a", "/workspace/a", true),
            ("/workspace/a", "/workspace/a/", true),
            ("/workspace/a/b", "/workspace/a/", true),
            ("/workspace/a/b", "/workspace/a", true),
            ("/workspace/ab", "/workspace/a", false),
            ("/workspace/a", "/workspace/a/b", false),
            ("/workspace/a", "/workspace/", true),
        ] {
            assert_eq!(
                is_within(&path.as_bytes().into(), &rule(by)),
                want,
                "{path}"
            );
        }
    }
}
