//! `commit` and `discard` (spec §5.10): what an agent left behind is checked, judged by the
//! rules of its sandbox, shown to the user, and then applied to the project or not.
//!
//! All of this runs with the user's rights, outside of any sandbox, and only after the
//! sandbox has ended.

use crate::{
    Client, RunError, home,
    looked::{self, Looked},
    open_project, state,
};
use state::{Begun, Ended, Kept, base};
use std::{
    collections::{BTreeSet, HashMap},
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt as _},
    path::{Path, PathBuf},
};
use thrianta_commit::{
    apply::{self, Applied, Failed},
    content,
    hooks::{self, Host},
    moves,
    project::{self, Now, Since, notes},
    set::{self, Choice, Item, Limits, Problem, Set, To},
    text,
};
use thrianta_common::{
    bytes::RawBytes,
    escape::escape,
    grant::{MAX_GRANT_BYTES, PROJECT, TaskGrant},
    id::SandboxId,
    ipc::{MAX_BODY, MAX_REVIEW, Noted, Outcome, Request, Response, Reviewed},
    request::{ChangeKind, Runs, SlowPathRequest, Verdict},
    sensitive,
};
use thrianta_ibac::deps::Packages;
use thrianta_sys::{
    self as sys,
    signals::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, Signals},
};

/// Settings of git beyond this are not read.
const MAX_CONFIG: u64 = 1024 * 1024;

/// What is known about one change.
#[derive(Debug, Clone)]
pub struct Facts {
    pub reviewed: Reviewed,
    /// CMT-06: why it can make the user's machine run something.
    pub sensitive: Option<String>,
    /// CMT-07: new lines that look like they hold a secret, by number, and what it looks
    /// like. Never the value.
    pub secrets: Vec<(usize, &'static str)>,
    pub more_secrets: usize,
    /// It is or was a grant. The one of a sandbox is never in the project, but this can be
    /// where the user copies the next one from.
    pub grant: bool,
    /// IR-10: what it changes about packages.
    pub packages: Packages,
}

impl Facts {
    /// Whether the user has to say yes to it, and not only to the whole.
    #[must_use]
    pub fn needs_answer(&self) -> bool {
        self.reviewed.verdict != Verdict::Allow || !self.secrets.is_empty() || self.grant
    }
}

/// Changes that can be applied, if the user says so.
#[derive(Debug)]
pub struct Review {
    pub id: SandboxId,
    /// Its path.
    pub project: RawBytes,
    pub set: Set,
    /// One for each item of the set.
    pub facts: Vec<Facts>,
    /// About all of it together.
    pub whole: Reviewed,
    /// Nothing is left out that the user could want later.
    all: bool,
    choice: Choice,
    umask: u32,
    now: Vec<Now>,
    /// To be kept for the next commit, if there will be one.
    moved: Option<BTreeSet<PathBuf>>,
    top: OwnedFd,
    kept: Kept,
    ended: Ended,
}

/// Why nothing can be applied.
#[derive(Debug)]
pub enum Refusal {
    /// The agent left something that no commit takes over (CMT-02 to CMT-05).
    Changes(Vec<Problem>),
    /// CMT-08
    Conflicts(Vec<Problem>),
    /// The grant does not allow these.
    Rules(Vec<(PathBuf, Reviewed)>),
}

/// The user's. There is no other way to read it than to set it.
fn umask() -> u32 {
    let mask = sys::umask(0o077);
    sys::umask(mask);
    mask
}

/// Checks everything, and changes nothing. The error inside is for the user to decide about.
pub fn review(id: SandboxId, mut choice: Choice) -> Result<Result<Review, Refusal>, RunError> {
    let file = |e| RunError::File(id.to_string(), e);
    let home = home()?;
    let base = base(&home)?;
    let ended = Ended::of(&base, id).map_err(file)?;
    let kept = Kept::open(&base, id).map_err(file)?;
    // Before anything is said about the changes: only the daemon knows what is allowed.
    let mut client = Client::connect()?;
    let umask = umask();
    let path = Path::new(std::ffi::OsStr::from_bytes(&kept.meta.project.0));
    let top = open_project(&home, &base, path)?;
    choice.skip.extend(kept.commit.skip.iter().cloned());
    let limits = Limits {
        files: kept.commit.max_files,
        bytes: kept.commit.max_bytes,
    };
    let trees = kept.trees();
    let set = match set::collect(trees, &choice, limits, umask).map_err(file)? {
        Ok(set) => set,
        Err(problems) => {
            tell(&mut client, id, Outcome::Refused, None)?;
            return Ok(Err(Refusal::Changes(problems)));
        }
    };
    if let Some(none) = choice.only.iter().find(|o| {
        let below = |i: &Item| i.path.starts_with(o);
        !set.items.iter().any(below)
    }) {
        return Err(RunError::NoChange(escape(none.as_os_str().as_bytes(), 200)));
    }
    let known = kept.moved();
    let moved = match kept.since() {
        Since::Copy => BTreeSet::new(),
        Since::Start(s, ns) => moves::moved(&top, trees, (s, ns), &set, &known).map_err(file)?,
    };
    let now = match project::compare(&top, trees, kept.since(), &moved, &set) {
        Ok(now) => now,
        Err(conflicts) => {
            tell(&mut client, id, Outcome::Conflict, Some(set.hash))?;
            return Ok(Err(Refusal::Conflicts(conflicts)));
        }
    };
    let (mut facts, looked) = facts(&kept, &set, &home, path).map_err(file)?;
    let whole = judge(&mut client, id, &set, &mut facts, &looked).map_err(|e| match e {
        RunError::Refused("not found") => RunError::NoRules(
            id,
            base.join(id.to_string())
                .join("upper")
                .display()
                .to_string(),
        ),
        e => e,
    })?;
    let denied = |r: &Reviewed| r.verdict == Verdict::Deny;
    let mut refused: Vec<_> = (set.items.iter().zip(&facts))
        .filter(|(_, (f, _))| denied(&f.reviewed))
        .map(|(i, (f, _))| (i.path.clone(), f.reviewed.clone()))
        .collect();
    if denied(&whole) {
        refused.push((PathBuf::new(), whole.clone()));
    }
    if !refused.is_empty() {
        tell(&mut client, id, Outcome::Refused, Some(set.hash))?;
        return Ok(Err(Refusal::Rules(refused)));
    }
    Ok(Ok(Review {
        id,
        project: kept.meta.project.clone(),
        facts: facts.into_iter().map(|(f, _)| f).collect(),
        whole,
        all: choice.only.is_empty() && !choice.without_git,
        choice,
        umask,
        set,
        now,
        moved: (moved != known).then_some(moved),
        top,
        kept,
        ended,
    }))
}

/// What the content of each change tells. The answer of the rules comes later.
type Known = (Vec<(Facts, Runs)>, Looked);

fn facts(kept: &Kept, set: &Set, home: &Path, project: &Path) -> io::Result<Known> {
    let trees = kept.trees();
    let extra = &kept.commit.extra_sensitive;
    let by_path: HashMap<&Path, &Item> = set.items.iter().map(|i| (i.path.as_path(), i)).collect();
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let config = config.filter(|c| c.is_absolute());
    let config = config.unwrap_or_else(|| home.join(".config"));
    let host = Host {
        project,
        home,
        config: &config,
    };
    let agents = |path: &Path| {
        let item = by_path.get(path)?;
        let small = matches!(item.to, To::File { size, .. } if size <= MAX_CONFIG);
        let both = content::read(trees, item).ok().filter(|_| small)?;
        both.after
    };
    let hooks = hooks::directories(host, &agents);
    let mut looked = Looked::default();
    let one = |item: &Item| -> io::Result<_> {
        let both = match item.to {
            To::File { .. } => Some(content::read(trees, item)?),
            // It may have been a grant.
            _ if item.before.is_some_and(|b| {
                usize::try_from(b.size).is_ok_and(|n| n > 0 && n <= MAX_GRANT_BYTES)
            }) =>
            {
                Some(content::read(trees, item)?)
            }
            _ if looked::about_packages(item) && !item.was_directory() => {
                Some(content::read(trees, item)?)
            }
            _ => None,
        };
        let packages = looked::packages(item, both.as_ref());
        let grant = both.as_ref().is_some_and(|b| {
            let mut sides = [&b.before, &b.after].into_iter().flatten();
            sides.any(|raw| TaskGrant::parse(raw).is_ok())
        });
        let runs = content::runs(item, both.as_ref(), &hooks);
        let path = item.path.as_os_str().as_bytes();
        let sensitive = sensitive::kind(path, item.is_directory(), extra, runs);
        let (secrets, more_secrets) = both.as_ref().map(content::secrets).unwrap_or_default();
        let facts = Facts {
            // Until the rules say something else.
            reviewed: Reviewed {
                verdict: Verdict::Deny,
                rules: Vec::new(),
                explanation: String::new(),
                noted: Noted::default(),
            },
            sensitive: sensitive.map(str::to_owned),
            secrets,
            more_secrets,
            grant,
            packages,
        };
        looked.add(item, both);
        Ok((facts, runs))
    };
    let facts = set.items.iter().map(one).collect::<io::Result<_>>()?;
    Ok((facts, looked))
}

/// CMT-07: asks the daemon about each change, and about all of them together.
fn judge(
    client: &mut Client,
    id: SandboxId,
    set: &Set,
    facts: &mut [(Facts, Runs)],
    looked: &Looked,
) -> Result<Reviewed, RunError> {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let changed = count(set.items.len());
    let (deleted, diff) = looked.whole(changed)?;
    let whole = SlowPathRequest::Whole {
        changed,
        deleted,
        diff,
    };
    let each = set.items.iter().zip(facts.iter());
    let requests: Result<Vec<_>, _> = each.map(|(i, (f, runs))| request(i, *runs, f)).collect();
    let mut requests = requests?;
    requests.push(whole);
    let mut answers = Vec::with_capacity(requests.len());
    let mut batch = Vec::new();
    let mut size: usize = 0;
    // One byte of a path can take six in JSON.
    let length = |r: &SlowPathRequest| match r {
        SlowPathRequest::Commit { path, packages, .. } => {
            let packages = packages.as_ref().map(|p| p.get().to_string().len());
            // The answer can say it all again.
            let packages = packages.unwrap_or(0).saturating_mul(2);
            path.0.len().saturating_mul(6).saturating_add(packages)
        }
        _ => 0,
    };
    let last = requests.len().saturating_sub(1);
    for (n, request) in requests.into_iter().enumerate() {
        size = size.saturating_add(length(&request)).saturating_add(300);
        batch.push(request);
        // The next one has room for sure: the longest path takes 24 KB, and packages less than
        // that.
        if n < last && batch.len() < MAX_REVIEW && size < MAX_BODY / 2 {
            continue;
        }
        let sent = batch.len();
        size = 0;
        let request = Request::ReviewCommit {
            sandbox_id: id,
            changes: std::mem::take(&mut batch),
        };
        match client.request(&request, None)? {
            Response::Reviewed { changes } if changes.len() == sent => answers.extend(changes),
            _ => return Err(RunError::Unexpected),
        }
    }
    let whole = answers.pop().ok_or(RunError::Unexpected)?;
    if answers.len() != facts.len() {
        return Err(RunError::Unexpected);
    }
    for ((facts, _), answer) in facts.iter_mut().zip(answers) {
        facts.reviewed = answer;
    }
    Ok(whole)
}

fn request(item: &Item, runs: Runs, facts: &Facts) -> Result<SlowPathRequest, RunError> {
    let (kind, size, mode) = match &item.to {
        To::File { mode, size, .. } => (ChangeKind::File, *size, *mode),
        To::Directory { mode } => (ChangeKind::Directory, 0, *mode),
        To::Link { .. } => (ChangeKind::Symlink, 0, 0),
        To::Gone => (ChangeKind::Deleted, 0, 0),
    };
    let path = [PROJECT.as_bytes(), b"/", item.path.as_os_str().as_bytes()].concat();
    let packages = match &facts.packages {
        Packages::None => None,
        known => Some(looked::record(known)?),
    };
    Ok(SlowPathRequest::Commit {
        path: RawBytes(path),
        kind,
        size,
        mode,
        before: item.before.map(|b| b.mode),
        runs,
        packages,
    })
}

fn tell(
    client: &mut Client,
    sandbox_id: SandboxId,
    outcome: Outcome,
    hash: Option<[u8; 32]>,
) -> Result<(), RunError> {
    let request = Request::CommitDone {
        sandbox_id,
        outcome,
        hash,
    };
    match client.request(&request, None)? {
        Response::Done {} => Ok(()),
        _ => Err(RunError::Unexpected),
    }
}

/// The daemon need not keep anything of a sandbox that changed nothing. If it does not hear
/// of that, it only keeps it in vain.
pub fn unchanged(id: SandboxId) {
    let _ = Client::connect().and_then(|mut c| tell(&mut c, id, Outcome::Unchanged, None));
}

impl Review {
    /// What changed in a file, line by line, escaped, and how many lines are missing.
    pub fn lines(&self, item: &Item, max: usize) -> io::Result<(String, usize)> {
        let both = content::read(self.kept.trees(), item)?;
        Ok(show(&both, max))
    }

    /// The user said no.
    pub fn decline(self) -> Result<(), RunError> {
        tell(
            &mut Client::connect()?,
            self.id,
            Outcome::Declined,
            Some(self.set.hash),
        )
    }

    /// The yes is in the log before it has any effect, whatever happens next.
    fn approve(&self, client: &mut Client) -> Result<u32, RunError> {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let approved = count(self.facts.iter().filter(|f| f.needs_answer()).count());
        let yes = Outcome::Approved {
            changed: count(self.set.items.len()),
            approved,
        };
        tell(client, self.id, yes, Some(self.set.hash))?;
        Ok(approved)
    }

    /// The user said yes to exactly this, and somebody else applies it: on a Mac, this
    /// program only sees the project, and cannot change it. [`handed_over`] follows. The
    /// answer is how many of the changes needed a yes.
    pub fn hand_over(&self) -> Result<u32, RunError> {
        self.approve(&mut Client::connect()?)
    }

    /// The user said yes to exactly this. Afterwards nothing is left of the sandbox, unless
    /// only a part of its changes was meant.
    pub fn apply(self) -> Result<Result<Applied, Failed>, RunError> {
        // What is applied has to be written down (CMT-11), so not without the daemon.
        let mut client = Client::connect()?;
        // Not stopped halfway by a Ctrl-C or a closed terminal.
        let _signals =
            Signals::take(&[SIGHUP, SIGINT, SIGQUIT, SIGTERM]).map_err(io::Error::from)?;
        // From here on, the directories of the project do not tell it any more.
        if let Some(moved) = &self.moved {
            let id = self.id;
            let remembered = self.kept.remember_moved(moved);
            remembered.map_err(|e| RunError::File(id.to_string(), e))?;
        }
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let hash = Some(self.set.hash);
        let approved = self.approve(&mut client)?;
        let file = |e| RunError::File(self.id.to_string(), e);
        // An attempt before this one may have left files in the project.
        let earlier = self.kept.begun().map_err(file)?.map(|b| b.old);
        let earlier = earlier.unwrap_or_default();
        let begun = Begun {
            version: 1,
            only: self.choice.only.iter().map(|p| tree_bytes(p)).collect(),
            without_git: self.choice.without_git,
            umask: self.umask,
            hash: self.set.hash,
            approved,
            all: self.all,
            changes: self.set.items.iter().map(Item::hash).collect(),
            old: earlier.iter().copied().chain(notes(&self.now)).collect(),
        };
        self.kept.begin(&begun).map_err(file)?;
        let result = apply::apply(
            self.id,
            &self.top,
            &self.kept.upper,
            &self.set,
            &self.now,
            &earlier,
        );
        let outcome = match &result {
            Ok(applied) => Outcome::Applied {
                changed: count(applied.changed),
                approved,
                all: self.all,
            },
            Err(failed) => Outcome::Failed {
                partly: !failed.left.is_empty(),
            },
        };
        // The daemon does not wait for long, and many files take a while.
        let told = tell(&mut client, self.id, outcome, hash)
            .or_else(|_| tell(&mut Client::connect()?, self.id, outcome, hash));
        if let Err(e) = told {
            eprintln!(
                "thrianta-sandbox: this is done, but the daemon could not write it down: {e}.\n\
                 The next command does that"
            );
        } else if self.all && result.is_ok() {
            self.ended.remove().map_err(file)?;
        } else if !matches!(outcome, Outcome::Failed { partly: true }) {
            self.kept.over().map_err(file)?;
        }
        Ok(result)
    }
}

fn tree_bytes(path: &Path) -> RawBytes {
    RawBytes(path.as_os_str().as_bytes().to_vec())
}

/// A commit that was interrupted, and what became of it now.
#[derive(Debug)]
pub struct Interrupted {
    pub id: SandboxId,
    /// Of the project.
    pub project: RawBytes,
    /// How many changes the user had said yes to, or why they are still not all there.
    pub result: Result<usize, String>,
    /// [`Applied::kept`]
    pub kept: Vec<PathBuf>,
}

/// CMT-09: whoever comes next completes a commit that was killed. The user has said yes to
/// it, so nobody is asked again, and nothing else is applied: only changes whose hash was
/// written down with the yes. `only`: of this project.
pub fn finish_interrupted(only: Option<&Path>) -> Result<Vec<Interrupted>, RunError> {
    let home = home()?;
    let base = base(&home)?;
    let mut all = Vec::new();
    for id in state::all_begun(&base)? {
        let Ok(ended) = Ended::of(&base, id) else {
            // Another command is at it. An agent must not start in the middle of that.
            if let (Some(p), Ok(kept)) = (only, Kept::open(&base, id))
                && p.as_os_str().as_bytes() == kept.meta.project.0
            {
                all.push(Interrupted {
                    id,
                    project: kept.meta.project,
                    result: Err("another command is applying it right now".into()),
                    kept: Vec::new(),
                });
            }
            continue;
        };
        let kept = match Kept::open(&base, id) {
            Ok(kept) => kept,
            Err(e) => {
                all.push(Interrupted {
                    id,
                    project: RawBytes::default(),
                    result: Err(e.to_string()),
                    kept: Vec::new(),
                });
                continue;
            }
        };
        let project = kept.meta.project.clone();
        if only.is_some_and(|p| p.as_os_str().as_bytes() != project.0) {
            continue;
        }
        // It may have been completed between the two looks.
        match kept.begun() {
            Ok(None) => {}
            begun => {
                let mut old = Vec::new();
                let finished = begun.map_err(|e| e.to_string()).and_then(|b| {
                    b.map_or(Ok(0), |b| {
                        finish_one(&home, &base, ended, kept, &b, &mut old)
                    })
                });
                all.push(Interrupted {
                    id,
                    project,
                    result: finished,
                    kept: old,
                });
            }
        }
    }
    Ok(all)
}

fn finish_one(
    home: &Path,
    base: &Path,
    ended: Ended,
    kept: Kept,
    begun: &Begun,
    old: &mut Vec<PathBuf>,
) -> Result<usize, String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let id = kept.meta.sandbox_id;
    let path = |p: &RawBytes| PathBuf::from(std::ffi::OsStr::from_bytes(&p.0));
    let mut client = Client::connect().map_err(|e| text(&e))?;
    let top = open_project(home, base, &path(&kept.meta.project)).map_err(|e| text(&e))?;
    let choice = Choice {
        only: begun.only.iter().map(path).collect(),
        skip: kept.commit.skip.clone(),
        without_git: begun.without_git,
    };
    let limits = Limits {
        files: kept.commit.max_files,
        bytes: kept.commit.max_bytes,
    };
    let list = |all: &[Problem]| {
        let one = |p: &Problem| {
            let path = escape(p.path.as_os_str().as_bytes(), 200);
            format!("{path} {}", p.why)
        };
        let few: Vec<_> = all.iter().take(5).map(one).collect();
        let more = if all.len() > few.len() {
            ", and more"
        } else {
            ""
        };
        format!("{}{more}", few.join(", "))
    };
    let trees = kept.trees();
    let set = set::collect(trees, &choice, limits, begun.umask)
        .map_err(|e| text(&e))?
        .map_err(|p| list(&p))?;
    let known: std::collections::HashSet<_> = begun.changes.iter().collect();
    if let Some(other) = set.items.iter().find(|i| !known.contains(&i.hash())) {
        let path = escape(other.path.as_os_str().as_bytes(), 200);
        return Err(format!("{path} is not what you said yes to any more"));
    }
    let now =
        project::compare(&top, trees, kept.since(), &kept.moved(), &set).map_err(|p| list(&p))?;
    let _signals = Signals::take(&[SIGHUP, SIGINT, SIGQUIT, SIGTERM]).map_err(|e| text(&e))?;
    // This attempt can be killed as well.
    let mut again = begun.clone();
    again.old.extend(notes(&now));
    kept.begin(&again).map_err(|e| text(&e))?;
    let done = apply::apply(id, &top, &kept.upper, &set, &now, &begun.old).map_err(|f| {
        *old = f.kept;
        let path = escape(f.path.as_os_str().as_bytes(), 200);
        format!("{path}: {}", f.why)
    })?;
    *old = done.kept;
    let changed = begun.changes.len();
    let outcome = Outcome::Applied {
        changed: u32::try_from(changed).unwrap_or(u32::MAX),
        approved: begun.approved,
        all: begun.all,
    };
    match tell(&mut client, id, outcome, Some(begun.hash)) {
        // Killed after the daemon had heard of the end, and forgot its rules.
        Ok(()) | Err(RunError::Refused("not found")) => {}
        Err(e) => return Err(text(&e)),
    }
    if begun.all {
        ended.remove()
    } else {
        kept.over()
    }
    .map_err(|e| text(&e))?;
    Ok(changed)
}

fn show(both: &content::Both, max: usize) -> (String, usize) {
    if !both.complete {
        return ("  (too large to show)\n".into(), 0);
    }
    let of = |side: &Option<Vec<u8>>| side.clone().unwrap_or_default();
    text::changes(&of(&both.before), &of(&both.after), max)
}

/// LCH-12: the same, of a file as it is now. Also while the agent works.
pub fn lines(id: SandboxId, path: &Path, max: usize) -> Result<(String, usize), RunError> {
    let file = |e| RunError::File(id.to_string(), e);
    let kept = Kept::open(&base(&home()?)?, id).map_err(file)?;
    let both = content::peek(kept.trees(), path).map_err(file)?;
    Ok(show(&both, max))
}

/// The new content of a file, as it is now. `None`: too large, or there is none.
pub fn content(id: SandboxId, path: &Path) -> Result<Option<Vec<u8>>, RunError> {
    let file = |e| RunError::File(id.to_string(), e);
    let kept = Kept::open(&base(&home()?)?, id).map_err(file)?;
    Ok(content::peek(kept.trees(), path).map_err(file)?.after)
}

/// What became of changes that somebody else applied ([`Review::hand_over`]). If all of them
/// are in the project, nothing is left of the sandbox.
pub fn handed_over(id: SandboxId, outcome: Outcome, hash: set::Hash) -> Result<(), RunError> {
    let file = |e| RunError::File(id.to_string(), e);
    let ended = Ended::of(&base(&home()?)?, id).map_err(file)?;
    tell(&mut Client::connect()?, id, outcome, Some(hash))?;
    if matches!(outcome, Outcome::Applied { all: true, .. }) {
        ended.remove().map_err(file)?;
    }
    Ok(())
}

/// CMT-11: removes what a sandbox left, with all changes.
pub fn discard(id: SandboxId) -> Result<(), RunError> {
    let file = |e| RunError::File(id.to_string(), e);
    let base = base(&home()?)?;
    let ended = Ended::of(&base, id).map_err(file)?;
    let mut client = Client::connect()?;
    // The agent may have left something that cannot be read as a whole. It can still go.
    let hash = || {
        let kept = Kept::open(&base, id).ok()?;
        let choice = Choice {
            skip: kept.commit.skip.clone(),
            ..Choice::default()
        };
        let limits = Limits {
            files: kept.commit.max_files,
            bytes: kept.commit.max_bytes,
        };
        let set = set::collect(kept.trees(), &choice, limits, umask());
        set.ok()?.ok().map(|s| s.hash)
    };
    match tell(&mut client, id, Outcome::Discarded, hash()) {
        // Its rules are gone, or it never had any. Then it has no record that could be
        // missing something.
        Ok(()) | Err(RunError::Refused("not found")) => {}
        Err(e) => return Err(e),
    }
    ended.remove().map_err(file)
}
