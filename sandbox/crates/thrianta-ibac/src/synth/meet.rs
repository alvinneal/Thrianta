//! IBAC-33: what two grants both allow.
//!
//! To put the lists of both together is not enough: an entry of `ask` or `read_only`
//! also gives something, namely a question or reading, where the other grant refuses.
//! So such an entry counts only where the other grant allows as much, and becomes the
//! next stricter one elsewhere. It is never dropped, as it also protects the
//! directories above it.

use super::SynthError;
use std::collections::BTreeSet;
use thrianta_common::grant::{
    Exec, ExecMode, Fs, HoneytokenAction, HostPattern, HostRule, MAX_PREFIXES, SandboxPath,
    TaskGrant,
};

/// Smallest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Form {
    /// The path and nothing in it: `read` and `write` without a slash at the end.
    Exact,
    /// Written without the slash, and with all that is in it.
    Name,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Region {
    /// Without a slash at the end.
    pub path: String,
    pub form: Form,
}

impl Region {
    pub fn new(path: &SandboxPath, without_slash: Form) -> Self {
        let path = path.as_str();
        Self {
            path: path.trim_end_matches('/').to_owned(),
            form: if path.ends_with('/') {
                Form::Dir
            } else {
                without_slash
            },
        }
    }

    /// Whether `other` is below it.
    fn holds(&self, other: &Self) -> bool {
        let rest = other.path.strip_prefix(self.path.as_str());
        self.form != Form::Exact && rest.is_some_and(|r| r.starts_with('/'))
    }

    /// What is in both.
    pub fn meet(&self, other: &Self) -> Option<Self> {
        if self.path == other.path {
            Some(self.min(other).clone())
        } else if self.holds(other) {
            Some(other.clone())
        } else {
            other.holds(self).then(|| self.clone())
        }
    }

    pub fn contains(&self, other: &Self) -> bool {
        self.path == other.path && self.form >= other.form || self.holds(other)
    }

    fn guarded(mut self) -> Self {
        self.form = self.form.max(Form::Name);
        self
    }

    fn written(&self) -> Result<SandboxPath, SynthError> {
        let slash = if self.form == Form::Dir { "/" } else { "" };
        SandboxPath::try_from(format!("{}{slash}", self.path)).map_err(SynthError::Path)
    }
}

/// `[fs]` without the binds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Rights {
    pub read: Vec<Region>,
    pub write: Vec<Region>,
    pub ask: Vec<Region>,
    pub read_only: Vec<Region>,
    pub deny: Vec<Region>,
}

impl Rights {
    pub fn of(fs: &Fs) -> Self {
        let all = |list: &[SandboxPath], form| list.iter().map(|p| Region::new(p, form)).collect();
        Self {
            read: all(&fs.read, Form::Exact),
            write: all(&fs.write, Form::Exact),
            ask: all(&fs.ask, Form::Name),
            read_only: all(&fs.read_only, Form::Name),
            deny: all(&fs.deny, Form::Name),
        }
    }

    fn changeable(&self) -> impl Iterator<Item = &Region> {
        self.write.iter().chain(&self.ask)
    }

    fn readable(&self) -> impl Iterator<Item = &Region> {
        self.changeable().chain(&self.read).chain(&self.read_only)
    }

    pub fn meet(&self, other: &Self) -> Self {
        let mut both = Self {
            read: largest(self.readable().flat_map(|r| pieces(r, other.readable()))),
            write: largest(
                self.write
                    .iter()
                    .flat_map(|r| pieces(r, other.write.iter())),
            ),
            deny: [&self.deny[..], &other.deny].concat(),
            ..Self::default()
        };
        for (one, other) in [(self, other), (other, self)] {
            for entry in &one.ask {
                let found = pieces(entry, other.changeable());
                if found.is_empty() {
                    both.protect(entry.clone(), other);
                }
                for piece in found {
                    if piece.form == Form::Exact {
                        both.protect(piece.guarded(), other);
                    } else {
                        both.ask.push(piece);
                    }
                }
            }
            for entry in &one.read_only {
                both.protect(entry.clone(), other);
            }
        }
        for list in [&mut both.ask, &mut both.read_only, &mut both.deny] {
            list.sort();
            list.dedup();
        }
        both
    }

    /// No changes to `entry`, and no reading of it where `other` allows none.
    fn protect(&mut self, entry: Region, other: &Self) {
        let found = pieces(&entry, other.readable());
        if found.is_empty() {
            self.deny.push(entry);
        }
        for piece in found {
            if piece.form == Form::Exact {
                self.deny.push(piece.guarded());
            } else {
                self.read_only.push(piece);
            }
        }
    }

    pub fn write_to(&self, fs: &mut Fs) -> Result<(), SynthError> {
        let lists = [
            ("fs.read", &self.read, &mut fs.read),
            ("fs.write", &self.write, &mut fs.write),
            ("fs.ask", &self.ask, &mut fs.ask),
            ("fs.read_only", &self.read_only, &mut fs.read_only),
            ("fs.deny", &self.deny, &mut fs.deny),
        ];
        for (field, from, to) in lists {
            if from.len() > MAX_PREFIXES {
                return Err(SynthError::TooMany { field });
            }
            *to = from.iter().map(Region::written).collect::<Result<_, _>>()?;
        }
        Ok(())
    }
}

fn pieces<'a>(of: &Region, others: impl Iterator<Item = &'a Region>) -> Vec<Region> {
    largest(others.filter_map(|o| of.meet(o)))
}

/// Without those that are in another one.
fn largest(all: impl Iterator<Item = Region>) -> Vec<Region> {
    let all: BTreeSet<Region> = all.collect();
    let inside = |r: &Region| all.iter().any(|o| o != r && o.contains(r));
    all.iter().filter(|r| !inside(r)).cloned().collect()
}

/// The hosts that both rules allow.
pub(super) fn host(a: &HostRule, b: &HostRule) -> Option<HostRule> {
    let within = |inner: &HostRule, outer: &HostRule| match (&inner.host, &outer.host) {
        (HostPattern::Suffix(i), HostPattern::Suffix(o)) => {
            let rest = i.strip_suffix(o.as_str());
            inner.port == outer.port && rest.is_some_and(|r| r.is_empty() || r.ends_with('.'))
        }
        _ => outer.covers(inner),
    };
    if within(a, b) {
        Some(a.clone())
    } else {
        within(b, a).then(|| b.clone())
    }
}

pub(super) fn hosts(a: &[HostRule], b: &[HostRule]) -> Vec<HostRule> {
    let mut both: Vec<HostRule> = Vec::new();
    for rule in a.iter().flat_map(|a| b.iter().filter_map(|b| host(a, b))) {
        if !both.contains(&rule) {
            both.push(rule);
        }
    }
    both
}

fn in_both<T: Clone + PartialEq>(a: &[T], b: &[T]) -> Vec<T> {
    a.iter().filter(|x| b.contains(x)).cloned().collect()
}

fn exec(a: &Exec, b: &Exec) -> Exec {
    let (allow, allow_workspace) = match (a.mode, b.mode) {
        (ExecMode::Observe, _) => (b.allow.clone(), b.allow_workspace),
        (_, ExecMode::Observe) => (a.allow.clone(), a.allow_workspace),
        _ => (
            in_both(&a.allow, &b.allow),
            a.allow_workspace && b.allow_workspace,
        ),
    };
    // Where any program may, all of them may.
    let makes_code = |e: &Exec, p| !e.strict() || e.jit.contains(p);
    let jit = allow
        .iter()
        .filter(|p| makes_code(a, p) && makes_code(b, p));
    Exec {
        mode: if (a.mode, b.mode) == (ExecMode::Observe, ExecMode::Observe) {
            ExecMode::Observe
        } else {
            ExecMode::Allowlist
        },
        jit: jit.cloned().collect(),
        allow,
        allow_workspace,
    }
}

/// `task` is that of `a`.
pub(super) fn grants(a: &TaskGrant, b: &TaskGrant) -> Result<TaskGrant, SynthError> {
    let mut both = a.clone();
    Rights::of(&a.fs)
        .meet(&Rights::of(&b.fs))
        .write_to(&mut both.fs)?;
    both.fs.extra_ro_binds = in_both(&a.fs.extra_ro_binds, &b.fs.extra_ro_binds);
    both.exec = exec(&a.exec, &b.exec);
    both.net.allow_hosts = hosts(&a.net.allow_hosts, &b.net.allow_hosts);
    both.net.allow_private = hosts(&a.net.allow_private, &b.net.allow_private);
    both.env.pass = in_both(&a.env.pass, &b.env.pass);

    let (l, m) = (&mut both.limits, &b.limits);
    l.memory_mb = l.memory_mb.min(m.memory_mb);
    l.pids = l.pids.min(m.pids);
    l.cpu_pct = l.cpu_pct.min(m.cpu_pct);
    l.wall_clock_min = l.wall_clock_min.min(m.wall_clock_min);
    l.tmp_mb = l.tmp_mb.min(m.tmp_mb);
    l.upper_mb = l.upper_mb.min(m.upper_mb);

    let (c, d) = (&mut both.commit, &b.commit);
    c.max_files = c.max_files.min(d.max_files);
    c.max_bytes = c.max_bytes.min(d.max_bytes);
    for entry in &d.extra_sensitive {
        if !c.extra_sensitive.contains(entry) {
            c.extra_sensitive.push(entry.clone());
        }
    }

    both.options.nested_userns &= b.options.nested_userns;
    if b.options.honeytoken_action == HoneytokenAction::Freeze {
        both.options.honeytoken_action = HoneytokenAction::Freeze;
    }
    drop_changeable_programs(&mut both);
    Ok(both)
}

/// A grant that lists programs which the agent can change is refused. One of the two
/// can have listed it, and the other can have made the list strict.
pub(super) fn drop_changeable_programs(grant: &mut TaskGrant) {
    if !grant.exec.strict() {
        return;
    }
    let fs = &grant.fs;
    let changes = |p: &SandboxPath| {
        let p = p.as_str();
        (fs.write.iter().any(|r| r.covers(p)) || fs.ask.iter().any(|r| r.guards(p)))
            && !fs.read_only.iter().chain(&fs.deny).any(|r| r.guards(p))
    };
    grant.exec.allow.retain(|p| !changes(p));
    grant.exec.jit.retain(|p| !changes(p));
}
