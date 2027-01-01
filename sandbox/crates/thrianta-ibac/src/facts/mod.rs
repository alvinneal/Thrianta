//! What is known about a project without a model (IBAC-20 to IBAC-22).
//!
//! `scan` reads, within limits, and follows no symlink. [`detect`] is a pure function
//! of what was read. The project is untrusted: what it says can make a grant
//! narrower, choose among what the template of a class allows, or be shown to the
//! user. It never adds a host.

mod ecosystem;
mod registry;
#[cfg(feature = "host")]
mod scan;
mod workspace;

pub use ecosystem::Ecosystem;
pub(crate) use ecosystem::{Role, is_code, is_lock, is_manifest, is_public_registry, role};
#[cfg(feature = "host")]
pub use scan::{Limits, scan};

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};
use thrianta_common::grant::HostRule;

/// Paths in this module are below the project, with `/` between names and none at
/// either end. The project itself is the empty path.
pub type Below = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    Directory,
    /// Never followed.
    Symlink,
    Other,
}

/// What was read of a file. `Debug` does not show it: a `.npmrc` or `.env` can hold
/// secrets (SEC-12).
#[derive(Clone, PartialEq, Eq)]
pub enum Content {
    Read(Vec<u8>),
    /// More than the limit, or it cannot be read.
    Unknown,
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(bytes) => write!(f, "{} bytes", bytes.len()),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

impl Content {
    fn text(&self) -> Option<&str> {
        match self {
            Self::Read(bytes) => std::str::from_utf8(bytes).ok(),
            Self::Unknown => None,
        }
    }
}

/// The project as it was read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    pub entries: BTreeMap<Below, Kind>,
    /// Those that [`reads`] names.
    pub files: BTreeMap<Below, Content>,
    /// The paths that the intent names. `None`: there is no such thing.
    pub named: BTreeMap<Below, Option<Kind>>,
    /// A limit was reached, so something can be missing anywhere.
    pub cut: bool,
    /// Directories that could not be read.
    pub unread: BTreeSet<Below>,
}

/// IBAC-20: "unknown", never guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fact<T> {
    Known(T),
    /// Why.
    Unknown(String),
}

impl<T> Fact<T> {
    #[must_use]
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(t) => Some(t),
            Self::Unknown(_) => None,
        }
    }

    /// Why it is unknown.
    #[must_use]
    pub fn why(&self) -> Option<&str> {
        match self {
            Self::Known(_) => None,
            Self::Unknown(why) => Some(why),
        }
    }
}

/// A directory with a manifest, or the project itself for code without one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub dir: Below,
    /// Manifests and lock files.
    pub manifests: BTreeSet<Below>,
    /// Directories with code.
    pub sources: BTreeSet<Below>,
    /// Code that lies in `dir` itself.
    pub loose: BTreeSet<Below>,
    /// Directories, by their name.
    pub tests: BTreeSet<Below>,
    /// Files that are tests by their name, and in none of `tests`.
    pub test_files: BTreeSet<Below>,
    /// Another package of the same ecosystem lists it as a part of itself.
    pub member: bool,
}

/// IBAC-22: a host that a file of the project names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedHost {
    /// `None` if there is an address that is not understood. It is not shown, as it
    /// can hold a password.
    pub host: Option<String>,
    pub file: Below,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// There is a repository here, and not in another place that `.git` names.
    pub git: bool,
    /// Nothing but perhaps a repository.
    pub empty: bool,
    /// How many files there are, without what tools download or build.
    pub files: Fact<u64>,
    pub packages: Fact<Vec<Package>>,
    /// Packages that a workspace around them does not list, such as examples.
    pub outside: BTreeSet<Below>,
    /// Directories that hold packages and nothing else, such as `packages`.
    pub containers: BTreeSet<Below>,
    pub docs: Fact<Docs>,
    pub ci: Fact<BTreeSet<Below>>,
    /// Files and directories that git runs something from.
    pub hooks: Fact<BTreeSet<Below>>,
    /// Each `package.json` that sets up git hooks, or cannot be read.
    pub hook_sections: BTreeSet<Below>,
    pub hosts: Fact<BTreeSet<NamedHost>>,
    /// Files for agents, which the next one obeys.
    pub instructions: BTreeSet<Below>,
    pub named: BTreeMap<Below, Option<Kind>>,
    pub unread: BTreeSet<Below>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Docs {
    pub dirs: BTreeSet<Below>,
    pub files: BTreeSet<Below>,
}

/// Directories that are not looked into: what tools download or build, often a
/// great many files.
const NOT_WALKED: [&str; 15] = [
    ".git",
    "node_modules",
    "bower_components",
    "target",
    "vendor",
    "third_party",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".next",
    ".gradle",
    ".terraform",
];

/// Whether the directories of this name are looked into.
#[must_use]
pub fn walks(name: &str) -> bool {
    !NOT_WALKED.contains(&name)
}

/// Which files of a project have to be in [`Tree::files`].
#[must_use]
pub fn reads(path: &str) -> bool {
    let name = name(path);
    path == ".git/config" || workspace::reads(name) || registry::reads(path, name)
}

pub(crate) fn names_registries(path: &str) -> bool {
    registry::is_about(path, name(path))
}

pub(crate) fn reads_registries(path: &str) -> bool {
    registry::reads(path, name(path))
}

pub(crate) use registry::{host as host_of, hosts_in};

/// Of a path below the project.
pub(crate) fn is_test(path: &str) -> bool {
    down(path).any(|p| ecosystem::is_test_dir(name(p))) || ecosystem::is_test_file(name(path))
}

pub(crate) fn is_doc(path: &str) -> bool {
    down(path).any(|p| DOC_DIRS.contains(&name(p))) || is_doc_file(path)
}

fn is_doc_file(path: &str) -> bool {
    DOC_ENDINGS.iter().any(|e| path.ends_with(e)) || DOC_NAMES.contains(&name(path))
}

pub(crate) fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub(crate) fn parent(path: &str) -> Option<&str> {
    if path.is_empty() {
        return None;
    }
    Some(path.rsplit_once('/').map_or("", |(dir, _)| dir))
}

/// `dir` itself and what is in it.
pub(crate) fn within(path: &str, dir: &str) -> bool {
    let rest = path.strip_prefix(dir);
    dir.is_empty() || rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn below(path: &str, dir: &str) -> Option<Below> {
    if dir.is_empty() {
        return Some(path.to_owned());
    }
    let rest = path.strip_prefix(dir)?.strip_prefix('/')?;
    Some(rest.to_owned())
}

pub(crate) fn join(dir: &str, name: &str) -> Below {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

/// From the first name down: "a", "a/b", "a/b/c".
fn down(path: &str) -> impl Iterator<Item = &str> {
    let ends = path.match_indices('/').map(|(at, _)| at);
    ends.chain([path.len()]).filter_map(|end| path.get(..end))
}

fn hidden(path: &str) -> bool {
    path.split('/').any(|n| n.starts_with('.'))
}

/// What CI systems read.
pub(crate) const CI: [&str; 12] = [
    ".github/workflows",
    ".github/actions",
    ".gitlab-ci.yml",
    ".circleci",
    ".buildkite",
    ".travis.yml",
    ".drone.yml",
    ".woodpecker.yml",
    "Jenkinsfile",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    "appveyor.yml",
];
pub(crate) const HOOKS: [&str; 16] = [
    ".git/hooks",
    ".husky",
    ".huskyrc",
    ".pre-commit-config.yaml",
    "lefthook.yml",
    "lefthook.yaml",
    "lefthook.toml",
    "lefthook.json",
    ".lefthook.yml",
    ".lefthook.yaml",
    ".config/lefthook.yml",
    ".simple-git-hooks.json",
    ".simple-git-hooks.js",
    ".simple-git-hooks.cjs",
    ".overcommit.yml",
    ".envrc",
];
/// Settings from which an agent on the user's machine runs commands: hooks, and servers for
/// its tools. As good as a git hook. `before` is the directory.
pub(crate) fn agent_runs(before: &str, name: &str) -> bool {
    matches!(
        (before, name),
        (
            _,
            ".mcp.json" | ".codex" | ".opencode" | "opencode.json" | "opencode.jsonc"
        ) | (".cursor" | ".vscode", "mcp.json")
            | (".cursor", "hooks.json")
            | (".claude" | ".github", "hooks")
            | (".gemini", "settings.json")
    ) || matches!(before, ".claude" | "copilot")
        && name.starts_with("settings")
        && name.ends_with(".json")
}

pub(crate) const INSTRUCTIONS: [&str; 9] = [
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
    ".claude",
    ".cursor",
];
const DOC_DIRS: [&str; 3] = ["docs", "doc", "documentation"];
const DOC_ENDINGS: [&str; 4] = [".md", ".rst", ".mdx", ".adoc"];
/// Exactly these. A program could have a name that is only similar.
const DOC_NAMES: [&str; 5] = [
    "README",
    "README.txt",
    "CHANGELOG",
    "CHANGES",
    "CONTRIBUTING",
];

/// IBAC-21
#[must_use]
pub fn detect(tree: &Tree) -> Facts {
    let unknown = || "the project has more files than are looked at".to_owned();
    let whole = !tree.cut;
    let ci = if whole {
        Fact::Known(ending(tree, &CI))
    } else {
        Fact::Unknown(unknown())
    };
    let hooks = if whole {
        hooks(tree)
    } else {
        Fact::Unknown(unknown())
    };
    let runs = ci.known().into_iter().chain(hooks.known()).flatten();
    let runs: BTreeSet<&str> = runs.map(String::as_str).collect();
    let (packages, outside) = match ecosystem::packages(tree, &runs) {
        Ok((packages, outside)) if whole => (Fact::Known(packages), outside),
        Ok(_) => (Fact::Unknown(unknown()), BTreeSet::new()),
        Err(why) => (Fact::Unknown(why), BTreeSet::new()),
    };
    let containers = containers(tree, packages.known());
    let named_hosts = registry::hosts(tree);
    Facts {
        git: tree.entries.get(".git") == Some(&Kind::Directory),
        empty: whole && tree.unread.is_empty() && tree.entries.keys().all(|p| within(p, ".git")),
        files: if whole && tree.unread.is_empty() {
            let files = tree.entries.values().filter(|k| **k != Kind::Directory);
            Fact::Known(u64::try_from(files.count()).unwrap_or(u64::MAX))
        } else {
            Fact::Unknown(unknown())
        },
        packages,
        outside,
        containers,
        docs: if whole {
            Fact::Known(docs(tree))
        } else {
            Fact::Unknown(unknown())
        },
        ci,
        hooks,
        hook_sections: hook_sections(tree),
        hosts: match (whole, named_hosts) {
            (true, Ok(hosts)) => Fact::Known(hosts),
            (true, Err(why)) => Fact::Unknown(why),
            (false, _) => Fact::Unknown(unknown()),
        },
        instructions: ending(tree, &INSTRUCTIONS),
        named: tree.named.clone(),
        unread: tree.unread.clone(),
    }
}

/// In every directory.
fn ending(tree: &Tree, list: &[&str]) -> BTreeSet<Below> {
    let is = |path: &str, entry: &str| {
        let start = path.strip_suffix(entry);
        start.is_some_and(|start| start.is_empty() || start.ends_with('/'))
    };
    let found = tree.entries.keys();
    found
        .filter(|p| list.iter().any(|entry| is(p, entry)))
        .cloned()
        .collect()
}

fn hooks(tree: &Tree) -> Fact<BTreeSet<Below>> {
    let mut found = ending(tree, &HOOKS);
    let agents = tree.entries.keys().filter(|path| {
        let before = parent(path).map(name).unwrap_or_default();
        agent_runs(before, name(path))
    });
    found.extend(agents.cloned());
    match tree.files.get(".git/config").map(Content::text) {
        None => {}
        Some(Some(config)) => found.extend(hooks_path(config)),
        Some(None) => return Fact::Unknown(".git/config cannot be read".into()),
    }
    Fact::Known(found)
}

/// CMT-06, and yorkie, which Vue projects have.
const HOOK_KEYS: [&str; 5] = [
    "husky",
    "simple-git-hooks",
    "pre-commit",
    "pre-push",
    "gitHooks",
];

fn hook_sections(tree: &Tree) -> BTreeSet<Below> {
    let sets_up = |content: &Content| {
        let Content::Read(raw) = content else {
            return true;
        };
        serde_json::from_slice::<serde_json::Value>(raw)
            .map_or(true, |json| HOOK_KEYS.iter().any(|k| json.get(k).is_some()))
    };
    let all = tree.files.iter().filter(|(p, _)| name(p) == "package.json");
    all.filter(|(_, c)| sets_up(c))
        .map(|(p, _)| p.clone())
        .collect()
}

/// `core.hooksPath`, if it lies in the project. Git takes it from the top of the
/// working directory.
fn hooks_path(config: &str) -> Vec<Below> {
    let mut core = false;
    let mut found = Vec::new();
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            core = line
                .trim_start_matches('[')
                .split(']')
                .next()
                .is_some_and(|section| section.trim().eq_ignore_ascii_case("core"));
        } else if let Some((key, value)) = line.split_once('=')
            && core
            && key.trim().eq_ignore_ascii_case("hookspath")
        {
            let value = value.trim().trim_matches('"');
            let value = value.trim_start_matches("./").trim_end_matches('/');
            let normal = |n: &str| !matches!(n, "" | "." | "..");
            if value.split('/').all(normal) {
                found.push(value.to_owned());
            }
        }
    }
    found
}

fn docs(tree: &Tree) -> Docs {
    let mut docs = Docs::default();
    for (path, kind) in &tree.entries {
        if hidden(path) || down(path).any(|p| ecosystem::is_test_dir(name(p))) {
            continue;
        }
        let inside = down(path).find(|p| DOC_DIRS.contains(&name(p)));
        match (kind, inside) {
            (Kind::Directory, Some(dir)) if dir == path => {
                docs.dirs.insert(path.clone());
            }
            (Kind::File, None) if is_doc_file(path) => {
                docs.files.insert(path.clone());
            }
            _ => {}
        }
    }
    docs
}

/// Where every directory is a package, so that one entry of a grant can stand for
/// all of them.
fn containers(tree: &Tree, packages: Option<&Vec<Package>>) -> BTreeSet<Below> {
    let dirs = packages.into_iter().flatten();
    let dirs: BTreeSet<&str> = dirs.map(|p| p.dir.as_str()).collect();
    let mut count: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (path, _) in tree.entries.iter().filter(|(_, k)| **k == Kind::Directory) {
        if let Some(parent) = parent(path).filter(|p| !p.is_empty() && !hidden(p)) {
            let (all, held) = count.entry(parent).or_default();
            *all = all.saturating_add(1);
            *held = held.saturating_add(usize::from(dirs.contains(path.as_str())));
        }
    }
    let only = count
        .into_iter()
        .filter(|(_, (all, held))| all == held && *all > 1);
    only.map(|(dir, _)| dir.to_owned()).collect()
}

/// A host as a rule of a grant.
pub(crate) fn as_rule(host: &str) -> Option<HostRule> {
    HostRule::try_from(host.to_owned()).ok()
}
