//! Languages and package managers, by their files and names.

use super::{Below, Kind, Package, Tree, below, down, hidden, join, name, parent, workspace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Node,
    Rust,
    Python,
    Go,
    Java,
    Dotnet,
    /// Code without a package manager that is known here.
    Other,
}

struct Convention {
    kind: Ecosystem,
    /// With at most one `*`.
    manifests: &'static [&'static str],
    locks: &'static [&'static str],
    endings: &'static [&'static str],
    /// Made in the directory of a package when it is installed, built or tested.
    outputs: &'static [&'static str],
    /// Packages that belong to a workspace use its outputs.
    shared_outputs: bool,
    vendor: &'static [&'static str],
    /// Where the first code of a new package goes.
    first: &'static [&'static str],
    /// The public registries. Some only if there is a file with such a start.
    registries: &'static [(&'static str, &'static str)],
}

const ALL: [Convention; 7] = [
    Convention {
        kind: Ecosystem::Node,
        manifests: &["package.json"],
        locks: &[
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "bun.lock",
            "bun.lockb",
        ],
        endings: &[
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte",
            ".astro", ".css", ".scss", ".less", ".html",
        ],
        outputs: &["node_modules"],
        // pnpm makes one in every package.
        shared_outputs: false,
        vendor: &["node_modules"],
        first: &["src"],
        registries: &[
            ("registry.npmjs.org:443", ""),
            ("registry.yarnpkg.com:443", "yarn.lock"),
        ],
    },
    Convention {
        kind: Ecosystem::Rust,
        manifests: &["Cargo.toml"],
        locks: &["Cargo.lock"],
        endings: &[".rs"],
        outputs: &["target"],
        shared_outputs: true,
        vendor: &["vendor"],
        first: &["src"],
        registries: &[("index.crates.io:443", ""), ("static.crates.io:443", "")],
    },
    Convention {
        kind: Ecosystem::Python,
        manifests: &[
            "pyproject.toml",
            "requirements*.txt",
            "setup.py",
            "setup.cfg",
            "Pipfile",
        ],
        locks: &["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"],
        endings: &[".py", ".pyi"],
        outputs: &[".venv"],
        shared_outputs: true,
        vendor: &[],
        first: &["src"],
        registries: &[("pypi.org:443", ""), ("files.pythonhosted.org:443", "")],
    },
    Convention {
        kind: Ecosystem::Go,
        manifests: &["go.mod"],
        locks: &["go.sum", "go.work", "go.work.sum"],
        endings: &[".go"],
        outputs: &[],
        shared_outputs: true,
        vendor: &["vendor"],
        first: &["cmd", "internal"],
        registries: &[("proxy.golang.org:443", ""), ("sum.golang.org:443", "")],
    },
    Convention {
        kind: Ecosystem::Java,
        manifests: &["pom.xml", "build.gradle", "build.gradle.kts"],
        locks: &["gradle.lockfile", "settings.gradle", "settings.gradle.kts"],
        endings: &[".java", ".kt", ".kts", ".groovy", ".scala"],
        outputs: &["target", "build", ".gradle"],
        shared_outputs: false,
        vendor: &[],
        first: &["src"],
        registries: &[
            ("repo.maven.apache.org:443", ""),
            ("plugins.gradle.org:443", "build.gradle"),
        ],
    },
    Convention {
        kind: Ecosystem::Dotnet,
        manifests: &["*.csproj", "*.fsproj"],
        locks: &["packages.lock.json", "Directory.Packages.props"],
        endings: &[".cs", ".fs", ".razor"],
        outputs: &["bin", "obj"],
        shared_outputs: false,
        vendor: &[],
        first: &["src"],
        registries: &[("api.nuget.org:443", "")],
    },
    Convention {
        kind: Ecosystem::Other,
        manifests: &[],
        locks: &[],
        endings: &[
            ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rb", ".php", ".swift", ".ex", ".exs",
            ".erl", ".lua", ".pl", ".r", ".jl", ".hs", ".ml", ".zig", ".nim", ".dart", ".sh",
            ".sql",
        ],
        outputs: &[],
        shared_outputs: true,
        vendor: &[],
        first: &[],
        registries: &[],
    },
];

impl Ecosystem {
    fn convention(self) -> Option<&'static Convention> {
        ALL.iter().find(|c| c.kind == self)
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "Node",
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::Go => "Go",
            Self::Java => "Java",
            Self::Dotnet => ".NET",
            Self::Other => "other code",
        }
    }
}

impl Package {
    /// What installing, building and testing write to.
    pub(crate) fn outputs(&self) -> Vec<Below> {
        match self.ecosystem.convention() {
            Some(c) if !(self.member && c.shared_outputs) && !self.manifests.is_empty() => {
                c.outputs.iter().map(|n| join(&self.dir, n)).collect()
            }
            _ => Vec::new(),
        }
    }

    pub(crate) fn registries(&self) -> impl Iterator<Item = &'static str> {
        let all = self
            .ecosystem
            .convention()
            .map_or(&[][..], |c| c.registries);
        let has = |start: &str| self.manifests.iter().any(|m| name(m).starts_with(start));
        let ours = all
            .iter()
            .filter(move |(_, with)| with.is_empty() || has(with));
        ours.map(|(host, _)| *host)
    }

    pub(crate) fn has_code(&self) -> bool {
        !self.sources.is_empty() || !self.loose.is_empty()
    }

    /// Where its first code goes.
    pub(crate) fn first(&self) -> Vec<Below> {
        let dirs = self.ecosystem.convention().map_or(&[][..], |c| c.first);
        dirs.iter().map(|n| join(&self.dir, n)).collect()
    }

    /// Where copies of dependencies are kept.
    pub(crate) fn vendor(&self) -> Vec<Below> {
        let dirs = self.ecosystem.convention().map_or(&[][..], |c| c.vendor);
        dirs.iter().map(|n| join(&self.dir, n)).collect()
    }
}

fn fits(name: &str, pattern: &str) -> bool {
    match pattern.split_once('*') {
        Some((start, end)) => name
            .strip_prefix(start)
            .is_some_and(|rest| rest.ends_with(end)),
        None => name == pattern,
    }
}

fn manifest_of(c: &Convention, name: &str) -> bool {
    c.manifests.iter().any(|p| fits(name, p))
}

/// Of any ecosystem.
pub(crate) fn is_manifest(name: &str) -> bool {
    ALL.iter().any(|c| manifest_of(c, name))
}

pub(crate) fn is_lock(name: &str) -> bool {
    ALL.iter().any(|c| c.locks.contains(&name))
}

/// Of the languages that `file` could be about.
/// What a file says about the packages of a language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// What is wanted, and a lock file says what that is.
    Wants,
    Locks,
}

/// Not for files that nobody has a lock file for, and not for settings of a workspace.
pub(crate) fn role(name: &str) -> Option<(Ecosystem, Role)> {
    let settings = [
        "pnpm-workspace.yaml",
        "go.work",
        "settings.gradle",
        "settings.gradle.kts",
        "Directory.Packages.props",
    ];
    if settings.contains(&name) || name.starts_with("requirements") || name.starts_with("setup.") {
        return None;
    }
    ALL.iter().find_map(|c| {
        if c.locks.contains(&name) {
            Some((c.kind, Role::Locks))
        } else {
            manifest_of(c, name).then_some((c.kind, Role::Wants))
        }
    })
}

pub(crate) fn is_public_registry(file: &str, host: &str) -> bool {
    let about = |c: &&Convention| manifest_of(c, file) || c.locks.contains(&file);
    let some = ALL.iter().any(|c| about(&c));
    let ours = ALL.iter().filter(|c| !some || about(c));
    ours.flat_map(|c| c.registries).any(|(h, _)| *h == host)
}

pub(crate) fn is_code(name: &str) -> bool {
    ALL.iter()
        .flat_map(|c| c.endings)
        .any(|e| name.ends_with(e))
}

pub(super) fn is_test_dir(name: &str) -> bool {
    const NAMES: [&str; 9] = [
        "tests",
        "test",
        "__tests__",
        "__mocks__",
        "spec",
        "specs",
        "e2e",
        "testdata",
        "integration_tests",
    ];
    NAMES.contains(&name) || name.ends_with(".Tests") || name.ends_with(".Test")
}

pub(super) fn is_test_file(name: &str) -> bool {
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    name == "conftest.py"
        || stem.ends_with(".test")
        || stem.ends_with(".spec")
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || name.starts_with("test_") && name.ends_with(".py")
        || [".java", ".kt", ".cs"].iter().any(|e| name.ends_with(e))
            && (stem.ends_with("Test") || stem.ends_with("Tests"))
}

/// The outermost test directory that `path` is in, or is.
fn in_test(path: &str) -> Option<&str> {
    down(path).find(|p| is_test_dir(name(p)))
}

/// More are no project that anyone could review.
const MAX_PACKAGES: usize = 512;

/// All packages, and the directories of those that a workspace does not list.
///
/// Nothing hidden and nothing in a test directory is a package or code: the first
/// is configuration, the second is data of a test. What CI or git runs is no code
/// of the project either.
pub(super) fn packages(
    tree: &Tree,
    runs: &BTreeSet<&str>,
) -> Result<(Vec<Package>, BTreeSet<Below>), String> {
    let is_run = |path: &str| down(path).any(|p| runs.contains(p));
    let ours = |path: &str| !hidden(path) && !is_run(path);

    let mut found: BTreeMap<(Ecosystem, &str), Package> = BTreeMap::new();
    let package = |ecosystem, dir: &str| Package {
        ecosystem,
        dir: dir.to_owned(),
        manifests: BTreeSet::new(),
        sources: BTreeSet::new(),
        loose: BTreeSet::new(),
        tests: BTreeSet::new(),
        test_files: BTreeSet::new(),
        member: false,
    };
    let files = || {
        let files = tree.entries.iter().filter(|(_, k)| **k == Kind::File);
        files.map(|(p, _)| p).filter(|p| ours(p))
    };
    for path in files().filter(|p| in_test(p).is_none()) {
        let dir = parent(path).unwrap_or_default();
        for c in ALL.iter().filter(|c| manifest_of(c, name(path))) {
            let entry = found.entry((c.kind, dir));
            let entry = entry.or_insert_with(|| package(c.kind, dir));
            entry.manifests.insert(path.clone());
        }
    }
    for path in files().filter(|p| in_test(p).is_none()) {
        let dir = parent(path).unwrap_or_default();
        for c in ALL.iter().filter(|c| c.locks.contains(&name(path))) {
            if let Some(p) = found.get_mut(&(c.kind, dir)) {
                p.manifests.insert(path.clone());
            }
        }
    }
    if found.len() > MAX_PACKAGES {
        return Err(format!("the project has more than {MAX_PACKAGES} packages"));
    }
    let outside = workspace::apply(tree, &mut found)?;

    let mut listed: BTreeMap<(Ecosystem, String), Package> = found
        .into_iter()
        .map(|((kind, dir), p)| ((kind, dir.to_owned()), p))
        .collect();
    for path in files() {
        if down(path).any(|p| outside.contains(p)) {
            continue;
        }
        for c in ALL
            .iter()
            .filter(|c| c.endings.iter().any(|e| path.ends_with(e)))
        {
            // Of the nearest package of its kind around it; or, for a script in a
            // project of another kind, of the nearest one there is; or of the project.
            let mut own = above(path).map(|d| (c.kind, d.to_owned()));
            let own = own.find(|key| listed.contains_key(key));
            let other = || {
                let kinds = |d: &str| ALL.each_ref().map(|c| (c.kind, d.to_owned()));
                let real = |p: &Package| !p.manifests.is_empty();
                let mut all = above(path).flat_map(kinds);
                all.find(|key| listed.get(key).is_some_and(real))
            };
            let nearest = own.or_else(other);
            // Tests alone make no package.
            if nearest.is_none() && in_test(path).is_some() {
                continue;
            }
            let (kind, dir) = nearest.unwrap_or((c.kind, String::new()));
            let entry = listed.entry((kind, dir.clone()));
            let p = entry.or_insert_with(|| package(kind, &dir));
            let Some(rest) = below(path, &dir) else {
                continue;
            };
            if manifest_of(c, name(path)) {
                continue;
            }
            let tested = in_test(&rest).is_some();
            let test = is_test_file(name(path)) && !tested;
            if test {
                p.test_files.insert(path.clone());
            }
            match rest.split_once('/') {
                None if test => {}
                None => {
                    p.loose.insert(path.clone());
                }
                Some((first, _)) if !is_test_dir(first) => {
                    p.sources.insert(join(&dir, first));
                }
                Some(_) => {}
            }
        }
    }
    let dirs = tree.entries.iter().filter(|(_, k)| **k == Kind::Directory);
    for path in dirs.map(|(p, _)| p).filter(|p| ours(p)) {
        if in_test(path) != Some(path) || down(path).any(|p| outside.contains(p)) {
            continue;
        }
        let nearest = above(path).find(|d| listed.keys().any(|(_, dir)| dir == d));
        let dir = nearest.unwrap_or_default();
        for ((_, d), p) in &mut listed {
            if d == dir {
                p.tests.insert(path.clone());
            }
        }
    }
    Ok((listed.into_values().collect(), outside))
}

/// The directories around it, the nearest first, and the project last.
fn above(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(parent(path), |p| parent(p))
}
