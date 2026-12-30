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
    /// The public registry.
    registry: &'static [&'static str],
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
        registry: &["registry.npmjs.org:443", "registry.yarnpkg.com:443"],
    },
    Convention {
        kind: Ecosystem::Rust,
        manifests: &["Cargo.toml"],
        locks: &["Cargo.lock"],
        endings: &[".rs"],
        registry: &["index.crates.io:443", "static.crates.io:443"],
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
        registry: &["pypi.org:443", "files.pythonhosted.org:443"],
    },
    Convention {
        kind: Ecosystem::Go,
        manifests: &["go.mod"],
        locks: &["go.sum", "go.work", "go.work.sum"],
        endings: &[".go"],
        registry: &["proxy.golang.org:443", "sum.golang.org:443"],
    },
    Convention {
        kind: Ecosystem::Java,
        manifests: &["pom.xml", "build.gradle", "build.gradle.kts"],
        locks: &["gradle.lockfile", "settings.gradle", "settings.gradle.kts"],
        endings: &[".java", ".kt", ".kts", ".groovy", ".scala"],
        registry: &["repo.maven.apache.org:443", "plugins.gradle.org:443"],
    },
    Convention {
        kind: Ecosystem::Dotnet,
        manifests: &["*.csproj", "*.fsproj"],
        locks: &["packages.lock.json", "Directory.Packages.props"],
        endings: &[".cs", ".fs", ".razor"],
        registry: &["api.nuget.org:443"],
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
        registry: &[],
    },
];

impl Ecosystem {
    fn convention(self) -> Option<&'static Convention> {
        ALL.iter().find(|c| c.kind == self)
    }

    #[must_use]
    pub fn registry(self) -> &'static [&'static str] {
        self.convention().map_or(&[], |c| c.registry)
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

fn is_manifest(c: &Convention, name: &str) -> bool {
    c.manifests.iter().any(|p| fits(name, p))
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

fn is_test_file(name: &str) -> bool {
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

/// All packages, and the directories of those that a workspace does not list.
///
/// Nothing hidden and nothing in a test directory is a package or code: the first
/// is configuration, the second is data of a test. What CI or git runs is no code
/// of the project either.
pub(super) fn packages(
    tree: &Tree,
    runs: Option<&BTreeSet<Below>>,
) -> (Vec<Package>, BTreeSet<Below>) {
    let is_run = |path: &str| runs.is_some_and(|r| down(path).any(|p| r.contains(p)));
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
        for c in ALL.iter().filter(|c| is_manifest(c, name(path))) {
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
    let outside = workspace::apply(tree, &mut found);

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
            // Of the nearest package around it, or of the project.
            let nearest = above(path).find(|d| listed.contains_key(&(c.kind, (*d).to_owned())));
            let dir = nearest.unwrap_or_default().to_owned();
            // Tests alone make no package.
            if nearest.is_none() && in_test(path).is_some() {
                continue;
            }
            let entry = listed.entry((c.kind, dir.clone()));
            let p = entry.or_insert_with(|| package(c.kind, &dir));
            let Some(rest) = below(path, &dir) else {
                continue;
            };
            if is_manifest(c, name(path)) {
                continue;
            }
            let tested = in_test(&rest).is_some();
            if is_test_file(name(path)) && !tested {
                p.test_files.insert(path.clone());
            }
            match rest.split_once('/') {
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
    (listed.into_values().collect(), outside)
}

/// The directories around it, the nearest first, and the project last.
fn above(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(parent(path), |p| parent(p))
}
