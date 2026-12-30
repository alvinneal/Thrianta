//! Packages that name others as their parts: npm, pnpm and yarn workspaces, Cargo
//! workspaces, and `go.work`.

use super::{Below, Content, Ecosystem, Package, Tree, below, join};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn reads(name: &str) -> bool {
    [
        "package.json",
        "pnpm-workspace.yaml",
        "Cargo.toml",
        "go.work",
    ]
    .contains(&name)
}

/// More patterns than this are no workspace that is understood.
const MAX_PATTERNS: usize = 256;
const MAX_PATTERN: usize = 512;
const MAX_COMPARED: usize = 200_000;

#[derive(Default)]
struct Members {
    patterns: Vec<String>,
    not: Vec<String>,
}

/// Marks the members of each workspace, and takes away what lies in one and is no
/// member. Returns the directories of those.
///
/// If a file cannot be read or understood, nothing below it is known to be a
/// member, so all of it is taken away.
pub(super) fn apply(
    tree: &Tree,
    found: &mut BTreeMap<(Ecosystem, &str), Package>,
) -> Result<BTreeSet<Below>, String> {
    let mut roots = Vec::new();
    for (kind, dir) in found.keys() {
        let declared = match kind {
            Ecosystem::Node => node(tree, dir),
            Ecosystem::Rust => rust(tree, dir),
            Ecosystem::Go => go(tree, dir),
            _ => None,
        };
        roots.extend(declared.map(|members| (*kind, (*dir).to_owned(), members)));
    }
    // `go.work` need not have a module next to it.
    if !found.contains_key(&(Ecosystem::Go, "")) {
        roots.extend(go(tree, "").map(|members| (Ecosystem::Go, String::new(), members)));
    }
    // Workspaces in each other can ask for each package again and again.
    let patterns = roots
        .iter()
        .map(|(_, _, m)| m.patterns.len().saturating_add(m.not.len()));
    let patterns = patterns.fold(0usize, usize::saturating_add);
    if patterns.saturating_mul(found.len()) > MAX_COMPARED {
        return Err("the project has too many workspaces in each other".into());
    }
    let mut outside = BTreeSet::new();
    for (kind, root, members) in roots {
        found.retain(|(k, dir), package| {
            let Some(path) = below(dir, &root).filter(|p| *k == kind && !p.is_empty()) else {
                return true;
            };
            let listed = |patterns: &[String]| patterns.iter().any(|p| matches(p, &path));
            package.member = listed(&members.patterns) && !listed(&members.not);
            if !package.member {
                outside.insert(join(&root, &path));
            }
            package.member
        });
    }
    // One of another ecosystem in the same place still counts.
    outside.retain(|dir| !found.keys().any(|(_, d)| d == dir));
    Ok(outside)
}

fn cleaned<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Members {
    let mut members = Members::default();
    let patterns = patterns.into_iter().take(MAX_PATTERNS);
    // What is left out as too long names no member.
    for p in patterns.filter(|p| p.len() <= MAX_PATTERN) {
        let (list, p) = match p.strip_prefix('!') {
            Some(p) => (&mut members.not, p),
            None => (&mut members.patterns, p),
        };
        let p = p.trim_start_matches("./").trim_end_matches('/');
        list.push(p.to_owned());
    }
    members
}

/// `None`: no workspace.
fn node(tree: &Tree, dir: &str) -> Option<Members> {
    if let Some(pnpm) = tree.files.get(&join(dir, "pnpm-workspace.yaml")) {
        let members = pnpm.text().and_then(pnpm_packages);
        let members = members.map(|m| cleaned(m.iter().map(String::as_str)));
        return Some(members.unwrap_or_default());
    }
    let content = tree.files.get(&join(dir, "package.json"))?;
    let Content::Read(raw) = content else {
        return Some(Members::default());
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Some(Members::default());
    };
    let list = json.get("workspaces")?;
    let list = list.as_array().or_else(|| list.get("packages")?.as_array());
    Some(cleaned(
        list.into_iter().flatten().filter_map(|p| p.as_str()),
    ))
}

/// The list `packages:` of a YAML file, one entry on each line, as pnpm writes it.
/// `None` for everything else.
fn pnpm_packages(text: &str) -> Option<Vec<String>> {
    let lines = text.lines().map(|l| l.split(" #").next().unwrap_or(l));
    let mut lines = lines.filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    lines.find(|l| l.trim_end() == "packages:")?;
    let mut found = Vec::new();
    for line in lines {
        let Some(entry) = line.trim_start().strip_prefix("- ") else {
            // The next key.
            if line.starts_with(char::is_alphabetic) {
                break;
            }
            return None;
        };
        let entry = entry.trim();
        let quoted = |q: char| entry.strip_prefix(q).and_then(|e| e.strip_suffix(q));
        found.push(quoted('"').or(quoted('\'')).unwrap_or(entry).to_owned());
    }
    Some(found)
}

fn rust(tree: &Tree, dir: &str) -> Option<Members> {
    let content = tree.files.get(&join(dir, "Cargo.toml"))?;
    let Some(Ok(toml)) = content.text().map(str::parse::<toml::Table>) else {
        return Some(Members::default());
    };
    let workspace = toml.get("workspace")?;
    let list = |key: &str| {
        let list = workspace.get(key).and_then(toml::Value::as_array);
        cleaned(list.into_iter().flatten().filter_map(toml::Value::as_str)).patterns
    };
    Some(Members {
        patterns: list("members"),
        not: list("exclude"),
    })
}

fn go(tree: &Tree, dir: &str) -> Option<Members> {
    let content = tree.files.get(&join(dir, "go.work"))?;
    let Some(text) = content.text() else {
        return Some(Members::default());
    };
    let mut block = false;
    let mut dirs = Vec::new();
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or(line).trim();
        match line {
            "use (" => block = true,
            ")" => block = false,
            _ if block => dirs.push(line),
            _ => dirs.extend(line.strip_prefix("use ")),
        }
    }
    let dirs = dirs.iter().map(|d| d.trim().trim_matches('"'));
    Some(cleaned(dirs.filter(|d| !d.is_empty())))
}

/// `*` stands for any part of one name, `**` for any number of names. Takes at most
/// as many steps as the lengths of both multiplied, whatever the pattern is.
fn matches(pattern: &str, path: &str) -> bool {
    let names: Vec<&str> = path.split('/').collect();
    // Whether the pattern so far matches the first n names.
    let mut so_far = vec![false; names.len().saturating_add(1)];
    if let Some(first) = so_far.first_mut() {
        *first = true;
    }
    for part in pattern.split('/') {
        let mut next = vec![false; so_far.len()];
        if part == "**" {
            let mut any = false;
            for (n, before) in next.iter_mut().zip(&so_far) {
                any |= before;
                *n = any;
            }
        } else {
            let one_more = next.iter_mut().skip(1).zip(&so_far).zip(&names);
            for ((n, before), name) in one_more {
                *n = *before && matches_name(part, name);
            }
        }
        so_far = next;
    }
    so_far.last().copied().unwrap_or(false)
}

fn matches_name(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut last = None;
    for part in parts {
        if let Some(earlier) = last.replace(part) {
            // The first place is as good as any later one.
            let Some((_, after)) = rest.split_once(earlier) else {
                return false;
            };
            rest = after;
        }
    }
    last.map_or(rest.is_empty(), |end| rest.ends_with(end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibac21_patterns() {
        for (pattern, path) in [
            ("packages/*", "packages/a"),
            ("packages/**", "packages/a/b/c"),
            ("**", "a/b"),
            ("**/lib", "lib"),
            ("**/lib", "a/b/lib"),
            ("crates/x-*", "crates/x-y"),
            ("*a*b*", "xaxxbx"),
            ("*ab", "abab"),
            ("a", "a"),
        ] {
            assert!(matches(pattern, path), "{pattern} {path}");
        }
        for (pattern, path) in [
            ("packages/*", "packages"),
            ("packages/*", "packages/a/b"),
            ("packages/*", "other/a"),
            ("crates/x-*", "crates/y"),
            ("*a*b", "ba"),
            ("ab*b", "ab"),
            ("", "a"),
            ("a", "b"),
        ] {
            assert!(!matches(pattern, path), "{pattern} {path}");
        }
        // Would take forever if every choice were tried.
        assert!(!matches(&("**/".repeat(200) + "x"), &"a/".repeat(2000)));
        assert!(!matches_name(&"*a".repeat(200), &"a".repeat(199)));
    }

    #[test]
    fn ibac21_pnpm_lists() {
        let list = |text| pnpm_packages(text);
        let text = "# x\npackages:\n  - 'packages/*'\n  - \"apps/*\" # y\n  - !**/test\n\ncatalog:\n  a: 1\n";
        let expected = ["packages/*", "apps/*", "!**/test"].map(String::from);
        assert_eq!(list(text).unwrap(), expected);
        assert_eq!(list("packages: [a, b]\n"), None);
        assert_eq!(list("packages:\n  a: b\n"), None);
        assert_eq!(list(""), None);
    }
}
