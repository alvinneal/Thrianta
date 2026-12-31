//! What a change of a file does to the packages of a project (IBAC-51, pack `deps`).
//!
//! A pure function of the file before and after. Whoever applies the changes reads
//! both, and the result is part of the request. Names and versions are the agent's:
//! escape them before display (SEC-14). Of an address only the host is kept.

use crate::facts;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Of one file. A larger one is `Unknown`.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// More are counted.
const MAX_LISTED: usize = 32;
/// Of all names and versions together. A record has to fit in a line of the audit log.
const MAX_LIST_BYTES: usize = 4 * 1024;
const MAX_VERSIONS: usize = 4;
const MAX_NAME: usize = 100;
const MAX_VERSION: usize = 60;
const MAX_HOSTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Packages {
    /// The file is not about packages.
    #[default]
    None,
    Known(Changed),
    /// Why. The file is about packages, and what changed is not known.
    Unknown(String),
}

/// Empty if the change is about something else, such as the version of the project.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changed {
    pub packages: Vec<Package>,
    /// Packages that are not listed.
    pub more: u32,
    /// Where packages come from now and did not before, without the public registries
    /// of the language.
    pub sources: BTreeSet<String>,
    /// Hosts that are no longer named. What was only there may now come from elsewhere.
    pub dropped: BTreeSet<String>,
    /// An address was added that is not understood, or more than can be listed.
    pub unclear: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    /// Empty if it is new.
    pub from: Vec<String>,
    /// Empty if it is gone.
    pub to: Vec<String>,
}

impl Packages {
    /// Each change in words, for people and for a judge. Not escaped.
    #[must_use]
    pub fn words(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::Unknown(why) => vec![format!("packages: not known, as {why}")],
            Self::Known(changed) => {
                let mut all: Vec<_> = changed.packages.iter().map(Package::to_string).collect();
                if changed.more > 0 {
                    all.push(format!("and {} more packages", changed.more));
                }
                let new = changed.sources.iter().map(|h| format!("packages from {h}"));
                let old = changed.dropped.iter();
                all.extend(new.chain(old.map(|h| format!("no longer packages from {h}"))));
                if changed.unclear {
                    all.push("an address that is not understood".into());
                }
                all
            }
        }
    }
}

/// Not escaped.
impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (from, to) = (self.from.join(" and "), self.to.join(" and "));
        let name = &self.name;
        match (from.is_empty(), to.is_empty()) {
            (true, _) => write!(f, "new {name} {to}"),
            (_, true) => write!(f, "without {name}"),
            _ => write!(f, "{name} {to} instead of {from}"),
        }
    }
}

impl Changed {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Whether the content of a file matters here. A path below the project.
#[must_use]
pub fn reads(path: &str) -> bool {
    let name = facts::name(path);
    !path.split('/').any(|n| !facts::walks(n))
        && (facts::is_manifest(name) || facts::is_lock(name) || facts::reads_registries(path))
}

/// `None`: there is no such file. A path below the project.
#[must_use]
pub fn compare(path: &str, before: Option<&[u8]>, after: Option<&[u8]>) -> Packages {
    if !reads(path) {
        return Packages::None;
    }
    let too_large = |raw: Option<&[u8]>| raw.is_some_and(|r| r.len() > MAX_BYTES);
    if too_large(before) || too_large(after) {
        return Packages::Unknown("the file is too large".into());
    }
    if before == after {
        return Packages::Known(Changed::default());
    }
    match (list(path, before), list(path, after)) {
        // What cannot be read before could have had anything.
        (Ok(old), Ok(new)) => Packages::Known(difference(path, &old, &new)),
        (Err(why), _) | (_, Err(why)) => Packages::Unknown(why.into()),
    }
}

#[derive(Default)]
struct Listed {
    versions: BTreeMap<String, BTreeSet<String>>,
    /// `None`: an address that is not understood.
    hosts: BTreeSet<Option<String>>,
}

impl Listed {
    fn add(&mut self, name: &str, version: &str) {
        let versions = self.versions.entry(cut(name, MAX_NAME)).or_default();
        versions.insert(cut(version, MAX_VERSION));
    }

    fn from(&mut self, address: &str) {
        self.hosts.insert(facts::host_of(address));
    }
}

/// No package has a name with control characters, and each would take six bytes in a
/// record.
fn cut(text: &str, max: usize) -> String {
    let shown = |c: char| if c.is_control() { '\u{fffd}' } else { c };
    let mut chars = text.chars().map(shown);
    let mut out: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

fn difference(path: &str, old: &Listed, new: &Listed) -> Changed {
    let none = BTreeSet::new();
    let names: BTreeSet<_> = old.versions.keys().chain(new.versions.keys()).collect();
    let mut packages = Vec::new();
    let mut more: u32 = 0;
    let mut bytes: usize = 0;
    for name in names {
        let [from, to] = [old, new].map(|l| l.versions.get(name).unwrap_or(&none));
        if from == to {
            continue;
        }
        if packages.len() >= MAX_LISTED || bytes >= MAX_LIST_BYTES {
            more = more.saturating_add(1);
            continue;
        }
        // Of a name with many versions, those that differ.
        let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
            a.difference(b).take(MAX_VERSIONS).cloned().collect()
        };
        let package = Package {
            name: name.clone(),
            from: only(from, to),
            to: only(to, from),
        };
        let versions = package.from.iter().chain(&package.to);
        let sizes = versions.chain([&package.name]).map(String::len);
        bytes = sizes.fold(bytes, usize::saturating_add);
        packages.push(package);
    }
    let public = |h: &&String| facts::is_public_registry(facts::name(path), h);
    let only = |a: &Listed, b: &Listed| {
        let hosts = a.hosts.difference(&b.hosts).flatten();
        hosts.cloned().collect::<BTreeSet<_>>()
    };
    let sources: BTreeSet<_> = only(new, old).into_iter().filter(|h| !public(&h)).collect();
    let dropped: BTreeSet<_> = only(old, new).into_iter().filter(|h| !public(&h)).collect();
    let unclear = new.hosts.contains(&None) && !old.hosts.contains(&None);
    Changed {
        packages,
        more,
        unclear: unclear || sources.len() > MAX_HOSTS || dropped.len() > MAX_HOSTS,
        sources: sources.into_iter().take(MAX_HOSTS).collect(),
        dropped: dropped.into_iter().take(MAX_HOSTS).collect(),
    }
}

type Why = &'static str;
const NOT_READ: Why = "files of this kind are not read";
const NOT_UNDERSTOOD: Why = "the file is not understood";

fn list(path: &str, raw: Option<&[u8]>) -> Result<Listed, Why> {
    let mut all = Listed::default();
    let Some(raw) = raw else {
        return Ok(all);
    };
    let text = std::str::from_utf8(raw).map_err(|_| NOT_UNDERSTOOD)?;
    for host in facts::hosts_in(path, text) {
        all.hosts.insert(host);
    }
    let name = facts::name(path);
    match name {
        "package.json" => package_json(&json(text)?, &mut all),
        "package-lock.json" | "npm-shrinkwrap.json" => package_lock(&json(text)?, &mut all),
        "Cargo.toml" => cargo(&toml(text)?, &mut all),
        "pyproject.toml" => pyproject(&toml(text)?, &mut all),
        "Cargo.lock" | "poetry.lock" | "uv.lock" | "pdm.lock" => toml_lock(&toml(text)?, &mut all),
        "go.mod" => go_mod(text, &mut all),
        "go.sum" => go_sum(text, &mut all),
        _ if name.starts_with("requirements") => requirements(text, &mut all),
        // Only their hosts matter.
        _ if !facts::is_manifest(name) && !facts::is_lock(name) => {}
        _ => return Err(NOT_READ),
    }
    Ok(all)
}

fn json(text: &str) -> Result<Json, Why> {
    serde_json::from_str(text).map_err(|_| NOT_UNDERSTOOD)
}

fn toml(text: &str) -> Result<toml::Table, Why> {
    text.parse().map_err(|_| NOT_UNDERSTOOD)
}

/// A version, or whatever stands in its place.
fn plain(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn package_json(json: &Json, all: &mut Listed) {
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
        "overrides",
        "resolutions",
    ] {
        for (name, version) in json
            .get(section)
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
        {
            all.add(name, &plain(version));
        }
    }
    if let Some(more) = json.get("pnpm").and_then(|p| p.get("overrides")) {
        for (name, version) in more.as_object().into_iter().flatten() {
            all.add(name, &plain(version));
        }
    }
}

fn package_lock(json: &Json, all: &mut Listed) {
    let version = |p: &Json| p.get("version").map(plain).unwrap_or_default();
    // Version 1 has a tree. As deep as `serde_json` reads at most.
    let mut trees: Vec<&Json> = json.get("dependencies").into_iter().collect();
    let new = json.get("packages").and_then(Json::as_object);
    for (path, package) in new.into_iter().flatten() {
        // "" is the project itself, and one without this directory a part of it.
        if let Some((_, name)) = path.rsplit_once("node_modules/") {
            all.add(name, &version(package));
            resolved(package, all);
        }
    }
    if new.is_some() {
        return;
    }
    while let Some(tree) = trees.pop() {
        for (name, package) in tree.as_object().into_iter().flatten() {
            all.add(name, &version(package));
            resolved(package, all);
            trees.extend(package.get("dependencies"));
        }
    }
}

fn resolved(package: &Json, all: &mut Listed) {
    // A link to a part of the project has a path here.
    let address = package.get("resolved").and_then(Json::as_str);
    if let Some(address) = address.filter(|a| a.contains("://")) {
        all.from(address);
    }
}

fn wanted(spec: &toml::Value) -> String {
    match spec {
        toml::Value::String(s) => s.clone(),
        toml::Value::Table(t) => {
            let keys = [
                "version", "git", "url", "path", "registry", "index", "rev", "tag", "branch",
            ];
            let known = keys.iter().filter_map(|k| Some((k, t.get(*k)?)));
            let known = known.map(|(k, v)| match (*k, v.as_str()) {
                ("version", Some(v)) => v.to_owned(),
                (k, Some(v)) => format!("{k} {v}"),
                (k, None) => format!("{k} ?"),
            });
            let known: Vec<_> = known.collect();
            // From somewhere else, for example the workspace.
            if known.is_empty() {
                "*".into()
            } else {
                known.join(", ")
            }
        }
        // Poetry has one entry for each platform.
        toml::Value::Array(all) => {
            let all: Vec<_> = all.iter().filter(|v| !v.is_array()).map(wanted).collect();
            all.join("; ")
        }
        _ => "?".into(),
    }
}

fn table<'a>(
    of: &'a toml::Table,
    name: &str,
) -> impl Iterator<Item = (&'a String, &'a toml::Value)> {
    of.get(name)
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
}

fn cargo(file: &toml::Table, all: &mut Listed) {
    fn section(of: &toml::Table, all: &mut Listed) {
        for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
            for (name, spec) in table(of, name) {
                // `a = { package = "b" }` is b.
                let real = spec.get("package").and_then(toml::Value::as_str);
                all.add(real.unwrap_or(name), &wanted(spec));
            }
        }
    }
    section(file, all);
    for (_, target) in table(file, "target") {
        if let Some(target) = target.as_table() {
            section(target, all);
        }
    }
    if let Some(workspace) = file.get("workspace").and_then(toml::Value::as_table) {
        section(workspace, all);
    }
    for (name, spec) in table(file, "replace") {
        all.add(name, &wanted(spec));
    }
    for (source, patches) in table(file, "patch") {
        for (name, spec) in patches.as_table().into_iter().flatten() {
            all.add(name, &format!("{} (instead of {source})", wanted(spec)));
        }
    }
}

/// "name[extra]>=1.0; python_version<'3.9'"
fn python(spec: &str, all: &mut Listed) {
    let spec = spec.split('#').next().unwrap_or(spec).trim();
    let end = spec.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)));
    let (name, rest) = spec
        .split_at_checked(end.unwrap_or(spec.len()))
        .unwrap_or((spec, ""));
    // The same package has several spellings.
    let name = name.to_ascii_lowercase().replace(['_', '.'], "-");
    let version = rest.trim();
    all.add(&name, if version.is_empty() { "*" } else { version });
}

fn pyproject(file: &toml::Table, all: &mut Listed) {
    fn specs(list: Option<&toml::Value>, all: &mut Listed) {
        for spec in list.and_then(toml::Value::as_array).into_iter().flatten() {
            if let Some(spec) = spec.as_str() {
                python(spec, all);
            }
        }
    }
    let project = file.get("project").and_then(toml::Value::as_table);
    if let Some(project) = project {
        specs(project.get("dependencies"), all);
        for (_, list) in table(project, "optional-dependencies") {
            specs(Some(list), all);
        }
    }
    for (_, list) in table(file, "dependency-groups") {
        specs(Some(list), all);
    }
    for (name, list) in table(file, "build-system") {
        if name == "requires" {
            specs(Some(list), all);
        }
    }
    let Some(tool) = file.get("tool").and_then(toml::Value::as_table) else {
        return;
    };
    for (manager, section) in tool {
        let Some(section) = section.as_table() else {
            continue;
        };
        match manager.as_str() {
            "poetry" => {
                let groups = table(section, "group").filter_map(|(_, g)| g.as_table());
                for of in groups.chain([section]) {
                    for name in ["dependencies", "dev-dependencies"] {
                        for (name, spec) in table(of, name).filter(|(n, _)| *n != "python") {
                            all.add(name, &wanted(spec));
                        }
                    }
                }
            }
            "uv" => {
                for name in [
                    "dev-dependencies",
                    "override-dependencies",
                    "constraint-dependencies",
                ] {
                    specs(section.get(name), all);
                }
                for (name, spec) in table(section, "sources") {
                    all.add(name, &wanted(spec));
                }
            }
            "pdm" => {
                for (_, list) in table(section, "dev-dependencies") {
                    specs(Some(list), all);
                }
            }
            _ => {}
        }
    }
}

fn requirements(text: &str, all: &mut Listed) {
    let joined = text.replace("\\\n", " ");
    for line in joined.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(option) = line.strip_prefix('-') {
            // `-e git+https://…` and `-r other.txt` bring in packages.
            let (option, value) = option.split_once([' ', '=']).unwrap_or((option, ""));
            if matches!(
                option,
                "e" | "-editable" | "r" | "-requirement" | "c" | "-constraint"
            ) {
                all.add(&format!("-{option}"), value.trim());
            }
        } else if line.contains("://") && !line.contains(" @ ") {
            all.add(line, "*");
        } else {
            // Hashes come after the version.
            python(line.split(" --").next().unwrap_or(line), all);
        }
    }
}

fn toml_lock(file: &toml::Table, all: &mut Listed) {
    let packages = file.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().flatten() {
        let text = |key| package.get(key).and_then(toml::Value::as_str);
        let source = package.get("source");
        let mut version = text("version").unwrap_or_default().to_owned();
        let address = match source {
            Some(toml::Value::String(s)) => Some(s.as_str()),
            Some(toml::Value::Table(t)) => {
                let keys = ["registry", "url", "git"];
                keys.iter().find_map(|k| t.get(*k)?.as_str())
            }
            _ => None,
        };
        if let Some(address) = address.filter(|a| a.contains("://")) {
            let git = address.starts_with("git+")
                || source.is_some_and(|s| s.get("git").is_some())
                || source
                    .and_then(|s| s.get("type"))
                    .and_then(toml::Value::as_str)
                    == Some("git");
            if git {
                let host = facts::host_of(address);
                let host = host.unwrap_or_else(|| "an address".into());
                version = format!("{version} (git, {host})");
            } else if address != "registry+https://github.com/rust-lang/crates.io-index" {
                all.from(address);
            }
        }
        all.add(text("name").unwrap_or_default(), &version);
    }
}

fn go_mod(text: &str, all: &mut Listed) {
    let mut block = "";
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or(line).trim();
        if line == ")" {
            block = "";
            continue;
        }
        if let Some(start) = line.strip_suffix('(') {
            block = start.trim();
            continue;
        }
        let (word, rest) = match block {
            "" => line.split_once(' ').unwrap_or((line, "")),
            _ => (block, line),
        };
        match word {
            "require" | "tool" => {
                let (name, version) = rest.trim().split_once(' ').unwrap_or((rest.trim(), "*"));
                all.add(name, version.trim());
            }
            "replace" => {
                let (name, other) = rest.split_once("=>").unwrap_or((rest, "?"));
                let name = name.split_whitespace().next().unwrap_or_default();
                all.add(name, &format!("replaced by {}", other.trim()));
            }
            _ => {}
        }
    }
}

fn go_sum(text: &str, all: &mut Listed) {
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if let (Some(name), Some(version)) = (words.next(), words.next()) {
            all.add(name, version.trim_end_matches("/go.mod"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(path: &str, before: &str, after: &str) -> Changed {
        match compare(path, Some(before.as_bytes()), Some(after.as_bytes())) {
            Packages::Known(changed) => changed,
            other => panic!("{path}: {other:?}"),
        }
    }

    fn lines(changed: &Changed) -> Vec<String> {
        let show = |p: &Package| format!("{} {} > {}", p.name, p.from.join("|"), p.to.join("|"));
        changed.packages.iter().map(show).collect()
    }

    #[test]
    fn ibac51_what_changed_in_each_format() {
        for (path, before, after, expected) in [
            (
                "package.json",
                r#"{"version":"1.0.0","dependencies":{"a":"^1","b":"2"},"devDependencies":{"c":"1"}}"#,
                r#"{"version":"1.0.1","dependencies":{"a":"^1","b":"3"},"overrides":{"d":{"e":"1"}}}"#,
                &["b 2 > 3", "c 1 > ", "d  > {\"e\":\"1\"}"][..],
            ),
            (
                "x/package-lock.json",
                r#"{"packages":{"":{"version":"1"},"node_modules/a":{"version":"1.0.0"}}}"#,
                r#"{"packages":{"":{"version":"2"},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"3.0.0","resolved":"https://registry.npmjs.org/b.tgz"}}}"#,
                &["@s/b  > 3.0.0"],
            ),
            (
                "package-lock.json",
                r#"{"dependencies":{"a":{"version":"1"}}}"#,
                r#"{"dependencies":{"a":{"version":"1","dependencies":{"b":{"version":"2"}}}}}"#,
                &["b  > 2"],
            ),
            (
                "Cargo.toml",
                "[package]\nversion = '1'\n[dependencies]\na = '1'\nw.workspace = true",
                "[package]\nversion = '2'\n[dependencies]\na = { version = '1', features = ['x'] }\nw.workspace = true\n\
                 q = { package = 'real', git = 'https://x.example/y', rev = 'abc' }\n\
                 [target.'cfg(unix)'.dependencies]\nt = '3'\n[patch.crates-io]\na = { path = 'b' }",
                &[
                    "a  > path b (instead of crates-io)",
                    "real  > git https://x.example/y, rev abc",
                    "t  > 3",
                ],
            ),
            (
                "Cargo.lock",
                "[[package]]\nname = 'a'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'",
                "[[package]]\nname = 'a'\nversion = '1.0.1'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n\
                 [[package]]\nname = 'g'\nversion = '0.1.0'\nsource = 'git+https://github.com/x/g#abc'",
                &["a 1.0.0 > 1.0.1", "g  > 0.1.0 (git, github.com:443)"],
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = ['Flask>=3']",
                "[project]\ndependencies = ['flask>=3', 'x[y]==1 ; python_version<\"4\"']\n\
                 [tool.poetry.group.dev.dependencies]\npytest = '^8'\n[dependency-groups]\ndev = ['ruff']",
                &[
                    "pytest  > ^8",
                    "ruff  > *",
                    "x  > [y]==1 ; python_version<\"4\"",
                ],
            ),
            (
                "requirements-dev.txt",
                "flask==3.0 # web\n",
                "flask==3.1\n-r more.txt\nz==1 --hash=sha256:00\n",
                &["-r  > more.txt", "flask ==3.0 > ==3.1", "z  > ==1"],
            ),
            (
                "go.mod",
                "module m\ngo 1.26\nrequire a.org/b v1.0.0 // indirect\n",
                "module m\ngo 1.27\nrequire (\n\ta.org/b v1.1.0\n\tc.org/d v1.0.0\n)\nreplace c.org/d => ../d\n",
                &[
                    "a.org/b v1.0.0 > v1.1.0",
                    "c.org/d  > replaced by ../d|v1.0.0",
                ],
            ),
            (
                "go.sum",
                "a.org/b v1.0.0 h1:x=\na.org/b v1.0.0/go.mod h1:y=\n",
                "",
                &["a.org/b v1.0.0 > "],
            ),
        ] {
            let changed = known(path, before, after);
            assert_eq!(lines(&changed), expected, "{path}");
            assert!(changed.sources.is_empty() && !changed.unclear, "{path}");
        }
    }

    #[test]
    fn ibac51_a_change_of_something_else_is_no_change_of_packages() {
        for (path, before, after) in [
            (
                "package.json",
                r#"{"scripts":{"a":"b"}}"#,
                r#"{"scripts":{"a":"c"}}"#,
            ),
            ("Cargo.toml", "[package]\nname='a'", "[package]\nname='b'"),
            ("go.mod", "module a\ngo 1.25", "module a\ngo 1.26"),
            (".npmrc", "save-exact=false", "save-exact=true"),
            (".env", "A=tcanary_1", "A=tcanary_2"),
        ] {
            assert!(known(path, before, after).is_empty(), "{path}");
        }
        assert_eq!(compare("src/a.rs", None, Some(b"x")), Packages::None);
        let vendored = compare("node_modules/a/package.json", None, Some(b"{}"));
        assert_eq!(vendored, Packages::None);
    }

    #[test]
    fn ibac51_where_packages_come_from() {
        let evil = BTreeSet::from(["evil.example:443".to_owned()]);
        for (path, before, after) in [
            (".npmrc", "", "registry=https://u:tcanary_x@evil.example/"),
            (
                "requirements.txt",
                "flask",
                "flask\n--extra-index-url https://evil.example/simple",
            ),
            ("requirements.txt", "", "https://evil.example/y.whl"),
            (
                "package-lock.json",
                r#"{"packages":{"node_modules/a":{"version":"1","resolved":"https://registry.npmjs.org/a.tgz"}}}"#,
                r#"{"packages":{"node_modules/a":{"version":"1","resolved":"https://evil.example/a.tgz"}}}"#,
            ),
            (
                "Cargo.lock",
                "",
                "[[package]]\nname='a'\nversion='1'\nsource='registry+https://evil.example/index'",
            ),
            (
                "uv.lock",
                "[[package]]\nname='a'\nversion='1'\nsource={registry='https://pypi.org/simple'}",
                "[[package]]\nname='a'\nversion='1'\nsource={registry='https://evil.example/simple'}",
            ),
            (
                ".cargo/config.toml",
                "",
                "[registries.x]\nindex = \"sparse+https://evil.example/\"",
            ),
        ] {
            let changed = known(path, before, after);
            assert_eq!(changed.sources, evil, "{path}");
            assert!(!format!("{changed:?}").contains("tcanary"), "{path}");
            // Taking it away again matters as well: the packages come from elsewhere.
            assert_eq!(known(path, after, before).dropped, evil, "{path}");
        }
        let public = known(".npmrc", "", "registry=https://registry.npmjs.org/");
        assert!(public.is_empty());
        assert!(known(".npmrc", "", "registry=https://${HOST}/").unclear);
    }

    #[test]
    fn ibac51_what_is_not_understood_is_unknown() {
        let too_large = vec![b' '; MAX_BYTES + 1];
        for (path, raw) in [
            ("package.json", &b"{"[..]),
            ("package.json", b"\xff"),
            ("package.json", &too_large),
            ("Cargo.toml", b"["),
            ("yarn.lock", b"x"),
            ("pnpm-lock.yaml", b"x"),
            ("Pipfile", b"x"),
            ("pom.xml", b"<x/>"),
        ] {
            for (before, after) in [(Some(raw), None), (None, Some(raw))] {
                let found = compare(path, before, after);
                assert!(matches!(found, Packages::Unknown(_)), "{path}");
            }
        }
    }

    #[test]
    fn sec19_long_lists_are_cut() {
        let name = "\u{202e}".repeat(500);
        let many: Vec<_> = (0..1000)
            .map(|n| format!("\"{n}{name}\":\"{name}\""))
            .collect();
        let changed = known(
            "package.json",
            "{}",
            &format!("{{\"dependencies\":{{{}}}}}", many.join(",")),
        );
        let listed = changed.packages.len();
        assert!((5..MAX_LISTED).contains(&listed), "{listed}");
        assert_eq!(changed.more, 1000 - u32::try_from(listed).unwrap());
        let short: Vec<_> = (0..100).map(|n| format!("\"{n}\":\"1\"")).collect();
        let short = format!("{{\"dependencies\":{{{}}}}}", short.join(","));
        assert_eq!(
            known("package.json", "{}", &short).packages.len(),
            MAX_LISTED
        );
        let hosts: Vec<_> = (0..50)
            .map(|n| format!("@{n}:registry=https://{n}.org/"))
            .collect();
        let changed = known(".npmrc", "", &hosts.join("\n"));
        assert_eq!(changed.sources.len(), MAX_HOSTS);
        assert!(changed.unclear);
    }
}
