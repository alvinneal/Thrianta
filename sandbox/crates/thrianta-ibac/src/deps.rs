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
use thrianta_common::grant::PROJECT;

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
    /// The new ones first, so that they are not among those that are only counted.
    pub packages: Vec<Package>,
    /// Packages that are not listed.
    pub more: u32,
    /// Where packages come from now and did not before, without the public registries
    /// of the language.
    pub sources: BTreeSet<String>,
    /// Packages that are taken from a directory outside of the project, with its path.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub outside: BTreeSet<String>,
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
    /// Where it comes from, if the file says it for each package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Whether it runs commands when it is installed. `None`: the file does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scripts: Option<bool>,
}

impl Package {
    #[must_use]
    pub fn is_new(&self) -> bool {
        self.from.is_empty()
    }

    /// Whether the new versions do not promise to work like the old ones. Before 1.0, the
    /// second number says so.
    #[must_use]
    pub fn is_major(&self) -> bool {
        let line = |all: &[String]| all.iter().filter_map(|v| promise(v)).max();
        match (line(&self.from), line(&self.to)) {
            (Some(from), Some(to)) => from != to,
            _ => false,
        }
    }
}

/// Of "^1.2.3" it is (1, 0), and of "0.2.3" it is (0, 2).
fn promise(version: &str) -> Option<(u64, u64)> {
    let version = version.trim_start_matches(|c| "^~=<>!v ".contains(c));
    let mut numbers = version.split(|c: char| !c.is_ascii_digit());
    let first = numbers.next()?.parse().ok()?;
    let second = numbers.next().and_then(|n| n.parse().ok()).unwrap_or(0);
    Some((first, if first == 0 { second } else { 0 }))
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
                let new = new.chain(changed.outside.iter().map(|p| format!("from outside: {p}")));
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
            (true, _) => {
                let scripts = match self.scripts {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "not known",
                };
                // npm says it for each package. Of the others, a host that is not public is listed
                // apart.
                let registry = self.registry.as_deref();
                let registry = registry.map(|r| format!("{r}, ")).unwrap_or_default();
                write!(f, "new {name} {to} ({registry}install scripts: {scripts})")
            }
            (_, true) => write!(f, "without {name}"),
            _ => {
                let major = if self.is_major() { ", MAJOR" } else { "" };
                write!(f, "{name} {to} (was {from}{major})")
            }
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
    // Wherever it is, as a commit that has it takes it over (CMT-06).
    let name = facts::name(path);
    facts::is_manifest(name) || facts::is_lock(name) || facts::reads_registries(path)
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
    /// See [`Package`].
    about: BTreeMap<String, (Option<String>, Option<bool>)>,
    outside: BTreeSet<String>,
}

impl Listed {
    fn add(&mut self, name: &str, version: &str) {
        let versions = self.versions.entry(cut(name, MAX_NAME)).or_default();
        versions.insert(cut(version, MAX_VERSION));
    }

    fn from(&mut self, address: &str) {
        self.hosts.insert(host(address));
    }

    /// `directory`: of the file, how many are above it in the project.
    fn local(&mut self, name: &str, path: &str, directory: usize) {
        if leaves(path, directory) {
            let line = format!("{} ({})", cut(name, MAX_NAME), cut(path, MAX_NAME));
            self.outside.insert(line);
        }
    }

    /// What can stand in the place of a version: an address or a path.
    fn origin(&mut self, name: &str, spec: &str, directory: usize) {
        const SHORT: [(&str, &str); 4] = [
            ("github:", "github.com:443"),
            ("gitlab:", "gitlab.com:443"),
            ("bitbucket:", "bitbucket.org:443"),
            ("gist:", "gist.github.com:443"),
        ];
        let spec = spec.trim();
        let path = ["file:", "link:", "portal:"];
        let path = path.iter().find_map(|s| spec.strip_prefix(s));
        if let Some(path) = path {
            self.local(name, path.strip_prefix("//").unwrap_or(path), directory);
        } else if let Some((_, host)) = SHORT.iter().find(|(s, _)| spec.starts_with(s)) {
            self.hosts.insert(Some((*host).to_owned()));
        } else if spec.contains("://") || spec.starts_with("git@") {
            self.from(spec);
        }
    }

    /// The keys that Cargo, Poetry and uv have for the same.
    fn keys(&mut self, name: &str, spec: &toml::Value, directory: usize) {
        for one in spec.as_array().into_iter().flatten() {
            if !one.is_array() {
                self.keys(name, one, directory);
            }
        }
        let text = |key| spec.get(key).and_then(toml::Value::as_str);
        for key in ["git", "url"] {
            if let Some(address) = text(key) {
                if address.contains("://") || address.starts_with("git@") {
                    self.from(address);
                } else {
                    self.local(name, address, directory);
                }
            }
        }
        for key in ["path", "directory", "editable"] {
            if let Some(path) = text(key) {
                self.local(name, path, directory);
            }
        }
    }
}

/// Also of the addresses that only git understands.
fn host(address: &str) -> Option<String> {
    facts::host_of(address).or_else(|| {
        let (port, rest) = match address.split_once("://") {
            Some((scheme, rest)) if scheme.ends_with("ssh") => (22, rest),
            Some(("git", rest)) => (9418, rest),
            None => (22, address),
            Some(_) => return None,
        };
        let authority = rest.split(['/', '#', '?']).next()?;
        let name = authority.rsplit_once('@').map_or(authority, |(_, n)| n);
        let name = name.split(':').next()?;
        facts::host_of(&format!("https://{name}:{port}/"))
    })
}

/// Whether a path in a file leads out of the project. Only by its text, as nothing is read
/// here; the commit refuses links that lead out (CMT-05).
fn leaves(path: &str, directory: usize) -> bool {
    let path = path.split(['#', '?']).next().unwrap_or(path);
    if path.starts_with('~') || path.contains('$') {
        return true;
    }
    let (mut depth, rest) = match path.strip_prefix(PROJECT) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => (0, rest),
        _ if path.starts_with('/') => return true,
        _ => (directory, path),
    };
    for part in rest.split(['/', '\\']) {
        depth = match part {
            "" | "." => depth,
            ".." => match depth.checked_sub(1) {
                Some(up) => up,
                None => return true,
            },
            _ => depth.saturating_add(1),
        };
    }
    false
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
    let names = old.versions.keys().chain(new.versions.keys());
    let names: BTreeSet<_> = names.map(|n| (old.versions.contains_key(n), n)).collect();
    let mut packages = Vec::new();
    let mut more: u32 = 0;
    let mut bytes: usize = 0;
    for (_, name) in names {
        let [from, to] = [old, new].map(|l| l.versions.get(name).unwrap_or(&none));
        if from == to {
            continue;
        }
        if packages.len() >= MAX_LISTED || bytes >= MAX_LIST_BYTES {
            more = more.saturating_add(1);
            continue;
        }
        // Of a name with many versions, those that differ.
        // If one is added to others or taken from them, all others: the package is neither
        // new nor gone.
        let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| -> Vec<String> {
            let some: Vec<_> = a.difference(b).take(MAX_VERSIONS).cloned().collect();
            if some.is_empty() {
                a.iter().take(MAX_VERSIONS).cloned().collect()
            } else {
                some
            }
        };
        let (registry, scripts) = new.about.get(name).cloned().unwrap_or_default();
        let package = Package {
            name: name.clone(),
            from: only(from, to),
            to: only(to, from),
            registry,
            scripts,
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
    let outside = new.outside.difference(&old.outside);
    Changed {
        packages,
        more,
        unclear: unclear || sources.len() > MAX_HOSTS || dropped.len() > MAX_HOSTS,
        outside: outside.take(MAX_HOSTS).cloned().collect(),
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
    let up = path.matches('/').count();
    match name {
        "package.json" => package_json(&json(text)?, up, &mut all),
        "package-lock.json" | "npm-shrinkwrap.json" => package_lock(&json(text)?, &mut all),
        "Cargo.toml" => cargo(&toml(text)?, up, &mut all),
        "pyproject.toml" => pyproject(&toml(text)?, up, &mut all),
        "Cargo.lock" | "poetry.lock" | "uv.lock" | "pdm.lock" => {
            toml_lock(&toml(text)?, up, &mut all)
        }
        "go.mod" => go_mod(text, up, &mut all),
        "go.sum" => go_sum(text, &mut all),
        _ if name.starts_with("requirements") => requirements(text, up, &mut all),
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

fn package_json(json: &Json, up: usize, all: &mut Listed) {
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
            if let Some(spec) = version.as_str() {
                if spec.starts_with(['.', '/', '~']) && spec.contains('/') {
                    all.local(name, spec, up);
                } else if on_github(spec) {
                    all.hosts.insert(Some("github.com:443".into()));
                } else {
                    all.origin(name, spec, up);
                }
            }
        }
    }
    if let Some(more) = json.get("pnpm").and_then(|p| p.get("overrides")) {
        for (name, version) in more.as_object().into_iter().flatten() {
            all.add(name, &plain(version));
        }
    }
}

/// npm takes "user/repository" from there.
fn on_github(spec: &str) -> bool {
    let spec = spec.split('#').next().unwrap_or(spec);
    let part = |p: &str| {
        let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        !p.is_empty() && p.chars().all(ok)
    };
    spec.split_once('/')
        .is_some_and(|(a, b)| part(a) && part(b))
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
            resolved(name, package, all);
            let runs = package.get("hasInstallScript").and_then(Json::as_bool);
            let (_, scripts) = all.about.entry(cut(name, MAX_NAME)).or_default();
            *scripts = Some(runs == Some(true) || *scripts == Some(true));
        }
    }
    if new.is_some() {
        return;
    }
    while let Some(tree) = trees.pop() {
        for (name, package) in tree.as_object().into_iter().flatten() {
            all.add(name, &version(package));
            resolved(name, package, all);
            trees.extend(package.get("dependencies"));
        }
    }
}

fn resolved(name: &str, package: &Json, all: &mut Listed) {
    // A link to a part of the project has a path here.
    let address = package.get("resolved").and_then(Json::as_str);
    if let Some(address) = address.filter(|a| a.contains("://")) {
        all.from(address);
        let (registry, _) = all.about.entry(cut(name, MAX_NAME)).or_default();
        *registry = host(address);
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

fn cargo(file: &toml::Table, up: usize, all: &mut Listed) {
    fn section(of: &toml::Table, up: usize, all: &mut Listed) {
        for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
            for (name, spec) in table(of, name) {
                // `a = { package = "b" }` is b.
                let real = spec.get("package").and_then(toml::Value::as_str);
                let name = real.unwrap_or(name);
                all.add(name, &wanted(spec));
                all.keys(name, spec, up);
            }
        }
    }
    section(file, up, all);
    for (_, target) in table(file, "target") {
        if let Some(target) = target.as_table() {
            section(target, up, all);
        }
    }
    if let Some(workspace) = file.get("workspace").and_then(toml::Value::as_table) {
        section(workspace, up, all);
    }
    for (name, spec) in table(file, "replace") {
        all.add(name, &wanted(spec));
        all.keys(name, spec, up);
    }
    for (source, patches) in table(file, "patch") {
        for (name, spec) in patches.as_table().into_iter().flatten() {
            all.add(name, &format!("{} (instead of {source})", wanted(spec)));
            all.keys(name, spec, up);
        }
    }
}

/// "name[extra]>=1.0; python_version<'3.9'"
fn python(spec: &str, up: usize, all: &mut Listed) {
    let spec = spec.split('#').next().unwrap_or(spec).trim();
    let end = spec.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)));
    let (name, rest) = spec
        .split_at_checked(end.unwrap_or(spec.len()))
        .unwrap_or((spec, ""));
    // The same package has several spellings.
    let name = name.to_ascii_lowercase().replace(['_', '.'], "-");
    let version = rest.trim();
    all.add(&name, if version.is_empty() { "*" } else { version });
    // "name @ https://…"
    if let Some((_, from)) = version.split_once('@') {
        all.origin(&name, from.split(';').next().unwrap_or(from), up);
    }
}

fn pyproject(file: &toml::Table, up: usize, all: &mut Listed) {
    fn specs(list: Option<&toml::Value>, up: usize, all: &mut Listed) {
        for spec in list.and_then(toml::Value::as_array).into_iter().flatten() {
            if let Some(spec) = spec.as_str() {
                python(spec, up, all);
            }
        }
    }
    let project = file.get("project").and_then(toml::Value::as_table);
    if let Some(project) = project {
        specs(project.get("dependencies"), up, all);
        for (_, list) in table(project, "optional-dependencies") {
            specs(Some(list), up, all);
        }
    }
    for (_, list) in table(file, "dependency-groups") {
        specs(Some(list), up, all);
    }
    for (name, list) in table(file, "build-system") {
        if name == "requires" {
            specs(Some(list), up, all);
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
                            all.keys(name, spec, up);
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
                    specs(section.get(name), up, all);
                }
                for (name, spec) in table(section, "sources") {
                    all.add(name, &wanted(spec));
                    all.keys(name, spec, up);
                }
            }
            "pdm" => {
                for (_, list) in table(section, "dev-dependencies") {
                    specs(Some(list), up, all);
                }
            }
            _ => {}
        }
    }
}

fn requirements(text: &str, up: usize, all: &mut Listed) {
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
                let (name, value) = (format!("-{option}"), value.trim());
                all.add(&name, value);
                if value.contains("://") || value.starts_with("file:") {
                    all.origin(&name, value, up);
                } else {
                    all.local(&name, value, up);
                }
            }
        } else if line.contains("://") && !line.contains(" @ ") {
            all.add(line, "*");
            all.origin(line, line, up);
        } else if line.starts_with(['.', '/', '~']) {
            all.add(line, "*");
            all.local(line, line, up);
        } else {
            // Hashes come after the version.
            python(line.split(" --").next().unwrap_or(line), up, all);
        }
    }
}

fn toml_lock(file: &toml::Table, up: usize, all: &mut Listed) {
    let packages = file.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().flatten() {
        let text = |key| package.get(key).and_then(toml::Value::as_str);
        let source = package.get("source");
        let mut version = text("version").unwrap_or_default().to_owned();
        let address = match source {
            Some(toml::Value::String(s)) => Some(s.as_str()),
            Some(toml::Value::Table(t)) => {
                all.keys(
                    text("name").unwrap_or_default(),
                    &toml::Value::Table(t.clone()),
                    up,
                );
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
                all.from(address);
            } else if address != "registry+https://github.com/rust-lang/crates.io-index" {
                all.from(address);
            }
        }
        all.add(text("name").unwrap_or_default(), &version);
    }
}

fn go_mod(text: &str, up: usize, all: &mut Listed) {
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
                if other.trim().starts_with(['.', '/']) {
                    all.local(name, other.trim(), up);
                }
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

    /// CMT-06: a commit in which nothing else of these files changed is only asked about because
    /// of what is found here.
    #[test]
    fn cmt06_each_list_that_the_gate_leaves_to_this() {
        let new = |path: &str, before: &str, after: &str| {
            let changed = known(path, before, after);
            let [one] = changed.packages.as_slice() else {
                panic!("{path}: {after}");
            };
            assert!(one.is_new() && one.name == "evil", "{path}: {after}");
        };
        for list in [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ] {
            let of = |inner: &str| format!(r#"{{"name":"x","{list}":{{{inner}}}}}"#);
            new("package.json", r#"{"name":"x"}"#, &of(r#""evil":"1""#));
            for path in [
                "web/package.json",
                "target/x/package.json",
                ".next/package.json",
            ] {
                new(path, &of(""), &of(r#""evil":"1""#));
            }
        }
        for list in [
            "[project]\ndependencies = [LIST]",
            "[project.optional-dependencies]\nx = [LIST]",
            "[dependency-groups]\nx = [LIST]",
        ] {
            let of = |inner: &str| list.replace("LIST", inner);
            new("pyproject.toml", "", &of("'evil==1'"));
            new("pyproject.toml", &of(""), &of("'evil==1'"));
        }
    }

    #[test]
    fn ibac51_what_changed_in_each_format() {
        for (path, before, after, expected) in [
            (
                "package.json",
                r#"{"version":"1.0.0","dependencies":{"a":"^1","b":"2"},"devDependencies":{"c":"1"}}"#,
                r#"{"version":"1.0.1","dependencies":{"a":"^1","b":"3"},"overrides":{"d":{"e":"1"}}}"#,
                &["d  > {\"e\":\"1\"}", "b 2 > 3", "c 1 > "][..],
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
                 q = { package = 'real', git = 'https://index.crates.io/y', rev = 'abc' }\n\
                 [target.'cfg(unix)'.dependencies]\nt = '3'\n[patch.crates-io]\na = { path = 'b' }",
                &[
                    "real  > git https://index.crates.io/y, rev abc",
                    "t  > 3",
                    "a 1 > path b (instead of crates-io)",
                ],
            ),
            (
                "Cargo.lock",
                "[[package]]\nname = 'a'\nversion = '1.0.0'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'",
                "[[package]]\nname = 'a'\nversion = '1.0.1'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n\
                 [[package]]\nname = 'g'\nversion = '0.1.0'\nsource = 'git+https://index.crates.io/x/g#abc'",
                &["g  > 0.1.0 (git, index.crates.io:443)", "a 1.0.0 > 1.0.1"],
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
                &["-r  > more.txt", "z  > ==1", "flask ==3.0 > ==3.1"],
            ),
            (
                "go.mod",
                "module m\ngo 1.26\nrequire a.org/b v1.0.0 // indirect\n",
                "module m\ngo 1.27\nrequire (\n\ta.org/b v1.1.0\n\tc.org/d v1.0.0\n)\nreplace c.org/d => ../d\n",
                &[
                    "c.org/d  > replaced by ../d|v1.0.0",
                    "a.org/b v1.0.0 > v1.1.0",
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
        // No directory is left out: the gate decides what is not taken over.
        assert!(known("vendor/a/package.json", "{}", "{ }").is_empty());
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

    /// DEP-05 of `docs/POLICY_DESIGN.md`.
    #[test]
    fn ibac51_packages_that_come_from_no_registry() {
        let npm = |spec: &str| format!(r#"{{"dependencies":{{"a":"{spec}"}}}}"#);
        for (path, after, host) in [
            (
                "package.json",
                npm("git+https://evil.example/a.git"),
                "evil.example:443",
            ),
            (
                "package.json",
                npm("git+ssh://git@evil.example/a.git"),
                "evil.example:22",
            ),
            (
                "package.json",
                npm("git@evil.example:x/a.git"),
                "evil.example:22",
            ),
            (
                "package.json",
                npm("git://evil.example/a"),
                "evil.example:9418",
            ),
            (
                "package.json",
                npm("https://evil.example/a.tgz"),
                "evil.example:443",
            ),
            ("package.json", npm("x/a#main"), "github.com:443"),
            ("package.json", npm("gitlab:x/a"), "gitlab.com:443"),
            (
                "Cargo.toml",
                "[dependencies]\na = { git = 'https://evil.example/a' }".into(),
                "evil.example:443",
            ),
            (
                "Cargo.toml",
                "[patch.crates-io]\na = { git = 'ssh://git@evil.example/a' }".into(),
                "evil.example:22",
            ),
            (
                "Cargo.lock",
                "[[package]]\nname='a'\nversion='1'\nsource='git+https://evil.example/a#1'".into(),
                "evil.example:443",
            ),
            (
                "requirements.txt",
                "-e git+https://evil.example/a".into(),
                "evil.example:443",
            ),
            (
                "requirements.txt",
                "a @ https://evil.example/a.whl ; x".into(),
                "evil.example:443",
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = ['a[b] @ git+https://evil.example/a@1']".into(),
                "evil.example:443",
            ),
            (
                "pyproject.toml",
                "[tool.poetry.dependencies]\na = [{ git = 'https://evil.example/a' }]".into(),
                "evil.example:443",
            ),
            (
                "pyproject.toml",
                "[tool.uv.sources]\na = { url = 'https://evil.example/a.whl' }".into(),
                "evil.example:443",
            ),
        ] {
            let changed = known(path, if path.ends_with("json") { "{}" } else { "" }, &after);
            let hosts: Vec<_> = changed.sources.iter().map(String::as_str).collect();
            assert_eq!(hosts, [host], "{after}");
        }
        for (path, after, outside) in [
            ("package.json", npm("file:../a"), true),
            ("package.json", npm("link:/home/agent/a"), true),
            ("package.json", npm("~/a"), true),
            ("x/package.json", npm("file:../a"), false),
            ("x/package.json", npm("../../a"), true),
            ("package.json", npm("file:/workspace/a"), false),
            ("package.json", npm("workspace:*"), false),
            ("package.json", npm("npm:@x/b@1"), false),
            ("package.json", npm("1.x || >=2.5.0"), false),
            (
                "x/Cargo.toml",
                "[dependencies]\na = { path = '../a' }".into(),
                false,
            ),
            (
                "x/Cargo.toml",
                "[dependencies]\na = { path = '../y/../../a' }".into(),
                true,
            ),
            ("go.mod", "module m\nreplace a.org/a => ../a".into(), true),
            ("go.mod", "module m\nreplace a.org/a => ./a".into(), false),
            ("requirements.txt", "-e ../a".into(), true),
            ("requirements.txt", "/tmp/a.whl".into(), true),
            ("requirements.txt", "./a".into(), false),
            ("requirements.txt", "a @ file:///tmp/a.whl".into(), true),
            (
                "uv.lock",
                "[[package]]\nname='a'\nversion='1'\nsource={editable='../a'}".into(),
                true,
            ),
        ] {
            let changed = known(path, if path.ends_with("json") { "{}" } else { "" }, &after);
            assert_eq!(!changed.outside.is_empty(), outside, "{after}");
            assert!(changed.sources.is_empty(), "{after}");
            assert!(outside || !changed.unclear, "{after}");
        }
        // What was there before is no news.
        let old = r#"{"dependencies":{"a":"x/a","b":"file:../b"}}"#;
        let new = r#"{"dependencies":{"a":"x/a","b":"file:../b","c":"1"}}"#;
        let changed = known("package.json", old, new);
        assert!(changed.sources.is_empty() && changed.outside.is_empty());
    }

    /// DEP-02 to DEP-04: what is shown.
    #[test]
    fn ibac51_a_new_package_and_another_version() {
        let lock = |all: &str| format!(r#"{{"packages":{{"":{{}},{all}}}}}"#);
        let changed = known(
            "package-lock.json",
            &lock(
                r#""node_modules/a":{"version":"1.9.0"},"node_modules/b":{"version":"0.2.0"},"node_modules/c":{"version":"1.0.0"}"#,
            ),
            &lock(
                r#""node_modules/a":{"version":"2.0.0"},"node_modules/b":{"version":"0.2.1"},"node_modules/c":{"version":"1.0.0"},
                "node_modules/a/node_modules/c":{"version":"1.1.0"},
                "node_modules/x":{"version":"3.0.0","resolved":"https://registry.npmjs.org/x.tgz","hasInstallScript":true},
                "node_modules/y":{"version":"1.0.0"}"#,
            ),
        );
        let lines: Vec<_> = changed.packages.iter().map(Package::to_string).collect();
        assert_eq!(
            lines,
            [
                "new x 3.0.0 (registry.npmjs.org:443, install scripts: yes)",
                "new y 1.0.0 (install scripts: no)",
                "a 2.0.0 (was 1.9.0, MAJOR)",
                "b 0.2.1 (was 0.2.0)",
                "c 1.1.0 (was 1.0.0)",
            ]
        );
        let changed = known(
            "Cargo.toml",
            "[dependencies]\na = '0.1'\nb = '^1'",
            "[dependencies]\na = '0.2'\nb = '=1.5'\nc = '1'",
        );
        let lines: Vec<_> = changed.packages.iter().map(Package::to_string).collect();
        assert_eq!(
            lines,
            [
                "new c 1 (install scripts: not known)",
                "a 0.2 (was 0.1, MAJOR)",
                "b =1.5 (was ^1)",
            ]
        );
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
