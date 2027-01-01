//! IBAC-31, IBAC-32: what a class of task needs, in the terms of this project.

use super::{
    Line, Source, Why,
    meet::{Form, Region, Rights},
};
use crate::{
    facts::{Below, CI, Facts, Kind, Package, join, parent, within},
    intent::{Forbid, Intent, TaskClass},
};
use std::collections::{BTreeMap, BTreeSet};
use thrianta_common::grant::{MAX_PREFIXES, PROJECT};

/// Of what does not fit.
const MAX_NAMED: usize = 8;

pub(super) struct Entry {
    pub region: Region,
    pub why: Vec<Why>,
}

#[derive(Default)]
pub(super) struct Template {
    pub write: Vec<Entry>,
    /// Where in `write` a region is. Empty after [`Template::rewrite`].
    index: BTreeMap<Region, usize>,
    pub read_only: Vec<Entry>,
    /// Asked about when they are committed. From the top of the project.
    pub sensitive: Vec<(Below, Why)>,
    /// With the name of the ecosystem.
    pub registries: BTreeMap<&'static str, &'static str>,
    /// The grant has no more than `write`: the user has said what may change, or a limit
    /// of theirs cannot be kept in another way. Otherwise `write` is only what is expected
    /// (IBAC-31).
    pub bound: bool,
    /// What has no place in a grant and that the user has to know.
    pub notes: Vec<Line>,
}

pub(super) fn region(path: &str, form: Form) -> Region {
    Region {
        path: join(PROJECT, path).trim_end_matches('/').to_owned(),
        form,
    }
}

fn because(source: Source, text: impl Into<String>) -> Why {
    Why {
        source,
        text: text.into(),
    }
}

impl Template {
    /// Everything in the project, except for what the user has ruled out.
    pub fn open_rights(&self) -> Rights {
        let whole = vec![region("", Form::Dir)];
        Rights {
            write: whole,
            ..self.rights()
        }
    }

    pub fn rights(&self) -> Rights {
        let all = |list: &[Entry]| list.iter().map(|e| e.region.clone()).collect();
        Rights {
            read: vec![region("", Form::Dir)],
            write: all(&self.write),
            read_only: all(&self.read_only),
            ..Rights::default()
        }
    }

    fn note(&mut self, field: &'static str, value: impl Into<String>, why: Why) {
        self.notes.push(Line {
            field,
            value: value.into(),
            why: vec![why],
        });
    }

    fn writes(&self, path: &str) -> bool {
        let path = region(path, Form::Exact);
        self.write.iter().any(|e| e.region.contains(&path))
    }

    /// Adds it, or another reason for it.
    fn add(&mut self, path: &str, form: Form, why: Why) {
        // A project can have thousands of files, so no search through all of them.
        if self.index.len() != self.write.len() {
            let places = self.write.iter().enumerate();
            self.index = places.map(|(at, e)| (e.region.clone(), at)).collect();
        }
        let region = region(path, form);
        let known = self.index.get(&region).copied();
        match known.and_then(|at| self.write.get_mut(at)) {
            Some(entry) if entry.why.contains(&why) => {}
            Some(entry) => entry.why.push(why),
            None => {
                self.index.insert(region.clone(), self.write.len());
                self.write.push(Entry {
                    region,
                    why: vec![why],
                });
            }
        }
    }

    /// Changes `write` in another way than by adding to it.
    fn rewrite<T>(&mut self, change: impl FnOnce(&mut Vec<Entry>) -> T) -> T {
        self.index.clear();
        change(&mut self.write)
    }

    /// `declared`: the class was not guessed.
    pub fn of(class: TaskClass, declared: bool, intent: &Intent, facts: &Facts) -> Self {
        let mut new = Self {
            bound: declared && class == TaskClass::Review || !intent.hints.paths.is_empty(),
            ..Self::default()
        };
        if class == TaskClass::Review {
            return new;
        }
        let paths = Paths::of(intent, facts, &mut new);
        let packages = new.packages(facts, &paths);
        if class != TaskClass::Docs {
            let of = |p: &&Package| {
                p.registries()
                    .map(|host| (host, p.ecosystem.name()))
                    .collect::<Vec<_>>()
            };
            new.registries = packages.iter().flat_map(of).collect();
        }
        new.scope(class, facts, &packages);
        new.narrow(paths, &packages);
        new.nothing(class, facts);
        if class != TaskClass::Docs {
            new.outputs(facts, &packages);
        }
        new.repository(facts, intent);
        new.fit(class, facts, &packages);
        // For what is in the grant after that, as `fit` can take whole packages.
        new.forbid(facts, intent);
        new.protect_what_runs(class, facts);
        new.sensitive(facts);
        new
    }

    /// Those that the task is about: with the paths that the user names in them, or
    /// all.
    fn packages<'a>(&mut self, facts: &'a Facts, paths: &Paths) -> Vec<&'a Package> {
        let Some(all) = facts.packages.known() else {
            return Vec::new();
        };
        let mut around: BTreeSet<&str> = BTreeSet::new();
        for path in paths
            .explicit
            .iter()
            .chain(&paths.mentioned)
            .map(|(p, _)| p)
        {
            let holds = all.iter().filter(|p| within(path, &p.dir));
            around.extend(holds.map(|p| p.dir.as_str()).max_by_key(|d| d.len()));
            // A directory of packages stands for all of them.
            let held = all.iter().filter(|p| within(&p.dir, path));
            around.extend(held.map(|p| p.dir.as_str()));
        }
        let named = |p: &&Package| around.is_empty() || around.contains(p.dir.as_str());
        all.iter().filter(named).collect()
    }

    fn scope(&mut self, class: TaskClass, facts: &Facts, packages: &[&Package]) {
        let template = |text: &str| because(Source::Template, text);
        let of = |p: &Package, what: &str| {
            let place = if p.dir.is_empty() {
                "the project"
            } else {
                p.dir.as_str()
            };
            because(
                Source::Fact,
                format!("{what} of {place} ({})", p.ecosystem.name()),
            )
        };
        if class == TaskClass::General {
            self.add("", Form::Dir, template("the whole project"));
            return;
        }
        if facts.empty {
            self.add("", Form::Dir, because(Source::Fact, "the project is empty"));
            return;
        }
        if class == TaskClass::Docs {
            match facts.docs.known() {
                None => {}
                Some(docs) => {
                    for dir in &docs.dirs {
                        self.add(dir, Form::Dir, because(Source::Fact, "documentation"));
                    }
                    for file in &docs.files {
                        self.add(file, Form::Name, because(Source::Fact, "a text"));
                    }
                }
            }
            return;
        }
        for p in packages {
            let code = matches!(
                class,
                TaskClass::Fix | TaskClass::Refactor | TaskClass::Feature
            );
            if code || class == TaskClass::Test {
                for dir in &p.tests {
                    self.add(dir, Form::Dir, of(p, "tests"));
                }
                for file in &p.test_files {
                    self.add(file, Form::Name, of(p, "a test"));
                }
                if p.has_code() && p.tests.is_empty() && p.test_files.is_empty() {
                    let new = join(&p.dir, "tests");
                    self.add(&new, Form::Dir, of(p, "a place for the first tests"));
                }
            }
            if code {
                for dir in &p.sources {
                    self.add(dir, Form::Dir, of(p, "code"));
                }
                for file in &p.loose {
                    self.add(file, Form::Name, of(p, "code"));
                }
                // Not where only packages are, as at the top of a workspace.
                let holds = |o: &Package| o.dir != p.dir && within(&o.dir, &p.dir);
                if !p.has_code() && !facts.packages.known().into_iter().flatten().any(holds) {
                    for dir in p.first() {
                        self.add(&dir, Form::Dir, of(p, "a place for the first code"));
                    }
                }
            }
            if code || class == TaskClass::Deps {
                for file in &p.manifests {
                    self.add(file, Form::Name, of(p, "manifest"));
                }
            }
            if class == TaskClass::Deps {
                for dir in p.vendor() {
                    self.add(&dir, Form::Dir, of(p, "copies of dependencies"));
                }
            }
        }
    }

    /// Why nothing may be changed.
    fn nothing(&mut self, class: TaskClass, facts: &Facts) {
        if !self.write.is_empty() {
            return;
        }
        let fact = match class {
            TaskClass::Docs => facts.docs.why(),
            _ => facts.packages.why(),
        };
        let what = if class == TaskClass::Docs {
            "text"
        } else {
            "code"
        };
        let found = fact.map_or(format!("no {what} was found"), String::from);
        let why = format!("{found}; name what may change with --path, or use --class general");
        self.note("fs.write", "", because(Source::Fact, why));
    }

    /// IBAC-32
    fn narrow(&mut self, paths: Paths, packages: &[&Package]) {
        // A path in the text only takes away. What the template does not have stays
        // out, and if nothing is left the text meant something else.
        let mut narrowed: Vec<Entry> = Vec::new();
        for (path, form) in &paths.mentioned {
            let place = region(path, *form);
            let found = self.write.iter().filter_map(|e| {
                let mut why = e.why.clone();
                why.push(because(Source::Hint, format!("the task names {path}")));
                let region = e.region.meet(&place)?;
                Some(Entry { region, why })
            });
            let found: Vec<Entry> = found.collect();
            if found.is_empty() {
                let why = "named in the task, and nothing that tasks of this class change";
                self.note("fs.write", place.path, because(Source::Hint, why));
            }
            narrowed.extend(found);
        }
        for (path, form) in &paths.explicit {
            narrowed.push(Entry {
                region: region(path, *form),
                why: vec![because(Source::Hint, "named with --path")],
            });
        }
        // One that is to be made is no reason to take the rest away, and with the rest gone
        // it could not be made. Only where the template has it anyway (IBAC-32).
        let (made, ignored): (Vec<_>, Vec<_>) =
            paths.new.into_iter().partition(|path| self.writes(path));
        for path in ignored {
            let path = region(&path, Form::Exact).path;
            let why = "does not exist, so ignored";
            self.note("fs.write", path, because(Source::Hint, why));
        }
        let new = |path: &Below, why: String| {
            // A file has an ending.
            let ending = crate::facts::name(path)
                .trim_start_matches('.')
                .contains('.');
            let form = if ending { Form::Exact } else { Form::Dir };
            Entry {
                region: region(path, form),
                why: vec![because(Source::Hint, why)],
            }
        };
        // With --path the user has said it: also where the template has nothing.
        let wanted = paths.wanted.iter();
        let wanted: Vec<Entry> = wanted
            .map(|path| new(path, "named with --path, and not there yet".into()))
            .collect();
        if narrowed.is_empty() {
            for entry in wanted {
                if !self.write.iter().any(|e| e.region.contains(&entry.region)) {
                    self.rewrite(|all| all.push(entry));
                }
            }
            return;
        }
        narrowed.extend(wanted);
        for path in made {
            let why = format!("the task names {path}, which is not there yet");
            narrowed.push(new(&path, why));
        }
        let known = packages
            .iter()
            .flat_map(|p| p.tests.iter().chain(&p.test_files));
        let known: BTreeSet<String> = known.map(|t| region(t, Form::Exact).path).collect();
        let tests = |e: &Entry| known.contains(&e.region.path);
        let tests = self.rewrite(std::mem::take).into_iter().filter(tests);
        for entry in narrowed.into_iter().chain(tests) {
            if !self.write.iter().any(|e| e.region.contains(&entry.region)) {
                self.write.push(entry);
            }
        }
    }

    fn outputs(&mut self, facts: &Facts, packages: &[&Package]) {
        if self.write.is_empty() {
            return;
        }
        // Members of a workspace also use what is made at the top of it.
        let used = |p: &&Package| {
            let holds = |m: &&Package| {
                m.dir == p.dir || m.member && m.ecosystem == p.ecosystem && within(&m.dir, &p.dir)
            };
            packages.iter().any(holds)
        };
        let all = facts.packages.known().into_iter().flatten().filter(used);
        for dir in all.flat_map(Package::outputs) {
            if !self.writes(&dir) {
                let why = "made by installing, building and testing";
                self.add(&dir, Form::Dir, because(Source::Template, why));
            }
        }
    }

    fn repository(&mut self, facts: &Facts, intent: &Intent) {
        if self.write.is_empty() || !facts.git {
            return;
        }
        let forbidden = intent.hints.forbid.contains(&Forbid::GitHistoryRewrite);
        if !forbidden && !self.writes(".git") {
            let why = "for commits in the sandbox; you are asked before they reach your project";
            // First, so that it is not what a limit leaves out.
            let entry = Entry {
                region: region(".git", Form::Dir),
                why: vec![because(Source::Template, why)],
            };
            self.rewrite(|all| all.insert(0, entry));
        }
    }

    fn read_only(&mut self, path: &str, form: Form, why: Why) {
        let new = region(path, form);
        if !self.read_only.iter().any(|e| e.region.path == new.path) {
            self.read_only.push(Entry {
                region: new,
                why: vec![why],
            });
        }
    }

    fn forbid(&mut self, facts: &Facts, intent: &Intent) {
        let ruled_out = |text: &str| because(Source::Forbid, text);
        for forbid in &intent.hints.forbid {
            match forbid {
                // For the hosts, see there.
                Forbid::Network => {}
                Forbid::GitHistoryRewrite => {
                    self.read_only(".git", Form::Dir, ruled_out("git_history_rewrite"));
                }
                // CI systems read them at the top only. They are listed also if they
                // are not there, so that none is made.
                Forbid::CiChanges => {
                    for path in CI {
                        self.read_only(path, Form::Name, ruled_out("ci_changes"));
                    }
                }
                Forbid::DependencyChanges => {
                    let Some(packages) = facts.packages.known() else {
                        self.rewrite(Vec::clear);
                        self.bound = true;
                        let why =
                            "dependency_changes, and which files name dependencies is unknown";
                        self.note("fs.write", "", ruled_out(why));
                        continue;
                    };
                    let all: Vec<_> = packages.iter().flat_map(|p| &p.manifests).collect();
                    // The grant has the whole project, so each of them has to be listed,
                    // also those that a task like this would not change.
                    if !self.bound && all.len() > MAX_PREFIXES / 2 {
                        self.bound = true;
                        let why = "dependency_changes: more files name dependencies than a grant can protect, so only the scope of the task can be changed";
                        self.note("fs.write", "", ruled_out(why));
                    }
                    for file in all {
                        if !self.bound || self.writes(file) {
                            self.read_only(file, Form::Name, ruled_out("dependency_changes"));
                        }
                    }
                    let why = "dependency_changes: new files that name dependencies are left to the rules for commits";
                    self.note("commit", "", ruled_out(why));
                }
                // A grant has no word for it.
                Forbid::Deletes => {
                    let why = "deletes: left to the rules for commits, as a grant cannot say this";
                    self.note("commit", "", ruled_out(why));
                }
            }
        }
    }

    /// Directories with code can hold what CI or git runs. Only where the user has said
    /// what may change: elsewhere this is left to the question at the commit (CMT-06).
    fn protect_what_runs(&mut self, class: TaskClass, facts: &Facts) {
        if class == TaskClass::General || facts.empty || !self.bound {
            return;
        }
        let runs = facts
            .ci
            .known()
            .into_iter()
            .chain(facts.hooks.known())
            .flatten();
        let mut left: usize = 0;
        for path in runs.filter(|p| !within(p, ".git")) {
            if !self.writes(path) {
                continue;
            }
            // Leaves room for the entries of the default grant.
            if self.read_only.len() < MAX_PREFIXES / 2 {
                let why = because(Source::Fact, "run by CI, git or an agent");
                self.read_only(path, Form::Name, why);
            } else {
                left = left.saturating_add(1);
            }
        }
        if left > 0 {
            let why = "run by CI, git or an agent, and more than a grant can list; look for them when you commit";
            self.note(
                "fs.read_only",
                format!("{left} more"),
                because(Source::Limit, why),
            );
        }
    }

    /// Manifests, and what the next agent obeys. The built-in list has two of them,
    /// and those of the user come on top.
    fn sensitive(&mut self, facts: &Facts) {
        let manifests = facts
            .packages
            .known()
            .into_iter()
            .flatten()
            .flat_map(|p| &p.manifests);
        let manifests = manifests.map(|p| (p, "changes the dependencies"));
        let instructions = facts.instructions.iter().map(|p| (p, "agents obey it"));
        let hosts = facts.hosts.known().into_iter().flatten();
        let hosts = hosts.map(|h| (&h.file, "says where packages come from"));
        let runs = facts.ci.known().into_iter().chain(facts.hooks.known());
        let runs = runs.flatten().filter(|p| !within(p, ".git"));
        let runs = runs.map(|p| (p, "run by CI, git or an agent"));
        let (mut found, mut outside) = (Vec::new(), Vec::new());
        for (path, why) in runs.chain(instructions).chain(hosts).chain(manifests) {
            // `package.json` and `pyproject.toml` are in the built-in list.
            let built_in =
                thrianta_common::sensitive::kind(path.as_bytes(), false, &[], Default::default());
            let known = |list: &[(Below, Why)]| list.iter().any(|(p, _)| p == path);
            if built_in.is_some() || known(&found) || known(&outside) {
                continue;
            }
            let entry = (path.clone(), because(Source::Fact, why));
            if self.writes(path) {
                found.push(entry);
            } else if !self.bound {
                outside.push(entry);
            }
        }
        // There is no room for all of them in a large project. Those of the task first.
        found.append(&mut outside);
        self.sensitive = found;
    }

    /// A grant has at most 32 entries.
    fn fit(&mut self, class: TaskClass, facts: &Facts, packages: &[&Package]) {
        if self.write.len() <= MAX_PREFIXES {
            return;
        }
        // Whole packages instead of what is in them, and then whole directories of
        // packages. Not for classes that leave the code alone.
        if matches!(
            class,
            TaskClass::Fix | TaskClass::Refactor | TaskClass::Feature
        ) {
            let mut dirs: Vec<&str> = packages.iter().map(|p| p.dir.as_str()).collect();
            dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
            for dir in dirs.into_iter().filter(|d| !d.is_empty()) {
                self.join_into(dir, "a whole package");
            }
            let named = |p: &Package| packages.iter().any(|n| n.dir == p.dir);
            let whole = |dir: &Below| {
                let all = facts.packages.known().into_iter().flatten();
                all.filter(|p| within(&p.dir, dir)).all(named)
            };
            for dir in facts.containers.iter().filter(|d| whole(d)) {
                self.join_into(dir, "a directory of packages");
            }
        }
        let left = self.rewrite(|all| all.split_off(all.len().min(MAX_PREFIXES)));
        let why = format!("a grant has {MAX_PREFIXES} entries at most; name it with --path");
        // A review that is thousands of lines long is none.
        let (named, more) = left.split_at(left.len().min(MAX_NAMED));
        for entry in named {
            let path = entry.region.path.clone();
            self.note("fs.write", path, because(Source::Limit, why.clone()));
        }
        if !more.is_empty() {
            let more = format!("and {} more", more.len());
            self.note("fs.write", more, because(Source::Limit, why));
        }
    }

    fn join_into(&mut self, dir: &str, what: &str) {
        let whole = region(dir, Form::Dir);
        let inside = self
            .write
            .iter()
            .filter(|e| whole.contains(&e.region))
            .count();
        if self.write.len() <= MAX_PREFIXES || inside < 2 {
            return;
        }
        self.rewrite(|all| all.retain(|e| !whole.contains(&e.region)));
        let why = format!("{what}, as a grant has {MAX_PREFIXES} entries at most");
        self.add(dir, Form::Dir, because(Source::Limit, why));
    }
}

/// The paths that the user names. They exist, except those in `new`.
struct Paths {
    /// With `--path`.
    explicit: Vec<(Below, Form)>,
    /// In the text.
    mentioned: Vec<(Below, Form)>,
    /// In the text, and not there yet, as in "rename src/api to src/server".
    new: BTreeSet<Below>,
    /// With `--path`, and not there yet.
    wanted: BTreeSet<Below>,
}

impl Paths {
    fn of(intent: &Intent, facts: &Facts, template: &mut Template) -> Self {
        let (mut new, mut wanted) = (BTreeSet::new(), BTreeSet::new());
        let mut found = |path: Below, explicit: bool| {
            let why = match facts.named.get(&path).copied().flatten() {
                _ if path.is_empty() => return Some((path, Form::Dir)),
                Some(Kind::Directory) => return Some((path, Form::Dir)),
                Some(Kind::File) => return Some((path, Form::Name)),
                Some(Kind::Symlink | Kind::Other) => "neither a file nor a directory, so ignored",
                None => {
                    if explicit {
                        wanted.insert(path);
                    // Every "e.g." in a text would be one.
                    } else if parent(&path).is_some_and(|p| !p.is_empty()) {
                        new.insert(path);
                    }
                    return None;
                }
            };
            let path = region(&path, Form::Exact).path;
            template.note("fs.write", path, because(Source::Hint, why));
            None
        };
        let explicit = intent.hinted().filter_map(|p| found(p, true)).collect();
        let mentioned = intent.mentioned().into_iter();
        let mentioned = mentioned.filter_map(|p| found(p, false)).collect();
        Self {
            explicit,
            mentioned,
            new,
            wanted,
        }
    }
}
