//! `run --task`: the user says what is to be done, and the grant is made from that (IBAC-10,
//! IBAC-36). What comes out can only be less than the grant that would count without it, and
//! the registries that the ceiling allows. The user sees it before anything starts.

use crate::{kind, preset};
use serde::de::DeserializeOwned;
use std::{
    ffi::OsStr,
    fs,
    io::{IsTerminal as _, Write as _, stderr, stdin},
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thrianta_common::{
    escape::escape_str,
    grant::{HostRule, PROJECT, SandboxPath, TaskGrant, TaskKind},
};
use thrianta_engine::Declared;
use thrianta_ibac::{
    classify::Words,
    facts::{Limits, detect, scan},
    files,
    intent::{self, Hints, Intent, MAX_TEXT, TaskClass},
    npmrc::Npmrc,
    rules::{Reported, Task},
    synth::{Inputs, render, synthesize},
};

/// `meet` and Cedar need more than musl reports for the first thread.
const STACK: usize = 8 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Text {
    Here(String),
    File(PathBuf),
}

/// The options of `run` that are about the task.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    text: Option<Text>,
    hints: Hints,
    yes: bool,
}

/// What a sandbox starts with.
pub struct Ready {
    pub grant: String,
    /// For the engine (IR-11).
    pub declared: String,
}

/// The names that an enum has in JSON.
fn named<T: DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(name.into()).ok()
}

/// `src/a` as `/workspace/src/a`.
fn in_project(path: &str) -> Option<SandboxPath> {
    let path = path.strip_prefix("./").unwrap_or(path);
    let full = match path {
        "." | "" => format!("{PROJECT}/"),
        _ if path.starts_with('/') => path.to_owned(),
        _ => format!("{PROJECT}/{path}"),
    };
    let path = SandboxPath::try_from(full).ok()?;
    let inside = path.below_project().is_some();
    inside.then_some(path)
}

impl Options {
    /// `None`: this is no option of these, or its value is wrong.
    pub fn take<'a>(
        &mut self,
        name: &str,
        mut value: impl FnMut() -> Option<&'a OsStr>,
    ) -> Option<()> {
        match name {
            "--yes" if !self.yes => self.yes = true,
            "--task" if self.text.is_none() => {
                self.text = Some(Text::Here(value()?.to_str()?.to_owned()));
            }
            "--task-file" if self.text.is_none() => self.text = Some(Text::File(value()?.into())),
            "--class" if self.hints.class.is_none() => {
                self.hints.class = Some(named(value()?.to_str()?)?);
            }
            "--path" => self.hints.paths.push(in_project(value()?.to_str()?)?),
            "--host" => {
                let host = HostRule::try_from(value()?.to_str()?.to_owned());
                self.hints.hosts.push(host.ok()?);
            }
            "--forbid" => {
                self.hints.forbid.insert(named(value()?.to_str()?)?);
            }
            _ => return None,
        }
        Some(())
    }

    /// Without a task, there is nothing that the others could be about. `--class` says what
    /// `--kind` would.
    pub fn fit(&self, kind: Option<TaskKind>) -> bool {
        match self.text {
            Some(_) => self.hints.class.is_none() || kind.is_none(),
            None => *self == Self::default(),
        }
    }
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |n| n.as_secs())
}

fn text<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn parse(grant: &str) -> Result<TaskGrant, String> {
    TaskGrant::parse(grant.as_bytes()).map_err(text)
}

/// Those hosts of the grant that are the model of an agent we know. What goes there is the
/// work itself.
fn models(grant: &TaskGrant) -> Result<Vec<HostRule>, String> {
    let mut hosts = parse(preset::CLAUDE_CODE)?.net.allow_hosts;
    hosts.retain(|h| grant.net.allow_hosts.contains(h));
    Ok(hosts)
}

fn ready(grant: String, declared: &Declared) -> Result<Ready, String> {
    let declared = serde_json::to_string(declared).map_err(text)?;
    // The daemon would refuse it, and could not say why.
    Declared::parse(&declared).map_err(text)?;
    Ok(Ready { grant, declared })
}

/// A thread that was joined can still count for a moment, and the start forks only with one
/// thread. If there is another after a second, the fork refuses.
fn wait_until_alone() {
    for _ in 0..1000 {
        if fs::read_dir("/proc/self/task").map_or(0, Iterator::count) <= 1 {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// `default`: the grant that counts without a task.
pub fn settle(
    default: String,
    said: Option<TaskKind>,
    options: &Options,
    project: &Path,
) -> Result<Ready, String> {
    if options.text.is_some() {
        let thread = thread::Builder::new().stack_size(STACK);
        let ready = thread::scope(|s| {
            let work = || of_task(&default, said, options, project);
            let thread = thread.spawn_scoped(s, work).map_err(text)?;
            thread.join().map_err(|_| "it failed unexpectedly")?
        });
        wait_until_alone();
        return ready;
    }
    let grant = kind::settle(default, said)?;
    let parsed = parse(&grant)?;
    let mut declared = Declared::nothing(&parsed, now(), thrianta_sys::euid()).map_err(text)?;
    declared.task.model_hosts = models(&parsed)?;
    // NET-06, IR-16: only the one at the top, so that a start without a task reads little.
    let top = Limits {
        depth: 0,
        ..Limits::default()
    };
    // One that cannot be read stays secret.
    declared.npmrc = scan(project, &[], top).map_or_else(|_| Npmrc::default(), |t| Npmrc::of(&t));
    ready(grant, &declared)
}

fn of_task(
    default: &str,
    said: Option<TaskKind>,
    options: &Options,
    project: &Path,
) -> Result<Ready, String> {
    let at = |path: &Path| format!("{}: ", path.display());
    let words = match &options.text {
        Some(Text::Here(words)) => words.clone(),
        Some(Text::File(path)) => {
            let raw = files::trusted(path, project, MAX_TEXT);
            let raw = raw.map_err(|e| format!("{}{e}", at(path)))?;
            let raw = raw.ok_or(format!("{}there is no such file", at(path)))?;
            String::from_utf8(raw).map_err(|_| "the task is not UTF-8")?
        }
        None => return Err("there is no task".into()),
    };
    let default = parse(default)?;
    // LCH-19: a class says it as well.
    let kind = match options.hints.class {
        Some(TaskClass::Review) => TaskKind::Review,
        Some(_) => TaskKind::Change,
        None => kind::choose(&default, said)?,
    };
    let mut hints = options.hints.clone();
    if hints.class.is_none() {
        hints.kind = Some(match kind {
            TaskKind::Review => intent::TaskKind::Review,
            TaskKind::Change => intent::TaskKind::Change,
        });
    }
    let intent = Intent::declare(words, now(), thrianta_sys::euid(), hints).map_err(text)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.ok_or("HOME is not set")?;
    let ceiling = files::ceiling(&home, project, &default)
        .map_err(|e| format!("{}{e}", at(&home.join(files::CEILING))))?;
    let mentioned = intent.mentioned().into_iter().chain(intent.hinted());
    let named: Vec<_> = mentioned.collect();
    let tree =
        scan(project, &named, Limits::default()).map_err(|e| format!("{}{e}", at(project)))?;
    let facts = detect(&tree);
    let mut proposal = synthesize(&Inputs {
        intent: &intent,
        classification: &Words::shipped().map_err(text)?.classify(&intent),
        facts: &facts,
        default: &default,
        ceiling: Some(&ceiling),
        profile: None,
    })
    .map_err(text)?;
    if options.yes {
        proposal.accept_unflagged().map_err(text)?;
    }
    // Everything in it is escaped there (SEC-14).
    let review = proposal.review(&default);
    stderr().write_all(review.as_bytes()).map_err(text)?;
    if !options.yes {
        if !(stdin().is_terminal() && stderr().is_terminal()) {
            return Err(
                "nobody is at a terminal to agree to these rules. --yes does it beforehand".into(),
            );
        }
        let mut failed = None;
        let picked = proposal.accept(|offer| {
            let host = escape_str(&offer.host.to_string());
            let answer = match failed {
                None => kind::confirm(&format!("Allow {host} as well (yes or no)? ")),
                Some(_) => Ok(false),
            };
            answer.unwrap_or_else(|e| {
                failed = Some(e);
                false
            })
        });
        picked.map_err(text)?;
        if let Some(e) = failed {
            return Err(e);
        }
        if !kind::confirm("Start the agent with these rules (yes or no)? ")? {
            return Err("the agent was not started".into());
        }
    }
    let grant = kind::settle(render(&proposal.grant).map_err(text)?, Some(kind))?;
    let parsed = parse(&grant)?;
    let mut task = Task::new(
        &intent,
        &proposal,
        &parsed,
        &default,
        &facts,
        None,
        Reported::default(),
    );
    task.model_hosts = models(&parsed)?;
    let npmrc = Npmrc::of(&tree);
    let declared = Declared {
        intent,
        task,
        npmrc,
    };
    ready(grant, &declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(args: &[&str]) -> Option<Options> {
        let mut options = Options::default();
        let mut it = args.iter();
        while let Some(name) = it.next() {
            options.take(name, || it.next().map(OsStr::new))?;
        }
        Some(options)
    }

    #[test]
    fn ibac10_the_options_of_a_task() {
        let all = options(&[
            "--task",
            "fix a",
            "--path",
            "src/",
            "--path",
            "./b",
            "--host",
            "a.example:443",
            "--forbid",
            "deletes",
            "--class",
            "fix",
            "--yes",
        ]);
        let all = all.unwrap();
        assert!(all.yes && all.fit(None) && !all.fit(Some(TaskKind::Change)));
        let paths: Vec<_> = all.hints.paths.iter().map(SandboxPath::as_str).collect();
        assert_eq!(paths, ["/workspace/src/", "/workspace/b"]);
        for bad in [
            &["--task"][..],
            &["--task", "a", "--task", "b"],
            &["--task", "a", "--task-file", "b"],
            &["--path", "/etc"],
            &["--path", "../a"],
            &["--host", "a"],
            &["--class", "all"],
            &["--forbid", "all"],
            &["--yes", "--yes"],
            &["--other"],
        ] {
            assert!(options(bad).is_none(), "{bad:?}");
        }
        assert!(options(&[]).unwrap().fit(Some(TaskKind::Review)));
        // It would look as if it had counted.
        assert!(!options(&["--path", "a"]).unwrap().fit(None));
        assert!(!options(&["--yes"]).unwrap().fit(None));
    }

    /// INV-3, IBAC-34: never more than without a task, but for registries.
    #[test]
    fn ibac36_a_task_gives_less() {
        let dir = std::env::temp_dir().join(format!("thrianta-task-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/a.rs"), "").unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        let settle = |args: &[&str], said| {
            let options = options(args).unwrap();
            let made = settle(preset::CLAUDE_CODE.into(), said, &options, &dir)?;
            let grant = parse(&made.grant)?;
            Ok::<_, String>((grant, Declared::parse(&made.declared).map_err(text)?))
        };
        let shipped = parse(preset::CLAUDE_CODE).unwrap();
        let change = Some(TaskKind::Change);

        let (grant, declared) = settle(
            &["--task", "fix src/a.rs", "--path", "src/", "--yes"],
            change,
        )
        .unwrap();
        assert_eq!(grant.task.kind, Some(TaskKind::Change));
        let write: Vec<_> = grant.fs.write.iter().map(SandboxPath::as_str).collect();
        // The second is where cargo builds.
        assert_eq!(write, ["/workspace/src/", "/workspace/target/"]);
        assert!(declared.task.declared);
        assert_eq!(declared.task.model_hosts, shipped.net.allow_hosts);
        assert_eq!(declared.task.hosts, grant.net.allow_hosts);
        assert_eq!(declared.intent.text, "fix src/a.rs");

        let (grant, _) = settle(
            &["--task", "look at src", "--class", "review", "--yes"],
            None,
        )
        .unwrap();
        assert!(grant.fs.write.is_empty() && grant.fs.ask.is_empty());
        assert_eq!(grant.task.kind, Some(TaskKind::Review));

        // Without one, nothing is said about a scope.
        std::fs::write(dir.join(".npmrc"), "save-exact=true\n").unwrap();
        std::fs::write(dir.join("src/.npmrc"), "save-exact=true\n").unwrap();
        let (grant, declared) = settle(&[], change).unwrap();
        let plain = |d: &Declared| serde_json::to_value(&d.npmrc).unwrap()["plain"].clone();
        assert_eq!(plain(&declared), serde_json::json!(["/workspace/.npmrc"]));
        assert_eq!(grant.fs, shipped.fs);
        assert!(!declared.task.declared);
        assert_eq!(declared.task.model_hosts, shipped.net.allow_hosts);

        // IR-16: with a task, all of them. No link is followed.
        std::fs::remove_file(dir.join(".npmrc")).unwrap();
        std::os::unix::fs::symlink("src/.npmrc", dir.join(".npmrc")).unwrap();
        let (_, with) = settle(&["--task", "fix it", "--yes"], change).unwrap();
        assert_eq!(plain(&with), serde_json::json!(["/workspace/src/.npmrc"]));
        let (_, without) = settle(&[], change).unwrap();
        assert!(without.npmrc.is_empty());

        // Nobody is at a terminal in a test, so nobody has agreed.
        assert!(settle(&["--task", "fix it"], change).is_err());
        assert!(settle(&["--task", "fix it", "--yes"], None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
