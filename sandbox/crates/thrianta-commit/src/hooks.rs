//! CMT-06: directories of the project from which the user's git runs hooks. `core.hooksPath`
//! can name any.
//!
//! Git itself is never asked, as it would obey the very settings that this is about. What
//! this reads is less than git's format, and where the two could differ, it finds more.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::File,
    io::Read as _,
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
};

/// Of one file with settings.
const MAX_CONFIG: u64 = 1024 * 1024;
/// Files that include others.
const MAX_FILES: usize = 100;

/// Where the settings of git are that count for a project, on the user's side.
#[derive(Debug, Clone, Copy)]
pub struct Host<'a> {
    /// Its real path.
    pub project: &'a Path,
    pub home: &'a Path,
    /// `$XDG_CONFIG_HOME`
    pub config: &'a Path,
}

/// Below the project, as they are on the host and as the agent wants them. `agents` gives
/// the agent's version of a file of the project, if there is one.
pub fn directories(host: Host<'_>, agents: &dyn Fn(&Path) -> Option<Vec<u8>>) -> BTreeSet<PathBuf> {
    let Host {
        project,
        home,
        config,
    } = host;
    let mut names = BTreeSet::new();
    let mut files = vec![
        home.join(".gitconfig"),
        config.join("git/config"),
        PathBuf::from("/etc/gitconfig"),
    ];
    let git = git_directory(project);
    for dir in [Some(project.join(".git")), git.0, git.1]
        .into_iter()
        .flatten()
    {
        files.extend([dir.join("config"), dir.join("config.worktree")]);
        // Links in the place of the usual directory.
        names.insert(dir.join("hooks"));
    }
    let mut seen = BTreeSet::new();
    while let Some(file) = files.pop() {
        if seen.len() >= MAX_FILES || !seen.insert(file.clone()) {
            continue;
        }
        let agents = below(&file, project).and_then(|f| agents(&f));
        for raw in [read(&file), agents].into_iter().flatten() {
            for (what, value) in settings(&raw) {
                let path = expand(&value, home);
                match what {
                    Setting::Hooks => {
                        names.insert(project.join(path));
                    }
                    Setting::Include => {
                        files.push(file.parent().unwrap_or(Path::new("/")).join(path));
                    }
                }
            }
        }
    }
    let mut all = BTreeSet::new();
    for name in names {
        let Some(name) = below(&name, project) else {
            // Outside, unless a link leads back.
            let real = name.canonicalize();
            all.extend(real.ok().and_then(|real| below(&real, project)));
            continue;
        };
        let real = project.join(&name).canonicalize();
        all.extend(real.ok().and_then(|real| below(&real, project)));
        all.insert(name);
    }
    all
}

/// In a worktree or a submodule, `.git` is a file that names the directory. That one can
/// name another, which all worktrees share.
fn git_directory(project: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let named = |file: &Path, start: &[u8], from: &Path| {
        let raw = read(file)?;
        let line = raw.split(|b| *b == b'\n').next()?;
        let name = line.strip_prefix(start)?.trim_ascii();
        Some(from.join(OsStr::from_bytes(name)))
    };
    let own = named(&project.join(".git"), b"gitdir:", project);
    let shared = own
        .as_ref()
        .and_then(|dir| named(&dir.join("commondir"), b"", dir));
    (own, shared)
}

fn read(file: &Path) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    // Not a pipe that nobody writes to.
    let file = Some(file).filter(|f| f.is_file())?;
    File::open(file)
        .ok()?
        .take(MAX_CONFIG)
        .read_to_end(&mut raw)
        .ok()?;
    Some(raw)
}

/// Relative to the project. `None` outside of it. Empty for all of it: then git runs a
/// `pre-commit` at the top ([`crate::content::runs`]).
fn below(path: &Path, project: &Path) -> Option<PathBuf> {
    let mut at = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                at.pop();
            }
            Component::CurDir => {}
            c => at.push(c),
        }
    }
    let below = at.strip_prefix(project).ok()?;
    Some(below.to_owned())
}

fn expand(value: &[u8], home: &Path) -> PathBuf {
    let whole = Path::new(OsStr::from_bytes(value));
    match whole.strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => whole.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Setting {
    Hooks,
    Include,
}

/// Every `hooksPath`, and every `path` of a section `include` or `includeIf`, whatever its
/// condition is.
fn settings(raw: &[u8]) -> Vec<(Setting, Vec<u8>)> {
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let mut out = Vec::new();
    let mut section = Vec::new();
    let mut rest = raw.iter().copied().peekable();
    while let Some(b) = rest.next() {
        match b {
            // To the end of the line, also behind a backslash.
            b'#' | b';' => while rest.next().is_some_and(|b| b != b'\n') {},
            b'[' => section = section_name(&mut rest),
            b if b.is_ascii_whitespace() => {}
            first => {
                let mut name = vec![first];
                while let Some(b) = rest.next_if(|b| !matches!(b, b'=' | b'\n')) {
                    name.push(b);
                }
                // Without `=` it is a switch, and no path.
                if rest.next() != Some(b'=') {
                    continue;
                }
                let value = value(&mut rest);
                let setting = match name.trim_ascii().to_ascii_lowercase().as_slice() {
                    b"hookspath" => Setting::Hooks,
                    b"path" if section.starts_with(b"include") => Setting::Include,
                    _ => continue,
                };
                // Since git 2.52.
                let value = value.strip_prefix(b":(optional)").unwrap_or(&value);
                out.push((setting, value.to_vec()));
            }
        }
    }
    out
}

/// In lower case, and without its second part, as in `[includeIf "gitdir:x"]`.
fn section_name(rest: &mut impl Iterator<Item = u8>) -> Vec<u8> {
    let (mut name, mut quoted) = (Vec::new(), false);
    while let Some(b) = rest.next() {
        match b {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                rest.next();
            }
            b']' if !quoted => break,
            b'\n' => break,
            _ => {}
        }
        name.push(b.to_ascii_lowercase());
    }
    let end = |b: &u8| matches!(b, b' ' | b'\t' | b'"' | b'.');
    name.split(end).next().unwrap_or_default().to_vec()
}

/// Without quotes, escapes, and a comment at the end.
fn value(rest: &mut impl Iterator<Item = u8>) -> Vec<u8> {
    let (mut out, mut quoted) = (Vec::new(), false);
    while let Some(b) = rest.next() {
        match b {
            b'\n' => break,
            b'"' => quoted = !quoted,
            b'#' | b';' if !quoted => {
                while rest.next().is_some_and(|b| b != b'\n') {}
                break;
            }
            b'\\' => match rest.next() {
                // The value goes on in the next line.
                Some(b'\n') | None => {}
                Some(b'\r') => {
                    rest.next();
                }
                Some(b'n') => out.push(b'\n'),
                Some(b't') => out.push(b'\t'),
                Some(b'b') => {
                    out.pop();
                }
                Some(b) => out.push(b),
            },
            _ => out.push(b),
        }
    }
    out.trim_ascii().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn cmt06_hooks_path_in_all_its_forms() {
        let of = |raw: &str| {
            let all = settings(raw.as_bytes()).into_iter();
            all.map(|(s, v)| (s, String::from_utf8(v).unwrap()))
                .collect::<Vec<_>>()
        };
        for raw in [
            "[core]\n\thooksPath = tools/hooks\n",
            "[CORE]\nHOOKSPATH=tools/hooks",
            "[core] hooksPath = \"tools/hooks\" # x\n",
            "[core]\r\n  hookspath = tools/\\\nhooks ; y\r\n",
            "[core \"x\"]\nhooksPath = to\"ols/ho\"oks",
        ] {
            let expected = [(Setting::Hooks, "tools/hooks".to_owned())];
            assert_eq!(of(raw), expected, "{raw}");
        }
        assert_eq!(
            of(
                "[includeIf \"gitdir:/x/\"]\npath = ~/a b\n[include]\n path = c\n[user]\npath = d\n"
            ),
            [
                (Setting::Include, "~/a b".to_owned()),
                (Setting::Include, "c".to_owned())
            ]
        );
        assert_eq!(of("[core]\n; hooksPath = x\nhooksPath\n[["), []);
        let _ = settings(&[b'\\'; 1000]);
        // What an earlier version of this missed.
        for raw in [
            "[core]\nhooksPath = :(optional).hooks",
            "[core]\n# a comment \\\nhooksPath = .hooks",
            "[core]\nx = 1 ; and one \\\nhooksPath = .hooks",
            "\u{feff}[include]\r\n\tpath = .hooks\r\n",
            "[core \"]\"] hooksPath = .hooks",
            "[a \"]\\\"\"]\nx = \"#[core]\"\n[core]\nhookspath = .hooks",
            "[core]\nbare\nhooksPath = .ho\\\noks",
            "\u{feff}[CORE]\r\n\tHOOKSPATH=.hooks\r\n",
        ] {
            let found = of(raw);
            assert_eq!(found.len(), 1, "{raw}");
            assert_eq!(found[0].1, ".hooks", "{raw}");
        }
    }

    #[test]
    fn cmt06_directories_of_hooks() {
        let base = std::env::temp_dir().join(format!("thr-hooks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (project, home) = (base.join("project"), base.join("home"));
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(project.join("real/hooks")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let project = project.canonicalize().unwrap();
        let config = home.join(".config");
        let of = |agents: &[(&str, &str)]| -> Vec<String> {
            let host = Host {
                project: &project,
                home: &home,
                config: &config,
            };
            let agents = |path: &Path| {
                let mut all = agents.iter();
                let (_, raw) = all.find(|(p, _)| Path::new(p) == path)?;
                Some(raw.as_bytes().to_vec())
            };
            let all = directories(host, &agents).into_iter();
            all.map(|p| p.to_str().unwrap().to_owned()).collect()
        };
        assert_eq!(of(&[]), [".git/hooks"]);
        // The user's own, by a relative path, and in a file that includes itself.
        std::fs::write(
            home.join(".gitconfig"),
            "[include]\npath = more\npath = .gitconfig\n",
        )
        .unwrap();
        std::fs::write(home.join("more"), "[core]\nhooksPath = .githooks\n").unwrap();
        let config = format!("[core]\nhooksPath = {}/a/../linked\n", project.display());
        std::fs::write(project.join(".git/config"), config).unwrap();
        symlink("real/hooks", project.join("linked")).unwrap();
        symlink("../real", project.join(".git/hooks")).unwrap();
        let expected = [".git/hooks", ".githooks", "linked", "real", "real/hooks"];
        assert_eq!(of(&[]), expected);
        // The agent's, one in a file that its settings include, and one outside.
        let agents = [
            (
                ".git/config",
                "[core]\nhooksPath = mine\n[include]\npath = ../x.cfg\n[core]\nhooksPath = /else/x\n",
            ),
            ("x.cfg", "[core]\nhooksPath = other\n"),
            ("unused.cfg", "[core]\nhooksPath = no\n"),
        ];
        let with = |more: &[&str]| {
            let mut all: Vec<String> = expected.iter().chain(more).map(|s| (*s).into()).collect();
            all.sort();
            all
        };
        assert_eq!(of(&agents), with(&["mine", "other"]));

        // A worktree, whose settings are outside of it.
        std::fs::remove_dir_all(project.join(".git")).unwrap();
        std::fs::remove_file(home.join(".gitconfig")).unwrap();
        let main = base.join("main");
        std::fs::create_dir_all(main.join("worktrees/w")).unwrap();
        std::fs::write(project.join(".git"), "gitdir: ../main/worktrees/w\n").unwrap();
        std::fs::write(main.join("worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(main.join("config"), "[core]\nhooksPath = shared\n").unwrap();
        assert_eq!(of(&[]), [".git/hooks", "shared"]);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
