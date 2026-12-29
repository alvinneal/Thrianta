//! CMT-06: the directories that git takes hooks from. Git is not run to find
//! out, as it would obey the same config.
//!
//! What this reads wrongly can only make it miss a directory of the agent's
//! config, and a change of that config is sensitive by itself.

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
};

/// Git's own limit for includes in includes is 10.
const MAX_FILES: usize = 50;

/// Reads a file, by its absolute path.
pub type Open<'a> = &'a dyn Fn(&Path) -> Option<Vec<u8>>;

/// Where the config and the hooks of the project are: `.git`, or for a worktree
/// or submodule the directories that its `.git` file leads to.
fn directories(project: &Path, open: Open<'_>) -> (PathBuf, PathBuf) {
    let own = project.join(".git");
    let own = match open(&own) {
        Some(text) => match text.trim_ascii().strip_prefix(b"gitdir:") {
            Some(to) => normal(&project.join(path(to.trim_ascii()))),
            None => own,
        },
        None => own,
    };
    let common = open(&own.join("commondir")).map_or_else(
        || own.clone(),
        |to| normal(&own.join(path(to.trim_ascii()))),
    );
    (own, common)
}

/// All directories that hooks can come from, by their absolute paths. `more`
/// are config files besides those of the project.
pub fn hook_directories(
    project: &Path,
    home: &Path,
    more: &[PathBuf],
    open: Open<'_>,
) -> Vec<PathBuf> {
    let (own, common) = directories(project, open);
    let mut found = vec![common.join("hooks")];
    let mut todo = vec![
        common.join("config"),
        common.join("config.worktree"),
        own.join("config.worktree"),
    ];
    todo.extend_from_slice(more);
    let mut read = 0;
    while let Some(file) = todo.get(read).cloned() {
        read = read.saturating_add(1);
        let Some(text) = open(&file) else { continue };
        for (section, key, value) in settings(&text) {
            // `~/x`; and since 2.52 `:(optional)x`.
            let value = value.strip_prefix(b":(optional)").unwrap_or(&value);
            let value = value
                .strip_prefix(b"~/")
                .map_or_else(|| path(value).to_owned(), |rest| home.join(path(rest)));
            match (section.as_slice(), key.as_slice()) {
                (b"core", b"hookspath") => found.push(normal(&project.join(value))),
                // `includeIf` also if its condition does not hold now.
                (b"include" | b"includeif", b"path") if todo.len() < MAX_FILES => {
                    let next = normal(&file.parent().unwrap_or(project).join(value));
                    if !todo.contains(&next) {
                        todo.push(next);
                    }
                }
                _ => {}
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

/// Without `.` and `..`, going by the text alone.
fn normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Section, name and value, the first two in lower case. A section is without
/// its second part, as in `[includeIf "gitdir:x"]`.
fn settings(text: &[u8]) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    let mut all = Vec::new();
    let mut section = Vec::new();
    let mut rest = text.iter().copied().peekable();
    while let Some(b) = rest.next() {
        match b {
            b'#' | b';' => while rest.next().is_some_and(|b| b != b'\n') {},
            b'[' => {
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
                section = name.split(end).next().unwrap_or_default().to_vec();
            }
            b if b.is_ascii_whitespace() => {}
            first => {
                let mut name = vec![first];
                while let Some(b) = rest.next_if(|b| !matches!(b, b'=' | b'\n')) {
                    name.push(b);
                }
                // Without `=` it is a switch, and no path.
                if rest.next() == Some(b'=') {
                    let name = name.trim_ascii().to_ascii_lowercase();
                    all.push((section.clone(), name, value(&mut rest)));
                }
            }
        }
    }
    all
}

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
    use std::collections::HashMap;

    fn hooks(files: &[(&str, &str)]) -> Vec<String> {
        let files: HashMap<_, _> = files.iter().map(|(p, t)| (PathBuf::from(p), *t)).collect();
        let open = |p: &Path| files.get(p).map(|t| t.as_bytes().to_vec());
        let more = [PathBuf::from("/home/u/.gitconfig")];
        let all = hook_directories(Path::new("/p"), Path::new("/home/u"), &more, &open);
        let text = |p: PathBuf| p.to_str().unwrap().to_owned();
        all.into_iter().map(text).collect()
    }

    #[test]
    fn cmt06_every_spelling_of_hookspath() {
        for config in [
            "[core]\nhooksPath = .hooks",
            "\u{feff}[CORE]\r\n\tHOOKSPATH=.hooks\r\n",
            "[core] hooksPath = \".hooks\" # x",
            "[core]\n  hooksPath = ./x/../.hooks ; x",
            "[core]\nbare\nhooksPath = .ho\\\noks",
            "[a \"]\\\"\"]\nx = \"#[core]\"\n[core]\nhookspath = /p/.hooks",
            "[core]\nhooksPath = other\nhooksPath = .hooks",
            "[core]\nhooksPath = :(optional).hooks",
        ] {
            let found = hooks(&[("/p/.git/config", config)]);
            assert!(found.contains(&"/p/.hooks".into()), "{config:?}: {found:?}");
        }
        for config in [
            "",
            "[core]\n#hooksPath = .hooks",
            "[x]\nhooksPath = .hooks",
            "[core]\nhooksPath",
        ] {
            let found = hooks(&[("/p/.git/config", config)]);
            assert_eq!(found, ["/p/.git/hooks"], "{config:?}");
        }
    }

    #[test]
    fn cmt06_every_file_that_can_name_it() {
        let one = "[core]\nhooksPath = h";
        for files in [
            &[("/p/.git/config.worktree", one)][..],
            &[("/home/u/.gitconfig", one)],
            &[
                ("/p/.git/config", "[include]\npath = ../more"),
                ("/p/more", one),
            ],
            &[
                ("/p/.git/config", "[includeIf \"onbranch:x\"]\npath = ~/x"),
                ("/home/u/x", one),
            ],
            &[
                ("/p/.git/config", "[include]\npath = config\npath = a"),
                ("/p/.git/a", one),
            ],
            // A submodule, and a worktree.
            &[
                ("/p/.git", "gitdir: ../q/.git/modules/p\n"),
                ("/q/.git/modules/p/config", one),
            ],
            &[
                ("/p/.git", "gitdir: /q/.git/worktrees/p"),
                ("/q/.git/worktrees/p/commondir", "../..\n"),
                ("/q/.git/config", one),
            ],
        ] {
            let found = hooks(files);
            assert!(found.contains(&"/p/h".into()), "{files:?}: {found:?}");
        }
    }
}
