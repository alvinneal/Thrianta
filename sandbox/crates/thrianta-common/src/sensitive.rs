//! CMT-06: files of a project that make the user's machine run something, often
//! without a word: git hooks and settings, CI, editor tasks, build files.

/// Each applies in every directory, not only at the top, and to everything
/// below it. The first that matches gives the name.
const PATHS: [&str; 18] = [
    ".git/hooks",
    ".git/config",
    ".git",
    // Hooks outside of .git. Phase 5 adds the directory that `core.hooksPath` names.
    ".husky",
    ".pre-commit-config.yaml",
    "lefthook.yml",
    ".github/workflows",
    ".gitlab-ci.yml",
    ".circleci",
    ".envrc",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".idea",
    // `make` takes any of the three.
    "GNUmakefile",
    "makefile",
    "Makefile",
    // For any change. Phase 5 looks at `scripts` and `[build-system]` only.
    "package.json",
    "pyproject.toml",
];

/// Which entry makes `path` sensitive. `path` is below the project; its bytes
/// are the agent's. `extra` is `commit.extra_sensitive` of the grant.
///
/// What is no directory is also sensitive in the place of a directory that
/// leads to an entry: a symlink `.vscode` can lead to a `tasks.json` elsewhere.
#[must_use]
pub fn kind<'a>(path: &[u8], directory: bool, extra: &'a [String]) -> Option<&'a str> {
    let path: Vec<&[u8]> = path
        .split(|b| *b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    // `whole`: the path has all of the entry. Otherwise it ends before that.
    let starts = |at: &[&[u8]], entry: &str, whole: bool| {
        let mut names = entry.split('/');
        let same = at.iter().zip(&mut names).all(|(a, b)| *a == b.as_bytes());
        same && !at.is_empty() && names.next().is_none() == whole
    };
    let find = |whole| {
        let anywhere = |entry: &str| {
            let mut from = (0..path.len()).filter_map(|n| path.get(n..));
            from.any(|p| starts(p, entry, whole))
        };
        let built_in = PATHS.into_iter().find(|e| anywhere(e));
        built_in.or_else(|| {
            let mut extra = extra.iter().map(String::as_str);
            extra.find(|e| starts(&path, e, whole))
        })
    };
    find(true).or_else(|| if directory { None } else { find(false) })
}

#[cfg(test)]
mod tests {
    #[test]
    fn cmt06_sensitive_paths() {
        let extra = ["deploy/run.sh".to_owned(), "infra".to_owned()];
        let kind = |p: &str, dir| super::kind(p.as_bytes(), dir, &extra);
        for (path, name) in [
            (".git/hooks/pre-commit", ".git/hooks"),
            (".git/config", ".git/config"),
            (".git/index", ".git"),
            // A worktree or submodule: names another directory.
            (".git", ".git"),
            ("vendor/x/.git/config", ".git/config"),
            (".husky/pre-commit", ".husky"),
            ("web/.husky/_/h", ".husky"),
            (".husky", ".husky"),
            (".pre-commit-config.yaml", ".pre-commit-config.yaml"),
            ("lefthook.yml", "lefthook.yml"),
            (".git/modules/x/config", ".git"),
            (".github/workflows/ci.yml", ".github/workflows"),
            (".gitlab-ci.yml", ".gitlab-ci.yml"),
            (".circleci/config.yml", ".circleci"),
            ("a/.envrc", ".envrc"),
            (".vscode/tasks.json", ".vscode/tasks.json"),
            (".idea/x", ".idea"),
            ("Makefile", "Makefile"),
            ("GNUmakefile", "GNUmakefile"),
            ("packages/a/package.json", "package.json"),
            ("deploy/run.sh", "deploy/run.sh"),
            ("infra/x", "infra"),
            // Symlinks and files in the place of a directory.
            (".vscode", ".vscode/tasks.json"),
            ("a/.github", ".github/workflows"),
            ("deploy", "deploy/run.sh"),
        ] {
            assert_eq!(kind(path, false), Some(name), "{path}");
        }
        for path in [
            "",
            "src/main.rs",
            ".gitignore",
            ".git2/config",
            ".huskyx/pre-commit",
            "lefthook.yml.md",
            "x.git/config",
            ".github/CODEOWNERS",
            ".vscode/launch.json",
            "Makefile.am",
            "a/deploy/run.sh",
            "git/hooks/x",
        ] {
            assert_eq!(kind(path, false), None, "{path}");
        }
        for path in [".vscode", ".github", "deploy", "a"] {
            assert_eq!(kind(path, true), None, "{path}");
        }
        for path in [".git", ".git/hooks", ".github/workflows"] {
            assert!(kind(path, true).is_some(), "{path}");
        }
        assert_eq!(super::kind(b"\xff/.git/\xfe", false, &[]), Some(".git"));
        assert_eq!(super::kind(b".git\xff", false, &[]), None);
    }
}
