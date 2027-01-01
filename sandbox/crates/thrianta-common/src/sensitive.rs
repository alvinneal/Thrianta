//! CMT-06: files of a project that make the user's machine run something, often
//! without a word: git hooks and settings, CI, editor tasks, build files, and what
//! other agents obey.

use crate::request::Runs;

/// Each applies in every directory, not only at the top, and to everything
/// below it. The first that matches gives the name. Upper and lower case are the same: on a
/// Mac, and in some directories on Linux, `.VSCODE` is `.vscode`.
const PATHS: [&str; 71] = [
    ".git/hooks",
    ".git/config",
    ".git",
    // Hooks outside of .git. Whoever knows the project adds what `core.hooksPath` names.
    ".husky",
    ".pre-commit-config.yaml",
    ".github/workflows",
    ".gitlab-ci.yml",
    ".circleci",
    ".envrc",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".vscode/launch.json",
    ".idea",
    // `initializeCommand` in it runs on the host, and not in the container.
    ".devcontainer",
    ".devcontainer.json",
    "GNUmakefile",
    "Makefile",
    "setup.py",
    // A project can be a home directory, or be copied to one.
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".ssh",
    // Settings that make an agent on the host run commands.
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex",
    // What the next agent obeys without a word.
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.override.md",
    "GEMINI.md",
    ".cursorrules",
    ".cursor/rules",
    ".github/copilot-instructions.md",
    // Packages run code when they are installed or built.
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    ".cargo/config",
    "go.mod",
    "go.sum",
    "go.work",
    "requirements.txt",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    ".npmrc",
    ".yarnrc.yml",
    ".yarnrc",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
    PACKAGE,
    PYPROJECT,
];
/// Only some of their parts name commands ([`Runs::SameParts`]).
const PACKAGE: &str = "package.json";
const PYPROJECT: &str = "pyproject.toml";
/// What [`Runs::Hooks`] is called.
const HOOKS: &str = "core.hooksPath";

/// Tools with git hooks that read a file under many names. The name that stands for all, how
/// they begin (also with a dot before it), and how they end.
const FAMILIES: [(&str, &[&str], &[&str]); 3] = [
    (
        "lefthook.yml",
        &["lefthook", "lefthook-local"],
        &[".yml", ".yaml", ".toml", ".json", ".jsonc"],
    ),
    (
        "simple-git-hooks",
        &["simple-git-hooks"],
        &[".js", ".cjs", ".mjs", ".json"],
    ),
    (
        ".huskyrc",
        &["huskyrc", "husky.config"],
        &["", ".js", ".cjs", ".json", ".yml", ".yaml"],
    ),
];

fn family(name: &[u8]) -> Option<&'static str> {
    let name = name.strip_prefix(b".").unwrap_or(name).to_ascii_lowercase();
    let one = |(_, stems, ends): &&(&str, &[&str], &[&str])| {
        stems.iter().any(|s| {
            name.strip_prefix(s.as_bytes())
                .is_some_and(|rest| ends.iter().any(|e| rest == e.as_bytes()))
        })
    };
    FAMILIES.iter().find(one).map(|(all, ..)| *all)
}

/// Which entry makes `path` sensitive. `path` is below the project; its bytes
/// are the agent's. `extra` is `commit.extra_sensitive` of the grant.
///
/// What is no directory is also sensitive in the place of a directory that
/// leads to an entry: a symlink `.vscode` can lead to a `tasks.json` elsewhere.
#[must_use]
pub fn kind<'a>(path: &[u8], directory: bool, extra: &'a [String], runs: Runs) -> Option<&'a str> {
    let path: Vec<&[u8]> = path
        .split(|b| *b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    // `whole`: the path has all of the entry. Otherwise it ends before that.
    let starts = |at: &[&[u8]], entry: &str, whole: bool| {
        let mut names = entry.split('/');
        let same = at
            .iter()
            .zip(&mut names)
            .all(|(a, b)| a.eq_ignore_ascii_case(b.as_bytes()));
        same && !at.is_empty() && names.next().is_none() == whole
    };
    let find = |whole| {
        let anywhere = |entry: &str| {
            let mut from = (0..path.len()).filter_map(|n| path.get(n..));
            from.any(|p| starts(p, entry, whole))
        };
        let same = |e: &str| runs == Runs::SameParts && [PACKAGE, PYPROJECT].contains(&e);
        let built_in = PATHS.into_iter().find(|e| !same(e) && anywhere(e));
        built_in.or_else(|| {
            let mut extra = extra.iter().map(String::as_str);
            extra.find(|e| starts(&path, e, whole))
        })
    };
    if runs == Runs::Hooks {
        return Some(HOOKS);
    }
    find(true)
        .or_else(|| path.iter().find_map(|n| family(n)))
        .or_else(|| if directory { None } else { find(false) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmt06_sensitive_paths() {
        let extra = ["deploy/run.sh".to_owned(), "infra".to_owned()];
        let kind = |p: &str, dir| super::kind(p.as_bytes(), dir, &extra, Runs::ByPath);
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
            (".config/lefthook-local.jsonc", "lefthook.yml"),
            (".lefthook.toml", "lefthook.yml"),
            ("simple-git-hooks.cjs", "simple-git-hooks"),
            (".simple-git-hooks.json", "simple-git-hooks"),
            (".huskyrc", ".huskyrc"),
            (".devcontainer/api/devcontainer.json", ".devcontainer"),
            (".devcontainer.json", ".devcontainer.json"),
            ("dotfiles/.zshenv", ".zshenv"),
            (".ssh/config", ".ssh"),
            ("setup.py", "setup.py"),
            ("husky.config.js", ".huskyrc"),
            ("sub/CLAUDE.md", "CLAUDE.md"),
            ("AGENTS.md", "AGENTS.md"),
            (
                ".github/copilot-instructions.md",
                ".github/copilot-instructions.md",
            ),
            (".claude/settings.local.json", ".claude/settings.local.json"),
            ("a/.claude/hooks/x.sh", ".claude/hooks"),
            (".codex/config.toml", ".codex"),
            (".cursor/rules/x.mdc", ".cursor/rules"),
            ("a/b/Cargo.toml", "Cargo.toml"),
            ("go.mod", "go.mod"),
            ("web/pnpm-lock.yaml", "pnpm-lock.yaml"),
            (".git/modules/x/config", ".git"),
            (".github/workflows/ci.yml", ".github/workflows"),
            (".gitlab-ci.yml", ".gitlab-ci.yml"),
            (".circleci/config.yml", ".circleci"),
            ("a/.envrc", ".envrc"),
            (".vscode/tasks.json", ".vscode/tasks.json"),
            (".idea/x", ".idea"),
            ("Makefile", "Makefile"),
            ("GNUmakefile", "GNUmakefile"),
            (".vscode/launch.json", ".vscode/launch.json"),
            ("packages/a/package.json", "package.json"),
            ("deploy/run.sh", "deploy/run.sh"),
            ("infra/x", "infra"),
            (".VSCode/Tasks.json", ".vscode/tasks.json"),
            ("claude.md", "CLAUDE.md"),
            (".GIT/hooks/x", ".git/hooks"),
            ("makefile", "Makefile"),
            ("Lefthook.YML", "lefthook.yml"),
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
            "lefthook",
            "lefthook-locals.yml",
            "simple-git-hooks",
            ".claude/notes.md",
            ".claude/settings.json.md",
            "docs/CLAUDE.md.txt",
            "Cargo.toml.orig",
            "x.git/config",
            ".github/CODEOWNERS",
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
        assert_eq!(
            super::kind(b"\xff/.git/\xfe", false, &[], Runs::ByPath),
            Some(".git")
        );
        assert_eq!(super::kind(b".git\xff", false, &[], Runs::ByPath), None);
    }

    #[test]
    fn cmt06_by_content() {
        let extra = ["web/package.json".to_owned()];
        let kind = |p: &str, runs| super::kind(p.as_bytes(), false, &extra, runs);
        for path in ["package.json", "a/pyproject.toml"] {
            assert!(kind(path, Runs::ByPath).is_some(), "{path}");
            assert_eq!(kind(path, Runs::SameParts), None, "{path}");
        }
        // It takes nothing else back.
        assert_eq!(
            kind("web/package.json", Runs::SameParts),
            Some("web/package.json")
        );
        assert_eq!(kind(".husky/package.json", Runs::SameParts), Some(".husky"));
        assert_eq!(kind("Makefile", Runs::SameParts), Some("Makefile"));
        assert_eq!(kind("tools/x", Runs::Hooks), Some("core.hooksPath"));
        assert_eq!(kind("tools/x", Runs::ByPath), None);
    }
}
