//! IBAC-41: what kind of file a path names. By the name alone, so a hint and no proof.

use crate::{facts, shell::canonical};
use serde::{Deserialize, Serialize};
use thrianta_common::grant::{AGENT_HOME, PROJECT};

macro_rules! path_classes {
    ($($(#[$doc:meta])* $name:ident = $bit:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum PathClass { $($(#[$doc])* $name = $bit),+ }
        impl PathClass {
            pub const ALL: &'static [Self] = &[$(Self::$name),+];
        }
    };
}

path_classes! {
    Source = 1,
    Test = 2,
    Docs = 4,
    /// Names dependencies.
    Manifest = 8,
    Lock = 16,
    /// Says where packages come from.
    Registry = 32,
    Ci = 64,
    /// Git runs something from it.
    Hooks = 128,
    Git = 256,
    /// Run when a shell starts or a directory is entered.
    Shell = 512,
    Editor = 1024,
    /// Agents obey it.
    Instructions = 2048,
    Secret = 4096,
    /// Downloaded or built.
    Output = 8192,
    Config = 16384,
    /// An agent on the user's machine runs commands from it.
    AgentConfig = 32768,
    /// Runs by itself when the project is built, tested or documented.
    Build = 65536,
    /// The next build downloads and runs what it names, or runs it itself.
    Wrapper = 131_072,
    /// Tells git which filters to run, or which other repositories to fetch.
    GitSettings = 262_144,
    /// Commands that run on a short word of the user, as those of a `Makefile` do, or in a
    /// container that can have the user's files.
    Runner = 524_288,
}

/// A path can have more than one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Classes(u32);

impl Classes {
    #[must_use]
    pub fn has(self, class: PathClass) -> bool {
        self.0 & class as u32 != 0
    }

    pub fn iter(self) -> impl Iterator<Item = PathClass> {
        PathClass::ALL.iter().copied().filter(move |c| self.has(*c))
    }

    fn add(&mut self, class: PathClass) {
        self.0 |= class as u32;
    }

    /// Of an absolute path in the sandbox. What the system or a dependency brings
    /// is no secret: every program that uses TLS reads some `.pem`.
    #[must_use]
    pub fn of(path: &[u8]) -> Self {
        let path = canonical(&String::from_utf8_lossy(path));
        let inside = |dir: &str| {
            let rest = path.strip_prefix(dir)?;
            rest.strip_prefix('/')
        };
        let mut all = Self::default();
        let Some(below) = inside(PROJECT) else {
            let home = inside(AGENT_HOME).is_some_and(|rest| secret(rest, facts::name(rest)));
            // The variables of a process.
            if home || path.starts_with("/proc/") && path.ends_with("/environ") {
                all.add(PathClass::Secret);
            }
            return all;
        };
        let mut before = "";
        for name in below.split('/') {
            all.by_name(before, name);
            before = name;
        }
        let name = facts::name(below);
        if all.has(PathClass::Output) {
            return Self(PathClass::Output as u32);
        }
        if all.has(PathClass::Git) {
            return all;
        }
        for (class, yes) in [
            (PathClass::Secret, secret(below, name)),
            (PathClass::Registry, facts::names_registries(below)),
            (PathClass::Manifest, facts::is_manifest(name)),
            (PathClass::Lock, facts::is_lock(name)),
            (PathClass::Test, facts::is_test(below)),
            (PathClass::Docs, facts::is_doc(below)),
            (PathClass::Build, builds(below, name)),
            (PathClass::Wrapper, wraps(below, name)),
        ] {
            if yes {
                all.add(class);
            }
        }
        if all.0 == 0 {
            all.add(if facts::is_code(name) {
                PathClass::Source
            } else {
                PathClass::Config
            });
        }
        all
    }

    fn by_name(&mut self, before: &str, name: &str) {
        let class = match (before, name) {
            (".git", "hooks" | "config") => PathClass::Hooks,
            (".config", "lefthook.yml") => PathClass::Hooks,
            (".github", "workflows" | "actions") => PathClass::Ci,
            _ if facts::agent_runs(before, name) => PathClass::AgentConfig,
            (".github", "copilot-instructions.md") => PathClass::Instructions,
            (".vscode", "tasks.json" | "settings.json" | "launch.json") => PathClass::Editor,
            (_, ".git") => PathClass::Git,
            (_, ".idea" | ".devcontainer" | ".devcontainer.json") => PathClass::Editor,
            (
                _,
                ".bashrc" | ".bash_profile" | ".bash_login" | ".bash_logout" | ".bash_aliases"
                | ".profile" | ".zshrc" | ".zshenv" | ".zprofile" | ".zlogin" | ".zlogout"
                | ".kshrc" | "config.fish" | ".envrc",
            ) => PathClass::Shell,
            (_, ".gitattributes" | ".gitmodules") => PathClass::GitSettings,
            _ if runs(name) => PathClass::Runner,
            _ if facts::CI.contains(&name) => PathClass::Ci,
            _ if facts::HOOKS.contains(&name) => PathClass::Hooks,
            _ if facts::INSTRUCTIONS.contains(&name) => PathClass::Instructions,
            _ if !facts::walks(name) => PathClass::Output,
            _ => return,
        };
        self.add(class);
        // `.envrc` is both.
        if name == ".envrc" {
            self.add(PathClass::Hooks);
        }
    }
}

/// Programs with a fixed name that a tool finds and runs. `Makefile`, whose commands run
/// only on a word of the user, is in the list of the sandbox (CMT-06).
fn builds(path: &str, name: &str) -> bool {
    match name {
        "setup.py" | "build.rs" | "conftest.py" | "Directory.Build.targets" => true,
        // PHP takes it into every page.
        ".user.ini" => true,
        // Of Sphinx.
        "conf.py" => facts::is_doc(path),
        _ => false,
    }
}

/// Of Docker and Podman, just and Task. Also as "Dockerfile.dev" and "api.Dockerfile".
fn runs(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name
        .strip_suffix(".yml")
        .or_else(|| name.strip_suffix(".yaml"));
    let image = ["dockerfile", "containerfile"];
    image.iter().any(|i| {
        let rest = name.strip_prefix(i);
        rest.is_some_and(|r| r.is_empty() || r.starts_with('.')) || name.ends_with(&format!(".{i}"))
    }) || stem.is_some_and(|s| {
        let compose = ["compose", "docker-compose", "podman-compose"];
        let start = s.split('.').next().unwrap_or(s);
        compose.contains(&start) || start == "taskfile"
    }) || matches!(name.as_str(), "justfile" | ".justfile")
        || name.ends_with(".just")
}

/// Of Gradle and Maven. They are part of a project, so that nobody has to install either.
fn wraps(path: &str, name: &str) -> bool {
    let inside = |dir: &str| path.starts_with(dir) || path.contains(&format!("/{dir}"));
    matches!(name, "gradlew" | "gradlew.bat" | "mvnw" | "mvnw.cmd")
        || inside("gradle/wrapper/")
        || inside(".mvn/wrapper/")
}

/// Where programs keep credentials. Directories, and files with a name of no meaning.
const STORES: [&str; 11] = [
    ".ssh/",
    ".aws/",
    ".gnupg/",
    ".azure/",
    ".kube/config",
    ".docker/config.json",
    ".config/gcloud/",
    ".config/gh/hosts.yml",
    ".password-store/",
    ".local/share/keyrings/",
    ".cargo/credentials",
];

fn secret(path: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let ends = |list: &[&str]| list.iter().any(|e| lower.ends_with(e));
    // Examples for others, and the public half of a key.
    if ends(&[".example", ".sample", ".template", ".dist", ".pub"]) {
        return false;
    }
    lower.starts_with(".env") && lower != ".envrc"
        || ends(&[".pem", ".key", ".kdbx", ".p12", ".pfx"])
        || lower.starts_with("id_") && !lower.contains('.')
        // `src/credentials.ts` is code about them.
        || lower.contains("credentials") && !facts::is_code(name)
        || matches!(lower.as_str(), ".netrc" | ".pypirc" | ".git-credentials" | ".npmrc")
        || STORES.iter().any(|d| path.contains(d)) && !ends(&["known_hosts"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use PathClass::*;

    fn of(path: &str) -> Vec<PathClass> {
        Classes::of(path.as_bytes()).iter().collect()
    }

    #[test]
    fn ibac41_classes_by_name() {
        for (path, classes) in [
            ("/workspace/src/a.rs", &[Source][..]),
            ("/workspace/src/a.test.ts", &[Test]),
            ("/workspace/tests/data/x", &[Test]),
            ("/workspace/README.md", &[Docs]),
            ("/workspace/README", &[Docs]),
            ("/workspace/a/README.txt", &[Docs]),
            ("/workspace/README.sh", &[Source]),
            ("/workspace/README/a.rs", &[Source]),
            ("/workspace/docs/logo.png", &[Docs]),
            ("/workspace/app.toml", &[Config]),
            ("/workspace/a/package.json", &[Manifest]),
            ("/workspace/requirements-dev.txt", &[Manifest]),
            ("/workspace/Cargo.lock", &[Lock]),
            ("/workspace/.github/workflows/ci.yml", &[Ci]),
            ("/workspace/.github/CODEOWNERS", &[Config]),
            ("/workspace/.husky/pre-commit", &[Hooks]),
            ("/workspace/.git/hooks/pre-commit", &[Hooks, Git]),
            ("/workspace/.git/config", &[Hooks, Git]),
            ("/workspace/.git/index", &[Git]),
            ("/workspace/.envrc", &[Hooks, Shell]),
            ("/workspace/.vscode/tasks.json", &[Editor]),
            ("/workspace/.devcontainer/devcontainer.json", &[Editor]),
            ("/workspace/api/.devcontainer.json", &[Editor]),
            ("/workspace/dotfiles/.zlogin", &[Shell]),
            ("/workspace/.gitattributes", &[GitSettings]),
            ("/workspace/.gitmodules", &[GitSettings]),
            ("/workspace/api/Dockerfile", &[Runner]),
            ("/workspace/Dockerfile.dev", &[Runner]),
            ("/workspace/api.Containerfile", &[Runner]),
            ("/workspace/docker-compose.override.yml", &[Runner]),
            ("/workspace/compose.yaml", &[Runner]),
            ("/workspace/Taskfile.dist.yml", &[Runner]),
            ("/workspace/justfile", &[Runner]),
            ("/workspace/src/dockerfile_parser.rs", &[Source]),
            ("/workspace/src/compose.rs", &[Source]),
            ("/workspace/setup.py", &[Manifest, Build]),
            ("/workspace/a/build.rs", &[Build]),
            ("/workspace/gradlew", &[Wrapper]),
            (
                "/workspace/gradle/wrapper/gradle-wrapper.properties",
                &[Wrapper],
            ),
            ("/workspace/a/.mvn/wrapper/maven-wrapper.jar", &[Wrapper]),
            ("/workspace/gradle/libs.versions.toml", &[Config]),
            ("/workspace/tests/conftest.py", &[Test, Build]),
            ("/workspace/docs/conf.py", &[Docs, Build]),
            ("/workspace/src/conf.py", &[Source]),
            ("/workspace/.gemini/settings.json", &[AgentConfig]),
            ("/workspace/.github/hooks/a.json", &[AgentConfig]),
            ("/workspace/.github/copilot/settings.json", &[AgentConfig]),
            ("/workspace/opencode.json", &[AgentConfig]),
            (
                "/workspace/.cursor/hooks.json",
                &[Instructions, AgentConfig],
            ),
            ("/workspace/.ssh/config", &[Secret]),
            ("/workspace/src/../.env", &[Secret]),
            ("/workspace//.vscode/./tasks.json", &[Editor]),
            ("/home/agent/x/../../agent/.ssh/id_x", &[Secret]),
            ("/workspace/../etc/passwd", &[]),
            ("/workspace/CLAUDE.md", &[Docs, Instructions]),
            ("/workspace/web/AGENTS.md", &[Docs, Instructions]),
            ("/workspace/GEMINI.md", &[Docs, Instructions]),
            ("/workspace/.cursorrules", &[Instructions]),
            (
                "/workspace/.github/copilot-instructions.md",
                &[Docs, Instructions],
            ),
            (
                "/workspace/.claude/settings.json",
                &[Instructions, AgentConfig],
            ),
            (
                "/workspace/a/.claude/settings.local.json",
                &[Instructions, AgentConfig],
            ),
            (
                "/workspace/.claude/hooks/a.sh",
                &[Instructions, AgentConfig],
            ),
            ("/workspace/.claude/commands/a", &[Instructions]),
            ("/workspace/.mcp.json", &[AgentConfig]),
            ("/workspace/.cursor/mcp.json", &[Instructions, AgentConfig]),
            ("/workspace/.vscode/mcp.json", &[AgentConfig]),
            ("/workspace/.codex/config.toml", &[AgentConfig]),
            ("/workspace/src/mcp.json", &[Config]),
            ("/workspace/.env", &[Secret]),
            ("/workspace/.env.local", &[Secret]),
            ("/workspace/.npmrc", &[Registry, Secret]),
            ("/workspace/a/.cargo/config.toml", &[Registry]),
            ("/workspace/config/server.pem", &[Secret]),
            ("/workspace/id_ed25519", &[Secret]),
            ("/workspace/gcloud-credentials.json", &[Secret]),
            ("/workspace/src/credentials.ts", &[Source]),
            ("/workspace/src/id_map", &[Secret]),
            ("/workspace/node_modules/x/test/server.key", &[Output]),
            ("/workspace/.venv/lib/certifi/cacert.pem", &[Output]),
            ("/home/agent/.aws/credentials", &[Secret]),
            ("/home/agent/.docker/config.json", &[Secret]),
            ("/home/agent/.config/gh/config.yml", &[]),
            ("/home/agent/.cache/x", &[]),
            ("/proc/12/environ", &[Secret]),
            ("/proc/12/stat", &[]),
            ("/etc/pki/tls/cert.pem", &[]),
            ("/workspacex/.env", &[]),
            ("/workspace", &[]),
        ] {
            assert_eq!(of(path), classes, "{path}");
        }
        for path in [".env.example", ".env.sample", "id_rsa.pub"] {
            let classes = of(&format!("/workspace/{path}"));
            assert!(!classes.contains(&Secret), "{path}");
        }
    }

    /// The lists of the detectors and these names are in two places.
    #[test]
    fn the_lists_of_the_detectors_are_known_here() {
        for (list, class) in [
            (&facts::CI[..], Ci),
            (&facts::HOOKS, Hooks),
            (&facts::INSTRUCTIONS, Instructions),
        ] {
            for entry in list {
                for path in [
                    format!("/workspace/{entry}"),
                    format!("/workspace/a/{entry}/b"),
                ] {
                    assert!(of(&path).contains(&class), "{path}");
                }
            }
        }
    }
}
