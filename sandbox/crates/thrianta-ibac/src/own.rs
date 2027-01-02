//! IBAC-41: the agent's own credential for its model. Claude Code runs `env` before its first
//! command and reads its login at the start, so neither can count as reading a secret. Only
//! Claude Code, and only by exact names. Everything else that shows a secret still counts.

use thrianta_common::grant::TaskGrant;

/// As in the grant that we ship.
const AGENT: &str = "claude-code";

/// An API key, and the token of a subscription from `claude setup-token`.
const CREDENTIALS: [&str; 2] = ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"];

/// Where `claude` keeps the login of a subscription on Linux.
const LOGIN: &[u8] = b"/home/agent/.claude/.credentials.json";

/// Variables that hold no secret. A name that is not here could be one.
const HARMLESS: [&str; 19] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "CI",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "COLORTERM",
    "DISABLE_AUTOUPDATER",
    "EDITOR",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_NAME",
    "LANG",
    "LC_ALL",
    "NODE_ENV",
    "NO_COLOR",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "TERM",
    "TZ",
];

/// What is no secret in this sandbox. By default, nothing is excepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Own {
    login: bool,
    env: bool,
}

impl Own {
    /// By the names that the grant passes on. Whether they are set is not known here, so
    /// one that is not set counts as well.
    #[must_use]
    pub fn of(grant: &TaskGrant) -> Self {
        let login = grant.task.agent == AGENT;
        let known = |n: &String| {
            let n = n.as_str();
            CREDENTIALS.contains(&n) || HARMLESS.contains(&n)
        };
        Self {
            login,
            env: login && grant.env.pass.iter().all(known),
        }
    }

    /// The stricter one of both (INV-3).
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        Self {
            login: self.login && other.login,
            env: self.env && other.env,
        }
    }

    /// `env` and nothing else. With an argument, or as `printenv`, it counts.
    pub(crate) fn lists(self, words: &[String]) -> bool {
        self.env && matches!(words, [program] if crate::facts::name(program) == "env")
    }

    pub(crate) fn is_login(self, path: &[u8]) -> bool {
        self.login && path == LOGIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(agent: &str, pass: &[&str]) -> Own {
        let text = format!(
            "version = 1\n[task]\ndescription = \"\"\nagent = {agent:?}\n[env]\npass = {pass:?}\n"
        );
        Own::of(&TaskGrant::parse(text.as_bytes()).unwrap())
    }

    #[test]
    fn ibac41_only_the_key_of_claude_code_is_its_own() {
        let env = ["env".to_owned()];
        for pass in [
            &[][..],
            &["ANTHROPIC_API_KEY"],
            &["CLAUDE_CODE_OAUTH_TOKEN", "GIT_AUTHOR_NAME"],
        ] {
            assert!(own(AGENT, pass).lists(&env), "{pass:?}");
            assert!(!own("codex", pass).lists(&env), "{pass:?}");
            assert!(!own("claude", pass).lists(&env), "{pass:?}");
        }
        for other in [
            "GITHUB_TOKEN",
            "DATABASE_URL",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY_2",
            "anthropic_api_key",
            "ANTHROPIC_AUTH_TOKEN",
        ] {
            assert!(
                !own(AGENT, &["ANTHROPIC_API_KEY", other]).lists(&env),
                "{other}"
            );
        }
        assert_eq!(own(AGENT, &[]).meet(Own::default()), Own::default());
    }

    #[test]
    fn ibac41_the_shipped_grant() {
        let grant = include_bytes!("../../../packaging/grants/claude-code.toml");
        let own = Own::of(&TaskGrant::parse(grant).unwrap());
        assert!(own.env && own.login);
    }
}
