//! TaskGrant (spec §7.1): the single source of truth for what a task may do.
//!
//! [`TaskGrant::parse`] is the only way to obtain one, so a value of this type
//! has always been validated (POL-01). Defaults grant nothing (POL-02).

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, net::IpAddr, path::PathBuf};

/// Larger files are rejected before parsing.
pub const MAX_GRANT_BYTES: usize = 64 * 1024;
/// BPF-18, applied to each list of path prefixes.
pub const MAX_PREFIXES: usize = 32;
/// The kernel path buffer is 512 bytes including the terminator (EVT-01).
pub const MAX_PATH: usize = 511;
/// Where the project is in the sandbox (LCH-04).
pub const PROJECT: &str = "/workspace";
/// How many directories below the project a rule can be. The kernel's program
/// goes through that many names at most (BPF-18).
pub const MAX_RULE_DEPTH: usize = 32;
/// Longest name in a rule. The kernel's program has little room (BPF-18).
pub const MAX_RULE_NAME: usize = 127;
/// Any other list in the file.
pub const MAX_LIST: usize = 256;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GrantError {
    #[error("grant file is larger than {MAX_GRANT_BYTES} bytes")]
    TooLarge,
    #[error("grant file is not valid UTF-8")]
    NotUtf8,
    /// The message comes from the TOML parser and may quote the file:
    /// escape it before display (SEC-14).
    #[error("grant file does not parse: {0}")]
    Syntax(String),
    #[error("{field}: {reason}")]
    Invalid {
        field: &'static str,
        reason: &'static str,
    },
}

fn bad<T>(field: &'static str, reason: &'static str) -> Result<T, GrantError> {
    Err(GrantError::Invalid { field, reason })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TaskGrant {
    pub version: u32,
    pub task: Task,
    #[serde(default)]
    pub fs: Fs,
    #[serde(default)]
    pub exec: Exec,
    #[serde(default)]
    pub net: Net,
    #[serde(default)]
    pub env: Env,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub commit: Commit,
    #[serde(default)]
    pub options: Options,
    #[serde(skip)]
    pub added: Added,
}

/// POL-08: rules that were added while the sandbox runs. They are no part of a grant
/// file. There is no kind that allows something (POL-09).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Added {
    /// What the grant allows to change here is asked about. Nothing else becomes
    /// possible by this, unlike with `fs.ask`.
    pub ask: Vec<SandboxPath>,
    /// As in `fs.deny`.
    pub deny: Vec<SandboxPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// Free text for people and the correlator. Never read as policy.
    pub description: String,
    pub agent: String,
    /// LCH-19. `None`: nobody has said.
    pub kind: Option<TaskKind>,
}

/// Whether the agent is to change anything at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskKind {
    Review,
    Change,
}

impl TaskKind {
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "review" => Some(Self::Review),
            "change" => Some(Self::Change),
            _ => None,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Change => "change",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fs {
    pub read: Vec<SandboxPath>,
    pub write: Vec<SandboxPath>,
    pub ask: Vec<SandboxPath>,
    /// Can be read and run, and not changed.
    pub read_only: Vec<SandboxPath>,
    /// No access at all.
    pub deny: Vec<SandboxPath>,
    pub extra_ro_binds: Vec<HostPath>,
}

impl Fs {
    fn rules(&self) -> [(&'static str, &Vec<SandboxPath>); 5] {
        [
            ("fs.read", &self.read),
            ("fs.write", &self.write),
            ("fs.ask", &self.ask),
            ("fs.read_only", &self.read_only),
            ("fs.deny", &self.deny),
        ]
    }
}

impl Default for Fs {
    fn default() -> Self {
        Self {
            read: vec![SandboxPath(format!("{PROJECT}/"))],
            write: vec![],
            ask: vec![],
            read_only: vec![],
            deny: vec![],
            extra_ro_binds: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecMode {
    #[default]
    Observe,
    Allowlist,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Exec {
    pub mode: ExecMode,
    pub allow: Vec<SandboxPath>,
    /// Only meaningful with `mode = "allowlist"`.
    pub allow_workspace: bool,
    /// BPF-24: those of `allow` that may make code in memory, as compilers at run
    /// time do. Only meaningful when the grant is strict.
    pub jit: Vec<SandboxPath>,
}

impl Exec {
    /// Whether only the listed programs count, and nothing that the agent makes.
    #[must_use]
    pub fn strict(&self) -> bool {
        self.mode == ExecMode::Allowlist && !self.allow_workspace
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Net {
    pub allow_hosts: Vec<HostRule>,
    pub unlisted: Unlisted,
    /// Hosts allowed to resolve to a private address (PRX-04).
    pub allow_private: Vec<HostRule>,
}

/// What happens with a host that is not in `allow_hosts` (PRX-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Unlisted {
    #[default]
    Ask,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Env {
    /// Names only. Values are never stored in a grant (SEC-12).
    pub pass: Vec<String>,
}

/// 16 TB.
pub const MAX_UPPER_MB: u32 = 1 << 24;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub memory_mb: u32,
    pub pids: u32,
    pub cpu_pct: u32,
    pub wall_clock_min: u32,
    pub tmp_mb: u32,
    /// What the agent may add to the project (DMN-18).
    pub upper_mb: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_mb: 4096,
            pids: 1024,
            cpu_pct: 200,
            wall_clock_min: 120,
            tmp_mb: 1024,
            upper_mb: 10240,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Commit {
    pub max_files: u32,
    pub max_bytes: u64,
    /// Added to the built-in list of sensitive paths; nothing can be removed
    /// from that list (CMT-06).
    pub extra_sensitive: Vec<String>,
    /// Names of directories, wherever they are, that no commit takes over. Besides those
    /// that tools make again, such as `node_modules`.
    pub skip: Vec<String>,
}

impl Default for Commit {
    fn default() -> Self {
        Self {
            max_files: 500,
            max_bytes: 52_428_800,
            extra_sensitive: vec![],
            skip: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoneytokenAction {
    #[default]
    Freeze,
    Alert,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub nested_userns: bool,
    pub honeytoken_action: HoneytokenAction,
    /// How long the agent waits for an answer. After that, it is a no (DMN-13).
    pub ask_timeout_s: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            nested_userns: false,
            honeytoken_action: HoneytokenAction::default(),
            ask_timeout_s: 120,
        }
    }
}

/// An absolute, normalized path as seen inside the sandbox. A trailing slash
/// means "this directory and everything below it".
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SandboxPath(String);

impl SandboxPath {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whole-component matching (BPF-18): `/workspace/src/` covers
    /// `/workspace/src` and `/workspace/src/a`, never `/workspace/srcx`.
    #[must_use]
    pub fn covers(&self, path: impl AsRef<[u8]>) -> bool {
        if self.0.ends_with('/') {
            self.guards(path)
        } else {
            path.as_ref() == self.0.as_bytes()
        }
    }

    /// The same for `deny`, `read_only` and `ask`, where a directory written
    /// without the slash at the end must not leave open what is in it.
    #[must_use]
    pub fn guards(&self, path: impl AsRef<[u8]>) -> bool {
        let dir = self.0.strip_suffix('/').unwrap_or(&self.0);
        path.as_ref()
            .strip_prefix(dir.as_bytes())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
    }

    /// The names that lead from the project to it. `None` if it is elsewhere.
    pub fn below_project(&self) -> Option<impl Iterator<Item = &str>> {
        let rest = self.0.strip_prefix(PROJECT)?;
        (rest.is_empty() || rest.starts_with('/'))
            .then(|| rest.split('/').filter(|name| !name.is_empty()))
    }
}

impl TryFrom<String> for SandboxPath {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        check_absolute(&s)?;
        Ok(Self(s))
    }
}

/// `HOME` in the sandbox (LCH-04).
pub const AGENT_HOME: &str = "/home/agent";

/// A host path to bind read-only: absolute, or relative to the user's home
/// when written as `~/…`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct HostPath(String);

/// Files and directories in a home directory that hold credentials or private
/// data. No part of a sandbox's view may contain one of them (LCH-05).
pub const SECRETS_IN_HOME: [&str; 33] = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".azure",
    ".kube",
    ".docker",
    ".config/gh",
    ".config/gcloud",
    ".config/containers",
    ".config/rclone",
    ".config/git/credentials",
    ".config/1Password",
    ".config/Bitwarden",
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/google-chrome",
    ".config/microsoft-edge",
    ".mozilla",
    ".thunderbird",
    ".password-store",
    ".local/share/keyrings",
    ".local/share/kwalletd",
    ".local/share/containers",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".terraform.d",
    ".vault-token",
    ".bash_history",
    ".zsh_history",
];

impl TryFrom<String> for HostPath {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.strip_prefix('~') {
            Some(rest) => check_absolute(rest)?,
            None => check_absolute(&s)?,
        }
        Ok(Self(s))
    }
}

impl HostPath {
    /// Expands `~` and refuses credential directories, anything inside them,
    /// and any parent that would expose them (`~`, `/home`, `/`).
    ///
    /// This check is lexical. The launcher must repeat it on the opened
    /// directory, because a symlink can point anywhere (SEC-05).
    pub fn resolve(&self, home: &str) -> Result<PathBuf, &'static str> {
        check_absolute(home)?;
        let home = home.trim_end_matches('/');
        if home.is_empty() {
            return Err("the home directory is /");
        }
        let full = match self.0.strip_prefix('~') {
            Some(rest) => format!("{home}{rest}"),
            None => self.0.clone(),
        };
        let path = PathBuf::from(full);
        for dir in SECRETS_IN_HOME {
            let secret = PathBuf::from(format!("{home}/{dir}"));
            if path.starts_with(&secret) || secret.starts_with(&path) {
                return Err("would expose a credential directory");
            }
        }
        Ok(path)
    }

    /// Where it appears in the sandbox: under the agent's home if it was
    /// written as `~/…`, and otherwise in the same place.
    #[must_use]
    pub fn inside(&self) -> PathBuf {
        match self.0.strip_prefix('~') {
            Some(rest) => PathBuf::from(format!("{AGENT_HOME}{rest}")),
            None => PathBuf::from(&self.0),
        }
    }
}

fn check_absolute(s: &str) -> Result<(), &'static str> {
    if s.len() > MAX_PATH {
        return Err("path is too long");
    }
    let Some(rest) = s.strip_prefix('/') else {
        return Err("path must be absolute");
    };
    if s.chars().any(char::is_control) {
        return Err("path contains a control character");
    }
    if s.contains(['*', '?', '[', ']', '{', '}']) {
        return Err("glob characters are not supported; use a directory prefix ending in /");
    }
    // "/" itself is fine; "//" is not another spelling of it.
    let inner = rest.strip_suffix('/').unwrap_or(rest);
    if s != "/" && inner.split('/').any(|c| matches!(c, "" | "." | "..")) {
        return Err("path must be normalized (no //, . or ..)");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    Exact(String),
    /// `*.example.org`, stored as `example.org`. Matches subdomains only.
    Suffix(String),
    Ip(IpAddr),
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(name) => f.write_str(name),
            Self::Suffix(name) => write!(f, "*.{name}"),
            Self::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// `host:port` from `[net]` (PRX-03). Host names are lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostRule {
    pub host: HostPattern,
    pub port: u16,
}

impl fmt::Display for HostRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl From<HostRule> for String {
    fn from(r: HostRule) -> Self {
        r.to_string()
    }
}

impl HostRule {
    /// Whether this rule allows `target`, which is one host and no wildcard.
    #[must_use]
    pub fn covers(&self, target: &Self) -> bool {
        let host = match (&self.host, &target.host) {
            (HostPattern::Exact(a), HostPattern::Exact(b)) => a == b,
            (HostPattern::Suffix(a), HostPattern::Exact(b)) => b
                .strip_suffix(a.as_str())
                .is_some_and(|sub| sub.ends_with('.') && sub.len() > 1),
            // 1.1.1.1 can also be written as ::ffff:1.1.1.1.
            (HostPattern::Ip(a), HostPattern::Ip(b)) => a.to_canonical() == b.to_canonical(),
            _ => false,
        };
        host && self.port == target.port
    }
}

impl TryFrom<String> for HostRule {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let (host, port) = s.rsplit_once(':').ok_or("expected host:port")?;
        // u16::from_str also accepts a leading '+'.
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port");
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or("invalid port")?;
        if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            let ip = v6
                .parse()
                .map(IpAddr::V6)
                .map_err(|_| "invalid IPv6 address")?;
            return Ok(Self {
                host: HostPattern::Ip(ip),
                port,
            });
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Ok(Self {
                host: HostPattern::Ip(ip.into()),
                port,
            });
        }
        let lower = host.to_ascii_lowercase();
        let host = match lower.strip_prefix("*.") {
            Some(suffix) => {
                check_hostname(suffix)?;
                if !suffix.contains('.') {
                    return Err("a wildcard needs at least two labels after it");
                }
                HostPattern::Suffix(suffix.to_owned())
            }
            None => {
                check_hostname(&lower)?;
                HostPattern::Exact(lower)
            }
        };
        Ok(Self { host, port })
    }
}

fn check_hostname(h: &str) -> Result<(), &'static str> {
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if h.len() > 253 || !h.split('.').all(label_ok) {
        return Err("invalid host name");
    }
    // Resolvers read "127.1" and "0x7f.1" as addresses.
    let last = h.rsplit('.').next().unwrap_or(h);
    if last.starts_with("0x") || last.bytes().all(|b| b.is_ascii_digit()) {
        return Err("an unusual spelling of an IP address is not allowed");
    }
    Ok(())
}

impl TaskGrant {
    /// Parses and validates a grant file. Any doubt is an error (SEC: fail closed).
    pub fn parse(raw: &[u8]) -> Result<Self, GrantError> {
        Self::parse_with(raw, Added::default())
    }

    /// The grant of a sandbox that runs already.
    pub fn parse_with(raw: &[u8], added: Added) -> Result<Self, GrantError> {
        if raw.len() > MAX_GRANT_BYTES {
            return Err(GrantError::TooLarge);
        }
        let text = std::str::from_utf8(raw).map_err(|_| GrantError::NotUtf8)?;
        let mut grant: Self =
            toml::from_str(text).map_err(|e| GrantError::Syntax(e.message().to_owned()))?;
        grant.added = added;
        grant.validate()?;
        if let Some(kind) = grant.task.kind {
            grant.declare(kind);
        }
        Ok(grant)
    }

    /// LCH-19: in a review, the project cannot be changed, and nothing asks for it. Everybody
    /// who reads a grant gets it like this: the launcher, the daemon and the policy.
    pub fn declare(&mut self, kind: TaskKind) {
        self.task.kind = Some(kind);
        if kind == TaskKind::Review {
            self.fs.write.clear();
            self.fs.ask.clear();
        }
    }

    /// POL-08. `None` if this is refused already.
    pub fn add_deny(&self, path: SandboxPath) -> Result<Option<Self>, GrantError> {
        let known = self.fs.deny.iter().chain(&self.added.deny);
        self.add(known, path, |added| &mut added.deny)
    }

    /// POL-08. `None` if this is asked about already.
    pub fn add_ask(&self, path: SandboxPath) -> Result<Option<Self>, GrantError> {
        let known = self.fs.ask.iter().chain(&self.added.ask);
        self.add(known, path, |added| &mut added.ask)
    }

    fn add<'a>(
        &self,
        mut known: impl Iterator<Item = &'a SandboxPath>,
        path: SandboxPath,
        list: impl FnOnce(&mut Added) -> &mut Vec<SandboxPath>,
    ) -> Result<Option<Self>, GrantError> {
        if known.any(|rule| rule.guards(&path.0)) {
            return Ok(None);
        }
        let mut new = self.clone();
        list(&mut new.added).push(path);
        new.validate()?;
        Ok(Some(new))
    }

    fn validate(&self) -> Result<(), GrantError> {
        if self.version != 1 {
            return bad("version", "only version 1 is supported");
        }
        if self.task.description.len() > 8192 {
            return bad("task.description", "longer than 8192 bytes");
        }
        let agent = &self.task.agent;
        let agent_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if agent.is_empty() || agent.len() > 64 || !agent.bytes().all(agent_ok) {
            return bad("task.agent", "use 1 to 64 of a-z, 0-9 and -");
        }
        let added = [
            ("added asks", &self.added.ask),
            ("added refusals", &self.added.deny),
        ];
        for (field, list) in self.fs.rules().into_iter().chain(added) {
            if list.len() > MAX_PREFIXES {
                return bad(field, "more than 32 entries");
            }
            for rule in list {
                // The kernel finds a rule on the way from the top of the
                // project's file system to a file (BPF-16). Elsewhere it would
                // be accepted and have no effect.
                let Some(names) = rule.below_project() else {
                    return bad(
                        field,
                        "only places in /workspace can be named; the rest of the sandbox is \
                         read-only, or temporary",
                    );
                };
                let mut depth: usize = 0;
                for name in names {
                    depth = depth.saturating_add(1);
                    if name.len() > MAX_RULE_NAME {
                        return bad(field, "a name longer than 127 bytes");
                    }
                }
                if depth > MAX_RULE_DEPTH {
                    return bad(field, "more than 32 directories below /workspace");
                }
            }
        }
        if self.exec.allow.iter().any(|p| p.as_str().ends_with('/')) {
            return bad("exec.allow", "entries are files, not directories");
        }
        // What is listed is the file, so new content is allowed as well.
        let fs = &self.fs;
        let changes = |p: &SandboxPath| {
            (fs.write.iter().any(|r| r.covers(&p.0)) || fs.ask.iter().any(|r| r.guards(&p.0)))
                && !fs.read_only.iter().chain(&fs.deny).any(|r| r.guards(&p.0))
        };
        let exec = &self.exec;
        if exec.strict() && exec.allow.iter().any(changes) {
            return bad(
                "exec.allow",
                "names a file that the agent can change into any other program; add it to \
                 fs.read_only, or set allow_workspace",
            );
        }
        if exec.jit.iter().any(|p| !exec.allow.contains(p)) {
            return bad("exec.jit", "names a program that is not in exec.allow");
        }
        if self
            .net
            .allow_private
            .iter()
            .any(|r| matches!(r.host, HostPattern::Suffix(_)))
        {
            return bad(
                "net.allow_private",
                "wildcards are not allowed for private hosts",
            );
        }
        for (field, len) in [
            ("fs.extra_ro_binds", self.fs.extra_ro_binds.len()),
            ("exec.allow", self.exec.allow.len()),
            ("exec.jit", self.exec.jit.len()),
            ("net.allow_hosts", self.net.allow_hosts.len()),
            ("net.allow_private", self.net.allow_private.len()),
            ("env.pass", self.env.pass.len()),
            ("commit.extra_sensitive", self.commit.extra_sensitive.len()),
            ("commit.skip", self.commit.skip.len()),
        ] {
            if len > MAX_LIST {
                return bad(field, "more than 256 entries");
            }
        }
        let name_ok = |n: &String| {
            n.len() <= 256
                && n.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if !self.env.pass.iter().all(name_ok) {
            return bad("env.pass", "entries are variable names, without values");
        }
        if self.env.pass.iter().collect::<BTreeSet<_>>().len() != self.env.pass.len() {
            return bad("env.pass", "duplicate name");
        }
        let sensitive_ok = |p: &String| {
            !p.is_empty()
                && p.len() <= MAX_PATH
                && !p.starts_with('/')
                && !p.chars().any(char::is_control)
                && !p.split('/').any(|c| matches!(c, "" | "." | ".."))
        };
        if !self.commit.extra_sensitive.iter().all(sensitive_ok) {
            return bad(
                "commit.extra_sensitive",
                "entries are normalized paths relative to the project",
            );
        }
        let name_ok = |n: &String| sensitive_ok(n) && !n.contains('/');
        if !self.commit.skip.iter().all(name_ok) {
            return bad("commit.skip", "entries are names of directories, not paths");
        }
        let l = &self.limits;
        for (field, value, min, max) in [
            ("limits.memory_mb", l.memory_mb, 64, 1 << 20),
            ("limits.pids", l.pids, 8, 1 << 16),
            ("limits.cpu_pct", l.cpu_pct, 1, 100 * 1024),
            ("limits.wall_clock_min", l.wall_clock_min, 1, 7 * 24 * 60),
            ("limits.tmp_mb", l.tmp_mb, 1, 1 << 20),
            ("limits.upper_mb", l.upper_mb, 1, MAX_UPPER_MB),
            ("options.ask_timeout_s", self.options.ask_timeout_s, 1, 3600),
        ] {
            if !(min..=max).contains(&value) {
                return bad(field, "out of range");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = "version = 1\n[task]\ndescription = \"d\"\nagent = \"claude-code\"\n";

    fn parse(extra: &str) -> Result<TaskGrant, GrantError> {
        TaskGrant::parse(format!("{MIN}{extra}").as_bytes())
    }

    const SHIPPED: [(&str, &str); 2] = [
        (
            "claude-code",
            include_str!("../../../packaging/grants/claude-code.toml"),
        ),
        (
            "codex",
            include_str!("../../../packaging/grants/codex.toml"),
        ),
    ];

    /// PRX-03: the grants that we ship name the agent's API and nothing else.
    #[test]
    fn prx03_the_default_grants_allow_one_host() {
        let expected = [
            ("api.anthropic.com", "ANTHROPIC_API_KEY"),
            ("api.openai.com", "OPENAI_API_KEY"),
        ];
        for ((_, grant), (host, key)) in SHIPPED.into_iter().zip(expected) {
            let g = TaskGrant::parse(grant.as_bytes()).unwrap();
            assert_eq!(g.net.allow_hosts.len(), 1);
            assert_eq!(g.net.allow_hosts[0].host, HostPattern::Exact(host.into()));
            assert_eq!(g.net.allow_hosts[0].port, 443);
            assert!(g.net.allow_private.is_empty());
            assert!(g.env.pass.iter().any(|p| p == key));
        }
    }

    #[test]
    fn pol01_spec_example_parses() {
        let spec = include_str!("../../../docs/SANDBOX_SPEC.md");
        let toml = spec
            .split("```toml\n")
            .nth(1)
            .unwrap()
            .split("```")
            .next()
            .unwrap();
        let g = TaskGrant::parse(toml.as_bytes()).unwrap();
        assert_eq!(g.fs.write.len(), 2);
        assert_eq!(
            g.net.allow_hosts[0].host,
            HostPattern::Exact("registry.npmjs.org".into())
        );
        assert_eq!(g.env.pass, ["ANTHROPIC_API_KEY"]);
    }

    #[test]
    fn pol02_empty_grant_allows_nothing_but_reading() {
        let g = parse("").unwrap();
        assert_eq!(g.fs.read, [SandboxPath("/workspace/".into())]);
        assert!(g.fs.write.is_empty() && g.fs.ask.is_empty() && g.net.allow_hosts.is_empty());
        assert!(g.env.pass.is_empty() && !g.options.nested_userns && !g.exec.allow_workspace);
        assert_eq!(g.options.honeytoken_action, HoneytokenAction::Freeze);
        assert_eq!(
            (g.net.unlisted, g.options.ask_timeout_s),
            (Unlisted::Ask, 120)
        );
        // A section that is present but empty means the same.
        assert_eq!(
            parse("[fs]\n[exec]\n[net]\n[limits]\n[options]\n").unwrap(),
            g
        );
    }

    #[test]
    fn pol01_unknown_fields_rejected_everywhere() {
        for extra in [
            "x = 1",
            "[fs]\nwrte = []",
            "[exec]\nx=1",
            "[net]\nx=1",
            "[env]\nx=1",
            "[limits]\nx=1",
            "[commit]\nx=1",
            "[options]\nx=1",
            "[more]",
        ] {
            assert!(
                matches!(parse(extra), Err(GrantError::Syntax(_))),
                "{extra}"
            );
        }
    }

    #[test]
    fn pol01_hostile_paths_rejected() {
        for p in [
            "",
            "workspace",
            "./a",
            "/workspace/../etc",
            "/workspace/./a",
            "/workspace/a//b",
            "//workspace",
            "//",
            "/workspace/a/*",
            "/workspace/a/[x]",
            "/workspace/a\\u0000b",
            "/workspace/a\\u001b[2J",
        ] {
            assert!(parse(&format!("[fs]\nwrite = [\"{p}\"]")).is_err(), "{p}");
        }
    }

    /// D8: the kernel would not find such a rule, so it must not be accepted.
    #[test]
    fn bpf16_file_rules_are_about_the_project() {
        let with = |list: &str, path: &str| parse(&format!("[fs]\n{list} = [\"{path}\"]"));
        let (deep, long) = ("/a".repeat(32), "b".repeat(127));
        for list in ["read", "write", "ask", "read_only", "deny"] {
            for good in ["", "/", "/a", "/a/", &deep, &format!("/{long}")] {
                let r = with(list, &format!("/workspace{good}"));
                assert!(r.is_ok(), "{list} {good} {r:?}");
            }
            for bad in [
                "/",
                "/usr/bin/sudo",
                "/tmp/",
                "/home/agent/x",
                "/workspacex",
            ] {
                assert!(with(list, bad).is_err(), "{list} {bad}");
            }
            assert!(with(list, &format!("/workspace{deep}/a")).is_err());
            assert!(with(list, &format!("/workspace/{long}b")).is_err());
        }
    }

    #[test]
    fn bpf18_prefixes_match_whole_components() {
        let dir = SandboxPath::try_from("/workspace/src/".to_owned()).unwrap();
        assert!(dir.covers("/workspace/src") && dir.covers("/workspace/src/a/b"));
        assert!(!dir.covers("/workspace/srcx") && !dir.covers("/workspace"));
        let file = SandboxPath::try_from("/workspace/package.json".to_owned()).unwrap();
        assert!(file.covers("/workspace/package.json"));
        assert!(
            !file.covers("/workspace/package.json/x") && !file.covers("/workspace/package.json5")
        );
        assert!(file.guards("/workspace/package.json/x") && file.guards("/workspace/package.json"));
        assert!(!file.guards("/workspace/package.json5") && !dir.guards("/workspace/srcx"));
        let all = SandboxPath::try_from("/".to_owned()).unwrap();
        assert!(all.covers("/") && all.covers("/etc") && all.guards("/etc/x"));
    }

    #[test]
    fn grant_limits_are_enforced() {
        let many = |n: usize| {
            (0..n)
                .map(|i| format!("\"/workspace/{i}/\""))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(parse(&format!("[fs]\nwrite = [{}]", many(32))).is_ok());
        assert!(parse(&format!("[fs]\nwrite = [{}]", many(33))).is_err());
        for l in [
            "memory_mb = 0",
            "pids = 0",
            "pids = -1",
            "cpu_pct = 0",
            "wall_clock_min = 0",
            "tmp_mb = 0",
            "memory_mb = 99999999999",
        ] {
            assert!(parse(&format!("[limits]\n{l}")).is_err(), "{l}");
        }
        assert_eq!(
            TaskGrant::parse(&vec![b'#'; MAX_GRANT_BYTES + 1]),
            Err(GrantError::TooLarge)
        );
        assert_eq!(TaskGrant::parse(b"\xff"), Err(GrantError::NotUtf8));
    }

    #[test]
    fn cmt02_names_of_directories_that_stay_behind() {
        let skip = |n: &str| parse(&format!("[commit]\nskip = [\"{n}\"]"));
        for good in ["target", "dist", ".next", "a b"] {
            assert_eq!(skip(good).unwrap().commit.skip, [good]);
        }
        for bad in ["", ".", "..", "a/b", "/a", "a/", "a\\u0007"] {
            assert!(skip(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bpf09_listed_programs_stay_what_they_are() {
        let list = |fs: &str, exec: &str| {
            let exec = format!("mode = \"allowlist\"\nallow = [\"/workspace/tools/x\"]\n{exec}");
            parse(&format!("[fs]\n{fs}\n[exec]\n{exec}"))
        };
        let all = "write = [\"/workspace/\"]";
        for bad in [
            all,
            "write = [\"/workspace/tools/\"]",
            "write = [\"/workspace/tools/x\"]",
            "ask = [\"/workspace/tools\"]",
            "write = [\"/workspace/\"]\nread_only = [\"/workspace/tools/xy\"]",
        ] {
            assert!(list(bad, "").is_err(), "{bad}");
            assert!(list(bad, "allow_workspace = true").is_ok(), "{bad}");
        }
        for fine in [
            "",
            "write = [\"/workspace/src/\"]",
            "write = [\"/workspace/\"]\nread_only = [\"/workspace/tools/\"]",
            "write = [\"/workspace/\"]\ndeny = [\"/workspace/tools/x\"]",
        ] {
            assert!(list(fine, "").is_ok(), "{fine}");
        }
        assert!(parse(&format!("[fs]\n{all}\n[exec]\nallow = [\"/workspace/x\"]")).is_ok());
    }

    #[test]
    fn bpf24_only_listed_programs_can_be_in_jit() {
        let with = |allow: &str, jit: &str| {
            let g = parse(&format!(
                "[exec]\nmode = \"allowlist\"\nallow = [{allow}]\njit = [{jit}]"
            ));
            g.map(|g| g.exec.jit.len())
        };
        let (node, git) = ("\"/usr/bin/node\"", "\"/usr/bin/git\"");
        assert_eq!(with(node, "").unwrap(), 0);
        assert_eq!(with(&format!("{git}, {node}"), node).unwrap(), 1);
        for (allow, jit) in [(git, node), ("", node), (node, "\"/usr/bin/\"")] {
            assert!(with(allow, jit).is_err(), "{allow} {jit}");
        }
        assert!(parse("[exec]\njit = [\"/usr/bin/node\"]").is_err());
    }

    /// Strict is a choice of the user's: it stops the native tools of projects.
    #[test]
    fn bpf24_shipped_grants_are_not_strict() {
        for (name, text) in SHIPPED {
            let g = TaskGrant::parse(text.as_bytes()).unwrap();
            assert!(!g.exec.strict(), "{name}");
            // Said in the file, and not only the default.
            assert!(text.contains("\n[exec]\n"), "{name}");
        }
    }

    #[test]
    fn prx03_host_rules() {
        let rule = |s: &str| HostRule::try_from(s.to_owned());
        assert_eq!(
            rule("GitHub.com:443").unwrap().host,
            HostPattern::Exact("github.com".into())
        );
        assert_eq!(
            rule("*.npmjs.org:443").unwrap().host,
            HostPattern::Suffix("npmjs.org".into())
        );
        assert!(matches!(
            rule("10.0.0.1:80").unwrap().host,
            HostPattern::Ip(_)
        ));
        assert!(matches!(rule("[::1]:80").unwrap().host, HostPattern::Ip(_)));
        for s in [
            "",
            "github.com",
            "github.com:",
            "github.com:0",
            "github.com:+443",
            "github.com:65536",
            "*:443",
            "*.com:443",
            "a.*.com:443",
            "a b.com:1",
            "a_b.com:1",
            "-a.com:1",
            "a..com:1",
            "a.com.:1",
            "::1:80",
            "127.1:80",
            "2130706433:80",
            "0x7f000001:80",
            "user@a.com:1",
            "a.com/x:1",
            "bücher.de:443",
        ] {
            assert!(rule(s).is_err(), "{s}");
        }
        assert!(parse("[net]\nallow_private = [\"*.corp.example:443\"]").is_err());
    }

    #[test]
    fn grant_binds_never_expose_credentials() {
        let bind = |s: &str| {
            HostPath::try_from(s.to_owned())
                .unwrap()
                .resolve("/home/alice")
        };
        assert_eq!(
            bind("~/.cargo/bin"),
            Ok(PathBuf::from("/home/alice/.cargo/bin"))
        );
        assert!(bind("/opt/tool").is_ok() && bind("~/.sshx").is_ok());
        for s in [
            "~/.ssh",
            "~/.ssh/config",
            "/home/alice/.aws/",
            "~/.config/gh/hosts.yml",
            "~/.config",
            "~/",
            "/home/alice",
            "/home",
            "/",
        ] {
            assert!(bind(s).is_err(), "{s}");
        }
        for s in ["~", "~bob/x", "~/../bob", "rel"] {
            assert!(HostPath::try_from(s.to_owned()).is_err(), "{s}");
        }
    }

    #[test]
    fn sec12_env_takes_names_not_values() {
        for e in ["A=b", "", "1A", "A B"] {
            assert!(parse(&format!("[env]\npass = [\"{e}\"]")).is_err(), "{e}");
        }
        assert!(parse("[env]\npass = [\"A\",\"A\"]").is_err());
    }

    #[test]
    fn prx03_which_hosts_a_rule_covers() {
        let rule = |s: &str| HostRule::try_from(s.to_owned()).unwrap();
        for (r, t, yes) in [
            ("a.example.org:443", "A.example.org:443", true),
            ("a.example.org:443", "a.example.org:80", false),
            ("a.example.org:443", "b.a.example.org:443", false),
            ("*.example.org:443", "a.example.org:443", true),
            ("*.example.org:443", "a.b.example.org:443", true),
            ("*.example.org:443", "example.org:443", false),
            ("*.example.org:443", "evilexample.org:443", false),
            ("*.example.org:443", "a.example.org.evil.org:443", false),
            ("*.example.org:443", "*.example.org:443", false),
            ("1.1.1.1:443", "1.1.1.1:443", true),
            ("1.1.1.1:443", "[::ffff:1.1.1.1]:443", true),
            ("1.1.1.1:443", "1.1.1.2:443", false),
        ] {
            assert_eq!(rule(r).covers(&rule(t)), yes, "{r} {t}");
            assert_eq!(rule(&rule(r).to_string()), rule(r));
        }
    }
}
