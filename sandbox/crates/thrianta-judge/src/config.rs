//! IBAC-60, IBAC-61: which model server is asked. `/etc/thrianta/judge.toml`.

use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
    fs::File,
    io::Read as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use thrianta_ibac::judge::client::Settings;

/// IBAC-97
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read it: {0}")]
    Io(#[from] std::io::Error),
    #[error("it is larger than {MAX_BYTES} bytes")]
    TooLarge,
    #[error("{0}")]
    Syntax(String),
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(deserialize_with = "version")]
    pub version: u16,
    pub endpoint: Endpoint,
    /// As the server calls it.
    pub model: String,
    /// For the log, as a server does not say which one it has. For example the name of
    /// the file.
    #[serde(default)]
    pub model_version: String,
    /// The server is to allow only answers of the right form. Off for a server that does
    /// not know `response_format`. The answer is checked either way.
    #[serde(default = "yes")]
    pub constrained: bool,
    #[serde(default = "max_tokens")]
    pub max_tokens: u16,
    /// A short sentence for the user with each answer. On a machine without a graphics
    /// card it can double the time that an answer takes.
    #[serde(default)]
    pub reason: bool,
    /// IBAC-70: how long whoever asks waits for an answer. After that, the model counts as
    /// not sure.
    #[serde(default = "deadline_ms")]
    pub deadline_ms: u32,
    /// IBAC-64: the changed lines of a commit, up to 8 KiB, without secrets. They go to
    /// the server on this machine and nowhere else.
    #[serde(default = "yes")]
    pub include_diff_hunks: bool,
    /// More fields for the server, for example to turn off what a model thinks first.
    #[serde(default)]
    pub extra: toml::Table,
}

fn yes() -> bool {
    true
}

/// An answer has about 30, and with a reason 60. Some models put spaces in it.
fn max_tokens() -> u16 {
    150
}

/// See [`Settings`].
fn deadline_ms() -> u32 {
    10_000
}

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        1 => Ok(1),
        v => Err(D::Error::custom(format_args!("unsupported version {v}"))),
    }
}

/// What this process sets itself.
const OURS: [&str; 7] = [
    "model",
    "messages",
    "max_tokens",
    "n",
    "stream",
    "temperature",
    "response_format",
];

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let bad = |e: String| ConfigError::Syntax(e);
        let config: Self = toml::from_str(text).map_err(|e| bad(e.message().to_owned()))?;
        if config.model.is_empty() || config.model.len() > 100 {
            return Err(bad("`model` needs 1 to 100 bytes".into()));
        }
        if !(100..=120_000).contains(&config.deadline_ms) {
            return Err(bad("`deadline_ms` needs 100 to 120000".into()));
        }
        if let Some(name) = OURS.iter().find(|name| config.extra.contains_key(**name)) {
            return Err(bad(format!("`extra` cannot have `{name}`")));
        }
        Ok(config)
    }

    /// For whoever asks.
    #[must_use]
    pub fn settings(&self) -> Settings {
        Settings {
            deadline: Duration::from_millis(self.deadline_ms.into()),
            diff: self.include_diff_hunks,
        }
    }

    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let mut text = String::new();
        let file = File::open(path)?;
        file.take(MAX_BYTES.saturating_add(1))
            .read_to_string(&mut text)?;
        if u64::try_from(text.len()).map_or(true, |n| n > MAX_BYTES) {
            return Err(ConfigError::TooLarge);
        }
        Self::parse(&text)
    }
}

/// Only on this machine. What a judge is told is about the user's work, and there is no
/// TLS here to send it anywhere else.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Endpoint {
    pub place: Place,
    /// Before `/chat/completions`. Without a slash at the end.
    pub base: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// All that a name stands for, in the order in which they are tried.
    Tcp(Vec<SocketAddr>),
    Unix(PathBuf),
}

const FORM: &str = "write it as http://127.0.0.1:8080/v1 or unix:/run/model.sock";

impl TryFrom<String> for Endpoint {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(FORM.into());
        }
        if let Some(path) = text.strip_prefix("unix:") {
            if !path.starts_with('/') {
                return Err(FORM.into());
            }
            return Ok(Self {
                place: Place::Unix(path.into()),
                base: "/v1".into(),
            });
        }
        let rest = text.strip_prefix("http://").ok_or_else(|| {
            if text.starts_with("https://") {
                "only a server on this machine can be used, so there is no https".to_owned()
            } else {
                FORM.into()
            }
        })?;
        let (host, base) = match rest.split_once('/') {
            Some((host, base)) => (host, format!("/{}", base.trim_end_matches('/'))),
            None => (rest, String::new()),
        };
        let base = if base == "/" { String::new() } else { base };
        if base.contains(['?', '#']) {
            return Err(FORM.into());
        }
        Ok(Self {
            place: Place::Tcp(addresses(host)?),
            base,
        })
    }
}

/// Nobody is asked what a name stands for: `localhost` is the only one.
fn addresses(host: &str) -> Result<Vec<SocketAddr>, String> {
    if let Ok(address) = host.parse::<SocketAddr>() {
        return if address.ip().to_canonical().is_loopback() {
            Ok(vec![address])
        } else {
            Err(format!("{address} is not on this machine"))
        };
    }
    let (name, port) = host.rsplit_once(':').ok_or(FORM)?;
    let port: u16 = port.parse().map_err(|_| FORM)?;
    if name != "localhost" {
        return Err(format!("{name} is not on this machine; {FORM}"));
    }
    let both = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    Ok(both.map(|ip| SocketAddr::new(ip, port)).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "version = 1\nendpoint = 'http://127.0.0.1:8080/v1'\nmodel = 'm'\n";

    #[test]
    fn ibac97_only_what_is_understood() {
        let config = Config::parse(GOOD).unwrap();
        assert!(config.constrained);
        assert_eq!(config.endpoint.base, "/v1");
        assert!(!config.reason);
        assert_eq!(config.settings(), Settings::default());
        let other = "deadline_ms = 100\ninclude_diff_hunks = false";
        let other = Config::parse(&format!("{GOOD}{other}")).unwrap().settings();
        assert_eq!((other.deadline.as_millis(), other.diff), (100, false));
        assert!(Config::parse(&format!("{GOOD}[extra]\nseed = 1")).is_ok());
        for bad in [
            "",
            &GOOD.replace("= 1", "= 2"),
            &GOOD.replace("'m'", "''"),
            &format!("{GOOD}api_key = 'x'"),
            &format!("{GOOD}may_allow = true"),
            &format!("{GOOD}max_tokens = -1"),
            &format!("{GOOD}deadline_ms = 0"),
            &format!("{GOOD}deadline_ms = 120001"),
            &format!("{GOOD}[extra]\nmessages = []"),
            &format!("{GOOD}[extra]\nresponse_format = 1"),
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    /// IBAC-60: nothing leaves the machine, however the address is written.
    #[test]
    fn ibac60_only_this_machine() {
        let parse = |s: &str| Endpoint::try_from(s.to_owned());
        for (text, count, base) in [
            ("http://127.0.0.1:1/v1", 1, "/v1"),
            ("http://127.0.0.9:80", 1, ""),
            ("http://127.0.0.1:80/", 1, ""),
            ("http://[::1]:11434/v1/", 1, "/v1"),
            ("http://localhost:8080/a/b", 2, "/a/b"),
        ] {
            let endpoint = parse(text).unwrap();
            assert_eq!(endpoint.base, base, "{text}");
            assert!(matches!(endpoint.place, Place::Tcp(a) if a.len() == count));
        }
        let unix = parse("unix:/run/model.sock").unwrap();
        assert_eq!(unix.place, Place::Unix("/run/model.sock".into()));
        for bad in [
            "https://127.0.0.1:1/v1",
            "http://10.0.0.1:1/v1",
            "http://0.0.0.0:1/v1",
            "http://[::]:1/v1",
            "http://[::ffff:10.0.0.1]:1/v1",
            "http://example.org:1/v1",
            "http://localhost.example.org:1/v1",
            "http://127.0.0.1:1@example.org:1/v1",
            "http://localhost@example.org:1/v1",
            "http://127.1:1/v1",
            "http://localhost/v1",
            "http://localhost:99999/v1",
            "http://127.0.0.1:1/v1?key=x",
            "http://127.0.0.1:1/v1\r\nHost: x",
            "http://127.0.0.1:1/a b",
            "unix:model.sock",
            "127.0.0.1:1",
            "",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
