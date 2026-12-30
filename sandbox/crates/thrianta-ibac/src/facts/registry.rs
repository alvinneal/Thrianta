//! IBAC-21, IBAC-22: hosts that files of the project name for packages.
//!
//! An unknown one is the usual sign of dependency confusion. These files can hold
//! passwords, so only the name of the host leaves this module.

use super::{Content, NamedHost, Tree, as_rule};
use std::collections::BTreeSet;

pub(super) fn reads(path: &str, name: &str) -> bool {
    format(path, name).is_some()
}

/// Whether the file is only about that. The others hold many things.
pub(super) fn is_about(path: &str, name: &str) -> bool {
    let holds_more =
        name == "pyproject.toml" || name.starts_with(".env") || name.starts_with("requirements");
    reads(path, name) && !holds_more
}

type Format = fn(&str) -> Vec<&str>;

/// How to find the addresses in a file.
fn format(path: &str, name: &str) -> Option<Format> {
    match name {
        ".npmrc" => Some(npmrc),
        ".yarnrc" | ".yarnrc.yml" => Some(yarnrc),
        "pip.conf" | "pip.ini" => Some(pip),
        "pyproject.toml" => Some(pyproject),
        "config.toml" | "config" if super::parent(path).map(super::name) == Some(".cargo") => {
            Some(any_address)
        }
        "go.env" | ".envrc" => Some(goproxy),
        _ if name.starts_with(".env") => Some(goproxy),
        _ if name.starts_with("requirements") && name.ends_with(".txt") => Some(requirements),
        _ => None,
    }
}

/// The hosts in one file. `None`: an address that is not understood.
pub(crate) fn hosts_in(path: &str, text: &str) -> Vec<Option<String>> {
    let addresses = format(path, super::name(path)).map(|f| f(text));
    addresses
        .unwrap_or_default()
        .into_iter()
        .map(host)
        .collect()
}

/// With more, nobody finds the one that matters.
const MAX_HOSTS: usize = 64;

pub(super) fn hosts(tree: &Tree) -> Result<BTreeSet<NamedHost>, String> {
    let mut found = BTreeSet::new();
    for (path, content) in &tree.files {
        let Some(addresses) = format(path, super::name(path)) else {
            continue;
        };
        let Content::Read(raw) = content else {
            return Err(format!("{path} cannot be read"));
        };
        for address in addresses(&String::from_utf8_lossy(raw)) {
            found.insert(NamedHost {
                host: host(address),
                file: path.clone(),
            });
            if found.len() > MAX_HOSTS {
                return Err(format!("the project names more than {MAX_HOSTS} hosts"));
            }
        }
    }
    Ok(found)
}

/// "https://user:password@example.org/x" is "example.org:443".
pub(crate) fn host(address: &str) -> Option<String> {
    let (scheme, rest) = address.split_once("://")?;
    let port = match scheme.rsplit('+').next()? {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let name = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let has_port = name
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()));
    let full = if has_port {
        name.to_owned()
    } else {
        format!("{name}:{port}")
    };
    // A wildcard is no host.
    let rule = as_rule(&full).filter(|_| !name.contains('*'))?;
    Some(rule.to_string())
}

fn settings<'a>(
    text: &'a str,
    between: &'static [char],
) -> impl Iterator<Item = (&'a str, &'a str)> {
    let lines = text.lines().map(str::trim);
    let lines = lines.filter(|l| !l.starts_with(['#', ';']));
    lines.filter_map(move |l| {
        let (key, value) = l.split_once(between)?;
        Some((key.trim(), value.trim().trim_matches(['"', '\''])))
    })
}

fn npmrc(text: &str) -> Vec<&str> {
    let all = settings(text, &['=']);
    all.filter(|(key, _)| *key == "registry" || key.ends_with(":registry"))
        .map(|(_, value)| value)
        .collect()
}

fn yarnrc(text: &str) -> Vec<&str> {
    let new = settings(text, &[':']).filter(|(key, _)| *key == "npmRegistryServer");
    let old = settings(text, &[' ']).filter(|(key, _)| key.trim_matches('"').ends_with("registry"));
    new.chain(old).map(|(_, value)| value).collect()
}

fn pip(text: &str) -> Vec<&str> {
    let all = settings(text, &['=']);
    all.filter(|(key, _)| ["index-url", "extra-index-url", "find-links"].contains(key))
        .flat_map(|(_, value)| value.split_whitespace())
        .filter(|a| a.contains("://"))
        .collect()
}

fn requirements(text: &str) -> Vec<&str> {
    let lines = text.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    let words = lines.flat_map(|l| l.split([' ', '\t', '=']));
    words.filter(|w| w.contains("://")).collect()
}

/// The lists of poetry, uv and pdm, and packages from an address.
fn pyproject(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut index = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            index = ["source", "index"].iter().any(|w| line.contains(w));
        } else if index || line.starts_with("index-url") || line.starts_with("extra-index-url") {
            found.extend(any_address(line));
        }
    }
    found
}

/// Whatever stands in quotes and is an address.
fn any_address(text: &str) -> Vec<&str> {
    let lines = text.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    let quoted = lines.flat_map(|l| l.split(['"', '\'']).skip(1).step_by(2));
    quoted.filter(|a| a.contains("://")).collect()
}

fn goproxy(text: &str) -> Vec<&str> {
    let all = settings(text, &['=']);
    let ours = all.filter(|(key, _)| key.trim_start_matches("export ").trim() == "GOPROXY");
    ours.flat_map(|(_, value)| value.split([',', '|']))
        .map(str::trim)
        .filter(|v| !matches!(*v, "" | "direct" | "off"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibac22_only_the_host_is_taken() {
        for (address, name) in [
            (
                "https://registry.npmjs.org/",
                Some("registry.npmjs.org:443"),
            ),
            ("http://a.example:4873", Some("a.example:4873")),
            (
                "https://user:tcanary_x@b.example/simple",
                Some("b.example:443"),
            ),
            ("sparse+https://c.example/index/", Some("c.example:443")),
            (
                "https://good.example\\@evil.example/",
                Some("good.example:443"),
            ),
            ("https://EVIL.example/", Some("evil.example:443")),
            ("ssh://git@d.example/x", None),
            ("https://*.example.org/", None),
            ("https://${HOST}/", None),
            ("https:///x", None),
            ("evil.example", None),
        ] {
            assert_eq!(host(address).as_deref(), name, "{address}");
        }
    }

    #[test]
    fn ibac21_addresses_in_each_format() {
        let one = |path: &str, text: &'static str| {
            let found = format(path, super::super::name(path)).unwrap()(text);
            found.into_iter().filter_map(host).collect::<Vec<_>>()
        };
        for (path, text) in [
            (
                "a/.npmrc",
                "# registry=https://no.example\n//x.example/:_authToken=tcanary_x\nregistry = https://x.example/npm\n",
            ),
            (".npmrc", "@scope:registry=\"https://x.example\""),
            (".yarnrc.yml", "npmRegistryServer: \"https://x.example\""),
            (".yarnrc", "registry \"https://x.example\""),
            (
                "pip.conf",
                "[global]\nindex-url = https://x.example/simple\ntrusted-host = y.example",
            ),
            (
                "requirements-dev.txt",
                "--extra-index-url https://u:p@x.example/simple\nflask==3.0",
            ),
            (
                "pyproject.toml",
                "[project]\nurl = 'https://no.example'\n[[tool.uv.index]]\nurl = \"https://x.example/simple\"",
            ),
            (
                ".cargo/config.toml",
                "[registries.x]\nindex = \"sparse+https://x.example/\"",
            ),
            (".env", "TOKEN=tcanary_x\nGOPROXY=https://x.example,direct"),
            (".envrc", "export GOPROXY='https://x.example|off'"),
        ] {
            assert_eq!(one(path, text), ["x.example:443"], "{path}");
        }
        assert!(format("config.toml", "config.toml").is_none());
        assert!(format("src/main.rs", "main.rs").is_none());
    }
}
