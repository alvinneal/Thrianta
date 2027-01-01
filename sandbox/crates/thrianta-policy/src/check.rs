//! POL-05: do the two forms of a grant say the same?

use crate::{Address, Engine, FileAction, Policy, PolicyError, Request, Ruling, Verdict};
use std::{collections::BTreeSet, net::IpAddr};
use thrianta_common::{
    grant::{HostPattern, HostRule, Net, SandboxPath, TaskGrant, Unlisted},
    request::{can_be_asked, is_metadata},
};

use FileAction::{Chmod, Create, Delete, Read, Rename, Write};

/// Everything that can be asked about one path.
const FILE: [(FileAction, bool, bool); 11] = [
    (Read, false, false),
    (Write, false, false),
    (Create, false, false),
    (Create, true, false),
    (Create, false, true),
    (Create, true, true),
    (Delete, false, false),
    (Rename, false, false),
    (Chmod, false, false),
    (Chmod, false, true),
    // Is about what is in it, and has to be the last.
    (Rename, true, false),
];

const FIXED: [&str; 11] = [
    "/",
    "/workspace",
    "/workspace/x",
    "/workspacex",
    "/usr/bin/x",
    "/tmp/x",
    "/tmpx",
    "/home/agent/x",
    "/home/x",
    "/dev/null",
    "/proc/self/x",
];

fn around(entry: &SandboxPath) -> Vec<String> {
    let name = entry.as_str().trim_end_matches('/');
    let Some((parent, _)) = name.rsplit_once('/') else {
        return Vec::new(); // "/"
    };
    let parent = if parent.is_empty() { "/" } else { parent };
    let ends = ["", "/x", "x"].map(|end| format!("{name}{end}"));
    [parent.to_owned()].into_iter().chain(ends).collect()
}

/// What the proxy does with a target that leads to such an address.
pub fn proxy(net: &Net, target: &HostRule, address: Address) -> Verdict {
    let covers = |rules: &[HostRule]| rules.iter().any(|r| r.covers(target));
    let listed = covers(&net.allow_hosts);
    let is_name = matches!(target.host, HostPattern::Exact(_));
    if is_metadata(&target.host) {
        Verdict::Deny
    } else if listed && (address == Address::Public || covers(&net.allow_private)) {
        Verdict::Allow
    } else if !listed
        && is_name
        && address == Address::Unknown
        && net.unlisted == Unlisted::Ask
        && can_be_asked(target.port)
    {
        Verdict::Ask
    } else {
        Verdict::Deny
    }
}

/// Asks both about every entry of the grant: itself, something in it, the
/// directory it is in, and a neighbour whose name only begins like it.
pub fn agree(engine: &Engine, policy: &Policy, grant: &TaskGrant) -> Result<(), PolicyError> {
    let kernel = |r: &Request<'_>| policy.kernel.decide(r);
    let fs = &grant.fs;
    let added = &grant.added;
    let lists = [
        &fs.read,
        &fs.write,
        &fs.ask,
        &fs.read_only,
        &fs.deny,
        &added.ask,
        &added.deny,
    ];
    let mut files: BTreeSet<String> = FIXED.map(String::from).into();
    files.extend(lists.into_iter().flatten().flat_map(around));
    let programs: BTreeSet<String> = grant.exec.allow.iter().flat_map(around).collect();
    for path in files.iter().map(String::as_bytes) {
        let file = FILE.map(|(action, directory, setid)| Request::File {
            action,
            path,
            directory,
            setid,
        });
        let socket = Request::Socket { path };
        let about = engine.locate(policy, &socket);
        let [same @ .., moved] = &file;
        for request in same.iter().chain([&socket]) {
            let cedar = engine.judge(about.as_ref(), request);
            compare(request, kernel(request), &cedar)?;
        }
        compare(moved, kernel(moved), &engine.decide(policy, moved))?;
    }
    for path in files.union(&programs).map(String::as_bytes) {
        for request in [Request::Exec { path }, Request::MakeCode { path }] {
            compare(&request, kernel(&request), &engine.decide(policy, &request))?;
        }
    }
    let abstract_name = Request::Socket { path: b"\0x" };
    let answer = kernel(&abstract_name);
    compare(
        &abstract_name,
        answer,
        &engine.decide(policy, &abstract_name),
    )?;
    for ip in [
        "127.0.0.1",
        "127.255.0.9",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "10.0.0.1",
        "1.1.1.1",
    ] {
        let ip: IpAddr = ip.parse().map_err(|_| PolicyError::Fixed(ip.into()))?;
        let request = Request::Connect { ip, port: 3000 };
        compare(&request, kernel(&request), &engine.decide(policy, &request))?;
    }
    let net = &grant.net;
    let fixed = [
        "other.example:443",
        "other.example:8443",
        "metadata.google.internal:80",
        "169.254.169.254:80",
    ];
    let fixed: Vec<HostRule> = fixed
        .into_iter()
        .filter_map(|h| h.to_owned().try_into().ok())
        .collect();
    for rule in net
        .allow_hosts
        .iter()
        .chain(&net.allow_private)
        .chain(&fixed)
    {
        for target in targets(rule).into_iter().chain([rule.clone()]) {
            for address in [Address::Unknown, Address::Public, Address::Private] {
                let request = Request::Proxy {
                    target: &target,
                    address,
                };
                let answer = Some(proxy(net, &target, address));
                compare(&request, answer, &engine.decide(policy, &request))?;
            }
        }
    }
    Ok(())
}

fn targets(rule: &HostRule) -> Vec<HostRule> {
    let at = |host, port| HostRule { host, port };
    let hosts = match &rule.host {
        HostPattern::Ip(_) => vec![rule.host.clone()],
        HostPattern::Exact(name) | HostPattern::Suffix(name) => ["", "a.", "x"]
            .map(|start| HostPattern::Exact(format!("{start}{name}")))
            .to_vec(),
    };
    let port = if rule.port == 1 { 2 } else { 1 };
    let other = at(rule.host.clone(), port);
    let same = hosts.into_iter().map(|h| at(h, rule.port));
    same.chain([other]).collect()
}

fn compare(
    request: &Request<'_>,
    kernel: Option<Verdict>,
    cedar: &Ruling,
) -> Result<(), PolicyError> {
    match kernel {
        Some(kernel) if kernel != cedar.verdict => Err(PolicyError::Disagree {
            request: request.to_string(),
            kernel,
            cedar: cedar.verdict,
            rule: cedar.rule.clone(),
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KernelRules;

    #[test]
    fn pol05_a_difference_is_found() {
        let engine = Engine::new().unwrap();
        let text = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n[fs]\nwrite = [\"/workspace/src/\"]\n\
            ask = [\"/workspace/a\"]\ndeny = [\"/workspace/src/x/\"]\n[exec]\nmode = \"allowlist\"\nallow = [\"/usr/bin/git\"]\njit = [\"/usr/bin/git\"]";
        let grant = TaskGrant::parse(text.as_bytes()).unwrap();
        let good = engine.compile(&grant).unwrap();
        // Another grant's rules for the kernel.
        let kernel = |from: &str, to: &str| {
            assert!(text.contains(from));
            let other = TaskGrant::parse(text.replace(from, to).as_bytes()).unwrap();
            KernelRules::of(&other).unwrap()
        };
        let wrong = [
            kernel("/workspace/src/\"", "/workspace/\""),
            kernel("/workspace/src/\"", "/workspace/src\""),
            kernel("deny = [\"/workspace/src/x/\"]", ""),
            kernel("deny =", "read_only ="),
            kernel("ask = [\"/workspace/a\"]", ""),
            kernel("[fs]", "[fs]\nread = [\"/workspace/src/\"]"),
            kernel("mode = \"allowlist\"", ""),
            kernel("mode =", "allow_workspace = true\nmode ="),
            kernel("jit = [\"/usr/bin/git\"]", ""),
        ];
        for (n, kernel) in wrong.into_iter().enumerate() {
            let mut policy = good.clone();
            policy.kernel = kernel;
            let r = agree(&engine, &policy, &grant);
            assert!(r.is_err(), "{n}");
        }
        agree(&engine, &good, &grant).unwrap();
    }
}
