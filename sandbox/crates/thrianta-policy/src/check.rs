//! POL-05: do the two forms of a grant say the same?

use crate::{Engine, FileAction, Policy, PolicyError, Request, Ruling, Verdict};
use std::{collections::BTreeSet, net::IpAddr};
use thrianta_common::grant::{HostPattern, HostRule, Net, SandboxPath, TaskGrant};

use FileAction::{Chmod, Create, Delete, Read, Rename, Write};

/// Everything that can be asked about one path.
const FILE: [(FileAction, bool, bool); 10] = [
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
pub fn proxy(net: &Net, target: &HostRule, public: bool) -> Verdict {
    let covers = |rules: &[HostRule]| rules.iter().any(|r| r.covers(target));
    if covers(&net.allow_hosts) && (public || covers(&net.allow_private)) {
        Verdict::Allow
    } else {
        Verdict::Deny
    }
}

/// Asks both about every entry of the grant: itself, something in it, the
/// directory it is in, and a neighbour whose name only begins like it.
pub fn agree(engine: &Engine, policy: &Policy, grant: &TaskGrant) -> Result<(), PolicyError> {
    let kernel = |r: &Request<'_>| policy.kernel.decide(r);
    let fs = &grant.fs;
    let lists = [&fs.read, &fs.write, &fs.ask, &fs.deny];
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
        for request in file.iter().chain([&socket]) {
            let cedar = engine.judge(about.as_ref(), request);
            compare(request, kernel(request), &cedar)?;
        }
    }
    for path in files.union(&programs).map(String::as_bytes) {
        let request = Request::Exec { path };
        compare(&request, kernel(&request), &engine.decide(policy, &request))?;
    }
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
    for rule in net.allow_hosts.iter().chain(&net.allow_private) {
        for target in targets(rule) {
            for public in [true, false] {
                let request = Request::Proxy {
                    target: &target,
                    public,
                };
                let answer = Some(proxy(net, &target, public));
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
            ask = [\"/workspace/a\"]\ndeny = [\"/workspace/src/x/\"]\n[exec]\nmode = \"allowlist\"\nallow = [\"/usr/bin/git\"]";
        let grant = TaskGrant::parse(text.as_bytes()).unwrap();
        let good = engine.compile(&grant).unwrap();
        let path = |s: &str| SandboxPath::try_from(s.to_owned()).unwrap();
        let wrong: [fn(&mut KernelRules, SandboxPath); 6] = [
            |k, p| k.write.push(p),
            |k, p| k.read.push(p),
            |k, _| k.deny.clear(),
            |k, _| k.ask.clear(),
            |k, _| k.programs = None,
            |k, _| k.programs.as_mut().unwrap().writable = true,
        ];
        for (n, change) in wrong.into_iter().enumerate() {
            let mut policy = good.clone();
            // The default lets everything in the project be read.
            let entry = if n == 1 { "/" } else { "/workspace/" };
            change(&mut policy.kernel, path(entry));
            let r = agree(&engine, &policy, &grant);
            // Reading outside is allowed anyway, so a rule for it changes nothing.
            assert_eq!(r.is_err(), n != 1, "{n}: {r:?}");
        }
    }
}
