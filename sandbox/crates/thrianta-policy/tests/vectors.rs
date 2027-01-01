//! POL-05 and POL-07: vectors.toml, and random grants.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::expect_used
)]

use serde::Deserialize;
use std::time::Instant;
use thrianta_common::grant::{HostRule, SandboxPath, TaskGrant};
use thrianta_policy::{Address, ChangeKind, Engine, FileAction, Request, Runs, Verdict};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    case: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    grant: Option<String>,
    file: Option<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    ask: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
}

const TASK: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n";

/// `\xNN` in a path is that byte.
fn bytes(s: &str) -> Vec<u8> {
    let mut parts = s.split("\\x");
    let mut out = parts.next().unwrap().as_bytes().to_vec();
    for p in parts {
        out.push(u8::from_str_radix(&p[..2], 16).unwrap());
        out.extend(&p.as_bytes()[2..]);
    }
    out
}

fn ask(line: &str, f: impl FnOnce(&Request<'_>)) {
    let (what, rest) = line.split_once(' ').unwrap();
    let mut words = rest.split(' ');
    let to = words.next().unwrap();
    let flags: Vec<_> = words.collect();
    let known = ["dir", "setid", "public", "private", "unknown"];
    assert!(flags.iter().all(|f| known.contains(f)), "{line}");
    let has = |f: &str| flags.contains(&f);
    let path = match to.strip_prefix('@') {
        Some(name) => [b"\0", &bytes(name)[..]].concat(),
        None => bytes(to),
    };
    let action = match what {
        "file_read" => FileAction::Read,
        "file_write" => FileAction::Write,
        "file_create" => FileAction::Create,
        "file_delete" => FileAction::Delete,
        "file_rename" => FileAction::Rename,
        "file_chmod" => FileAction::Chmod,
        "exec" => return f(&Request::Exec { path: &path }),
        "make_code" => return f(&Request::MakeCode { path: &path }),
        "socket" => return f(&Request::Socket { path: &path }),
        "connect" => {
            let to: std::net::SocketAddr = to.parse().unwrap();
            let (ip, port) = (to.ip(), to.port());
            return f(&Request::Connect { ip, port });
        }
        "proxy" => {
            let target = HostRule::try_from(to.to_owned()).unwrap();
            let address = match flags[..] {
                ["public"] => Address::Public,
                ["private"] => Address::Private,
                ["unknown"] => Address::Unknown,
                _ => panic!("{line}"),
            };
            return f(&Request::Proxy {
                target: &target,
                address,
            });
        }
        "commit" => {
            let kind = if has("dir") {
                ChangeKind::Directory
            } else {
                ChangeKind::File
            };
            let path = [b"/workspace/", &path[..]].concat();
            return f(&Request::Commit {
                path: &path,
                kind,
                size: u64::MAX,
                mode: 0o644,
                runs: Runs::ByPath,
            });
        }
        _ => panic!("{line}"),
    };
    f(&Request::File {
        action,
        path: &path,
        directory: has("dir"),
        setid: has("setid"),
    });
}

#[test]
fn pol07_test_vectors() {
    let engine = Engine::new().unwrap();
    let all: Vectors = toml::from_str(include_str!("vectors.toml")).unwrap();
    let mut wrong = Vec::new();
    let mut asked = 0;
    for case in &all.case {
        let text = match (&case.grant, &case.file) {
            (Some(g), None) => format!("{TASK}{g}"),
            (None, Some(f)) => {
                let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/grants");
                std::fs::read_to_string(format!("{dir}/{f}")).unwrap()
            }
            _ => panic!("{}: `grant` or `file`", case.name),
        };
        let grant = TaskGrant::parse(text.as_bytes()).unwrap();
        let policy = engine.compile(&grant).unwrap();
        for (expected, lines) in [
            (Verdict::Allow, &case.allow),
            (Verdict::Ask, &case.ask),
            (Verdict::Deny, &case.deny),
        ] {
            for line in lines {
                asked += 1;
                ask(line, |request| {
                    let cedar = engine.decide(&policy, request);
                    let kernel = policy.kernel.decide(request);
                    if cedar.verdict != expected || kernel.is_some_and(|k| k != expected) {
                        wrong.push(format!(
                            "{}: {line}: {cedar:?}, kernel {kernel:?}, expected {expected:?}",
                            case.name
                        ));
                    }
                });
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    println!("{asked} questions");
}

/// The spec's own example.
#[test]
fn pol05_the_example_compiles() {
    let spec = include_str!("../../../docs/SANDBOX_SPEC.md");
    let toml = spec.split("```toml\n").nth(1).unwrap();
    let toml = toml.split("```").next().unwrap();
    let grant = TaskGrant::parse(toml.as_bytes()).unwrap();
    Engine::new().unwrap().compile(&grant).unwrap();
}

/// Random rules and questions from few names, so that they meet often.
#[test]
fn pol05_both_forms_agree_on_random_grants() {
    let mut state: u64 = 0x5eed;
    let mut random = |n: usize| {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    };
    // Rules are only for the project, questions for everything.
    const TOPS: [&str; 7] = [
        "/workspace",
        "/workspace",
        "/workspace",
        "/workspace",
        "/tmp",
        "/usr",
        "",
    ];
    const NAMES: [&str; 6] = ["a", "b", "ab", ".git", "ü", "a\\b"];
    let path = |random: &mut dyn FnMut(usize) -> usize, tops: usize| {
        let mut p = TOPS[random(tops)].to_owned();
        for _ in 0..random(4) {
            p += "/";
            p += NAMES[random(6)];
        }
        if p.is_empty() { "/".into() } else { p }
    };
    let engine = Engine::new().unwrap();
    let mut seen = [0; 3];
    for _ in 0..40 {
        let list = |random: &mut dyn FnMut(usize) -> usize| {
            let n = random(4);
            let entries = (0..n).map(|_| {
                let slash = ["", "/"][random(2)];
                format!("'{}{slash}'", path(random, 4))
            });
            entries.collect::<Vec<_>>().join(", ")
        };
        let [read, write, ask, read_only, deny] = [(); 5].map(|()| list(&mut random));
        let text = format!(
            "{TASK}[fs]\nread = [{read}]\nwrite = [{write}]\nask = [{ask}]\nread_only = [{read_only}]\ndeny = [{deny}]\n"
        );
        let grant = TaskGrant::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let policy = engine
            .compile(&grant)
            .unwrap_or_else(|e| panic!("{e}\n{text}"));
        for _ in 0..300 {
            let path = path(&mut random, 7);
            use FileAction::*;
            let request = Request::File {
                action: [Read, Write, Create, Delete, Rename, Chmod][random(6)],
                path: path.as_bytes(),
                directory: random(2) == 0,
                setid: random(8) == 0,
            };
            let cedar = engine.decide(&policy, &request);
            assert_eq!(
                Some(cedar.verdict),
                policy.kernel.decide(&request),
                "{request:?} {path}\n{text}"
            );
            seen[cedar.verdict as usize] += 1;
        }
    }
    assert!(seen.iter().all(|n| *n > 500), "{seen:?}");
}

/// POL-08, POL-09: whatever is added, no answer becomes less strict, and both forms still
/// agree. Also after several additions.
#[test]
fn pol09_what_is_added_never_allows_more() {
    let mut state: u64 = 0x7e57;
    let mut random = |n: usize| {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    };
    const NAMES: [&str; 3] = ["a", "b", ".git"];
    let path = |random: &mut dyn FnMut(usize) -> usize| {
        let names = (0..random(4)).map(|_| format!("/{}", NAMES[random(3)]));
        format!("/workspace{}", names.collect::<String>())
    };
    let engine = Engine::new().unwrap();
    let (mut stricter, mut asks) = (0, 0);
    for _ in 0..60 {
        let list = |random: &mut dyn FnMut(usize) -> usize| {
            let entries =
                (0..random(3)).map(|_| format!("'{}{}'", path(random), ["", "/"][random(2)]));
            entries.collect::<Vec<_>>().join(", ")
        };
        let [read, write, more, ask, read_only, deny] = [(); 6].map(|()| list(&mut random));
        let text = format!(
            "{TASK}[fs]\nread = [{read}]\nwrite = [{write}, {more}]\nask = [{ask}]\nread_only = [{read_only}]\ndeny = [{deny}]\n"
        )
        .replace("[, ", "[");
        let mut grant = TaskGrant::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let mut before = engine.compile(&grant).unwrap();
        for _ in 0..3 {
            let rule = format!("{}{}", path(&mut random), ["", "/"][random(2)]);
            let rule = SandboxPath::try_from(rule).unwrap();
            let deny = random(3) == 0;
            let new = if deny {
                grant.add_deny(rule)
            } else {
                grant.add_ask(rule)
            };
            let Some(new) = new.unwrap() else { continue };
            let after = engine.compile(&new).unwrap();
            for _ in 0..200 {
                use FileAction::*;
                let path = path(&mut random);
                let path = path.as_bytes();
                let request = match random(8) {
                    0 => Request::Commit {
                        path,
                        kind: ChangeKind::File,
                        size: 1,
                        mode: 0o644,
                        runs: Runs::ByPath,
                    },
                    1 => Request::Exec { path },
                    2 => Request::Socket { path },
                    _ => Request::File {
                        action: [Read, Write, Create, Delete, Rename, Chmod][random(6)],
                        path,
                        directory: random(2) == 0,
                        setid: random(8) == 0,
                    },
                };
                let [old, new_answer] =
                    [&before, &after].map(|p| engine.decide(p, &request).verdict);
                assert!(
                    new_answer >= old,
                    "{request}: {old:?}, then {new_answer:?}\n{text}{:?}",
                    new.added
                );
                let kernel = after.kernel.decide(&request);
                assert!(
                    kernel.is_none_or(|k| k == new_answer),
                    "{request}: {kernel:?}, {new_answer:?}"
                );
                stricter += u32::from(new_answer > old);
                asks += u32::from(new_answer == Verdict::Ask && old == Verdict::Allow);
            }
            (grant, before) = (new, after);
        }
    }
    assert!(stricter > 500 && asks > 200, "{stricter} {asks}");
}

/// SEC-19: the largest grant there can be, with the longest names. The daemon
/// does this once for every sandbox.
#[test]
fn pol05_a_large_grant_takes_no_time() {
    let list = |what: &str, n: usize| {
        // As many different directories as fit into a grant.
        let deep = |i: usize| format!("/{what}{i}{}", "/abcdefgh".repeat(31));
        let entries: Vec<_> = (0..n)
            .map(|i| format!("'/workspace{}/'", deep(i)))
            .collect();
        entries.join(",")
    };
    let hosts: Vec<_> = (0..256)
        .map(|i| format!("'*.{}h{i}.org:443'", "a.".repeat(6)))
        .collect();
    let programs: Vec<_> = (0..256).map(|i| format!("'/usr/bin/{i}'")).collect();
    let text = format!(
        "{TASK}[fs]\nread = [{}]\nwrite = [{}]\nask = [{}]\nread_only = [{}]\ndeny = [{}]\n[exec]\nmode = 'allowlist'\nallow = [{}]\n[net]\nallow_hosts = [{}]\n",
        list("r", 32),
        list("w", 32),
        list("s", 32),
        list("o", 32),
        list("d", 32),
        programs.join(","),
        hosts.join(",")
    );
    let grant = TaskGrant::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new().unwrap();
    let start = Instant::now();
    engine.compile(&grant).unwrap();
    println!("largest: {:?}", start.elapsed());
    let grant = TaskGrant::parse(TASK.as_bytes()).unwrap();
    let start = Instant::now();
    engine.compile(&grant).unwrap();
    println!("smallest: {:?}", start.elapsed());
}
