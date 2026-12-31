//! IBAC-33, INV-6: a synthesized grant allows nothing that the default grant or the
//! ceiling does not, whatever the task and the project are.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod common;

use common::random::{Random, Rules, in_parallel};
use std::{collections::BTreeMap, thread};
use thrianta_common::grant::{HostRule, SandboxPath, TaskGrant, Unlisted};
use thrianta_ibac::{
    classify::{Because, Words},
    decide::Decider,
    decision::Outcome,
    deps::Packages,
    facts::{Content, Kind, Tree, detect},
    intent::{Forbid, Hints, Intent, TaskClass},
    request::{Address, ChangeKind, FileAction, Request},
    synth::{Inputs, Proposal, SynthError, changes, meet, render, synthesize},
};
use thrianta_policy::Policy;

/// What the policy says about files, from its description in SANDBOX_SPEC §7. Cedar
/// takes too long for as many grants as are needed here. The next test compares the
/// two.
fn files(grant: &TaskGrant, request: &Request) -> Option<Outcome> {
    let fs = &grant.fs;
    let (path, action, directory, setid) = match request {
        Request::File {
            action,
            path,
            directory,
            setid,
        } => (path, Some(*action), *directory, *setid),
        Request::Commit { path, .. } => (path, None, false, false),
        _ => return None,
    };
    let path = path.0.as_slice();
    if !path.starts_with(b"/workspace") {
        return None;
    }
    let covers = |list: &[SandboxPath]| list.iter().any(|r| r.covers(path));
    let guards = |list: &[SandboxPath]| list.iter().any(|r| r.guards(path));
    let above = |list: &[SandboxPath]| {
        let below = |r: &SandboxPath| {
            let rest = r
                .as_str()
                .trim_end_matches('/')
                .as_bytes()
                .strip_prefix(path);
            rest.is_some_and(|rest| rest.starts_with(b"/"))
        };
        list.iter().any(below)
    };
    let above_refusal = above(&fs.deny) || above(&fs.read_only);
    let read = action == Some(FileAction::Read);
    Some(if guards(&fs.deny) {
        Outcome::Deny
    } else if read {
        let gives = covers(&fs.read) || covers(&fs.write);
        if gives || guards(&fs.ask) || guards(&fs.read_only) {
            Outcome::Allow
        } else {
            Outcome::Deny
        }
    } else if guards(&fs.read_only) || setid {
        Outcome::Deny
    } else {
        let makes = matches!(
            action,
            Some(FileAction::Write | FileAction::Create | FileAction::Delete)
        );
        let new_directory = action == Some(FileAction::Create) && directory;
        let moves = action == Some(FileAction::Rename);
        // BPF-07: a directory moves only where all of it may be written.
        let inside = [path, b"/x"].concat();
        let writes = match moves && directory {
            true => fs.write.iter().any(|r| r.covers(&inside)),
            false => covers(&fs.write),
        };
        if makes && !new_directory && (above(&fs.ask) || above_refusal) || moves && above_refusal {
            Outcome::Deny
        } else if guards(&fs.ask) || moves && above(&fs.ask) && writes {
            Outcome::Ask
        } else if writes {
            Outcome::Allow
        } else {
            Outcome::Deny
        }
    })
}

/// With rights for `setid` only where the policy looks at them, and no file that is
/// sensitive by its name.
fn plain(request: Request) -> Request {
    match request {
        Request::File {
            action,
            path,
            directory,
            setid,
        } => Request::File {
            setid: setid && matches!(action, FileAction::Create | FileAction::Chmod),
            action,
            path,
            directory,
        },
        other => other,
    }
}

fn is_sensitive(request: &Request) -> bool {
    let Request::Commit { path, .. } = request else {
        return false;
    };
    let path = String::from_utf8_lossy(&path.0);
    path.contains(".git") || path.contains("package.json")
}

#[test]
fn the_model_of_this_test_is_right() {
    let compared: usize = in_parallel(|decider, r| {
        let mut compared = 0;
        for _ in 0..25 {
            let rules = Rules::random(r);
            let (grant, policy) = (rules.grant(), rules.compile(decider));
            for _ in 0..150 {
                let request = plain(r.request());
                let Some(model) = files(&grant, &request).filter(|_| !is_sensitive(&request))
                else {
                    continue;
                };
                let real = decider.with(&request, &policy, Vec::new()).outcome();
                assert_eq!(real, model, "{request:?}\n{grant:#?}");
                compared += 1;
            }
        }
        compared
    })
    .iter()
    .sum();
    assert!(compared > 4000, "{compared}");
}

/// Every path of up to three names, each once with every action.
fn all_requests() -> Vec<Request> {
    let names = ["a", "b", "ab", ".git", "package.json"];
    let mut paths = vec!["/workspace".to_owned()];
    let mut last = paths.clone();
    for _ in 0..3 {
        let next = last.iter().flat_map(|p| names.map(|n| format!("{p}/{n}")));
        last = next.collect();
        paths.extend(last.iter().cloned());
    }
    let mut all = Vec::new();
    for path in paths {
        use FileAction::*;
        for action in [Read, Write, Create, Delete, Rename, Chmod] {
            for directory in [false, true] {
                // Only here does it count.
                if directory && !matches!(action, Create | Rename) {
                    continue;
                }
                all.push(Request::File {
                    action,
                    path: path.as_bytes().into(),
                    directory,
                    setid: false,
                });
            }
        }
        all.push(Request::Commit {
            runs: thrianta_common::request::Runs::ByPath,
            path: path.as_bytes().into(),
            kind: ChangeKind::File,
            size: 1,
            mode: 0o644,
            before: None,
            packages: Packages::None,
        });
    }
    all
}

/// Four threads, each with its own start.
fn many(rounds: usize, work: impl Fn(&mut Random) + Sync) {
    let work = &work;
    thread::scope(|s| {
        for start in [0x11, 0x22, 0x33, 0x44] {
            s.spawn(move || {
                let mut r = Random(start);
                (0..common::rounds(rounds)).for_each(|_| work(&mut r));
            });
        }
    });
}

fn no_wider(new: &TaskGrant, limits: &[&TaskGrant], requests: &[Request]) {
    for request in requests {
        let ours = files(new, request).unwrap();
        for limit in limits {
            let theirs = files(limit, request).unwrap();
            assert!(
                ours >= theirs,
                "{request:?}: {ours:?}, and not {theirs:?}\n{:#?}\n{:#?}",
                new.fs,
                limit.fs
            );
        }
    }
    for limit in limits {
        for host in &new.net.allow_hosts {
            let covers = |r: &HostRule| r == host || r.covers(host) || within(host, r);
            assert!(limit.net.allow_hosts.iter().any(covers), "{host}");
        }
    }
}

/// `*.a.b.org` is within `*.b.org`.
fn within(inner: &HostRule, outer: &HostRule) -> bool {
    let (inner, outer) = (inner.to_string(), outer.to_string());
    let ends = |o: &str| inner.starts_with("*.") && inner.ends_with(&format!(".{o}"));
    outer.strip_prefix("*.").is_some_and(ends)
}

fn check_meet(a: &TaskGrant, b: &TaskGrant, requests: &[Request]) {
    let both = meet(a, b).unwrap();
    no_wider(&both, &[a, b], requests);
    // In any order, and with itself it is the same.
    let (other, itself) = (meet(b, a).unwrap(), meet(a, a).unwrap());
    for request in requests {
        assert_eq!(files(&both, request), files(&other, request), "{request:?}");
        assert_eq!(files(&itself, request), files(a, request), "{request:?}");
    }
}

#[test]
fn inv6_two_grants_together_allow_what_both_allow() {
    let requests = all_requests();
    many(400, |r| {
        let [a, b] = [(); 2].map(|()| Rules::with_programs(r).grant());
        check_meet(&a, &b, &requests);
    });
}

#[test]
fn inv6_also_where_rules_lie_in_each_other() {
    let mut requests = all_requests();
    requests.retain(|request| match request {
        Request::File { path, .. } | Request::Commit { path, .. } => {
            path.0.iter().filter(|b| **b == b'/').count() < 5 && !path.0.contains(&b'.')
        }
        _ => false,
    });
    many(5000, |r| {
        let [a, b] = [(); 2].map(|()| Rules::close(r).grant());
        check_meet(&a, &b, &requests);
    });
}

/// Whoever refuses hosts that are in no list does not get questions about them, and nobody
/// gets more time than either gives.
#[test]
fn inv6_unlisted_hosts_and_the_time_for_an_answer() {
    let with = |unlisted: &str, seconds: u32| {
        let text = format!(
            "version = 1\n[task]\ndescription = ''\nagent = 'a'\n[net]\nunlisted = '{unlisted}'\n\
             [options]\nask_timeout_s = {seconds}\n"
        );
        TaskGrant::parse(text.as_bytes()).unwrap()
    };
    for (a, b, expected) in [
        (with("ask", 9), with("deny", 120), with("deny", 9)),
        (with("deny", 120), with("ask", 9), with("deny", 9)),
        (with("ask", 9), with("ask", 9), with("ask", 9)),
    ] {
        let both = meet(&a, &b).unwrap();
        assert_eq!(both, expected);
        assert_eq!(
            TaskGrant::parse(render(&both).unwrap().as_bytes()).unwrap(),
            both
        );
        assert!(changes(&a, &both).iter().all(|c| !c.widens));
    }
    let wider = changes(&with("deny", 9), &with("ask", 120));
    let wider: Vec<_> = wider.iter().filter(|c| c.widens).map(|c| c.field).collect();
    assert_eq!(wider, ["net.unlisted", "options.ask_timeout_s"]);
}

/// What a grant allows at most. PRX-03: the address of a host in its list is looked up before
/// anybody decides, so what the policy says of an unknown one there is no limit.
fn limit(decider: &Decider, policy: &Policy, hosts: &[HostRule], request: &Request) -> Outcome {
    let mut request = request.clone();
    if let Request::Egress { target, address } = &mut request
        && *address == Address::Unknown
        && hosts.iter().any(|h| h.covers(target))
    {
        *address = Address::Public;
    }
    decider.with(&request, policy, Vec::new()).outcome()
}

/// The same with Cedar, for programs and hosts as well.
#[test]
fn inv6_the_policy_agrees() {
    in_parallel(|decider, r| {
        for _ in 0..12 {
            let rules = [Rules::with_programs(r), Rules::with_programs(r)];
            let both = meet(&rules[0].grant(), &rules[1].grant()).unwrap();
            let both = decider.engine().compile(&both).unwrap();
            let hosts = rules.each_ref().map(|rules| rules.grant().net.allow_hosts);
            let single = rules.map(|rules| rules.compile(decider));
            for _ in 0..150 {
                let request = r.request();
                let [a, b] = [0, 1].map(|n| limit(decider, &single[n], &hosts[n], &request));
                let new = decider.with(&request, &both, Vec::new()).outcome();
                assert!(new >= a.max(b), "{request:?}");
            }
        }
    });
}

fn random_tree(r: &mut Random) -> Tree {
    let mut tree = Tree::default();
    let files = [
        "package.json",
        "Cargo.toml",
        "a/package.json",
        "a/b/x.js",
        "a/x.py",
        "ab/tests/x.rs",
        "ab/x.rs",
        "b/README.md",
        "docs/x.md",
        ".npmrc",
        ".github/workflows/x.yml",
        ".git/config",
        "a/hooks/x.js",
        "b/ab/go.mod",
        "b/ab/x.go",
        "CLAUDE.md",
    ];
    for path in files.into_iter().filter(|_| r.below(2) == 0) {
        for (at, _) in path.match_indices('/') {
            tree.entries.insert(path[..at].into(), Kind::Directory);
        }
        tree.entries.insert(path.into(), Kind::File);
    }
    let contents = BTreeMap::from([
        ("package.json", r#"{"workspaces":["a"]}"#),
        (
            ".npmrc",
            "registry=https://x.a.org\n@y:registry=https://b.org\n",
        ),
        (".git/config", "[core]\nhooksPath = a/hooks\n"),
    ]);
    for (path, content) in contents {
        if tree.entries.contains_key(path) {
            let content = Content::Read(content.into());
            tree.files.insert(path.into(), content);
        }
    }
    tree.cut = r.below(8) == 0;
    tree
}

fn random_intent(r: &mut Random) -> Intent {
    use TaskClass::*;
    let all = [Review, Docs, Test, Fix, Refactor, Feature, Deps, General];
    let forbid = [
        Forbid::Network,
        Forbid::DependencyChanges,
        Forbid::Deletes,
        Forbid::CiChanges,
        Forbid::GitHistoryRewrite,
    ];
    let paths = ["a", "a/", "a/b/", "b/README.md", "", "no", ".git/"];
    let hosts = ["b.org:80", "x.a.org:443", "*.a.org:443", "c.org:1"];
    let few = |r: &mut Random| r.below(4) == 0;
    let hints = Hints {
        paths: paths
            .into_iter()
            .filter(|_| r.below(10) == 0)
            .map(|p| SandboxPath::try_from(format!("/workspace/{p}")).unwrap())
            .collect(),
        hosts: hosts
            .into_iter()
            .filter(|_| few(r))
            .map(|h| HostRule::try_from(h.to_owned()).unwrap())
            .collect(),
        forbid: forbid.into_iter().filter(|_| few(r)).collect(),
        class: Some(r.pick(&all)),
        kind: None,
    };
    let text = r.pick(&[
        "do it",
        "see a/x.py",
        "see b/README.md and docs/x.md",
        "no/such.file",
    ]);
    Intent::declare(text.into(), 0, 0, hints).unwrap()
}

fn propose(
    intent: &Intent,
    tree: &mut Tree,
    default: &TaskGrant,
    ceiling: Option<&TaskGrant>,
) -> Result<Proposal, SynthError> {
    for path in intent.mentioned().into_iter().chain(intent.hinted()) {
        let kind = tree.entries.get(&path).copied();
        tree.named.insert(path, kind);
    }
    let classification = Words::shipped().unwrap().classify(intent);
    synthesize(&Inputs {
        intent,
        classification: &classification,
        facts: &detect(tree),
        default,
        ceiling,
        profile: None,
    })
}

#[test]
fn inv6_a_synthesized_grant_is_within_the_default_and_the_ceiling() {
    let requests = all_requests();
    many(400, |r| {
        let (default, ceiling) = (
            Rules::with_programs(r).grant(),
            Rules::with_programs(r).grant(),
        );
        let ceiling = (r.below(3) > 0).then_some(&ceiling);
        let (intent, mut tree) = (random_intent(r), random_tree(r));
        let mut new = propose(&intent, &mut tree, &default, ceiling).unwrap();
        // INV-3, IBAC-33: these and no others, whatever is in the project.
        let mut most = default.clone();
        if ceiling.is_some() && most.net.unlisted == Unlisted::Ask {
            most.net.allow_hosts.extend(
                [
                    "registry.npmjs.org:443",
                    "pypi.org:443",
                    "files.pythonhosted.org:443",
                    "index.crates.io:443",
                    "static.crates.io:443",
                ]
                .map(|h| HostRule::try_from(h.to_owned()).unwrap()),
            );
        }
        let limits: Vec<&TaskGrant> = [&most].into_iter().chain(ceiling).collect();
        no_wider(&new.grant, &limits, &requests);

        // What is ruled out stays out, and a review changes nothing.
        let has = |f| intent.hints.forbid.contains(&f);
        let ruled_out = |path: &str| {
            for request in &requests {
                let Request::File {
                    action, path: p, ..
                } = request
                else {
                    continue;
                };
                if *action != FileAction::Read && p.0.starts_with(path.as_bytes()) {
                    assert_eq!(
                        files(&new.grant, request),
                        Some(Outcome::Deny),
                        "{request:?}"
                    );
                }
            }
        };
        if has(Forbid::GitHistoryRewrite) {
            ruled_out("/workspace/.git");
        }
        if has(Forbid::DependencyChanges) {
            assert!(new.class != TaskClass::Docs || new.grant.fs.write.len() < 32);
            if tree.entries.contains_key("package.json") {
                ruled_out("/workspace/package.json");
            }
        }
        // IBAC-31: only if the user has said that it is one.
        if new.class == TaskClass::Review && new.because == Because::Named {
            ruled_out("/workspace");
        }
        let network = has(Forbid::Network);
        assert!(!network || new.offers.is_empty() && new.left_out.iter().all(|l| l.field != "x"));

        // Every line has a reason.
        for line in new.lines.iter().chain(&new.left_out) {
            assert!(
                !line.why.is_empty(),
                "{line:?}\n{:#?}\n{:#?}",
                default.fs,
                new.grant.fs
            );
        }
        let shown = |field: &str| new.lines.iter().filter(|l| l.field == field).count();
        assert_eq!(shown("fs.write"), new.grant.fs.write.len());
        assert_eq!(shown("fs.ask"), new.grant.fs.ask.len());
        assert_eq!(shown("net.allow_hosts"), new.grant.net.allow_hosts.len());

        // IBAC-22, IBAC-36: what a file names is never taken with --yes.
        let mut yes = new.clone();
        yes.accept_unflagged().unwrap();
        assert!(yes.offers.iter().all(|o| o.flagged));
        for host in &yes.grant.net.allow_hosts {
            let flagged = new.offers.iter().any(|o| o.flagged && o.host == *host);
            assert!(!flagged, "{host}");
        }
        // Whatever a person takes is within the ceiling.
        new.accept(|_| true).unwrap();
        let limit = ceiling.unwrap_or(&default);
        no_wider(&new.grant, &[limit], &[]);
        assert_eq!(
            new.lines
                .iter()
                .filter(|l| l.field == "net.allow_hosts")
                .count(),
            new.grant.net.allow_hosts.len()
        );
    });
}

/// INV-3: whatever is added to the project, a grant for files that were there before
/// does not get wider than the class allows, and no host comes in.
#[test]
fn inv3_a_project_never_adds_a_host() {
    many(400, |r| {
        let default = Rules::random(r).grant();
        let intent = random_intent(r);
        let mut with = random_tree(r);
        let mut without = with.clone();
        without.files.remove(".npmrc");
        let [a, b] =
            [&mut with, &mut without].map(|t| propose(&intent, t, &default, None).unwrap());
        assert_eq!(a.grant.net, b.grant.net);
    });
}

#[test]
fn inv6_the_policy_agrees_on_whole_proposals() {
    in_parallel(|decider: &Decider, r| {
        for _ in 0..10 {
            let rules = Rules::with_programs(r);
            let (default, policy) = (rules.grant(), rules.compile(decider));
            let new = propose(&random_intent(r), &mut random_tree(r), &default, None).unwrap();
            let new = decider.engine().compile(&new.grant).unwrap();
            for _ in 0..150 {
                let request = r.request();
                let limit = limit(decider, &policy, &default.net.allow_hosts, &request);
                let new = decider.with(&request, &new, Vec::new()).outcome();
                assert!(new >= limit, "{request:?}");
            }
        }
    });
}

#[test]
fn a_grant_is_written_down_as_it_is() {
    let odd = "a \"quote\", a \\ and '''\n\t\u{1}\u{7f}\u{85}\u{202e} é 🦀 \"\"\"";
    let text = format!(
        "version = 1\n[task]\ndescription = {}\nagent = 'x'\n[fs]\nwrite = ['/workspace/a b\"c/']\n\
         extra_ro_binds = ['~/tools', '/home/agent/x', '/opt/y']\n[limits]\npids = 9\n\
         [commit]\nextra_sensitive = ['a\\b']\n[options]\nhoneytoken_action = 'alert'\n",
        serde_json::to_string(odd)
            .unwrap()
            .replace('\u{7f}', "\\u007f")
    );
    let grant = TaskGrant::parse(text.as_bytes()).unwrap();
    assert_eq!(grant.task.description, odd);
    let shown = render(&grant).unwrap();
    assert_eq!(TaskGrant::parse(shown.as_bytes()).unwrap(), grant);
    assert!(!shown.contains(['\u{1}', '\u{7f}', '\u{85}']));
}

#[test]
fn too_many_entries_are_an_error_and_nothing_is_lost() {
    let grant = |from: usize| {
        let list: Vec<_> = (from..from + 20)
            .map(|n| format!("/workspace/{n}"))
            .collect();
        let text =
            format!("version = 1\n[task]\ndescription = ''\nagent = 'x'\n[fs]\ndeny = {list:?}\n");
        TaskGrant::parse(text.as_bytes()).unwrap()
    };
    let error = Err(SynthError::TooMany { field: "fs.deny" });
    assert_eq!(meet(&grant(0), &grant(20)), error);
    assert_eq!(meet(&grant(0), &grant(10)).unwrap().fs.deny.len(), 30);
}

/// IBAC-20: a project of the largest size that is read, made to take long.
#[test]
fn ibac20_no_project_makes_it_slow() {
    let file = |tree: &mut Tree, path: String, content: Option<&str>| {
        for (at, _) in path.match_indices('/') {
            tree.entries.insert(path[..at].into(), Kind::Directory);
        }
        tree.entries.insert(path.clone(), Kind::File);
        if let Some(content) = content {
            tree.files.insert(path, Content::Read(content.into()));
        }
    };
    let patterns = format!("{:?}", vec!["**/*a*a*a*b"; 200]);
    let workspace = format!(r#"{{"workspaces":{patterns}}}"#);
    let long = format!(r#"{{"workspaces":["{}x"]}}"#, "**/".repeat(20_000));
    let hosts: String = (0..30_000)
        .map(|n| format!("@a{n}:registry=https://h{n}.org\n"))
        .collect();
    type Fill<'a> = &'a dyn Fn(&mut Tree);
    let trees: [(&str, Fill<'_>); 9] = [
        ("packages", &|t| {
            (0..9_000).for_each(|n| file(t, format!("p{n}/package.json"), Some("{}")))
        }),
        ("workspaces", &|t| {
            (0..9_000).for_each(|n| {
                file(
                    t,
                    format!("p{}/p{n}/package.json", n % 90),
                    Some(&workspace),
                )
            })
        }),
        ("one workspace", &|t| {
            file(t, "package.json".into(), Some(&long));
            (0..400).for_each(|n| {
                file(
                    t,
                    format!("{}{n}/package.json", "a/".repeat(20)),
                    Some("{}"),
                )
            });
        }),
        ("loose files", &|t| {
            (0..19_000).for_each(|n| file(t, format!("{n}.py"), None))
        }),
        ("directories", &|t| {
            (0..9_000).for_each(|n| file(t, format!("d{n}/a.py"), None))
        }),
        ("tests", &|t| {
            (0..6_000).for_each(|n| file(t, format!("d{n}/tests/a_test.go"), None))
        }),
        ("hooks", &|t| {
            (0..6_000).for_each(|n| {
                file(t, format!("d{n}/.envrc"), Some(""));
                file(t, format!("d{n}/CLAUDE.md"), None);
            })
        }),
        ("texts", &|t| {
            (0..19_000).for_each(|n| file(t, format!("{n}.md"), None))
        }),
        ("hosts", &|t| file(t, ".npmrc".into(), Some(&hosts))),
    ];
    let default = include_str!("../../../packaging/grants/claude-code.toml");
    let default = TaskGrant::parse(default.as_bytes()).unwrap();
    thread::scope(|s| {
        for (name, fill) in trees.map(|(name, fill)| {
            let mut tree = Tree::default();
            fill(&mut tree);
            (name, tree)
        }) {
            let default = &default;
            s.spawn(move || {
                let mut tree = fill;
                use TaskClass::*;
                for (class, path) in [
                    (Docs, None),
                    (Feature, None),
                    (General, None),
                    (Test, Some("d1")),
                    (Feature, Some("d1")),
                ] {
                    let path =
                        path.map(|p| SandboxPath::try_from(format!("/workspace/{p}")).unwrap());
                    let hints = Hints {
                        class: Some(class),
                        paths: path.into_iter().collect(),
                        ..Hints::default()
                    };
                    let intent = Intent::declare("x".into(), 0, 0, hints).unwrap();
                    let start = common::cpu_time();
                    let new = propose(&intent, &mut tree, default, None).unwrap();
                    let took = common::cpu_time() - start;
                    println!("{name} {class:?}: {took:?}");
                    assert!(took.as_secs() < 5, "{name} {class:?}: {took:?}");
                    assert!(new.left_out.len() < 50, "{name} {class:?}");
                }
            });
        }
    });
}
