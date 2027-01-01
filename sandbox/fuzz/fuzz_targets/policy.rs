#![no_main]
//! POL-05: every grant that parses can be compiled, and Cedar and the kernel
//! rules give the same answer to any question. What is no normal path is
//! refused.
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use thrianta_common::{
    grant::{SandboxPath, TaskGrant},
    request::Runs,
    sensitive,
};
use thrianta_policy::{Engine, FileAction, Request, Verdict};

static ENGINE: OnceLock<Engine> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let engine = ENGINE.get_or_init(|| Engine::new().unwrap());
    // First what is asked, then the grant.
    let Some((&[how], data)) = data.split_first_chunk::<1>() else {
        return;
    };
    let end = data.iter().position(|b| *b == b'\n').unwrap_or(data.len());
    let (path, grant) = data.split_at(end);
    let mut doc = b"version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n".to_vec();
    doc.extend_from_slice(grant);
    let Ok(grant) = TaskGrant::parse(&doc) else {
        return;
    };
    let policy = engine.compile(&grant).unwrap_or_else(|e| panic!("{e}"));
    use FileAction::{Chmod, Create, Delete, Read, Rename, Write};
    let actions = [Read, Write, Create, Delete, Rename, Chmod];
    let file = Request::File {
        action: actions[usize::from(how >> 2) % actions.len()],
        path,
        directory: how & 1 != 0,
        setid: how & 2 != 0,
    };
    for request in [file, Request::Exec { path }, Request::Socket { path }] {
        let kernel = policy.kernel.decide(&request).unwrap();
        assert_eq!(
            engine.decide(&policy, &request).verdict,
            kernel,
            "{request}"
        );
        let abstract_name = matches!(request, Request::Socket { path: [0, ..] });
        if abstract_name {
            assert_eq!(kernel, Verdict::Allow);
        } else if !path.starts_with(b"/")
            || path.windows(2).any(|w| w == b"//")
            || path.contains(&0)
        {
            assert_eq!(kernel, Verdict::Deny);
        }
        // Reading may be allowed anywhere, changing only in known places.
        if let Request::File { action, .. } = request
            && action != Read
            && kernel != Verdict::Deny
            && ![&b"/tmp"[..], b"/home/agent", b"/dev", b"/proc"]
                .iter()
                .any(|t| path.starts_with(t))
        {
            let fs = &grant.fs;
            assert!(
                fs.write.iter().any(|r| r.covers(path)) || fs.ask.iter().any(|r| r.guards(path))
            );
            assert!(!fs.deny.iter().any(|r| r.guards(path)));
            assert!(!fs.read_only.iter().any(|r| r.guards(path)));
            // BPF-07: a directory does not take something protected with it.
            let below = |r: &SandboxPath| {
                let rest = r.as_str().as_bytes().strip_prefix(path);
                rest.is_some_and(|rest| rest.starts_with(b"/") && rest != b"/")
            };
            if action == Rename {
                assert!(!fs.deny.iter().chain(&fs.read_only).any(below));
                assert!(kernel == Verdict::Ask || !fs.ask.iter().any(below));
            }
        }
    }
    for runs in [Runs::ByPath, Runs::Hooks, Runs::SameParts] {
        let _ = sensitive::kind(path, how & 1 != 0, &grant.commit.extra_sensitive, runs);
    }
});
