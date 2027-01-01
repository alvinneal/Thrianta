#![no_main]
//! IBAC-20 to IBAC-22: no project crashes the detectors or makes them slow, and what
//! CI or git runs is never taken for code.
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use thrianta_ibac::facts::{Content, Kind, Tree, detect};

// A line `path` is a file, `path/` a directory, and what follows up to an empty
// line is the content.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut tree = Tree::default();
    let mut files: BTreeMap<String, Content> = BTreeMap::new();
    for part in text.split("\n\n") {
        let (path, content) = part.split_once('\n').unwrap_or((part, ""));
        let kind = if path.ends_with('/') {
            Kind::Directory
        } else {
            Kind::File
        };
        let path = path.trim_end_matches('/');
        let normal = |n: &str| !matches!(n, "" | "." | "..") && !n.contains(char::is_control);
        if !path.split('/').all(normal) {
            continue;
        }
        for (at, _) in path.match_indices('/') {
            tree.entries.insert(path[..at].to_owned(), Kind::Directory);
        }
        tree.entries.insert(path.to_owned(), kind);
        files.insert(path.to_owned(), Content::Read(content.into()));
    }
    tree.files = files;
    let facts = detect(&tree);
    assert_eq!(facts, detect(&tree));
    let mut runs = facts.ci.known().unwrap().clone();
    runs.extend(facts.hooks.known().unwrap().iter().cloned());
    for package in facts.packages.known().unwrap() {
        let code = package.sources.iter().chain(&package.loose);
        for path in code.chain(&package.manifests).chain(&package.tests) {
            assert!(path.split('/').all(|n| !n.starts_with('.')), "{path}");
            assert!(!runs.contains(path), "{path}");
            assert!(tree.entries.contains_key(path), "{path}");
        }
    }
    for host in facts.hosts.known().unwrap() {
        assert!(
            host.host
                .as_deref()
                .is_none_or(|h| !h.contains(['/', '@', '*']))
        );
    }
});
