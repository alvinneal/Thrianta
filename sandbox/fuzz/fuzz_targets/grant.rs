#![no_main]
//! POL-01: no input crashes the parser, and whatever it accepts is within the
//! documented limits.
use libfuzzer_sys::fuzz_target;
use thrianta_common::grant::{MAX_PATH, MAX_PREFIXES, TaskGrant};

fuzz_target!(|data: &[u8]| {
    // A valid header lets the fuzzer reach the sections behind it.
    let mut doc = b"version = 1\n[task]\ndescription = \"\"\nagent = \"a\"\n".to_vec();
    doc.extend_from_slice(data);
    for input in [data, &doc] {
        let Ok(g) = TaskGrant::parse(input) else {
            continue;
        };
        for list in [&g.fs.read, &g.fs.write, &g.fs.ask, &g.fs.deny] {
            assert!(list.len() <= MAX_PREFIXES);
            for p in list.iter().map(|p| p.as_str()) {
                assert!(p.starts_with('/') && p.len() <= MAX_PATH);
                assert!(!p.contains("//") && !p.contains('\0'));
                assert!(p.split('/').all(|c| c != ".." && c != "."));
            }
        }
        assert!(g.fs.write.iter().all(|p| p.as_str() != "/"));
        for b in &g.fs.extra_ro_binds {
            if let Ok(p) = b.resolve("/home/alice") {
                assert!(!p.starts_with("/home/alice/.ssh"));
                assert!(!std::path::Path::new("/home/alice/.ssh").starts_with(&p));
            }
        }
    }
});
