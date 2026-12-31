//! IBAC-51: manifests and lock files before and after a change. The agent writes them,
//! and the daemon reads them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thrianta_ibac::deps::{Packages, compare};

const NAMES: [&str; 12] = [
    "package.json",
    "package-lock.json",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "go.mod",
    "go.sum",
    "requirements.txt",
    ".npmrc",
    "yarn.lock",
];

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let name = NAMES[usize::from(*first) % NAMES.len()];
    let mut parts = rest.splitn(2, |b| *b == 0);
    let (before, after) = (parts.next(), parts.next());
    let found = compare(name, before, after);
    // The same again, and a record of it has a limit (INV-2, SEC-19).
    assert_eq!(found, compare(name, before, after));
    let size = serde_json::to_vec(&found).unwrap().len();
    assert!(size < 24 * 1024, "{size}");
    if let Packages::Known(changed) = &found {
        assert!(changed.packages.len() <= 32 && changed.sources.len() <= 9);
    }
    // Nothing changes if nothing changes.
    if let Packages::Known(same) = compare(name, before, before) {
        assert!(same.packages.is_empty() && same.sources.is_empty() && same.dropped.is_empty());
    }
});
