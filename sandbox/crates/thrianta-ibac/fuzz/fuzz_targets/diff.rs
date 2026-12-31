//! IBAC-64, SEC-12: files before and after a commit. The agent writes them, and a model
//! reads what is made of them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thrianta_ibac::judge::diff::{Change, Diff, MAX_DIFF};

const NAMES: [&str; 6] = [
    "/workspace/src/a.rs",
    "/workspace/config.yml",
    "/workspace/docs/a.md",
    "/workspace/.env",
    "/workspace/test/a.js",
    "/etc/\u{202e}\n",
];

/// The form of a real token. Not one.
const CANARY: &str = concat!("gh", "p_", "canary0123456789abcdefghijklmnopqrstu");

fuzz_target!(|data: &[u8]| {
    let mut parts = data.split(|b| *b == 0);
    let first = parts.next().unwrap_or_default();
    let secret = format!("\napi_token = \"{CANARY}\"\n");
    let texts: Vec<Vec<u8>> = parts
        .map(|part| {
            // Somewhere in the middle, in a line of its own.
            let (a, b) = part.split_at(part.len() / 2);
            [a, secret.as_bytes(), b].concat()
        })
        .collect();
    let changes: Vec<Change<'_>> = texts
        .chunks(2)
        .enumerate()
        .map(|(n, pair)| {
            let kind = first.get(n).copied().unwrap_or_default();
            Change {
                path: NAMES[usize::from(kind) % NAMES.len()].as_bytes(),
                unusual: kind > 127,
                before: pair.get(1).map(Vec::as_slice),
                after: pair.first().map(Vec::as_slice),
            }
        })
        .collect();
    let found = Diff::of(&changes).unwrap();
    // INV-2
    assert_eq!(found, Diff::of(&changes).unwrap());
    let Some(diff) = found else {
        assert!(changes.is_empty());
        return;
    };
    let mut size = 0;
    for file in diff.files() {
        size += file.file.len() + file.lines.len();
        assert!(!file.lines.contains("canary") && !file.lines.contains('\u{202e}'));
        let signs = file.lines.lines().map(|l| l.chars().next());
        assert!(
            signs.flatten().all(|c| " +-.".contains(c)),
            "{}",
            file.lines
        );
        assert!(
            !file
                .lines
                .contains(|c: char| c.is_control() && c != '\n' && c != '\t')
        );
    }
    assert!(size <= MAX_DIFF, "{size}");
    let facts = diff.facts();
    assert!(facts.shown as usize + facts.incomplete as usize >= diff.files().len());
});
