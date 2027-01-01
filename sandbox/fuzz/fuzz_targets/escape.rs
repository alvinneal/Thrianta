#![no_main]
//! SEC-14: nothing that reaches a terminal contains a control character, and
//! the length cap holds.
use libfuzzer_sys::fuzz_target;
use thrianta_common::escape::{ascii_json, escape};

fuzz_target!(|data: &[u8]| {
    let out = escape(data, 64);
    assert!(!out.chars().any(char::is_control));
    assert!(out.chars().count() <= 64 + "…[cut]".chars().count());
    if let Ok(s) = std::str::from_utf8(data) {
        assert!(ascii_json(s).is_ascii());
    }
});
