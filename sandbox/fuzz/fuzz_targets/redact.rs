#![no_main]
//! EVT-05: any arguments can be masked, what comes before a secret cannot stop
//! it from being masked, and arguments without a finding stay as they are.
use libfuzzer_sys::fuzz_target;
use thrianta_common::{bytes::RawBytes, redact::mask_argv};

const SECRET: &[u8] = b"CANARY";

fuzz_target!(|data: &[u8]| {
    let mut argv: Vec<RawBytes> = data.split(|b| *b == 0).take(15).map(RawBytes::from).collect();
    let (out, found) = mask_argv(&argv);
    assert_eq!(out.len(), argv.len());
    assert_eq!(found, out != argv);

    argv.push(b"--token"[..].into());
    argv.push(SECRET.into());
    argv.push([b"API_KEY=", SECRET].concat().as_slice().into());
    let (out, _) = mask_argv(&argv);
    for arg in out.iter().rev().take(2) {
        assert!(!arg.0.windows(SECRET.len()).any(|w| w == SECRET), "{out:?}");
    }
});
