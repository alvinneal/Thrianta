#![no_main]
//! ADP-01, ADP-02: what the agent says about its tool calls never crashes the daemon,
//! and what is accepted is small.
use libfuzzer_sys::fuzz_target;
use thrianta_common::intent::Message;

fuzz_target!(|line: &[u8]| {
    if let Some(message) = Message::parse(line) {
        let again = serde_json::to_vec(&message).unwrap();
        assert_eq!(Message::parse(&again).as_ref(), Some(&message));
        let claim = message.claim();
        assert!(claim.tool_call_id.is_none_or(|id| id.len() <= 128));
        assert!(claim.masked || claim.detail.0.len() <= 8 * 1024);
    }
});
