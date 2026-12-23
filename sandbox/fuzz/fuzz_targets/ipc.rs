#![no_main]
//! IPC-01, IPC-02: framing and decoding never crash, never exceed the size
//! limit, and accepted messages survive a round trip.
use libfuzzer_sys::fuzz_target;
use thrianta_common::ipc::{MAX_BODY, Request, decode, encode, read_frame};

fuzz_target!(|data: &[u8]| {
    let mut stream = data;
    while let Ok(Some(body)) = read_frame(&mut stream) {
        assert!(body.len() <= MAX_BODY);
        let _ = decode::<Request>(&body);
    }
    if let Ok((id, msg)) = decode::<Request>(data) {
        if let Ok(again) = encode(id, &msg) {
            assert_eq!(decode::<Request>(&again).unwrap(), (id, msg));
        }
    }
});
