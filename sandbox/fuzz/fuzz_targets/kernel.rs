#![no_main]
//! Raw ring buffer records: decoding never crashes, and every event it accepts
//! can be written as JSON and read back unchanged.
use libfuzzer_sys::fuzz_target;
use thrianta_common::{
    event::Target,
    kernel::{ABI, Record, decode},
};

/// Record sizes by kind. Without help the fuzzer rarely hits a valid length.
const SIZES: [usize; 5] = [848, 1624, 4952, 192, 136];

fuzz_target!(|data: &[u8]| {
    let _ = decode(data);
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    let kind = usize::from(kind % 5);
    let mut record = rest.to_vec();
    record.resize(SIZES[kind], 0);
    record[..2].copy_from_slice(&ABI.to_ne_bytes());
    record[2] = kind as u8 + 1;
    if let Ok(Record::Event(e)) = decode(&record) {
        assert!(e.argv.len() <= 256);
        let json = serde_json::to_string(&e.target).unwrap();
        assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), e.target);
    }
});
