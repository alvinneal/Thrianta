//! How many events per second the audit log can take (AUD-06), and how fast it is checked.
//!   cargo run --release --example throughput -p thrianta-audit

use std::time::Instant;
use thrianta_audit::{Signer, Writer, verify};
use thrianta_common::event::Event;

const EVENT: &str = r#"{"v":1,"seq":0,"ts_ns":1798070400000000000,"ts_mono_ns":123456789012,"sandbox_id":"000102030405060708090a0b0c0d0e0f","task_id":"000102030405060708090a0b0c0d0e0f","tool_call_id":null,"attribution":"none","source":"kernel","class":"file.open_write","proc":{"pid":4711,"ppid":4710,"tgid":4711,"uid":1000,"exe":{"text":"/usr/bin/node"},"argv":[],"start_time":123456789},"target":{"file":{"path":{"text":"/home/user/project/node_modules/some-package/dist/index.js"},"dev":2049,"ino":123456,"mode":33188}},"decision":"observed","rule_id":null,"severity":"info","flags":0}"#;
const N: u32 = 200_000;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("thrianta-throughput-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let event: Event = serde_json::from_str(EVENT)?;
    let (mut w, _) = Writer::open(&dir, Signer::new(&[1; 32]), 0)?;
    let start = Instant::now();
    for _ in 0..N {
        w.append(event.clone(), 0)?;
    }
    w.sync()?;
    println!(
        "{:.0} events/s",
        f64::from(N) / start.elapsed().as_secs_f64()
    );
    drop(w);
    let start = Instant::now();
    let found = verify(&dir, &Signer::new(&[1; 32]).public())?;
    assert!(found.last > u64::from(N));
    println!(
        "checked: {:.0} events/s",
        f64::from(N) / start.elapsed().as_secs_f64()
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
