//! LCH-01: no agent is started while a helper thread still lives. Without the usual main, as that
//! has threads of its own.
#![allow(clippy::unwrap_used, clippy::unwrap_in_result)]

use std::{
    fs,
    sync::mpsc::channel,
    thread,
    time::{Duration, Instant},
};
use thrianta_sys::ns::{alone, fork_child, wait_for};

fn main() {
    alone().unwrap();
    let (let_go, held) = channel::<()>();
    let helper = thread::spawn(move || held.recv());

    let start = Instant::now();
    let refused = alone().unwrap_err().to_string();
    assert!(start.elapsed() >= Duration::from_secs(1), "it has to wait");
    assert!(
        refused.contains("was not started") && refused.contains("2 threads"),
        "{refused}"
    );
    // Who does not ask first is refused too, and nothing was forked.
    let refused = fork_child(|| 7).unwrap_err().to_string();
    assert!(
        refused.contains("cannot fork") && refused.contains("2 threads"),
        "{refused}"
    );
    let children = fs::read_to_string("/proc/thread-self/children").unwrap();
    assert_eq!(children, "");

    // And when it has ended, it works, each time.
    let_go.send(()).unwrap();
    helper.join().unwrap().unwrap();
    for _ in 0..500 {
        thread::spawn(|| ()).join().unwrap();
        alone().unwrap();
        assert_eq!(wait_for(fork_child(|| 7).unwrap()).unwrap(), 7);
    }
    println!("lch01_no_start_while_a_thread_lives ... ok");
}
