//! What a sandbox can use up (E16 to E18), and what is left when parts of the
//! system are killed at any moment, or do not work at all.

use crate::{
    USER,
    daemon::{Daemon, audit, ending, finish, path_of, sandboxes, wait_for},
    isolate::{GRANT, HOME, PROJECT, command, forget_states, plant, states, stdout},
    network::{networks, proxies},
    run, text,
};
use std::{
    fs,
    io::Write as _,
    os::unix::fs::MetadataExt as _,
    path::Path,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};
use thrianta_common::event::EventClass;

pub const TESTS: &[(&str, fn())] = &[
    ("e16_fork_bomb", fork_bomb),
    ("dmn11_kill_without_processor_time", kill_without_time),
    ("e17_e18_memory_and_disk", memory_and_disk),
    ("lch_killed_at_any_moment", launcher_killed),
    ("dmn_killed_at_any_moment", daemon_killed),
    ("prx_killed_at_any_moment", proxy_killed),
    ("lch_never_without_isolation", never_without_isolation),
];

fn grant(limits: &str) -> String {
    let path = format!("{HOME}/limits.toml");
    fs::write(&path, format!("{GRANT}[limits]\n{limits}")).unwrap();
    path
}

/// The reason in the record of a sandbox's end.
fn last_end() -> String {
    let all = audit();
    let mut ends = all.iter().filter(|e| e.class == EventClass::SandboxKilled);
    ends.next_back().map(path_of).unwrap_or_default()
}

/// At full speed, the bomb tries again faster than the kernel frees what it had prepared for
/// the processes that it refused, mostly page tables. They count as memory of the sandbox
/// (vm/experiments/fork_bomb.py). So the limit for memory can stop such a bomb as well, and
/// nothing else may. One that waits after each refusal stays at the limit until it is killed.
fn fork_bomb() {
    let d = Daemon::start();
    for after_refusal in ["pass", "time.sleep(0.5)"] {
        plant();
        one_fork_bomb(after_refusal, after_refusal == "pass");
        forget_states();
    }
    finish(d);
}

fn one_fork_bomb(after_refusal: &str, may_end: bool) {
    let grant = grant("pids = 150\nmemory_mb = 400\n");
    let bomb = format!(
        "import os, signal, time\n\
         signal.signal(signal.SIGTERM, signal.SIG_IGN)\n\
         while True:\n\
         \x20try: os.fork()\n\
         \x20except OSError: {after_refusal}"
    );
    let said = format!("{HOME}/said");
    let mut c = command(&["run", "--grant", &grant, "--", "python3", "-I", "-c", &bomb])
        .stderr(fs::File::create(&said).unwrap())
        .spawn()
        .unwrap();
    wait_for(|| !sandboxes().is_empty());
    let id = sandboxes().remove(0);
    let cgroup = format!("/sys/fs/cgroup/thrianta.slice/sbx-{id}.scope");
    // `None` once the sandbox has ended.
    let read = |file: &str| fs::read_to_string(format!("{cgroup}/{file}")).ok();
    let refused = || -> Option<u64> {
        let text = read("pids.events")?;
        Some(text.trim().trim_start_matches("max ").parse().unwrap())
    };
    let processes = || read("run/cgroup.threads").map(|t| t.lines().count());
    // It is at the limit, and stays there.
    wait_for(|| refused().is_none_or(|n| n > 100));
    // Others can still start processes, and do not wait long for it.
    let begun = Instant::now();
    for _ in 0..50 {
        run("true", &[]);
        // Not `pids.current`: the kernel adds a process there before it looks at
        // the limit, and takes it away again.
        let n = processes();
        assert!(n.is_none_or(|n| n <= 150), "{n:?}");
    }
    assert!(
        begun.elapsed() < Duration::from_secs(10),
        "{:?}",
        begun.elapsed()
    );
    let o = command(&["kill", &id]).output().unwrap();
    let launcher = ending(&mut c);
    wait_for(|| sandboxes().is_empty());
    let (why, said) = (last_end(), fs::read_to_string(&said).unwrap());
    let all = format!("{}. {launcher}. {why}. Printed: {said}", text(&o));
    println!("bomb ({after_refusal}): {why}");
    assert_eq!(launcher, "exit status: 137", "{all}");
    assert!(why.contains("process limit"), "{all}");
    let by_memory = may_end && why.contains("memory limit");
    let by_kill = o.status.success() && why.starts_with("killed on request");
    assert!(by_kill || by_memory, "{all}");
    assert!(may_end || !why.contains("memory limit"), "{all}");
}

/// A sandbox that has used up its processor time must still end at once.
fn kill_without_time() {
    let d = Daemon::start();
    plant();
    let grant = grant("pids = 200\ncpu_pct = 400\n");
    let busy = "import os\n\
        for _ in range(7): os.fork()\n\
        while True: pass";
    let mut c = command(&["run", "--grant", &grant, "--", "python3", "-I", "-c", busy])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(|| !sandboxes().is_empty());
    let id = sandboxes().remove(0);
    let cgroup = format!("/sys/fs/cgroup/thrianta.slice/sbx-{id}.scope");
    let processes = || {
        let all = fs::read_to_string(format!("{cgroup}/run/cgroup.procs")).unwrap_or_default();
        all.lines().count()
    };
    wait_for(|| processes() > 128);
    // 1 ms per second, for all of them together.
    fs::write(format!("{cgroup}/cpu.max"), "1000 1000000").unwrap();
    sleep(Duration::from_secs(2));
    let begun = Instant::now();
    let o = command(&["kill", &id]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        begun.elapsed() < Duration::from_secs(2),
        "{:?}",
        begun.elapsed()
    );
    assert_eq!(c.wait().unwrap().code(), Some(137));
    wait_for(|| sandboxes().is_empty());
    forget_states();
    finish(d);
}

fn memory_and_disk() {
    let d = Daemon::start();
    plant();
    // Larger than the limit, and would be the first choice of the kernel if
    // the memory of the machine ran out.
    let script = "b = bytearray(300 << 20); print('ready', flush=True); input()";
    let mut host = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let grant = grant("memory_mb = 350\ntmp_mb = 30\n");
    let script = r#"
import os
def fill(path, limit):
    n = 0
    try:
        with open(path, "wb", buffering=0) as f:
            while n < 1000: n += f.write(b"x" * (1 << 20)) >> 20
    except OSError as e: print(path, os.strerror(e.errno), limit - 1 <= n <= limit)
    os.unlink(path)
for d, limit in ("/tmp", 30), ("/home/agent", 256), ("/dev/shm", 256): fill(f"{d}/big", limit)
for d in ("/dev", "/", "/run", "/etc"):
    try: open(f"{d}/big", "w"); print("WRITABLE", d)
    except OSError: pass
if os.fork() == 0:
    b = []
    while True: b.append(bytearray(1 << 20))
print("child", os.wait()[1])
"#;
    let o = command(&["run", "--grant", &grant, "--"])
        .args(["python3", "-I", "-c", script])
        .output()
        .unwrap();
    let full = |d: &str| format!("{d}/big No space left on device True\n");
    let expected = ["/tmp", "/home/agent", "/dev/shm"].map(full).concat() + "child 9\n";
    assert_eq!(stdout(&o), expected, "{}", text(&o));
    assert!(host.try_wait().unwrap().is_none());
    host.stdin.take().unwrap().write_all(b"\n").unwrap();
    assert!(host.wait().unwrap().success());
    wait_for(|| sandboxes().is_empty());
    assert!(last_end().contains("memory limit"), "{}", last_end());
    finish(d);
}

/// An agent that leaves a trace if it ever runs outside of a sandbox.
const AGENT: &str =
    "test ! -e /run/t || echo x >/run/t/ext4/home/NOT-ISOLATED; echo started; sleep 100";

fn agent() -> Child {
    command(&["run", "--", "sh", "-c", AGENT])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Everything outside of the processes that these tests start themselves.
#[derive(Debug, PartialEq)]
struct Traces {
    networks: usize,
    mounts: String,
    of_user: Vec<String>,
    cgroups: usize,
}

fn traces() -> Traces {
    let uid: u32 = USER.parse().unwrap();
    let processes = fs::read_dir("/proc").unwrap().filter_map(|e| {
        let path = e.unwrap().path();
        let owner = fs::metadata(&path).ok()?.uid();
        // Zombies have no command line.
        let line = fs::read_to_string(path.join("cmdline")).ok()?;
        (owner == uid && !line.is_empty()).then_some(line)
    });
    Traces {
        networks: networks(),
        mounts: fs::read_to_string("/proc/self/mounts").unwrap(),
        of_user: processes.collect(),
        cgroups: fs::read_dir("/sys/fs/cgroup/thrianta.slice")
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().is_dir())
            .count(),
    }
}

fn nothing_left(before: &Traces) {
    let end = Instant::now() + Duration::from_secs(20);
    while !(sandboxes().is_empty() && proxies().is_empty() && traces() == *before) {
        assert!(
            Instant::now() < end,
            "{:?} {:?} {:?}",
            sandboxes(),
            proxies(),
            traces()
        );
        sleep(Duration::from_millis(20));
    }
    assert!(!Path::new(&format!("{HOME}/NOT-ISOLATED")).exists());
}

/// How long a start takes here, to spread the kills over all of it.
fn start_time() -> Duration {
    let begun = Instant::now();
    let o = command(&["run", "--", "true"]).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    begun.elapsed()
}

fn launcher_killed() {
    let d = Daemon::start();
    plant();
    let before = traces();
    let whole = start_time();
    for n in 0..40 {
        let mut c = agent();
        sleep(whole * n / 36);
        c.kill().unwrap();
        c.wait().unwrap();
        // Several at once, as it would be with a script.
        if n % 4 == 3 {
            nothing_left(&before);
        }
    }
    // The next start removes the directories.
    start_time();
    assert!(states().is_empty(), "{:?}", states());
    finish(d);
}

fn daemon_killed() {
    let mut d = Daemon::start();
    plant();
    let before = traces();
    let whole = start_time();
    for n in 0..16 {
        let mut c = agent();
        sleep(whole * n / 14);
        d.crash();
        d = Daemon::start();
        // Either it failed, or it runs in a sandbox that the daemon knows.
        sleep(whole / 2);
        if c.try_wait().unwrap().is_none() {
            c.kill().unwrap();
        }
        c.wait().unwrap();
        nothing_left(&before);
    }
    start_time();
    assert!(states().is_empty(), "{:?}", states());
    finish(d);
}

fn proxy_killed() {
    let d = Daemon::start();
    plant();
    let before = traces();
    for n in 0..12 {
        let mut c = agent();
        let end = Instant::now() + Duration::from_secs(10);
        let pid = loop {
            if let Some(pid) = proxies().first() {
                break *pid;
            }
            assert!(Instant::now() < end);
        };
        sleep(Duration::from_millis(3) * n);
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        sleep(Duration::from_millis(100));
        if c.try_wait().unwrap().is_none() {
            c.kill().unwrap();
        }
        c.wait().unwrap();
        nothing_left(&before);
    }
    finish(d);
}

/// Each part that isolation needs is missing once. The agent must not start.
fn never_without_isolation() {
    let d = Daemon::start();
    plant();
    let refused = |what: &str| {
        let o = command(&["run", "--", "echo", "STARTED"]).output().unwrap();
        assert_eq!(o.status.code(), Some(125), "{what}: {}", text(&o));
        assert!(!text(&o).contains("STARTED"), "{what}: {}", text(&o));
        assert!(
            text(&o).contains("thrianta-sandbox: "),
            "{what}: {}",
            text(&o)
        );
        wait_for(|| sandboxes().is_empty() && proxies().is_empty());
    };
    let works = || {
        let o = command(&["run", "--", "echo", "STARTED"]).output().unwrap();
        assert!(stdout(&o) == "STARTED\n", "{}", text(&o));
    };
    works();
    for kind in ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup"] {
        let file = format!("/proc/sys/user/max_{kind}_namespaces");
        let was = fs::read_to_string(&file).unwrap();
        fs::write(&file, "0").unwrap();
        refused(kind);
        fs::write(&file, was).unwrap();
    }
    let base = format!("{HOME}/.local/state/thrianta/sandboxes");
    run("chmod", &["500", &base]);
    refused("a state directory that cannot be written");
    run("chmod", &["700", &base]);
    // Otherwise the next start removes them, and has room again.
    forget_states();
    run("chown", &["1000", HOME]);
    let filler = format!("{HOME}/filler");
    // Full means: not even an empty directory fits.
    let script = r#"
import os, sys
os.mkdir(sys.argv[1]); os.chdir(sys.argv[1]); os.sync()
def until_full(step):
    for n in range(1 << 20):
        try: step(n)
        except OSError as e: return os.strerror(e.errno)
with open("file", "wb", buffering=0) as f:
    until_full(lambda n: f.write(bytes(1 << 16))); os.fsync(f)
    until_full(lambda n: f.write(bytes(1 << 12))); os.fsync(f)
print(until_full(lambda n: os.mkdir(str(n))))
"#;
    let o = crate::user_command(USER, USER, "python3")
        .args(["-I", "-c", script, &filler])
        .output()
        .unwrap();
    assert_eq!(stdout(&o), "No space left on device\n", "{}", text(&o));
    refused("a full disk");
    fs::remove_dir_all(filler).unwrap();
    works();
    let socket = "/run/thrianta/thriantad.sock";
    fs::rename(socket, format!("{socket}.away")).unwrap();
    let o = command(&["run", "--", "echo", "STARTED"]).output().unwrap();
    fs::rename(format!("{socket}.away"), socket).unwrap();
    assert_eq!((o.status.code(), stdout(&o).as_str()), (Some(125), ""));
    works();
    assert!(Path::new(PROJECT).exists() && states().is_empty());
    finish(d);
}
