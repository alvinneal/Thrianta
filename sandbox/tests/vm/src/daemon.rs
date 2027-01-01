//! The daemon and the launcher end to end, and attacks on the control socket.
//! The daemon runs with the capabilities the systemd unit gives it.

use crate::{CLI, USER, as_root, text, user_command};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    os::{fd::AsFd as _, unix::net::UnixStream},
    path::Path,
    process::{Child, Command, ExitCode, Stdio},
    thread::{self, sleep},
    time::{Duration, Instant},
};
use thrianta_common::{
    event::{Decision, Event, EventClass as C, Flags, Target},
    ipc::{Request, Response},
};
use thrianta_ibac::{decide::Decider, replay::Replayer, rules::Rules};
use thrianta_run::Client;
use thrianta_sys::{pidfd::PidFd, stub::fork_stub};

pub const SELF: &str = "/run/t/vm-tests";
/// Belongs to the user, and has nothing in it.
pub const OTHER_HOME: &str = "/run/t/other-home";
pub const AUDIT: &str = "/var/lib/thrianta/audit";
pub const STATE: &str = "/var/lib/thrianta/sandboxes";
const SOCKET: &str = "/run/thrianta/thriantad.sock";
const SLICE: &str = "/sys/fs/cgroup/thrianta.slice";
const LOG: &str = "/run/t/daemon.log";
const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"test\"\n";

pub const TESTS: &[(&str, fn())] = &[
    (
        "dmn_events_are_complete_and_attributed",
        events_are_complete_and_attributed,
    ),
    ("dmn05_to_08_who_may_use_the_socket", who_may_use_the_socket),
    ("e15_sandboxed_process_cannot_use_the_daemon", e15_sandboxed),
    ("e26_process_of_another_owner", || refused_foreign("1001")),
    ("e27_process_that_is_not_a_child", || refused_foreign(USER)),
    ("e28_pid_reuse", e28_pid_reuse),
    ("dmn09_unsuitable_processes", unsuitable_processes),
    ("dmn09_limits_apply", limits_apply),
    (
        "dmn11_everything_ends_with_the_agent",
        everything_ends_with_the_agent,
    ),
    ("ipc_malformed_input", malformed_input),
    ("e22_daemon_restart", e22_daemon_restart),
    ("e23_lost_events_are_counted", e23_lost_events_are_counted),
    ("doc05_unload_is_noticed", unload_is_noticed),
    ("aud03_to_05_the_log_is_signed", the_log_is_signed),
    ("aud07_the_log_is_deleted", log_deleted),
    ("aud07_the_log_is_replaced", log_replaced),
    ("aud07_the_log_is_cut_short", log_cut_short),
    ("aud07_the_log_is_gone_at_a_start", log_gone_at_start),
    ("e34_no_secret_in_the_log", no_secret_in_the_log),
];

#[derive(Debug)]
pub struct Daemon(Child);

fn spawn_daemon(program: &str) -> Child {
    fs::create_dir_all(SLICE).unwrap(); // as the unit's ExecStartPre does
    let log = fs::File::options()
        .create(true)
        .append(true)
        .open(LOG)
        .unwrap();
    Command::new("setpriv")
        .args(["--regid", USER, "--clear-groups", "--inh-caps=-all"])
        .args([
            "--bounding-set=-all,+bpf,+perfmon,+net_admin",
            "--no-new-privs",
            "--",
            program,
            "daemon",
        ])
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()
        .unwrap()
}

/// A failed test must not leave its daemon to the next one.
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            let log = fs::read_to_string(LOG).unwrap_or_default();
            let lines: Vec<_> = log.lines().collect();
            let end = lines.len().saturating_sub(20);
            eprintln!("the daemon's log ends with:\n{}", lines[end..].join("\n"));
        }
    }
}

impl Daemon {
    pub fn start() -> Self {
        Self::start_build(CLI).unwrap_or_else(|e| panic!("{e}"))
    }
    /// Another build of the daemon. The error is what it wrote to its log.
    pub fn start_build(program: &str) -> Result<Self, String> {
        let before = fs::read_to_string(LOG).unwrap_or_default().len();
        let mut child = spawn_daemon(program);
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        if line == "thriantad: ready\n" {
            return Ok(Self(child));
        }
        assert_eq!(child.wait().unwrap().code(), Some(1));
        Err(fs::read_to_string(LOG).unwrap().split_off(before))
    }
    /// Starts it, and ends it at some moment, ready or not.
    pub fn kill_after(program: &str, time: Duration) {
        let start = Instant::now();
        Self::kill_when(program, || start.elapsed() >= time);
    }
    pub fn kill_when(program: &str, now: impl Fn() -> bool) {
        let mut child = spawn_daemon(program);
        // No sleep: that would miss a moment that is short.
        while !now() && child.try_wait().unwrap().is_none() {
            std::hint::spin_loop();
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }
    pub fn signal(&self, name: &str) {
        crate::run("kill", &[name, &self.0.id().to_string()]);
    }
    /// Still the same process: nothing made it stop.
    fn healthy(&mut self) {
        assert!(
            self.0.try_wait().unwrap().is_none(),
            "{}",
            fs::read_to_string(LOG).unwrap()
        );
        assert!(as_root(&["ls"]).status.success());
    }
    pub fn log(&self) -> String {
        fs::read_to_string(LOG).unwrap()
    }
    pub fn crash(self) {
        drop(self); // SIGKILL
    }
}

/// Ends the daemon and removes everything, as a user of the kill switch would.
pub fn finish(mut d: Daemon) {
    d.healthy();
    wait_for(|| sandboxes().is_empty());
    d.crash();
    let o = as_root(&["doctor", "--unload"]);
    assert!(o.status.success(), "{}", text(&o));
    // AUD-02, AUD-05: whatever a test did, the chain holds.
    let o = as_root(&["audit", "verify"]);
    assert!(o.status.success(), "{}", text(&o));
    // INV-4: and the log is enough to make every decision of the engine again.
    replay();
    fs::remove_dir_all("/var/lib/thrianta").unwrap();
    assert_eq!(
        fs::read_dir(SLICE)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().is_dir())
            .count(),
        0
    );
}

pub fn wait_for(mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timeout; {}",
            fs::read_to_string(LOG).unwrap()
        );
        sleep(Duration::from_millis(20));
    }
}

/// The ids in `ls`, as root sees them.
pub fn sandboxes() -> Vec<String> {
    let o = as_root(&["ls"]);
    assert!(o.status.success(), "{}", text(&o));
    // Without warnings, which go to stderr.
    let list = String::from_utf8_lossy(&o.stdout);
    list.lines().map(|l| l[..32].to_owned()).collect()
}

pub fn cli(uid: &str, args: &[&str]) -> Command {
    let mut c = user_command(uid, USER, CLI);
    c.args(args);
    c
}

fn start_agent(script: &str) -> Child {
    let c = cli(
        USER,
        &["run", "--no-isolate", "--", "python3", "-c", script],
    )
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    wait_for(|| !sandboxes().is_empty());
    c
}

/// For an agent that never ends by itself. No sleep of a fixed length: when
/// the host is suspended, the guest's clock jumps past it.
fn assert_killed(agent: &mut Child) {
    wait_for(|| agent.try_wait().unwrap().is_some());
    assert_eq!(agent.wait().unwrap().code(), Some(137));
}

/// Of a line in the log.
pub fn event(line: &str) -> Event {
    let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
    serde_json::from_value(v["event"].take()).unwrap()
}

/// Makes every decision and alarm in the log again, and returns how many there are.
pub fn replay() -> u64 {
    // Cedar needs more stack than musl reports for the first thread.
    let all = thread::Builder::new().stack_size(8 << 20).spawn(|| {
        let (decider, rules) = (Decider::new().unwrap(), Rules::shipped().unwrap());
        let mut again = Replayer::new(&decider, &rules);
        for line in log_text().lines() {
            again.line(line.as_bytes());
        }
        again.finish()
    });
    let found = all.unwrap().join().unwrap();
    assert!(found.wrong == 0 && found.other_rules == 0, "{found:#?}");
    found.same
}

/// Everything in the log but its signatures.
pub fn audit() -> Vec<Event> {
    let all = log_text()
        .lines()
        .map(event)
        .collect::<Vec<_>>()
        .into_iter();
    all.filter(|e| e.class != C::AuditCheckpoint).collect()
}

/// All of it. What still happens at the same time can end in half a line.
fn log_text() -> String {
    let mut files: Vec<_> = fs::read_dir(AUDIT)
        .unwrap()
        .map(|e| e.unwrap().path())
        // A record that the end of a daemon cut in two is beside the log, and not in it.
        .filter(|f| f.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    let text: String = files
        .iter()
        .map(|f| fs::read_to_string(f).unwrap())
        .collect();
    // The daemon may be writing the last line just now.
    let whole = text.rfind('\n').map_or(0, |end| end + 1);
    text[..whole].to_owned()
}

/// After a failed test, what may explain it. Some failures come once in hundreds of
/// runs, so the first one has to be enough.
pub fn evidence(took: Duration) {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let uptime = read("/proc/uptime");
    let now: f32 = uptime
        .split(' ')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    eprintln!(
        "it ran from {:.1} to {now:.1} s after the start of this machine\nload {}{}",
        now - took.as_secs_f32(),
        read("/proc/loadavg"),
        read("/proc/meminfo")
            .lines()
            .take(3)
            .collect::<Vec<_>>()
            .join(", ")
    );
    eprintln!("the daemon recorded, without files, connections and forks:");
    let events = std::panic::catch_unwind(audit).unwrap_or_default();
    let mut programs = std::collections::HashSet::new();
    let mut lines = Vec::new();
    for e in &events {
        let pid = e.proc.as_ref().map_or(0, |p| p.tgid);
        let tell = match e.class {
            C::ProcExec if e.flags.contains(Flags::EXEC_CHECK) => e.decision == Decision::Deny,
            C::ProcExec => {
                programs.insert(pid);
                true
            }
            // Of those that started a program. A fork bomb has thousands of others.
            C::ProcExit => programs.remove(&pid),
            // The launcher makes many mounts.
            C::SysMount => e.decision == Decision::Deny,
            c => ["sandbox.", "audit.", "sys."]
                .iter()
                .any(|p| c.name().starts_with(p)),
        };
        if tell {
            lines.push(format!(
                "  {} ms {} {} pid {pid} {:?} {}",
                e.ts_mono_ns / 1_000_000,
                &e.sandbox_id.to_string()[..8],
                e.class.name(),
                e.decision,
                path_of(e)
            ));
        }
    }
    eprintln!("{}", lines[lines.len().saturating_sub(30)..].join("\n"));
    match Command::new("dmesg").output() {
        Ok(o) => {
            let all = text(&o);
            let lines: Vec<_> = all.lines().collect();
            let end = lines.len().saturating_sub(15);
            eprintln!("the kernel said last:\n{}", lines[end..].join("\n"));
        }
        Err(e) => eprintln!("dmesg: {e}"),
    }
}

/// How a program ended, for a test that did not expect it to.
pub fn ending(c: &mut Child) -> String {
    for _ in 0..100 {
        if let Some(s) = c.try_wait().unwrap() {
            return s.to_string();
        }
        sleep(Duration::from_millis(50));
    }
    "still running".into()
}

pub fn path_of(e: &Event) -> String {
    match &e.target {
        Some(Target::File { path: Some(p), .. }) => String::from_utf8_lossy(&p.0).into_owned(),
        Some(Target::Other { detail }) => String::from_utf8_lossy(&detail.0).into_owned(),
        _ => String::new(),
    }
}

fn cgroup_of(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()
}

/// The exit criterion of phase 1, with a scripted agent: exact counts, the
/// right process for each event, and nothing from anyone else.
fn events_are_complete_and_attributed() {
    let d = Daemon::start();
    let status = fs::read_to_string(format!("/proc/{}/status", d.0.id())).unwrap();
    // CAP_NET_ADMIN 12, CAP_PERFMON 38, CAP_BPF 39
    assert!(status.contains("CapPrm:\t000000c000001000\n"), "{status}");
    let mut host = Command::new("python3")
        .args([
            "-c",
            "import itertools\nfor i in itertools.count(): open('/run/t/host-file', 'w').close()",
        ])
        .spawn()
        .unwrap();
    let script = r#"
import os, subprocess
for i in range(500):
    with open(f"f{i}", "w") as f: f.write("x")
for i in range(500): os.unlink(f"f{i}")
for i in range(50): subprocess.run(["/usr/bin/true", str(i)], check=True)
if os.fork() == 0:
    open("from-child", "w").close(); os._exit(0)
os.wait()
if os.fork() == 0:
    if os.fork() == 0:
        open("from-grandchild", "w").close(); os._exit(0)
    os.wait(); os._exit(0)
os.wait()
print(sorted(os.environ), open("/proc/self/status").read().split("NoNewPrivs:")[1][:2])
print(os.listdir("/proc/self/fd"))
raise SystemExit(7)
"#;
    let o = cli(
        USER,
        &["run", "--no-isolate", "--", "python3", "-c", script],
    )
    .env("GITHUB_TOKEN", "CANARY-7f3a")
    .output()
    .unwrap();
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        !out.contains("GITHUB_TOKEN") && out.contains("\t1"),
        "{out}"
    );
    // LCH-07: three standard streams and the directory being listed.
    assert!(out.contains("['0', '1', '2', '3']"), "{out}");
    wait_for(|| sandboxes().is_empty());
    host.kill().unwrap();
    host.wait().unwrap();

    let all = audit();
    let id = all
        .iter()
        .find(|e| e.class == C::SandboxCreated)
        .unwrap()
        .sandbox_id;
    let events: Vec<_> = all.iter().filter(|e| e.sandbox_id == id).collect();
    let home = "/run/t/ext4/home";
    let n = |class: C, f: &dyn Fn(&str) -> bool| {
        events
            .iter()
            .filter(|e| e.class == class && f(&path_of(e)))
            .count()
    };
    let numbered = |p: &str| {
        p.strip_prefix(&format!("{home}/f"))
            .is_some_and(|r| r.parse::<u32>().is_ok())
    };
    for class in [C::FileCreate, C::FileOpenWrite, C::FileUnlink] {
        assert_eq!(n(class, &numbered), 500, "{}", class.name());
    }
    let done: Vec<_> = events
        .iter()
        .filter(|e| e.class == C::ProcExec && !e.proc.as_ref().unwrap().argv.is_empty())
        .collect();
    let trues: Vec<_> = done
        .iter()
        .filter(|e| e.proc.as_ref().unwrap().argv[0].0 == b"/usr/bin/true")
        .collect();
    assert_eq!(trues.len(), 50);
    for (i, e) in trues.iter().enumerate() {
        assert_eq!(e.proc.as_ref().unwrap().argv[1].0, i.to_string().as_bytes());
    }
    assert_eq!(n(C::ProcExit, &|p| p == "exit 0"), 53);
    assert_eq!(n(C::ProcExit, &|p| p == "exit 7"), 1);
    // The right program, also for a child that never executed anything.
    let child = events
        .iter()
        .find(|e| e.class == C::FileCreate && path_of(e).ends_with("/from-child"))
        .unwrap();
    let agent = events
        .iter()
        .find(|e| e.class == C::FileCreate && path_of(e).ends_with("/f0"))
        .unwrap();
    let (c, a) = (child.proc.as_ref().unwrap(), agent.proc.as_ref().unwrap());
    assert!(
        String::from_utf8_lossy(&a.exe.0).contains("/python3") && a.exe == c.exe && a.uid == 1000
    );
    let find = |name: &str| events.iter().find(|e| path_of(e).ends_with(name)).unwrap();
    // Its parent did nothing before it that is an event.
    assert_eq!(find("/from-grandchild").proc.as_ref().unwrap().exe, a.exe);
    // Everything has a program, except the first process before its first exec.
    let first = events.iter().find_map(|e| e.proc.as_ref()).unwrap().tgid;
    for e in &events {
        let known = e
            .proc
            .as_ref()
            .is_none_or(|p| p.tgid == first || !p.exe.0.is_empty());
        assert!(known, "{e:?}");
    }
    assert_eq!((c.ppid, c.tgid == a.tgid), (a.tgid, false));
    // Nobody else's.
    assert!(!all.iter().any(|e| path_of(e).contains("host-file")));
    assert!(
        all.iter().all(|e| e.sandbox_id == id || e.proc.is_none()),
        "an event without its sandbox"
    );
    assert_eq!(
        all.iter()
            .filter(|e| e.class == C::AuditGap && path_of(e).contains("lost"))
            .count(),
        0
    );
    let last = events.last().unwrap();
    assert_eq!(
        (last.class, &path_of(last)[..]),
        (C::SandboxKilled, "the agent exited")
    );
    // SEC-12
    for f in fs::read_dir(AUDIT).unwrap() {
        assert!(
            !fs::read_to_string(f.unwrap().path())
                .unwrap()
                .contains("CANARY-7f3a")
        );
    }
    println!("{} events recorded", events.len());
    finish(d);
}

fn who_may_use_the_socket() {
    let d = Daemon::start();
    let mut agent = start_agent("import signal; signal.pause()");
    let id = sandboxes().remove(0);
    let as_uid = |uid: &str, args: &[&str]| {
        let o = cli(uid, args).output().unwrap();
        (o.status.success(), text(&o))
    };
    assert!(as_uid(USER, &["ls"]).1.contains(&id));
    // DMN-08: another user in the group cannot tell that it exists.
    assert_eq!(as_uid("1001", &["ls"]), (true, String::new()));
    let missing = as_uid("1001", &["kill", &"0".repeat(32)]);
    assert!(!missing.0 && missing.1.contains("not found"), "{missing:?}");
    assert_eq!(as_uid("1001", &["kill", &id]), missing);
    assert_eq!(as_uid("1001", &["events", &id]), missing);
    // DMN-05: a user outside the group cannot connect at all.
    let o = user_command("1002", "1002", CLI)
        .arg("ls")
        .output()
        .unwrap();
    assert!(
        !o.status.success() && text(&o).contains("Permission denied"),
        "{}",
        text(&o)
    );
    // LCH-01, and the daemon's own check.
    assert!(
        text(&as_root(&["run", "--no-isolate", "--", "true"])).contains("refusing to run as root")
    );
    // The owner can watch and kill.
    let mut events = cli(USER, &["events", &id])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(200));
    assert_eq!(as_uid(USER, &["kill", &id]), (true, String::new()));
    assert_killed(&mut agent);
    let mut seen = String::new();
    events
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut seen)
        .unwrap();
    assert!(
        events.wait().unwrap().success() && seen.contains("killed on request"),
        "{seen}"
    );
    finish(d);
}

fn e15_sandboxed() {
    let d = Daemon::start();
    let script = format!(
        "import subprocess\nfor a in [['ls']] * 40 + [['run', '--no-isolate', '--', 'true'], ['kill', '{}']]:\n  print(subprocess.run(['{CLI}'] + a, capture_output=True, text=True))",
        "0".repeat(32)
    );
    let o = cli(
        USER,
        &["run", "--no-isolate", "--", "python3", "-c", &script],
    )
    .output()
    .unwrap();
    let out = text(&o);
    // Many times: the daemon hangs up while the client may still be sending.
    assert_eq!(out.matches("denied").count(), 42, "{out}");
    finish(d);
}

/// Runs a hostile client as the user and returns what it printed.
fn attack(what: &str, args: &[&str]) -> Command {
    let mut c = user_command(USER, USER, SELF);
    c.args(["__hostile", what]).args(args);
    c
}

fn assert_denied(mut c: Command, how: &str) {
    let o = c.output().unwrap();
    assert_eq!(text(&o), format!("{how}\n"));
}

/// E26 and E27: the pidfd of someone else's process, or of one's own process
/// that is not a child.
fn refused_foreign(uid: &str) {
    let d = Daemon::start();
    let mut victim = user_command(uid, uid, "sleep").arg("60").spawn().unwrap();
    wait_for(|| fs::read_to_string(format!("/proc/{}/comm", victim.id())).unwrap() == "sleep\n");
    let before = cgroup_of(victim.id());
    assert_denied(
        attack("foreign", &[&victim.id().to_string()]),
        "denied (the reason is in the daemon's log)",
    );
    assert_eq!(cgroup_of(victim.id()), before);
    let log = fs::read_to_string(LOG).unwrap();
    let why = if uid == USER {
        "not a child of the requester"
    } else {
        "belongs to another user"
    };
    assert!(log.lines().last().unwrap().contains(why), "{log}");
    assert!(sandboxes().is_empty() && fs::read_dir(STATE).unwrap().next().is_none());
    victim.kill().unwrap();
    victim.wait().unwrap();
    finish(d);
}

/// The stub dies, and another suitable child of the caller gets its pid.
fn e28_pid_reuse() {
    let d = Daemon::start();
    assert_denied(
        attack("dead", &[]),
        "denied (the reason is in the daemon's log)",
    );
    let mut reused = false;
    for _ in 0..50 {
        let mut c = attack("reuse", &[])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let pid: u32 = line.trim().parse().unwrap();
        fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
        c.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert!(c.wait().unwrap().success());
        if rest.starts_with("reused") {
            assert_eq!(
                rest,
                "reused\ndenied (the reason is in the daemon's log)\nnot moved\n"
            );
            reused = true;
            break;
        }
    }
    assert!(reused, "never got the same pid; the test proved nothing");
    assert!(sandboxes().is_empty());
    finish(d);
}

fn unsuitable_processes() {
    let d = Daemon::start();
    assert_denied(
        attack("may-gain-privileges", &[]),
        "denied (the reason is in the daemon's log)",
    );
    assert!(
        fs::read_to_string(LOG)
            .unwrap()
            .trim_end()
            .ends_with("the process can still gain privileges")
    );
    assert_denied(attack("no-fd", &[]), "invalid request");
    assert_denied(attack("other-fd", &[]), "invalid request");
    assert_denied(attack("bad-grant", &[]), "invalid request");
    // Everything right, then the same process again: it is in the slice.
    assert_denied(
        attack("twice", &[]),
        "created\ndenied (the reason is in the daemon's log)",
    );
    finish(d);
}

fn limits_apply() {
    let d = Daemon::start();
    let grant = "/run/t/ext4/home/grant.toml";
    fs::write(
        grant,
        format!("{GRANT}[limits]\nmemory_mb = 64\npids = 20\ncpu_pct = 50\n"),
    )
    .unwrap();
    let script = r#"
import os, sys
cg = "/sys/fs/cgroup" + open("/proc/self/cgroup").read().strip()[3:]
for f in ("cgroup.procs", "pids.max", "../cgroup.procs", "../../cgroup.procs"):
    for path in (f"{cg}/{f}", f"/sys/fs/cgroup/thrianta.slice/{f}"):
        try: open(path, "w"); print("WRITABLE", path)
        except OSError: pass
print("ready", flush=True); sys.stdin.readline()
n = 0
try:
    while n < 200:
        if os.fork() == 0:
            import time; time.sleep(30); os._exit(0)
        n += 1
except BlockingIOError: print("forks", n)
"#;
    let args = [
        "run",
        "--no-isolate",
        "--grant",
        grant,
        "--project",
        OTHER_HOME, // not where the grant is (LCH-11)
        "--",
        "python3",
        "-c",
        script,
    ];
    let mut agent = cli(USER, &args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(agent.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n", "DMN-10: the agent can change its cgroup");
    let cg = format!("{SLICE}/sbx-{}.scope", sandboxes()[0]);
    for (file, want) in [
        ("memory.max", "67108864"),
        ("memory.swap.max", "0"),
        ("pids.max", "21"),
        ("cpu.max", "50000 100000"),
    ] {
        assert_eq!(
            fs::read_to_string(format!("{cg}/{file}")).unwrap().trim(),
            want,
            "{file}"
        );
    }
    agent.stdin.take().unwrap().write_all(b"go\n").unwrap();
    line.clear();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "forks 19\n");
    agent.wait().unwrap();
    let hog = "b = []\nwhile True: b.append(bytes(1 << 20))";
    let o = cli(
        USER,
        &[
            "run",
            "--no-isolate",
            "--grant",
            grant,
            "--project",
            OTHER_HOME,
            "--",
            "python3",
            "-c",
            hog,
        ],
    )
    .output()
    .unwrap();
    assert_eq!(o.status.code(), Some(137), "{}", text(&o));
    finish(d);
}

/// DMN-11: background processes do not outlive the agent.
fn everything_ends_with_the_agent() {
    let d = Daemon::start();
    let script = "import subprocess; print(subprocess.Popen(['sleep', '60'], stdout=subprocess.DEVNULL, start_new_session=True).pid)";
    let o = cli(
        USER,
        &["run", "--no-isolate", "--", "python3", "-c", script],
    )
    .output()
    .unwrap();
    let pid = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    wait_for(|| sandboxes().is_empty());
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    // The command cannot be started, or the launcher dies while it runs.
    assert_eq!(
        cli(USER, &["run", "--no-isolate", "--", "/nonexistent"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(127)
    );
    let mut c = start_agent("import signal; signal.pause()");
    c.kill().unwrap();
    c.wait().unwrap();
    wait_for(|| sandboxes().is_empty());
    finish(d);
}

fn malformed_input() {
    let mut d = Daemon::start();
    let send = |bytes: &[u8]| {
        let mut s = UnixStream::connect(SOCKET).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // The daemon may hang up before it has read everything.
        let _ = s.write_all(bytes);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut answer = Vec::new();
        let _ = s.read_to_end(&mut answer);
        String::from_utf8_lossy(answer.get(4..).unwrap_or_default()).into_owned()
    };
    let frame =
        |body: &[u8]| [&u32::try_from(body.len()).unwrap().to_be_bytes()[..], body].concat();
    assert_eq!(send(&[0xff; 64]), "", "a frame of 4 GiB");
    assert_eq!(send(&[0, 0]), "");
    for bad in [
        &b"{}"[..],
        b"\xff\xfe",
        br#"{"v":9,"id":1,"type":"Health"}"#,
        br#"{"v":1,"id":1,"type":"Health","x":1}"#,
        "[".repeat(100_000).as_bytes(),
    ] {
        assert!(send(&frame(bad)).contains("invalid request"));
    }
    assert!(send(&frame(br#"{"v":1,"id":1,"type":"Health"}"#)).contains("Healthy"));
    // POL-09: there is no way to say it.
    for (change, answer) in [
        (r#"{"add_deny":"/a"}"#, "not found"),
        (r#"{"add_allow":"/a"}"#, "invalid request"),
        (r#"{"add_ask":"/a","add_allow":"/a"}"#, "invalid request"),
        (r#"{"add_ask":"/a/../b"}"#, "invalid request"),
    ] {
        let id = "0".repeat(32);
        let request = format!(
            r#"{{"v":1,"id":1,"type":"TightenPolicy","sandbox_id":"{id}","change":{change}}}"#
        );
        let got = send(&frame(request.as_bytes()));
        assert!(got.contains(answer), "{change}: {got}");
    }
    // SEC-19: root is limited too, and slots are given back.
    let held: Vec<_> = (0..100)
        .map(|_| UnixStream::connect(SOCKET).unwrap())
        .collect();
    sleep(Duration::from_millis(200));
    assert!(
        !as_root(&["ls"]).status.success(),
        "the 97th connection of a user"
    );
    assert!(
        cli(USER, &["ls"]).output().unwrap().status.success(),
        "others are not affected"
    );
    drop(held);
    wait_for(|| as_root(&["ls"]).status.success());
    d.healthy();
    finish(d);
}

/// DMN-03: what runs keeps running and stays observed.
fn log_file() -> std::path::PathBuf {
    let mut all = fs::read_dir(AUDIT).unwrap().map(|e| e.unwrap().path());
    all.find(|f| f.extension().is_some_and(|e| e == "jsonl"))
        .unwrap()
}

/// AUD-07: somebody does `what` to the log while the daemon runs, and an agent too.
fn tampered(what: impl FnOnce(&Path), expected: &str) {
    let d = Daemon::start();
    let mut agent = start_agent("import signal; signal.pause()");
    let id = sandboxes().remove(0);
    let mut client = cli(USER, &["events", &id])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(1500)); // until it is subscribed, and the log is written
    let warned = || {
        let o = cli(USER, &["ls"]).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        text(&o).contains("WARNING: somebody has deleted, replaced or changed the audit log")
    };
    assert!(!warned());
    what(&log_file());

    // A client that is connected gets it by itself, whatever the event is about.
    let mut lines = BufReader::new(client.stdout.take().unwrap()).lines();
    let told = lines.find_map(|l| {
        let e: Event = serde_json::from_str(&l.unwrap()).unwrap();
        (e.class == C::AuditGap).then_some(e)
    });
    let told = told.expect("the client was told nothing");
    assert!(path_of(&told).contains(expected), "{}", path_of(&told));
    // Any other sees it from now on.
    assert!(warned());
    // The new log has it before everything else, behind the signature that opens each file.
    let log = log_text();
    let first: Vec<_> = log.lines().take(2).map(event).collect();
    assert_eq!(first[0].class, C::AuditCheckpoint);
    assert_eq!((first[1].class, first[1].seq), (C::AuditGap, 2));
    assert_eq!(path_of(&first[1]), path_of(&told));
    assert!(d.log().contains("THE AUDIT LOG WAS TAMPERED WITH"));

    // It is a complete log, and the sandbox goes on.
    assert!(as_root(&["audit", "verify"]).status.success());
    assert_eq!(sandboxes(), std::slice::from_ref(&id));
    assert!(as_root(&["kill", &id]).status.success());
    assert_killed(&mut agent);
    wait_for(|| audit().iter().any(|e| e.class == C::SandboxKilled));
    client.wait().unwrap();
    // Also after a restart, until somebody has looked.
    d.crash();
    let d = Daemon::start();
    assert!(warned());
    let aside = fs::read_dir("/var/lib/thrianta")
        .unwrap()
        .map(|e| e.unwrap().path());
    let aside: Vec<_> = aside
        .filter(|p| p.to_string_lossy().contains("audit-changed-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    fs::remove_dir_all(&aside[0]).unwrap();
    assert!(!warned());
    finish(d);
}

fn log_deleted() {
    tampered(|log| fs::remove_file(log).unwrap(), "was deleted");
}

fn log_replaced() {
    // By its own copy, so that only the file is another one.
    let replace = |log: &Path| {
        let copy = log.with_extension("new");
        fs::copy(log, &copy).unwrap();
        fs::rename(copy, log).unwrap();
    };
    tampered(replace, "was replaced");
}

fn log_cut_short() {
    let cut = |log: &Path| {
        let file = fs::File::options().write(true).open(log).unwrap();
        file.set_len(10).unwrap();
    };
    tampered(cut, "was tampered with");
}

/// Deleted, and the daemon ends before it has noticed.
fn log_gone_at_start() {
    let d = Daemon::start();
    fs::remove_dir_all(AUDIT).unwrap();
    d.crash();
    let d = Daemon::start();
    let first = event(log_text().lines().nth(1).unwrap());
    assert_eq!(first.class, C::AuditGap);
    assert!(path_of(&first).contains("there was none when the daemon started"));
    let o = as_root(&["ls"]);
    assert!(text(&o).contains("WARNING"), "{}", text(&o));
    finish(d);
}

fn the_log_is_signed() {
    let verify = |args: &[&str]| as_root(&[&["audit", "verify"], args].concat());
    // A new log is signed before anything has happened, so one with nothing in it was emptied.
    Daemon::start().crash();
    let good = text(&verify(&[]));
    assert!(good.contains("No change was found"), "{good}");
    for log in fs::read_dir(AUDIT).unwrap() {
        fs::write(log.unwrap().path(), "").unwrap();
    }
    assert!(!verify(&[]).status.success());

    let d = Daemon::start();
    let mut agent = start_agent("import signal; signal.pause()");
    let id = sandboxes().remove(0);
    assert!(as_root(&["kill", &id]).status.success());
    assert_killed(&mut agent);
    wait_for(|| sandboxes().is_empty());
    // AUD-04
    let set = |by: &str| crate::run("date", &["-s", by]);
    set("+1 hour");
    wait_for(|| audit().iter().any(|e| path_of(e).contains("went ahead by")));
    set("-1 hour");
    wait_for(|| audit().iter().any(|e| path_of(e).contains("set back by")));

    let good = text(&verify(&[]));
    assert!(good.contains("No change was found"), "{good}");
    // The key in the journal is the one that signs, and nobody else reads it.
    let log = d.log();
    let line = log.lines().rfind(|l| l.contains("is signed with")).unwrap();
    let key = line.rsplit(' ').next().unwrap();
    assert!(verify(&["--key", key]).status.success());
    let o = cli(USER, &["audit", "verify"]).output().unwrap();
    assert!(!o.status.success() && text(&o).contains("only for root"));
    let secret = "/var/lib/thrianta/keys/audit.ed25519";
    let mode = fs::metadata(secret).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o400
    );

    // One word in a copy, and then in the log itself.
    d.crash();
    let mut files: Vec<_> = fs::read_dir(AUDIT)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    let file = files.pop().unwrap();
    let before = fs::read_to_string(&file).unwrap();
    let changed = before.replacen("sandbox.killed", "sandbox.thawed", 1);
    assert_ne!(before, changed);
    let copy = "/run/t/copy.jsonl";
    fs::write(copy, &changed).unwrap();
    let o = verify(&[copy]);
    assert!(
        !o.status.success() && text(&o).contains("the record was changed"),
        "{}",
        text(&o)
    );
    fs::remove_file(copy).unwrap();
    fs::write(&file, &changed).unwrap();
    assert!(!verify(&[]).status.success());
    // The daemon does not go on with it.
    let mut child = spawn_daemon(crate::CLI);
    assert!(!child.wait().unwrap().success());
    // One without any signature, as from a version before there were any.
    let unsigned: String = (before.split_inclusive('\n'))
        .filter(|l| !l.contains("\"audit.checkpoint\""))
        .collect();
    fs::write(&file, &unsigned).unwrap();
    let o = as_root(&["daemon"]);
    assert!(
        !o.status.success() && text(&o).contains("sudo thrianta-sandbox audit archive"),
        "{}",
        text(&o)
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        unsigned,
        "nothing by itself"
    );
    let o = cli(USER, &["audit", "archive"]).output().unwrap();
    assert!(!o.status.success() && text(&o).contains("only for root"));
    let o = as_root(&["audit", "archive"]);
    assert!(o.status.success(), "{}", text(&o));
    let aside = fs::read_dir("/var/lib/thrianta")
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_str().unwrap().contains("audit-unsigned-"))
        .unwrap();
    let kept = fs::read_to_string(aside.join(file.file_name().unwrap())).unwrap();
    assert_eq!(kept, unsigned);
    let d = Daemon::start();
    let recorded = |e: &Event| path_of(e).contains(aside.to_str().unwrap());
    assert!(audit().iter().any(recorded));
    // Neither next to a daemon, nor for a log with signatures.
    let o = as_root(&["audit", "archive"]);
    assert!(
        !o.status.success() && text(&o).contains("is running"),
        "{}",
        text(&o)
    );
    d.crash();
    let o = as_root(&["audit", "archive"]);
    assert!(!o.status.success() && text(&o).contains("nothing was moved"));
    fs::remove_dir_all(aside).unwrap();
    finish(Daemon::start());
}

fn e22_daemon_restart() {
    let d = Daemon::start();
    let script = "import itertools, time\nfor i in itertools.count(): open('tick', 'w').close(); time.sleep(0.01)";
    let mut agent = start_agent(script);
    let mut second = cli(USER, &["run", "--no-isolate", "--", "sleep", "1"])
        .spawn()
        .unwrap();
    wait_for(|| sandboxes().len() == 2);
    // A second daemon must not touch the first one's state.
    assert!(!spawn_daemon(CLI).wait().unwrap().success());
    d.crash();
    let ticks = || {
        audit()
            .iter()
            .filter(|e| e.class == C::FileOpenWrite && path_of(e).ends_with("/tick"))
            .count()
    };
    let before = ticks();
    // The second agent ends while nobody is looking.
    second.wait().unwrap();
    sleep(Duration::from_millis(500));
    assert_eq!(ticks(), before);
    let d = Daemon::start();
    wait_for(|| sandboxes().len() == 1);
    wait_for(|| ticks() > before + 50);
    assert!(
        agent.try_wait().unwrap().is_none(),
        "the agent must survive"
    );
    // The buffer kept what happened in between.
    let all = audit();
    assert!(
        all.iter()
            .any(|e| e.class == C::ProcExit && path_of(e) == "exit 0"),
        "exit of the second agent"
    );
    assert!(
        all.iter()
            .any(|e| e.class == C::AuditGap && path_of(e).contains("restarted"))
    );
    assert!(
        cli(USER, &["kill", &sandboxes()[0]])
            .output()
            .unwrap()
            .status
            .success()
    );
    agent.wait().unwrap();

    // Unknown sandboxes are ended, not adopted.
    let mut agent = start_agent("import signal; print('ready', flush=True); signal.pause()");
    // It is listed before the launcher has the daemon's answer.
    let mut line = String::new();
    BufReader::new(agent.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    d.crash();
    let state = fs::read_dir(STATE).unwrap().next().unwrap().unwrap().path();
    fs::remove_file(state).unwrap();
    let d = Daemon::start();
    assert!(sandboxes().is_empty());
    assert_killed(&mut agent);
    finish(d);
}

/// AUD-04, BPF-04: recorded plus lost is everything.
fn e23_lost_events_are_counted() {
    let d = Daemon::start();
    let mut agent = cli(USER, &["run", "--no-isolate", "--", "python3", "-c",
        "import os, sys\nprint('ready', flush=True)\nsys.stdin.readline()\nfor i in range(40000): os.close(os.open('flood', os.O_CREAT | os.O_WRONLY))\nprint('done', flush=True)\nsys.stdin.readline()"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = agent.stdin.take().unwrap();
    let mut lines = BufReader::new(agent.stdout.take().unwrap()).lines();
    // Not when it is listed: then the launcher does not have the daemon's answer yet.
    assert_eq!(lines.next().unwrap().unwrap(), "ready");
    d.signal("-STOP");
    stdin.write_all(b"go\n").unwrap();
    assert_eq!(lines.next().unwrap().unwrap(), "done");
    d.signal("-CONT");
    stdin.write_all(b"end\n").unwrap();
    agent.wait().unwrap();
    wait_for(|| sandboxes().is_empty());
    let all = audit();
    let written = all
        .iter()
        .filter(|e| e.class == C::FileOpenWrite && path_of(e).ends_with("/flood"))
        .count();
    let gaps = all.iter().filter(|e| e.class == C::AuditGap).map(path_of);
    let lost: usize = gaps
        .filter_map(|p| {
            p.split_once(" kernel events were lost")?
                .0
                .parse::<usize>()
                .ok()
        })
        .sum();
    println!("{written} recorded, {lost} lost");
    assert!(lost > 0 && written > 1000);
    // The first of the opens also created the file.
    assert!(
        (40_000..40_100).contains(&(written + lost)),
        "{written} + {lost}"
    );
    finish(d);
}

/// EVT-05: neither in the log nor in what subscribers get.
fn no_secret_in_the_log() {
    let d = Daemon::start();
    let script = r#"
import subprocess, sys
sys.stdin.readline()
for a in (["--token", "CANARY"], ["--password=CAN CANARY"], ["-p", "CANARY"], ["--api-key", "CANARY"],
          ["GITHUB_TOKEN=CANARY"], ["-H", "Authorization: Bearer CANARY"], ["-u", "me:CANARY"],
          ["https://me:CANARY@host/"], ["ghp_CANARY123456789012"], ["CANARY9f8e7d6c5b4a3f2e1d0c"],
          ['{"password": "CANARY"}'], ["-----BEGIN %s KEY-----\nCANARY" % "PRIVATE"]):
    subprocess.run(["true"] + a, check=True)
for a in ("API_KEY=CANARY true --verbose", "true --token 'a CANARY' --verbose", "true -p CANARY"):
    subprocess.run(["sh", "-c", a], check=True)
sys.stdin.readline()
"#;
    // In a file, because the test is about the arguments of what it starts.
    fs::write("/run/t/ext4/home/agent.py", script).unwrap();
    let mut agent = cli(USER, &["run", "--no-isolate", "--", "python3", "agent.py"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(|| sandboxes().len() == 1);
    let events = cli(USER, &["events", &sandboxes()[0]])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(300)); // until it is subscribed
    let mut stdin = agent.stdin.take().unwrap();
    stdin.write_all(b"go\n").unwrap();
    let finished = || {
        audit()
            .iter()
            .filter(|e| e.class == C::ProcExit && path_of(e) == "exit 0")
            .count()
            >= 15
    };
    wait_for(finished);
    stdin.write_all(b"end\n").unwrap();
    assert!(agent.wait().unwrap().success());
    let stream = String::from_utf8(events.wait_with_output().unwrap().stdout).unwrap();
    let log: String = fs::read_dir(AUDIT)
        .unwrap()
        .map(|f| fs::read_to_string(f.unwrap().path()).unwrap())
        .collect();
    for (what, text) in [("log", &log), ("stream", &stream)] {
        assert!(!text.contains("CANARY"), "secret in the {what}: {text}");
        assert!(text.matches("***").count() >= 15, "{what}: {text}");
        assert!(text.contains("--verbose"), "{what}: too much was masked");
    }
    let mut hashes = std::collections::HashSet::new();
    for e in audit() {
        let proc = e.proc.as_ref();
        let argv = proc.map(|p| &p.argv).filter(|a| !a.is_empty());
        assert_eq!(argv.is_some(), proc.is_some_and(|p| p.argv_hash.is_some()));
        if let Some(argv) = argv {
            let masked = argv.iter().any(|a| a.0.windows(3).any(|w| w == b"***"));
            assert_eq!(masked, e.flags.contains(Flags::MASKED_ARGV));
            hashes.insert(proc.unwrap().argv_hash.clone());
        }
    }
    assert!(hashes.len() >= 15, "one per command line");
    fs::remove_file("/run/t/ext4/home/agent.py").unwrap();
    finish(d);
}

/// A daemon whose programs are gone must not look as if it recorded.
fn unload_is_noticed() {
    let mut d = Daemon::start();
    let mut agent = start_agent("import signal; signal.pause()");
    assert!(as_root(&["doctor", "--unload"]).status.success());
    wait_for(|| d.0.try_wait().unwrap().is_some());
    assert!(!d.0.wait().unwrap().success());
    let gaps = audit()
        .iter()
        .filter(|e| e.class == C::AuditGap && path_of(e).contains("were removed"))
        .count();
    assert_eq!(gaps, 2, "one for the daemon, one for the sandbox");
    // Nobody recorded what it did meanwhile, so it cannot go on.
    let d = Daemon::start();
    assert_killed(&mut agent);
    finish(d);
}

pub fn doc02_daemon_refuses_without_bpf_lsm() {
    let mut c = spawn_daemon(CLI);
    assert!(!c.wait().unwrap().success());
    let log = fs::read_to_string(LOG).unwrap();
    assert!(log.contains("does not run BPF LSM programs"), "{log}");
    assert!(as_root(&["doctor", "--unload"]).status.success());
}

/// The attacker's side, running as an ordinary user.
pub fn hostile() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(2).collect();
    if args[0] != "may-gain-privileges" {
        thrianta_sys::no_new_privs().unwrap();
    }
    let ask = |grant: &str, fd: Option<&PidFd>| {
        let r = Request::CreateSandbox {
            grant: grant.into(),
            isolated: true,
            task: None,
        };
        match Client::connect()
            .unwrap()
            .request(&r, fd.map(|f| f.as_fd()))
        {
            Ok(Response::Created { .. }) => println!("created"),
            Ok(other) => println!("{other:?}"),
            Err(e) => println!(
                "{}",
                e.to_string().trim_start_matches("the daemon answered: ")
            ),
        }
    };
    match args[0].as_str() {
        "foreign" => ask(GRANT, Some(&PidFd::open(args[1].parse().unwrap()).unwrap())),
        "no-fd" => ask(GRANT, None),
        "other-fd" => {
            let f = fs::File::open("/dev/null").unwrap();
            let r = Request::CreateSandbox {
                grant: GRANT.into(),
                isolated: true,
                task: None,
            };
            let e = Client::connect()
                .unwrap()
                .request(&r, Some(f.as_fd()))
                .unwrap_err();
            println!(
                "{}",
                e.to_string().trim_start_matches("the daemon answered: ")
            );
        }
        "reuse" => {
            let stub = fork_stub(|_, _| 0).unwrap();
            let (pid, old) = (stub.pid(), PidFd::open(stub.pid()).unwrap());
            stub.wait().unwrap(); // closes the pipe, so it exits
            println!("{pid}");
            std::io::stdin().read_line(&mut String::new()).unwrap();
            let new = fork_stub(|_, _| 0).unwrap();
            if new.pid() == pid {
                println!("reused");
                ask(GRANT, Some(&old));
                let moved = cgroup_of(pid).contains("thrianta");
                println!("{}", if moved { "moved" } else { "not moved" });
            }
        }
        case => {
            let stub = fork_stub(|_, _| 0).unwrap();
            let fd = PidFd::open(stub.pid()).unwrap();
            match case {
                "dead" => {
                    stub.wait().unwrap();
                    ask(GRANT, Some(&fd));
                    return ExitCode::SUCCESS;
                }
                "bad-grant" => ask("version = 2", Some(&fd)),
                "twice" => {
                    ask(GRANT, Some(&fd));
                    ask(GRANT, Some(&fd));
                }
                _ => ask(GRANT, Some(&fd)),
            }
            stub.wait().unwrap();
        }
    }
    ExitCode::SUCCESS
}
