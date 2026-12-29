//! E36: an agent cannot fill the user's disk (LCH-18, DMN-18).

use crate::{
    USER,
    daemon::{Daemon, audit, cli, finish, path_of, sandboxes, wait_for},
    isolate::{GRANT, HOME, command, forget_states, plant, states, stdout},
    run, text,
};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};
use thrianta_common::event::EventClass;

pub const TESTS: &[(&str, fn())] = &[
    ("e36_ways_to_fill_the_disk", ways),
    ("e36_paused_until_the_user_decides", decisions),
    ("e36_nobody_measures", unmeasured),
    ("e36_an_almost_full_disk", almost_full),
];

const LIMIT: u32 = 20;

/// About 30 MB/s, so that the 256 MB of the test disk last until it is seen.
const AGENT: &str = r#"
import os, sys, time
how = sys.argv[1]
def forever(f):
    while True: f.write(bytes(1 << 20)); time.sleep(.03)
def new(name): return open(name, "wb", buffering=0)
print("ready", flush=True)
if how == "one file": forever(new("big"))
if how == "a sparse file is no reason": new("sparse").truncate(1 << 40); print("done", flush=True)
if how == "many small files":
    for n in range(1 << 20): new(str(n)).write(b"x"); n % 100 or time.sleep(.01)
if how == "many empty directories":
    for n in range(1 << 20): os.mkdir(str(n)); n % 100 or time.sleep(.01)
if how == "a locked directory":
    os.mkdir("d"); f = new("d/file"); os.chmod("d", 0); os.chmod(".", 0); forever(f)
if how == "a deleted file": f = new("gone"); os.unlink("gone"); forever(f)
if how == "a deleted file of a thread":
    import ctypes, threading
    def alone():
        assert ctypes.CDLL(None).unshare(0x400) == 0
        f = new("gone"); os.unlink("gone"); forever(f)
    threading.Thread(target=alone).start()
if how == "wait":
    for line in sys.stdin: print("heard", line, end="", flush=True)
time.sleep(1000)
"#;

struct Agent {
    launcher: Child,
    out: BufReader<ChildStdout>,
    id: String,
}

fn start(how: &str) -> Agent {
    let grant = format!("{HOME}/disk.toml");
    fs::write(&grant, format!("{GRANT}[limits]\nupper_mb = {LIMIT}\n")).unwrap();
    let mut launcher = command(&["run", "--grant", &grant, "--", "python3", "-I", "-c", AGENT])
        .arg(how)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = BufReader::new(launcher.stdout.take().unwrap());
    let mut a = Agent {
        launcher,
        out,
        id: String::new(),
    };
    assert_eq!(a.line(), "ready", "{how}");
    a.id = sandboxes().remove(0);
    a
}

impl Agent {
    fn line(&mut self) -> String {
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn cgroup(&self, file: &str) -> String {
        let path = format!("/sys/fs/cgroup/thrianta.slice/sbx-{}/{file}", self.id);
        fs::read_to_string(path).unwrap()
    }

    fn cpu_time(&self) -> String {
        self.cgroup("cpu.stat").lines().next().unwrap().to_owned()
    }

    /// `kill` works on a paused sandbox, too. Returns what the user saw.
    fn end(mut self) -> String {
        let o = command(&["kill", &self.id]).output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(self.launcher.wait().unwrap().code(), Some(137));
        wait_for(|| sandboxes().is_empty());
        self.said()
    }

    fn said(&mut self) -> String {
        let mut said = String::new();
        let mut err = self.launcher.stderr.take().unwrap();
        err.read_to_string(&mut said).unwrap();
        said
    }

    /// The launcher's measuring process.
    fn gauge(&self) -> String {
        let o = Command::new("pgrep")
            .args(["-o", "-f", &format!("__gauge .*{}", self.id)])
            .output()
            .unwrap();
        stdout(&o).trim().to_owned()
    }
}

/// Why the only sandbox is paused, as `ls` says.
fn paused() -> Option<String> {
    let o = command(&["ls"]).output().unwrap();
    let all = stdout(&o);
    all.split_once("PAUSED: ").map(|(_, why)| why.trim().into())
}

fn wait_paused(why: &str) {
    wait_for(|| paused().is_some());
    let got = paused().unwrap();
    assert!(got.contains(why), "{got}");
}

fn resume(id: &str, more: &[&str]) -> (Option<i32>, String) {
    let o = command(&["resume", id]).args(more).output().unwrap();
    (o.status.code(), text(&o))
}

fn records(class: EventClass) -> Vec<String> {
    let all = audit();
    let of = all.iter().filter(|e| e.class == class);
    of.map(path_of).collect()
}

/// Megabytes used on the file system with the state directories.
fn disk_mb() -> u64 {
    df("used")
}

fn df(what: &str) -> u64 {
    let o = Command::new("df")
        .args([&format!("--output={what}"), "-BM", HOME])
        .output()
        .unwrap();
    let line = stdout(&o).lines().nth(1).unwrap().to_owned();
    line.trim().trim_end_matches('M').parse().unwrap()
}

/// The user's way to remove it, whatever the agent built.
fn discard() {
    let id = Path::new(&states()[0]).file_name().unwrap().to_owned();
    let o = command(&["discard", "--yes"]).arg(id).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
}

fn ways() {
    let d = Daemon::start();
    plant();
    let before = disk_mb();
    for how in [
        "one file",
        "many small files",
        "many empty directories",
        "a locked directory",
        "a deleted file",
        "a deleted file of a thread",
    ] {
        let a = start(how);
        wait_paused("more disk space than upper_mb");
        wait_for(|| a.cgroup("cgroup.events").contains("frozen 1"));
        let then = disk_mb();
        // Half a second of writing, and some time to notice.
        assert!(then - before < 120, "{how}: {} MB", then - before);
        let cpu = a.cpu_time();
        sleep(Duration::from_millis(700));
        assert_eq!(a.cpu_time(), cpu, "{how}: it still runs");
        assert_eq!(disk_mb(), then, "{how}: it still writes");
        let last = records(EventClass::SandboxFrozen).pop().unwrap();
        assert!(last.contains(&format!(" MB of {LIMIT}, ")), "{how}: {last}");
        println!("{how}: {last}");
        let said = a.end();
        assert!(said.contains("the agent is PAUSED"), "{how}: {said}");
        // What it changed is still there, and can be removed.
        if !how.starts_with("a deleted") {
            assert_eq!(states().len(), 1, "{how}");
            discard();
        }
        assert!(states().is_empty(), "{how}");
    }
    let mut a = start("a sparse file is no reason");
    assert_eq!(a.line(), "done");
    sleep(Duration::from_secs(2));
    assert_eq!(paused(), None);
    a.end();
    forget_states();
    finish(d);
}

fn decisions() {
    let d = Daemon::start();
    plant();
    let a = start("one file");
    let id = a.id.clone();
    wait_paused("upper_mb");
    // Still too much, not theirs, not a number.
    let (code, said) = resume(&id, &[]);
    assert!(code == Some(1) && said.contains("stays paused"), "{said}");
    let (code, said) = resume(&id, &["--upper-mb", "21"]);
    assert!(code == Some(1) && said.contains("limit is 21 MB"), "{said}");
    for bad in ["0", "-1", "x", "16777217", "99999999999"] {
        assert_eq!(resume(&id, &["--upper-mb", bad]).0, Some(1), "{bad}");
    }
    let o = cli("1001", &["resume", &id, "--upper-mb", "1000"])
        .output()
        .unwrap();
    assert!(text(&o).contains("not found"), "{}", text(&o));
    assert!(paused().is_some());
    // It stays so when the daemon restarts, with the new limit.
    d.crash();
    let d = Daemon::start();
    sleep(Duration::from_secs(2));
    let (_, said) = resume(&id, &[]);
    assert!(said.contains("limit is 21 MB"), "{said}");
    assert!(a.cgroup("cgroup.events").contains("frozen 1"));

    let (code, said) = resume(&id, &["--upper-mb", "100"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(
        records(EventClass::SandboxThawed)
            .pop()
            .unwrap()
            .split(';')
            .next(),
        Some("goes on")
    );
    // It does go on, up to the next limit.
    wait_paused("upper_mb");
    assert!(disk_mb() >= 100);
    a.end();
    forget_states();

    // While there is no daemon, nobody can pause it.
    let mut a = start("one file");
    d.crash();
    assert_eq!(a.launcher.wait().unwrap().code(), Some(137));
    let said = a.said();
    assert!(said.contains("ending the sandbox"), "{said}");
    forget_states();
    finish(Daemon::start());
}

fn unmeasured() {
    let d = Daemon::start();
    plant();
    let mut a = start("wait");
    // A launcher that stands still, for example in the background.
    let gauge = a.gauge();
    run("kill", &["-STOP", &gauge]);
    let begun = Instant::now();
    wait_paused("nobody measures");
    assert!(begun.elapsed() > Duration::from_secs(5));
    let (code, said) = resume(&a.id, &["--upper-mb", "30"]);
    assert!(code == Some(1) && said.contains("nobody"), "{said}");
    run("kill", &["-CONT", &gauge]);
    wait_for(|| paused().is_none());
    use std::io::Write as _;
    let mut keys = a.launcher.stdin.take().unwrap();
    keys.write_all(b"you\n").unwrap();
    assert_eq!(a.line(), "heard you");
    // One that is gone cannot come back.
    run("kill", &["-KILL", &gauge]);
    assert_eq!(a.launcher.wait().unwrap().code(), Some(125));
    let said = a.said();
    assert!(said.contains("ended the sandbox"), "{said}");
    wait_for(|| sandboxes().is_empty());

    // Too deep to look at. The kernel lets no agent build this (BPF-17), so it comes
    // from outside.
    let a = start("wait");
    let deep = "import os\nfor n in range(2500): os.mkdir('dd'); os.chdir('dd')";
    let mut c = crate::user_command(USER, USER, "python3");
    c.args(["-I", "-c", deep]);
    c.current_dir(format!("{}/upper", states()[0]));
    assert!(c.status().unwrap().success());
    wait_paused("nobody measures");
    let said = a.end();
    assert!(said.contains("cannot measure"), "{said}");
    discard();
    assert!(states().is_empty());
    finish(d);
}

fn almost_full() {
    let d = Daemon::start();
    plant();
    let filler = format!("{HOME}/filler");
    let fill = |mb: u64| {
        run(
            "fallocate",
            &["-l", &format!("{}M", df("avail") - mb), &filler],
        );
        run("chown", &[USER, &filler]);
    };
    let mut a = start("wait");
    // By someone else, and not by the agent.
    fill(3);
    wait_paused("less than 5 %");
    let (code, said) = resume(&a.id, &["--upper-mb", "1000"]);
    assert!(code == Some(1) && said.contains("less than 5 %"), "{said}");
    let o = command(&["run", "--", "echo", "STARTED"]).output().unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o).contains("no sandbox can start there") && !text(&o).contains("STARTED"),
        "{}",
        text(&o)
    );
    fs::remove_file(&filler).unwrap();
    // The user decides when.
    sleep(Duration::from_secs(2));
    assert!(paused().is_some());
    assert_eq!(resume(&a.id, &[]).0, Some(0));
    use std::io::Write as _;
    let mut keys = a.launcher.stdin.take().unwrap();
    keys.write_all(b"room\n").unwrap();
    assert_eq!(a.line(), "heard room");
    a.end();
    forget_states();
    finish(d);
}
