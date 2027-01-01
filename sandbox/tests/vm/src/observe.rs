//! The phase 1 programs on a real kernel, without the daemon.

use crate::run;
use std::{
    cell::RefCell,
    collections::HashSet,
    fs::{self, File},
    os::unix::fs::MetadataExt as _,
    process::Command,
};
use thrianta_bpf::observe::{Observer, Start};
use thrianta_common::{
    event::{EventClass as C, Target},
    kernel::{self, KernelEvent, Record},
};

const SLICE: &str = "/sys/fs/cgroup/thrianta.slice";

/// Runs the hostile script inside the sandbox cgroup `sbx` and returns what
/// the kernel reported about it.
fn record(o: &Observer, sbx: &str, args: &[&str]) -> Vec<KernelEvent> {
    let id = fs::metadata(sbx).unwrap().ino();
    let before = o.counters(id).unwrap().unwrap();
    let got = RefCell::new(Vec::new());
    let ring = o
        .records(|raw| {
            // One slot for every record, so that they can be counted.
            got.borrow_mut()
                .push(match kernel::decode(raw).expect("a record we wrote") {
                    Record::Event(e) => Some(*e),
                    Record::Fork(_) => None,
                })
        })
        .unwrap();
    // The helper joins the cgroup itself: here the test is root.
    let ok = Command::new("python3")
        .args(["-c", ENTER, sbx])
        .args(args)
        .status()
        .unwrap();
    assert!(ok.success(), "{args:?}: {ok}");
    ring.consume().unwrap();
    drop(ring);
    let got = got.into_inner();
    let after = o.counters(id).unwrap().unwrap();
    // BPF-04: nothing is lost without being counted.
    assert_eq!(after.emitted - before.emitted, got.len() as u64);
    assert_eq!(after.dropped, before.dropped);
    let got: Vec<_> = got.into_iter().flatten().collect();
    assert!(got.iter().all(|e| e.sandbox_cgroup == id));
    got
}

const ENTER: &str = "
import os, sys
open(sys.argv[1] + '/cgroup.procs', 'w').write('0')
os.execvp(sys.argv[2], sys.argv[2:])
";

fn path(t: &Target) -> (Option<&[u8]>, Option<&[u8]>) {
    match t {
        Target::File {
            path, other_path, ..
        } => (
            path.as_ref().map(|p| &p.0[..]),
            other_path.as_ref().map(|p| &p.0[..]),
        ),
        _ => (None, None),
    }
}

pub fn detail(t: &Target) -> String {
    match t {
        Target::Other { detail } => detail.escaped(),
        Target::Net { ip, port, .. } => format!("{}:{port}", ip.unwrap()),
        Target::File { .. } => String::new(),
    }
}

/// Every hook of spec section 5.3 reports what a process did, once, with the
/// path the process used.
pub fn bpf05_to_15_every_operation_is_reported() {
    fs::create_dir_all(format!("{SLICE}/sbx-t/tc-1")).unwrap();
    let slice = File::open(SLICE).unwrap();
    let (o, start) = load(&slice, false).unwrap();
    assert_eq!(start, Start::Loaded);
    let sbx = format!("{SLICE}/sbx-t");
    let id = fs::metadata(&sbx).unwrap().ino();
    o.add(id, false).unwrap();

    let w = "/run/ovl";
    for d in ["lower", "upper", "work", "merged"] {
        fs::create_dir_all(format!("{w}/{d}")).unwrap();
    }
    for f in ["low", "low2", "victim"] {
        fs::write(format!("{w}/lower/{f}"), "data").unwrap();
    }
    let opts = format!("lowerdir={w}/lower,upperdir={w}/upper,workdir={w}/work,userxattr");
    run(
        "mount",
        &[
            "-t",
            "overlay",
            "overlay",
            "-o",
            &opts,
            &format!("{w}/merged"),
        ],
    );

    let events = record(&o, &sbx, &["python3", "-c", SCRIPT]);
    let seen = |class: C, p: &str| {
        let want = format!("{w}/merged/{p}");
        events
            .iter()
            .filter(|e| e.class == class && path(&e.target).0 == Some(want.as_bytes()))
            .count()
    };
    for (class, p, n) in [
        (C::FileCreate, "new", 1),
        (C::FileOpenWrite, "new", 1),
        (C::FileMkdir, "dir", 1),
        (C::FileCreate, "fifo", 1),
        (C::FileCreate, "sock", 1),
        (C::FileOpenWrite, "low", 1),    // copied up
        (C::FileOpenRead, "low2", 1),    // twice, reported once
        (C::FileOpenWrite, "victim", 1), // truncate by path
        (C::FileSetattr, "new", 2),      // chmod and chown
        (C::FileUnlink, "gone", 1),
        (C::FileRmdir, "dir", 1),
        (C::FileOpenWrite, "gone (deleted)", 1),
    ] {
        assert_eq!(seen(class, p), n, "{} {p}\n{events:#?}", class.name());
    }
    let pair = |class: C, a: &str, b: &str| {
        let (a, b) = (
            format!("{w}/merged/{a}"),
            b.strip_prefix('=')
                .map_or_else(|| format!("{w}/merged/{b}"), str::to_owned),
        );
        let n = events
            .iter()
            .filter(|e| {
                e.class == class && path(&e.target) == (Some(a.as_bytes()), Some(b.as_bytes()))
            })
            .count();
        assert_eq!(n, 1, "{} {a} {b}\n{events:#?}", class.name());
    };
    pair(C::FileRename, "a", "b");
    pair(C::FileLink, "hard", "b");
    pair(C::FileSymlink, "soft", "=../../etc/passwd");

    // BPF-08a: with the path the process used. Overlayfs repeats the call for
    // the file below, whose path the process cannot reach.
    for (p, name, n) in [
        ("low", "user.x", 1),
        ("victim", "user.x", 1),
        ("victim", "user.y", 1),
        ("low", "system.posix_acl_access", 2), // set and removed
    ] {
        let want = format!("{w}/merged/{p}");
        let got = events
            .iter()
            .filter(|e| match &e.target {
                Target::File {
                    path: Some(path),
                    xattr: Some(x),
                    ..
                } => {
                    e.class == C::FileSetattr && path.0 == want.as_bytes() && x.0 == name.as_bytes()
                }
                _ => false,
            })
            .count();
        assert_eq!(got, n, "{p} {name}\n{events:#?}");
    }

    // Opens that must not be mistaken for overlayfs's own.
    let opens = events
        .iter()
        .filter(|e| e.class == C::FileOpenWrite)
        .filter_map(|e| path(&e.target).0);
    let names: Vec<_> = opens
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    assert_eq!(
        names.iter().filter(|n| n.contains("memfd:secret")).count(),
        1,
        "{names:?}"
    );
    // Nothing from below the overlay.
    assert!(
        !names
            .iter()
            .any(|n| n.contains("/upper/") || n.contains("/work/")),
        "{names:?}"
    );

    let execs: Vec<_> = events
        .iter()
        .filter(|e| e.class == C::ProcExec && !e.argv.is_empty())
        .collect();
    assert!(execs.iter().any(|e| e.argv.iter().map(|a| &a.0[..]).eq([
        &b"true"[..],
        b"--",
        b"\xff\x1b[2J"
    ])));
    let other: HashSet<_> = events
        .iter()
        .map(|e| (e.class, detail(&e.target)))
        .collect();
    for want in [
        (C::NetConnect, "127.0.0.1:9"),
        (C::NetConnect, "127.0.0.1:10"),
        (C::NetConnect, "::1:9"),
        (C::NetConnect, "unix:/run/none.sock"),
        (C::NetConnect, "unix:@abstract"),
        (C::NetConnect, "unix:/run/ovl/merged/dgram"),
        (C::NetConnect, "unix:@dgram"),
        (C::ProcPtrace, "pid 1"),
        (C::MemWx, "prot 0x7"),
        (C::SysBpf, "bpf command 0"),
        (C::SysBpf, "perf_event_open"),
        (C::ProcExit, "exit 3"),
        (C::ProcExit, "signal 9"),
    ] {
        assert!(
            other.contains(&(want.0, want.1.to_owned())),
            "{want:?} not in {other:#?}"
        );
    }
    let datagrams = events
        .iter()
        .filter(|e| detail(&e.target) == "unix:@dgram")
        .count();
    assert_eq!(datagrams, 1, "once per receiver");
    let mounts = events.iter().filter(|e| e.class == C::SysMount);
    assert!(
        mounts
            .filter_map(|e| path(&e.target).0)
            .any(|p| p == format!("{w}/merged/mnt").as_bytes())
    );

    // BPF-01: tool-call cgroups count as their sandbox.
    let inner = fs::metadata(format!("{sbx}/tc-1")).unwrap().ino();
    let events = record_in(&o, &sbx, &format!("{sbx}/tc-1"));
    assert!(
        events
            .iter()
            .any(|e| e.cgroup == inner && e.class == C::ProcExec)
    );
    // DOC-02: a proof that these programs run, and not those of another build.
    let nothing = o.ran_during(|| ()).unwrap().1;
    assert!(!nothing && o.ran_during(|| record(&o, &sbx, &["true"])).unwrap().1);

    // DMN-03: a new daemon finds the same programs and the same counters.
    let counters = o.counters(id).unwrap();
    drop(o);
    let (o, start) = load(&slice, true).unwrap();
    assert_eq!(
        (start, o.counters(id).unwrap()),
        (Start::Reattached, counters)
    );
    assert!(!record(&o, &sbx, &["true"]).is_empty());
    // An incomplete set is never accepted, and not replaced under a sandbox.
    let pins = fs::read_dir("/sys/fs/bpf/thrianta")
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(pins.join("links/thr_file_open")).unwrap();
    assert!(load(&slice, true).is_err());
    drop(o);
    assert_eq!(load(&slice, false).unwrap().1, Start::Loaded);

    run("umount", &[&format!("{w}/merged")]);
    assert!(
        thrianta_bpf::unload::unload()
            .unwrap()
            .still_loaded
            .is_empty()
    );
    for d in [format!("{sbx}/tc-1"), sbx, SLICE.into()] {
        fs::remove_dir(d).unwrap();
    }
}

fn load(slice: &File, live: bool) -> Result<(Observer, Start), thrianta_bpf::BpfError> {
    Observer::start(slice, live, |_| Ok(()))
}

/// E44: BPF-09 to BPF-12 and BPF-14 without the other walls. This is root of the
/// machine, with every capability, in the machine's own namespaces, and without a
/// filter for system calls.
pub fn the_rules_alone() {
    // Cedar needs more stack than musl says the first thread has.
    let run = std::thread::Builder::new().stack_size(16 << 20);
    let result = run.spawn(rules_alone).unwrap().join();
    result.unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn rules_alone() {
    use thrianta_common::{event::Decision, rules::ProgramRules};
    fs::create_dir_all(format!("{SLICE}/sbx-r")).unwrap();
    let slice = File::open(SLICE).unwrap();
    let (o, _) = load(&slice, false).unwrap();
    let sbx = format!("{SLICE}/sbx-r");
    let id = fs::metadata(&sbx).unwrap().ino();
    o.add(id, true).unwrap();
    let engine = thrianta_policy::Engine::new().unwrap();
    let grant = thrianta_common::grant::TaskGrant::parse(crate::isolate::GRANT.as_bytes()).unwrap();
    let files = engine.compile(&grant).unwrap().kernel.files;
    let project = "/run/t/ext4";
    let (device, _) = o.identify(File::open(project).unwrap()).unwrap();
    // The kernel's numbers are those of stat, except on btrfs.
    let file = File::open("/run/t/thrianta-sandbox").unwrap();
    let inode = file.metadata().unwrap().ino();
    assert_eq!(o.identify(&file).unwrap().1, inode);
    o.enforce(id, device, &files, &ProgramRules::Any).unwrap();

    let host = std::os::unix::net::UnixListener::bind("/run/t/alone.sock").unwrap();
    let datagrams = std::os::unix::net::UnixDatagram::bind("/run/t/alone.dgram").unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port().to_string();
    let out = "/run/t/ext4/alone.json";
    let events = record(&o, &sbx, &["python3", "-c", ALONE, out, &port]);
    let r: serde_json::Value = serde_json::from_slice(&fs::read(out).unwrap()).unwrap();
    println!("{r}");
    let r = r.as_object().unwrap();
    assert_eq!(r.len(), 13);
    // The answer of /proc for the same refusal.
    let expected = |what: &str| {
        if what.starts_with("memory") {
            "EACCES"
        } else {
            "EPERM"
        }
    };
    assert!(r.iter().all(|(what, v)| v == expected(what)), "{r:#?}");
    host.set_nonblocking(true).unwrap();
    tcp.set_nonblocking(true).unwrap();
    datagrams.set_nonblocking(true).unwrap();
    assert!(datagrams.recv(&mut [0; 9]).is_err());
    assert!(host.accept().is_err() && tcp.accept().is_err());
    for (class, rule) in [
        (C::SysMount, "mounts"),
        (C::SysBpf, "kernel interface"),
        (C::SysModule, "kernel interface"),
        (C::ProcPtrace, "process outside of the sandbox"),
        (C::NetConnect, "nothing allows it"),
        (C::NetConnect, "socket from outside of the sandbox"),
    ] {
        let found = events
            .iter()
            .any(|e| e.class == class && e.decision == Decision::Deny && e.rule == Some(rule));
        assert!(found, "{class:?} {rule}: {events:#?}");
    }
    // A program that the rules do not name, for the same root.
    let only = ProgramRules::Only {
        files: [(
            o.identify(File::open("/usr/bin/python3").unwrap()).unwrap(),
            false,
        )]
        .into(),
        writable: false,
    };
    o.enforce(id, device, &files, &only).unwrap();
    record(
        &o,
        &sbx,
        &[
            "python3",
            "-c",
            "import os\ntry: os.execv('/usr/bin/env', ['env'])\nexcept PermissionError: pass\nelse: raise SystemExit(1)",
        ],
    );
    // BPF-24: what a process says that it runs does not matter (E50). Nothing but
    // the rules is in its way here.
    fs::write("/run/t/calls", CALLS).unwrap();
    let program = |path: &str| o.identify(File::open(path).unwrap()).unwrap();
    let (python, env) = (program("/usr/bin/python3"), program("/usr/bin/env"));
    for (jit, other_jit, expected) in [(false, true, "1"), (true, false, "0")] {
        let only = ProgramRules::Only {
            files: [(python, jit), (env, other_jit)].into(),
            writable: false,
        };
        o.enforce(id, device, &files, &only).unwrap();
        record(&o, &sbx, &["python3", "-c", PRETEND, expected]);
    }
    drop(o);
    assert!(
        thrianta_bpf::unload::unload()
            .unwrap()
            .still_loaded
            .is_empty()
    );
    for d in [sbx, SLICE.into()] {
        // The kernel may still be busy with the end of the last process.
        crate::daemon::wait_for(|| fs::remove_dir(&d).is_ok());
    }
}

/// A function `calls(table, n)`: makes n system calls, each a number and six arguments.
/// Ends the process with 0 if all worked, with the error of the last one, or with 200
/// if another one failed. `mov r12, rdi; mov r13, rsi`, and then for each:
/// `mov rax, [r12]; mov rdi, [r12+8]; ...; syscall`.
#[cfg(target_arch = "x86_64")]
const CALLS: &[u8] = b"\
    \x49\x89\xfc\x49\x89\xf5\x49\x8b\x04\x24\x49\x8b\
    \x7c\x24\x08\x49\x8b\x74\x24\x10\x49\x8b\x54\x24\
    \x18\x4d\x8b\x54\x24\x20\x4d\x8b\x44\x24\x28\x4d\
    \x8b\x4c\x24\x30\x0f\x05\x49\x83\xc4\x38\x48\xf7\
    \xd8\x48\x8d\x78\xff\x48\x81\xff\xff\x0f\x00\x00\
    \x72\x09\x49\xff\xcd\x75\xc3\x31\xff\xeb\x0e\x48\
    \x89\xc7\x49\x83\xfd\x01\x74\x05\xbf\xc8\x00\x00\
    \x00\xb8\xe7\x00\x00\x00\x0f\x05\
    ";

/// The same: `ldr x8, [x19]; ldp x0, x1, [x19, #8]; ...; svc #0`.
#[cfg(target_arch = "aarch64")]
const CALLS: &[u8] = b"\
    \xf3\x03\x00\xaa\xf4\x03\x01\xaa\x68\x02\x40\xf9\
    \x60\x86\x40\xa9\x62\x8e\x41\xa9\x64\x96\x42\xa9\
    \x01\x00\x00\xd4\x73\xe2\x00\x91\xe9\x03\x00\xcb\
    \x2a\x05\x00\xd1\x5f\xfd\x3f\xf1\xa3\x00\x00\x54\
    \x94\x06\x00\xd1\xb4\xfe\xff\xb5\x00\x00\x80\xd2\
    \x05\x00\x00\x14\xe0\x03\x09\xaa\x9f\x06\x00\xf1\
    \x40\x00\x00\x54\x00\x19\x80\xd2\xc8\x0b\x80\xd2\
    \x01\x00\x00\xd4\
    ";

/// Changes `mm->exe_file` to /usr/bin/env, and then makes code in memory. The kernel
/// allows the first only when nothing of the old program is mapped any more, so what
/// does that cannot be part of it.
const PRETEND: &str = r#"
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
at = libc.mmap(None, 4096, 5, 2, os.open("/run/t/calls", os.O_RDONLY), 0)
assert at not in (None, 2**64 - 1)
exe = os.path.realpath("/proc/self/exe")
MUNMAP, PRCTL, MMAP = (11, 157, 9) if os.uname().machine == "x86_64" else (215, 167, 222)
calls = []
for line in open("/proc/self/maps"):
    if line.rstrip().endswith(" " + exe):
        first, last = (int(n, 16) for n in line.split()[0].split("-"))
        calls.append((MUNMAP, first, last - first, 0, 0, 0, 0))
assert calls
calls.append((PRCTL, 35, 13, os.open("/usr/bin/env", os.O_RDONLY), 0, 0, 0))  # PR_SET_MM_EXE_FILE
calls.append((MMAP, 0, 4096, 7, 0x22, 2**64 - 1, 0))
flat = [n for call in calls for n in call]
table = (ctypes.c_uint64 * len(flat))(*flat)
if not (child := os.fork()):
    ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)(at)(table, len(calls))
status = os.waitpid(child, 0)[1]
if status != int(sys.argv[1]) << 8:
    sys.exit(f"{status:#x} and not {sys.argv[1]}")
"#;

const ALONE: &str = r#"
import ctypes, errno, json, os, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
BPF, PERF, PIVOT = (321, 298, 155) if os.uname().machine == "x86_64" else (280, 241, 41)
r = {}
def call(what, f):
    ctypes.set_errno(0)
    try:
        n = f()
        r[what] = "ok" if n is None or n >= 0 else errno.errorcode[ctypes.get_errno()]
    except OSError as e: r[what] = errno.errorcode[e.errno]
os.makedirs("/run/t/ext4/alone-mnt", exist_ok=True)
call("mount", lambda: libc.mount(b"t", b"/run/t/ext4/alone-mnt", b"tmpfs", 0, None))
call("bind mount", lambda: libc.mount(b"/tmp", b"/run/t/ext4/alone-mnt", None, 4096, None))
tree = libc.syscall(428, -100, b"/tmp", 1)  # open_tree, a copy
assert tree >= 0
call("move_mount", lambda: libc.syscall(429, tree, b"", -100, b"/run/t/ext4/alone-mnt", 4))
call("pivot_root", lambda: libc.syscall(PIVOT, b"/run/t", b"/run/t/ext4/alone-mnt"))
call("bpf", lambda: libc.syscall(BPF, 0, struct.pack("<IIIII", 1, 4, 4, 1, 0) + bytes(100), 120))
call("perf_event_open", lambda: libc.syscall(PERF, struct.pack("<IIQ", 1, 128, 0) + bytes(112), 0, -1, -1, 0))
call("ptrace", lambda: libc.ptrace(0x4206, 1, 0, 0))
call("memory of process 1", lambda: os.close(os.open("/proc/1/mem", os.O_RDONLY)))
call("socket", lambda: socket.socket(socket.AF_UNIX).connect("/run/t/alone.sock"))
datagram = lambda: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
call("datagram", lambda: datagram().sendto(b"x", "/run/t/alone.dgram"))
call("datagram, after connect", lambda: datagram().connect("/run/t/alone.dgram"))
call("the machine's loopback", lambda: socket.socket().connect(("127.0.0.1", int(sys.argv[2]))))
call("the same, udp", lambda: socket.socket(type=socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 9)))
try: socket.socket(9, socket.SOCK_SEQPACKET)  # X.25, for which there is a module
except OSError: pass
with open(sys.argv[1], "w") as f:
    json.dump(r, f)
"#;

fn record_in(o: &Observer, sbx: &str, inner: &str) -> Vec<KernelEvent> {
    // Joins the sandbox first, then its child.
    record(o, sbx, &["python3", "-c", ENTER, inner, "true"])
}

const SCRIPT: &str = r#"
import os, socket, mmap, ctypes, signal, struct, subprocess
os.chdir("/run/ovl/merged")
libc = ctypes.CDLL(None, use_errno=True)
def tolerate(f):
    try: f()
    except OSError: pass
os.close(os.open("new", os.O_CREAT | os.O_WRONLY, 0o644))
os.mkdir("dir"); os.mkdir("mnt")
os.mkfifo("fifo")
socket.socket(socket.AF_UNIX).bind("sock")
os.close(os.open("low", os.O_WRONLY))
for _ in range(2): os.close(os.open("low2", os.O_RDONLY))
os.truncate("victim", 0)
os.chmod("new", 0o600); os.chown("new", 0, 0)
os.close(os.open("a", os.O_CREAT | os.O_WRONLY)); os.rename("a", "b")
os.link("b", "hard"); os.symlink("../../etc/passwd", "soft")
g = os.open("gone", os.O_CREAT | os.O_RDONLY); os.unlink("gone")
os.close(os.open(f"/proc/self/fd/{g}", os.O_WRONLY))
os.rmdir("dir")
m = os.memfd_create("secret"); os.close(os.open(f"/proc/self/fd/{m}", os.O_RDWR))
subprocess.run(["true", "--", b"\xff\x1b[2J"])
for fam, addr in [(socket.AF_INET, ("127.0.0.1", 9)), (socket.AF_INET6, ("::1", 9)),
                  (socket.AF_UNIX, "/run/none.sock"), (socket.AF_UNIX, "\0abstract")]:
    s = socket.socket(fam); tolerate(lambda: s.connect(addr))
for f in ["low", "victim"]:
    tolerate(lambda: os.setxattr(f, "user.x", b"1"))
tolerate(lambda: os.removexattr("victim", "user.y"))
acl = struct.pack("<I" + "HHI" * 5, 2, 1, 6, 2**32 - 1, 2, 7, 1000, 4, 4, 2**32 - 1, 16, 7, 2**32 - 1, 32, 4, 2**32 - 1)
tolerate(lambda: os.setxattr("low", "system.posix_acl_access", acl))
tolerate(lambda: os.removexattr("low", "system.posix_acl_access"))
for name in ["/run/ovl/merged/dgram", "\0dgram"]:
    r = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); r.bind(name)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    for _ in range(3): s.sendto(b"x", name)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("127.0.0.1", 10))
libc.ptrace(16, 1, 0, 0)
buf = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
p = ctypes.addressof(ctypes.c_char.from_buffer(buf)); libc.mprotect(ctypes.c_void_p(p), 4096, 7)
BPF, PERF = (321, 298) if os.uname().machine == "x86_64" else (280, 241)
libc.syscall(BPF, 0, 0, 0); libc.syscall(PERF, (ctypes.c_uint32 * 32)(1, 128), 0, -1, -1, 0)
libc.mount(b"t", b"mnt", b"tmpfs", 0, None)
libc.umount(b"mnt")
if os.fork() == 0: os._exit(3)
if os.fork() == 0: os.kill(os.getpid(), signal.SIGKILL)
os.wait(); os.wait()
"#;
