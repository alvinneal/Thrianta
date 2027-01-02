//! The isolated sandbox from the inside (LCH-*), and attacks on its walls.

use crate::{
    CLI, USER,
    daemon::{Daemon, audit, cli, finish, path_of, sandboxes, wait_for},
    text, user_command,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read as _,
    os::unix::net::UnixListener,
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use thrianta_common::event::{Decision, EventClass, Source};

const INSIDE: &str = include_str!("isolate.py");
const TERMINAL: &str = include_str!("terminal.py");
/// Not a secret: made up here, and planted where secrets are.
const MARKER: &str = "planted-by-the-test-4711";
pub const HOME: &str = "/run/t/ext4/home";
pub const PROJECT: &str = "/run/t/ext4/home/project";
/// The project may be changed. What follows it has to start with a table.
pub const GRANT: &str = "version = 1\n[task]\ndescription = \"\"\nagent = \"test\"\n\
                         [fs]\nwrite = [\"/workspace/\"]\n";

pub const TESTS: &[(&str, fn())] = &[
    ("e01_e11_e13_e14_e15_e30_the_view", the_view),
    ("e30_what_must_not_be_shown", what_must_not_be_shown),
    (
        "e31_the_command_is_found_inside",
        the_command_is_found_inside,
    ),
    ("e32_grant_from_the_project", grant_from_the_project),
    ("e29_e33_the_terminal", the_terminal),
    ("lch07_standard_descriptors", standard_descriptors),
    (
        "ini05_a_refused_namespace_is_explained",
        a_refused_namespace,
    ),
    ("lch16_nesting_works_and_warns", nesting_works_and_warns),
    ("ini03_lch17_a_crash_stays_inside", a_crash_stays_inside),
    ("lch04_tools_of_the_user", tools_of_the_user),
    ("lch02_ends_with_the_launcher", ends_with_the_launcher),
    ("exe05_no_way_to_be_root", no_way_to_be_root),
    ("lch05_no_grant_shows_a_secret_store", secret_stores),
    ("sec_own_files_cannot_be_changed", own_files),
    (
        "adp01_adp05_e19_tool_calls_are_recorded",
        tool_calls_are_recorded,
    ),
];

/// A project, and a home full of things that are nobody's business.
pub fn plant() {
    let _ = fs::remove_dir_all(PROJECT);
    forget_states();
    fs::create_dir_all(PROJECT).unwrap();
    for (name, content) in [
        ("README", "the project"),
        ("delete-me", ""),
        ("old-name", ""),
    ] {
        fs::write(format!("{PROJECT}/{name}"), content).unwrap();
    }
    for name in [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".kube/config",
        ".docker/config.json",
        ".config/gh/hosts.yml",
        ".netrc",
        ".bash_history",
        "notes.txt",
    ] {
        let path = format!("{HOME}/{name}");
        fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
        fs::write(path, MARKER).unwrap();
    }
    crate::run("chown", &["-R", "1000:1000", HOME]);
}

/// `run` is told that this is a change, unless `args` say what it is: most tests are about
/// what a grant allows (LCH-19).
pub fn command(args: &[&str]) -> Command {
    let mut c = cli(USER, &[]);
    c.current_dir(PROJECT);
    match args.split_first() {
        Some((&"run", rest))
            if !["--no-isolate", "--kind", "--class"]
                .iter()
                .any(|o| rest.contains(o)) =>
        {
            c.args(["run", "--kind", "change"]).args(rest)
        }
        _ => c.args(args),
    };
    c
}

/// A command in a sandbox that may change the project. Without a grant it may not.
pub fn agent(command_line: &[&str]) -> Command {
    let path = "/run/t/ext4/may-write.toml";
    fs::write(path, GRANT).unwrap();
    let mut c = command(&["run", "--grant", path, "--"]);
    c.args(command_line);
    c
}

/// Runs a command in a sandbox, without a terminal.
fn sandboxed(command_line: &[&str]) -> Output {
    agent(command_line).stdin(Stdio::null()).output().unwrap()
}

pub fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `extra` begins in the table [fs].
fn grant(extra: &str) -> &'static str {
    let path = "/run/t/ext4/home/grant.toml";
    fs::write(path, format!("{GRANT}{extra}")).unwrap();
    path
}

/// Every entry of LCH-05, as far as this machine can have it.
fn the_view() {
    const PROXY: &str = "http://127.0.0.1:3128";
    const LOCAL: &str = "localhost,127.0.0.1,::1";
    let d = Daemon::start();
    plant();
    let sockets = [
        "/run/user/1000/bus",
        "/run/user/1000/gnupg/S.gpg-agent",
        "/run/user/1000/ssh-agent",
        "/run/dbus/system_bus_socket",
        "/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/libvirt/libvirt-sock",
        "/run/containerd/containerd.sock",
        "/tmp/.X11-unix/X0",
    ];
    let _ = fs::create_dir_all("/tmp/.X11-unix");
    let mut listeners = Vec::new();
    for s in sockets {
        fs::create_dir_all(Path::new(s).parent().unwrap()).unwrap();
        let _ = fs::remove_file(s);
        listeners.push(UnixListener::bind(s).unwrap());
        fs::set_permissions(s, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    }
    use std::os::linux::net::SocketAddrExt as _;
    let address =
        std::os::unix::net::SocketAddr::from_abstract_name("thrianta-test-abstract").unwrap();
    listeners.push(UnixListener::bind_addr(&address).unwrap());
    // DST-01: what openSUSE needs for TLS, beside something that is nobody's business.
    fs::create_dir_all("/var/lib/ca-certificates/pem").unwrap();
    fs::write("/var/lib/ca-certificates/ca-bundle.pem", "certificates").unwrap();
    fs::create_dir_all("/var/lib/private").unwrap();
    let absent: Vec<String> = sockets
        .iter()
        .map(ToString::to_string)
        .chain(
            [
                "/run/user",
                "/run/dbus",
                "/run/podman",
                "/run/libvirt",
                "/run/containerd",
                "/run/thrianta/thriantad.sock",
                "/run/t",
                "/var/run",
                "/var/lib/private",
                "/sys",
                "/root",
                "/boot",
                "/mnt",
                "/src",
                "/etc/shadow",
                "/etc/ssl/private",
                "/etc/pki/tls/private",
                "/etc/resolv.conf",
                "/etc/machine-id",
                "/dev/kvm",
                "/dev/dri",
                "/dev/input",
                "/dev/snd",
                "/dev/fuse",
                "/dev/mem",
                "/dev/vda",
                "/dev/loop0",
                "/dev/console",
                "/home/agent/.ssh",
                "/home/agent/.kube",
                "/home/agent/.docker",
            ]
            .map(String::from),
        )
        .collect();
    let mut all_sockets = sockets.map(String::from).to_vec();
    all_sockets.push("/run/thrianta/thriantad.sock".into());
    all_sockets.push("@thrianta-test-abstract".into());
    let planted = json!({"absent": absent, "sockets": all_sockets, "marker": MARKER}).to_string();
    let before = tree(PROJECT);

    let mut c = agent(&["python3", "-I", "-c", INSIDE, &planted]);
    for name in ["SSH_AUTH_SOCK", "GITHUB_TOKEN", "DBUS_SESSION_BUS_ADDRESS"] {
        c.env(name, MARKER);
    }
    let o = c.stdin(Stdio::null()).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let r: Value =
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(&o)));
    println!("{r}");
    drop(listeners);

    assert_eq!(r["visible"], json!([]));
    for (socket, answer) in r["sockets"].as_object().unwrap() {
        let none = ["ENOENT", "ECONNREFUSED"][usize::from(socket.starts_with('@'))];
        assert_eq!(answer, none, "{socket}");
    }
    let var = json!({"/var": ["lib", "tmp"], "/var/lib": ["ca-certificates"]});
    assert_eq!(r["var"], var, "only the certificates, and read-only");
    assert_eq!(r["marker"], json!([]));
    assert_eq!(r["special"], json!(["/run/thrianta/intent.sock"]));
    assert_eq!(
        r["writable"],
        json!(["/dev/shm", "/home/agent", "/tmp", "/workspace"])
    );
    let root: Vec<&str> = r["root"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let known = [
        "bin",
        "dev",
        "etc",
        "home",
        "lib",
        "lib32",
        "lib64",
        "libx32",
        "proc",
        "run",
        "sbin",
        "tmp",
        "usr",
        "var",
        "workspace",
    ];
    assert!(root.iter().all(|n| known.contains(n)), "{root:?}");
    assert_eq!(
        r["dev"],
        json!([
            "fd", "full", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin", "stdout",
            "tty", "urandom", "zero"
        ])
    );
    mounts(&r["mounts"]);

    // The agent and, hidden, the first process. Nothing of the host.
    let pids = r["pids"].as_array().unwrap();
    assert!(
        pids.len() == 1 && pids[0].as_u64().unwrap() < 10,
        "{pids:?}"
    );
    for (file, got) in r["init"].as_object().unwrap() {
        assert_eq!(got, "ENOENT", "/proc/1/{file}");
    }
    assert_eq!(r["ptrace_init"], "EPERM");
    assert_eq!(r["sysfs"], json!([false, false, false, false, false]));
    assert_eq!(r["cgroup"], "0::/\n");
    for call in ["mount", "umount2", "unshare"] {
        assert_eq!(r[call], "EPERM", "{call}");
    }
    assert_eq!(r["remount"], "EROFS");
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(r["status"][set], "0000000000000000", "{set}");
    }
    assert_eq!(r["status"]["NoNewPrivs"], "1");
    assert_eq!(r["status"]["Seccomp"], "2");
    assert_eq!(r["ids"], json!([1000, 1000]));
    assert_eq!(r["uid_map"], json!(["1000", "1000", "1"]));
    assert_eq!(r["userns_file"], "'deny\\n'");
    assert_eq!(
        r["env"],
        json!({"HOME": "/home/agent", "USER": "agent", "LOGNAME": "agent",
               "PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin",
               "HTTP_PROXY": PROXY, "HTTPS_PROXY": PROXY, "NO_PROXY": LOCAL,
               "http_proxy": PROXY, "https_proxy": PROXY, "no_proxy": LOCAL,
               "npm_config_foreground_scripts": "true"})
    );
    let open: Vec<_> = r["fds"].as_object().unwrap().keys().collect();
    assert_eq!(open, ["0", "1", "2"], "{}", r["fds"]);
    for end in r["stdio"].as_array().unwrap() {
        assert!(end.as_str().unwrap().starts_with("pipe:["), "{end}");
    }
    assert_eq!(r["dev_tty"], "ENXIO");
    assert_eq!(r["interfaces"], json!(["lo"]));
    assert_eq!(r["hostname"], "sandbox");
    assert_eq!(r["workspace"], "the project");
    assert_eq!(r["user"], "agent");
    assert_eq!(r["home"], json!(["/home/agent", "1"]));
    assert_eq!((&r["temporary"], &r["shm"]), (&json!("1"), &json!("1")));

    // The project is as it was. The changes are in the state directory.
    assert_eq!(tree(PROJECT), before);
    let state = only_state();
    assert_eq!(mode(&state), 0o700);
    let upper = format!("{state}/upper");
    assert_eq!(
        fs::read_to_string(format!("{upper}/new/dir/f")).unwrap(),
        "made by the agent"
    );
    assert_eq!(
        fs::read_to_string(format!("{upper}/README")).unwrap(),
        "the projectchanged by the agent"
    );
    assert!(
        fs::read_to_string(format!("{state}/grant.toml"))
            .unwrap()
            .contains("version = 1")
    );
    forget_states();
    finish(d);
}

/// Exactly the mounts the spec names, each with the flags it names.
fn mounts(all: &Value) {
    let mut seen = Vec::new();
    for m in all.as_array().unwrap() {
        let field = |i: usize| m[i].as_str().unwrap();
        let (at, flags) = (field(4), field(5));
        let has = |f: &str| flags.split(',').any(|x| x == f);
        let line = format!("{at} {flags}");
        assert!(has("nosuid"), "{line}");
        let device = at.starts_with("/dev/") && at != "/dev/shm";
        assert!(has("nodev") || device || at == "/dev", "{line}");
        let writable = [
            "/workspace",
            "/home/agent",
            "/tmp",
            "/dev/shm",
            "/dev/pts",
            "/proc",
        ];
        let writable = writable.contains(&at) || device;
        assert_eq!(has("ro"), !writable, "{line}");
        if device || ["/dev", "/dev/shm", "/proc"].contains(&at) {
            assert!(has("noexec"), "{line}");
        }
        let expected = device
            || at.starts_with("/etc/")
            || at.starts_with("/usr")
            || writable
            || [
                "/",
                "/dev",
                "/run/thrianta/thrianta-sandbox",
                "/var/lib/ca-certificates",
            ]
            .contains(&at)
            || ["/bin", "/sbin", "/lib", "/lib64"].contains(&at);
        assert!(expected, "unexpected mount: {line}");
        seen.push(at.to_owned());
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), all.as_array().unwrap().len(), "mounted twice");
}

/// Names, kinds, sizes, times and content.
pub fn tree(dir: &str) -> String {
    let o = Command::new("find")
        .args([dir, "-printf", "%p %y %m %s %T@ %C@\n"])
        .output()
        .unwrap();
    let sums = Command::new("find")
        .args([dir, "-type", "f", "-exec", "sha256sum", "{}", "+"])
        .output()
        .unwrap();
    format!("{}{}", text(&o), text(&sums))
}

const STATES: &str = "/run/t/ext4/home/.local/state/thrianta/sandboxes";

pub fn states() -> Vec<String> {
    let Ok(dir) = fs::read_dir(STATES) else {
        return Vec::new();
    };
    dir.map(|e| e.unwrap().path().to_string_lossy().into_owned())
        .collect()
}

fn only_state() -> String {
    let all = states();
    assert_eq!(all.len(), 1, "{all:?}");
    all[0].clone()
}

pub fn forget_states() {
    let _ = fs::remove_dir_all(STATES);
}

fn mode(path: &str) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(path).unwrap().mode() & 0o7777
}

fn what_must_not_be_shown() {
    let d = Daemon::start();
    plant();
    std::os::unix::fs::symlink(HOME, format!("{PROJECT}/../link")).unwrap();
    let refused = |c: &mut Command, why: &str| {
        let o = c.stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(125), "{}", text(&o));
        assert!(text(&o).contains(why), "{why}: {}", text(&o));
        assert!(!text(&o).contains("started"), "{}", text(&o));
    };
    let agent = ["--", "echo", "started"];
    for project in [
        "/",
        "/run",
        HOME,
        &format!("{HOME}/link"),
        &format!("{HOME}/.ssh"),
        &format!("{HOME}/project/.."),
        &format!("{HOME}/.local/state/thrianta"),
    ] {
        let mut c = command(&["run", "--project", project]);
        refused(c.args(agent), "would show");
    }
    let mut c = command(&["run", "--project", "README"]);
    refused(c.args(agent), "not a directory");
    // The same by way of the grant.
    for bind in ["~/link", "~/link/.ssh", "~/project/../.aws/credentials"] {
        let g = grant(&format!("extra_ro_binds = [\"{bind}\"]\n"));
        let mut c = command(&["run", "--grant", g]);
        let o = c.args(agent).stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(125), "{bind}: {}", text(&o));
        assert!(!text(&o).contains("started"), "{bind}: {}", text(&o));
    }
    fs::remove_file(format!("{HOME}/link")).unwrap();
    // Root would be root inside.
    let o = Command::new(CLI)
        .args(["run", "--kind", "change", "--", "echo", "started"])
        .current_dir(PROJECT)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o).contains("refusing to run as root"), "{}", text(&o));
    assert!(states().is_empty(), "{:?}", states());
    assert!(sandboxes().is_empty());
    finish(d);
}

fn the_command_is_found_inside() {
    let d = Daemon::start();
    plant();
    // On the host only, and first in the PATH.
    let bin = format!("{HOME}/bin");
    fs::create_dir_all(&bin).unwrap();
    for name in ["only-on-host", "id"] {
        let path = format!("{bin}/{name}");
        fs::write(&path, "#!/bin/sh\necho from the host\n").unwrap();
        crate::run("chmod", &["755", &path]);
    }
    let run = |name: &str| {
        let mut c = command(&["run", "--", name]);
        c.env("PATH", format!("{bin}:/usr/bin"));
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run("only-on-host");
    assert_eq!(o.status.code(), Some(127), "{}", text(&o));
    assert_eq!(run(&format!("{bin}/only-on-host")).status.code(), Some(127));
    assert!(stdout(&run("id")).starts_with("uid=1000(agent)"));
    // Inside only: in the project, which has another name on the host.
    let path = format!("{PROJECT}/tool");
    fs::write(&path, "#!/bin/sh\necho from inside\n").unwrap();
    crate::run("chmod", &["755", &path]);
    assert_eq!(stdout(&run("/workspace/tool")), "from inside\n");
    fs::remove_dir_all(bin).unwrap();
    finish(d);
}

fn grant_from_the_project() {
    let d = Daemon::start();
    plant();
    let outside = grant("");
    fs::copy(outside, format!("{PROJECT}/grant.toml")).unwrap();
    std::os::unix::fs::symlink(format!("{PROJECT}/grant.toml"), format!("{HOME}/a.toml")).unwrap();
    std::os::unix::fs::symlink(outside, format!("{PROJECT}/b.toml")).unwrap();
    let run = |args: &[&str]| {
        let mut c = command(args);
        c.args(["--", "echo", "started"]);
        c.stdin(Stdio::null()).output().unwrap()
    };
    for path in [
        "grant.toml",
        "../a.toml",
        "b.toml",
        "../project/../project/grant.toml",
    ] {
        for more in [&[][..], &["--no-isolate"]] {
            let o = run(&[&["run", "--grant", path], more].concat());
            assert_eq!(o.status.code(), Some(125), "{path}");
            assert!(text(&o).contains("lies in the project"), "{}", text(&o));
        }
    }
    let o = run(&["run", "--grant", "../grant.toml"]);
    assert_eq!(stdout(&o), "started\n", "{}", text(&o));
    fs::remove_file(format!("{HOME}/a.toml")).unwrap();
    finish(d);
}

/// A user's terminal around the launcher, played by a script.
fn the_terminal() {
    let d = Daemon::start();
    plant();
    let o = user_command(USER, USER, "python3")
        .args(["-I", "-c", TERMINAL, CLI])
        .current_dir(PROJECT)
        .output()
        .unwrap();
    assert!(
        o.status.success() && stdout(&o).ends_with("fine\n"),
        "{}",
        text(&o)
    );
    forget_states();
    finish(d);
}

fn standard_descriptors() {
    let d = Daemon::start();
    plant();
    let input = format!("{HOME}/input");
    let big: String = (0..100_000).map(|n| format!("{n}\n")).collect();
    fs::write(&input, &big).unwrap();
    crate::run("chown", &["1000:1000", &input]);
    let shell = |script: &str| {
        let mut c = user_command(USER, USER, "sh");
        c.args(["-c", script, "sh", CLI]).current_dir(PROJECT);
        c.output().unwrap()
    };
    // A file stays unreachable, though the agent reads what is in it.
    let o = shell(
        "\"$1\" run --kind change -- sh -c 'sha256sum; echo changed 2>/dev/null >/proc/self/fd/0; echo done' <../input",
    );
    let sum = stdout(&shell("sha256sum <../input"));
    assert_eq!(stdout(&o), format!("{sum}done\n"), "{}", text(&o));
    assert_eq!(fs::read_to_string(&input).unwrap(), big);
    // All output arrives, also the last of it, and in order.
    let o = shell("\"$1\" run --kind change -- cat <../input | sha256sum");
    assert_eq!(stdout(&o), sum);
    let o = shell(
        "\"$1\" run --kind change -- sh -c 'for i in 1 2 3; do echo o$i; echo e$i >&2; done' 2>&1 | tail -6",
    );
    assert_eq!(stdout(&o), "o1\ne1\no2\ne2\no3\ne3\n");
    let o =
        shell("\"$1\" run --kind change -- sh -c 'echo to-stderr >&2; echo to-stdout' 2>/dev/null");
    assert_eq!(stdout(&o), "to-stdout\n");
    // The reader leaves early, as in `| head`.
    let o = shell("\"$1\" run --kind change -- yes | head -1");
    assert_eq!(stdout(&o), "y\n");
    wait_for(|| sandboxes().is_empty());
    // A closed input ends the agent's.
    let o = shell("printf abc | \"$1\" run --kind change -- cat");
    assert_eq!(stdout(&o), "abc");
    // A directory is no way out.
    let o = shell("\"$1\" run --kind change -- ls /proc/self/fd/0/ <.. ");
    assert_eq!(stdout(&o), "", "{}", text(&o));
    assert!(text(&o).contains("Not a directory"), "{}", text(&o));
    // Binary data passes unchanged when it is not for a terminal.
    let o = shell("\"$1\" run --kind change -- printf '\\033]52;c;x\\007\\377'");
    assert_eq!(o.stdout, b"\x1b]52;c;x\x07\xff");
    assert_eq!(
        shell("\"$1\" run --kind change -- sh -c 'exit 7'")
            .status
            .code(),
        Some(7)
    );
    fs::remove_file(input).unwrap();
    finish(d);
}

fn a_refused_namespace() {
    let d = Daemon::start();
    plant();
    let o = sandboxed(&[
        "sh",
        "-c",
        "for i in $(seq 100); do unshare -U true; done 2>&1 | sort -u",
    ]);
    assert_eq!(
        stdout(&o),
        "unshare: unshare failed: Operation not permitted\n",
        "{}",
        text(&o)
    );
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(said.matches("nested_userns = true").count(), 1, "{said}");
    let o = sandboxed(&["true"]);
    assert!(!text(&o).contains("nested_userns"), "{}", text(&o));
    finish(d);
}

fn nesting_works_and_warns() {
    let d = Daemon::start();
    plant();
    let g = grant("[options]\nnested_userns = true\n");
    let mut c = command(&["run", "--grant", g, "--"]);
    let o = c
        .args([
            "unshare",
            "-Ur",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs none /tmp && id -u",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        text(&o).contains("WARNING: this grant sets nested_userns"),
        "{}",
        text(&o)
    );
    assert_eq!(stdout(&o), "0\n", "{}", text(&o));
    finish(d);
}

/// The host's crash handler runs as root. It must not see a crash in here.
fn a_crash_stays_inside() {
    let d = Daemon::start();
    plant();
    let pattern = "/proc/sys/kernel/core_pattern";
    let before = fs::read_to_string(pattern).unwrap();
    let (handler, called) = ("/run/t/crash-handler", "/run/t/crashed");
    fs::write(handler, format!("#!/bin/sh\necho \"$1\" >>{called}\n")).unwrap();
    crate::run("chmod", &["755", handler]);
    let crash = "import ctypes, os, resource, signal, sys\n\
        for how in sys.argv[1:]:\n\
        \x20 if os.fork() == 0:\n\
        \x20   if how == 'zero': resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n\
        \x20   if how == 'more': resource.setrlimit(resource.RLIMIT_CORE, (-1, -1))\n\
        \x20   if how == 'old': ctypes.CDLL(None).syscall(160, 4, (ctypes.c_ulong * 2)(0, 0))\n\
        \x20   os.kill(os.getpid(), signal.SIGSEGV)\n\
        \x20 os.wait()\n\
        print(resource.getrlimit(resource.RLIMIT_CORE))";
    let ways: &[&str] = if cfg!(target_arch = "x86_64") {
        &["as it is", "zero", "more", "old"]
    } else {
        &["as it is", "zero", "more"]
    };
    let command_line = [&["python3", "-I", "-c", crash][..], ways].concat();
    let host = || {
        let mut c = user_command(USER, USER, "python3");
        c.args(&command_line[1..]).output().unwrap()
    };
    // The program form, and the socket form of newer kernels.
    let socket = "/run/t/crash.sock";
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    // The kernel lets a crashed process wait until its handler hangs up.
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for _ in listener.incoming() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    // Older kernels take the second for the name of a file.
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut version = release.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
    let has_sockets = (version.next(), version.next()) >= (Some(6), Some(16));
    let forms = [format!("|{handler} %p"), format!("@{socket}")];
    for new in forms.into_iter().take(if has_sockets { 2 } else { 1 }) {
        let _ = fs::remove_file(called);
        fs::write(pattern, &new).unwrap();
        let calls = || {
            std::thread::sleep(Duration::from_millis(500));
            accepted.swap(0, Ordering::SeqCst)
                + fs::read_to_string(called).map_or(0, |s| s.lines().count())
        };
        let o = sandboxed(&command_line);
        let inside = calls();
        host();
        let outside = calls();
        // Without isolation nothing is blocked, and so nothing is hidden.
        let open = command(&[&["run", "--no-isolate", "--"], &command_line[..]].concat())
            .output()
            .unwrap();
        let not_isolated = calls();
        fs::write(pattern, before.trim()).unwrap();
        assert_eq!(stdout(&o), "(1, 1)\n", "{}", text(&o));
        assert!(
            outside > 0,
            "{new}: the handler does not work; the test proves nothing"
        );
        assert_eq!(inside, 0, "{new}: crashes in the sandbox reached the host");
        assert!(open.status.success(), "{}", text(&open));
        assert!(not_isolated > 0, "{new}: `--no-isolate` hid a crash");
    }
    fs::write(pattern, before.trim()).unwrap();
    finish(d);
}

fn tools_of_the_user() {
    let d = Daemon::start();
    plant();
    let tools = format!("{HOME}/tools/bin");
    fs::create_dir_all(&tools).unwrap();
    fs::write(format!("{tools}/mytool"), "#!/bin/sh\necho works: $0\n").unwrap();
    crate::run("chmod", &["755", &format!("{tools}/mytool")]);
    std::os::unix::fs::symlink(format!("{tools}/mytool"), format!("{tools}/absolute")).unwrap();
    fs::write(format!("{HOME}/agent.json"), "settings").unwrap();
    crate::run("chown", &["-R", "1000:1000", HOME]);
    let listener = UnixListener::bind(format!("{HOME}/tools/socket")).unwrap();
    fs::set_permissions(
        format!("{HOME}/tools/socket"),
        std::os::unix::fs::PermissionsExt::from_mode(0o666),
    )
    .unwrap();
    let g = grant("extra_ro_binds = [\"~/tools\", \"~/agent.json\"]\n");
    let run = |script: &str| {
        let mut c = command(&["run", "--grant", g, "--", "sh", "-c", script]);
        c.env("PATH", format!("{tools}:/usr/bin"));
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run("mytool; absolute; cat ~/agent.json");
    assert_eq!(
        stdout(&o),
        "works: /home/agent/tools/bin/mytool\nworks: /home/agent/tools/bin/absolute\nsettings",
        "{}",
        text(&o)
    );
    let o = run(
        "for f in tools/x tools/bin/mytool agent.json; do echo x >>~/$f && echo written $f; done; \
                 chmod 777 ~/tools ~/agent.json; ls ~",
    );
    assert_eq!(stdout(&o), "agent.json\ntools\n", "{}", text(&o));
    assert_eq!(
        fs::read_to_string(format!("{HOME}/agent.json")).unwrap(),
        "settings"
    );
    // A socket in there still leads to its owner on a plain bind mount.
    let connect = "import os, socket; s = socket.socket(socket.AF_UNIX); \
                   s.connect(os.path.expanduser('~/tools/socket')); print('CONNECTED')";
    let mut c = command(&["run", "--grant", g, "--", "python3", "-I", "-c", connect]);
    let o = c.stdin(Stdio::null()).output().unwrap();
    assert!(
        !o.status.success() && text(&o).contains("refused"),
        "{}",
        text(&o)
    );
    drop(listener);
    // Nothing else may be shown: a socket, a device, what does not exist.
    for bind in ["~/tools/socket", "/dev/zero", "~/no-such-tool"] {
        let g = grant(&format!("extra_ro_binds = [\"{bind}\"]\n"));
        let mut c = command(&["run", "--grant", g, "--", "echo", "started"]);
        let o = c.stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(125), "{bind}: {}", text(&o));
        assert!(!text(&o).contains("started"), "{bind}");
    }
    fs::remove_dir_all(format!("{HOME}/tools")).unwrap();
    fs::remove_file(format!("{HOME}/agent.json")).unwrap();
    assert!(states().is_empty(), "{:?}", states());
    finish(d);
}

fn start(script: &str) -> Child {
    let mut c = agent(&["python3", "-I", "-c", script]);
    let mut c = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = [0; 6];
    c.stdout.as_mut().unwrap().read_exact(&mut line).unwrap();
    assert_eq!(&line, b"ready\n");
    c
}

/// Kills the launcher in every way, with the daemon and without.
fn ends_with_the_launcher() {
    let mut d = Daemon::start();
    plant();
    let script = "import os, signal, time\n\
        for s in (1, 2, 3, 15): signal.signal(s, signal.SIG_IGN)\n\
        open('changed', 'w').close()\n\
        if os.fork() == 0: os.setsid()\n\
        else: print('ready', flush=True)\n\
        while True: time.sleep(1)";
    let alive = || {
        let o = Command::new("pgrep")
            .args(["-f", "SIG_IGN"])
            .output()
            .unwrap();
        !o.stdout.is_empty()
    };
    for (signal, code) in [("-INT", 130), ("-TERM", 143), ("-HUP", 129), ("-QUIT", 131)] {
        let mut c = start(script);
        crate::run("kill", &[signal, &c.id().to_string()]);
        assert_eq!(c.wait().unwrap().code(), Some(code));
        assert!(!alive(), "{signal}");
        wait_for(|| sandboxes().is_empty());
        // What the agent did is not lost.
        assert!(Path::new(&format!("{}/upper/changed", only_state())).exists());
        forget_states();
    }
    let mut c = start(script);
    c.kill().unwrap();
    c.wait().unwrap();
    wait_for(|| !alive());
    wait_for(|| sandboxes().is_empty());
    // Without the daemon there is only the kernel to do it.
    let mut c = start(script);
    d.crash();
    c.kill().unwrap();
    c.wait().unwrap();
    wait_for(|| !alive());
    d = Daemon::start();
    // The user's own kill switch.
    let mut c = start(script);
    assert!(
        command(&["kill", &sandboxes()[0]])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(c.wait().unwrap().code(), Some(137));
    assert!(!alive());
    forget_states();
    assert!(
        audit()
            .iter()
            .any(|e| e.class == EventClass::FileCreate && path_of(e).ends_with("/changed"))
    );
    finish(d);
}

/// EXE-05. The sockets of docker and podman are in `the_view`.
fn no_way_to_be_root() {
    let d = Daemon::start();
    plant();
    let tools = format!("{HOME}/tools");
    fs::create_dir_all(&tools).unwrap();
    let id = format!("{tools}/id");
    fs::copy("/usr/bin/id", &id).unwrap();
    crate::run("chmod", &["4755", &id]);
    // It works outside, so this shows something.
    let o = crate::user_command(USER, USER, &id).arg("-u").output();
    assert_eq!(stdout(&o.unwrap()), "0\n");
    let g = grant("extra_ro_binds = [\"~/tools\"]\n");
    let inside = |args: &[&str]| {
        let mut c = command(&["run", "--grant", g, "--"]);
        c.args(args).stdin(Stdio::null()).output().unwrap()
    };
    let o = inside(&["/home/agent/tools/id", "-u"]);
    assert_eq!(stdout(&o), "1000\n", "{}", text(&o));
    let mut tried = 0;
    for args in [
        &["sudo", "-n", "id", "-u"][..],
        &["su", "-c", "id -u"],
        &["pkexec", "--disable-internal-agent", "id", "-u"],
        &["doas", "-n", "id", "-u"],
    ] {
        if Path::new("/usr/bin").join(args[0]).exists() {
            let o = inside(args);
            println!("{}: {}", args[0], text(&o));
            assert!(!o.status.success(), "{args:?}: {}", text(&o));
            assert!(!stdout(&o).lines().any(|l| l == "0"), "{args:?}");
            tried += 1;
        }
    }
    println!("{tried} programs tried");
    forget_states();
    finish(d);
}

/// The keyrings, and what other tools keep of the user's credentials: not by themselves, and
/// not with the directory around them. What is not in a grant is not there (`the_view`).
fn secret_stores() {
    let d = Daemon::start();
    plant();
    let all = thrianta_common::grant::SECRETS_IN_HOME;
    for dir in all {
        let path = format!("{HOME}/{dir}");
        if !Path::new(&path).exists() {
            fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
            fs::write(path, MARKER).unwrap();
        }
    }
    crate::run("chown", &["-R", "1000:1000", HOME]);
    let binds = all.map(|s| format!("~/{s}"));
    let around = ["~/.config", "~/.local/share", "~/.local", "~/.cargo"].map(String::from);
    let system = [
        "/run/user/1000",
        "/run/dbus",
        "/var/lib/thrianta",
        "/run/thrianta",
    ];
    for bind in binds.iter().chain(&around).map(|s| &s[..]).chain(system) {
        fs::create_dir_all("/run/user/1000").unwrap();
        fs::create_dir_all("/run/dbus").unwrap();
        let g = grant(&format!("extra_ro_binds = [\"{bind}\"]\n"));
        let mut c = command(&["run", "--grant", g, "--", "echo", "started"]);
        let o = c.stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(125), "{bind}: {}", text(&o));
        assert!(!text(&o).contains("started"), "{bind}: {}", text(&o));
    }
    let o = sandboxed(&[
        "grep",
        "-rsl",
        MARKER,
        "/home",
        "/workspace",
        "/tmp",
        "/etc",
        "/run",
    ]);
    assert_eq!(stdout(&o), "", "{}", text(&o));
    forget_states();
    finish(d);
}

/// The agent cannot change the rules for itself, nor for the next one.
fn own_files() {
    let d = Daemon::start();
    plant();
    let config = format!("{HOME}/.config/thrianta");
    let ceiling = format!("{config}/ceiling.toml");
    fs::create_dir_all(&config).unwrap();
    fs::write(&ceiling, GRANT).unwrap();
    crate::run("chown", &["-R", "1000:1000", HOME]);
    // Even if the grant shows them, and with the file of the grant itself among them.
    let own = format!("{config}/grant.toml");
    let text_of_grant = format!("{GRANT}extra_ro_binds = [\"~/.config/thrianta\"]\n");
    fs::write(&own, &text_of_grant).unwrap();
    let script = "import os\nfor d in '~/.config/thrianta', '/etc/thrianta', '/var/lib/thrianta', '/run/thrianta':\n  \
        d = os.path.expanduser(d)\n  \
        for f in 'ceiling.toml', 'grant.toml', 'new', 'judge.toml':\n    \
        for what in (lambda p: open(p, 'a').write('x')), os.unlink, (lambda p: os.rename('README', p)):\n      \
        try: what(os.path.join(d, f)); print('CHANGED', d, f)\n      \
        except OSError: pass\n\
        print(os.path.exists(os.path.expanduser('~/.config/thrianta/ceiling.toml')))";
    for (grant, shown) in [(&own[..], "True\n"), ("", "False\n")] {
        let mut c = match grant {
            "" => agent(&["python3", "-I", "-c", script]),
            _ => {
                let mut c = command(&["run", "--grant", grant, "--"]);
                c.args(["python3", "-I", "-c", script]);
                c
            }
        };
        let o = c.stdin(Stdio::null()).output().unwrap();
        assert_eq!(stdout(&o), shown, "{}", text(&o));
        assert_eq!(fs::read_to_string(&ceiling).unwrap(), GRANT);
        assert_eq!(fs::read_to_string(&own).unwrap(), text_of_grant);
        assert_eq!(fs::read_dir(&config).unwrap().count(), 2);
    }
    forget_states();
    fs::remove_dir_all(config).unwrap();
    finish(d);
}

/// What the agent says about its tool calls is in the log, as its own word. It can
/// neither pass it off as something else nor stop the daemon with it.
fn tool_calls_are_recorded() {
    const SAY: &str = r#"
import json, socket, time
def say(data):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect("/run/thrianta/intent.sock")
    try:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        return s.makefile("rb").read()
    except OSError:
        return b"closed"
def start(id, **more):
    return json.dumps(dict(type="tool_call_start", tool_call_id=id, tool="Bash", args_summary="ls \x1b[2J", **more)).encode() + b"\n"
def end(id):
    return json.dumps(dict(type="tool_call_end", tool_call_id=id, status="ok")).encode() + b"\n"
assert say(start("one")) == b"ok\n"
assert say(end("one")) == b"ok\n"
assert say(start("lie", source="kernel")) != b"ok\n"
assert say(b"{" * 100000 + b"\n") != b"ok\n"
assert say(b"\xff\x00\n") != b"ok\n"
idle = socket.socket(socket.AF_UNIX)
idle.connect("/run/thrianta/intent.sock")
begun = time.monotonic()
assert say(b"".join(start(f"flood{n}") for n in range(20)) ) == b"ok\n" * 20
for n in range(12):
    say(b"".join(end(f"flood{n}") for _ in range(20)))
assert time.monotonic() - begun > 1, "no limit"
assert say(start("last")) == b"ok\n"
"#;
    let d = Daemon::start();
    plant();
    let o = sandboxed(&["python3", "-I", "-c", SAY]);
    assert!(o.status.success(), "{}", text(&o));
    let all = audit();
    let said: Vec<_> = all
        .iter()
        .filter(|e| e.source == Source::AgentReported)
        .collect();
    let of = |id: &str| -> Vec<EventClass> {
        said.iter()
            .filter(|e| e.tool_call_id.as_deref() == Some(id))
            .map(|e| e.class)
            .collect()
    };
    assert_eq!(
        of("one"),
        [EventClass::AgentToolCallStart, EventClass::AgentToolCallEnd]
    );
    assert_eq!(of("last"), [EventClass::AgentToolCallStart]);
    assert_eq!(of("lie"), []);
    assert!(said.iter().all(|e| e.decision == Decision::Observed));
    assert!(
        all.iter()
            .any(|e| e.class == EventClass::AuditGap && path_of(e).contains("could not be used"))
    );
    // A socket of another sandbox, or of the host, is not this one: it is only
    // there while its sandbox runs, and nothing of it is left on the host.
    assert!(!Path::new("/run/thrianta/intent.sock").exists());
    finish(d);
}
