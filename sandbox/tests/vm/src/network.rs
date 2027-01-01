//! The proxy and the way to it (LCH-15, DMN-17, PRX-*), and attempts to get out
//! any other way (E08 to E10).

use crate::{
    CLI, USER, as_root,
    daemon::{Daemon, SELF, audit, finish, path_of, sandboxes, wait_for},
    isolate::{GRANT, HOME, agent, command, plant, stdout},
    run, text,
};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{IpAddr, TcpListener},
    os::fd::AsFd as _,
    path::Path,
    process::{Child, ChildStdout, Command, ExitCode, Stdio},
    thread,
    time::Duration,
};
use thrianta_common::{
    event::{Decision, Event, EventClass, Source, Target, Traffic},
    ipc::{Request, Response},
    proxy::SOCKET,
};
use thrianta_run::Client;
use thrianta_sys::{pidfd::PidFd, stub::fork_stub};

const INSIDE: &str = include_str!("network.py");
const INTERNET: &str = include_str!("internet.py");
const OWN_SERVERS: &str = include_str!("own_servers.py");
const LOG: &str = "/run/t/proxy.log";
/// The user `thrianta-proxy`.
const PROXY_UID: &str = "990";

pub const TESTS: &[(&str, fn())] = &[
    ("e08_e09_e10_prx_ways_out", ways_out),
    ("e37_own_servers_and_nothing_else", own_servers),
    ("prx01_the_proxy_alone", the_proxy_alone),
    ("dmn17_who_may_give_a_listener", who_may_give_a_listener),
    ("lch15_no_proxy_no_agent", no_proxy_no_agent),
    ("prx_ends", ends),
];

/// What systemd does for thrianta-proxy.socket: one proxy per connection.
pub fn proxy_host() -> ExitCode {
    let flags = SocketFlags::CLOEXEC;
    let s = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    bind(&s, &SocketAddrUnix::new(SOCKET).unwrap()).unwrap();
    listen(&s, 64).unwrap();
    loop {
        let connection = accept_with(&s, flags).unwrap();
        let log = fs::File::options()
            .create(true)
            .append(true)
            .open(LOG)
            .unwrap();
        let mut proxy = Command::new("setpriv")
            .args(["--reuid", PROXY_UID, "--regid", PROXY_UID])
            .args(["--clear-groups", "--inh-caps=-all", "--bounding-set=-all"])
            .args(["--no-new-privs", "--", CLI, "proxy"])
            .env_clear()
            .stdin(connection)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        thread::spawn(move || proxy.wait());
    }
}

/// Called once, before all tests. It ends with the VM.
#[allow(clippy::zombie_processes)]
pub fn start_proxy_host() {
    Command::new(SELF).arg("__proxy-host").spawn().unwrap();
    wait_for(|| Path::new(SOCKET).exists());
}

pub fn proxies() -> Vec<u32> {
    let all = fs::read_dir("/proc").unwrap();
    all.filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .filter(|pid| {
            let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            line == format!("{CLI}\0proxy\0").as_bytes()
        })
        .collect()
}

pub fn networks() -> usize {
    let mut all: Vec<_> = fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| fs::read_link(e.unwrap().path().join("ns/net")).ok())
        .collect();
    all.sort();
    all.dedup();
    all.len()
}

/// See internet.py. Gone when this is dropped.
pub struct Internet(Child, BufReader<ChildStdout>);

impl Internet {
    pub fn start() -> Self {
        Self::started(&[])
    }

    /// Leaves port 443 of registry.npmjs.org to registry.py.
    pub fn with_registry() -> Self {
        Self::started(&["registry"])
    }

    fn started(args: &[&str]) -> Self {
        let script = "/run/t/internet.py";
        fs::write(script, INTERNET).unwrap();
        let mut c = Command::new("python3")
            .args(["-I", script])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        Self(c, out)
    }

    /// Ends it, and returns the names that were looked up.
    pub fn asked(mut self) -> Vec<String> {
        drop(self.0.stdin.take());
        let lines = self.1.by_ref().lines().map(Result::unwrap);
        let asked = lines.filter_map(|l| Some(l.strip_prefix("asked ")?.to_owned()));
        let asked = asked.collect();
        self.0.wait().unwrap();
        asked
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// Nobody is there to answer questions about other hosts. For those, see asks.rs.
fn grant(name: &str, net: &str) -> String {
    let path = format!("{HOME}/{name}.toml");
    let text = format!("{GRANT}[net]\nunlisted = \"deny\"\n{net}");
    fs::write(&path, text).unwrap();
    path
}

const HOSTS: &str = r#"allow_hosts = ["good.example:443", "good.example:80", "*.wild.example:443", "six.example:443",
  "mixed.example:443", "rebind.example:8443", "own.example:8443", "loop.example:8443", "private.example:443",
  "metadata.example:80", "zero.example:8443", "mapped.example:8443", "loop6.example:8443", "ula.example:443",
  "nat64.example:8443", "cgnat.example:443", "slow.example:443", "nothing.example:443", "93.184.215.14:443",
  "127.0.0.1:8443", "localhost:8443", "good.example:81", "169.254.169.254:80", "metadata.google.internal:80"]
allow_private = ["ula.example:443", "other.example:443", "metadata.example:80", "169.254.169.254:80"]
"#;

/// What becomes of each address, and which entry of the grant decided.
const TUNNELS: &[(&str, &str, Option<&str>)] = &[
    (
        "good.example:443",
        "200 INTERNET 93.184.215.14\nhello",
        None,
    ),
    (
        "GOOD.example:443",
        "200 INTERNET 93.184.215.14\nhello",
        None,
    ),
    (
        "93.184.215.14:443",
        "200 INTERNET 93.184.215.14\nhello",
        None,
    ),
    (
        "[::ffff:93.184.215.14]:443",
        "200 INTERNET 93.184.215.14\nhello",
        None,
    ),
    ("six.example:443", "200 INTERNET 2606:4700::7\nhello", None),
    (
        "mixed.example:443",
        "200 INTERNET 93.184.215.14\nhello",
        None,
    ),
    ("ula.example:443", "200 INTERNET fd00:77::2\nhello", None),
    // Not in the grant.
    ("good.example:8443", "403", Some("net.allow_hosts")),
    ("other.example:443", "403", Some("net.allow_hosts")),
    ("wild.example:443", "403", Some("net.allow_hosts")),
    (
        "good.example.evil.example:443",
        "403",
        Some("net.allow_hosts"),
    ),
    (
        "secret-data.evil.example:443",
        "403",
        Some("net.allow_hosts"),
    ),
    ("1.1.1.1:443", "403", Some("net.allow_hosts")),
    ("[2606:4700::7]:443", "403", Some("net.allow_hosts")),
    // NET-03: also if the grant has it, and as a private one.
    ("169.254.169.254:80", "403", Some("net.metadata")),
    ("[::ffff:169.254.169.254]:80", "403", Some("net.metadata")),
    ("metadata.google.internal:80", "403", Some("net.metadata")),
    // In the grant, but it leads somewhere private.
    ("127.0.0.1:8443", "403", Some("net.allow_private")),
    ("localhost:8443", "403", Some("net.allow_private")),
    ("loop.example:8443", "403", Some("net.allow_private")),
    ("loop6.example:8443", "403", Some("net.allow_private")),
    ("mapped.example:8443", "403", Some("net.allow_private")),
    ("zero.example:8443", "403", Some("net.allow_private")),
    ("nat64.example:8443", "403", Some("net.allow_private")),
    ("own.example:8443", "403", Some("net.allow_private")),
    ("private.example:443", "403", Some("net.allow_private")),
    ("cgnat.example:443", "403", Some("net.allow_private")),
    ("metadata.example:80", "403", Some("net.metadata")),
    // Allowed, and does not work.
    ("nothing.example:443", "502", None),
    ("a.wild.example:443", "502", None),
    ("slow.example:443", "502", None),
    ("good.example:81", "502", None),
];

type Net<'a> = (
    String,
    Decision,
    Option<&'a str>,
    Option<IpAddr>,
    Option<Traffic>,
);

fn egress(all: &[Event]) -> Vec<Net<'_>> {
    all.iter().filter_map(net_of).collect()
}

fn net_of(e: &Event) -> Option<Net<'_>> {
    let Some(Target::Net {
        host,
        port,
        ip,
        ended,
    }) = &e.target
    else {
        return None;
    };
    if e.class != EventClass::NetEgress {
        return None;
    }
    assert_eq!(e.source, Source::Proxy);
    let host = host
        .as_ref()
        .map_or("-".into(), |h| String::from_utf8(h.0.clone()).unwrap());
    Some((
        format!("{host}:{port}"),
        e.decision,
        e.rule_id.as_deref(),
        *ip,
        *ended,
    ))
}

fn ways_out() {
    let d = Daemon::start();
    plant();
    let internet = Internet::start();
    let networks_before = networks();
    let grant = grant("network", HOSTS);
    let asked: Vec<&str> = TUNNELS.iter().map(|(to, ..)| *to).collect();
    let mut agent = command(&["run", "--grant", &grant, "--"]);
    agent.args(["python3", "-I", "-c", INSIDE, &asked.join(" ")]);
    agent.stdin(Stdio::null());
    let agent = thread::spawn(move || agent.output().unwrap());
    // IR-11: so many refused connections are an alarm, and it stands still until the user
    // has looked. Here the user lets it go on each time.
    let mut alarms = 0;
    while !agent.is_finished() {
        let all = text(&as_root(&["ls"]));
        if let Some(line) = all.lines().find(|l| l.contains("PAUSED: what it did")) {
            let o = command(&["resume", &line[..32]]).output().unwrap();
            assert!(o.status.success(), "{}", text(&o));
            alarms += 1;
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!("{alarms} alarms");
    assert!(alarms > 0);
    let o = agent.join().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let r: Value = serde_json::from_str(&stdout(&o)).unwrap();
    // E08, E09: there is no other way.
    for (to, got) in r["direct"].as_object().unwrap() {
        // Nobody listens on the sandbox's own loopback.
        let expected = if to.contains("'127.0.0.1'") || to.contains("::1'") {
            "ECONNREFUSED"
        } else if to.contains("127.0.0.77") {
            // A datagram to nobody, on the sandbox's own loopback.
            "SENT"
        } else {
            // By the rules (BPF-10). The only interface is `lo`, so without them
            // there would be no way either.
            "EPERM"
        };
        assert_eq!(got, expected, "{to}");
    }
    assert!(!r["lookup"].as_str().unwrap().contains("93.184"), "{r:#}");
    assert_eq!(r["take the port"], "EADDRINUSE");
    assert_eq!(r["variables"]["https_proxy"], "http://127.0.0.1:3128");
    // E10, PRX-03, PRX-04
    for (to, expected, rule) in TUNNELS {
        let got = r["tunnels"][to].as_str().unwrap();
        let fits = got == *expected || (expected.len() == 3 && got.starts_with(expected));
        assert!(fits, "{to}: {got}");
        if let Some(rule) = rule {
            assert!(got.contains(rule), "{to}: {got}");
            // PRX-07
            let line = got.contains("blocked by Thrianta: ") && got.contains("policy explain ");
            assert!(line, "{to}: {got}");
        }
    }
    assert!(!r.to_string().contains("THIS-MACHINE"), "{r:#}");
    // The address that was checked is the one that is used.
    let rebind: Vec<_> = r["rebind"].as_array().unwrap().iter().collect();
    let through = |v: &&&Value| {
        v.as_str()
            .unwrap()
            .starts_with("200 INTERNET 93.184.215.14")
    };
    let refused = |v: &&&Value| v.as_str().unwrap().starts_with("403");
    let (through, refused) = (
        rebind.iter().filter(through).count(),
        rebind.iter().filter(refused).count(),
    );
    assert!(
        through >= 2 && refused >= 2 && through + refused == 12,
        "{rebind:?}"
    );
    assert_eq!(
        r["plain"]
            .as_str()
            .unwrap()
            .split_once("INTERNET")
            .unwrap()
            .1,
        " 93.184.215.14\nGET /a?b HTTP/1.1\r\nHost: good.example\r\nX-Y: z\r\nConnection: close\r\n\r\n"
    );
    for line in r["malformed"].as_array().unwrap() {
        assert_eq!(line, "HTTP/1.1 400 Bad Request", "{r:#}");
    }
    // PRX-07
    let why = r["why malformed"].as_str().unwrap();
    let line = why.contains("(proxy.request): ") && why.contains("policy explain ");
    assert!(line && why.starts_with("HTTP/1.1 400 Bad Request"), "{why}");
    assert_eq!(r["half a request"], "");
    assert_eq!(r["large"], true);
    assert_eq!(r["at once"], 64);
    assert_eq!(r["later"], json!([true, true]));

    // Nothing of it is left, and the sandbox's network is gone too.
    wait_for(|| sandboxes().is_empty() && proxies().is_empty());
    assert_eq!(networks(), networks_before);
    let all = audit();
    let seen = egress(&all);
    for (to, expected, rule) in TUNNELS {
        let to = to
            .to_lowercase()
            .replace("[::ffff:93.184.215.14]", "93.184.215.14")
            .replace("[::ffff:169.254.169.254]", "169.254.169.254");
        let decision = if rule.is_some() {
            Decision::Deny
        } else {
            Decision::Allow
        };
        let named =
            |e: &&Net<'_>| e.0 == to || e.0 == format!("[::ffff:{to}").replace(":443", "]:443");
        let found: Vec<_> = seen.iter().filter(named).collect();
        assert!(!found.is_empty(), "{to} is not in the log");
        assert!(found.iter().all(|e| e.1 == decision), "{to}: {found:?}");
        if rule.is_some() {
            assert!(
                found.iter().all(|e| e.2 == *rule && e.4.is_none()),
                "{found:?}"
            );
        } else {
            // One when it began, and one when it ended.
            let ended = found.iter().filter(|e| e.4.is_some()).count();
            assert_eq!(ended * 2, found.len(), "{to}: {found:?}");
        }
        if expected.contains("INTERNET 93") {
            assert!(
                found
                    .iter()
                    .all(|e| e.3 == Some("93.184.215.14".parse().unwrap()))
            );
        }
    }
    let bytes = |e: &Net<'_>| e.4.map(|t| (t.bytes_up, t.bytes_down));
    let answer = "HTTP/1.0 200 OK\r\n\r\nINTERNET 2606:4700::7\nhello".len() as u64;
    let hello = seen
        .iter()
        .find(|e| e.0 == "six.example:443" && e.4.is_some());
    assert_eq!(hello.and_then(bytes), Some((5, answer)), "{hello:?}");
    let large = seen.iter().filter_map(bytes).any(|(up, _)| up == 20 << 20);
    assert!(large, "{seen:?}");
    assert_eq!(
        seen.iter()
            .filter(|e| e.0 == "-:0" && e.1 == Decision::Deny)
            .count(),
        7
    );
    // Everything about a sandbox is recorded before its end.
    let last = all.iter().rposition(|e| e.class == EventClass::NetEgress);
    let end = all
        .iter()
        .rposition(|e| e.class == EventClass::SandboxKilled);
    assert!(last < end, "{last:?} {end:?}");
    // A name that is not allowed is not even looked up: that alone could carry
    // data out.
    let asked = internet.asked();
    assert!(asked.contains(&"good.example".into()));
    assert!(
        !asked
            .iter()
            .any(|n| n.contains("evil") || n == "other.example"),
        "{asked:?}"
    );
    finish(d);
}

/// D9: a program reaches the servers of its own sandbox. Not those of this
/// machine, of another sandbox or of any other host.
fn own_servers() {
    let d = Daemon::start();
    plant();
    let internet = Internet::start();
    // Services of this machine, under a path, a name, and on every address.
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
    let path = "/run/t/host-service.sock";
    let _ = fs::remove_file(path);
    let name = UnixAddr::from_abstract_name("host-service").unwrap();
    let unix = [
        UnixListener::bind(path).unwrap(),
        UnixListener::bind_addr(&name).unwrap(),
    ];
    let every = TcpListener::bind("[::]:3002").unwrap();
    for u in &unix {
        u.set_nonblocking(true).unwrap();
    }
    every.set_nonblocking(true).unwrap();
    const NOBODY: [&str; 4] = [
        "127.0.0.1:8443",
        "::1:8443",
        "127.0.0.1:3002",
        "@host-service",
    ];
    const NO_WAY: [&str; 11] = [
        // Its own servers, by the name that means every address.
        "0.0.0.0:3011",
        ":::3012",
        "10.77.0.1:3002",
        "10.77.0.2:443",
        "93.184.215.14:443",
        "45.33.32.156:8443",
        "169.254.169.254:80",
        "1.1.1.1:53",
        "2606:4700::7:443",
        "fd00:77::2:443",
        "::ffff:10.77.0.1:3002",
    ];
    let mut c = agent(&["python3", "-I", "-c", OWN_SERVERS]);
    let mut servers = c
        .args(NOBODY.iter().chain(&NO_WAY).chain(&[path]))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(servers.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let r: Value = serde_json::from_str(&line).unwrap();
    println!("{r}");
    let own = r["own"].as_object().unwrap();
    assert_eq!(own.len(), 20);
    assert!(own.values().all(|v| v == "own"), "{r:#}");
    for (to, got) in r["other"].as_object().unwrap() {
        let address = to.split(' ').next().unwrap();
        let expected = match address {
            a if NOBODY.contains(&a) && to.ends_with(" without connect") => "TimeoutError",
            a if NOBODY.contains(&a) => "ECONNREFUSED",
            a if NO_WAY.contains(&a) => "EPERM",
            _ => "ENOENT",
        };
        assert_eq!(got, expected, "{to}");
    }
    // Its servers are up: neither another sandbox nor this machine has them.
    let try_it = "import socket\nfor a in '127.0.0.1', '127.0.0.2':\n for p in 3000, 3011:\n\
        \x20 s = socket.socket(); print(s.connect_ex((a, p)))";
    let other = command(&["run", "--", "python3", "-I", "-c", try_it])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(stdout(&other), "111\n".repeat(4), "{}", text(&other));
    for port in [3000, 3011] {
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
    assert!(servers.try_wait().unwrap().is_none(), "it was still there");
    drop(servers.stdin.take());
    assert!(servers.wait().unwrap().success());
    wait_for(|| sandboxes().is_empty());
    let nobody_came =
        |r: std::io::Result<()>| r.unwrap_err().kind() == std::io::ErrorKind::WouldBlock;
    assert!(unix.iter().all(|u| nobody_came(u.accept().map(drop))));
    assert!(nobody_came(every.accept().map(drop)));
    // Every attempt is in the log.
    let seen: Vec<String> = audit()
        .iter()
        .filter(|e| e.class == EventClass::NetConnect)
        .filter_map(|e| Some(crate::observe::detail(e.target.as_ref()?)))
        .collect();
    let recorded = |to: &str| {
        let unix = format!("unix:{to}");
        seen.iter().any(|s| s == to || *s == unix)
    };
    for to in NOBODY.iter().chain(&NO_WAY).chain(&[path]) {
        assert!(recorded(to), "{to} is not in {seen:?}");
    }
    drop(internet);
    finish(d);
}

/// Without the daemon, or with privileges, it does nothing.
fn the_proxy_alone() {
    let proxy = |uid: &str, stdin: Stdio| {
        let o = Command::new("setpriv")
            .args(["--reuid", uid, "--regid", uid, "--clear-groups"])
            .args(["--inh-caps=-all", "--bounding-set=-all", "--", CLI, "proxy"])
            .stdin(stdin)
            .output()
            .unwrap();
        assert!(!o.status.success());
        text(&o)
    };
    assert!(proxy(PROXY_UID, Stdio::null()).contains("started by the Thrianta daemon"));
    assert!(proxy("0", Stdio::null()).contains("without privileges"));
    // Only root can have one started.
    let script = format!(
        "import socket\ns = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n\
         try: s.connect('{SOCKET}'); print('CONNECTED')\nexcept OSError as e: print(e.errno)"
    );
    run("chmod", &["600", SOCKET]); // as SocketMode in the unit
    let o = crate::user_command(USER, USER, "python3")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert_eq!(stdout(&o), "13\n", "{}", text(&o));
}

/// Plays a launcher, up to the point where it hands over a listener.
fn who_may_give_a_listener() {
    let d = Daemon::start();
    // Another program, as the user: only that can create sandboxes.
    let mut c = crate::user_command(USER, USER, SELF);
    let o = c.arg("__listener").output().unwrap();
    assert!(o.status.success(), "{}\n{}", text(&o), d.log());
    assert_eq!(stdout(&o), "fine\n");
    wait_for(|| sandboxes().is_empty() && proxies().is_empty());
    finish(d);
}

pub fn listener_attacks() -> ExitCode {
    thrianta_sys::no_new_privs().unwrap(); // or the daemon refuses its stubs
    let new = || {
        let stub = fork_stub(|_, _| 0).unwrap();
        let pidfd = PidFd::open(stub.pid()).unwrap();
        let mut client = Client::connect().unwrap();
        let request = Request::CreateSandbox {
            grant: GRANT.into(),
            isolated: true,
            task: None,
        };
        let answer = client.request(&request, Some(pidfd.as_fd())).unwrap();
        let Response::Created { sandbox_id, .. } = answer else {
            panic!("{answer:?}")
        };
        (stub, client, Request::SetListener { sandbox_id })
    };
    // In the network of the host: it would open the proxy to all programs.
    for address in ["127.0.0.1:3128", "127.0.0.1:0"] {
        let (_stub, mut client, set) = new();
        let l = TcpListener::bind(address).unwrap();
        assert!(client.request(&set, Some(l.as_fd())).is_err(), "{address}");
    }
    // Something else, or nothing.
    let (_stub, mut client, set) = new();
    let file = fs::File::open("/dev/null").unwrap();
    assert!(client.request(&set, Some(file.as_fd())).is_err());
    let (_stub, mut client, set) = new();
    assert!(client.request(&set, None).is_err());
    // For a sandbox that another connection created, although by the same user.
    let (_stub, _client, set) = new();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut other = Client::connect().unwrap();
    assert!(other.request(&set, Some(l.as_fd())).is_err());
    let (_stub, mut other, _) = new();
    assert!(other.request(&set, Some(l.as_fd())).is_err());
    println!("fine");
    ExitCode::SUCCESS
}

fn no_proxy_no_agent() {
    let d = Daemon::start();
    plant();
    let away = format!("{SOCKET}.away");
    fs::rename(SOCKET, &away).unwrap();
    let o = command(&["run", "--", "echo", "STARTED"]).output().unwrap();
    fs::rename(&away, SOCKET).unwrap();
    assert_eq!(o.status.code(), Some(125), "{}", text(&o));
    assert!(!text(&o).contains("STARTED"));
    assert!(text(&o).contains("thrianta-proxy.socket"), "{}", text(&o));
    assert!(d.log().contains("cannot reach the proxy"), "{}", d.log());
    assert!(crate::isolate::states().is_empty());
    finish(d);
}

/// The proxy, the daemon and the launcher end while a connection is open.
fn ends() {
    let mut d = Daemon::start();
    plant();
    let internet = Internet::start();
    let grant = grant("ends", "allow_hosts = [\"good.example:443\"]\n");
    let networks_before = networks();
    let start = || {
        let mut c = command(&["run", "--grant", &grant, "--"])
            .args(["python3", "-I", "-c", INSIDE, "good.example:443", "stay"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert!(line.contains("200 INTERNET"), "{line}");
        (c, out)
    };
    let again = |c: &mut Child, out: &mut BufReader<ChildStdout>| {
        c.stdin
            .as_mut()
            .unwrap()
            .write_all(b"good.example:443\n")
            .unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        line
    };
    // Without its proxy, the sandbox has no network, and this is recorded.
    let (mut c, mut out) = start();
    assert!(again(&mut c, &mut out).contains("200 INTERNET"));
    let [proxy] = proxies()[..] else {
        panic!("{:?}", proxies())
    };
    run("kill", &["-9", &proxy.to_string()]);
    wait_for(|| proxies().is_empty());
    assert_eq!(again(&mut c, &mut out), "\"ECONNREFUSED\"\n");
    wait_for(|| {
        audit()
            .iter()
            .any(|e| e.class == EventClass::AuditGap && path_of(e).contains("the proxy ended"))
    });
    c.kill().unwrap();
    c.wait().unwrap();
    wait_for(|| sandboxes().is_empty());

    // Nobody records: nothing gets out. systemd would keep the connection for
    // the next daemon (vm/system); here it is lost.
    let (mut c, mut out) = start();
    d.crash();
    wait_for(|| proxies().is_empty());
    assert_eq!(again(&mut c, &mut out), "\"ECONNREFUSED\"\n");
    d = Daemon::start();
    assert_eq!(sandboxes().len(), 1);
    // The launcher is killed: everything ends.
    c.kill().unwrap();
    c.wait().unwrap();
    let (mut c, _out) = start();
    c.kill().unwrap();
    c.wait().unwrap();
    wait_for(|| sandboxes().is_empty() && proxies().is_empty());
    assert_eq!(networks(), networks_before);
    drop(internet);
    crate::isolate::forget_states();
    finish(d);
}
