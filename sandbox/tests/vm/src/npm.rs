//! A real `npm install` and `npm ci`, from a registry in the VM: TLS through the proxy, a
//! question for the registry, install scripts in the sandbox, and the commit afterwards.

use crate::{
    asks,
    commits::{answered, commit, exists, read},
    daemon::{Daemon, audit, finish, replay},
    isolate::{GRANT, HOME, PROJECT, command, plant, states, stdout},
    network::Internet,
    run, text,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};
use thrianta_common::{
    event::{Decision, EventClass as C, Target},
    ipc::Ask,
    request::describe,
};

pub const TESTS: &[(&str, fn())] = &[("lch04_prx01_cmt10_npm_install", npm_install)];

/// Of registry.npmjs.org, in the network of internet.py.
const ADDRESS: &str = "104.16.0.35";
const SCRIPT: &str = include_str!("registry.py");

struct Registry(Child);

impl Registry {
    /// Its key is made here, and goes with the VM.
    fn start() -> Self {
        let dir = "/run/t/registry";
        fs::create_dir_all(dir).unwrap();
        let [cert, key, script] = ["cert.pem", "tls", "registry.py"].map(|n| format!("{dir}/{n}"));
        run(
            "openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=registry",
                "-addext",
                "subjectAltName=DNS:registry.npmjs.org",
                "-keyout",
                &key,
                "-out",
                &cert,
            ],
        );
        fs::write(&script, SCRIPT).unwrap();
        // Not `.pem`: who reads that has read a secret, and may not go to new hosts.
        fs::copy(&cert, format!("{PROJECT}/ca.crt")).unwrap();
        let mut c = Command::new("ip")
            .args(["netns", "exec", "internet", "python3", "-I", &script])
            .args([ADDRESS, &cert, &key])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        out.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        Self(c)
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs npm, and then a program that uses what it installed. Returns what that one and the
/// install script say, and the questions. Only the registry gets a yes.
fn npm(npm: &str, net: &str) -> (Value, Vec<Ask>) {
    let grant = format!("{HOME}/npm.toml");
    fs::write(
        &grant,
        format!("{GRANT}read_only = [\"/workspace/.git/hooks/\"]\n{net}"),
    )
    .unwrap();
    let script = format!(
        "npm {npm} --cafile ca.crt --no-fund >&2 && node -p 'JSON.stringify({{sum: require(\"thr-left\"), \
         did: require(\"thr-right/built.json\")}})'"
    );
    let mut c = command(&["run", "--grant", &grant, "--", "sh", "-c", &script]);
    c.env("NPM_TOKEN", "x").stdin(Stdio::null());
    let agent = thread::spawn(move || c.output().unwrap());
    let mut asked: Vec<Ask> = Vec::new();
    while !agent.is_finished() {
        for ask in asks::open() {
            let registry = describe(&ask.requests) == "connect to registry.npmjs.org:443";
            let answer = if registry { asks::TASK } else { asks::NO };
            let (worked, said) = asks::answers(answer, &ask);
            assert!(worked, "{said}");
            asked.push(ask);
        }
        thread::sleep(Duration::from_millis(50));
    }
    let o = agent.join().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    println!("{}", text(&o));
    let said = stdout(&o);
    let last = said.lines().last().unwrap_or_default();
    (serde_json::from_str(last).unwrap(), asked)
}

fn npm_install() {
    let fedora = Path::new("/etc/fedora-release").exists();
    let here = ["npm", "openssl"].map(|p| Path::new("/usr/bin").join(p).exists());
    assert!(!fedora || here == [true, true], "{here:?}");
    if here != [true, true] {
        println!("no npm or no openssl on this machine");
        return;
    }
    let d = Daemon::start();
    plant();
    let internet = Internet::with_registry();
    let registry = Registry::start();
    for (name, content) in [
        (".git/hooks/pre-commit.sample", ""),
        (
            "package.json",
            r#"{"name": "app", "version": "1.0.0", "private": true}"#,
        ),
    ] {
        let path = Path::new(PROJECT).join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    // In the home of the user, where npm of the agent does not find it.
    fs::write(format!("{HOME}/.npmrc"), "of the user").unwrap();
    run("chown", &["-R", "1000:1000", HOME]);
    // What the install script of a dependency got.
    let refused = json!({
        "ssh key": "ENOENT", "token of npm": "ENOENT", "hook of git": "EPERM",
        "environment": "", "another host": 403,
    });
    let expected = json!({"sum": 42, "did": refused});

    let (said, asked) = npm("install thr-left", "");
    assert_eq!(said, expected);
    let about: Vec<_> = asked.iter().map(|a| describe(&a.requests)).collect();
    assert_eq!(
        about,
        [
            "connect to registry.npmjs.org:443",
            "connect to good.example:443"
        ],
        "one question for the registry, however many connections npm opens"
    );
    let left = states();
    let id = left[0].rsplit('/').next().unwrap();
    let o = commit(&[id, "--yes"]);
    let list = text(&o);
    println!("{list}");
    assert!(
        !o.status.success() && !exists("package-lock.json"),
        "{list}"
    );
    for part in ["New packages", "new thr-left 1.0.0", "new thr-right 1.0.0"] {
        assert!(list.contains(part), "{part}: {list}");
    }
    let o = answered(&["commit", id], "yes");
    assert!(o.contains("changes applied"), "{o}");
    assert!(read("package.json").contains("thr-left"));
    assert!(read("package-lock.json").contains("sha512-"));
    assert!(!exists("node_modules"), "packages are not taken over");

    // And with the registry in the grant: no question, and the same packages.
    let hosts = "[net]\nunlisted = \"deny\"\nallow_hosts = [\"registry.npmjs.org:443\"]\n";
    let (said, asked) = npm("ci", hosts);
    assert_eq!(said, expected);
    assert!(asked.is_empty(), "{asked:?}");

    let events = audit();
    let to = |host: &str, decision: Decision| {
        let of =
            |t: &Target| matches!(t, Target::Net { host: Some(h), .. } if h.0 == host.as_bytes());
        let all = events.iter().filter(|e| e.class == C::NetEgress);
        all.filter(|e| e.decision == decision && e.target.as_ref().is_some_and(of))
            .count()
    };
    assert!(to("registry.npmjs.org", Decision::Allow) >= 2);
    assert_eq!(to("registry.npmjs.org", Decision::Deny), 0);
    assert_eq!(to("good.example", Decision::Allow), 0);
    assert!(replay() > 0);
    drop(registry);
    let names = internet.asked();
    assert!(!names.is_empty());
    assert!(names.iter().all(|n| n == "registry.npmjs.org"), "{names:?}");
    finish(d);
}
