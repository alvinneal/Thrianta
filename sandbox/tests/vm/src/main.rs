//! TST-02: tests that need root and a real kernel. `make vm-test` runs this
//! binary as root inside a VM. It refuses to run anywhere else.

mod asks;
mod code;
mod commits;
mod copies;
mod daemon;
mod disk;
mod files;
mod isolate;
mod limits;
mod lockdown;
mod network;
mod npm;
mod observe;
mod overlay;
mod programs;
mod upgrade;

use libbpf_rs::MapCore as _;
use serde_json::Value;
use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, ExitCode, Output},
    sync::Mutex,
};

const MARKER: &str = "thrianta.vmtest=1";
const USER: &str = "1000";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("__hostile") => return daemon::hostile(),
        Some("__proxy-host") => return network::proxy_host(),
        Some("__listener") => return network::listener_attacks(),
        Some("__project") => return files::project_attacks(),
        _ => {}
    }
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if !cmdline.split_whitespace().any(|w| w == MARKER) {
        eprintln!("refusing to run: this is not a Thrianta test VM");
        return ExitCode::from(2);
    }
    let cli = std::env::args().nth(1).expect("path of thrianta-sandbox");
    prepare(&cli);

    let bpf_lsm = fs::read_to_string("/sys/kernel/security/lsm")
        .unwrap()
        .split(',')
        .any(|l| l == "bpf");
    let full: &[(&str, fn())] = &[
        ("doc01_doctor_as_user", doc01_doctor_as_user),
        ("doc02_state_dir_file_systems", doc02_state_dir_file_systems),
        ("doc04_capabilities_and_hooks", doc04_capabilities_and_hooks),
        ("doc05_unload", doc05_unload),
        (
            "doc06_who_can_change_the_program",
            doc06_who_can_change_the_program,
        ),
        (
            "bpf05_to_15_every_operation_is_reported",
            observe::bpf05_to_15_every_operation_is_reported,
        ),
        ("e44_the_rules_alone", observe::the_rules_alone),
        (
            "doc05_unload_reports_held_programs",
            doc05_unload_reports_held_programs,
        ),
        (
            "doc_root_only_modes_refuse_users",
            doc_root_only_modes_refuse_users,
        ),
    ];
    let tests: Vec<(&str, fn())> = if bpf_lsm {
        full.iter()
            .chain(daemon::TESTS)
            .chain(lockdown::TESTS)
            .chain(isolate::TESTS)
            .chain(copies::TESTS)
            .chain(commits::TESTS)
            .chain(files::TESTS)
            .chain(programs::TESTS)
            .chain(code::TESTS)
            .chain(network::TESTS)
            .chain(disk::TESTS)
            .chain(limits::TESTS)
            .chain(upgrade::TESTS)
            .chain(asks::TESTS)
            .chain(npm::TESTS)
            .chain(overlay::TESTS)
            .copied()
            .collect()
    } else {
        vec![
            ("doc02_without_bpf_lsm", doc02_without_bpf_lsm),
            (
                "doc02_daemon_refuses_without_bpf_lsm",
                daemon::doc02_daemon_refuses_without_bpf_lsm,
            ),
        ]
    };
    // Either a part, such as 1/2, or for development parts of names. Only a
    // run by parts says VM-TESTS-PASSED: vm/test sees to it that all of them ran.
    let arg = std::env::args().nth(2).unwrap_or_else(|| "1/1".into());
    let part = arg
        .split_once('/')
        .and_then(|(n, of)| Some((n.parse::<usize>().ok()?, of.parse::<usize>().ok()?)));
    let (mut ran, mut failed, mut skipped) = (0, 0, 0);
    // NAME*50 runs it that often: for those that fail now and then.
    let (arg, times) = arg.split_once('*').unwrap_or((&arg, "1"));
    let times = times.parse().expect("a number after *");
    let all = tests.iter().enumerate();
    for (i, (name, test)) in all.flat_map(|t| std::iter::repeat_n(t, times)) {
        let wanted = match part {
            Some((n, of)) => i % of == n - 1,
            None => arg.split(',').any(|a| name.contains(a)),
        };
        if !wanted {
            continue;
        }
        if name.contains("btrfs") && !has_btrfs() {
            println!("SKIP {name}: this kernel has no btrfs");
            skipped += 1;
            continue;
        }
        let start = std::time::Instant::now();
        let result = std::panic::catch_unwind(test);
        let missing = std::mem::take(&mut *MISSING.lock().unwrap());
        if let Err(e) = &result
            && let Some(Skipped(why)) = e.downcast_ref()
        {
            println!("SKIP {name}: {why}");
            skipped += 1;
            continue;
        }
        let ok = result.is_ok();
        if !ok {
            daemon::evidence(start.elapsed());
        }
        let time = start.elapsed().as_secs_f32();
        println!("{} {name} ({time:.1} s)", if ok { "PASS" } else { "FAIL" });
        if !missing.is_empty() {
            println!("SKIP a part of {name}: {}", missing.join(", "));
        }
        ran += 1;
        failed += u32::from(!ok);
    }
    println!(
        "{ran} of {} tests, {failed} failed, {skipped} skipped",
        tests.len()
    );
    if ran == 0 && part.is_none() {
        println!("no test has {arg} in its name, or none of them can run here");
        return ExitCode::FAILURE;
    }
    if failed > 0 {
        return ExitCode::FAILURE;
    }
    // Checked by the script outside: a VM that dies early prints no such line.
    if part.is_some() {
        println!("VM-TESTS-PASSED {arg}");
    }
    ExitCode::SUCCESS
}

struct Skipped(String);
/// What the test that runs now had to leave out.
static MISSING: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Ends a test that cannot run on this machine. It does not count as passed.
fn skip(why: &str) -> ! {
    std::panic::resume_unwind(Box::new(Skipped(why.into())))
}

/// A test goes on, but this part of it cannot run on this machine.
fn skip_part(why: &str) {
    let mut missing = MISSING.lock().unwrap();
    if !missing.iter().any(|m| m == why) {
        missing.push(why.into());
    }
}

const CLI: &str = "/run/t/thrianta-sandbox";

/// The guest root is a read-only 9p share, so everything lives in tmpfs.
fn prepare(cli: &str) {
    fs::create_dir_all("/run/t").unwrap();
    fs::copy(cli, CLI).unwrap();
    fs::copy("/proc/self/exe", daemon::SELF).unwrap();
    run("mount", &["-t", "tmpfs", "tmpfs", "/var/lib"]);
    if !Path::new("/sys/fs/bpf/.").exists() || !mounted("/sys/fs/bpf") {
        run("mount", &["-t", "bpf", "bpf", "/sys/fs/bpf"]);
    }
    // Built in on some kernels, where modprobe also succeeds.
    run("modprobe", &["-a", "loop", "overlay", "ext4", "xfs"]);
    let _ = Command::new("modprobe").arg("btrfs").status();
    file_system("ext4", 256);
    if has_btrfs() {
        file_system("btrfs", 256);
    }
    fs::create_dir(daemon::OTHER_HOME).unwrap();
    run("chown", &["1000:1000", daemon::OTHER_HOME]);
    network::start_proxy_host();
}

/// Red Hat's kernels come without it, so there is nothing to test. No other may lack it.
fn has_btrfs() -> bool {
    let all = fs::read_to_string("/proc/filesystems").unwrap();
    let has = all.split_whitespace().any(|w| w == "btrfs");
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    assert!(has || kernel.contains(".el"), "{kernel} without btrfs");
    has
}

/// Not for all tests, as the log of an xfs alone takes 64 MB of memory. mkfs.xfs makes
/// nothing below 300 MB.
fn with_xfs(test: impl FnOnce()) {
    file_system("xfs", 400);
    test();
    run("umount", &["/run/t/xfs"]);
    fs::remove_dir("/run/t/xfs").unwrap();
    fs::remove_file("/run/t/xfs.img").unwrap();
}

/// The same for any kind, with nothing on it. Gives the home to the test.
fn with_disk(kind: &str, encrypted: bool, test: impl FnOnce(&str)) {
    let (img, dir) = ("/run/t/own.img", "/run/t/own");
    // Filled, and it stays so: the image is in memory, and the kernel counts each new page of
    // it for the sandbox that writes to this disk.
    let mut file = fs::File::create(img).unwrap();
    for _ in 0..400 {
        file.write_all(&[0; 1 << 20]).unwrap();
    }
    drop(file);
    // Nobody here makes the names in /dev but the tool itself.
    let crypt = |args: &[&str]| {
        run(
            "env",
            &[&["DM_DISABLE_UDEV=1", "cryptsetup", "-q"], args].concat(),
        );
    };
    let device = if encrypted {
        fs::write("/run/t/key", "a passphrase for a test").unwrap();
        let fast = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"];
        crypt(&[&["luksFormat"], &fast[..], &[img, "/run/t/key"]].concat());
        crypt(&["open", "--key-file", "/run/t/key", img, "own"]);
        "/dev/mapper/own"
    } else {
        img
    };
    make(kind, device);
    fs::create_dir(dir).unwrap();
    let options = if encrypted {
        "nodiscard"
    } else {
        "nodiscard,loop"
    };
    run("mount", &["-o", options, device, dir]);
    let home = format!("{dir}/home");
    fs::create_dir(&home).unwrap();
    run("chown", &["1000:1000", &home]);
    test(&home);
    run("umount", &[dir]);
    if encrypted {
        crypt(&["close", "own"]);
        fs::remove_file("/run/t/key").unwrap();
    }
    fs::remove_dir(dir).unwrap();
    fs::remove_file(img).unwrap();
}

/// Makes one, and mounts it on /run/t/KIND, with a home for the user.
fn file_system(kind: &str, size_mb: u64) {
    let (img, dir) = (format!("/run/t/{kind}.img"), format!("/run/t/{kind}"));
    fs::File::create(&img)
        .unwrap()
        .set_len(size_mb << 20)
        .unwrap();
    make(kind, &img);
    fs::create_dir(&dir).unwrap();
    run("mount", &["-o", "loop", &img, &dir]);
    fs::create_dir(format!("{dir}/home")).unwrap();
    run("chown", &["1000:1000", &format!("{dir}/home")]);
}

fn make(kind: &str, device: &str) {
    let mut options = vec!["-q"];
    // That machine has newer tools than any system with such a kernel, and what they make
    // by default, it cannot mount.
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    if kind == "xfs" && kernel.starts_with("6.1.") {
        options.extend(["-c", "options=/usr/share/xfsprogs/mkfs/lts_6.1.conf"]);
    }
    options.extend(match kind {
        "ext4" => &["-E", "nodiscard"][..],
        _ => &["-K"],
    });
    options.push(device);
    run(&format!("mkfs.{kind}"), &options);
}

fn mounted(path: &str) -> bool {
    fs::read_to_string("/proc/self/mounts")
        .unwrap()
        .lines()
        .any(|l| l.split(' ').nth(1) == Some(path))
}

fn run(program: &str, args: &[&str]) {
    let s = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    assert!(s.success(), "{program} {args:?}: {s}");
}

fn as_user(kind: &str, args: &[&str]) -> Output {
    let mut c = user_command(USER, USER, CLI);
    c.args(args).current_dir(format!("/run/t/{kind}/home"));
    c.env("HOME", format!("/run/t/{kind}/home"))
        .output()
        .unwrap()
}

/// A program run by an ordinary user, with an empty environment.
fn user_command(uid: &str, gid: &str, program: &str) -> Command {
    let mut c = Command::new("setpriv");
    c.args([
        "--reuid",
        uid,
        "--regid",
        gid,
        "--clear-groups",
        "--inh-caps=-all",
        "--",
        program,
    ]);
    c.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    c.env("HOME", "/run/t/ext4/home")
        .current_dir("/run/t/ext4/home");
    c
}

fn as_root(args: &[&str]) -> Output {
    Command::new(CLI).args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(o)))
}

fn check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}"))
}

const APPARMOR: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// On Ubuntu this also proves that the printed fix works (spec §13, risk 5).
fn doc01_doctor_as_user() {
    let ubuntu = fs::read_to_string("/etc/os-release")
        .unwrap()
        .contains("ID=ubuntu");
    if ubuntu {
        // virtme boots without systemd, which applies this distribution
        // default on a real machine.
        fs::write(APPARMOR, "1").unwrap();
        let o = as_user("ext4", &["doctor", "--json"]);
        let r = json(&o);
        assert_eq!(
            (o.status.code(), &r["tier"]),
            (Some(4), &"unsupported".into()),
            "{r:#}"
        );
        let fix = check(&r, "overlay_in_userns")["fix"]
            .as_str()
            .unwrap()
            .to_owned();
        let profile: String = fix
            .lines()
            .skip_while(|l| !l.contains("abi <"))
            .take_while(|l| !l.contains("apparmor_parser"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(profile.contains(CLI), "{fix}");
        fs::write("/run/t/profile", profile).unwrap();
        run("apparmor_parser", &["-r", "/run/t/profile"]);
    }
    let o = as_user("ext4", &["doctor", "--json"]);
    let r = json(&o);
    println!("{}", text(&as_user("ext4", &["doctor"])));
    assert_eq!(
        (o.status.code(), &r["tier"]),
        (Some(0), &"full".into()),
        "{r:#}"
    );
}

/// Spec §13, risk 3: the overlay's writable layer on ext4, btrfs and xfs.
fn doc02_state_dir_file_systems() {
    let test = |kind: &str| {
        let r = json(&as_user(kind, &["doctor", "--json"]));
        assert_eq!(
            check(&r, "overlay_in_userns")["status"],
            "ok",
            "{kind}: {r:#}"
        );
        assert!(
            check(&r, "project_file_system")["detail"]
                .as_str()
                .unwrap()
                .starts_with(kind)
        );
        let left: Vec<_> = fs::read_dir(format!("/run/t/{kind}/home"))
            .unwrap()
            .collect();
        assert!(left.is_empty(), "doctor left files behind: {left:?}");
    };
    test("ext4");
    if has_btrfs() {
        test("btrfs");
    }
    with_xfs(|| test("xfs"));
}

/// Without `bpf` in the `lsm=` list, programs load and attach without any
/// error and then never run. That must not read as protection.
fn doc02_without_bpf_lsm() {
    let o = as_user("ext4", &["doctor", "--json"]);
    let r = json(&o);
    assert_eq!(
        (o.status.code(), &r["tier"]),
        (Some(3), &"fallback".into()),
        "{r:#}"
    );
    let now = fs::read_to_string("/sys/kernel/security/lsm").unwrap();
    let fix = check(&r, "bpf_lsm")["fix"].as_str().unwrap();
    assert!(
        fix.contains(&format!("change: lsm={},bpf\n", now.trim())),
        "{fix}"
    );
    let probed = json(&as_root(&["doctor", "--probe-bpf", "--json"]));
    for key in [
        "capabilities_classic_tracepoints",
        "capabilities_btf_tracepoints",
    ] {
        assert!(
            probed[key]["failed"]
                .as_str()
                .unwrap()
                .contains("do not run"),
            "{probed:#}"
        );
    }
    assert_eq!(leftovers(), Vec::<String>::new());
}

fn doc04_capabilities_and_hooks() {
    let o = as_root(&["doctor", "--probe-bpf", "--json"]);
    let r = json(&o);
    println!("{}", text(&as_root(&["doctor", "--probe-bpf"])));
    assert_eq!(r["missing_spec_hooks"], Value::Array(vec![]), "{r:#}");
    let recorded =
        json(&as_user("ext4", &["doctor", "--json"]))["daemon_capabilities_recorded"].clone();
    assert_eq!(
        r["capabilities_btf_tracepoints"]["minimum"], recorded,
        "recorded set is out of date"
    );
    assert_eq!(leftovers(), Vec::<String>::new());
}

fn leftovers() -> Vec<String> {
    ["/sys/fs/cgroup", "/sys/fs/bpf"]
        .iter()
        .flat_map(|d| fs::read_dir(d).unwrap())
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("thrianta"))
        .collect()
}

const PINS: &str = "/sys/fs/bpf/thrianta";

fn pin_sample() -> (libbpf_rs::Object, libbpf_rs::Link) {
    fs::create_dir_all(format!("{PINS}/links/deep")).unwrap();
    let mut obj = thrianta_bpf::probe::load(&["thr_b_file_open"]).unwrap();
    let mut link = obj
        .progs_mut()
        .find(|p| p.autoload())
        .unwrap()
        .attach()
        .unwrap();
    link.pin(format!("{PINS}/links/deep/file_open")).unwrap();
    for mut m in obj.maps_mut() {
        let path = format!("{PINS}/{}", m.name().to_string_lossy());
        m.pin(path).unwrap();
    }
    (obj, link)
}

fn doc06_who_can_change_the_program() {
    let status = || {
        let r = json(&as_user("ext4", &["doctor", "--json"]));
        check(&r, "program_file")["status"].clone()
    };
    assert_eq!(status(), "ok");
    for (spoil, repair) in [
        (["chown", "1000", CLI], ["chown", "0", CLI]),
        (["chmod", "2755", CLI], ["chmod", "0755", CLI]),
        (["chmod", "777", "/run/t"], ["chmod", "755", "/run/t"]),
        (["setcap", "cap_net_raw+ep", CLI], ["setcap", "-r", CLI]),
    ] {
        run(spoil[0], &spoil[1..]);
        let spoiled = status();
        // First of all, or a failure here would make every later test fail.
        run(repair[0], &repair[1..]);
        assert_eq!(spoiled, "warn", "{spoil:?}");
        assert_eq!(status(), "ok", "{repair:?}");
    }
}

fn doc05_unload() {
    drop(pin_sample());
    let o = as_root(&["doctor", "--unload"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("Removed 3 pinned objects"),
        "{}",
        text(&o)
    );
    assert!(!Path::new(PINS).exists());
    // Nothing pinned is fine too.
    assert!(as_root(&["doctor", "--unload"]).status.success());
}

fn doc05_unload_reports_held_programs() {
    let held = pin_sample();
    let o = as_root(&["doctor", "--unload"]);
    assert!(
        !o.status.success() && text(&o).contains("thr_b_file_open"),
        "{}",
        text(&o)
    );
    drop(held);
    assert!(as_root(&["doctor", "--unload"]).status.success());
}

fn doc_root_only_modes_refuse_users() {
    for mode in ["--unload", "--probe-bpf"] {
        let o = as_user("ext4", &["doctor", mode]);
        assert!(
            !o.status.success() && text(&o).contains("needs root"),
            "{}",
            text(&o)
        );
    }
}
