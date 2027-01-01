//! Turns facts into checks, fixes and a tier (DOC-01 to DOC-03).

use super::{bpf::RECORDED_CAPS, facts::Facts, userns::ProbeResult};
use serde::Serialize;
use std::fmt::Write as _;
use thrianta_common::escape::escape_str;
use thrianta_sys::fsmagic;

/// Spec §4.
const MIN_KERNEL: (u32, u32) = (6, 1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Full,
    Fallback,
    Unsupported,
}

impl Tier {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Fallback => 3,
            Self::Unsupported => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Fail,
    /// Does not stop the sandbox from working, but should be fixed.
    Warn,
    /// Could not be determined. Counts as a failure.
    Unknown,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Needed {
    Always,
    FullTier,
    FallbackTier,
    Informational,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub status: Status,
    needed_for: Needed,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub report_version: u32,
    pub tier: Tier,
    /// Why the tier is not `full`, one entry per failed check.
    pub reasons: Vec<String>,
    pub checks: Vec<Check>,
    pub project: String,
    /// Measured in test VMs, not on this machine (DOC-04).
    pub daemon_capabilities_recorded: Vec<&'static str>,
}

struct Checks(Vec<Check>);

impl Checks {
    fn add(
        &mut self,
        id: &'static str,
        needed_for: Needed,
        status: Status,
        detail: impl Into<String>,
        fix: Option<String>,
    ) {
        let fix = if status == Status::Ok { None } else { fix };
        self.0.push(Check {
            id,
            status,
            needed_for,
            detail: detail.into(),
            fix,
        });
    }
    fn failed(&self, needed: Needed) -> bool {
        self.0
            .iter()
            .any(|c| c.needed_for == needed && c.status != Status::Ok)
    }
}

fn pass(ok: bool) -> Status {
    if ok { Status::Ok } else { Status::Fail }
}

pub fn evaluate(f: &Facts) -> Report {
    let mut c = Checks(Vec::new());
    kernel(f, &mut c);
    lsm(f, &mut c);
    cgroup(f, &mut c);
    namespaces(f, &mut c);
    project(f, &mut c);
    program(f, &mut c);
    crash_handler(f, &mut c);
    git(f, &mut c);

    let tier = if c.failed(Needed::Always) {
        Tier::Unsupported
    } else if !c.failed(Needed::FullTier) {
        Tier::Full
    } else if !c.failed(Needed::FallbackTier) {
        Tier::Fallback
    } else {
        Tier::Unsupported
    };
    let relevant = |n: Needed| match tier {
        Tier::Full => false,
        Tier::Fallback => n == Needed::FullTier,
        Tier::Unsupported => n != Needed::Informational,
    };
    let reasons =
        c.0.iter()
            .filter(|k| relevant(k.needed_for) && k.status != Status::Ok)
            .map(|k| format!("{}: {}", k.id, k.detail))
            .collect();
    Report {
        report_version: 1,
        tier,
        reasons,
        checks: c.0,
        project: f.project.clone(),
        daemon_capabilities_recorded: RECORDED_CAPS.to_vec(),
    }
}

fn kernel(f: &Facts, c: &mut Checks) {
    let release = f.osrelease.as_deref().unwrap_or("unreadable");
    let status = match version(release) {
        Some(v) => pass(v >= MIN_KERNEL),
        None => Status::Unknown,
    };
    c.add(
        "kernel_version",
        Needed::Always,
        status,
        release,
        Some("Upgrade to kernel 6.1 or newer.".into()),
    );
    let arch_ok = matches!(f.arch, "x86_64" | "aarch64");
    c.add("architecture", Needed::Always, pass(arch_ok), f.arch, None);
    let (status, detail) = match &f.openat2 {
        Some(Ok(())) => (Status::Ok, "works".to_owned()),
        Some(Err(e)) => (Status::Fail, e.clone()),
        None => (Status::Unknown, "not tested".to_owned()),
    };
    c.add(
        "openat2",
        Needed::Always,
        status,
        detail,
        Some("If this is a container, its seccomp profile may block openat2.".into()),
    );
    let (status, detail) = match f.seccomp_actions.as_deref() {
        Some(a)
            if ["kill_process", "errno"]
                .iter()
                .all(|w| a.split_whitespace().any(|x| x == *w)) =>
        {
            (Status::Ok, "available")
        }
        Some(_) => (Status::Fail, "missing the kill_process or errno action"),
        None => (
            Status::Unknown,
            "/proc/sys/kernel/seccomp/actions_avail is not readable",
        ),
    };
    c.add(
        "seccomp",
        Needed::Always,
        status,
        detail,
        Some("The kernel needs CONFIG_SECCOMP_FILTER=y.".into()),
    );
    let (status, detail) = match f.io_uring_disabled.as_deref() {
        Some("0") => (
            Status::Info,
            "enabled on the host; the sandbox blocks it with seccomp".to_owned(),
        ),
        Some(v) => (
            Status::Info,
            format!("restricted on the host (io_uring_disabled={v})"),
        ),
        None => (
            Status::Info,
            "no setting found; the sandbox blocks it with seccomp".to_owned(),
        ),
    };
    c.add("io_uring", Needed::Informational, status, detail, None);
}

fn version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|ch: char| !ch.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn lsm(f: &Facts, c: &mut Checks) {
    let fix = "The kernel needs CONFIG_DEBUG_INFO_BTF=y.";
    c.add(
        "btf",
        Needed::FullTier,
        pass(f.btf),
        if f.btf {
            "present"
        } else {
            "/sys/kernel/btf/vmlinux is missing"
        },
        Some(fix.into()),
    );
    let has = |name: &str| f.lsm.as_deref().map(|l| l.split(',').any(|x| x == name));
    let detail = f.lsm.as_ref().map_or_else(
        || "/sys/kernel/security/lsm is not readable".to_owned(),
        |l| format!("active: {l}"),
    );
    let status = |name: &str| has(name).map_or(Status::Unknown, pass);
    c.add(
        "bpf_lsm",
        Needed::FullTier,
        status("bpf"),
        detail.clone(),
        Some(bpf_lsm_fix(f)),
    );
    c.add(
        "security_path",
        Needed::FullTier,
        f.security_path.map_or(Status::Unknown, pass),
        match f.security_path {
            Some(true) => "the kernel calls the path hooks",
            Some(false) => "the kernel was built without CONFIG_SECURITY_PATH=y",
            None => "neither the kernel config nor /proc/kallsyms is readable",
        },
        Some(
            "The kernel needs CONFIG_SECURITY_PATH=y. Use a distribution kernel that has it."
                .into(),
        ),
    );
    c.add(
        "landlock",
        Needed::FallbackTier,
        status("landlock"),
        detail,
        Some("Add landlock to the kernel's lsm= list.".into()),
    );
}

/// DOC-03: the current list, the same list with bpf, and how to set it.
fn bpf_lsm_fix(f: &Facts) -> String {
    let Some(now) = f.lsm.as_deref() else {
        return "Mount securityfs on /sys/kernel/security, then run doctor again.".into();
    };
    if f.config_bpf_lsm == Some(false) {
        return "This kernel was built without CONFIG_BPF_LSM=y. Use a distribution kernel that has it.".into();
    }
    let new = format!("lsm={now},bpf");
    let distro = f.distro.as_deref().unwrap_or("");
    let is = |names: &[&str]| distro.split(' ').any(|d| names.contains(&d));
    let how = if is(&["fedora", "rhel"]) {
        format!("  sudo grubby --update-kernel=ALL --args='{new}'")
    } else if is(&["ubuntu", "debian"]) {
        format!(
            "  echo 'GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX {new}\"' | sudo tee /etc/default/grub.d/99-bpf-lsm.cfg\n  \
             sudo update-grub"
        )
    } else if is(&["suse", "opensuse"]) {
        match f.loader.as_deref() {
            Some("systemd-boot" | "grub2-bls") => format!(
                "  Add {new} to the line in /etc/kernel/cmdline, then: sudo sdbootutil update-all-entries"
            ),
            _ => format!(
                "  sudo update-bootloader --add-option '{new}'\n  sudo update-bootloader --config"
            ),
        }
    } else if is(&["arch"]) {
        // Which of them it is, only root can see for sure.
        format!(
            "  With GRUB: add {new} to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then:\n    \
             sudo grub-mkconfig -o /boot/grub/grub.cfg\n  \
             With systemd-boot: add it to the \"options\" line of each file in /boot/loader/entries\n  \
             With a unified kernel image: add it to /etc/kernel/cmdline, then: sudo mkinitcpio -P"
        )
    } else {
        format!("  Add {new} to the kernel command line in your boot loader.")
    };
    format!(
        "Add bpf to the kernel's list of security modules, then reboot.\n  now:    lsm={now}\n  change: {new}\n{how}"
    )
}

fn cgroup(f: &Facts, c: &mut Checks) {
    let have: Vec<&str> = f
        .controllers
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let missing: Vec<&str> = ["cpu", "io", "memory", "pids"]
        .into_iter()
        .filter(|w| !have.contains(w))
        .collect();
    let detail = if !f.cgroup2 {
        "cgroup v2 is not mounted on /sys/fs/cgroup".to_owned()
    } else if missing.is_empty() {
        format!("v2 with {}", have.join(" "))
    } else {
        format!("v2 without {}", missing.join(", "))
    };
    let fix = "Boot with systemd.unified_cgroup_hierarchy=1 and without cgroup_disable=.";
    c.add(
        "cgroup_v2",
        Needed::Always,
        pass(f.cgroup2 && missing.is_empty()),
        detail,
        Some(fix.into()),
    );
}

fn namespaces(f: &Facts, c: &mut Checks) {
    let blocked = |v: &Option<String>, bad: &str| v.as_deref() == Some(bad);
    let restricted = f.apparmor_userns.as_deref().is_some_and(|v| v != "0");
    let mut settings = format!(
        "max_user_namespaces={}",
        f.max_user_namespaces.as_deref().unwrap_or("unreadable")
    );
    for (name, v) in [
        ("unprivileged_userns_clone", &f.userns_clone),
        ("apparmor_restrict_unprivileged_userns", &f.apparmor_userns),
    ] {
        if let Some(v) = v {
            let _ = write!(settings, ", {name}={v}");
        }
    }
    let fix = if blocked(&f.max_user_namespaces, "0") {
        "sudo sysctl user.max_user_namespaces=15000".to_owned()
    } else if blocked(&f.userns_clone, "0") {
        "sudo sysctl kernel.unprivileged_userns_clone=1".to_owned()
    } else if restricted {
        apparmor_fix(f.exe.as_deref())
    } else {
        "Something else refuses it: a container, SELinux or a seccomp filter. Check the system log."
            .to_owned()
    };
    let (userns, overlay) = match &f.probe {
        ProbeResult::Done(o) => (verdict(&o.userns), verdict(&o.overlay)),
        ProbeResult::Skipped(why) => (
            (Status::Unknown, (*why).to_owned()),
            (Status::Unknown, (*why).to_owned()),
        ),
        ProbeResult::Failed(e) => ((Status::Unknown, e.clone()), (Status::Unknown, e.clone())),
        ProbeResult::Unknown => (
            (Status::Unknown, "not tested".into()),
            (Status::Unknown, "not tested".into()),
        ),
    };
    let skipped = matches!(f.probe, ProbeResult::Skipped(_));
    let fix = (!skipped).then_some(fix);
    c.add(
        "user_namespaces",
        Needed::Always,
        userns.0,
        format!("{} ({settings})", userns.1),
        fix.clone(),
    );
    let overlay_fix = if restricted {
        fix
    } else {
        Some(
            "The kernel needs overlayfs, and the state directory a file system with user xattrs."
                .into(),
        )
    };
    c.add(
        "overlay_in_userns",
        Needed::Always,
        overlay.0,
        overlay.1,
        overlay_fix.filter(|_| !skipped),
    );
}

fn verdict(r: &Result<(), String>) -> (Status, String) {
    match r {
        Ok(()) => (Status::Ok, "tested, works".to_owned()),
        Err(e) => (Status::Fail, format!("tested: {e}")),
    }
}

/// Names one program instead of lifting the restriction for all of them.
fn apparmor_fix(exe: Option<&str>) -> String {
    let safe = |p: &&str| {
        p.starts_with('/')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    };
    let exe = exe.filter(safe).unwrap_or("/path/to/thrianta-sandbox");
    format!(
        "AppArmor blocks user namespaces for programs without a profile. Allow only this program:\n\
         \x20 1. Create /etc/apparmor.d/thrianta-sandbox with:\n\
         \x20      abi <abi/4.0>,\n\
         \x20      profile thrianta-sandbox {exe} flags=(unconfined) {{\n\
         \x20        userns,\n\
         \x20      }}\n\
         \x20 2. sudo apparmor_parser -r /etc/apparmor.d/thrianta-sandbox\n\
         \x20 Do not set apparmor_restrict_unprivileged_userns=0: that removes the protection for every program."
    )
}

fn project(f: &Facts, c: &mut Checks) {
    let detail = match f.project_fs {
        Some(fsmagic::BTRFS) if f.project_is_subvolume => "btrfs subvolume: snapshots and reflinks",
        Some(fsmagic::BTRFS) => "btrfs, not a subvolume root: reflinks, no snapshot",
        Some(fsmagic::XFS) => "xfs: reflinks if it was made with reflink=1",
        Some(fsmagic::EXT) => "ext4: no reflinks; do not edit the project while a task runs",
        Some(fsmagic::TMPFS) => "tmpfs: no reflinks",
        Some(fsmagic::OVERLAY) => "overlayfs: no reflinks",
        Some(_) => "other file system: assumed to have no reflinks",
        None => "the project directory cannot be read",
    };
    c.add(
        "project_file_system",
        Needed::Informational,
        Status::Info,
        detail,
        None,
    );
}

/// DOC-06
fn program(f: &Facts, c: &mut Checks) {
    let (status, detail) = match f.exe_problems.as_deref() {
        Some([]) => (Status::Ok, "only root can change it".to_owned()),
        Some(all) => (Status::Warn, all.join("; ")),
        None => (Status::Unknown, "could not be checked".to_owned()),
    };
    let fix = "The daemon runs this file as root, so whoever can change it is root. Install it as\n\
               /usr/bin/thrianta-sandbox, owned by root, mode 0755, without setuid or capabilities.";
    c.add(
        "program_file",
        Needed::Informational,
        status,
        detail,
        Some(fix.into()),
    );
}

/// Nothing here needs it, but agents do.
fn git(f: &Facts, c: &mut Checks) {
    let (status, detail) = if f.git {
        (Status::Ok, "installed")
    } else {
        (
            Status::Warn,
            "not in /usr/bin or /usr/local/bin, so an agent has none",
        )
    };
    let fix =
        "Thrianta does not need git, but most agents use it. Install it with your package manager.";
    c.add(
        "git",
        Needed::Informational,
        status,
        detail,
        Some(fix.into()),
    );
}

/// DOC-07: a crash in the sandbox must not reach a service of the host.
fn crash_handler(f: &Facts, c: &mut Checks) {
    let bpf = f
        .lsm
        .as_deref()
        .is_some_and(|l| l.split(',').any(|x| x == "bpf"));
    let (status, detail) = match f.crashes_stay_inside {
        Some(true) => (Status::Ok, "crash dumps can be turned off for a sandbox"),
        Some(false) if bpf => (
            Status::Ok,
            "a service on a socket is told about crashes; a kernel rule keeps those in a sandbox from it",
        ),
        Some(false) => (
            Status::Warn,
            "a service on a socket is told about crashes, and without BPF LSM also about those in a sandbox",
        ),
        None => (Status::Unknown, "cannot read /proc/sys/kernel/core_pattern"),
    };
    let fix = "Let the kernel start a program for crashes instead, which it does not do for a\n\
               sandbox. With systemd: sudo systemctl disable --now systemd-coredump-register.service";
    c.add(
        "crash_handler",
        Needed::Informational,
        status,
        detail,
        Some(fix.into()),
    );
}

impl Report {
    pub fn human(&self) -> String {
        let mut o = String::new();
        let tier = match self.tier {
            Tier::Full => "full: the kernel can enforce and record everything",
            Tier::Fallback => {
                "fallback: fixed rules only (Landlock and seccomp), reduced guarantees"
            }
            Tier::Unsupported => "unsupported: the sandbox will not start here",
        };
        let _ = writeln!(
            o,
            "Sandbox tier: {tier}\nProject: {}\n",
            escape_str(&self.project)
        );
        for c in &self.checks {
            let mark = match c.status {
                Status::Ok => "ok     ",
                Status::Fail => "FAIL   ",
                Status::Warn => "WARNING",
                Status::Unknown => "UNKNOWN",
                Status::Info => "info   ",
            };
            let _ = writeln!(o, "{mark} {:<20} {}", c.id, escape_str(&c.detail));
        }
        for c in &self.checks {
            if let Some(fix) = &c.fix {
                let _ = writeln!(o, "\nFix {}:", c.id);
                for line in fix.lines() {
                    let _ = writeln!(o, "  {}", escape_str(line));
                }
            }
        }
        let _ = writeln!(
            o,
            "\nThe daemon will need {} (measured in test VMs, not here).\nNo settings were changed.",
            self.daemon_capabilities_recorded.join(", ")
        );
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::userns::Outcome;

    fn good() -> Facts {
        Facts {
            osrelease: Some("6.12.3-200.fc45.x86_64".into()),
            arch: "x86_64",
            distro: Some("fedora".into()),
            btf: true,
            lsm: Some("lockdown,capability,yama,selinux,bpf,landlock".into()),
            config_bpf_lsm: Some(true),
            security_path: Some(true),
            cgroup2: true,
            controllers: Some("cpuset cpu io memory pids".into()),
            seccomp_actions: Some("kill_process kill_thread trap errno trace log allow".into()),
            max_user_namespaces: Some("1000".into()),
            openat2: Some(Ok(())),
            probe: ProbeResult::Done(Outcome {
                userns: Ok(()),
                overlay: Ok(()),
            }),
            project: "/home/alice/p".into(),
            project_fs: Some(fsmagic::BTRFS),
            exe: Some("/usr/bin/thrianta-sandbox".into()),
            exe_problems: Some(vec![]),
            crashes_stay_inside: Some(true),
            git: true,
            ..Facts::default()
        }
    }

    fn check<'a>(r: &'a Report, id: &str) -> &'a Check {
        r.checks.iter().find(|c| c.id == id).unwrap()
    }

    #[test]
    fn doc02_tiers() {
        let r = evaluate(&good());
        assert_eq!(r.tier, Tier::Full, "{r:?}");
        assert!(r.reasons.is_empty());

        let no_bpf = Facts {
            lsm: Some("capability,landlock".into()),
            ..good()
        };
        let r = evaluate(&no_bpf);
        assert_eq!(r.tier, Tier::Fallback);
        assert_eq!(r.reasons.len(), 1);

        for security_path in [None, Some(false)] {
            let r = evaluate(&Facts {
                security_path,
                ..good()
            });
            assert_eq!(
                r.tier,
                Tier::Fallback,
                "without path hooks nothing can be enforced"
            );
            assert!(r.reasons[0].starts_with("security_path"));
        }

        let neither = Facts {
            lsm: Some("capability".into()),
            ..good()
        };
        assert_eq!(evaluate(&neither).tier, Tier::Unsupported);
    }

    #[test]
    fn doc02_anything_unknown_is_not_ok() {
        assert_eq!(evaluate(&Facts::default()).tier, Tier::Unsupported);
        type Edit = fn(&mut Facts);
        let edits: [(&str, Edit); 10] = [
            ("kernel_version", |f| f.osrelease = None),
            ("kernel_version", |f| f.osrelease = Some("5.15.0".into())),
            ("kernel_version", |f| f.osrelease = Some("garbage".into())),
            ("architecture", |f| f.arch = "riscv64"),
            ("cgroup_v2", |f| f.cgroup2 = false),
            ("cgroup_v2", |f| f.controllers = Some("cpu memory".into())),
            ("seccomp", |f| f.seccomp_actions = None),
            ("openat2", |f| f.openat2 = Some(Err("ENOSYS".into()))),
            ("user_namespaces", |f| {
                f.probe = ProbeResult::Failed("x".into())
            }),
            ("overlay_in_userns", |f| {
                f.probe = ProbeResult::Done(Outcome {
                    userns: Ok(()),
                    overlay: Err("EPERM".into()),
                })
            }),
        ];
        for (id, edit) in edits {
            let mut f = good();
            edit(&mut f);
            let r = evaluate(&f);
            assert_eq!(r.tier, Tier::Unsupported, "{id}");
            assert_ne!(check(&r, id).status, Status::Ok);
            assert!(r.reasons.iter().any(|x| x.starts_with(id)));
        }
        for lsm in [None, Some("xbpf,landlock".to_owned())] {
            assert_ne!(evaluate(&Facts { lsm, ..good() }).tier, Tier::Full);
        }
    }

    #[test]
    fn doc03_lsm_fix_keeps_the_current_list() {
        let f = Facts {
            lsm: Some("lockdown,yama,landlock".into()),
            ..good()
        };
        let fix = check(&evaluate(&f), "bpf_lsm").fix.clone().unwrap();
        assert!(fix.contains("now:    lsm=lockdown,yama,landlock\n"));
        assert!(fix.contains("change: lsm=lockdown,yama,landlock,bpf\n"));
        assert!(fix.contains("grubby"));
        let option = "lsm=lockdown,yama,landlock,bpf";
        for (distro, loader, command) in [
            ("ubuntu debian", None, "update-grub"),
            ("rocky rhel centos fedora", None, "grubby"),
            (
                "opensuse-tumbleweed opensuse suse",
                Some("grub2-bls"),
                "sdbootutil",
            ),
            (
                "opensuse-tumbleweed opensuse suse",
                Some("systemd-boot"),
                "sdbootutil",
            ),
            (
                "opensuse-leap suse opensuse",
                Some("grub2-efi"),
                "--add-option",
            ),
            ("opensuse-leap suse opensuse", None, "--add-option"),
            ("arch", None, "grub-mkconfig"),
            ("arch", None, "mkinitcpio"),
            ("void", None, "your boot loader"),
        ] {
            let other = Facts {
                distro: Some(distro.into()),
                loader: loader.map(Into::into),
                ..f.clone()
            };
            let fix = check(&evaluate(&other), "bpf_lsm").fix.clone().unwrap();
            let (_, how) = fix.split_once("change:").unwrap();
            assert!(how.contains(command), "{distro}: {how}");
            // In the list above, and in what there is to do.
            assert_eq!(how.matches(option).count(), 2, "{distro}: {how}");
        }
        // No boot option helps a kernel built without it.
        let unbuilt = Facts {
            config_bpf_lsm: Some(false),
            ..f
        };
        assert!(
            !check(&evaluate(&unbuilt), "bpf_lsm")
                .fix
                .clone()
                .unwrap()
                .contains("lsm=lockdown")
        );
    }

    #[test]
    fn doc03_apparmor_fix_is_narrow() {
        let f = Facts {
            apparmor_userns: Some("1".into()),
            probe: ProbeResult::Done(Outcome {
                userns: Ok(()),
                overlay: Err("EACCES".into()),
            }),
            ..good()
        };
        let fix = check(&evaluate(&f), "overlay_in_userns")
            .fix
            .clone()
            .unwrap();
        assert!(fix.contains("profile thrianta-sandbox /usr/bin/thrianta-sandbox flags"));
        // A strange install path must not end up inside a profile.
        assert!(apparmor_fix(Some("/tmp/a {\n x")).contains("/path/to/"));
    }

    #[test]
    fn doc06_a_writable_program_is_a_warning() {
        assert_eq!(check(&evaluate(&good()), "program_file").status, Status::Ok);
        let r = evaluate(&Facts {
            exe_problems: Some(vec!["/home/a/p does not belong to root".into()]),
            ..good()
        });
        assert_eq!(
            (r.tier, check(&r, "program_file").status),
            (Tier::Full, Status::Warn)
        );
        assert!(
            r.human().contains("WARNING program_file") && r.human().contains("Fix program_file")
        );
        assert_eq!(
            check(&evaluate(&Facts::default()), "program_file").status,
            Status::Unknown
        );
    }

    #[test]
    fn doc01_git_is_missing() {
        let r = evaluate(&Facts {
            git: false,
            ..good()
        });
        assert_eq!(check(&r, "git").status, Status::Warn);
        assert_eq!(r.tier, Tier::Full, "only a warning");
        assert_eq!(check(&evaluate(&good()), "git").status, Status::Ok);
    }

    #[test]
    fn doc07_a_crash_handler_on_a_socket_needs_bpf() {
        let without = Facts {
            lsm: Some("lockdown,yama".into()),
            ..good()
        };
        for (facts, fact, want) in [
            (good(), Some(true), Status::Ok),
            (good(), Some(false), Status::Ok),
            (without, Some(false), Status::Warn),
            (good(), None, Status::Unknown),
        ] {
            let r = evaluate(&Facts {
                crashes_stay_inside: fact,
                ..facts
            });
            assert_eq!(check(&r, "crash_handler").status, want, "{fact:?}");
        }
    }

    #[test]
    fn sec14_report_escapes_the_project_path() {
        let r = evaluate(&Facts {
            project: "/p/\x1b[2J\u{202e}".into(),
            ..good()
        });
        assert!(r.human().chars().all(|c| c == '\n' || !c.is_control()));
        assert!(!r.human().contains('\u{202e}'));
        assert!(crate::doctor::to_json(&r).unwrap().is_ascii());
    }
}
