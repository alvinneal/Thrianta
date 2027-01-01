//! INI-03: the system call filter, as a classic BPF program.
//!
//! Arguments are compared by their lower 32 bits only. Every argument used
//! here is 32 bits wide for the kernel, or has its flags there, so whatever a
//! program puts in the upper half changes nothing.

use libc::{
    BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W, EAFNOSUPPORT,
    ENOSYS, EOPNOTSUPP, EPERM, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    SECCOMP_RET_USER_NOTIF, c_int, c_long, sock_filter,
};

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

/// x86_64 only: marks the x32 variant of a call.
const X32: u32 = 0x4000_0000;
/// LCH-17. The libc crate gives it another type for every C library.
const RLIMIT_CORE: u32 = 4;
/// Not in the libc crate yet. The same number on every architecture.
const SYS_OPEN_TREE_ATTR: c_long = 467;
/// The libc crate lacks it for musl on aarch64.
const SYS_KEXEC_FILE_LOAD: c_long = if cfg!(target_arch = "x86_64") {
    320
} else {
    294
};

// Offsets in `struct seccomp_data`.
const NR: u32 = 0;
const ARCH_FIELD: u32 = 4;
const ARGS: u32 = 16;

enum Rule {
    Deny(c_int),
    /// `unshare` and `clone`: refused if they create a user namespace.
    NewUser,
    /// Refused if the argument has one of these values.
    DenyValues(u32, &'static [u32]),
    /// Refused with this error unless the argument has one of these values.
    OnlyValues(u32, &'static [u32], c_int),
    /// `socket` and `socketpair`: only the families programs need.
    Socket,
    /// Does nothing for the core size, and says it did. Most who ask want no
    /// dumps, and the launcher saw to that. With its limit replaced by 0, a
    /// crash would start the host's crash handler after all.
    KeepCoreLimit,
    /// The same for `prlimit64`, which can also only ask.
    KeepCoreLimitUnlessAsked,
}
use Rule::{
    Deny, DenyValues, KeepCoreLimit, KeepCoreLimitUnlessAsked, NewUser, OnlyValues, Socket,
};

const ALWAYS: &[(c_long, Rule)] = &[
    // The kernel itself.
    (libc::SYS_kexec_load, Deny(EPERM)),
    (SYS_KEXEC_FILE_LOAD, Deny(EPERM)),
    (libc::SYS_init_module, Deny(EPERM)),
    (libc::SYS_finit_module, Deny(EPERM)),
    (libc::SYS_delete_module, Deny(EPERM)),
    (libc::SYS_bpf, Deny(EPERM)),
    (libc::SYS_perf_event_open, Deny(EPERM)),
    (libc::SYS_userfaultfd, Deny(EPERM)),
    (libc::SYS_lookup_dcookie, Deny(EPERM)),
    (libc::SYS_syslog, Deny(EPERM)),
    // Keys are not part of any namespace.
    (libc::SYS_keyctl, Deny(EPERM)),
    (libc::SYS_add_key, Deny(EPERM)),
    (libc::SYS_request_key, Deny(EPERM)),
    // Files by number instead of by path.
    (libc::SYS_open_by_handle_at, Deny(EPERM)),
    (libc::SYS_name_to_handle_at, Deny(EPERM)),
    // The machine.
    (libc::SYS_swapon, Deny(EPERM)),
    (libc::SYS_swapoff, Deny(EPERM)),
    (libc::SYS_reboot, Deny(EPERM)),
    (libc::SYS_settimeofday, Deny(EPERM)),
    (libc::SYS_clock_settime, Deny(EPERM)),
    (libc::SYS_adjtimex, Deny(EPERM)),
    (libc::SYS_clock_adjtime, Deny(EPERM)),
    (libc::SYS_acct, Deny(EPERM)),
    (libc::SYS_quotactl, Deny(EPERM)),
    (libc::SYS_quotactl_fd, Deny(EPERM)),
    // Rarely used, or useful mostly to attackers.
    (libc::SYS_kcmp, Deny(EPERM)),
    (libc::SYS_memfd_secret, Deny(EPERM)),
    (libc::SYS_setns, Deny(EPERM)),
    #[cfg(target_arch = "x86_64")]
    (libc::SYS_uselib, Deny(EPERM)),
    (
        libc::SYS_personality,
        OnlyValues(0, &[0, 0xffff_ffff], EPERM),
    ),
    // LCH-18: takes space on the disk at once and writes nothing, so all of it would be
    // gone before anybody has measured. Not every file system can do it, so programs know what to do without.
    // To give space back is allowed: PUNCH_HOLE | KEEP_SIZE, and COLLAPSE_RANGE.
    (libc::SYS_fallocate, OnlyValues(1, &[3, 8], EOPNOTSUPP)),
    // With privileges in a namespace of its own, a process can say that it runs
    // another program. What it may do depends on that (BPF-24).
    (
        libc::SYS_prctl,
        DenyValues(0, &[libc::PR_SET_MM.cast_unsigned()]),
    ),
    // The filter cannot look inside these. ENOSYS makes programs fall back.
    (libc::SYS_clone3, Deny(ENOSYS)),
    (libc::SYS_io_uring_setup, Deny(ENOSYS)),
    (libc::SYS_io_uring_enter, Deny(ENOSYS)),
    (libc::SYS_io_uring_register, Deny(ENOSYS)),
    // Both can type into a terminal: TIOCSTI and TIOCLINUX. The others are `fallocate` again:
    // FS_IOC_RESVSP, FS_IOC_RESVSP64 and FS_IOC_ZERO_RANGE.
    (
        libc::SYS_ioctl,
        DenyValues(1, &[0x5412, 0x541c, 0x4030_5828, 0x4030_582a, 0x4030_5839]),
    ),
    // Some families, such as AF_VSOCK, ignore the network namespace.
    (libc::SYS_socket, Socket),
    (libc::SYS_socketpair, Socket),
    (libc::SYS_setrlimit, KeepCoreLimit),
    (libc::SYS_prlimit64, KeepCoreLimitUnlessAsked),
];

/// Allowed when the grant sets `nested_userns`.
const NESTING: &[(c_long, Rule)] = &[
    (libc::SYS_mount, Deny(EPERM)),
    (libc::SYS_umount2, Deny(EPERM)),
    (libc::SYS_pivot_root, Deny(EPERM)),
    (libc::SYS_fsopen, Deny(EPERM)),
    (libc::SYS_fsconfig, Deny(EPERM)),
    (libc::SYS_fsmount, Deny(EPERM)),
    (libc::SYS_fspick, Deny(EPERM)),
    (libc::SYS_move_mount, Deny(EPERM)),
    (libc::SYS_open_tree, Deny(EPERM)),
    (SYS_OPEN_TREE_ATTR, Deny(EPERM)),
    (libc::SYS_mount_setattr, Deny(EPERM)),
    (libc::SYS_unshare, NewUser),
    (libc::SYS_clone, NewUser),
];

fn op(code: u32, jt: u8, jf: u8, k: u32) -> Option<sock_filter> {
    let code = u16::try_from(code).ok()?;
    Some(sock_filter { code, jt, jf, k })
}
fn load(offset: u32) -> Option<sock_filter> {
    op(BPF_LD | BPF_W | BPF_ABS, 0, 0, offset)
}
/// Goes on with the next instruction if the test holds, else skips `skip`.
fn if_(test: u32, k: u32, skip: u8) -> Option<sock_filter> {
    op(BPF_JMP | test | BPF_K, 0, skip, k)
}
fn ret(action: u32) -> Option<sock_filter> {
    op(BPF_RET | BPF_K, 0, 0, action)
}
fn errno(e: c_int) -> Option<sock_filter> {
    ret(SECCOMP_RET_ERRNO | u32::try_from(e).ok()?)
}
/// The lower half of an argument.
fn arg(n: u32) -> Option<sock_filter> {
    const LOW: u32 = if cfg!(target_endian = "little") { 0 } else { 4 };
    load(n.checked_mul(8)?.checked_add(ARGS)?.checked_add(LOW)?)
}

/// The upper half of an argument.
fn high(n: u32) -> Option<sock_filter> {
    let mut i = arg(n)?;
    i.k ^= 4;
    Some(i)
}

fn body(rule: &Rule, new_user: sock_filter) -> Option<Vec<sock_filter>> {
    let allow = ret(SECCOMP_RET_ALLOW)?;
    let mut out = Vec::new();
    match rule {
        Deny(e) => out.push(errno(*e)?),
        NewUser => {
            let bit = libc::CLONE_NEWUSER.cast_unsigned();
            out.extend([arg(0)?, if_(BPF_JSET, bit, 1)?, new_user, allow]);
        }
        KeepCoreLimit => out.extend([arg(0)?, if_(BPF_JEQ, RLIMIT_CORE, 1)?, errno(0)?, allow]),
        KeepCoreLimitUnlessAsked => out.extend([
            arg(1)?,
            if_(BPF_JEQ, RLIMIT_CORE, 5)?,
            // A null pointer in both halves: nothing to set.
            arg(2)?,
            if_(BPF_JEQ, 0, 2)?,
            high(2)?,
            op(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0)?,
            errno(0)?,
            allow,
        ]),
        DenyValues(n, values) => {
            out.push(arg(*n)?);
            for v in *values {
                out.extend([if_(BPF_JEQ, *v, 1)?, errno(EPERM)?]);
            }
            out.push(allow);
        }
        OnlyValues(n, values, e) => {
            out.push(arg(*n)?);
            for v in *values {
                out.extend([if_(BPF_JEQ, *v, 1)?, allow]);
            }
            out.push(errno(*e)?);
        }
        Socket => {
            out.push(arg(0)?);
            for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
                out.extend([if_(BPF_JEQ, family.cast_unsigned(), 1)?, allow]);
            }
            // The C library lists interfaces with NETLINK_ROUTE.
            let (netlink, route) = (libc::AF_NETLINK, libc::NETLINK_ROUTE);
            out.extend([
                if_(BPF_JEQ, netlink.cast_unsigned(), 3)?,
                arg(2)?,
                if_(BPF_JEQ, route.cast_unsigned(), 1)?,
                allow,
                errno(EAFNOSUPPORT)?,
            ]);
        }
    }
    Some(out)
}

/// With `notify`, a refused user namespace is not answered by the kernel but by
/// the stub outside, which tells the user (INI-05).
///
/// `None` only if a rule is too long for a jump, which the tests exclude.
pub fn program(nested_userns: bool, notify: bool) -> Option<Vec<sock_filter>> {
    let new_user = if notify {
        ret(SECCOMP_RET_USER_NOTIF)?
    } else {
        errno(EPERM)?
    };
    let kill = ret(SECCOMP_RET_KILL_PROCESS)?;
    let mut out = vec![load(ARCH_FIELD)?];
    // Skips the next instruction if the architecture is ours.
    out.extend([op(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, ARCH)?, kill, load(NR)?]);
    if cfg!(target_arch = "x86_64") {
        // -1 is no x32 call but what a tracer sets to skip a call.
        out.extend([
            if_(BPF_JGE, X32, 2)?,
            op(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, u32::MAX)?,
            kill,
        ]);
    }
    let nesting = if nested_userns { &[][..] } else { NESTING };
    for (nr, rule) in ALWAYS.iter().chain(nesting) {
        let body = body(rule, new_user)?;
        let skip = u8::try_from(body.len()).ok()?;
        out.push(if_(BPF_JEQ, u32::try_from(*nr).ok()?, skip)?);
        out.extend(body);
    }
    out.push(ret(SECCOMP_RET_ALLOW)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
    use super::*;

    /// What the kernel would do, for the instructions used here.
    fn run(p: &[sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let (mut pc, mut a) = (0, 0u32);
        loop {
            let i = &p[pc];
            pc += 1;
            let code = u32::from(i.code);
            let jump = |yes: bool| usize::from(if yes { i.jt } else { i.jf });
            match code {
                c if c == BPF_LD | BPF_W | BPF_ABS => {
                    a = match i.k {
                        NR => nr,
                        ARCH_FIELD => arch,
                        o => (args[(o - ARGS) as usize / 8] >> ((o % 8) * 8)) as u32,
                    }
                }
                c if c == BPF_JMP | BPF_JEQ | BPF_K => pc += jump(a == i.k),
                c if c == BPF_JMP | BPF_JGE | BPF_K => pc += jump(a >= i.k),
                c if c == BPF_JMP | BPF_JSET | BPF_K => pc += jump(a & i.k != 0),
                c if c == BPF_RET | BPF_K => return i.k,
                _ => panic!("{code}"),
            }
        }
    }
    fn call(nested: bool, nr: c_long, args: &[u64]) -> u32 {
        let mut all = [0; 6];
        all[..args.len()].copy_from_slice(args);
        run(&program(nested, false).unwrap(), ARCH, nr as u32, all)
    }
    const fn no(e: c_int) -> u32 {
        SECCOMP_RET_ERRNO | e as u32
    }
    const YES: u32 = SECCOMP_RET_ALLOW;
    /// Rubbish in the half the kernel ignores.
    const HIGH: u64 = 0xdead_beef << 32;

    #[test]
    fn ini03_every_listed_call_is_refused() {
        for (nr, rule) in ALWAYS.iter().chain(NESTING) {
            if let Deny(e) = rule {
                assert_eq!(call(false, *nr, &[]), no(*e), "{nr}");
            }
        }
        for (nr, rule) in NESTING {
            if let Deny(_) = rule {
                assert_eq!(call(true, *nr, &[]), YES, "{nr}");
            }
        }
        // Everything else passes: the calls of ordinary programs.
        for nr in [
            libc::SYS_read,
            libc::SYS_execve,
            libc::SYS_openat,
            libc::SYS_connect,
            libc::SYS_seccomp,
            9999,
        ] {
            assert_eq!(call(false, nr, &[]), YES, "{nr}");
        }
        assert!(program(false, true).unwrap().len() < 4096); // the kernel's limit
    }

    #[test]
    fn ini03_arguments() {
        let newuser = libc::CLONE_NEWUSER as u64;
        for nr in [libc::SYS_unshare, libc::SYS_clone] {
            for flags in [newuser, newuser | 0x2_0011, HIGH | newuser] {
                assert_eq!(call(false, nr, &[flags]), no(EPERM));
                assert_eq!(call(true, nr, &[flags]), YES);
            }
            assert_eq!(call(false, nr, &[0x3d_0f00]), YES); // a thread
        }
        for cmd in [0x5412, 0x541c, HIGH | 0x5412] {
            assert_eq!(call(false, libc::SYS_ioctl, &[0, cmd]), no(EPERM));
        }
        assert_eq!(call(false, libc::SYS_ioctl, &[0x5412, 0x5413]), YES);
        for preallocate in [0x4030_5828, 0x4030_582a, 0x4030_5839] {
            assert_eq!(call(true, libc::SYS_ioctl, &[3, preallocate]), no(EPERM));
        }
        for (mode, want) in [
            (0, no(EOPNOTSUPP)),
            (1, no(EOPNOTSUPP)),
            (0x10, no(EOPNOTSUPP)),
            (0x20, no(EOPNOTSUPP)),
            (3, YES),
            (HIGH | 3, YES),
            (8, YES),
        ] {
            assert_eq!(call(true, libc::SYS_fallocate, &[3, mode]), want, "{mode}");
        }
        assert_eq!(call(true, libc::SYS_prctl, &[HIGH | 35, 13]), no(EPERM));
        for other in [15, 38, 34, 36] {
            assert_eq!(call(true, libc::SYS_prctl, &[other]), YES);
        }
        for (persona, want) in [
            (0, YES),
            (0xffff_ffff, YES),
            (8, no(EPERM)),
            (0x40_0000, no(EPERM)),
        ] {
            assert_eq!(call(false, libc::SYS_personality, &[persona]), want);
        }
    }

    #[test]
    fn ini05_only_user_namespaces_are_reported() {
        let p = program(false, true).unwrap();
        let newuser = libc::CLONE_NEWUSER as u64;
        for nr in 0..500 {
            let new_user = [libc::SYS_unshare, libc::SYS_clone].contains(&nr);
            let got = run(&p, ARCH, nr as u32, [newuser, 0, 0, 0, 0, 0]);
            assert_eq!(got == SECCOMP_RET_USER_NOTIF, new_user, "{nr}");
        }
    }

    #[test]
    fn ini03_the_core_limit_stays() {
        let (set, prlimit) = (libc::SYS_setrlimit, libc::SYS_prlimit64);
        const FAKED: u32 = SECCOMP_RET_ERRNO;
        for core in [4, HIGH | 4] {
            assert_eq!(call(false, set, &[core, 0x7000]), FAKED);
            // Every pointer but null, also one with an empty lower half.
            for new in [0x7000, HIGH, HIGH | 0x7000] {
                assert_eq!(call(true, prlimit, &[0, core, new, 0]), FAKED);
            }
            assert_eq!(call(false, prlimit, &[0, core, 0, 0x7000]), YES);
        }
        for other in (0..16).filter(|n| *n != 4) {
            assert_eq!(call(false, set, &[other, 0x7000]), YES);
            assert_eq!(call(false, prlimit, &[4, other, 0x7000, 0]), YES);
        }
    }

    #[test]
    fn ini03_e35_only_needed_socket_families() {
        for nr in [libc::SYS_socket, libc::SYS_socketpair] {
            for family in 0..200 {
                let ok = [1, 2, 10, 16].contains(&family);
                let want = if ok { YES } else { no(EAFNOSUPPORT) };
                assert_eq!(call(false, nr, &[family, 1, 0]), want, "{family}");
                assert_eq!(call(true, nr, &[HIGH | family, 1, 0]), want, "{family}");
            }
            // NETLINK_AUDIT, NETLINK_KOBJECT_UEVENT
            for protocol in [9, 15] {
                assert_eq!(call(false, nr, &[16, 3, protocol]), no(EAFNOSUPPORT));
            }
        }
    }

    #[test]
    fn ini03_e24_other_architectures_are_killed() {
        let p = program(true, false).unwrap();
        // i386, big-endian, none.
        for arch in [0x4000_0003, ARCH ^ 0x4000_0000, 0] {
            assert_eq!(run(&p, arch, 1, [0; 6]), SECCOMP_RET_KILL_PROCESS);
        }
        if cfg!(target_arch = "x86_64") {
            for nr in [X32, X32 | 41, X32 | 520, 0x8000_0001, u32::MAX - 1] {
                assert_eq!(run(&p, ARCH, nr, [0; 6]), SECCOMP_RET_KILL_PROCESS);
            }
            assert_eq!(run(&p, ARCH, u32::MAX, [0; 6]), YES);
        }
    }
}
