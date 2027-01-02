//! Decodes ring buffer records (`thrianta-bpf/bpf/events.h`).
//!
//! The kernel program is ours, but paths, arguments and names in the records
//! are chosen by the sandbox. Every length is checked; a record that does not
//! fit its format is an error, never a guess.

use crate::{
    bytes::RawBytes,
    event::{Decision, EventClass, Flags, Target},
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `THR_ABI`. Records of any other version are refused.
pub const ABI: u16 = 6;
const HEADER: usize = 56;
const PATH: usize = 512;
const PATH_ROOM: usize = 768;
const FILE: usize = 848;
const FILE2: usize = 1624;
const EXEC: usize = 4952;
const NET: usize = 192;
const MISC: usize = 136;
/// The operation whose second "path" is the attribute's name.
const SET_XATTR: u8 = 20;
const FORK: u8 = 21;
/// Spec §6. Do not lower it: the git commands of Claude Code have 83 to 94 arguments, with the name
/// of the command near the end, and one that is cut off counts as suspicious. With 64, each commit
/// asked about the history for no reason. More is no risk: the kernel sends 4096 bytes at most.
const MAX_ARGS: usize = 256;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("malformed kernel record")]
pub struct BadRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEvent {
    pub class: EventClass,
    pub flags: Flags,
    pub decision: Decision,
    /// The rule that decided. The same names as in the Cedar policies.
    pub rule: Option<&'static str>,
    pub ts_mono_ns: u64,
    /// Cgroup id of the sandbox, and of the process inside it.
    pub sandbox_cgroup: u64,
    pub cgroup: u64,
    pub start_time: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub target: Target,
    /// Only for a completed exec. **May contain secrets** (EVT-05).
    pub argv: Vec<RawBytes>,
    /// The same as the kernel recorded it, before arguments were left out.
    pub raw_argv: Vec<u8>,
}

/// A new process. Tells the daemon which program it runs; not logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fork {
    pub sandbox_cgroup: u64,
    /// Process id and start time.
    pub parent: (u32, u64),
    pub child: (u32, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Event(Box<KernelEvent>),
    Fork(Fork),
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&self, at: usize, len: usize) -> Result<&'a [u8], BadRecord> {
        self.0
            .get(at..at.checked_add(len).ok_or(BadRecord)?)
            .ok_or(BadRecord)
    }
    fn array<const N: usize>(&self, at: usize) -> Result<[u8; N], BadRecord> {
        self.bytes(at, N)?.try_into().map_err(|_| BadRecord)
    }
    fn u8(&self, at: usize) -> Result<u8, BadRecord> {
        self.array::<1>(at).map(|[b]| b)
    }
    fn u16(&self, at: usize) -> Result<u16, BadRecord> {
        self.array(at).map(u16::from_ne_bytes)
    }
    fn u32(&self, at: usize) -> Result<u32, BadRecord> {
        self.array(at).map(u32::from_ne_bytes)
    }
    fn u64(&self, at: usize) -> Result<u64, BadRecord> {
        self.array(at).map(u64::from_ne_bytes)
    }
    /// `struct thr_path`: `None` when the kernel could not build it.
    fn path(&self, at: usize) -> Result<Option<RawBytes>, BadRecord> {
        let (off, len) = (
            usize::from(self.u16(at)?),
            usize::from(self.u16(at.saturating_add(2))?),
        );
        if len == 0 {
            return Ok(None);
        }
        if off.checked_add(len).is_none_or(|end| end > PATH) {
            return Err(BadRecord);
        }
        let buf = self.bytes(at.saturating_add(4), PATH_ROOM)?;
        Ok(Some(
            buf.get(off..off.saturating_add(len))
                .ok_or(BadRecord)?
                .into(),
        ))
    }
    /// A C string in a fixed field.
    fn text(&self, at: usize, room: usize) -> Result<&'a [u8], BadRecord> {
        let raw = self.bytes(at, room)?;
        Ok(raw.split(|b| *b == 0).next().unwrap_or_default())
    }
}

pub fn decode(raw: &[u8]) -> Result<Record, BadRecord> {
    let r = Reader(raw);
    if r.u16(0)? != ABI {
        return Err(BadRecord);
    }
    let kind = r.u8(2)?;
    let size = match kind {
        1 => FILE,
        2 => FILE2,
        3 => EXEC,
        4 => NET,
        5 => MISC,
        _ => return Err(BadRecord),
    };
    if raw.len() != size {
        return Err(BadRecord);
    }
    if r.u8(3)? == FORK {
        if kind != 5 {
            return Err(BadRecord);
        }
        return Ok(Record::Fork(Fork {
            sandbox_cgroup: r.u64(16)?,
            parent: (r.u32(44)?, r.u64(32)?),
            child: (
                r.u64(HEADER)?.try_into().map_err(|_| BadRecord)?,
                r.u64(64)?,
            ),
        }));
    }
    let class = class(r.u8(3)?)?;
    let above = r.u32(4)?;
    let mut flags = Flags::from_bits(above & 0xffff).ok_or(BadRecord)?;
    let decision = match above >> 16 & 0xff {
        0 => Decision::Observed,
        1 => Decision::Allow,
        2 => Decision::Ask,
        3 => Decision::Deny,
        _ => return Err(BadRecord),
    };
    let rule = rule(above >> 24)?;
    let (mut argv, mut raw_argv) = (Vec::new(), Vec::new());
    let target = match kind {
        1..=3 => {
            let mut other_path = if kind == 2 { r.path(FILE)? } else { None };
            let xattr = if r.u8(3)? == SET_XATTR {
                other_path.take()
            } else {
                None
            };
            if kind == 3 {
                let len = usize::try_from(r.u32(FILE)?).map_err(|_| BadRecord)?;
                if len >= 4096 {
                    return Err(BadRecord);
                }
                let cut;
                raw_argv = r.bytes(FILE.saturating_add(4), len)?.to_vec();
                (argv, cut) = split_argv(&raw_argv);
                if cut {
                    flags = flags.with(Flags::TRUNCATED_ARGV);
                }
            }
            Target::File {
                path: r.path(72)?,
                other_path,
                xattr,
                dev: user_dev(r.u32(64)?),
                ino: r.u64(HEADER)?,
                mode: r.u32(68)?,
            }
        }
        4 => net(&r)?,
        _ => Target::Other { detail: misc(&r)? },
    };
    Ok(Record::Event(Box::new(KernelEvent {
        class,
        flags,
        decision,
        rule,
        ts_mono_ns: r.u64(8)?,
        sandbox_cgroup: r.u64(16)?,
        cgroup: r.u64(24)?,
        start_time: r.u64(32)?,
        pid: r.u32(40)?,
        tgid: r.u32(44)?,
        ppid: r.u32(48)?,
        uid: r.u32(52)?,
        target,
        argv,
        raw_argv,
    })))
}

fn class(op: u8) -> Result<EventClass, BadRecord> {
    use EventClass as C;
    Ok(match op {
        1 => C::FileOpenRead,
        2 => C::FileOpenWrite,
        3 => C::FileCreate,
        4 => C::FileMkdir,
        5 => C::FileLink,
        6 => C::FileSymlink,
        7 => C::FileUnlink,
        8 => C::FileRmdir,
        9 => C::FileRename,
        10 | SET_XATTR => C::FileSetattr,
        11 => C::ProcExec,
        12 => C::ProcExit,
        13 => C::ProcPtrace,
        14 => C::MemWx,
        15 => C::NetConnect,
        16 => C::SysMount,
        17 | 18 => C::SysBpf,
        19 => C::SysModule,
        22 => C::MemMapExec,
        _ => return Err(BadRecord),
    })
}

/// `enum thr_why`.
fn rule(why: u32) -> Result<Option<&'static str>, BadRecord> {
    const NAMES: [&str; 28] = [
        "fs.deny",
        "fs.read_only",
        "setuid",
        "above a rule",
        "fs.ask",
        "above fs.ask",
        "fs.write",
        "temporary",
        "fs.read",
        "shown",
        "nothing allows it",
        "unknown path",
        "file system of the host",
        "no rules yet",
        "overlay on top of another",
        "exec.mode",
        "exec.allow",
        "exec.allow_workspace",
        "own loopback",
        "own sockets",
        "socket from outside of the sandbox",
        "options.nested_userns",
        "mounts",
        "process outside of the sandbox",
        "kernel interface",
        "exec.jit",
        "fs.ask (added)",
        "approved",
    ];
    let index = usize::try_from(why).map_err(|_| BadRecord)?.checked_sub(1);
    match index {
        None => Ok(None),
        Some(i) => NAMES.get(i).copied().map(Some).ok_or(BadRecord),
    }
}

/// The arguments, and whether some were left out.
fn split_argv(raw: &[u8]) -> (Vec<RawBytes>, bool) {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    if raw.is_empty() {
        return (Vec::new(), false);
    }
    let mut parts = raw.split(|b| *b == 0);
    let argv = parts.by_ref().take(MAX_ARGS).map(RawBytes::from).collect();
    (argv, parts.next().is_some())
}

/// The kernel's 12:20 device number in the form `stat` reports.
fn user_dev(dev: u32) -> u64 {
    let (major, minor) = (u64::from(dev >> 20), u64::from(dev & 0xf_ffff));
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

fn net(r: &Reader<'_>) -> Result<Target, BadRecord> {
    let (family, port) = (r.u16(HEADER)?, r.u16(58)?);
    let ip = match family {
        1 => {
            let len = usize::from(r.u16(62)?);
            if len > 108 {
                return Err(BadRecord);
            }
            let name = r.bytes(80, len)?;
            let detail = match name.split_first() {
                None => b"unix:(unnamed)".to_vec(),
                // Abstract names start with NUL and may contain more.
                Some((0, rest)) => [b"unix:@", rest].concat(),
                Some(_) => [b"unix:", name.split(|b| *b == 0).next().unwrap_or_default()].concat(),
            };
            return Ok(Target::Other {
                detail: RawBytes(detail),
            });
        }
        2 => IpAddr::V4(Ipv4Addr::from(r.array::<4>(64)?)),
        10 => IpAddr::V6(Ipv6Addr::from(r.array::<16>(64)?)),
        _ => {
            return Ok(Target::Other {
                detail: RawBytes(format!("address family {family}").into_bytes()),
            });
        }
    };
    Ok(Target::Net {
        host: None,
        port,
        ip: Some(ip),
        ended: None,
    })
}

fn misc(r: &Reader<'_>) -> Result<RawBytes, BadRecord> {
    let a = r.u64(HEADER)?;
    let detail = match r.u8(3)? {
        12 => {
            // As in wait(2): exit code in bits 8 to 15, signal in 0 to 6.
            if a & 0x7f == 0 {
                format!("exit {}", (a >> 8) & 0xff)
            } else {
                format!("signal {}", a & 0x7f)
            }
        }
        13 => format!("pid {a}"),
        14 => format!("prot {a:#x}"),
        16 => "an overlay on top of another".to_owned(),
        17 => format!("bpf command {a}"),
        18 => "perf_event_open".to_owned(),
        19 => return Ok([b"module ", r.text(72, 64)?].concat().as_slice().into()),
        _ => return Err(BadRecord),
    };
    Ok(RawBytes(detail.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(raw: &[u8]) -> KernelEvent {
        match decode(raw).unwrap() {
            Record::Event(e) => *e,
            Record::Fork(f) => panic!("{f:?}"),
        }
    }

    #[test]
    fn bpf15_forks() {
        let mut r = record(5, 21, MISC);
        r[44..48].copy_from_slice(&6u32.to_ne_bytes());
        r[32..40].copy_from_slice(&60u64.to_ne_bytes());
        r[56..64].copy_from_slice(&8u64.to_ne_bytes());
        r[64..72].copy_from_slice(&80u64.to_ne_bytes());
        let Record::Fork(f) = decode(&r).unwrap() else {
            panic!()
        };
        assert_eq!((f.parent, f.child), ((6, 60), (8, 80)));
        r[60] = 1; // no process id is this large
        assert!(decode(&r).is_err());
        assert!(decode(&record(1, 21, FILE)).is_err());
    }

    fn record(kind: u8, op: u8, size: usize) -> Vec<u8> {
        let mut r = vec![0u8; size];
        r[..2].copy_from_slice(&ABI.to_ne_bytes());
        r[2] = kind;
        r[3] = op;
        r[40..44].copy_from_slice(&7u32.to_ne_bytes());
        r
    }

    fn put_path(r: &mut [u8], at: usize, off: u16, path: &[u8]) {
        r[at..at + 2].copy_from_slice(&off.to_ne_bytes());
        r[at + 2..at + 4].copy_from_slice(&u16::try_from(path.len()).unwrap().to_ne_bytes());
        let start = at + 4 + usize::from(off);
        r[start..start + path.len()].copy_from_slice(path);
    }

    #[test]
    fn evt01_file_records() {
        let mut r = record(2, 9, FILE2);
        put_path(&mut r, 72, 500, b"/a/old\xff");
        put_path(&mut r, FILE, 0, b"/a/new");
        let e = event(&r);
        assert_eq!((e.class, e.pid), (EventClass::FileRename, 7));
        let Target::File {
            path, other_path, ..
        } = e.target
        else {
            panic!()
        };
        assert_eq!(
            (path.unwrap().0, other_path.unwrap().0),
            (b"/a/old\xff".to_vec(), b"/a/new".to_vec())
        );
    }

    #[test]
    fn bpf08a_attribute_names() {
        let mut r = record(2, 20, FILE2);
        put_path(&mut r, FILE, 0, b"user.x");
        let e = event(&r);
        assert_eq!(e.class, EventClass::FileSetattr);
        assert!(matches!(
            e.target,
            Target::File { path: None, other_path: None, xattr: Some(x), .. } if x.0 == b"user.x"
        ));
    }

    #[test]
    fn bpf17_missing_path_is_unknown() {
        let e = event(&record(1, 1, FILE));
        assert!(matches!(e.target, Target::File { path: None, .. }));
    }

    #[test]
    fn evt01_argv_is_split_and_capped() {
        let mut r = record(3, 11, EXEC);
        let args = b"git\0status\0\0";
        r[FILE..FILE + 4].copy_from_slice(&u32::try_from(args.len()).unwrap().to_ne_bytes());
        r[FILE + 4..FILE + 4 + args.len()].copy_from_slice(args);
        let e = event(&r);
        assert_eq!(
            e.argv.iter().map(|a| a.0.as_slice()).collect::<Vec<_>>(),
            [&b"git"[..], b"status", b""]
        );
        assert!(!e.flags.contains(Flags::TRUNCATED_ARGV));

        // As Claude Code calls git: the command is number 91, and it has to be seen.
        let long = [&b"git\0"[..], &b"-c\0a=b\0".repeat(45), b"reset\0--hard\0"].concat();
        r[FILE..FILE + 4].copy_from_slice(&u32::try_from(long.len()).unwrap().to_ne_bytes());
        r[FILE + 4..FILE + 4 + long.len()].copy_from_slice(&long);
        let e = event(&r);
        assert!(e.argv[91].0 == b"reset" && e.argv[92].0 == b"--hard");
        assert!(!e.flags.contains(Flags::TRUNCATED_ARGV));

        let many = b"x\0".repeat(257);
        r[FILE..FILE + 4].copy_from_slice(&514u32.to_ne_bytes());
        r[FILE + 4..FILE + 518].copy_from_slice(&many);
        let e = event(&r);
        assert!(e.argv.len() == 256 && e.flags.contains(Flags::TRUNCATED_ARGV));
    }

    #[test]
    fn net_targets() {
        let mut r = record(4, 15, NET);
        r[56..58].copy_from_slice(&2u16.to_ne_bytes());
        r[58..60].copy_from_slice(&443u16.to_ne_bytes());
        r[64..68].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(
            event(&r).target,
            Target::Net {
                host: None,
                port: 443,
                ip: Some("1.1.1.1".parse().unwrap()),
                ended: None,
            }
        );
        r[56..58].copy_from_slice(&1u16.to_ne_bytes());
        r[62..64].copy_from_slice(&3u16.to_ne_bytes());
        r[80..83].copy_from_slice(b"\0ab");
        assert_eq!(
            event(&r).target,
            Target::Other {
                detail: RawBytes(b"unix:@ab".to_vec())
            }
        );
    }

    #[test]
    fn bpf05_decisions() {
        let decided = |above: u32| {
            let mut r = record(1, 2, FILE);
            r[4..8].copy_from_slice(&above.to_ne_bytes());
            decode(&r).map(|_| {
                let e = event(&r);
                (e.decision, e.rule, e.flags)
            })
        };
        let none = Flags::default();
        assert_eq!(decided(0).unwrap(), (Decision::Observed, None, none));
        let deny = 3 << 16 | 1 << 24 | 1;
        assert_eq!(
            decided(deny).unwrap(),
            (Decision::Deny, Some("fs.deny"), Flags::TRUNCATED_PATH)
        );
        assert_eq!(
            decided(2 << 16 | 5 << 24).unwrap(),
            (Decision::Ask, Some("fs.ask"), none)
        );
        assert_eq!(
            decided(2 << 16 | 27 << 24).unwrap(),
            (Decision::Ask, Some("fs.ask (added)"), none)
        );
        assert_eq!(
            decided(1 << 16 | 28 << 24).unwrap(),
            (Decision::Allow, Some("approved"), none)
        );
        for bad in [4 << 16, 29 << 24, 0xff << 24, 1 << 15] {
            assert!(decided(bad).is_err(), "{bad:#x}");
        }
    }

    #[test]
    fn malformed_records_are_refused() {
        assert!(decode(&[]).is_err());
        assert!(decode(&record(1, 1, FILE - 1)).is_err());
        assert!(decode(&record(9, 1, FILE)).is_err());
        assert!(decode(&record(1, 99, FILE)).is_err());
        let mut abi = record(1, 1, FILE);
        abi[0] = 9;
        assert!(decode(&abi).is_err());
        let mut long = record(1, 1, FILE);
        long[72..76].copy_from_slice(&[0xff; 4]);
        assert!(decode(&long).is_err());
        let mut argv = record(3, 11, EXEC);
        argv[FILE..FILE + 4].copy_from_slice(&[0xff; 4]);
        assert!(decode(&argv).is_err());
    }

    #[test]
    fn device_numbers_match_stat() {
        assert_eq!(user_dev(8 << 20 | 1), 0x801);
        assert_eq!(user_dev(0x12345), 0x1230_0045);
    }
}
