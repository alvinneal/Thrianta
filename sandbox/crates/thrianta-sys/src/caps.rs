//! Capability sets, used to measure what the daemon needs (DOC-04).

use rustix::{
    io,
    thread::{
        CapabilitySet, CapabilitySets, capabilities, capability_is_in_bounding_set,
        clear_ambient_capability_set, remove_capability_from_bounding_set, set_capabilities,
    },
};

/// Whether this process has no capability in any set, and so can never get one
/// back (INI-01).
pub fn none_left() -> io::Result<bool> {
    let c = capabilities(None)?;
    if !(c.effective | c.permitted | c.inheritable).is_empty() {
        return Ok(false);
    }
    for n in 0..64 {
        let one = CapabilitySet::from_bits_retain(1u64 << n);
        match capability_is_in_bounding_set(one) {
            Ok(false) => {}
            Ok(true) => return Ok(false),
            // The first number this kernel does not know. There is always a
            // first one it does know.
            Err(io::Errno::INVAL) if n > 0 => return Ok(true),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Gives up every capability in every set, for good (INI-01).
pub fn drop_all() -> io::Result<()> {
    for n in 0..64 {
        match remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(1u64 << n)) {
            Ok(()) => {}
            Err(io::Errno::INVAL) if n > 0 => break,
            Err(e) => return Err(e),
        }
    }
    clear_ambient_capability_set()?;
    Caps(0).restrict()
}

/// Names by capability number, from `linux/capability.h`.
const NAMES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// A set of capabilities, one bit per capability number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps(pub u64);

impl Caps {
    /// What this process may use right now.
    pub fn permitted() -> io::Result<Self> {
        Ok(Self(capabilities(None)?.permitted.bits()))
    }

    /// Permanently reduces this process to `self`. Can only remove.
    pub fn restrict(self) -> io::Result<()> {
        let set = CapabilitySet::from_bits_retain(self.0);
        set_capabilities(
            None,
            CapabilitySets {
                effective: set,
                permitted: set,
                inheritable: CapabilitySet::empty(),
            },
        )
    }

    #[must_use]
    pub const fn contains(self, n: u32) -> bool {
        match self.0.checked_shr(n) {
            Some(v) => v & 1 == 1,
            None => false,
        }
    }

    #[must_use]
    pub const fn without(self, n: u32) -> Self {
        match 1u64.checked_shl(n) {
            Some(bit) => Self(self.0 & !bit),
            None => self,
        }
    }

    #[must_use]
    pub fn numbers(self) -> Vec<u32> {
        (0..64).filter(|n| self.contains(*n)).collect()
    }

    #[must_use]
    pub fn names(self) -> Vec<String> {
        self.numbers().into_iter().map(name).collect()
    }
}

#[must_use]
pub fn name(n: u32) -> String {
    let known = usize::try_from(n).ok().and_then(|i| NAMES.get(i));
    known.map_or_else(|| format!("CAP_{n}"), |s| (*s).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_names_match_numbers() {
        for (n, want) in [
            (0, "CAP_CHOWN"),
            (12, "CAP_NET_ADMIN"),
            (21, "CAP_SYS_ADMIN"),
            (38, "CAP_PERFMON"),
            (39, "CAP_BPF"),
            (40, "CAP_CHECKPOINT_RESTORE"),
            (41, "CAP_41"),
        ] {
            assert_eq!(name(n), want);
        }
        assert_eq!(Caps(0b101).numbers(), [0, 2]);
        assert_eq!(Caps(0b101).without(2), Caps(1));
    }
}
