//! EVT-05: what the daemon records of a command line. The original never
//! leaves this module.

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};
use thrianta_common::{bytes::RawBytes, event::Flags, kernel::KernelEvent, redact::mask_argv};
use zeroize::Zeroizing;

const KEY: &str = "argv.key";

/// A plain hash would let anyone with the log test guesses for a short
/// password. With this key, only root can.
pub struct ArgvKey(Hmac<Sha256>);

pub struct Recorded {
    pub argv: Vec<RawBytes>,
    pub hash: Option<String>,
    pub flags: Flags,
}

impl ArgvKey {
    /// Reads the key from `dir`, a private directory of root, or creates it.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join(KEY);
        let mut key = Zeroizing::new([0u8; 32]);
        match File::open(&path) {
            Ok(mut f) => {
                let mut rest = [0u8; 1];
                f.read_exact(key.as_mut_slice())?;
                if f.read(&mut rest)? != 0 {
                    return Err(io::Error::other(format!("{KEY} is not a valid key")));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                getrandom::fill(key.as_mut_slice()).map_err(io::Error::other)?;
                // Complete before it has its name, so a crash leaves no half
                // of a key.
                let tmp = dir.join("new.tmp");
                let _ = fs::remove_file(&tmp);
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o400)
                    .open(&tmp)?;
                f.write_all(key.as_slice())?;
                f.sync_all()?;
                fs::rename(&tmp, &path)?;
                File::open(dir)?.sync_all()?;
            }
            Err(e) => return Err(e),
        }
        Self::new(key.as_slice())
    }

    fn new(key: &[u8]) -> io::Result<Self> {
        Hmac::new_from_slice(key)
            .map(Self)
            .map_err(io::Error::other)
    }

    fn hash(&self, data: &[u8]) -> String {
        let mut mac = self.0.clone();
        mac.update(data);
        let mut s = String::with_capacity(64);
        for b in mac.finalize().into_bytes() {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn record(&self, e: &KernelEvent) -> Recorded {
        if e.raw_argv.is_empty() {
            return Recorded {
                argv: Vec::new(),
                hash: None,
                flags: e.flags,
            };
        }
        let (argv, masked) = mask_argv(&e.argv);
        Recorded {
            argv,
            hash: Some(self.hash(&e.raw_argv)),
            flags: if masked {
                e.flags.with(Flags::MASKED_ARGV)
            } else {
                e.flags
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn evt05_hash_is_hmac_sha256() {
        // RFC 4231, test case 2.
        assert_eq!(
            ArgvKey::new(b"Jefe")
                .unwrap()
                .hash(b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn evt05_key_is_private_and_kept() {
        let dir = std::env::temp_dir().join(format!("thrianta-key-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let first = ArgvKey::open(&dir).unwrap().hash(b"x");
        assert_eq!(ArgvKey::open(&dir).unwrap().hash(b"x"), first);
        let path = dir.join(KEY);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o400);
        // Damaged: an error, not a new key that nobody notices.
        for bad in [&[1u8; 31][..], &[1; 33], &[]] {
            fs::remove_file(&path).unwrap();
            fs::write(&path, bad).unwrap();
            assert!(ArgvKey::open(&dir).is_err());
        }
        fs::remove_file(&path).unwrap();
        assert_ne!(ArgvKey::open(&dir).unwrap().hash(b"x"), first);
        fs::remove_dir_all(&dir).unwrap();
    }
}
