//! The daemon's secrets: 32 random bytes each, made once, for root only.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

/// Reads a key.
pub fn read(path: &Path) -> io::Result<Key> {
    let mut key = Key::default();
    let mut rest = [0u8; 1];
    let mut f = File::open(path)?;
    f.read_exact(key.as_mut_slice())?;
    if f.read(&mut rest)? != 0 {
        let what = format!("{} is not a valid key", path.display());
        return Err(io::Error::other(what));
    }
    Ok(key)
}

/// Reads the key `name` from `dir`, a private directory of root, or creates it.
pub fn open(dir: &Path, name: &str) -> io::Result<Key> {
    let path = dir.join(name);
    match read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    let mut key = Key::default();
    getrandom::fill(key.as_mut_slice()).map_err(io::Error::other)?;
    // Complete before it has its name, so a crash leaves no half of a key.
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
    Ok(key)
}
