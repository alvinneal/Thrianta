//! DOC-06: is this program file one that only root can change (PKG-02)? The
//! daemon runs the same file as root, so whoever can write to it is root.

use std::{ffi::CStr, fs, io, os::unix::fs::MetadataExt as _, path::Path};

const CAPABILITIES: &CStr = c"security.capability";

/// What is wrong with it, in words. `exe` must not contain symlinks, as is the
/// case for `current_exe`.
pub fn problems(exe: &Path) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for path in exe.ancestors() {
        let m = fs::symlink_metadata(path)?;
        let mut say = |what: &str| found.push(format!("{} {what}", path.display()));
        if m.uid() != 0 {
            say("does not belong to root");
        }
        // With an ACL, the group bits are the most that any entry can grant.
        if m.mode() & 0o022 != 0 {
            say("can be written by others than its owner");
        }
        if path == exe {
            if m.mode() & 0o6000 != 0 {
                say("has the setuid or setgid bit");
            }
            if thrianta_sys::has_xattr(path, CAPABILITIES)? {
                say("has file capabilities");
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn doc06_finds_what_a_user_could_change() {
        let dir = std::env::temp_dir().join(format!("thrianta-exe-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let exe = dir.join("p");
        fs::write(&exe, "").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o4775)).unwrap();
        let p = problems(&exe).unwrap().join("\n");
        for want in [
            "/p can be written",
            "/p has the setuid",
            "/tmp can be written",
        ] {
            assert!(p.contains(want), "{p}");
        }
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let p = problems(&exe).unwrap().join("\n");
        assert!(!p.contains("/p can be") && !p.contains("setuid"), "{p}");
        fs::remove_dir_all(&dir).unwrap();
        assert!(problems(&exe).is_err(), "missing is not fine");
    }
}
