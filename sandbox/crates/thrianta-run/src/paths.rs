//! What a sandbox may never see (LCH-05), and where a grant may come from
//! (LCH-11).

use rustix::{fs, io::Errno};
use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    io,
    os::{
        fd::{AsFd, AsRawFd as _},
        unix::ffi::{OsStrExt as _, OsStringExt as _},
    },
    path::{Component, Path, PathBuf},
};
use thrianta_common::grant::SECRETS_IN_HOME;
use thrianta_sys::mnt;

/// Outside of the home directory: ways to talk to services of the host, and
/// views of the kernel. Not all of `/run`, as USB disks are mounted there.
const SECRETS_OF_SYSTEM: [&str; 19] = [
    "/proc",
    "/sys",
    "/dev",
    "/run/user",
    "/run/dbus",
    "/run/systemd",
    "/run/thrianta",
    "/run/podman",
    "/run/docker",
    "/run/docker.sock",
    "/run/containerd",
    "/run/crio",
    "/run/libvirt",
    "/run/snapd.sock",
    "/run/secrets",
    "/tmp/.X11-unix",
    "/tmp/.ICE-unix",
    "/var/lib/thrianta",
    "/etc/shadow",
];

type Id = (u64, u64);

/// The files and directories that must stay out, and all directories above
/// them, by identity. A symlink or a bind mount does not hide anything.
#[derive(Debug, Default)]
pub struct Secrets {
    /// Must not be shown, nor anything inside.
    themselves: Vec<(Id, PathBuf)>,
    /// Must not be shown, because it contains one of those.
    above: Vec<(Id, PathBuf)>,
}

impl Secrets {
    /// `also` are further directories to keep out.
    pub fn of(home: &Path, also: &[&Path]) -> io::Result<Self> {
        let mut s = Self::default();
        let in_home = SECRETS_IN_HOME.iter().map(|d| home.join(d));
        let system = SECRETS_OF_SYSTEM.iter().map(PathBuf::from);
        let also = also.iter().map(|p| p.to_path_buf());
        for path in in_home.chain(system).chain(also) {
            match mnt::locate(&path) {
                Ok(fd) => s.add(&fd, &path)?,
                // Exists, but not for this user, and so not for the agent.
                Err(Errno::NOENT | Errno::ACCESS | Errno::NOTDIR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Even an empty home: what is not there today may be tomorrow.
        let fd = mnt::locate(home)?;
        s.above.push((mnt::identity(&fd)?, home.to_path_buf()));
        s.add_parents(&real_path(&fd)?, home)?;
        Ok(s)
    }

    fn add(&mut self, fd: &impl AsFd, name: &Path) -> io::Result<()> {
        self.themselves
            .push((mnt::identity(fd)?, name.to_path_buf()));
        self.add_parents(&real_path(fd)?, name)
    }

    fn add_parents(&mut self, real: &Path, name: &Path) -> io::Result<()> {
        for dir in real.ancestors().skip(1) {
            let id = mnt::identity(mnt::locate(dir)?)?;
            if !self.above.iter().any(|(known, _)| *known == id) {
                self.above.push((id, name.to_path_buf()));
            }
        }
        Ok(())
    }

    /// Which secret would become visible along with this file or directory.
    pub fn exposed_by(&self, fd: &impl AsFd) -> io::Result<Option<&Path>> {
        let id = mnt::identity(fd)?;
        if let Some((_, name)) = self.above.iter().find(|(known, _)| *known == id) {
            return Ok(Some(name));
        }
        for dir in real_path(fd)?.ancestors() {
            let id = mnt::identity(mnt::locate(dir)?)?;
            if let Some((_, name)) = self.themselves.iter().find(|(known, _)| *known == id) {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }
}

/// The path of an open file as the kernel knows it: no symlinks.
pub fn real_path(fd: impl AsFd) -> io::Result<PathBuf> {
    let link = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    let path = PathBuf::from(OsString::from_vec(
        fs::readlink(link, Vec::new())?.into_bytes(),
    ));
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(io::Error::other("a file without a path"))
    }
}

/// As many symlinks as the kernel follows in one path.
const MAX_LINKS: u32 = 40;

/// Follows `path` step by step, and returns where it ends. `None` if any step,
/// a symlink included, lies in the directory `project`: the agent of an
/// earlier run could have put it there (LCH-11).
pub fn avoiding(path: &Path, project: Id) -> io::Result<Option<PathBuf>> {
    let mut todo: VecDeque<OsString> = parts(&std::path::absolute(path)?);
    let mut at = PathBuf::from("/");
    let mut links: u32 = 0;
    while let Some(part) = todo.pop_front() {
        if part == ".." {
            // Never through a symlink: `at` has none. From the project it
            // leads to the directory above, which no agent could replace.
            at.pop();
            continue;
        }
        if mnt::identity(mnt::locate(&at)?)? == project {
            return Ok(None);
        }
        let next = at.join(&part);
        match fs::readlink(&next, Vec::new()) {
            Ok(target) => {
                links = links.saturating_add(1);
                if links > MAX_LINKS {
                    return Err(Errno::LOOP.into());
                }
                let target = PathBuf::from(OsStr::from_bytes(target.as_bytes()));
                if target.is_absolute() {
                    at = PathBuf::from("/");
                }
                for p in parts(&target).into_iter().rev() {
                    todo.push_front(p);
                }
            }
            // Not a symlink.
            Err(Errno::INVAL) => at = next,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Some(at))
}

fn parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

/// The first mount point below `dir`, which must be a real path.
pub fn mounted_inside(dir: &Path) -> io::Result<Option<PathBuf>> {
    let all = std::fs::read("/proc/self/mountinfo")?;
    Ok(all
        .split(|b| *b == b'\n')
        .filter_map(|line| line.split(|b| *b == b' ').nth(4))
        .map(|field| PathBuf::from(OsString::from_vec(unescape(field))))
        .find(|at| at != dir && at.starts_with(dir)))
}

/// In that file, space, tab, newline and backslash are written as `\040`.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((first, more)) = rest.split_first() {
        let code = more.get(..3).filter(|_| *first == b'\\');
        let code = code.and_then(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 8).ok());
        out.push(code.unwrap_or(*first));
        rest = if code.is_some() {
            more.get(3..).unwrap_or_default()
        } else {
            more
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("thr-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn id(p: &Path) -> Id {
        mnt::identity(mnt::locate(p).unwrap()).unwrap()
    }

    #[test]
    fn e01_e30_secrets_cannot_be_shown_by_any_name() {
        let t = Temp::new("secrets");
        let home = t.0.join("home/alice");
        for d in [
            ".ssh/keys",
            ".config/gh",
            "work/project",
            ".cargo/bin",
            "state",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join(".cargo/credentials.toml"), "").unwrap();
        symlink(".ssh", home.join("innocent")).unwrap();
        symlink(&home, t.0.join("elsewhere")).unwrap();
        // A home that is itself reached through a symlink, as on some systems.
        let state = home.join("state");
        let s = Secrets::of(&t.0.join("elsewhere"), &[&state]).unwrap();
        let shows = |p: &str| {
            let p = if p.starts_with('/') {
                p.into()
            } else {
                home.join(p)
            };
            s.exposed_by(&mnt::locate(&p).unwrap()).unwrap().is_some()
        };
        for bad in [
            ".ssh",
            ".ssh/keys",
            "innocent",
            "innocent/keys",
            ".config",
            ".config/gh",
            ".cargo",
            ".cargo/credentials.toml",
            "",
            "..",
            "../..",
            "state",
            "/",
            "/proc",
            "/proc/self",
            "/dev/null",
            "/sys/kernel",
        ] {
            assert!(shows(bad), "{bad}");
        }
        for good in ["work", "work/project", ".cargo/bin", "/usr", "/usr/bin"] {
            assert!(!shows(good), "{good}");
        }
    }

    #[test]
    fn e32_a_grant_must_not_come_from_the_project() {
        let t = Temp::new("grant");
        let (project, other) = (t.0.join("project"), t.0.join("other"));
        std::fs::create_dir_all(project.join("sub")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        for f in [project.join("g"), project.join("sub/g"), other.join("g")] {
            std::fs::write(f, "").unwrap();
        }
        symlink("../other/g", project.join("out")).unwrap(); // the agent chose this one
        symlink("../project/g", other.join("in")).unwrap();
        symlink("in", other.join("twice")).unwrap();
        symlink(&project, t.0.join("alias")).unwrap();
        symlink("other", t.0.join("fine")).unwrap();
        symlink("self", t.0.join("self")).unwrap();
        let ok = |p: &str| avoiding(&t.0.join(p), id(&project));
        for bad in [
            "project/g",
            "project/sub/g",
            "project/out",
            "other/in",
            "other/twice",
            "alias/g",
            "other/../project/g",
            "project/sub/../../other/g",
            "project/out/../../other/g",
        ] {
            assert_eq!(ok(bad).unwrap(), None, "{bad}");
        }
        for good in ["other/g", "fine/g", "fine/../other/g", "project/../other/g"] {
            assert_eq!(ok(good).unwrap(), Some(other.join("g")), "{good}");
        }
        assert!(ok("self").is_err() && ok("missing").is_err());
    }

    #[test]
    fn mount_points_are_found_by_their_real_name() {
        assert_eq!(unescape(b"/a\\040b\\134c\\"), b"/a b\\c\\");
        assert_eq!(unescape(b"\\9\\0"), b"\\9\\0");
        assert!(mounted_inside(Path::new("/")).unwrap().is_some());
        assert_eq!(mounted_inside(Path::new("/proc/self/fd")).unwrap(), None);
    }
}
