//! LCH-04: the file system that the agent sees. It is built from nothing, and
//! holds only what is put into it here.
//!
//! Runs in the sandbox's own namespaces, before any code of the agent. Every
//! file or directory of the host is opened once, checked, and mounted from
//! that same descriptor.

use crate::paths::{Secrets, real_path};
use rustix::{
    fs::{self, FileType, Mode, OFlags},
    io::Errno,
};
use std::{
    ffi::{CStr, CString},
    io::Write as _,
    os::{
        fd::{AsFd, AsRawFd as _, OwnedFd},
        unix::{ffi::OsStrExt as _, net::UnixListener},
    },
    path::{Component, Path, PathBuf},
};
use thrianta_common::{
    grant::{AGENT_HOME, HostPath},
    intent,
};
use thrianta_sys::mnt::{self, Attr, PLAIN, READ_ONLY};

/// The program itself, for its role `init` (PKG-03).
pub const PROGRAM: &str = "/run/thrianta/thrianta-sandbox";
pub const PTMX: &str = "/dev/pts/ptmx";
/// User and group of the agent (LCH-03).
pub const ID: u32 = 1000;

/// Programs and libraries. On most systems all but `/usr` are symlinks.
const SYSTEM: [&str; 6] = ["bin", "sbin", "lib", "lib32", "lib64", "libx32"];

/// Files of `/etc` that programs need and that hold nothing private. Among
/// them no directory with keys, such as `/etc/ssl/private`: the agent still
/// has the user's groups, and one of them might open it.
const ETC: [&str; 26] = [
    "alternatives",
    "ca-certificates",
    "ca-certificates.conf",
    "crypto-policies",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "localtime",
    "mime.types",
    "os-release",
    "pki/ca-trust/extracted",
    "pki/tls/cert.pem",
    "pki/tls/certs",
    "pki/tls/ct_log_list.cnf",
    "pki/tls/fips_local.cnf",
    "pki/tls/openssl.cnf",
    "pki/tls/openssl.d",
    "protocols",
    "services",
    "ssl/ca-bundle.pem",
    "ssl/cert.pem",
    "ssl/certs",
    "ssl/ct_log_list.cnf",
    "ssl/fips_local.cnf",
    "ssl/openssl.cnf",
    "ssl/openssl.d",
];

/// openSUSE has the public certificates in here, and nothing else. Its links in `/etc/ssl` and
/// its OpenSSL lead to it.
const CERTIFICATES: &str = "/var/lib/ca-certificates";

const DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    #[error("{0}: {1}")]
    Step(String, std::io::Error),
    #[error("{0} would show {1} to the agent")]
    Secret(String, String),
    #[error("{0}: only directories and regular files can be shown")]
    Kind(String),
    #[error("{0}: {1}")]
    Refused(String, &'static str),
    #[error("{0} exists in the sandbox already")]
    Exists(String),
}

/// Names the step that failed.
trait During<T> {
    fn during(self, step: impl std::fmt::Display) -> Result<T, ViewError>;
}

impl<T, E: Into<std::io::Error>> During<T> for Result<T, E> {
    fn during(self, step: impl std::fmt::Display) -> Result<T, ViewError> {
        self.map_err(|e| ViewError::Step(step.to_string(), e.into()))
    }
}

/// What the view is made of. All paths are the host's.
#[derive(Debug)]
pub struct View<'a> {
    pub home: &'a Path,
    pub project: &'a Path,
    /// This sandbox's directory (LCH-09).
    pub state: &'a Path,
    /// The state directory has a copy of the project.
    pub copied: bool,
    pub binds: &'a [HostPath],
    pub tmp_mb: u32,
}

impl View<'_> {
    /// Replaces the root of this mount namespace, for good. Returns the intent
    /// socket (ADP-01), which is for the daemon.
    pub fn enter(&self) -> Result<UnixListener, ViewError> {
        mnt::detach_from_others().during("leaving the host's mounts")?;
        // Opened first: later the host's paths are gone, or hidden.
        let secrets = Secrets::of(self.home, &[self.state]).during("looking for secrets")?;
        let program = own_program().during("this program")?;
        let state = |name: &str| mnt::locate(&self.state.join(name)).during(name);
        let project = if self.copied {
            state("lower")?
        } else {
            open(self.project, &secrets)?
        };
        let (upper, work, empty) = (state("upper")?, state("work")?, state("empty")?);

        let mount = tmpfs("64m", "0755", PLAIN).during("the root")?;
        mnt::attach(&mount, state("root")?).during("the root")?;
        let root = Root(mount);
        self.system(&root)?;
        etc(&root)?;
        devices(&root)?;

        let proc = mnt::create(
            c"proc",
            &[(c"subset", Some(c"pid")), (c"hidepid", Some(c"invisible"))],
            PLAIN | Attr::MOUNT_ATTR_NOEXEC,
        );
        root.put(proc.during("/proc")?, "proc")?;
        let tmp = tmpfs(&format!("{}m", self.tmp_mb), "1777", PLAIN);
        root.put(tmp.during("/tmp")?, "tmp")?;
        root.directory(Path::new("var"))?;
        root.symlink("/tmp", Path::new("var/tmp"))?;
        root.put(tmpfs("256m", "0700", PLAIN).during(AGENT_HOME)?, AGENT_HOME)?;
        let program = mnt::copy(&program, READ_ONLY).during("this program")?;
        root.file(Path::new(PROGRAM), b"")?;
        mnt::attach(program, root.at(Path::new(PROGRAM))?).during(PROGRAM)?;

        let intent = root.listener(Path::new(intent::SOCKET))?;

        let copy = overlay(&project, Some((&upper, &work)), &empty, PLAIN);
        root.put(copy.during("/workspace")?, "workspace")?;
        self.binds(&root, &secrets, &empty)?;

        mnt::restrict(&root.0, READ_ONLY, false).during("the root")?;
        mnt::change_root(&root.0).during("changing the root")?;
        rustix::process::chdir(c"/workspace").during("/workspace")?;
        Ok(intent)
    }

    fn system(&self, root: &Root) -> Result<(), ViewError> {
        let usr = mnt::locate(Path::new("/usr")).during("/usr")?;
        root.put(mnt::copy(usr, READ_ONLY).during("/usr")?, "usr")?;
        for name in SYSTEM {
            root.like_host(&Path::new("/").join(name))?;
        }
        Ok(())
    }

    /// `extra_ro_binds` of the grant.
    fn binds(&self, root: &Root, secrets: &Secrets, empty: &OwnedFd) -> Result<(), ViewError> {
        let mut in_home = false;
        for bind in self.binds {
            let name = bind.inside();
            let home = self.home.to_str().unwrap_or_default();
            let source = bind
                .resolve(home)
                .map_err(|e| ViewError::Refused(name.display().to_string(), e))?;
            let fd = open(&source, secrets)?;
            // All of /usr is there already.
            if name.starts_with("/usr") {
                continue;
            }
            if root.exists(&name)? {
                return Err(ViewError::Exists(name.display().to_string()));
            }
            in_home |= name.starts_with(AGENT_HOME);
            if kind(&fd).during(name.display())? == FileType::Directory {
                // As an overlay, sockets in it lead nowhere, and other file
                // systems mounted below stay out.
                let copy = overlay(&fd, None, empty, READ_ONLY).during(source.display())?;
                root.put(copy, &name)?;
            } else {
                let copy = mnt::copy(&fd, READ_ONLY).during(source.display())?;
                root.file(&name, b"")?;
                mnt::attach(copy, root.at(&name)?).during(name.display())?;
            }
        }
        // Tools are full of absolute links to where they were installed.
        if in_home && !root.exists(self.home)? {
            root.symlink(AGENT_HOME, self.home)?;
        }
        Ok(())
    }
}

/// The file this process runs. The kernel's own link to it leads into the mount
/// namespace of the start, from which nothing can be mounted here.
fn own_program() -> std::io::Result<OwnedFd> {
    let running = mnt::locate(Path::new("/proc/self/exe"))?;
    let here = mnt::locate(&real_path(&running)?)?;
    if mnt::identity(&running)? == mnt::identity(&here)? {
        Ok(here)
    } else {
        Err(std::io::Error::other("was replaced while it was running"))
    }
}

/// Opens something of the host, if the agent may see it.
fn open(path: &Path, secrets: &Secrets) -> Result<OwnedFd, ViewError> {
    let name = path.display();
    let fd = mnt::locate(path).during(&name)?;
    if let Some(secret) = secrets.exposed_by(&fd).during(&name)? {
        return Err(ViewError::Secret(
            name.to_string(),
            secret.display().to_string(),
        ));
    }
    match kind(&fd).during(&name)? {
        FileType::Directory | FileType::RegularFile => Ok(fd),
        _ => Err(ViewError::Kind(name.to_string())),
    }
}

pub(crate) fn kind(fd: impl AsFd) -> Result<FileType, Errno> {
    Ok(FileType::from_raw_mode(fs::fstat(fd)?.st_mode))
}

fn tmpfs(size: &str, mode: &str, attrs: Attr) -> std::io::Result<OwnedFd> {
    let (size, mode) = (CString::new(size)?, CString::new(mode)?);
    let options: [(&CStr, Option<&CStr>); 2] = [(c"size", Some(&size)), (c"mode", Some(&mode))];
    Ok(mnt::create(c"tmpfs", &options, attrs)?)
}

/// `lower` with changes kept in `upper`, or read-only without it. Named by
/// descriptor, so that a path cannot smuggle in options.
fn overlay(
    lower: &OwnedFd,
    upper: Option<(&OwnedFd, &OwnedFd)>,
    empty: &OwnedFd,
    attrs: Attr,
) -> std::io::Result<OwnedFd> {
    let name = |fd: &OwnedFd| format!("/proc/self/fd/{}", fd.as_raw_fd());
    let below = match upper {
        Some(_) => name(lower),
        // Without a writable layer it takes two others.
        None => format!("{}:{}", name(empty), name(lower)),
    };
    let below = CString::new(below)?;
    let layers = match upper {
        Some((upper, work)) => Some((CString::new(name(upper))?, CString::new(name(work))?)),
        None => None,
    };
    let mut options: Vec<(&CStr, Option<&CStr>)> = vec![(c"lowerdir", Some(&below))];
    if let Some((upper, work)) = &layers {
        options.push((c"upperdir", Some(upper)));
        options.push((c"workdir", Some(work)));
    }
    options.push((c"userxattr", None));
    Ok(mnt::create(c"overlay", &options, attrs)?)
}

fn etc(root: &Root) -> Result<(), ViewError> {
    for name in ETC {
        root.like_host(&Path::new("/etc").join(name))?;
    }
    root.like_host(Path::new(CERTIFICATES))?;
    let shell = if Path::new("/usr/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    for (name, content) in [
        (
            "/etc/passwd",
            format!(
                "root:x:0:0:root:/:/usr/sbin/nologin\n\
                 agent:x:{ID}:{ID}:agent:{AGENT_HOME}:{shell}\n\
                 nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n"
            ),
        ),
        (
            "/etc/group",
            format!("root:x:0:\nagent:x:{ID}:\nnogroup:x:65534:\n"),
        ),
        (
            "/etc/hosts",
            "127.0.0.1 localhost sandbox\n::1 localhost\n".into(),
        ),
        // Names are never looked up in here: that is the proxy's job.
        (
            "/etc/nsswitch.conf",
            "passwd: files\ngroup: files\nhosts: files\nservices: files\nprotocols: files\n".into(),
        ),
        ("/etc/hostname", "sandbox\n".into()),
    ] {
        root.file(Path::new(name), content.as_bytes())?;
    }
    Ok(())
}

fn devices(root: &Root) -> Result<(), ViewError> {
    let quiet = Attr::MOUNT_ATTR_NOSUID | Attr::MOUNT_ATTR_NOEXEC;
    let dev = tmpfs("1m", "0755", quiet).during("/dev")?;
    let own = dev.try_clone().during("/dev")?;
    root.put(dev, "dev")?;
    for name in DEVICES {
        let path = Path::new("/dev").join(name);
        let node = mnt::locate(&path).during(path.display())?;
        // The real one, not something that was put in its place.
        if kind(&node).during(path.display())? != FileType::CharacterDevice {
            return Err(ViewError::Kind(path.display().to_string()));
        }
        root.file(&path, b"")?;
        let copy = mnt::copy(node, quiet).during(path.display())?;
        mnt::attach(copy, root.at(&path)?).during(path.display())?;
    }
    let pts = mnt::create(
        c"devpts",
        &[
            (c"newinstance", None),
            (c"ptmxmode", Some(c"0666")),
            (c"mode", Some(c"0600")),
        ],
        quiet,
    );
    root.put(pts.during("/dev/pts")?, "dev/pts")?;
    let shm = tmpfs("256m", "1777", PLAIN | Attr::MOUNT_ATTR_NOEXEC);
    root.put(shm.during("/dev/shm")?, "dev/shm")?;
    for (name, target) in [
        ("ptmx", "pts/ptmx"),
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        root.symlink(target, &Path::new("dev").join(name))?;
    }
    mnt::restrict(own, quiet | Attr::MOUNT_ATTR_RDONLY, false).during("/dev")
}

/// The new root while it is being filled. Paths in it may start with `/`.
struct Root(OwnedFd);

fn relative(path: &Path) -> &Path {
    path.strip_prefix("/").unwrap_or(path)
}

impl Root {
    /// Never follows a symlink, so nothing can be put outside (SEC-05).
    fn at(&self, path: &Path) -> Result<OwnedFd, ViewError> {
        let inside = relative(path);
        if inside.as_os_str().is_empty() {
            return self.0.try_clone().during("the root");
        }
        mnt::locate_beneath(&self.0, inside).during(path.display())
    }

    fn exists(&self, path: &Path) -> Result<bool, ViewError> {
        match mnt::locate_beneath(&self.0, relative(path)) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e).during(path.display()),
        }
    }

    /// Creates what is missing of a directory and those above it.
    fn directory(&self, path: &Path) -> Result<OwnedFd, ViewError> {
        let mut at = PathBuf::new();
        let mut dir = self.at(&at)?;
        for part in relative(path).components() {
            let Component::Normal(part) = part else {
                return Err(Errno::INVAL).during(path.display());
            };
            match fs::mkdirat(&dir, part, Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e).during(path.display()),
            }
            at.push(part);
            dir = self.at(&at)?;
        }
        Ok(dir)
    }

    fn parent(&self, path: &Path) -> Result<(OwnedFd, PathBuf), ViewError> {
        let inside = relative(path);
        let name = inside
            .file_name()
            .ok_or(Errno::INVAL)
            .during(path.display())?;
        let dir = self.directory(inside.parent().unwrap_or(Path::new("")))?;
        Ok((dir, name.into()))
    }

    fn file(&self, path: &Path, content: &[u8]) -> Result<(), ViewError> {
        let (dir, name) = self.parent(path)?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let fd =
            fs::openat(dir, name, flags, Mode::from_bits_truncate(0o644)).during(path.display())?;
        std::fs::File::from(fd)
            .write_all(content)
            .during(path.display())
    }

    /// A Unix socket for the user of the sandbox.
    fn listener(&self, path: &Path) -> Result<UnixListener, ViewError> {
        let (dir, name) = self.parent(path)?;
        let at = Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
        let listener = UnixListener::bind(&at).during(path.display())?;
        fs::chmod(&at, Mode::from_bits_truncate(0o600)).during(path.display())?;
        Ok(listener)
    }

    fn symlink(&self, target: &str, path: &Path) -> Result<(), ViewError> {
        let (dir, name) = self.parent(path)?;
        fs::symlinkat(target, dir, name).during(path.display())
    }

    /// Mounts on a directory, which is created.
    fn put(&self, mount: OwnedFd, path: impl AsRef<Path>) -> Result<(), ViewError> {
        let path = path.as_ref();
        mnt::attach(mount, self.directory(path)?).during(path.display())
    }

    /// Shows a file or directory of the host in the same place, read-only. A
    /// symlink stays one. What the host does not have is left out.
    fn like_host(&self, path: &Path) -> Result<(), ViewError> {
        match fs::readlink(path, Vec::new()) {
            Ok(target) => {
                let target = std::ffi::OsStr::from_bytes(target.as_bytes());
                let (dir, name) = self.parent(path)?;
                return fs::symlinkat(target, dir, name).during(path.display());
            }
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
            Err(Errno::INVAL) => {}
            Err(e) => return Err(e).during(path.display()),
        }
        let source = mnt::locate(path).during(path.display())?;
        let directory = kind(&source).during(path.display())? == FileType::Directory;
        let copy = mnt::copy(source, READ_ONLY).during(path.display())?;
        if directory {
            self.put(copy, path)
        } else {
            self.file(path, b"")?;
            mnt::attach(copy, self.at(path)?).during(path.display())
        }
    }
}
