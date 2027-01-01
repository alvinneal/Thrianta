//! Connections to proxies survive a restart of the daemon in systemd's
//! descriptor store (DMN-03): `FDSTORE` in sd_notify(3), `LISTEN_FDS` in
//! sd_listen_fds(3).

use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix,
    SocketFlags, SocketType, sendmsg_addr, socket_with,
};
use std::{
    collections::HashMap,
    env,
    io::{self, IoSlice},
    mem::MaybeUninit,
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::ffi::OsStrExt as _,
    },
};
use thrianta_common::id::SandboxId;
use thrianta_sys::{net::is_packet_socket, stub::claim_fd};

/// So that a wrong number cannot make this run for long.
const MAX: i32 = 1024;

pub fn save(id: SandboxId, fd: &OwnedFd) -> io::Result<()> {
    notify(&format!("FDSTORE=1\nFDNAME={id}"), Some(fd))
}

pub fn forget(id: SandboxId) {
    // It also forgets connections that were closed by itself.
    let _ = notify(&format!("FDSTOREREMOVE=1\nFDNAME={id}"), None);
}

/// The daemon does its work. Without systemd, nobody waits for this.
pub fn ready() -> io::Result<()> {
    match env::var_os("NOTIFY_SOCKET") {
        Some(_) => notify("READY=1", None),
        None => Ok(()),
    }
}

fn notify(message: &str, fd: Option<&OwnedFd>) -> io::Result<()> {
    let to = env::var_os("NOTIFY_SOCKET")
        .ok_or_else(|| io::Error::other("the daemon was not started by systemd"))?;
    let address = match to.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddrUnix::new_abstract_name(name)?,
        None => SocketAddrUnix::new(to.as_os_str())?,
    };
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds: Vec<_> = fd.into_iter().map(|f| f.as_fd()).collect();
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    sendmsg_addr(
        &socket,
        &address,
        &[IoSlice::new(message.as_bytes())],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

/// What was in the store when systemd started this process. To be called once,
/// before anything else is opened.
pub fn restored() -> HashMap<SandboxId, OwnedFd> {
    let number = |name: &str| env::var(name).ok().and_then(|v| v.parse::<i32>().ok());
    let own = i32::try_from(std::process::id()).ok();
    if own.is_none() || number("LISTEN_PID") != own {
        return HashMap::new();
    }
    let count = number("LISTEN_FDS").unwrap_or(0).clamp(0, MAX);
    let names = env::var("LISTEN_FDNAMES").unwrap_or_default();
    let mut names = names.split(':');
    let mut found = HashMap::new();
    for n in (3i32..).take(usize::try_from(count).unwrap_or(0)) {
        let name = names.next().and_then(|n| n.parse().ok());
        // What is not wanted is closed here.
        if let (Ok(fd), Some(id)) = (claim_fd(n), name)
            && is_packet_socket(&fd)
        {
            found.insert(id, fd);
        }
    }
    found
}
