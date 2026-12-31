//! The listener inside a sandbox's network (LCH-15, DMN-17), and packets that
//! can carry a descriptor.

use crate::pidfd::last_error;
use rustix::{
    io::{self, Errno},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType, connect, ipproto, recvmsg, sendmsg, socket_with, sockopt,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd},
    path::Path,
};

/// Where the agent finds the proxy.
pub const PROXY_ADDRESS: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 3128);

/// `struct ifreq`, as far as it is needed here.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    unused: [u8; 22],
}
const _: () = assert!(size_of::<IfReq>() == size_of::<libc::ifreq>());

/// Switches on `lo`, which every new network has, and nothing else.
pub fn loopback_up() -> io::Result<()> {
    let socket = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut request = IfReq {
        name: *b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        flags: 0,
        unused: [0; 22],
    };
    // SAFETY: the kernel reads and writes one `struct ifreq`, whose size this
    // has.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as _,
            &raw mut request,
        )
    };
    if ret != 0 {
        return Err(last_error());
    }
    let up = i16::try_from(libc::IFF_UP).map_err(|_| Errno::INVAL)?;
    request.flags |= up;
    // SAFETY: as above; the kernel only reads.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &raw const request,
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_error()) }
}

/// Identifies a network namespace for as long as the system runs.
fn network_of(socket: BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie = 0u64;
    let mut len = libc::socklen_t::try_from(size_of::<u64>()).map_err(|_| Errno::INVAL)?;
    // SAFETY: the kernel writes at most `len` bytes to `cookie`.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&raw mut cookie).cast(),
            &raw mut len,
        )
    };
    if ret == 0 {
        Ok(cookie)
    } else {
        Err(last_error())
    }
}

/// DMN-17: takes `fd` only if it listens at [`PROXY_ADDRESS`] in another
/// network than `own`, a socket of the caller.
pub fn sandbox_listener(fd: OwnedFd, own: impl AsFd) -> io::Result<TcpListener> {
    let suits = sockopt::socket_domain(&fd)? == AddressFamily::INET
        && sockopt::socket_type(&fd)? == SocketType::STREAM
        && sockopt::socket_protocol(&fd)? == Some(ipproto::TCP)
        && sockopt::socket_acceptconn(&fd)?
        && network_of(fd.as_fd())? != network_of(own.as_fd())?;
    let listener = TcpListener::from(fd);
    let address = listener
        .local_addr()
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::INVAL))?;
    if suits && address == SocketAddr::from(PROXY_ADDRESS) {
        Ok(listener)
    } else {
        Err(Errno::INVAL)
    }
}

/// Whether this is a Unix socket that waits for connections.
pub fn is_unix_listener(fd: impl AsFd) -> bool {
    matches!(sockopt::socket_domain(&fd), Ok(AddressFamily::UNIX))
        && matches!(sockopt::socket_type(&fd), Ok(SocketType::STREAM))
        && matches!(sockopt::socket_acceptconn(&fd), Ok(true))
}

/// Whether this is a Unix socket that keeps packets apart.
pub fn is_packet_socket(fd: impl AsFd) -> bool {
    matches!(sockopt::socket_domain(&fd), Ok(AddressFamily::UNIX))
        && matches!(sockopt::socket_type(&fd), Ok(SocketType::SEQPACKET))
}

pub fn connect_packets(path: &Path) -> io::Result<OwnedFd> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(socket)
}

/// Sends one packet: all of it, or an error.
pub fn send_packet(socket: impl AsFd, packet: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    send(socket, packet, fd, SendFlags::empty())
}

/// The same, but an error if the other side has not read enough of what was sent before.
pub fn send_packet_now(socket: impl AsFd, packet: &[u8]) -> io::Result<()> {
    send(socket, packet, None, SendFlags::DONTWAIT)
}

fn send(
    socket: impl AsFd,
    packet: &[u8],
    fd: Option<BorrowedFd<'_>>,
    flags: SendFlags,
) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds: Vec<BorrowedFd<'_>> = fd.into_iter().collect();
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(Errno::NOBUFS);
    }
    let n = sendmsg(
        socket,
        &[IoSlice::new(packet)],
        &mut control,
        SendFlags::NOSIGNAL | flags,
    )?;
    if n == packet.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

/// Receives one packet into `buf`, and the descriptor that came with it. An
/// empty packet is the end. One that does not fit, or with more than one
/// descriptor, is an error.
pub fn receive_packet(socket: impl AsFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = m {
            fds.extend(received);
        }
    }
    let cut =
        message.flags.contains(ReturnFlags::TRUNC) || message.flags.contains(ReturnFlags::CTRUNC);
    if cut || fds.len() > 1 {
        return Err(Errno::MSGSIZE);
    }
    Ok((message.bytes, fds.pop()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::socketpair;

    #[test]
    fn packets_arrive_whole_or_not_at_all() {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert!(is_packet_socket(&a) && !is_packet_socket(std::io::stdin()));
        let file = std::fs::File::open("/dev/null").unwrap();
        send_packet(&a, b"one", Some(file.as_fd())).unwrap();
        send_packet(&a, b"three", None).unwrap();
        send_packet(&a, b"four", None).unwrap();
        let mut buf = [0; 4];
        let (n, fd) = receive_packet(&b, &mut buf).unwrap();
        assert!(&buf[..n] == b"one" && fd.is_some());
        assert_eq!(receive_packet(&b, &mut buf).unwrap_err(), Errno::MSGSIZE);
        assert_eq!(receive_packet(&b, &mut buf).unwrap().0, 4);
        drop(a);
        assert_eq!(receive_packet(&b, &mut buf).unwrap().0, 0);
    }

    #[test]
    fn dmn17_only_a_listener_of_another_network() {
        let own = std::os::unix::net::UnixStream::pair().unwrap().0;
        // In this network, wherever it listens.
        for address in ["127.0.0.1:0", "0.0.0.0:0", "[::1]:0"] {
            if let Ok(l) = TcpListener::bind(address) {
                assert!(sandbox_listener(l.into(), &own).is_err());
            }
        }
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(sandbox_listener(file.into(), &own).is_err());
    }
}
