//! A Unix stream that can carry one file descriptor next to its bytes.

use rustix::{
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
};

#[derive(Debug)]
pub struct FdStream {
    stream: UnixStream,
    received: Option<OwnedFd>,
}

impl FdStream {
    #[must_use]
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            received: None,
        }
    }

    #[must_use]
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// The descriptor that came with the bytes read so far.
    pub fn take_fd(&mut self) -> Option<OwnedFd> {
        self.received.take()
    }

    /// Sends all of `bytes`, with `fd` attached to the first of them.
    pub fn send_with_fd(&mut self, bytes: &[u8], fd: BorrowedFd<'_>) -> io::Result<()> {
        let fds = [fd];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(Errno::NOBUFS.into());
        }
        let sent = sendmsg(
            &self.stream,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        self.stream.write_all(bytes.get(sent..).unwrap_or_default())
    }
}

impl Read for FdStream {
    /// More than one descriptor at a time is an error, and the extra ones are
    /// closed: a peer must not be able to fill our descriptor table.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = recvmsg(
            &self.stream,
            &mut [IoSliceMut::new(buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        let mut extra = msg.flags.contains(ReturnFlags::CTRUNC);
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = m {
                for fd in fds {
                    if self.received.is_some() {
                        extra = true;
                    } else {
                        self.received = Some(fd);
                    }
                }
            }
        }
        if extra {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many descriptors",
            ));
        }
        Ok(msg.bytes)
    }
}

impl Write for FdStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsFd for FdStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_descriptor_travels_and_two_are_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut a, mut b) = (FdStream::new(a), FdStream::new(b));
        let file = std::fs::File::open("/dev/null").unwrap();
        a.send_with_fd(b"hello", file.as_fd()).unwrap();
        let mut buf = [0; 5];
        b.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        // A second one before the first is taken.
        a.send_with_fd(b"again", file.as_fd()).unwrap();
        assert!(b.read_exact(&mut buf).is_err());
        assert!(b.take_fd().is_some() && b.take_fd().is_none());
    }
}
