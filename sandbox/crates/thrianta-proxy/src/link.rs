//! The connection to the daemon (DMN-17).

use rustix::io::Errno;
use std::{
    collections::HashMap,
    io,
    os::fd::OwnedFd,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use thrianta_common::{
    event::Traffic,
    proxy::{Egress, FromProxy, MAX_REPORT, Recorded, decode},
};
use thrianta_sys::net;
use tokio::{io::Interest, net::UnixStream, sync::oneshot, time::timeout};

/// While the daemon is restarting, connections wait this long and then fail.
const ANSWER: Duration = Duration::from_secs(10);

pub struct Daemon {
    /// Keeps packets apart. Its own read and write are never used, only
    /// `send_packet` and `receive_packet`.
    socket: UnixStream,
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    last: u64,
    answers: HashMap<u64, oneshot::Sender<()>>,
}

impl Daemon {
    /// `socket` must not block.
    pub fn new(socket: OwnedFd) -> io::Result<Self> {
        Ok(Self {
            socket: UnixStream::from_std(socket.into())?,
            waiting: Mutex::default(),
        })
    }

    pub async fn ready(&self) -> io::Result<()> {
        self.send(&FromProxy::Ready {}).await
    }

    async fn send(&self, message: &FromProxy) -> io::Result<()> {
        let packet = serde_json::to_vec(message)?;
        if packet.len() > MAX_REPORT {
            return Err(Errno::MSGSIZE.into());
        }
        self.socket
            .async_io(Interest::WRITABLE, || {
                Ok(net::send_packet(&self.socket, &packet, None)?)
            })
            .await
    }

    /// Returns once the daemon has written it down (PRX-06). After an error,
    /// the connection it is about must not go on.
    pub async fn record(&self, what: &mut Egress) -> io::Result<()> {
        let (answer, answered) = oneshot::channel();
        {
            let mut w = self.waiting();
            w.last = w.last.saturating_add(1);
            what.id = w.last;
            w.answers.insert(what.id, answer);
        }
        let done = timeout(ANSWER, async {
            self.send(&FromProxy::Egress(what.clone())).await?;
            answered.await.map_err(io::Error::other)
        });
        let done = done.await;
        self.waiting().answers.remove(&what.id);
        done?
    }

    /// The end of a connection that was recorded.
    pub async fn ended(&self, mut what: Egress, traffic: Traffic) {
        what.ended = Some(traffic);
        // Without a daemon there is nobody to tell.
        let _ = timeout(ANSWER, self.send(&FromProxy::Egress(what))).await;
    }

    /// Handles answers. Returns when the daemon has closed the connection, or
    /// is not to be understood.
    pub async fn listen(&self) {
        loop {
            let mut buf = [0u8; MAX_REPORT];
            let received = self
                .socket
                .async_io(Interest::READABLE, || {
                    Ok(net::receive_packet(&self.socket, &mut buf)?)
                })
                .await;
            let packet = match &received {
                Ok((n, _)) => buf.get(..*n).unwrap_or_default(),
                Err(_) => return,
            };
            let Some(Recorded { id }) = decode(packet) else {
                return;
            };
            if let Some(answer) = self.waiting().answers.remove(&id) {
                let _ = answer.send(());
            }
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
