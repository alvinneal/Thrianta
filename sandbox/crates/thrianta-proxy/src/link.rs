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
    grant::HostRule,
    proxy::{Egress, FromProxy, MAX_REPORT, ToProxy, decode},
    refused::Refused,
    request::Address,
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
    answers: HashMap<u64, oneshot::Sender<ToProxy>>,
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
    /// the connection it is about must not go on. For a refused one, this is what the agent
    /// is told.
    pub async fn record(&self, what: &mut Egress) -> io::Result<Option<Refused>> {
        let message = |id| {
            what.id = id;
            FromProxy::Egress(what.clone())
        };
        match self.request(ANSWER, message).await? {
            ToProxy::Recorded { refused, .. } => Ok(refused),
            ToProxy::Answer { .. } => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// PRX-03, IR-13: whether the daemon, or the user, says yes to this host. Anything else
    /// is a no, also if the daemon is restarted meanwhile.
    pub async fn ask(&self, target: &HostRule, address: Address, wait: Duration) -> bool {
        let target = target.clone();
        let message = |id| FromProxy::Ask {
            id,
            target,
            address,
        };
        let answer = self.request(wait.saturating_add(ANSWER), message).await;
        matches!(answer, Ok(ToProxy::Answer { allowed: true, .. }))
    }

    /// Sends a message with a number of its own, and waits for what has the same.
    async fn request(
        &self,
        wait: Duration,
        message: impl FnOnce(u64) -> FromProxy,
    ) -> io::Result<ToProxy> {
        let (answer, answered) = oneshot::channel();
        let id = {
            let mut w = self.waiting();
            w.last = w.last.saturating_add(1);
            let id = w.last;
            w.answers.insert(id, answer);
            id
        };
        let done = timeout(wait, async {
            self.send(&message(id)).await?;
            answered.await.map_err(io::Error::other)
        });
        let done = done.await;
        self.waiting().answers.remove(&id);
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
            let Some(message @ (ToProxy::Recorded { id, .. } | ToProxy::Answer { id, .. })) =
                decode(packet)
            else {
                return;
            };
            if let Some(answer) = self.waiting().answers.remove(&id) {
                let _ = answer.send(message);
            }
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
