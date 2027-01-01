//! One connection of the agent, from its request to its end.

use crate::{
    address,
    link::Daemon,
    request::{self, MAX_HEAD, Request},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use thrianta_common::{
    event::Traffic,
    grant::{HostPattern, HostRule},
    proxy::{Egress, Setup},
    request::{Address, can_be_asked, is_metadata, is_metadata_address},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpStream, lookup_host},
    sync::watch,
    time::{Instant, sleep, timeout},
};

/// For the whole request.
const HEAD: Duration = Duration::from_secs(30);
const LOOKUP: Duration = Duration::from_secs(10);
/// For each address, of at most this many.
const CONNECT: Duration = Duration::from_secs(10);
const MAX_ADDRESSES: usize = 4;
/// PRX-05.
const IDLE: Duration = Duration::from_secs(300);
const BUFFER: usize = 16 * 1024;

pub struct Proxy {
    pub setup: Setup,
    pub daemon: Arc<Daemon>,
    /// Becomes true when the sandbox has ended.
    pub closing: watch::Receiver<bool>,
}

/// Why a connection was not made: for the agent and for the log.
struct Refusal {
    status: &'static str,
    text: String,
    ip: Option<IpAddr>,
    /// The entry of the grant that was missing. Empty if it is allowed, but
    /// did not work.
    rule: &'static str,
}

const FORBIDDEN: &str = "403 Blocked by Thrianta";
const FAILED: &str = "502 Bad Gateway";

impl Proxy {
    /// Serves one connection of the agent.
    pub async fn serve(&self, mut client: TcpStream) {
        let client = &mut client;
        let _ = client.set_nodelay(true);
        let mut egress = Egress {
            id: 0,
            target: None,
            ip: None,
            allowed: false,
            rule: String::new(),
            ended: None,
        };
        let (request, rest) = match timeout(HEAD, read_request(client)).await {
            Ok(Ok(Some(r))) => r,
            Ok(Err(bad)) => {
                if let Ok(refused) = self.daemon.record(&mut egress).await {
                    let line = refused.map(|r| r.line() + "\n").unwrap_or_default();
                    let text = format!("Thrianta: {}\n{line}", bad.0);
                    answer(client, "400 Bad Request", &text).await;
                }
                return;
            }
            // It said nothing, or left.
            Ok(Ok(None)) | Err(_) => return,
        };
        egress.target = Some(request.target().clone());
        let connected = self.connect(request.target()).await;
        match &connected {
            Ok((_, ip, rule)) => {
                egress.allowed = true;
                egress.ip = Some(*ip);
                egress.rule.clone_from(rule);
            }
            Err(r) => {
                egress.allowed = r.rule.is_empty();
                egress.ip = r.ip;
                egress.rule = r.rule.into();
            }
        }
        // PRX-06: before anything of the agent's gets out.
        let Ok(refused) = self.daemon.record(&mut egress).await else {
            let text = "it could not be recorded; the Thrianta daemon does not answer";
            return refuse(client, "503 Service Unavailable", text).await;
        };
        let meter = Meter::new();
        match connected {
            Ok((mut server, ..)) => {
                let first = match request {
                    Request::Tunnel(_) => {
                        let ok = b"HTTP/1.1 200 Connection established\r\n\r\n";
                        client.write_all(ok).await.map(|()| rest)
                    }
                    Request::Forward(_, head) => Ok([head, rest].concat()),
                };
                if let Ok(first) = first {
                    self.relay(client, &mut server, &first, &meter).await;
                }
            }
            Err(r) => match refused {
                // PRX-07: many programs show the first line of the answer, and nothing else.
                Some(why) => {
                    let rule = why.rule.chars();
                    let rule: String = rule.filter(char::is_ascii_graphic).take(64).collect();
                    let status = format!("{FORBIDDEN} ({rule})");
                    answer(client, &status, &format!("{}\n", why.line())).await;
                }
                None => refuse(client, r.status, &r.text).await,
            },
        }
        if egress.allowed {
            self.daemon.ended(egress, meter.traffic()).await;
        }
    }

    /// PRX-03, PRX-04. The address that was checked is the one that is used.
    async fn connect(&self, target: &HostRule) -> Result<(TcpStream, IpAddr, String), Refusal> {
        let covers = |rules: &'_ [HostRule]| rules.iter().position(|r| r.covers(target));
        let refusal = |status, text: String, ip, rule| Refusal {
            status,
            text,
            ip,
            rule,
        };
        let metadata = |ip| {
            let text = format!(
                "{target} is a service that gives out credentials of this machine. No grant can \
                 allow it (net.metadata)"
            );
            refusal(FORBIDDEN, text, ip, "net.metadata")
        };
        if is_metadata(&target.host) {
            return Err(metadata(None));
        }
        let rule = covers(&self.setup.allow_hosts).and_then(|n| self.setup.allow_hosts.get(n));
        let listed = rule.is_some();
        let wait = Duration::from_secs(self.setup.ask_s.into());
        let rule = match (rule, self.setup.ask_unlisted, &target.host) {
            (Some(rule), ..) => rule.to_string(),
            (None, true, _) if !can_be_asked(target.port) => {
                let text = format!(
                    "{target} is not in net.allow_hosts of this task's grant. Only ports 80 and \
                     443 of other hosts can be asked for"
                );
                return Err(refusal(FORBIDDEN, text, None, "net.ports"));
            }
            // An address has to be listed.
            (None, true, HostPattern::Exact(_)) => {
                if !self.daemon.ask(target, Address::Unknown, wait).await {
                    let text = format!(
                        "{target} is not in net.allow_hosts of this task's grant, and the user \
                         did not allow it"
                    );
                    return Err(refusal(FORBIDDEN, text, None, "net.unlisted"));
                }
                "approved".to_owned()
            }
            _ => {
                let text = format!("{target} is not in net.allow_hosts of this task's grant");
                return Err(refusal(FORBIDDEN, text, None, "net.allow_hosts"));
            }
        };
        let private = covers(&self.setup.allow_private).is_some();
        let found = resolve(target).await.map_err(|e| {
            let text = format!("the address of {target} was not found: {e}");
            refusal(FAILED, text, None, "")
        })?;
        let first = found.first().map(SocketAddr::ip);
        // NET-03: one is enough, as nobody has such a name by accident.
        if let Some(bad) = found.iter().find(|a| is_metadata_address(a.ip())) {
            return Err(metadata(Some(bad.ip())));
        }
        let usable: Vec<SocketAddr> = found
            .into_iter()
            .filter(|a| {
                private || (address::is_public(a.ip()) && address::is_own(*a) != Some(true))
            })
            .take(MAX_ADDRESSES)
            .collect();
        if usable.is_empty() {
            let text = format!(
                "{target} leads to a private or local address, and is not in net.allow_private of \
                 this task's grant"
            );
            return Err(refusal(FORBIDDEN, text, first, "net.allow_private"));
        }
        // IR-13: what the agent did before can be a reason against a host of the grant. Nothing
        // has reached it yet.
        if listed {
            let all = usable.iter().all(|a| address::is_public(a.ip()));
            let which = if all {
                Address::Public
            } else {
                Address::Private
            };
            if !self.daemon.ask(target, which, wait).await {
                let text = format!(
                    "{target} is in this task's grant, but after what happened before, it takes \
                     the user's yes, and there was none"
                );
                return Err(refusal(FORBIDDEN, text, first, "engine"));
            }
        }
        let mut why = String::new();
        for address in &usable {
            match timeout(CONNECT, TcpStream::connect(address)).await {
                Ok(Ok(server)) => {
                    let _ = server.set_nodelay(true);
                    return Ok((server, address.ip(), rule));
                }
                Ok(Err(e)) => why = e.to_string(),
                Err(_) => why = "no answer".into(),
            }
        }
        let text = format!("cannot connect to {target}: {why}");
        let ip = usable.first().map(SocketAddr::ip);
        Err(refusal(FAILED, text, ip, ""))
    }

    /// Passes everything on in both directions until one side is done, nothing
    /// has moved for [`IDLE`], or the sandbox has ended.
    async fn relay(
        &self,
        client: &mut TcpStream,
        server: &mut TcpStream,
        first: &[u8],
        meter: &Meter,
    ) {
        let mut closing = self.closing.clone();
        let (from_client, to_client) = client.split();
        let (from_server, mut to_server) = server.split();
        let up = async {
            to_server.write_all(first).await?;
            meter.moved(&meter.up, first.len());
            pump(from_client, to_server, &meter.up, meter).await
        };
        let down = pump(from_server, to_client, &meter.down, meter);
        tokio::select! {
            _ = async { tokio::try_join!(up, down) } => {}
            () = meter.idle() => {}
            _ = closing.wait_for(|c| *c) => {}
        }
    }
}

async fn read_request(client: &mut TcpStream) -> Result<Option<(Request, Vec<u8>)>, request::Bad> {
    let mut head = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        let n = client.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return Ok(None);
        }
        head.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some((request, len)) = request::parse(&head)? {
            return Ok(Some((request, head.split_off(len.min(head.len())))));
        }
        if head.len() >= MAX_HEAD {
            return Err(request::Bad("the headers are too long"));
        }
    }
}

async fn resolve(target: &HostRule) -> io::Result<Vec<SocketAddr>> {
    let port = target.port;
    let name = match &target.host {
        HostPattern::Ip(ip) => return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]),
        HostPattern::Exact(name) => name.as_str(),
        HostPattern::Suffix(_) => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let found = timeout(LOOKUP, lookup_host((name, port))).await??;
    // Its port and scope are not taken over.
    let found = found.map(|a| SocketAddr::new(a.ip().to_canonical(), port));
    Ok(found.collect())
}

async fn refuse(client: &mut TcpStream, status: &str, text: &str) {
    answer(client, status, &format!("Thrianta: {text}\n")).await;
}

/// Answers instead of the server, and closes the connection.
async fn answer(client: &mut TcpStream, status: &str, text: &str) {
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let done = async {
        client.write_all(answer.as_bytes()).await?;
        client.shutdown().await?;
        // Closing with something unread would take the answer back.
        let mut rest = [0u8; 4096];
        for _ in 0..64 {
            if client.read(&mut rest).await? == 0 {
                break;
            }
        }
        io::Result::Ok(())
    };
    let _ = timeout(Duration::from_secs(1), done).await;
}

async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    count: &AtomicU64,
    meter: &Meter,
) -> io::Result<()> {
    let mut buf = vec![0u8; BUFFER];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            // The other direction may go on.
            return to.shutdown().await;
        }
        to.write_all(buf.get(..n).unwrap_or_default()).await?;
        meter.moved(count, n);
    }
}

struct Meter {
    begun: Instant,
    /// Milliseconds since then.
    last: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

impl Meter {
    fn new() -> Self {
        Self {
            begun: Instant::now(),
            last: AtomicU64::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.begun.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn moved(&self, count: &AtomicU64, bytes: usize) {
        count.fetch_add(u64::try_from(bytes).unwrap_or(0), Ordering::Relaxed);
        self.last.store(self.now(), Ordering::Relaxed);
    }

    async fn idle(&self) {
        loop {
            let quiet = self.now().saturating_sub(self.last.load(Ordering::Relaxed));
            let left = IDLE.saturating_sub(Duration::from_millis(quiet));
            if left.is_zero() {
                return;
            }
            sleep(left).await;
        }
    }

    fn traffic(&self) -> Traffic {
        Traffic {
            bytes_up: self.up.load(Ordering::Relaxed),
            bytes_down: self.down.load(Ordering::Relaxed),
            duration_ms: self.now(),
        }
    }
}
