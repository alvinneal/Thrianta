//! Egress proxy of the Thrianta sandbox (spec §5.5). Started by systemd as
//! `thrianta-sandbox proxy`, one process per sandbox, as the user
//! `thrianta-proxy` and without privileges (PRX-01, PKG-03).
//!
//! It has the only way out of the sandbox: a listener in the sandbox's network,
//! which it gets from the daemon. The agent controls everything that arrives
//! there.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod address;
mod connection;
mod link;
pub mod request;

use connection::Proxy;
use link::Daemon;
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    net::sockopt::{Timeout, set_socket_timeout},
};
use std::{
    io,
    net::TcpListener,
    os::fd::{AsFd as _, OwnedFd},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use thrianta_common::proxy::{MAX_SETUP, Setup, decode};
use thrianta_sys::{self as sys, caps, net, ns};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, sleep, sleep_until, timeout},
};

/// PRX-05.
const MAX_CONNECTIONS: u32 = 64;
/// Lookups block a thread each.
const MAX_LOOKUPS: usize = 16;
/// Every connection is written to the audit log. So that an agent cannot fill
/// it, more than [`BURST`] connections at once are slowed down to 50 a second.
const PER_CONNECTION: Duration = Duration::from_millis(20);
const BURST: Duration = Duration::from_secs(4);

pub fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("thrianta-proxy: {e}");
            ExitCode::FAILURE
        }
    }
}

fn start() -> io::Result<()> {
    if sys::euid() == 0 || !caps::none_left()? {
        return Err(io::Error::other("must run without privileges"));
    }
    sys::no_new_privs()?;
    // Others run as the same user, for other sandboxes.
    ns::not_dumpable()?;
    let daemon = io::stdin().as_fd().try_clone_to_owned()?;
    if !net::is_packet_socket(&daemon) || sys::peer_uid(&daemon)? != 0 {
        return Err(io::Error::other(
            "this is started by the Thrianta daemon, through thrianta-proxy.socket",
        ));
    }
    let (setup, listener) = receive_setup(&daemon)?;
    // After this, so that it is the only thread up to here.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(MAX_LOOKUPS)
        .build()?;
    let served = runtime.block_on(serve(daemon, setup, listener));
    // A lookup may still be running. It must not keep the process.
    runtime.shutdown_background();
    served
}

fn receive_setup(daemon: &OwnedFd) -> io::Result<(Setup, TcpListener)> {
    set_socket_timeout(daemon, Timeout::Recv, Some(Duration::from_secs(10)))?;
    let mut buf = vec![0u8; MAX_SETUP];
    let (n, listener) = net::receive_packet(daemon, &mut buf)?;
    let setup = decode(buf.get(..n).unwrap_or_default());
    let (Some(setup), Some(listener)) = (setup, listener) else {
        return Err(io::Error::other("the daemon sent something else"));
    };
    // The daemon has checked this too. But a listener in the network of the
    // host would open the proxy to everyone.
    let listener = net::sandbox_listener(listener, daemon)?;
    listener.set_nonblocking(true)?;
    fcntl_setfl(daemon, fcntl_getfl(daemon)? | OFlags::NONBLOCK)?;
    Ok((setup, listener))
}

/// Until the daemon closes its side, which means that the sandbox has ended.
async fn serve(daemon: OwnedFd, setup: Setup, listener: TcpListener) -> io::Result<()> {
    let daemon = Arc::new(Daemon::new(daemon)?);
    let (close, closing) = watch::channel(false);
    let proxy = Arc::new(Proxy {
        setup,
        daemon: daemon.clone(),
        closing,
    });
    let slots = Arc::new(Semaphore::new(
        usize::try_from(MAX_CONNECTIONS).unwrap_or(1),
    ));
    let listener = tokio::net::TcpListener::from_std(listener)?;
    daemon.ready().await?;
    tokio::select! {
        () = daemon.listen() => {}
        () = accept(&listener, &proxy, &slots) => {}
    }
    drop(listener);
    // What is still open is closed, and its traffic reported.
    let _ = close.send(true);
    let _ = timeout(Duration::from_secs(2), slots.acquire_many(MAX_CONNECTIONS)).await;
    Ok(())
}

async fn accept(listener: &tokio::net::TcpListener, proxy: &Arc<Proxy>, slots: &Arc<Semaphore>) {
    let mut paid = Instant::now();
    loop {
        if let Some(until) = paid.checked_sub(BURST) {
            sleep_until(until).await;
        }
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((client, _)) => {
                paid = paid.max(Instant::now());
                paid = paid.checked_add(PER_CONNECTION).unwrap_or(paid);
                let proxy = proxy.clone();
                tokio::spawn(async move {
                    proxy.serve(client).await;
                    drop(slot);
                });
            }
            // Out of memory or descriptors.
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}
