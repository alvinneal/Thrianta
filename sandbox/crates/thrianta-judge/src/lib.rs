//! IBAC-73: the only process of ours that talks to a model. It is started by systemd as
//! a user of its own, and by `policy eval`.
//!
//! It gets questions from the daemon over a Unix socket, and passes on what the model
//! says as it came. It decides nothing: its answers are not trusted either.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod config;
mod http;
pub mod prompt;

use config::Config;
use rustix::{io::Errno, net::sockopt};
use serde::Deserialize;
use std::{
    ffi::OsString,
    io::{self, Write as _},
    os::{
        fd::AsFd as _,
        unix::net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};
use thrianta_common::{
    escape::escape_str,
    ipc::{IpcError, read_frame, write_frame},
};
use thrianta_ibac::judge::{
    JudgeError, JudgeId, JudgeInput, MAX_INPUT, MAX_OUTPUT,
    client::{Question, Reply, Said, Settings},
};
use thrianta_sys::{self as sys, caps, ns};

const CONFIG: &str = "/etc/thrianta/judge.toml";
/// Whatever a question asks for.
const MAX_DEADLINE: Duration = Duration::from_secs(120);
/// Connections at the same time. One question of the daemon is one.
const MAX_CONNECTIONS: usize = 16;
/// Then a connection without a question is closed.
const IDLE: Duration = Duration::from_secs(60);

/// The arguments after `judge`: `[--config FILE]`. Standard input is a Unix socket, a
/// connection or one that listens.
pub fn main(args: &[OsString]) -> ExitCode {
    match start_here(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "thrianta-judge: {}", escape_str(&e));
            ExitCode::FAILURE
        }
    }
}

fn start_here(args: &[OsString]) -> Result<(), String> {
    let failed = |e: Errno| e.to_string();
    let show = |e: io::Error| e.to_string();
    let path = match args {
        [] => PathBuf::from(CONFIG),
        [name, path] if name == "--config" => PathBuf::from(path),
        _ => return Err("the only argument is --config FILE".into()),
    };
    if sys::euid() == 0 {
        return Err("must not run as root".into());
    }
    // In this order, so that nothing can come back. The session of a user can have some
    // capabilities, and always has a full bounding set, which counts for nothing after
    // the first step.
    sys::no_new_privs().map_err(failed)?;
    caps::Caps(0).restrict().map_err(failed)?;
    ns::not_dumpable().map_err(failed)?;
    let config = Config::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let socket = io::stdin().as_fd().try_clone_to_owned().map_err(show)?;
    let domain = sockopt::socket_domain(&socket);
    if domain != Ok(rustix::net::AddressFamily::UNIX) {
        return Err("this is started by the Thrianta daemon, through thrianta-judge.socket".into());
    }
    let listens = sockopt::socket_acceptconn(&socket).map_err(failed)?;
    if listens {
        serve_all(&UnixListener::from(socket), &config).map_err(show)
    } else {
        serve(&UnixStream::from(socket), &config).map_err(|e| e.to_string())
    }
}

/// Each connection in a thread, as a model can take a while.
fn serve_all(listener: &UnixListener, config: &Config) -> io::Result<()> {
    let open = AtomicUsize::new(0);
    let own = sys::euid();
    thread::scope(|s| {
        loop {
            let (stream, _) = listener.accept()?;
            let peer = sys::peer_uid(&stream)?;
            // Only the daemon. The socket belongs to root, so this is the second check.
            if peer != 0 && peer != own {
                continue;
            }
            stream.set_read_timeout(Some(IDLE))?;
            if open.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            let open = &open;
            s.spawn(move || {
                // The other side sees that it ends.
                let _ = serve(&stream, config);
                open.fetch_sub(1, Ordering::Relaxed);
            });
        }
    })
}

/// Answers the questions of one connection, one after the other, until it ends.
pub fn serve(stream: &UnixStream, config: &Config) -> Result<(), IpcError> {
    let id = JudgeId {
        backend: "openai-compatible".into(),
        model: config.model.clone(),
        model_version: config.model_version.clone(),
        prompt: prompt::digest(config).ok(),
    };
    let (mut from, mut to) = (stream, stream);
    while let Some(raw) = read_frame(&mut from)? {
        let start = Instant::now();
        let question: Question = serde_json::from_slice(&raw).map_err(|_| IpcError::Malformed)?;
        let deadline = Duration::from_millis(question.deadline_ms.into()).min(MAX_DEADLINE);
        let end = start.checked_add(deadline).ok_or(IpcError::Malformed)?;
        let reply = Reply {
            number: question.number,
            id: id.clone(),
            result: match ask(config, &question.input, end) {
                Ok(raw) => Said::Answer(raw.as_slice().into()),
                Err(e) => Said::Failed(e),
            },
        };
        let reply = serde_json::to_vec(&reply).map_err(|_| IpcError::Malformed)?;
        write_frame(&mut to, &reply)?;
    }
    Ok(())
}

/// What a server sends around the answer. It may have any other fields.
#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: Option<String>,
}

fn ask(config: &Config, input: &JudgeInput, end: Instant) -> Result<Vec<u8>, JudgeError> {
    if input.size() > MAX_INPUT {
        return Err(JudgeError::Malformed);
    }
    let body = prompt::body(config, input).map_err(|_| JudgeError::Malformed)?;
    let raw = http::post(&config.endpoint, &body, end)?;
    let answer: Completion = serde_json::from_slice(&raw).map_err(|_| JudgeError::Malformed)?;
    let first = answer.choices.into_iter().next();
    let content = first.and_then(|c| c.message.content);
    let content = content.ok_or(JudgeError::Malformed)?;
    if content.len() > MAX_OUTPUT {
        return Err(JudgeError::TooLong);
    }
    Ok(content.into_bytes())
}

/// For `policy eval`: starts this program again as a judge, as the user who runs it.
pub fn start(config: &Path) -> io::Result<(UnixStream, Settings)> {
    // So that a mistake is reported here, and not as a judge that does not answer.
    let settings = Config::read(config).map_err(io::Error::other)?.settings();
    let (ours, theirs) = UnixStream::pair()?;
    let program = std::env::current_exe()?;
    Command::new(program)
        .arg("judge")
        .arg("--config")
        .arg(config)
        .env_clear()
        .stdin(std::os::fd::OwnedFd::from(theirs))
        .spawn()?;
    Ok((ours, settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IBAC-73. Containers in which tests run are often root.
    #[test]
    fn ibac73_not_as_root() {
        let args = ["--config".into(), "/nonexistent".into()];
        let error = start_here(&args).unwrap_err();
        let expected = if sys::euid() == 0 {
            "must not run as root"
        } else {
            "/nonexistent: "
        };
        assert!(error.starts_with(expected), "{error}");
    }
}
