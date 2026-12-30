//! The program `thrianta`, which knows what agents did and what is on this
//! computer. It runs as long as the app, and answers through a pipe that only
//! the two of them have (internal/cli/dashboardserver.go, `serveApp`).

use serde::Serialize;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

#[derive(Default)]
pub struct Engine(Mutex<Option<Running>>);

struct Running {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill(); // it may have ended
        let _ = self.child.wait();
    }
}

#[derive(Default, Serialize)]
pub struct Reply {
    head: String, // JSON with tag and error
    body: String,
}

/// Beside the app, or where the instructions put it. Not from PATH: a program
/// that is started from the Dock has another one than the terminal.
fn program() -> io::Result<PathBuf> {
    let name = format!("thrianta{}", std::env::consts::EXE_SUFFIX);
    let beside = std::env::current_exe()?.with_file_name(&name);
    let home = std::env::home_dir().map(|h| h.join(".local/bin").join(&name));
    [Some(beside), home]
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                "The program thrianta is not in ~/.local/bin.",
            )
        })
}

fn start() -> io::Result<Running> {
    let mut child = Command::new(program()?)
        .args(["dashboard", "--app"])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(ErrorKind::BrokenPipe.into());
    };
    Ok(Running {
        child,
        to,
        from: BufReader::new(from),
    })
}

impl Running {
    fn ask(&mut self, line: &str) -> io::Result<Reply> {
        writeln!(self.to, "{line}")?;
        let mut reply = Reply::default();
        for text in [&mut reply.head, &mut reply.body] {
            self.from.read_line(text)?;
            if text.pop() != Some('\n') {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "The program thrianta ended. Is it older than this app?",
                ));
            }
        }
        Ok(reply)
    }
}

impl Engine {
    /// The line must be JSON without a line break in it.
    pub fn ask(&self, line: &str) -> io::Result<Reply> {
        let mut running = crate::lock(&self.0);
        let now = match running.take() {
            Some(r) => r,
            None => start()?,
        };
        // Dropped after an error, so that the next question starts it again.
        let r = running.insert(now).ask(line);
        if r.is_err() {
            *running = None;
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(script: &str) -> Engine {
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, from) = (
            child.stdin.take().unwrap(),
            BufReader::new(child.stdout.take().unwrap()),
        );
        Engine(Mutex::new(Some(Running { child, to, from })))
    }

    #[cfg(unix)]
    #[test]
    fn two_lines_for_each_question() {
        let e = with(r#"while read -r l; do echo "head $l"; echo "body"; done"#);
        for q in ["a", "b"] {
            let r = e.ask(q).unwrap();
            assert_eq!((r.head, r.body), (format!("head {q}"), "body".into()));
        }
        let e = with("read -r l; echo half");
        assert!(e.ask("a").is_err());
        assert!(
            e.0.lock().unwrap().is_none(),
            "the next question starts it again"
        );
    }
}
