//! Questions from the hook of Thrianta (internal/cli/hookapp.go): one line of
//! JSON, and one back. The connection is open as long as somebody waits for the
//! answer. If it is closed without one, the agent asks in its terminal.

use crate::desk::{Kind, Question};
use crate::{App, now};
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, Permissions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::TryRecvError;
use std::time::Duration;

const LONGEST: u64 = 1 << 20; // bytes

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    agent: String,
    project: String,
    title: String,
    what: String,
    kind: Kind,
    why: String,
    rule: String,
    once: String,
    task: String,
    key: String,
}

#[derive(Serialize)]
struct Reply {
    answer: crate::desk::Answer,
}

/// The data folder of Thrianta, as `ThriantaDataDir` in internal/platform.
fn folder() -> Option<PathBuf> {
    let var = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    var("THRIANTA_HOME").or_else(|| {
        if cfg!(target_os = "macos") {
            var("HOME").map(|h| h.join("Library/Application Support/Thrianta"))
        } else {
            var("XDG_DATA_HOME")
                .or_else(|| var("HOME").map(|h| h.join(".local/share")))
                .map(|d| d.join("thrianta"))
        }
    })
}

/// Nothing if another one of this app is there already.
pub fn listener() -> io::Result<Option<UnixListener>> {
    let dir = folder().ok_or(ErrorKind::NotFound)?;
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    // Only the owner can do this, so it also says that the folder is ours.
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    let path = dir.join("app.sock");
    if let Ok(old) = std::fs::symlink_metadata(&path) {
        if UnixStream::connect(&path).is_ok() {
            return Ok(None);
        }
        if old.file_type().is_socket() {
            std::fs::remove_file(&path)?; // of one that did not end properly
        }
    }
    UnixListener::bind(&path).map(Some)
}

pub fn serve(app: &App, stream: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = vec![];
    BufReader::new((&stream).take(LONGEST)).read_until(b'\n', &mut line)?;
    let r: Request = serde_json::from_slice(&line)?;
    let q = Question {
        id: String::new(),
        agent: r.agent,
        project: r.project,
        title: r.title,
        what: r.what,
        kind: r.kind,
        why: r.why,
        rule: r.rule,
        model: String::new(),
        once: r.once,
        task: r.task,
        before: vec![],
        ends: 0,
        key: r.key,
    };
    let (id, answer) = app.change(|d| (d.ask(q, now()), true));
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let answer = loop {
        match answer.try_recv() {
            Ok(answer) => break answer,
            Err(TryRecvError::Disconnected) => return Ok(()), // too many questions
            Err(TryRecvError::Empty) => {}
        }
        match (&stream).read(&mut [0; 1]) {
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            _ => {
                // Nobody waits any longer, for example because the person stopped the agent.
                app.change(|d| (d.withdraw(&id, now()), true));
                return Ok(());
            }
        }
    };
    let mut reply = serde_json::to_vec(&Reply { answer })?;
    reply.push(b'\n');
    (&stream).write_all(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desk::Answer;
    use std::net::Shutdown;
    use std::sync::Arc;
    use std::thread;

    const ASK: &str = r#"{"agent":"a","project":"p","title":"t","what":"w","kind":"file","why":"y","rule":"r","once":"o","task":"k","key":"1"}"#;

    fn start(app: &Arc<App>, text: &str) -> UnixStream {
        let (mut here, there) = UnixStream::pair().unwrap();
        let app = app.clone();
        thread::spawn(move || serve(&app, there));
        writeln!(here, "{text}").unwrap();
        here
    }

    fn rest(mut s: UnixStream) -> String {
        let mut text = String::new();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.read_to_string(&mut text).unwrap();
        text
    }

    fn until(app: &App, n: usize) -> Option<String> {
        for _ in 0..500 {
            let first = app.change(|d| {
                (
                    (d.view.questions.len() == n)
                        .then(|| d.view.questions.first().map(|q| q.id.clone())),
                    false,
                )
            });
            if let Some(id) = first {
                return id;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("never {n} questions");
    }

    #[test]
    fn a_question_gets_its_answer() {
        let app = Arc::new(App::default());
        let s = start(&app, ASK);
        let id = until(&app, 1).unwrap();
        app.change(|d| (d.answer(&id, Answer::Task, now()), true));
        assert_eq!(rest(s), "{\"answer\":\"task\"}\n");
        // The same again is not asked.
        assert_eq!(rest(start(&app, ASK)), "{\"answer\":\"task\"}\n");
        // Another one is, and goes when nobody waits for it.
        let s = start(&app, &ASK.replace(r#""key":"1""#, r#""key":"2""#));
        until(&app, 1);
        s.shutdown(Shutdown::Both).unwrap();
        until(&app, 0);
        // What is not a question gets no answer.
        for text in [
            "",
            "{}",
            "[1]",
            &ASK.replace("file", "other"),
            &ASK.replace("agent", "id"),
        ] {
            assert_eq!(rest(start(&app, text)), "");
        }
        until(&app, 0);
    }
}
