//! `approve` and `deny` (DMN-13, DMN-14).
//!
//! Everything about a question comes from the daemon, and the answer names the question by
//! its number. So what is answered is always what was shown.

use crate::{print, sandbox::ask};
use rustix::termios::{QueueSelector, tcflush};
use std::{
    io::{BufRead as _, IsTerminal as _, stdin, stdout},
    process::ExitCode,
    thread,
    time::Duration,
};
use thrianta_common::{
    escape::{DEFAULT_MAX, escape, escape_str},
    id::AskId,
    ipc::{Ask, Request, Response, Scope},
    request::{SlowPathRequest, describe},
};

const POLL: Duration = Duration::from_millis(500);

fn open() -> Result<Vec<Ask>, String> {
    match ask(&Request::ListAsks {})? {
        Response::Asks { asks } => Ok(asks),
        _ => Err("unexpected answer from the daemon".into()),
    }
}

pub fn resolve(id: &str, approve: bool, scope: Scope) -> Result<ExitCode, String> {
    let ask_id = id.parse().map_err(|_| "that is not the id of a question")?;
    send(ask_id, approve, scope)?;
    Ok(ExitCode::SUCCESS)
}

fn send(ask_id: AskId, approve: bool, scope: Scope) -> Result<(), String> {
    let request = Request::ResolveAsk {
        ask_id,
        approve,
        scope,
    };
    match ask(&request) {
        Ok(Response::Done {}) => Ok(()),
        Ok(_) => Err("unexpected answer from the daemon".into()),
        Err(e) if e.ends_with("not found") => Err(
            "this question is not open any more. If nobody answered it in time, that was a no"
                .into(),
        ),
        Err(e) if e.contains("denied") && approve && scope == Scope::Task => Err(
            "the daemon did not take this. A yes to some questions is for one time only: then \
             leave out --task"
                .into(),
        ),
        Err(e) => Err(e),
    }
}

/// SEC-14, SEC-15: what is asked, escaped, and as a whole.
fn show(a: &Ask) -> String {
    let mut out = format!(
        "\nQuestion {}\n  Agent      {} in sandbox {}\n  It wants to {}\n",
        a.ask_id,
        escape_str(&a.agent),
        a.sandbox_id,
        describe(&a.requests)
    );
    if let Some(program) = &a.program {
        let program = match program.0.as_slice() {
            [] => "unknown".into(),
            path => escape(path, DEFAULT_MAX),
        };
        out.push_str(&format!("  Program    {program}\n"));
    }
    let rules: Vec<_> = a.rules.iter().map(|r| escape_str(r)).collect();
    out.push_str(&format!("  Rule       {}\n", rules.join(", ")));
    if !a.explanation.is_empty() {
        out.push_str(&format!("  Why        {}\n", escape_str(&a.explanation)));
    }
    let left = a.seconds_left;
    out.push_str(&format!("  Time left  {left} s, and then it is a no\n"));
    out
}

/// What a yes allows. It is more than the one call that the agent tried.
fn choices(a: &Ask) -> &'static str {
    match a.requests.first() {
        _ if a.once => {
            "\n  yes    this one time\n  \
             no     refuse it this time\n  \
             skip   leave it open\n"
        }
        Some(SlowPathRequest::Egress { .. }) => {
            "\n  yes    connect to this host and port, until 10 seconds after the first time\n  \
             task   connect to it until the sandbox ends\n  \
             no     refuse it this time\n  \
             never  refuse it until the sandbox ends, without asking\n  \
             skip   leave it open\n"
        }
        _ => {
            "\n  yes    change, replace or delete what is named here, until 10 seconds after the first time\n  \
             task   the same until the sandbox ends\n  \
             no     refuse it this time\n  \
             never  refuse it until the sandbox ends, without asking\n  \
             skip   leave it open\n"
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Say { approve: bool, scope: Scope },
    Skip,
}

/// A whole word. There is no default (SEC-15).
fn parse(word: &str) -> Option<Answer> {
    let say = |approve, scope| Some(Answer::Say { approve, scope });
    match word {
        "yes" => say(true, Scope::Once),
        "task" => say(true, Scope::Task),
        "no" => say(false, Scope::Once),
        "never" => say(false, Scope::Task),
        "skip" => Some(Answer::Skip),
        _ => None,
    }
}

/// IR-15: only what [`choices`] shows.
fn parse_once(word: &str) -> Option<Answer> {
    let once = |a: &Answer| !matches!(a, Answer::Say { scope, .. } if *scope == Scope::Task);
    parse(word).filter(once)
}

/// `approve` without an id. With `wait`, it stays.
pub fn answer(wait: bool) -> Result<ExitCode, String> {
    let interactive = stdin().is_terminal() && stdout().is_terminal();
    let mut skipped: Vec<AskId> = Vec::new();
    let mut said = false;
    let mut warned = None;
    loop {
        let warning = crate::sandbox::warning();
        if let Some(text) = warning.as_ref().filter(|_| warning != warned) {
            crate::sandbox::warn(text);
        }
        warned = warning;
        let asks = open()?;
        skipped.retain(|id| asks.iter().any(|a| a.ask_id == *id));
        let Some(next) = asks.iter().find(|a| !skipped.contains(&a.ask_id)) else {
            if !wait {
                if asks.is_empty() {
                    eprintln!("thrianta-sandbox: no open questions");
                }
                return Ok(ExitCode::SUCCESS);
            }
            if !said {
                eprintln!("thrianta-sandbox: waiting for questions. Ctrl-C ends this");
                said = true;
            }
            thread::sleep(POLL);
            continue;
        };
        print(&show(next));
        if !interactive {
            // For a script, or to look at them. Nothing is read from a pipe.
            print(&format!(
                "  Answer     thrianta-sandbox approve {id}{task}\n             \
                 thrianta-sandbox deny {id}{task}\n",
                id = next.ask_id,
                task = if next.once { "" } else { " [--task]" }
            ));
            skipped.push(next.ask_id);
            continue;
        }
        print(choices(next));
        let (parse, words): (fn(&str) -> _, _) = if next.once {
            (parse_once, "yes, no or skip")
        } else {
            (parse, "yes, task, no, never or skip")
        };
        match read_word(parse, words)? {
            None => return Ok(ExitCode::SUCCESS),
            Some(Answer::Skip) => skipped.push(next.ask_id),
            Some(Answer::Say { approve, scope }) => {
                if let Err(e) = send(next.ask_id, approve, scope) {
                    eprintln!("thrianta-sandbox: {}", escape_str(&e));
                }
            }
        }
    }
}

/// One of the words that `parse` knows. `None` at the end of the input.
pub fn read_word<T>(parse: impl Fn(&str) -> Option<T>, words: &str) -> Result<Option<T>, String> {
    // What was typed before the question was there is no answer to it.
    tcflush(stdin(), QueueSelector::IFlush).map_err(|e| e.to_string())?;
    loop {
        print("Your answer: ");
        let mut line = String::new();
        let n = stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            print("\n");
            return Ok(None);
        }
        if let Some(answer) = parse(line.trim()) {
            return Ok(Some(answer));
        }
        print(&format!("Type one of the words: {words}.\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::{id::SandboxId, request::FileAction};

    #[test]
    fn sec15_only_a_whole_word_is_an_answer() {
        for none in ["", "y", "Y", "yes yes", "YES", "ye", "ok", "yes\x1b", "1"] {
            assert_eq!(parse(none), None, "{none:?}");
        }
        let yes = Answer::Say {
            approve: true,
            scope: Scope::Once,
        };
        assert_eq!(parse("yes"), Some(yes));
        for not_offered in ["task", "never"] {
            assert!(parse(not_offered).is_some() && parse_once(not_offered).is_none());
        }
        assert!(parse_once("yes").is_some() && parse_once("skip").is_some());
        for no in ["no", "never", "skip"] {
            assert!(!matches!(
                parse(no),
                Some(Answer::Say { approve: true, .. })
            ));
        }
    }

    #[test]
    fn e21_a_question_cannot_be_forged() {
        let evil = "x\x1b[2K\x1b[1A\rok.txt\n  Time left  99 s\u{202e}";
        let a = Ask {
            ask_id: AskId::from_random_bytes([1; 16]),
            sandbox_id: SandboxId::from_random_bytes([2; 16]),
            agent: evil.into(),
            requests: vec![SlowPathRequest::File {
                action: FileAction::Write,
                path: format!("/workspace/{evil}").as_bytes().into(),
                directory: false,
                setid: false,
            }],
            program: Some(evil.as_bytes().into()),
            rules: vec![evil.into()],
            explanation: evil.into(),
            seconds_left: 5,
            once: false,
        };
        let text = show(&a);
        assert!(text.chars().all(|c| c == '\n' || !c.is_control()), "{text}");
        assert!(!text.contains('\u{202e}'));
        let times = text.lines().filter(|l| l.starts_with("  Time left"));
        assert_eq!(times.count(), 1, "{text}");
    }
}
