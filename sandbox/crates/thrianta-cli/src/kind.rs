//! LCH-19: whether a task changes anything. The user says so once, with `--kind` or as the
//! answer to the one question at the start, and it is written into the grant.

use rustix::termios::{QueueSelector, tcflush};
use std::io::{BufRead, IsTerminal as _, Write, stderr, stdin};
use thrianta_common::grant::{TaskGrant, TaskKind};

const QUESTION: &str = "Does the agent only read (review), or does it change files (change)? ";

/// The grant to start with, always with a kind. Asks if nobody has said it yet and somebody
/// is there to answer. In a script nobody is, and then nothing starts: that a task changes
/// something is never assumed.
pub fn settle(grant: String, said: Option<TaskKind>) -> Result<String, String> {
    let parsed = TaskGrant::parse(grant.as_bytes()).map_err(|e| e.to_string())?;
    let kind = choose(&parsed, said)?;
    if parsed.task.kind.is_some() {
        return Ok(grant);
    }
    write_into(&grant, &parsed, kind)
}

/// What the grant or `--kind` says, or the user now.
pub fn choose(parsed: &TaskGrant, said: Option<TaskKind>) -> Result<TaskKind, String> {
    Ok(match (parsed.task.kind, said) {
        (Some(has), Some(said)) if has != said => {
            return Err("the grant says another `kind` in [task] than --kind".into());
        }
        (Some(has), _) => has,
        (None, Some(said)) => said,
        (None, None) => {
            if !(stdin().is_terminal() && stderr().is_terminal()) {
                return Err(
                    "say what this task is with --kind review (it changes nothing) or \
                            --kind change. Nobody is at a terminal to ask"
                        .into(),
                );
            }
            if parsed.fs.write.is_empty() && parsed.fs.ask.is_empty() {
                // It cannot change anything, so there is no question.
                TaskKind::Review
            } else {
                // What was typed before the question was there is no answer to it.
                tcflush(stdin(), QueueSelector::IFlush).map_err(|e| e.to_string())?;
                ask(&mut stdin().lock(), &mut stderr())?
            }
        }
    })
}

fn ask(input: &mut impl BufRead, to: &mut impl Write) -> Result<TaskKind, String> {
    let hint = "Type one of the words: review or change.\n";
    word(input, to, QUESTION, hint, TaskKind::named)
}

/// Yes or no, from the terminal. What was typed before counts for nothing.
pub fn confirm(question: &str) -> Result<bool, String> {
    tcflush(stdin(), QueueSelector::IFlush).map_err(|e| e.to_string())?;
    let hint = "Type one of the words: yes or no.\n";
    word(
        &mut stdin().lock(),
        &mut stderr(),
        question,
        hint,
        yes_or_no,
    )
}

fn yes_or_no(typed: &str) -> Option<bool> {
    match typed {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn word<T>(
    input: &mut impl BufRead,
    to: &mut impl Write,
    question: &str,
    hint: &str,
    read: impl Fn(&str) -> Option<T>,
) -> Result<T, String> {
    let mut show = |text: &str| to.write_all(text.as_bytes()).map_err(|e| e.to_string());
    loop {
        show(question)?;
        let mut line = String::new();
        if input.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            show("\n")?;
            return Err("no answer, so the agent was not started".into());
        }
        if let Some(answer) = read(line.trim()) {
            return Ok(answer);
        }
        show(hint)?;
    }
}

/// Changes nothing else: what comes out is read again and compared.
fn write_into(grant: &str, parsed: &TaskGrant, kind: TaskKind) -> Result<String, String> {
    let mut wanted = parsed.clone();
    wanted.declare(kind);
    let mut end = 0usize;
    for line in grant.split_inclusive('\n') {
        end = end.saturating_add(line.len());
        // It can also be a line of a longer text. Then the result is not what is wanted.
        if line.trim_start().starts_with("[task]")
            && let Some((before, after)) = grant.split_at_checked(end)
        {
            let new = format!("{before}\nkind = \"{}\"\n{after}", kind.name());
            if TaskGrant::parse(new.as_bytes()).is_ok_and(|g| g == wanted) {
                return Ok(new);
            }
        }
    }
    Err(format!(
        "cannot add the kind of the task to this grant. Write kind = \"{}\" into its [task]",
        kind.name()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preset::CLAUDE_CODE;

    #[test]
    fn lch19_a_review_changes_nothing() {
        let grant = settle(CLAUDE_CODE.to_owned(), Some(TaskKind::Review)).unwrap();
        let grant = TaskGrant::parse(grant.as_bytes()).unwrap();
        let shipped = TaskGrant::parse(CLAUDE_CODE.as_bytes()).unwrap();
        assert!(!shipped.fs.write.is_empty() && !shipped.fs.ask.is_empty());
        assert!(grant.fs.write.is_empty() && grant.fs.ask.is_empty());
        assert_eq!((&grant.net, &grant.env), (&shipped.net, &shipped.env));

        let grant = settle(CLAUDE_CODE.to_owned(), Some(TaskKind::Change)).unwrap();
        let grant = TaskGrant::parse(grant.as_bytes()).unwrap();
        assert_eq!(grant.task.kind, Some(TaskKind::Change));
        assert_eq!(grant.fs, shipped.fs);
    }

    #[test]
    fn lch19_any_form_of_a_grant() {
        const REST: &str = "agent = \"a\"\n[fs]\nwrite = [\"/workspace/\"]\n";
        for (start, works) in [
            ("version = 1\n[task]\ndescription = \"d\"\n", true),
            (
                "version = 1\r\n  [task]  # one\r\ndescription = \"d\"\r\n",
                true,
            ),
            // A line that only looks like it, before and after the real one.
            (
                "version = 1\n[task]\ndescription = \"\"\"\n[task]\nkind = \"change\"\"\"\"\n",
                true,
            ),
            ("version = 1\n[ task ]\ndescription = \"d\"\n", false),
        ] {
            let text = format!("{start}{REST}");
            let before = TaskGrant::parse(text.as_bytes()).unwrap();
            let after = settle(text.clone(), Some(TaskKind::Review));
            assert_eq!(after.is_ok(), works, "{after:?}");
            let Ok(after) = after else { continue };
            let after = TaskGrant::parse(after.as_bytes()).unwrap();
            assert!(after.fs.write.is_empty());
            assert_eq!(after.task.description, before.task.description);
            // Said once is enough, and nothing overrules it.
            let said = format!("{start}kind = \"review\"\n{REST}");
            assert_eq!(settle(said.clone(), None), Ok(said.clone()));
            assert_eq!(
                settle(said.clone(), Some(TaskKind::Review)),
                Ok(said.clone())
            );
            assert!(settle(said, Some(TaskKind::Change)).is_err());
        }
    }

    #[test]
    fn lch19_only_the_two_words_are_an_answer() {
        for (typed, want) in [
            ("review\n", Some(TaskKind::Review)),
            ("\ny\nREVIEW!\n  change \n", Some(TaskKind::Change)),
            ("", None),
            ("\n", None),
        ] {
            assert_eq!(
                ask(&mut typed.as_bytes(), &mut Vec::new()).ok(),
                want,
                "{typed:?}"
            );
        }
    }
}
