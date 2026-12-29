//! CMT-10: shows the changes and asks. All of them are applied, or none.

use crate::{
    read::{Change, Kind},
    review::{Review, Topic, Warning},
};
use rustix::{
    fs::FileType,
    termios::{QueueSelector, tcflush},
};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::File,
    io::{self, Read as _, Write as _},
    path::Path,
};
use thrianta_common::escape::escape;
use thrianta_run::tree;

/// Longest path that is printed. The kernel's limit, with room for escapes.
const MAX_PATH: usize = 16 * 1024;

pub trait Ask {
    fn show(&mut self, text: &str) -> io::Result<()>;
    /// Anything but a clear yes is a no.
    fn yes(&mut self, question: &str) -> io::Result<bool>;
}

/// The terminal of the user, whatever the output of this program goes to. A
/// sandbox never has it (LCH-10), so no agent in one can answer (DMN-14).
pub struct Terminal(File);

impl Terminal {
    pub fn open() -> io::Result<Self> {
        File::options()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map(Self)
    }
}

impl Ask for Terminal {
    fn show(&mut self, text: &str) -> io::Result<()> {
        self.0.write_all(text.as_bytes())
    }

    fn yes(&mut self, question: &str) -> io::Result<bool> {
        self.show(question)?;
        // What was typed or pasted before the question is no answer to it.
        tcflush(&self.0, QueueSelector::IFlush)?;
        // A terminal gives one line at a time.
        let mut line = [0u8; 256];
        let n = self.0.read(&mut line)?;
        Ok(is_yes(line.get(..n).unwrap_or_default()))
    }
}

fn is_yes(line: &[u8]) -> bool {
    line.ends_with(b"\n") && line.trim_ascii().eq_ignore_ascii_case(b"yes")
}

/// `upper` is where the user can read the changes.
pub fn confirm(
    review: &Review,
    project: &Path,
    upper: &Path,
    to: &mut dyn Ask,
) -> io::Result<bool> {
    let show = |path: &[u8]| escape(path, MAX_PATH);
    let (project, upper) = (show(tree::bytes(project)), show(tree::bytes(upper)));
    let all = review.changes.len();
    let mut text = format!("Changes to {project}:\n\n");
    for c in &review.changes {
        let _ = writeln!(text, "  {}", line(c));
    }
    to.show(&text)?;

    for (why, those) in groups(&review.warnings) {
        let mut text = format!("\n{}:\n\n", heading(those.len(), why));
        for w in &those {
            let path = show(&w.path);
            let _ = match w.topic {
                Topic::Secret => writeln!(text, "  {path}: {}", w.why),
                _ => writeln!(text, "  {path}"),
            };
        }
        let _ = writeln!(text, "\nRead them first, in {upper}");
        to.show(&text)?;
        if !to.yes("Is that all right? Type yes, or press Enter to apply nothing: ")? {
            return Ok(false);
        }
    }
    let what = if all == 1 {
        "this 1 change".to_owned()
    } else {
        format!("all {all} changes")
    };
    to.yes(&format!(
        "\nApply {what} to {project}? Type yes, or press Enter to apply nothing: "
    ))
}

/// What is asked about together: the same reason, or any secret. Without that,
/// an agent could ask until nobody reads the question any more.
fn groups(warnings: &[Warning]) -> BTreeMap<&str, Vec<&Warning>> {
    let mut all: BTreeMap<&str, Vec<&Warning>> = BTreeMap::new();
    for w in warnings {
        let key = if w.topic == Topic::Secret {
            "may be a secret"
        } else {
            &w.why
        };
        all.entry(key).or_default().push(w);
    }
    all
}

/// "Can make your computer run something (.git/hooks), 2 in all"
fn heading(count: usize, why: &str) -> String {
    let mut rest = why.chars();
    let first = rest.next().map(|c| c.to_ascii_uppercase());
    let first = first.map(String::from).unwrap_or_default();
    format!("{first}{}, {count} in all", rest.as_str())
}

fn line(c: &Change) -> String {
    let what = match (&c.kind, c.was) {
        (Kind::Deleted, _) => "deleted",
        (_, None) => "added",
        (Kind::File { .. }, Some(FileType::RegularFile))
        | (Kind::Symlink { .. }, Some(FileType::Symlink)) => "changed",
        // Something else is there afterwards.
        _ => "replaced",
    };
    let directory = matches!(c.kind, Kind::Directory { .. })
        || c.kind == Kind::Deleted && c.was == Some(FileType::Directory);
    let end = if directory { "/" } else { "" };
    let note = match &c.kind {
        Kind::File { mode, .. } if mode & 0o111 != 0 => "  (can be run)".to_owned(),
        Kind::Symlink { target } => format!("  (link to {})", escape(target, MAX_PATH)),
        _ => String::new(),
    };
    format!("{what:8}  {}{end}{note}", escape(&c.path, MAX_PATH))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Says yes this often, and keeps what was shown.
    struct Person(usize, String);

    impl Ask for Person {
        fn show(&mut self, text: &str) -> io::Result<()> {
            self.1.push_str(text);
            Ok(())
        }
        fn yes(&mut self, question: &str) -> io::Result<bool> {
            self.show(question)?;
            self.1.push_str("[?]\n");
            let left = self.0.checked_sub(1);
            self.0 = left.unwrap_or(0);
            Ok(left.is_some())
        }
    }

    fn file(path: &str, mode: u32) -> Change {
        Change {
            path: path.into(),
            kind: Kind::File {
                size: 1,
                mode,
                sha256: [0; 32],
            },
            was: None,
        }
    }

    fn warning(topic: Topic, path: &str, why: &str) -> Warning {
        Warning {
            topic,
            path: path.into(),
            why: why.into(),
        }
    }

    fn ask(review: &Review, yes: usize) -> (bool, String) {
        let mut person = Person(yes, String::new());
        let answer = confirm(review, Path::new("/p"), Path::new("/s/upper"), &mut person);
        (answer.unwrap(), person.1)
    }

    #[test]
    fn cmt10_nothing_without_a_yes() {
        let review = Review {
            changes: vec![file("a", 0o644)],
            warnings: vec![],
        };
        let (yes, text) = ask(&review, 0);
        assert!(!yes);
        assert_eq!(text.matches("[?]").count(), 1);
        assert!(text.contains("Apply this 1 change to /p?"), "{text}");
        assert!(ask(&review, 1).0);
    }

    #[test]
    fn cmt10_each_kind_of_warning_needs_its_own_yes() {
        let runs = "can make your computer run something (.git/hooks)";
        let review = Review {
            changes: vec![file("a", 0o755), file("b", 0o644)],
            warnings: vec![
                warning(Topic::Runs, ".git/hooks/x", runs),
                warning(Topic::Secret, "b", "line 1 looks like a token"),
                warning(Topic::Runs, ".git/hooks/y", runs),
                warning(Topic::Secret, "b", "line 9 looks like a token"),
                warning(Topic::Grant, "g", "is the grant"),
            ],
        };
        for yes in 0..4 {
            let (answer, text) = ask(&review, yes);
            assert!(!answer, "{yes}");
            // It stops at the first no.
            assert_eq!(text.matches("[?]").count(), yes + 1);
        }
        let (answer, text) = ask(&review, 4);
        assert!(answer);
        for part in [
            "\nCan make your computer run something (.git/hooks), 2 in all:\n",
            "\nMay be a secret, 2 in all:\n",
            "added     a  (can be run)",
            "/hooks/y\n",
            "b: line 9",
            "/s/upper",
            "all 2",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    #[test]
    fn lines_say_what_happens() {
        let change = |kind, was| Change {
            path: b"x".to_vec(),
            kind,
            was,
        };
        let link = Kind::Symlink {
            target: b"\x1b[2J".to_vec(),
        };
        let dir = Some(FileType::Directory);
        for (c, expected) in [
            (change(Kind::Deleted, dir), "deleted   x/"),
            (
                change(Kind::Directory { mode: 0o755 }, None),
                "added     x/",
            ),
            (change(link, dir), "replaced  x  (link to \\x1b[2J)"),
        ] {
            assert_eq!(line(&c), expected);
        }
        let mut c = file("a\x1b[1A", 0o644);
        c.was = Some(FileType::RegularFile);
        assert_eq!(line(&c), "changed   a\\x1b[1A");
    }

    #[test]
    fn only_a_clear_yes_is_one() {
        for line in ["yes\n", " YES \n", "Yes\r\n"] {
            assert!(is_yes(line.as_bytes()), "{line:?}");
        }
        for line in ["", "\n", "y\n", "yes", "yes yes\n", "no\n", "yes?\n"] {
            assert!(!is_yes(line.as_bytes()), "{line:?}");
        }
    }
}
