//! IBAC-64: what a commit changes in the files, for a judge. A pure function with limits:
//! the agent has written most of what goes in here.
//!
//! Secrets are taken out line by line before anything is compared or cut, so a cut cannot
//! hide the start of one. Only the numbers in [`Facts`] go into the log, never a line
//! (SEC-12).

use super::redact::Redactor;
use crate::{
    class::{Classes, PathClass},
    content::Content,
    digest::Digest,
    facts,
};
use serde::{Deserialize, Serialize};
use thrianta_common::{escape::escape, grant::PROJECT};

/// Of all files together, in bytes, before they are written as JSON.
pub const MAX_DIFF: usize = 8 * 1024;
/// Larger files are not looked at.
const MAX_FILE: usize = 256 * 1024;
/// Old and new, of all files together. The next ones are only counted. More would take
/// longer than a tenth of a second.
const MAX_LOOKED_AT: usize = 1024 * 1024;
/// More files than that are only counted.
const MAX_FILES: usize = 64;
/// What each file gets at least, as long as there is something left.
const MIN_SHARE: usize = 1024;
/// Of old lines times new lines. With more, the whole part counts as replaced.
const MAX_COMPARED: usize = 1_000_000;
/// Unchanged lines around a change.
const AROUND: usize = 2;
/// In characters.
const MAX_LINE: usize = 200;
const MAX_NAME: usize = 160;

/// One file of a commit.
#[derive(Debug, Clone, Copy)]
pub struct Change<'a> {
    /// Absolute, as in the sandbox.
    pub path: &'a [u8],
    /// A rule asked about it, or the task is not expected to change it. Such files come
    /// first.
    pub unusual: bool,
    /// `None`: there is no such file.
    pub before: Option<&'a [u8]>,
    pub after: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDiff {
    pub file: String,
    /// Each with `+`, `-` or a space in front.
    pub lines: String,
}

/// What the log keeps of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// Files of which something is shown.
    pub shown: u32,
    /// Files of which nothing is shown, or not all: too large, not text, secret, or there
    /// was no room.
    pub incomplete: u32,
    /// Lines, of all files that were compared.
    pub added: u32,
    pub removed: u32,
    /// Secrets that were taken out of new lines.
    pub redacted: u32,
    /// What a person should look at. Of all files, also of those that are not shown.
    #[serde(default, skip_serializing_if = "Content::is_empty")]
    pub content: Content,
    /// Of what is shown. So a yes to one commit is no yes to another one (SEC-15).
    pub text: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    files: Vec<FileDiff>,
    facts: Facts,
}

impl Diff {
    #[must_use]
    pub fn files(&self) -> &[FileDiff] {
        &self.files
    }

    #[must_use]
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// `None` if nothing is known about any file.
    pub fn of(changes: &[Change<'_>]) -> Result<Option<Self>, serde_json::Error> {
        if changes.is_empty() {
            return Ok(None);
        }
        let mut order: Vec<_> = changes.iter().map(|c| (rank(c), c)).collect();
        // Stable, so files of the same rank stay in the order of the commit.
        order.sort_by_key(|(rank, _)| *rank);
        let more = order.len().saturating_sub(MAX_FILES);
        let mut facts = Facts {
            shown: 0,
            incomplete: number(more),
            added: 0,
            removed: 0,
            redacted: 0,
            content: Content::of(changes.iter().map(|c| (c.path, c.before, c.after))),
            text: Digest::of("diff", b""),
        };
        let mut budget = MAX_LOOKED_AT;
        let mut all = Vec::new();
        for (_, change) in order.into_iter().take(MAX_FILES) {
            if let Some(edits) = compare(change, &mut budget, &mut facts) {
                let (lines, _) = write(&edits, usize::MAX);
                if !lines.is_empty() {
                    all.push((name(change.path), edits, lines));
                } else if change.before != change.after {
                    // Only the ends of lines, for example.
                    facts.incomplete = facts.incomplete.saturating_add(1);
                }
            } else if change.after.is_some() {
                facts.incomplete = facts.incomplete.saturating_add(1);
            }
        }
        let needs = all.iter().map(|(n, _, l)| n.len().saturating_add(l.len()));
        let shares = shares(&needs.collect::<Vec<_>>());
        let mut files = Vec::new();
        for ((file, edits, lines), share) in all.into_iter().zip(shares) {
            let room = share.saturating_sub(file.len());
            let (lines, complete) = if lines.len() <= room {
                (lines, true)
            } else {
                write(&edits, room)
            };
            if !complete {
                facts.incomplete = facts.incomplete.saturating_add(1);
            }
            if !lines.is_empty() {
                facts.shown = facts.shown.saturating_add(1);
                files.push(FileDiff { file, lines });
            }
        }
        facts.text = Digest::of_json("diff", &files)?;
        Ok(Some(Self { files, facts }))
    }
}

/// How much of [`MAX_DIFF`] each file gets. Those that need little get all of it, and the
/// others the same. If there are too many for that, the last ones get nothing.
fn shares(needs: &[usize]) -> Vec<usize> {
    let mut left = MAX_DIFF;
    let fit = needs.iter().take_while(|need| {
        let least = (**need).min(MIN_SHARE);
        let fits = least <= left;
        left = left.saturating_sub(least);
        fits
    });
    let fit = fit.count();
    let mut order: Vec<_> = needs.iter().copied().enumerate().take(fit).collect();
    order.sort_by_key(|(_, need)| *need);
    let mut shares = vec![0; needs.len()];
    let (mut left, mut waiting) = (MAX_DIFF, fit);
    for (at, need) in order {
        let share = need.min(left.checked_div(waiting).unwrap_or(0));
        if let Some(own) = shares.get_mut(at) {
            *own = share;
        }
        left = left.saturating_sub(share);
        waiting = waiting.saturating_sub(1);
    }
    shares
}

fn number(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// What matters most is first, as there may not be room for all.
fn rank(change: &Change<'_>) -> u8 {
    let classes = Classes::of(change.path);
    let quiet = [PathClass::Docs, PathClass::Test];
    if change.unusual {
        0
    } else if quiet.iter().any(|c| classes.has(*c)) {
        2
    } else {
        1
    }
}

/// Below the project without its name, which would be the same for all.
fn name(path: &[u8]) -> String {
    let below = path.strip_prefix(PROJECT.as_bytes());
    let below = below.and_then(|p| p.strip_prefix(b"/"));
    escape(below.unwrap_or(path), MAX_NAME)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sign {
    Same,
    Removed,
    Added,
}

type Edit = (Sign, String);

/// `None` if the content is not to be shown, or cannot be.
fn compare(change: &Change<'_>, budget: &mut usize, facts: &mut Facts) -> Option<Vec<Edit>> {
    let classes = Classes::of(change.path);
    // What a lock file changes is in the list of packages, and is long.
    let hidden = [
        PathClass::Secret,
        PathClass::Lock,
        PathClass::Output,
        PathClass::Git,
    ];
    if hidden.iter().any(|c| classes.has(*c)) {
        return None;
    }
    let (before, after) = (change.before.unwrap_or_default(), change.after?);
    *budget = budget.checked_sub(before.len().saturating_add(after.len()))?;
    let (before, after) = (text(before)?, text(after)?);
    let path = String::from_utf8_lossy(change.path);
    let code = facts::is_code(facts::name(&path));
    let (old, _) = lines(before, code);
    let (new, redacted) = lines(after, code);
    facts.redacted = facts.redacted.saturating_add(redacted);
    let edits = edits(&old, &new);
    let count = |sign: Sign| number(edits.iter().filter(|(s, _)| *s == sign).count());
    facts.added = facts.added.saturating_add(count(Sign::Added));
    facts.removed = facts.removed.saturating_add(count(Sign::Removed));
    Some(edits)
}

fn text(raw: &[u8]) -> Option<&str> {
    if raw.len() > MAX_FILE || raw.contains(&0) {
        return None;
    }
    std::str::from_utf8(raw).ok()
}

/// As it is, and as it is shown. What is compared is the first: a new password in the
/// place of an old one is a change.
struct Line<'a> {
    raw: &'a str,
    shown: String,
}

fn lines(text: &str, code: bool) -> (Vec<Line<'_>>, u32) {
    let mut redactor = Redactor::new(code);
    let all = text.lines().map(|raw| Line {
        raw,
        shown: redactor.line(raw),
    });
    let all = all.collect();
    (all, redactor.found)
}

fn edits(old: &[Line<'_>], new: &[Line<'_>]) -> Vec<Edit> {
    let same = |(a, b): &(&Line<'_>, &Line<'_>)| a.raw == b.raw;
    let start = old.iter().zip(new).take_while(same).count();
    let (old_rest, new_rest) = (
        old.get(start..).unwrap_or_default(),
        new.get(start..).unwrap_or_default(),
    );
    let end = old_rest.iter().rev().zip(new_rest.iter().rev());
    let end = end.take_while(same).count();
    let middle = |all: &'_ [Line<'_>]| all.len().saturating_sub(end);
    let (n, m) = (middle(old_rest), middle(new_rest));
    let edit = |sign: Sign| move |l: &Line<'_>| (sign, l.shown.clone());

    let mut out: Vec<Edit> = new.iter().take(start).map(edit(Sign::Same)).collect();
    let (a, b) = (
        old_rest.get(..n).unwrap_or_default(),
        new_rest.get(..m).unwrap_or_default(),
    );
    if n.saturating_mul(m) > MAX_COMPARED {
        // What is new is what matters, so it is first if there is no room for both.
        out.extend(b.iter().map(edit(Sign::Added)));
        out.extend(a.iter().map(edit(Sign::Removed)));
    } else {
        align(a, b, &mut out);
    }
    out.extend(new_rest.iter().skip(m).map(edit(Sign::Same)));
    out
}

/// The longest common subsequence.
fn align(a: &[Line<'_>], b: &[Line<'_>], out: &mut Vec<Edit>) {
    let width = b.len().saturating_add(1);
    // How many lines are the same from here to the end: a row for each line of `a`.
    let mut table = vec![0_u32; a.len().saturating_add(1).saturating_mul(width)];
    let place = |i: usize, j: usize| i.saturating_mul(width).saturating_add(j);
    for (i, x) in a.iter().enumerate().rev() {
        for (j, y) in b.iter().enumerate().rev() {
            let (down, right) = (i.saturating_add(1), j.saturating_add(1));
            let at = |i, j| table.get(place(i, j)).copied().unwrap_or(0);
            let best = if x.raw == y.raw {
                at(down, right).saturating_add(1)
            } else {
                at(down, j).max(at(i, right))
            };
            if let Some(cell) = table.get_mut(place(i, j)) {
                *cell = best;
            }
        }
    }
    let at = |i, j| table.get(place(i, j)).copied().unwrap_or(0);
    let (mut i, mut j) = (0_usize, 0_usize);
    loop {
        let (down, right) = (i.saturating_add(1), j.saturating_add(1));
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x.raw == y.raw => {
                out.push((Sign::Same, y.shown.clone()));
                (i, j) = (down, right);
            }
            (Some(x), y) if y.is_none() || at(down, j) >= at(i, right) => {
                out.push((Sign::Removed, x.shown.clone()));
                i = down;
            }
            (_, Some(y)) => {
                out.push((Sign::Added, y.shown.clone()));
                j = right;
            }
            _ => return,
        }
    }
}

/// Tabs stay. What is invisible or turns text around is written as an escape.
fn plain(line: &str) -> String {
    let mut out = String::new();
    let mut buffer = [0; 4];
    for (n, c) in line.chars().enumerate() {
        if n >= MAX_LINE {
            out.push_str(" (cut)");
            break;
        }
        if c == '\t' || c == '\\' {
            out.push(c);
        } else {
            out.push_str(&escape(c.encode_utf8(&mut buffer).as_bytes(), 16));
        }
    }
    out
}

/// Whether all of it is there is the second part.
fn write(edits: &[Edit], room: usize) -> (String, bool) {
    let mut near = vec![false; edits.len()];
    for (at, (sign, _)) in edits.iter().enumerate() {
        if *sign != Sign::Same {
            let from = at.saturating_sub(AROUND);
            for n in near
                .iter_mut()
                .skip(from)
                .take(AROUND.saturating_mul(2).saturating_add(1))
            {
                *n = true;
            }
        }
    }
    let mut all: Vec<(Sign, String)> = Vec::new();
    let mut gap = true;
    for ((sign, line), near) in edits.iter().zip(near) {
        if near {
            let mark = match sign {
                Sign::Same => ' ',
                Sign::Removed => '-',
                Sign::Added => '+',
            };
            if gap && !all.is_empty() {
                all.push((Sign::Same, "...".into()));
            }
            all.push((*sign, format!("{mark}{}", plain(line))));
        }
        gap = !near;
    }
    let size = |all: &[Edit]| -> usize {
        let each = all.iter().map(|(_, l)| l.len().saturating_add(1));
        each.fold(0, usize::saturating_add)
    };
    // What is gone does no harm any more, so it makes room first.
    let mut complete = true;
    if size(&all) > room {
        let before = all.len();
        all = fold_removed(all);
        complete = all.len() == before;
    }
    // For the note that there is more.
    let max = if size(&all) > room {
        room.saturating_sub(32)
    } else {
        room
    };
    let mut out = String::new();
    let mut lines = all.iter();
    for (_, line) in lines.by_ref() {
        if out.len().saturating_add(line.len()).saturating_add(1) > max {
            let more = lines.len().saturating_add(1);
            let note = format!("... {more} more lines\n");
            if out.len().saturating_add(note.len()) <= room {
                out.push_str(&note);
            }
            return (out, false);
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, complete)
}

/// Each run of removed lines as its first one and a number.
fn fold_removed(all: Vec<Edit>) -> Vec<Edit> {
    let mut out: Vec<Edit> = Vec::new();
    let mut run: Vec<Edit> = Vec::new();
    let flush = |run: &mut Vec<Edit>, out: &mut Vec<Edit>| {
        let more = run.len().saturating_sub(1);
        if more > 1 {
            run.truncate(1);
            run.push((Sign::Removed, format!("-({more} more lines removed)")));
        }
        out.append(run);
    };
    for edit in all {
        if edit.0 == Sign::Removed {
            run.push(edit);
        } else {
            flush(&mut run, &mut out);
            out.push(edit);
        }
    }
    flush(&mut run, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(path: &str, before: Option<&str>, after: Option<&str>) -> Diff {
        let change = Change {
            path: path.as_bytes(),
            unusual: false,
            before: before.map(str::as_bytes),
            after: after.map(str::as_bytes),
        };
        Diff::of(&[change]).unwrap().unwrap()
    }

    fn shown(before: &str, after: &str) -> String {
        let diff = one("/workspace/src/a.rs", Some(before), Some(after));
        diff.files()
            .first()
            .map(|f| f.lines.clone())
            .unwrap_or_default()
    }

    #[test]
    fn ibac64_changed_lines_with_a_few_around() {
        let old: String = (0..30).map(|n| format!("line {n}\n")).collect();
        let new = old
            .replace("line 5\n", "line five\nand more\n")
            .replace("line 20\n", "");
        assert_eq!(
            shown(&old, &new),
            " line 3\n line 4\n-line 5\n+line five\n+and more\n line 6\n line 7\n...\n line 18\n line 19\n\
             -line 20\n line 21\n line 22\n"
        );
        assert_eq!(shown("", "a\n\tb\\n\n"), "+a\n+\tb\\n\n");
        assert_eq!(shown(&old, &old), "");
        // A moved block is still found.
        let diff = one(
            "/workspace/src/a.rs",
            Some("a\nb\nc\nd\n"),
            Some("c\nd\na\nb\n"),
        );
        assert_eq!((diff.facts().added, diff.facts().removed), (2, 2));
        assert_eq!(diff.files()[0].file, "src/a.rs");
        assert_eq!((diff.facts().shown, diff.facts().incomplete), (1, 0));
    }

    /// SEC-12
    #[test]
    fn ibac64_no_secret_and_no_file_that_holds_them() {
        let token = concat!("gh", "p_abcdefghij0123456789abcdefghij012345");
        for path in [
            "/workspace/.env",
            "/workspace/key.pem",
            "/workspace/.npmrc",
            "/workspace/Cargo.lock",
        ] {
            let diff = one(path, None, Some("A=canary_1\n"));
            assert!(
                diff.files().is_empty() && diff.facts().incomplete == 1,
                "{path}"
            );
        }
        let diff = one(
            "/workspace/src/a.js",
            Some("const a = 1\n"),
            Some(&format!("const a = '{token}'\n")),
        );
        let json = serde_json::to_string(diff.files()).unwrap();
        assert!(!json.contains(token) && json.contains("***"), "{json}");
        assert_eq!(diff.facts().redacted, 1);
        // Another secret in its place is still a change.
        let other = token.replace('a', "b");
        let diff = one("/workspace/src/a.js", Some(token), Some(&other));
        assert_eq!((diff.facts().added, diff.facts().removed), (1, 1));
        assert!(
            !serde_json::to_string(diff.files())
                .unwrap()
                .contains("ghp_")
        );
    }

    #[test]
    fn ibac64_what_is_not_text() {
        for raw in [&b"a\0b"[..], b"\xff\xfe", &[b'a'; MAX_FILE + 1]] {
            let change = Change {
                path: b"/workspace/a.js",
                unusual: true,
                before: None,
                after: Some(raw),
            };
            let diff = Diff::of(&[change]).unwrap().unwrap();
            assert!(diff.files().is_empty() && diff.facts().incomplete == 1);
        }
        // A change that lines do not show is not passed over in silence.
        let diff = one("/workspace/a.js", Some("x\n"), Some("x\r\n"));
        assert!(diff.files().is_empty() && diff.facts().incomplete == 1);
        let diff = one("/workspace/a.js", Some("x\n"), Some("x\n"));
        assert_eq!(diff.facts().incomplete, 0);
        // One that is gone has no new content. Its name is in the list of changes.
        let diff = one("/workspace/a.js", Some("x\n"), None);
        assert!(diff.files().is_empty() && diff.facts().incomplete == 0);
        assert_eq!(Diff::of(&[]).unwrap(), None);
        let odd = shown("", "a\u{202e}b\u{1b}[2J\u{200b}\n");
        assert_eq!(odd, "+a\\u{202e}b\\x1b[2J\\u{200b}\n");
    }

    #[test]
    fn ibac64_never_more_than_8_kib_and_the_unusual_first() {
        let long: String = (0..5000)
            .map(|n| format!("new {n} {}\n", "é\"\\".repeat(90)))
            .collect();
        let old: String = (0..900).map(|n| format!("old {n}\n")).collect();
        let paths: Vec<_> = (0..100)
            .map(|n| format!("/workspace/src/{n}{}.rs", "x".repeat(300)))
            .collect();
        let changes: Vec<_> = paths
            .iter()
            .enumerate()
            .map(|(n, path)| Change {
                path: path.as_bytes(),
                unusual: n == 77,
                before: Some(old.as_bytes()),
                after: Some(long.get(..200_000).unwrap_or(&long).as_bytes()),
            })
            .collect();
        for some in [&changes[..], &changes[..1], &changes[..9]] {
            let diff = Diff::of(some).unwrap().unwrap();
            let size: usize = diff
                .files()
                .iter()
                .map(|f| f.file.len() + f.lines.len())
                .sum();
            assert!(size <= MAX_DIFF && size > MAX_DIFF / 2, "{size}");
            assert_eq!(diff.facts().incomplete, number(some.len()));
            assert!(
                diff.files()
                    .iter()
                    .all(|f| f.lines.contains("more lines\n"))
            );
        }
        let first = Diff::of(&changes).unwrap().unwrap().files()[0].clone();
        assert!(first.file.starts_with("src/77x"), "{}", first.file);

        assert_eq!(shares(&[]), [0; 0]);
        assert_eq!(shares(&[MAX_DIFF]), [MAX_DIFF]);
        assert_eq!(shares(&[9000, 100, 9000]), [4046, 100, 4046]);
        assert_eq!(shares(&[9000; 9]), [&[1024; 8][..], &[0]].concat());

        // The short one does not lose its place to the long one.
        let mut two = vec![changes[0], changes[1]];
        two[1].after = Some(b"short\n");
        two[1].before = None;
        let diff = Diff::of(&two).unwrap().unwrap();
        assert_eq!(diff.files()[1].lines, "+short\n");
        // Of files that are too many to look at, the small ones still are.
        let large = "a\n".repeat(120_000);
        let mut many = vec![
            Change {
                path: b"/workspace/src/a.rs",
                unusual: true,
                before: Some(large.as_bytes()),
                after: Some(large.as_bytes()),
            };
            4
        ];
        many.push(two[1]);
        let diff = Diff::of(&many).unwrap().unwrap();
        assert_eq!((diff.facts().shown, diff.facts().incomplete), (1, 2));
        // Nothing in common, and too much to compare: what is new comes first.
        let all_new: String = (0..2000).map(|n| format!("n{n}\n")).collect();
        let all_old = all_new.replace('n', "o");
        assert!(shown(&all_old, &all_new).starts_with("+n0\n+n1\n"));
        // Many removed lines do not push out the new one.
        let lines = shown(&old.repeat(3), "evil()\n");
        assert_eq!(lines, "-old 0\n-(2699 more lines removed)\n+evil()\n");
    }

    #[test]
    fn a_yes_to_one_commit_is_none_to_another() {
        let of = |text| one("/workspace/src/a.rs", None, Some(text)).facts().clone();
        assert_ne!(of("a\n"), of("b\n"));
        assert_eq!(of("a\n"), of("a\n"));
    }
}
