//! What changed in a file, line by line, for people to read (CMT-10).

use std::fmt::Write as _;
use thrianta_common::{escape::escape, redact};

/// Of the lines between the first and the last change, before times after. Beyond that, all
/// of them count as replaced.
const MAX_WORK: usize = 4_000_000;
/// Around a change.
const CONTEXT: usize = 3;
const MAX_LINE: usize = 400;
/// Looked at for secrets, so that one is found that goes on after what is shown.
const MAX_LOOK: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    Same(usize),
    Gone(usize),
    New(usize),
}

/// No text: a diff of it would say nothing.
#[must_use]
pub fn is_binary(raw: &[u8]) -> bool {
    raw.iter().take(8000).any(|b| *b == 0)
}

/// As `diff -u` shows it, escaped, and at most `max` lines of it. The number is of the lines
/// that are missing. Of secrets, on both sides, only the place is shown (SEC-12).
#[must_use]
pub fn changes(before: &[u8], after: &[u8], max: usize) -> (String, usize) {
    if is_binary(before) || is_binary(after) {
        return ("  (not a text)\n".into(), 0);
    }
    let (old, new) = (lines(before), lines(after));
    let all = compare(&old, &new);
    let changed: Vec<bool> = all.iter().map(|l| !matches!(l, Line::Same(_))).collect();
    let near = |n: usize| {
        let from = n.saturating_sub(CONTEXT);
        let to = n.saturating_add(CONTEXT).saturating_add(1).min(all.len());
        changed.get(from..to).is_some_and(|c| c.contains(&true))
    };
    let keys = [redact::keys(&old), redact::keys(&new)];
    let mut out = String::new();
    let (mut shown, mut left, mut gap) = (0usize, 0usize, true);
    for (n, line) in all.iter().enumerate() {
        if !near(n) {
            gap = true;
            continue;
        }
        if shown >= max {
            left = left.saturating_add(1);
            continue;
        }
        let (sign, number, text) = match *line {
            Line::Same(at) => (' ', at, new.get(at)),
            Line::New(at) => ('+', at, new.get(at)),
            Line::Gone(at) => ('-', at, old.get(at)),
        };
        if std::mem::take(&mut gap) {
            let _ = writeln!(out, "  line {}", number.saturating_add(1));
        }
        let side = usize::from(sign != '-');
        let in_a_key = keys.get(side).and_then(|k| k.get(number)) == Some(&true);
        let text = if in_a_key {
            "(a part of a private key)".into()
        } else {
            without_secrets(text.copied().unwrap_or_default())
        };
        let _ = writeln!(out, "  {sign} {text}");
        shown = shown.saturating_add(1);
    }
    (out, left)
}

fn without_secrets(line: &[u8]) -> String {
    let look = line.get(..MAX_LOOK).unwrap_or(line);
    let masked = redact::mask_line(look);
    let mut text = escape(&masked, MAX_LINE);
    if look.len() < line.len() && masked.len() <= MAX_LINE {
        text.push('…');
    }
    text
}

/// Without the end of each line. One that is missing at the end of the file is no change
/// that this shows.
pub(crate) fn lines(raw: &[u8]) -> Vec<&[u8]> {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(|b| *b == b'\n').collect()
}

fn compare(old: &[&[u8]], new: &[&[u8]]) -> Vec<Line> {
    let start = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let (rest_old, rest_new) = (
        old.get(start..).unwrap_or_default(),
        new.get(start..).unwrap_or_default(),
    );
    let same = |(a, b): &(&&[u8], &&[u8])| a == b;
    let ends = rest_old.iter().rev().zip(rest_new.iter().rev());
    let end = ends.take_while(same).count();
    let cut = |all: &[&[u8]]| all.len().saturating_sub(end);
    let (a, b) = (
        rest_old.get(..cut(rest_old)).unwrap_or_default(),
        rest_new.get(..cut(rest_new)).unwrap_or_default(),
    );
    let mut out: Vec<Line> = (0..start).map(Line::Same).collect();
    middle(a, b, start, &mut out);
    let from = new.len().saturating_sub(end);
    out.extend((from..new.len()).map(Line::Same));
    out
}

/// The longest common part, by the usual table.
fn middle(a: &[&[u8]], b: &[&[u8]], start: usize, out: &mut Vec<Line>) {
    let at = |n: usize| start.saturating_add(n);
    let width = b.len().saturating_add(1);
    let size = a.len().saturating_add(1).saturating_mul(width);
    if a.is_empty() || b.is_empty() || size > MAX_WORK {
        out.extend((0..a.len()).map(|n| Line::Gone(at(n))));
        out.extend((0..b.len()).map(|n| Line::New(at(n))));
        return;
    }
    // table[i * width + j]: how many lines a[i..] and b[j..] have in common.
    let mut table = vec![0u32; size];
    let cell = |i: usize, j: usize| i.saturating_mul(width).saturating_add(j);
    let get = |t: &[u32], i: usize, j: usize| t.get(cell(i, j)).copied().unwrap_or(0);
    for (i, x) in a.iter().enumerate().rev() {
        for (j, y) in b.iter().enumerate().rev() {
            let (down, right) = (i.saturating_add(1), j.saturating_add(1));
            let n = if x == y {
                get(&table, down, right).saturating_add(1)
            } else {
                get(&table, down, j).max(get(&table, i, right))
            };
            if let Some(c) = table.get_mut(cell(i, j)) {
                *c = n;
            }
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let (down, right) = (i.saturating_add(1), j.saturating_add(1));
        if i < a.len() && j < b.len() && a.get(i) == b.get(j) {
            out.push(Line::Same(at(j)));
            (i, j) = (down, right);
        } else if i < a.len() && (j >= b.len() || get(&table, down, j) >= get(&table, i, right)) {
            out.push(Line::Gone(at(i)));
            i = down;
        } else {
            out.push(Line::New(at(j)));
            j = right;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmt10_changes_are_shown_as_they_are() {
        let of = |a: &str, b: &str| changes(a.as_bytes(), b.as_bytes(), 100).0;
        assert_eq!(
            of("a\nb\nc\n", "a\nx\nc\n"),
            "  line 1\n    a\n  - b\n  + x\n    c\n"
        );
        assert_eq!(of("", "a\n"), "  line 1\n  + a\n");
        assert_eq!(of("a\n", ""), "  line 1\n  - a\n");
        assert_eq!(of("a\n", "a\n"), "");
        // Two places, and nothing in between.
        let old: String = (1..=30).map(|n| format!("{n}\n")).collect();
        let new = old.replace("\n5\n", "\nfive\n").replace("\n25\n", "\n");
        let shown = of(&old, &new);
        assert_eq!(shown.matches("  line ").count(), 2, "{shown}");
        assert!(shown.contains("  - 5\n  + five\n") && shown.contains("  - 25\n"));
        assert!(!shown.contains("    15\n"));
        // SEC-14: nothing acts on the terminal.
        let shown = of("", "\x1b[2K\rrm -rf /\u{202e}\n");
        assert!(
            shown.is_ascii() && !shown.contains(['\x1b', '\r']),
            "{shown}"
        );
        assert_eq!(changes(b"\0", b"x", 5).0, "  (not a text)\n");
    }

    /// What was removed and what is around a change are shown, too.
    #[test]
    fn cmt10_no_secrets_on_either_side() {
        let of = |a: &str, b: &str| changes(a.as_bytes(), b.as_bytes(), 100).0;
        let row = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        let kind = format!("PRIVATE {}", "KEY");
        let key = format!("-----BEGIN {kind}-----\n{row}\n-----END {kind}-----\n");
        let all = "PASSWORD=same1234\n";
        let shown = of(
            &format!("{all}{key}TOKEN=old12345\n"),
            &format!("{all}TOKEN=new12345\nx\n"),
        );
        for secret in ["same1234", "old12345", "new12345", row] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(
            shown.contains("    PASSWORD=***\n") && shown.contains("  - TOKEN=***\n"),
            "{shown}"
        );
        assert!(
            shown.contains("  - (a part of a private key)\n") && shown.contains("  + x\n"),
            "{shown}"
        );
        // One that ends far behind what is shown.
        let shown = of("", &format!("t = ghp_{}\n", "a1B2".repeat(5000)));
        assert_eq!(shown, "  line 1\n  + t = ***…\n");
    }

    #[test]
    fn cmt10_long_ones_say_how_much_is_missing() {
        let new: String = (0..1000).map(|n| format!("{n}\n")).collect();
        let (shown, left) = changes(b"", new.as_bytes(), 10);
        assert_eq!((shown.lines().count(), left), (11, 990));
        // Too large for the table: everything is replaced, and it takes no time.
        let many = |c: &str| format!("{c}\n").repeat(100_000);
        let (_, left) = changes(many("a").as_bytes(), many("b").as_bytes(), 10);
        assert_eq!(left, 199_990);
    }

    /// Whatever it says, the lines of both sides are complete and in order.
    #[test]
    fn cmt10_no_line_is_lost() {
        let mut n: u32 = 7;
        let mut random = |max: u32| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (n >> 16 & 0x7fff) % max.max(1)
        };
        for _ in 0..500 {
            let mut side = || -> Vec<Vec<u8>> {
                let len = random(12);
                (0..len)
                    .map(|_| vec![b'a' + u8::try_from(random(4)).unwrap()])
                    .collect()
            };
            let (a, b) = (side(), side());
            let refs = |s: &[Vec<u8>]| -> Vec<usize> { (0..s.len()).collect() };
            let (x, y): (Vec<&[u8]>, Vec<&[u8]>) = (
                a.iter().map(Vec::as_slice).collect(),
                b.iter().map(Vec::as_slice).collect(),
            );
            let all = compare(&x, &y);
            let new: Vec<usize> = all
                .iter()
                .filter_map(|l| match l {
                    Line::Same(n) | Line::New(n) => Some(*n),
                    Line::Gone(_) => None,
                })
                .collect();
            assert_eq!(new, refs(&b));
            let gone = all.iter().filter(|l| matches!(l, Line::Gone(_))).count();
            let same = all.iter().filter(|l| matches!(l, Line::Same(_))).count();
            assert_eq!(gone + same, a.len());
        }
    }
}
