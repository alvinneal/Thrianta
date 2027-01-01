//! LCH-10: what the sandbox prints, made safe for the user's terminal.
//!
//! A terminal does more than draw. Escape sequences can fill the clipboard,
//! start a printer, or make the terminal type an answer, which a shell then
//! reads as input. This passes text and an allowlist of drawing sequences, and
//! drops everything else, also what it does not know.
//!
//! Full-screen programs need some answers: where the cursor is, what the
//! terminal can do, and its colours. These three questions pass if the caller
//! has said how many. Their answers hold numbers only, and nothing that the
//! sandbox has chosen, other than the place of the cursor.

use crate::escape::escape;
use std::{collections::BTreeSet, fmt::Write as _};

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;
/// Cancel a sequence, on every terminal.
const CANCEL: [u8; 2] = [0x18, 0x1a];
/// Longest control sequence that is passed on.
const MAX_CSI: usize = 256;
/// Bytes of a title that are looked at, and characters that are shown.
const MAX_OSC: usize = 1024;
const MAX_TITLE: usize = 100;
/// Highest number in a sequence. Some terminals really repeat a character two
/// billion times when told to.
const MAX_NUMBER: u32 = 65_535;

/// Private modes a program may switch: cursor, scrolling, the second screen,
/// mouse, focus, pasting and synchronized drawing.
const MODES: [u16; 22] = [
    1, 6, 7, 12, 25, 45, 47, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1007, 1015, 1016, 1047, 1048,
    1049, 2004, 2026,
];
/// Those that are on when a terminal starts.
const ON_AT_START: [u16; 2] = [7, 25];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Text,
    Escape,
    /// After `ESC (` and the like: one more byte names a character set.
    Charset(u8),
    /// An escape sequence that is dropped, up to its last byte.
    Skip,
    Csi,
    Osc,
    /// DCS, APC, PM and SOS: dropped, up to `ESC \`.
    Dropped,
    /// Saw ESC inside one of the last two.
    End {
        osc: bool,
    },
}

#[derive(Debug)]
pub struct Filter {
    state: State,
    /// The sequence so far. Nothing of it is passed on before it is complete.
    seq: Vec<u8>,
    /// Start of a character of several bytes.
    partial: Vec<u8>,
    /// Modes that differ from how a terminal starts.
    changed: BTreeSet<u16>,
    /// Keyboard settings the program has stacked up.
    keyboard: u32,
    other_keys: bool,
    /// How many questions may still pass. None at the start. The caller must
    /// be sure that the answers reach the sandbox, and nobody else.
    pub questions: u32,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            state: State::Text,
            seq: Vec::new(),
            partial: Vec::new(),
            changed: BTreeSet::new(),
            keyboard: 0,
            other_keys: false,
            questions: 0,
        }
    }
}

impl Filter {
    /// Appends to `out` what may be printed. Input can be cut anywhere.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for b in input {
            self.byte(*b, out);
        }
    }

    /// What undoes the modes that the program left on. For the end, also when
    /// the program was killed.
    #[must_use]
    pub fn reset(&self) -> Vec<u8> {
        let mut s = String::new();
        for m in &self.changed {
            let end = if ON_AT_START.contains(m) { 'h' } else { 'l' };
            let _ = write!(s, "\x1b[?{m}{end}");
        }
        if self.keyboard > 0 {
            let _ = write!(s, "\x1b[<{}u", self.keyboard);
        }
        if self.other_keys {
            s.push_str("\x1b[>4m");
        }
        // Colours and character set.
        s.push_str("\x1b[0m\x1b(B\x0f");
        s.into_bytes()
    }

    fn byte(&mut self, b: u8, out: &mut Vec<u8>) {
        match self.state {
            State::Text => self.text(b, out),
            // From here on, a control character ends the sequence. Nothing of
            // it was printed, so what follows cannot be taken for a part of it.
            State::Escape => match b {
                b'[' => self.start(State::Csi),
                b']' => self.start(State::Osc),
                b'P' | b'X' | b'^' | b'_' => self.start(State::Dropped),
                b'(' | b')' | b'*' | b'+' => self.state = State::Charset(b),
                b'7' | b'8' | b'=' | b'>' | b'D' | b'E' | b'H' | b'M' => {
                    out.extend([ESC, b]);
                    self.state = State::Text;
                }
                0x20..=0x2f => self.state = State::Skip,
                0x30..=0x7e => self.state = State::Text,
                _ => self.again(b, out),
            },
            State::Charset(which) => match b {
                b'0' | b'A' | b'B' => {
                    out.extend([ESC, which, b]);
                    self.state = State::Text;
                }
                0x20..=0x2f => self.state = State::Skip,
                0x30..=0x7e => self.state = State::Text,
                _ => self.again(b, out),
            },
            State::Skip => match b {
                0x20..=0x2f => {}
                0x30..=0x7e => self.state = State::Text,
                _ => self.again(b, out),
            },
            State::Csi => match b {
                0x20..=0x3f => self.collect(b, MAX_CSI),
                0x40..=0x7e => {
                    self.control(b, out);
                    self.state = State::Text;
                }
                _ => self.again(b, out),
            },
            State::Osc => match b {
                BEL => self.command(&[BEL], out),
                ESC => self.state = State::End { osc: true },
                b if CANCEL.contains(&b) => self.state = State::Text,
                _ => self.collect(b, MAX_OSC),
            },
            State::Dropped => match b {
                ESC => self.state = State::End { osc: false },
                b if CANCEL.contains(&b) => self.state = State::Text,
                _ => {}
            },
            State::End { osc } => {
                if b != b'\\' {
                    self.state = State::Escape;
                    self.byte(b, out);
                } else if osc {
                    self.command(b"\x1b\\", out);
                } else {
                    self.state = State::Text;
                }
            }
        }
    }

    fn start(&mut self, state: State) {
        self.seq.clear();
        self.state = state;
    }

    /// One byte more than `max` marks the sequence as too long.
    fn collect(&mut self, b: u8, max: usize) {
        if self.seq.len() <= max {
            self.seq.push(b);
        }
    }

    fn again(&mut self, b: u8, out: &mut Vec<u8>) {
        self.state = State::Text;
        self.text(b, out);
    }

    fn text(&mut self, b: u8, out: &mut Vec<u8>) {
        if !self.partial.is_empty() {
            if b & 0xc0 != 0x80 {
                self.partial.clear();
                out.extend("\u{fffd}".as_bytes());
                return self.text(b, out);
            }
            self.partial.push(b);
            let length = match self.partial.first() {
                Some(0xc2..=0xdf) => 2,
                Some(0xe0..=0xef) => 3,
                _ => 4,
            };
            if self.partial.len() < length {
                return;
            }
            match std::str::from_utf8(&self.partial) {
                // U+0080 to U+009F: the other spelling of ESC sequences.
                Ok(c) if c.chars().any(char::is_control) => {}
                Ok(c) => out.extend(c.as_bytes()),
                Err(_) => out.extend("\u{fffd}".as_bytes()),
            }
            self.partial.clear();
            return;
        }
        match b {
            ESC => self.state = State::Escape,
            // BEL, backspace, tab, the line feeds, return, character sets.
            0x07..=0x0f | 0x20..=0x7e => out.push(b),
            // Among them ENQ, which some terminals answer.
            0x00..=0x1f | 0x7f => {}
            0xc2..=0xf4 => self.partial.push(b),
            _ => out.extend("\u{fffd}".as_bytes()),
        }
    }

    /// Whether one more question may pass.
    fn ask(&mut self) -> bool {
        let left = self.questions.checked_sub(1);
        self.questions = left.unwrap_or(0);
        left.is_some()
    }

    /// `ESC ] number ; text`. Only window titles, and questions for a colour.
    /// Those are repeated with the same `end`, as the answer has it, too.
    fn command(&mut self, end: &[u8], out: &mut Vec<u8>) {
        self.state = State::Text;
        if is_colour_question(&self.seq) {
            if self.ask() {
                out.extend([ESC, b']']);
                out.extend(&self.seq);
                out.extend(end);
            }
        } else if let Some((kind @ (b'0' | b'1' | b'2'), rest)) = self.seq.split_first()
            && let Some(text) = rest.strip_prefix(b";")
        {
            out.extend([ESC, b']', *kind, b';']);
            out.extend(escape(text, MAX_TITLE).as_bytes());
            out.push(BEL);
        }
    }

    /// `ESC [ prefix numbers intermediate last`.
    fn control(&mut self, last: u8, out: &mut Vec<u8>) {
        if self.seq.len() > MAX_CSI {
            return;
        }
        let seq = std::mem::take(&mut self.seq);
        let (prefix, rest) = match seq.split_first() {
            Some((p @ b'<'..=b'?', rest)) => (Some(*p), rest),
            _ => (None, seq.as_slice()),
        };
        let middle = rest
            .iter()
            .position(|b| (0x20..=0x2f).contains(b))
            .unwrap_or(rest.len());
        let Some((numbers, intermediate)) = rest.split_at_checked(middle) else {
            return;
        };
        let Some(numbers) = parse(numbers) else {
            return;
        };
        let single = numbers.first().copied().filter(|_| numbers.len() == 1);
        let pass = match (prefix, intermediate, last) {
            // Where is the cursor, and what kind of terminal is this. Only as
            // programs write it, not with more zeros, for example.
            (_, _, b'n') => matches!(seq.as_slice(), b"6" | b"?6") && self.ask(),
            (_, _, b'c') => matches!(seq.as_slice(), b"" | b"0" | b">" | b">0") && self.ask(),
            (None, b"", b'@'..=b'M' | b'P' | b'S' | b'X' | b'Z' | b'`' | b'a' | b'b') => true,
            (None, b"", b'd' | b'e' | b'f' | b'g' | b'm' | b'r' | b's' | b'u') => true,
            // With more numbers it starts a kind of mouse report.
            (None, b"", b'T') => numbers.len() <= 1,
            (None, b"", b'h' | b'l') => single == Some(4),
            // Puts the window title away and back. The others move the window,
            // or type out its title.
            (None, b"", b't') => {
                matches!(
                    seq.as_slice(),
                    b"22" | b"23" | [b'2', b'2' | b'3', b';', ..]
                )
            }
            // The shape of the cursor; a soft reset.
            (None, b" ", b'q') | (None, b"!", b'p') => true,
            (Some(b'?'), b"", b'J' | b'K') => true,
            (Some(b'?'), b"", b'h' | b'l') => return self.modes(&numbers, last, out),
            // Which keys are reported, and how.
            (Some(b'>'), b"", b'm') => {
                self.other_keys = true;
                true
            }
            (Some(b'>'), b"", b'u') => {
                self.keyboard = self.keyboard.saturating_add(1);
                true
            }
            (Some(b'<'), b"", b'u') => {
                let n = single.unwrap_or(1).max(1);
                // Never more than it put there: the rest is the shell's.
                if n > self.keyboard {
                    return;
                }
                self.keyboard = self.keyboard.saturating_sub(n);
                true
            }
            (Some(b'='), b"", b'u') => self.keyboard > 0,
            _ => false,
        };
        if pass {
            out.extend([ESC, b'[']);
            out.extend(seq);
            out.push(last);
        }
    }

    /// Passes those modes on that are in the list.
    fn modes(&mut self, numbers: &[u32], last: u8, out: &mut Vec<u8>) {
        for m in MODES {
            if !numbers.contains(&u32::from(m)) {
                continue;
            }
            if (last == b'h') == ON_AT_START.contains(&m) {
                self.changed.remove(&m);
            } else {
                self.changed.insert(m);
            }
            out.extend(format!("\x1b[?{m}{}", char::from(last)).as_bytes());
        }
    }
}

/// Text, background, cursor, or one of the 256 numbered colours. With
/// anything but `?` it would set that colour.
fn is_colour_question(seq: &[u8]) -> bool {
    let Some(what) = seq.strip_suffix(b";?") else {
        return false;
    };
    match what.strip_prefix(b"4;") {
        Some(n) => {
            (1..=3).contains(&n.len())
                && n.iter().all(u8::is_ascii_digit)
                && parse(n).is_some_and(|n| n.iter().all(|n| *n < 256))
        }
        None => matches!(what, b"10" | b"11" | b"12"),
    }
}

/// Numbers separated by `;` or `:`. An empty one is 0. `None` if there is
/// anything else, or a number is too large.
fn parse(raw: &[u8]) -> Option<Vec<u32>> {
    let text = std::str::from_utf8(raw).ok()?;
    if text.is_empty() {
        return Some(Vec::new());
    }
    text.split([';', ':'])
        .map(|n| match n {
            "" => Some(0),
            n if n.bytes().all(|b| b.is_ascii_digit()) => {
                n.parse().ok().filter(|n| *n <= MAX_NUMBER)
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8]) -> Vec<u8> {
        let (mut f, mut out) = (Filter::default(), Vec::new());
        f.feed(input, &mut out);
        out
    }

    const QUESTIONS: [&[u8]; 12] = [
        b"\x1b[6n",
        b"\x1b[?6n",
        b"\x1b[c",
        b"\x1b[0c",
        b"\x1b[>c",
        b"\x1b[>0c",
        b"\x1b]10;?\x07",
        b"\x1b]11;?\x1b\\",
        b"\x1b]12;?\x07",
        b"\x1b]4;0;?\x07",
        b"\x1b]4;255;?\x1b\\",
        b"\x1b]4;007;?\x07",
    ];

    #[test]
    fn lch10_three_questions_pass_if_allowed_and_only_so_many() {
        for q in QUESTIONS {
            assert_eq!(run(q), b"", "{:?}", String::from_utf8_lossy(q));
            let (mut f, mut out) = (Filter::default(), Vec::new());
            f.questions = 2;
            f.feed(&q.repeat(5), &mut out);
            assert_eq!(out, q.repeat(2));
            assert_eq!(f.questions, 0);
        }
    }

    #[test]
    fn e33_with_questions_allowed_nothing_else_passes() {
        let mut f = Filter::default();
        for bad in [
            &b"\x1b]52;c;?\x07"[..],
            b"\x1b]52;c;cm0gLXJm\x07",
            b"\x1b[21t",
            b"\x1b[20t",
            b"\x1b[18t",
            b"\x1b[=c",
            b"\x1b[1c\x1b[0;0c",
            b"\x1b[00c\x1b[>00c\x1b[;c",
            b"\x1b[06n\x1b[?06n\x1b[6;n",
            b"\x1b[022;0t\x1b[220t\x1b[2;22t",
            b"\x1b[?c",
            b"\x1b[5n",
            b"\x1b[?15n",
            b"\x1b[?26n",
            b"\x1b[6;6n",
            b"\x1b[>6n",
            b"\x1b[6$n",
            b"\x1b[?u",
            b"\x1b[>q",
            b"\x1b]10;red\x07",
            b"\x1b]11;#000000\x07",
            b"\x1b]10;?;?\x07",
            b"\x1b]10;?;red\x07",
            b"\x1b]4;1;red\x07",
            b"\x1b]4;1;red;2;?\x07",
            b"\x1b]4;256;?\x07",
            b"\x1b]4;;?\x07",
            b"\x1b]4;?\x07",
            b"\x1b]13;?\x07",
            b"\x1b]110;?\x07",
            b"\x1b]50;?\x07",
            b"\x1b]11;?x\x07",
            b"\x1b]11;?\x18",
            b"\x1bP$qm\x1b\\",
            b"\x1bP+q544e\x1b\\",
            b"\x1bZ",
            b"\x05",
        ] {
            f.questions = 100;
            let mut out = Vec::new();
            f.feed(bad, &mut out);
            assert_eq!(
                String::from_utf8_lossy(&out),
                "",
                "{:?}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(f.questions, 100);
        }
    }

    #[test]
    fn e33_what_acts_on_the_machine_is_dropped() {
        for bad in [
            &b"\x1b]52;c;cm0gLXJm\x07"[..], // clipboard
            b"\x1b]52;c;cm0gLXJm\x1b\\",
            b"\x1b]52;c;?\x07",
            b"\xc2\x9d52;c;cm0gLXJm\x07",  // the same with C1 controls
            b"\x1b]8;;http://evil/\x1b\\", // link that shows other text
            b"\x1b]9;notify\x07",
            b"\x1b]11;?\x07", // asks for a colour
            b"\x1b]777;notify;a;b\x07",
            b"\x1b]1337;File=name=eA==:eA==\x07", // iTerm2: write a file
            b"\x1b]50;?\x07",
            b"\x1bP$q\"p\x1b\\", // DCS: asks for a setting
            b"\x1bP+q544e\x1b\\",
            b"\x1b_Ga=T;eA==\x1b\\", // APC: kitty graphics
            b"\x1b^private\x1b\\",
            b"\x1bXstart of string\x1b\\",
            b"\x1b[c",
            b"\x1b[>c",
            b"\x1b[=c",
            b"\x1bZ", // who are you
            b"\x1b[5n",
            b"\x1b[6n",
            b"\x1b[?6n", // where is the cursor
            b"\x1b[>q",
            b"\x1b[?u",
            b"\x1b[?2026$p",
            b"\x1b[?4m",
            b"\x1b[21t",
            b"\x1b[14t",
            b"\x1b[3;0;0t",
            b"\x1b[8;1;1t",        // window
            b"\x1b[1;1;1;1;1;1*y", // checksum of the screen
            b"\x1b[5i",
            b"\x1b[?5i", // printer
            b"\x1b[1;2;3;4;5T",
            b"\x1b[?1;1;0S",
            b"\x1b[?3h",
            b"\x1b[?9001h",
            b"\x1b[?1337h",
            b"\x1b[20h",
            b"\x1b[2h",
            b"\x1b[99999999b",
            b"\x1b%@",
            b"\x1b G",
            b"\x1b#8",
            b"\x1bc",
            b"\x1bN",
            b"\x1bn",
            b"\x1b(K",
            b"\x05",
            b"\x00",
            b"\x11\x13",
            b"\x7f",
        ] {
            let out = run(bad);
            let text: String = String::from_utf8(out.clone()).unwrap();
            // Of the C1 variant, the harmless letters remain.
            let left = if bad.starts_with(b"\xc2") {
                "52;c;cm0gLXJm\x07"
            } else {
                ""
            };
            assert_eq!(text, left, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn lch10_drawing_passes_unchanged() {
        for good in [
            "plain\r\n\ttext\x08\x07",
            "grüße 日本語 🦀",
            "\x1b[31mred\x1b[0m \x1b[38;5;200m\x1b[38:2::1:2:3m\x1b[1;4;7m",
            "\x1b[2J\x1b[H\x1b[10;20H\x1b[K\x1b[3A\x1b[G\x1b[2;5r\x1b[s\x1b[u",
            "\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?25h",
            "\x1b[4 q\x1b[!p\x1b7\x1b8\x1bM\x1b(0lqk\x1b(B\x0e\x0f",
            "\x1b[>1u\x1b[<u\x1b[>4;2m\x1b[22;0t\x1b[23;0t\x1b[4h\x1b[4l",
            "\x1b]0;a title\x07",
        ] {
            assert_eq!(String::from_utf8(run(good.as_bytes())).unwrap(), good);
        }
    }

    #[test]
    fn lch10_titles_are_escaped_and_short() {
        assert_eq!(run(b"\x1b]2;a\x1b\\b"), b"\x1b]2;a\x07b");
        let long = [b"\x1b]0;".to_vec(), vec![b'x'; 5000], b"\x07y".to_vec()].concat();
        let out = String::from_utf8(run(&long)).unwrap();
        assert!(out.len() < 130 && out.ends_with("\x07y"), "{out:?}");
        let sly = run("\x1b]0;\u{202e}\u{9d}52;c;x\u{9c}\r\n\x07".as_bytes());
        let inner = &sly[4..sly.len() - 1];
        assert!(inner.iter().all(|b| (0x20..0x7f).contains(b)), "{sly:?}");
    }

    #[test]
    fn lch10_broken_sequences_do_not_hide_others() {
        // Whatever is dropped, the next sequence is judged on its own.
        assert_eq!(run(b"\x1b[\x1b]52;c;x\x07a"), b"a");
        assert_eq!(run(b"\x1b]0;t\x1b]52;c;x\x07a"), b"a");
        assert_eq!(run(b"\x1b\x1b\x1b]52;c;x\x07a"), b"a");
        assert_eq!(run(b"\x1b[3\x1b[31ma"), b"\x1b[31ma");
        assert_eq!(run(b"\x1bPx\x18a\x1b[1\x1ab"), b"ab");
        assert_eq!(run(b"\x1b[1\nm"), b"\nm");
        assert_eq!(run(b"\x1b\nc"), b"\nc");
        // The start of a character does not swallow an ESC.
        assert_eq!(run(b"\xe2\x1b[6n"), "\u{fffd}".as_bytes());
        assert_eq!(run(b"\xe2\x82\x1b]52;c;x\x07"), "\u{fffd}".as_bytes());
        // Raw C1 bytes, an overlong ESC, a surrogate.
        for bad in [
            &b"\x9b6n"[..],
            b"\x9d52;c;x",
            b"\xc0\x9b[6n",
            b"\xed\xa0\x80",
        ] {
            let out = String::from_utf8(run(bad)).unwrap();
            assert!(
                out.starts_with('\u{fffd}') && !out.contains('\x1b'),
                "{out:?}"
            );
        }
    }

    #[test]
    fn lch10_the_terminal_is_put_back() {
        let mut f = Filter::default();
        let mut out = Vec::new();
        assert_eq!(f.reset(), b"\x1b[0m\x1b(B\x0f");
        f.feed(
            b"\x1b[?1049;25;9999h\x1b[?25l\x1b[?2004h\x1b[?2004l\x1b[>1u\x1b[>1u\x1b[<1u\x1b[>4;1m",
            &mut out,
        );
        let reset = String::from_utf8(f.reset()).unwrap();
        assert_eq!(
            reset,
            "\x1b[?25h\x1b[?1049l\x1b[<1u\x1b[>4m\x1b[0m\x1b(B\x0f"
        );
        assert!(!String::from_utf8(out).unwrap().contains("9999"));
        // A program cannot take away what the shell has set.
        assert_eq!(run(b"\x1b[<u\x1b[<5u\x1b[=1u"), b"");
    }

    #[test]
    fn lch10_where_input_is_cut_makes_no_difference() {
        let input =
            "a\x1b[31m\u{9b}6n日\x1b]0;t\x1b\\\x1b]52;c;x\x07\x1bP1\x1b\\\x1b[?25;3l🦀".as_bytes();
        let whole = run(input);
        for size in 1..input.len() {
            let (mut f, mut out) = (Filter::default(), Vec::new());
            for part in input.chunks(size) {
                f.feed(part, &mut out);
            }
            assert_eq!(out, whole, "{size}");
        }
    }
}
