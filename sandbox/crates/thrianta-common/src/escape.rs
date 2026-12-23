//! SEC-14: makes strings the sandbox controls safe to print.
//!
//! Without this, a file name such as `"\x1b[2K\x1b[1Aok.txt"` could rewrite
//! the approval prompt that is asking about it.

use std::fmt::Write as _;

/// Longest escaped string shown to a user unless the caller asks otherwise.
pub const DEFAULT_MAX: usize = 1024;

const CUT: &str = "…[cut]";

/// Escapes `raw` for a terminal or UI and caps the result at `max` characters
/// (plus a visible marker when something was cut).
///
/// Control characters, invalid UTF-8, and characters that are invisible or
/// reorder text become visible escapes. A backslash is doubled, so an escape
/// in the output can never be confused with the same text in the input.
#[must_use]
pub fn escape(raw: &[u8], max: usize) -> String {
    let mut out = String::new();
    let mut used: usize = 0;
    let mut piece = String::new();
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            piece.clear();
            push_char(&mut piece, c);
            if !append(&mut out, &mut used, &piece, max) {
                return out;
            }
        }
        for b in chunk.invalid() {
            piece.clear();
            let _ = write!(piece, "\\x{b:02x}");
            if !append(&mut out, &mut used, &piece, max) {
                return out;
            }
        }
    }
    out
}

/// [`escape`] with the default cap.
#[must_use]
pub fn escape_str(raw: &str) -> String {
    escape(raw.as_bytes(), DEFAULT_MAX)
}

/// Rewrites non-ASCII characters in serialized JSON as `\\uXXXX`. The document
/// means the same, and C1 or bidi characters cannot reach the terminal raw.
/// (serde_json already escapes C0.)
#[must_use]
pub fn ascii_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && c != '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

/// Adds a whole escape or nothing, so an escape is never cut in half.
fn append(out: &mut String, used: &mut usize, piece: &str, max: usize) -> bool {
    let next = used.saturating_add(piece.chars().count());
    if next > max {
        out.push_str(CUT);
        return false;
    }
    out.push_str(piece);
    *used = next;
    true
}

fn push_char(out: &mut String, c: char) {
    let n = u32::from(c);
    match c {
        '\\' => out.push_str("\\\\"),
        // char::is_control covers C0, DEL and C1.
        _ if c.is_control() => {
            let _ = write!(out, "\\x{n:02x}");
        }
        _ if hidden(n) => {
            let _ = write!(out, "\\u{{{n:x}}}");
        }
        _ => out.push(c),
    }
}

/// Characters that are invisible, reorder text, or break lines in a UI.
fn hidden(n: u32) -> bool {
    matches!(n,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164
        | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB
        | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec14_terminal_sequences_become_text() {
        assert_eq!(
            escape(b"\x1b[2K\x1b[1Aok.txt", 100),
            "\\x1b[2K\\x1b[1Aok.txt"
        );
        assert_eq!(escape(b"a\rb\x07\x7f\n", 100), "a\\x0db\\x07\\x7f\\x0a");
        // C1 CSI, as UTF-8 and as a bare byte
        assert_eq!(escape("\u{9b}2J".as_bytes(), 100), "\\x9b2J");
        assert_eq!(escape(b"\x9b2J", 100), "\\x9b2J");
    }

    #[test]
    fn sec14_bidi_and_invisible_are_shown() {
        assert_eq!(
            escape("a\u{202e}b\u{200b}".as_bytes(), 100),
            "a\\u{202e}b\\u{200b}"
        );
        assert_eq!(escape("é漢字".as_bytes(), 100), "é漢字");
    }

    #[test]
    fn sec14_input_cannot_fake_an_escape() {
        assert_eq!(escape(b"\\x1b", 100), "\\\\x1b");
    }

    #[test]
    fn sec14_length_is_capped_on_whole_escapes() {
        let out = escape(&[0x1b; 100_000], 10);
        assert_eq!(out, format!("\\x1b\\x1b{CUT}"));
    }

    #[test]
    fn sec14_json_is_ascii_and_equal() {
        let v = "é\u{202e}\u{9b}\u{7f}\u{1f600}\n";
        let out = ascii_json(&serde_json::to_string(v).unwrap());
        assert!(out.is_ascii() && !out.chars().any(char::is_control));
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), v);
    }

    #[test]
    fn sec14_no_byte_leaks_a_control_character() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert!(!escape(&[a, b, b'x'], 100).chars().any(char::is_control));
            }
        }
    }
}
