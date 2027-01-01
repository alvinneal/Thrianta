#![no_main]
//! LCH-10: whatever the sandbox prints, and however it is cut into pieces, the
//! user's terminal gets text and harmless sequences only. The check below is
//! written from the list in the spec, not from the filter.
use libfuzzer_sys::fuzz_target;
use thrianta_common::terminal::Filter;

/// Removes one harmless sequence from the start, after `ESC`. Counts those that
/// make the terminal answer, which must be one of the three kinds.
fn harmless<'a>(s: &'a str, asked: &mut u32) -> Option<&'a str> {
    let digits = |s: &str| s.strip_prefix("4;").is_some_and(|n| n.parse::<u8>().is_ok());
    let colour = s.strip_prefix(']').and_then(|r| r.split_once(";?"));
    if let Some((_, rest)) = colour.filter(|(w, _)| matches!(*w, "10" | "11" | "12") || digits(w)) {
        *asked += 1;
        return rest.strip_prefix('\x07').or_else(|| rest.strip_prefix("\x1b\\"));
    }
    for question in ["[6n", "[?6n", "[c", "[0c", "[>c", "[>0c"] {
        if let Some(rest) = s.strip_prefix(question) {
            *asked += 1;
            return Some(rest);
        }
    }
    let mut chars = s.chars();
    match chars.next()? {
        '[' => {
            let end = s[1..].find(|c: char| !(' '..='?').contains(&c))? + 1;
            let (body, last) = (&s[1..end], s[end..].chars().next()?);
            assert!(('@'..='~').contains(&last), "not a sequence: {s:?}");
            // Those that make a terminal answer, print, or run something.
            let asks = match last {
                'n' | 'c' | 'x' | 'y' | 'i' | '|' | '{' | '}' | 'R' => true,
                'q' => !body.ends_with(' '),
                'p' => !body.ends_with('!'),
                'u' => body.starts_with('?'),
                't' => !matches!(body.split(';').next(), Some("22" | "23")),
                'm' => body.starts_with('?'),
                _ => false,
            };
            assert!(!asks, "{s:?}");
            Some(&s[end + 1..])
        }
        ']' => {
            assert!(["]0;", "]1;", "]2;"].iter().any(|p| s.starts_with(p)), "{s:?}");
            let end = s.find('\x07')?;
            assert!(!s[1..end].chars().any(char::is_control) && end < 1000);
            Some(&s[end + 1..])
        }
        '(' | ')' | '*' | '+' => matches!(chars.next()?, '0' | 'A' | 'B').then(|| &s[2..]),
        '7' | '8' | '=' | '>' | 'D' | 'E' | 'H' | 'M' => Some(&s[1..]),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let (mut whole, mut cut) = (Filter::default(), Filter::default());
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let allowed = u32::from(data.first().copied().unwrap_or(0) / 64);
    (whole.questions, cut.questions) = (allowed, allowed);
    whole.feed(data, &mut a);
    // The first byte also says how to cut the rest.
    let size = usize::from(data.first().copied().unwrap_or(0) % 7) + 1;
    for piece in data.chunks(size) {
        cut.feed(piece, &mut b);
    }
    assert_eq!(a, b);
    assert_eq!(whole.reset(), cut.reset());
    a.extend(whole.reset());
    let mut asked = 0;
    let mut rest = std::str::from_utf8(&a).unwrap();
    while let Some(at) = rest.find('\x1b') {
        check_text(&rest[..at]);
        rest = harmless(&rest[at + 1..], &mut asked).unwrap_or_else(|| panic!("{:?}", &rest[at..]));
    }
    check_text(rest);
    assert!(asked <= allowed, "{asked} of {allowed}");
});

fn check_text(s: &str) {
    assert!(!s.chars().any(|c| c.is_control() && !('\x07'..='\x0f').contains(&c)), "{s:?}");
}
