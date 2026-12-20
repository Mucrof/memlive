//! Text from the program, made safe to show.
//!
//! A program chooses its name, its command line, its threads' names, the
//! names of its files and functions, and the labels of its marks; whoever
//! may name a file the program maps chooses some of them too. A terminal
//! acts on some characters instead of showing them. Escape sequences, which
//! start with a control character, can retitle the terminal (OSC 0), set
//! its clipboard (OSC 52) or rewrite what it shows; the bidirectional-text
//! controls reorder what follows them, so that text reads otherwise than it
//! is. What memlive prints from the program outside the interface goes
//! through [`printable`]; in the interface, ratatui drops control
//! characters, and `mlv_tui::ui::scrub` takes out the bidirectional controls
//! it keeps.

use std::borrow::Cow;

/// Whether `c` is a bidirectional-text control (Unicode's Bidi_Control
/// property): the marks, embeddings, overrides and isolates that reorder
/// the text around them.
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether a terminal may act on `c` instead of showing it: a control
/// character (C0, DEL or C1, which can start an escape sequence) or a
/// bidirectional-text control.
pub fn is_unsafe(c: char) -> bool {
    c.is_control() || is_bidi_control(c)
}

/// `text` as it may be printed to a terminal: each character the terminal
/// may act on (see [`is_unsafe`]) is written as its escape, `\u{1b}` for
/// ESC, so that it is seen and not acted on. Borrowed when there is none,
/// the usual case. For a name, a command line or a path.
pub fn printable(text: &str) -> Cow<'_, str> {
    escaped(text, false)
}

/// [`printable`] for a message that may span lines, such as an error with
/// its causes: its line breaks are kept.
pub fn printable_lines(text: &str) -> Cow<'_, str> {
    escaped(text, true)
}

/// `text` without the numbers that Rust adds to the system's errors: "No
/// such file or directory (os error 2)" ends after "directory".
pub fn without_error_numbers(text: &str) -> Cow<'_, str> {
    const START: &str = " (os error ";
    if !text.contains(START) {
        return Cow::Borrowed(text);
    }
    let mut parts = text.split(START);
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        match part.split_once(')') {
            Some((number, rest)) if number.bytes().all(|b| b.is_ascii_digit()) => out.push_str(rest),
            _ => out.extend([START, part]),
        }
    }
    Cow::Owned(out)
}

fn escaped(text: &str, lines: bool) -> Cow<'_, str> {
    let escape = |c: char| is_unsafe(c) && !(lines && c == '\n');
    if !text.chars().any(escape) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if escape(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_borrowed() {
        assert!(matches!(printable("python3 -m http.server ünïcødé 名前"), Cow::Borrowed(_)));
        assert!(matches!(printable_lines("one\ntwo"), Cow::Borrowed(_)));
    }

    /// OSC 0 retitles a terminal and OSC 52 sets its clipboard; CSI, also
    /// as the one C1 character U+009B, moves the cursor or clears the
    /// screen; a right-to-left override reverses what follows it.
    #[test]
    fn what_a_terminal_acts_on_is_escaped() {
        let name = "a\u{1b}]0;title\u{7}b\u{1b}]52;c;cHduZWQ=\u{1b}\\c\u{9b}2Jd\u{202e}txt.exe\u{2066}e\u{7f}\r\n\t";
        let shown = printable(name);
        assert!(!shown.chars().any(is_unsafe), "{shown}");
        assert_eq!(
            shown,
            "a\\u{1b}]0;title\\u{7}b\\u{1b}]52;c;cHduZWQ=\\u{1b}\\c\\u{9b}2Jd\\u{202e}txt.exe\\u{2066}e\\u{7f}\\u{d}\\u{a}\\u{9}"
        );
        assert_eq!(printable_lines("error: \u{1b}[2J\ncaused by: x\r"), "error: \\u{1b}[2J\ncaused by: x\\u{d}");
    }

    #[test]
    fn the_numbers_of_system_errors_are_left_out() {
        let said = std::io::Error::from_raw_os_error(2).to_string();
        assert_eq!(said, "No such file or directory (os error 2)");
        assert_eq!(without_error_numbers(&said), "No such file or directory");
        let twice = "a: Operation not permitted (os error 1). b: Bad address (os error 14)";
        assert_eq!(without_error_numbers(twice), "a: Operation not permitted. b: Bad address");
        for other in ["nothing here", "one (os error x) two", "cut (os error 2"] {
            assert_eq!(without_error_numbers(other), other);
        }
    }
}
