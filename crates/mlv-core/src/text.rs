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

/// `text` with its lines broken between words where they have more than `columns`
/// characters, so that a terminal of that width need not break them inside one.
///
/// What follows stands below the last column of the line, as columns have two blanks or
/// more between them, or else two blanks further in than the line begins. A command stays
/// whole, so that it can be copied: what is in backquotes, and the end of a line after a
/// colon, if it begins with `memlive`, or `sudo memlive`, and one of `commands`.
pub fn wrapped(text: &str, columns: usize, commands: &[&str]) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 16);
    for line in text.split_inclusive('\n') {
        let (line, end) = line.strip_suffix('\n').map_or((line, ""), |line| (line, "\n"));
        if width(line) <= columns {
            out.push_str(line);
        } else {
            break_line(line, columns, commands, &mut out);
        }
        out.push_str(end);
    }
    out
}

fn width(text: &str) -> usize {
    text.chars().count()
}

/// Writes `line` to `out` in lines of at most `columns`, except for words that are longer
/// (see [`wrapped`]).
fn break_line(line: &str, columns: usize, commands: &[&str], out: &mut String) {
    let behind_blanks = |at: usize| line.len() - line[at..].trim_start_matches(' ').len();
    let margin = behind_blanks(0);
    // A last column that begins too far to the right has no room for its text.
    let last_column = line
        .match_indices("  ")
        .map(|(at, _)| behind_blanks(at))
        .filter(|&at| at > margin && width(&line[..at]) <= columns / 2)
        .last();
    let start = last_column.unwrap_or(margin);
    let below = last_column.map_or(margin + 2, |at| width(&line[..at]));

    out.push_str(&line[..start]);
    let (mut at, mut is_first) = (width(&line[..start]), true);
    for word in words(&line[start..], commands) {
        if !is_first && at + 1 + width(word) > columns {
            out.push('\n');
            out.extend(std::iter::repeat_n(' ', below));
            (at, is_first) = (below, true);
        }
        if !is_first {
            out.push(' ');
            at += 1;
        }
        out.push_str(word);
        at += width(word);
        is_first = false;
    }
}

/// The words of `text`, of which a command is one (see [`wrapped`]).
fn words<'t>(text: &'t str, commands: &[&str]) -> Vec<&'t str> {
    let is_command = |text: &str| {
        let text = text.strip_prefix("sudo ").unwrap_or(text).strip_prefix("memlive ");
        text.is_some_and(|rest| commands.contains(&rest.split(' ').next().unwrap_or_default()))
    };
    let mut ends = text.match_indices(": ").map(|(colon, blank)| colon + blank.len());
    let command = ends.find(|&at| is_command(&text[at..])).unwrap_or(text.len());
    let (mut words, mut start, mut is_quoted) = (Vec::new(), 0, false);
    for (at, c) in text[..command].char_indices() {
        match c {
            '`' => is_quoted = !is_quoted && text[at + 1..].contains('`'),
            ' ' if !is_quoted => {
                words.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    words.push(&text[start..]);
    words.retain(|word| !word.is_empty());
    words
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

    fn at(columns: usize, text: &str) -> String {
        wrapped(text, columns, &["doctor", "replay"])
    }

    #[test]
    fn long_lines_break_between_words() {
        assert_eq!(at(12, "short\n\n  also short\n"), "short\n\n  also short\n");
        assert_eq!(at(20, "the program was killed by SIGTERM"), "the program was\n  killed by SIGTERM");
        assert_eq!(at(12, "  a list has a margin\nnext\n"), "  a list has\n    a margin\nnext\n");
        assert_eq!(at(11, "exactly ten"), "exactly ten");
        assert_eq!(at(10, "see /a/very/long/path now"), "see\n  /a/very/long/path\n  now", "a path stays whole");
    }

    /// As in the list of `memlive doctor`, whose last column holds sentences.
    #[test]
    fn a_long_text_in_a_table_goes_on_in_its_column() {
        let line = "  ✓ soft-dirty bits  to color the map by recent writes";
        assert_eq!(at(44, line), "  ✓ soft-dirty bits  to color the map by\n                     recent writes");
        // Beside a wide first column there is no room.
        assert_eq!(at(30, line), "  ✓ soft-dirty bits to color\n    the map by recent writes");
    }

    #[test]
    fn a_command_stays_whole() {
        let quoted = "to test this, run `sudo memlive doctor` once";
        assert_eq!(at(26, quoted), "to test this, run\n  `sudo memlive doctor`\n  once");
        let told = "wrote a.mlvr. To replay it: memlive replay '/tmp/a b.mlvr' /tmp/c.mlvr";
        assert_eq!(at(30, told), "wrote a.mlvr. To replay it:\n  memlive replay '/tmp/a b.mlvr' /tmp/c.mlvr");
        assert_eq!(at(20, "as root: sudo memlive doctor 1234"), "as root:\n  sudo memlive doctor 1234");
        assert_eq!(at(20, "1: memlive can show all of it"), "1: memlive can show\n  all of it", "no command");
        assert_eq!(at(12, "a lone ` is no quote"), "a lone ` is\n  no quote");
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
