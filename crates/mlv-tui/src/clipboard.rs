//! The clipboard, through the terminal: the sequence OSC 52 has it keep a text
//! there. That works over ssh and for root, where no desktop's clipboard is
//! within reach. No terminal answers whether it did so, and nothing here ever
//! asks for what the clipboard holds.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use mlv_core::text::is_unsafe;

use crate::tmux;

/// The most bytes given to GNU screen in one string. 4.9 passes on 760, and none
/// of 768.
const SCREENS_STRING: usize = 250;

/// `text` as it may be pasted anywhere: one line, without anything that a shell
/// or a debugger takes for the end of a command, or that a terminal acts on. The
/// names in it are the program's to choose.
pub(crate) fn one_line(text: &str) -> String {
    let line = text.chars().map(|c| if c.is_whitespace() { ' ' } else { c });
    line.filter(|&c| !is_unsafe(c)).collect::<String>().trim().to_string()
}

/// Has the terminal that `out` writes to keep `text`, as [`one_line`] makes it,
/// in its clipboard. Returns what to say where it may not get that far.
///
/// tmux takes the sequence of a program in it only where its option
/// `set-clipboard` is `on`, which it is not by default, and says nothing of it.
/// It is handed the text by its own command instead, with which it sets the
/// terminal's clipboard whatever the option says.
pub(crate) fn copy(out: &mut impl Write, text: &str) -> io::Result<Option<&'static str>> {
    let text = one_line(text);
    let between = tmux::is_between();
    if between && tmux::command().is_some_and(|tmux| hand_over(tmux, &text)) {
        return Ok(None);
    }
    let in_screen = tmux::in_screen();
    out.write_all(sequence(&text, in_screen).as_bytes())?;
    out.flush()?;
    Ok((between && !in_screen).then_some("tmux may keep it back: `set -s set-clipboard on` there lets it through"))
}

/// The sequence that has a terminal keep `text`. GNU screen drops it
/// (`in_screen`), but passes on what stands in a string of its own (DCS), if
/// that is not too long.
fn sequence(text: &str, in_screen: bool) -> String {
    let whole = format!("\x1b]52;c;{}\x07", base64(text.as_bytes()));
    if !in_screen {
        return whole;
    }
    let pieces = whole.as_bytes().chunks(SCREENS_STRING);
    pieces.map(|piece| format!("\x1bP{}\x1b\\", String::from_utf8_lossy(piece))).collect()
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| bits << 8 | u32::from(three.get(i).copied().unwrap_or(0)));
        out.extend((0..4).map(|i| match i <= three.len() {
            true => char::from(DIGITS[(bits >> (18 - 6 * i)) as usize & 63]),
            false => '=',
        }));
    }
    out
}

/// Gives `text` to tmux, for its own clipboard and the terminal's. False where
/// that failed, as with a tmux older than 3.2.
fn hand_over(mut tmux: Command, text: &str) -> bool {
    let started = tmux.args(["load-buffer", "-w", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn();
    let Ok(mut command) = started else { return false };
    let written = command.stdin.take().is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
    command.wait().is_ok_and(|status| status.success()) && written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_what_terminals_read() {
        let of = |text: &str| base64(text.as_bytes());
        let expected = ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"];
        assert_eq!(["", "f", "fo", "foo", "foob", "fooba", "foobar"].map(of), expected);
        assert_eq!(of("←>?~"), "4oaQPj9+");
    }

    /// A name with a line break, an escape sequence and the controls that
    /// reorder text: none reaches the clipboard, so that a paste runs nothing by
    /// itself, and reads as it is.
    #[test]
    fn what_is_copied_is_one_line_that_does_nothing() {
        let name = "watch *0x10\nshell rm x\r\n\tname\u{1b}[2J\u{7}\u{9b}2J\u{202e}txt\u{2028}end\u{85}\n";
        assert_eq!(one_line(name), "watch *0x10 shell rm x   name[2J2Jtxt end");
    }

    /// GNU screen is given the same sequence, in strings that it passes on.
    #[test]
    fn screen_gets_the_sequence_in_pieces() {
        let text = "make_node ← ".repeat(200);
        let whole = sequence(&text, false);
        assert!(whole.starts_with("\x1b]52;c;bWFrZV9ub2Rl") && whole.ends_with('\x07'));
        let wrapped = sequence(&text, true);
        let pieces: Vec<&str> = wrapped.split_terminator("\x1b\\").collect();
        assert!(pieces.len() > 10 && pieces.iter().all(|piece| piece.len() <= 2 + SCREENS_STRING));
        let passed_on: String = pieces.iter().map(|piece| piece.strip_prefix("\x1bP").unwrap()).collect();
        assert_eq!(passed_on, whole);
    }

    /// tmux gets the text as it is, on its input: no shell reads it on the way.
    /// One that fails is not taken for one that copied.
    #[test]
    fn tmux_is_handed_the_text() {
        let got = std::env::temp_dir().join(format!("memlive-clipboard-{}", std::process::id()));
        let tmux = |ends: &str| {
            let mut sh = Command::new("sh");
            sh.args(["-c", &format!("{{ echo \"$*\"; cat; }} > \"$0\"; exit {ends}")]).arg(&got);
            sh
        };
        let text = "make_node ← $(id) `id` 'main'";
        assert!(hand_over(tmux("0"), text));
        assert_eq!(std::fs::read_to_string(&got).unwrap(), format!("load-buffer -w -\n{text}"));
        assert!(!hand_over(tmux("1"), text));
        std::fs::remove_file(&got).unwrap();
        assert!(!hand_over(Command::new("/nonexistent/tmux"), text));
    }
}
