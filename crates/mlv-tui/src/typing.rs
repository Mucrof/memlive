//! Keys that are the same wherever they are pressed: those that edit a line
//! being typed, in a prompt or in the filter of `memlive top`, and those with
//! Ctrl or Alt.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Whether `key` was pressed without Ctrl and Alt. With one of them it is
/// another key, which never does what the key does alone.
pub(crate) fn alone(key: &KeyEvent) -> bool {
    !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
}

/// Whether `key` is the letter `c` with Ctrl, and without Alt.
pub(crate) fn ctrl(key: &KeyEvent, c: char) -> bool {
    let held = key.modifiers & (KeyModifiers::CONTROL | KeyModifiers::ALT);
    key.code == KeyCode::Char(c) && held == KeyModifiers::CONTROL
}

/// What a key asks for that was pressed while a line is typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Typed {
    /// To go on typing: the key changed the line, or did nothing.
    On,
    /// Enter: the line is complete.
    Enter,
    /// Esc or Ctrl+C: to stop typing.
    Leave,
}

/// Applies `key` to `line`, whose end is where the user types.
pub(crate) fn edit(line: &mut String, key: &KeyEvent) -> Typed {
    match key.code {
        KeyCode::Enter => return Typed::Enter,
        KeyCode::Esc => return Typed::Leave,
        _ if ctrl(key, 'c') => return Typed::Leave,
        _ if ctrl(key, 'u') => line.clear(),
        _ if ctrl(key, 'w') => cut_word(line),
        // Some terminals send Ctrl+H for Backspace.
        _ if key.code == KeyCode::Backspace || ctrl(key, 'h') => drop(line.pop()),
        KeyCode::Char(c) if alone(key) => line.push(c),
        _ => {}
    }
    Typed::On
}

/// Cuts the last word of `line`, or of a path its last name.
fn cut_word(line: &mut String) {
    let between = |c: char| c.is_whitespace() || c == '/';
    let kept = line.trim_end_matches(between).trim_end_matches(|c: char| !between(c)).len();
    line.truncate(kept);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_edited_as_in_a_shell() {
        let mut line = String::new();
        let mut press = |code: KeyCode, held: KeyModifiers| {
            let typed = edit(&mut line, &KeyEvent::new(code, held));
            (typed, line.clone())
        };
        let (none, ctrl, alt) = (KeyModifiers::NONE, KeyModifiers::CONTROL, KeyModifiers::ALT);
        for c in "size 1K /tmp/größe".chars() {
            press(KeyCode::Char(c), if c.is_uppercase() { KeyModifiers::SHIFT } else { none });
        }
        for (key, held, left) in [
            (KeyCode::Backspace, none, "size 1K /tmp/größ"),
            (KeyCode::Char('h'), ctrl, "size 1K /tmp/grö"),
            (KeyCode::Char('w'), ctrl, "size 1K /tmp/"),
            (KeyCode::Char('w'), ctrl, "size 1K /"),
            (KeyCode::Char('w'), ctrl, "size "),
            // Other keys with Ctrl or Alt type nothing.
            (KeyCode::Char('d'), ctrl, "size "),
            (KeyCode::Char('x'), alt, "size "),
            (KeyCode::Char('c'), ctrl | alt, "size "),
            (KeyCode::Left, none, "size "),
            (KeyCode::Char('u'), ctrl, ""),
            (KeyCode::Char('w'), ctrl, ""),
        ] {
            assert_eq!(press(key, held), (Typed::On, left.to_string()), "{key:?} {held:?}");
        }
        press(KeyCode::Char('q'), none);
        assert_eq!(press(KeyCode::Char('c'), ctrl), (Typed::Leave, "q".to_string()));
        assert_eq!(press(KeyCode::Esc, none).0, Typed::Leave);
        assert_eq!(press(KeyCode::Enter, none).0, Typed::Enter);
    }
}
