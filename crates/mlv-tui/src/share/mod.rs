//! What memlive shows, outside of its interface. Files show it to people who
//! have no memlive at hand: the screen as a picture ([`screen`]), a replay as
//! a cast that plays in a terminal ([`cast`]), and a report of a recording as
//! a page ([`report`]). And `memlive show` prints it as lines in the shell
//! ([`mod@print`]).
//!
//! # Text from the program
//!
//! The files leave the machine, and both they and the lines hold text the
//! program chose: its name and command line, paths, the names of its threads
//! and functions, the labels of its marks. Any of it can be hostile.
//!
//! - In SVG and HTML every such string goes through [`escaped`], and is put
//!   in two places only: the content of an element, or an attribute in
//!   quotes. It is never part of a style, a link or the name of anything.
//!   No file holds a script, and a page tells the browser so ([`POLICY`]),
//!   which then refuses to run one.
//! - A cast is played into terminals. It holds the characters of the cells
//!   the interface drew, colors and positions of the cursor, and nothing
//!   else that a terminal acts on. Lines hold the characters and the colors
//!   alone.
//!
//! # Memory contents
//!
//! Contents of the program's memory kept with `X` go into none of them: a
//! report and a cast never show any, and a saved screen leaves out the
//! bytes a recording kept (see [`crate::app::App::leave_out_kept`]).

use std::fmt::Write as _;

use mlv_core::text::is_unsafe;

pub mod cast;
mod pen;
pub mod print;
pub mod report;
pub mod screen;
pub mod theme;

/// What a page lets the browser do: use the styles in it, and nothing
/// else. It loads nothing and runs nothing, whatever text it holds.
pub const POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'";

/// `text` for the content of an element or for an attribute in quotes, in
/// HTML and in SVG.
///
/// - What would end either, or start an element or an entity, is written as
///   an entity.
/// - What a terminal would act on, and what would reorder the text around
///   it, is written as its escape (`\u{1b}` for ESC), so that it is seen, as
///   `mlv_core::text::printable` does.
/// - U+FFFE and U+FFFF become U+FFFD: no XML document may hold them, and a
///   browser would show an error in place of the picture.
pub fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\u{fffe}' | '\u{ffff}' => out.push('\u{fffd}'),
            c if is_unsafe(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

/// The start of a page, up to and with its `<body>`, with `styles` as its
/// style sheet. `title` is escaped here.
fn page_head(title: &str, styles: &str) -> String {
    let title = escaped(title);
    let mut out = String::with_capacity(styles.len() + 512);
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{POLICY}\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"generator\" content=\"memlive {}\">\n\
         <title>{title}</title>\n<style>\n{styles}</style>\n</head>\n<body>\n",
        env!("CARGO_PKG_VERSION")
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text that would end the element or the attribute it is put in, or
    /// start a script there, stays text, and what cannot be seen is.
    #[test]
    fn text_cannot_leave_the_place_it_is_put_in() {
        assert_eq!(
            escaped("</title><script>alert('x')</script>&amp;\" onload=\"x"),
            "&lt;/title&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;amp;&quot; onload=&quot;x"
        );
        assert_eq!(escaped("a\u{1b}[2J\u{202e}b\u{0}\u{ffff}\u{fffe}"), "a\\u{1b}[2J\\u{202e}b\\u{0}\u{fffd}\u{fffd}");
        assert_eq!(escaped("std::vector — naïve 名前"), "std::vector — naïve 名前");
    }
}
