//! A page as it is written.
//!
//! What is markup and what is text is told apart by type. Markup is always
//! a literal of this program (`&'static str`); whatever is read or computed
//! is a text, which is escaped, or a number. So no name a program chose can
//! become an element or a style, wherever the report shows it.

use std::fmt::{Display, Write as _};

use crate::share::escaped;

/// The body of a page, as far as it is written.
#[derive(Default)]
pub struct Page(String);

impl Page {
    /// Markup, as it is.
    pub fn raw(&mut self, markup: &'static str) -> &mut Page {
        self.0.push_str(markup);
        self
    }

    /// Text, escaped.
    pub fn text(&mut self, text: impl Display) -> &mut Page {
        self.0.push_str(&escaped(&text.to_string()));
        self
    }

    /// Text between two pieces of markup: an element and its content.
    pub fn around(&mut self, open: &'static str, text: impl Display, close: &'static str) -> &mut Page {
        self.raw(open).text(text).raw(close)
    }

    /// Markup with a number in place of each `{}`.
    pub fn numbers(&mut self, markup: &'static str, numbers: &[f64]) -> &mut Page {
        let mut parts = markup.split("{}");
        self.0.push_str(parts.next().unwrap_or_default());
        for (part, &n) in parts.zip(numbers) {
            push_number(&mut self.0, n);
            self.0.push_str(part);
        }
        self
    }

    /// An element with a shape, between two pieces of markup.
    pub fn shape(&mut self, open: &'static str, shape: &Shape, close: &'static str) -> &mut Page {
        self.raw(open);
        self.0.push_str(&shape.0);
        self.raw(close)
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

/// A shape as path data, made of numbers alone.
#[derive(Default)]
pub struct Shape(String);

impl Shape {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Starts a line at a point.
    pub fn start(&mut self, x: f64, y: f64) {
        self.command('M', x, y);
    }

    /// Draws on to a point.
    pub fn to(&mut self, x: f64, y: f64) {
        self.command('L', x, y);
    }

    /// Back to the point it started at.
    pub fn close(&mut self) {
        self.0.push('z');
    }

    fn command(&mut self, command: char, x: f64, y: f64) {
        self.0.push(command);
        push_number(&mut self.0, x);
        self.0.push(' ');
        push_number(&mut self.0, y);
    }
}

/// `n` to a tenth, without a zero after the point.
fn push_number(out: &mut String, n: f64) {
    let tenths = (n * 10.0).round() as i64;
    let sign = if tenths < 0 { "-" } else { "" };
    let (whole, part) = (tenths.unsigned_abs() / 10, tenths.unsigned_abs() % 10);
    let _ = match part {
        0 => write!(out, "{sign}{whole}"),
        _ => write!(out, "{sign}{whole}.{part}"),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_literals_are_markup() {
        let mut page = Page::default();
        page.around("<b>", "<script>", "</b>").numbers("<rect x=\"{}\" y=\"{}\"/>", &[1.0, -2.25]);
        let mut shape = Shape::default();
        shape.start(-1.0, 1.5);
        shape.to(3.04, 2.0);
        shape.close();
        page.shape("<path d=\"", &shape, "\"/>");
        assert_eq!(page.into_string(), "<b>&lt;script&gt;</b><rect x=\"1\" y=\"-2.3\"/><path d=\"M-1 1.5L3 2z\"/>");
    }
}
