//! What a line leaves out when the screen has no room for all of it: whole
//! parts, the least useful first. Cut at the screen's edge instead, a
//! number loses its last digits and reads as another number.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::ui::dim;

/// Leaves out of `parts`, each with its rank, what has no room in `width`
/// columns, as [`drop_until`] does. `wide` gives the columns the parts left
/// take.
pub(super) fn drop_to_fit<T>(parts: &mut Vec<(u8, T)>, width: usize, wide: impl Fn(&[(u8, T)]) -> usize) {
    drop_until(parts, |parts| wide(parts) <= width);
}

/// Leaves out of `parts`, each with its rank, as many as it takes for the
/// rest to fit: the part of the highest rank first, and of several the last.
/// A part of rank 0 always stays.
pub(super) fn drop_until<T>(parts: &mut Vec<(u8, T)>, mut fits: impl FnMut(&[(u8, T)]) -> bool) {
    while !fits(parts) {
        let droppable = (0..parts.len()).filter(|&i| parts[i].0 > 0);
        let Some(i) = droppable.max_by_key(|&i| (parts[i].0, i)) else { break };
        parts.remove(i);
    }
}

/// A part of a line: its rank, as in [`drop_until`], and its text.
pub(super) type Part = (u8, Vec<Span<'static>>);

/// The `parts` that fit in `width` columns, after `lead`, with " · " between
/// two, and a space at the end. None if there are none.
pub(super) fn joined(lead: &'static str, mut parts: Vec<Part>, width: usize) -> Option<Line<'static>> {
    const BETWEEN: &str = " · ";
    drop_to_fit(&mut parts, width, |parts| {
        let text: usize = parts.iter().flat_map(|(_, spans)| spans).map(Span::width).sum();
        Span::raw(lead).width() + text + Span::raw(BETWEEN).width() * parts.len().saturating_sub(1) + 1
    });
    if parts.is_empty() {
        return None;
    }
    // On a border, the text would take its color, too dark to read.
    let mut line = Line::styled("", Style::new().fg(Color::Reset));
    for (i, (_, spans)) in parts.into_iter().enumerate() {
        line.push_span(Span::styled(if i == 0 { lead } else { BETWEEN }, dim()));
        line.extend(spans);
    }
    line.push_span(Span::raw(" "));
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_highest_rank_goes_first_and_rank_0_stays() {
        let wide = |parts: &[(u8, &str)]| parts.iter().map(|p| p.1.len()).sum();
        let kept = |width| {
            let mut parts = vec![(0, "must"), (2, "useful"), (3, "less"), (3, "also"), (1, "needed")];
            drop_to_fit(&mut parts, width, wide);
            parts.into_iter().map(|p| p.1).collect::<Vec<_>>()
        };
        assert_eq!(kept(24), ["must", "useful", "less", "also", "needed"]);
        assert_eq!(kept(23), ["must", "useful", "less", "needed"], "of one rank, the last");
        assert_eq!(kept(16), ["must", "useful", "needed"]);
        assert_eq!(kept(15), ["must", "needed"], "in their order");
        assert_eq!(kept(0), ["must"]);
    }
}
