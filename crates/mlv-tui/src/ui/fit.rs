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

/// `line` on as many rows of `width` columns as it takes. Its last span
/// wraps between words, under where its text starts; what comes before it,
/// a key or a name, stands on the first row alone.
pub(super) fn wrapped(mut line: Line<'static>, width: usize) -> Vec<Line<'static>> {
    if line.width() <= width || width == 0 {
        return vec![line];
    }
    let Some(last) = line.spans.pop() else { return vec![line] };
    let text = last.content.trim_start();
    line.push_span(Span::raw(" ".repeat(last.content.len() - text.len())));
    let lead = line.width();
    // Where that leaves too little room, the rows after the first start
    // further left.
    const ROOM: usize = 20;
    let indent = if width >= lead + ROOM { lead } else { lead.min(width / 3) };
    let wide = |text: &str| Span::raw(text).width();
    let mut rows = vec![String::new()];
    let mut used = lead;
    for word in text.split(' ') {
        let mut word = word;
        let mut row = rows.last().map_or("", |row| row);
        let between = usize::from(!row.is_empty());
        if used + between + wide(word) > width && (!row.is_empty() || indent + wide(word) <= width || used >= width) {
            rows.push(String::new());
            (used, row) = (indent, "");
        }
        if !row.is_empty() {
            rows.last_mut().expect("a row").push(' ');
            used += 1;
        }
        // One longer than a row breaks at the row's end.
        while used + wide(word) > width {
            let end = word.char_indices().nth(width - used).map_or(word.len(), |(at, _)| at);
            rows.last_mut().expect("a row").push_str(&word[..end]);
            rows.push(String::new());
            (word, used) = (&word[end..], indent);
        }
        rows.last_mut().expect("a row").push_str(word);
        used += wide(word);
    }
    let mut rows = rows.into_iter().map(|row| Span::styled(row, last.style));
    line.extend(rows.next());
    let style = line.style;
    let rest = rows.map(|row| Line::from(vec![Span::raw(" ".repeat(indent)), row]).style(style));
    std::iter::once(line).chain(rest).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_wraps_under_itself() {
        let text = |line: Line<'static>, width| -> Vec<String> {
            let rows = wrapped(line, width);
            rows.iter().map(|row| row.spans.iter().map(|s| s.content.as_ref()).collect()).collect()
        };
        let key = || Line::from(vec![Span::raw("  b  "), Span::raw("contours between mappings")]);
        assert_eq!(text(key(), 30), ["  b  contours between mappings"]);
        assert_eq!(text(key(), 25), ["  b  contours between", "     mappings"]);
        assert_eq!(text(key(), 16), ["  b  contours", "     between", "     mappings"]);
        assert_eq!(text(key(), 12), ["  b  ", "    contours", "    between", "    mappings"]);
        assert_eq!(text(Line::raw("  two words"), 8), ["  two", "  words"]);
        assert_eq!(text(Line::raw("/a/path/without/spaces"), 9), ["/a/path/w", "ithout/sp", "aces"]);
        for width in 0..40 {
            let rows = text(key(), width);
            let all: String = rows.iter().flat_map(|row| row.chars()).filter(|c| *c != ' ').collect();
            assert_eq!(all, "bcontoursbetweenmappings", "nothing is lost at {width}");
            assert!(width < 5 || rows.iter().all(|row| row.chars().count() <= width), "{width}: {rows:?}");
        }
    }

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
