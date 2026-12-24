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

/// The first parts of `title`, which " · " separates, as many as fit in
/// `width` columns; the first one always.
pub(crate) fn first_parts(title: &str, width: usize) -> &str {
    if Span::raw(title).width() <= width {
        return title;
    }
    // Up to each separator, with the space before it.
    let ends = title.match_indices(" · ").map(|(at, _)| at + 1);
    let fitting = ends.clone().take_while(|&end| Span::raw(&title[..end]).width() <= width).last();
    fitting.or_else(|| ends.clone().next()).map_or(title, |end| &title[..end])
}

/// Whether `text` cut to `width` columns would end inside a number, which
/// then reads as another one: in 639.2K, 26%, 0x7f00, demo.c:57, crc32 or
/// libm.so.6.0.3.
pub(super) fn cuts_a_number(text: &str, width: usize) -> bool {
    let Some((end, _)) = text.char_indices().nth(width) else { return false };
    let (shown, rest) = text.split_at(end);
    let digit = |c: char| c.is_ascii_digit();
    let in_word = |c: char| c.is_ascii_alphanumeric() || c == '.';
    let word = shown.rsplit(|c| !in_word(c)).next().unwrap_or_default();
    // A number goes on up to its unit, and one at the end of a name only
    // with more digits.
    word.starts_with(digit) && rest.starts_with(|c| in_word(c) || c == '%')
        || shown.ends_with(digit) && rest.strip_prefix('.').unwrap_or(rest).starts_with(digit)
}

/// `line` as it stands in `width` columns: with an ellipsis at its end if it
/// is cut inside a number.
pub(super) fn numbers_whole(line: Line<'static>, width: usize) -> Line<'static> {
    if line.width() > width && cuts_a_number(&line.to_string(), width) { cut_marked(line, width) } else { line }
}

/// `line` in `width` columns, with an ellipsis at its end if it is cut.
pub(super) fn cut_marked(mut line: Line<'static>, width: usize) -> Line<'static> {
    if line.width() <= width {
        return line;
    }
    // What is left for the spans to come; none once one was cut.
    let mut left = Some(width.saturating_sub(1));
    line.spans.retain_mut(|span| {
        let Some(room) = left else { return false };
        left = room.checked_sub(span.width());
        if left.is_none() {
            span.content = format!("{}…", first_columns(&span.content, room)).into();
        }
        true
    });
    line
}

/// As much of the beginning of `text` as fits in `width` columns. Some characters take
/// two, as those of Chinese do.
fn first_columns(text: &str, width: usize) -> &str {
    let mut taken = 0;
    let end = text.char_indices().find(|&(at, c)| {
        taken += Span::raw(&text[at..at + c.len_utf8()]).width();
        taken > width
    });
    end.map_or(text, |(at, _)| &text[..at])
}

/// [`first_parts`] of a line of spans.
pub(super) fn first_parts_of(mut line: Line<'static>, width: usize) -> Line<'static> {
    let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    let mut left = first_parts(&text, width).len();
    for span in &mut line.spans {
        let kept = span.content.len().min(left);
        left -= kept;
        if kept < span.content.len() {
            span.content = span.content[..kept].to_string().into();
        }
    }
    line
}

/// A part of a line: its rank, as in [`drop_until`], and its text.
pub(crate) type Part = (u8, Vec<Span<'static>>);

/// The `parts` that fit in `width` columns, one after the other. What stands
/// between two is in the second one.
pub(crate) fn fitted(mut parts: Vec<Part>, width: usize) -> Line<'static> {
    drop_to_fit(&mut parts, width, |parts| parts.iter().flat_map(|(_, spans)| spans).map(Span::width).sum());
    Line::from(parts.into_iter().flat_map(|(_, spans)| spans).collect::<Vec<_>>())
}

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

/// `lines`, each on as many rows of `width` columns as it takes (see
/// [`wrapped`]).
pub(crate) fn indented(lines: Vec<Line<'static>>, width: u16) -> Vec<Line<'static>> {
    lines.into_iter().flat_map(|line| wrapped(line, usize::from(width))).collect()
}

/// `line` on as many rows of `width` columns as it takes, wrapped between
/// words whatever their styles. The rows after the first start `indent`
/// columns in.
pub(super) fn flowed(line: Line<'static>, width: usize, indent: usize) -> Vec<Line<'static>> {
    if line.width() <= width || width <= indent {
        return vec![line];
    }
    let wide = |c: char| Span::raw(c.to_string()).width();
    let text: Vec<(char, Style)> =
        line.spans.iter().flat_map(|span| span.content.chars().map(|c| (c, span.style))).collect();
    let mut rows: Vec<Line> = Vec::new();
    let mut from = 0;
    while from < text.len() {
        let first = rows.is_empty();
        let room = if first { width } else { width - indent };
        // As many characters as fit, one at least.
        let mut used = 0;
        let fitting = text[from..].iter().take_while(|(c, _)| {
            used += wide(*c);
            used <= room
        });
        let end = from + fitting.count().max(1);
        // Up to the last space before a word that does not fit whole. One
        // longer than a row breaks at the row's end.
        let spaces = (from..end).rev().filter(|&at| text[at].0 == ' ');
        let between = spaces.into_iter().find(|&at| text[from..at].iter().any(|(c, _)| *c != ' '));
        let stop = match text.get(end) {
            Some((c, _)) if *c != ' ' => between.unwrap_or(end),
            _ => end,
        };
        let shown = from..stop - text[from..stop].iter().rev().take_while(|(c, _)| *c == ' ').count();
        let mut spans: Vec<Span> = Vec::new();
        if !first {
            spans.push(Span::raw(" ".repeat(indent)));
        }
        for same in text[shown].chunk_by(|a, b| a.1 == b.1) {
            spans.push(Span::styled(same.iter().map(|(c, _)| c).collect::<String>(), same[0].1));
        }
        rows.push(Line::from(spans).style(line.style));
        from = stop + text[stop..].iter().take_while(|(c, _)| *c == ' ').count();
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_several_styles_flows_on() {
        let red = Style::new().fg(ratatui::style::Color::Red);
        let line =
            || Line::from(vec![Span::styled(" 12 ", red), Span::raw("events are missing"), Span::raw("  (+1s)")]);
        let text = |width| -> Vec<String> { flowed(line(), width, 1).iter().map(Line::to_string).collect() };
        assert_eq!(text(40), [" 12 events are missing  (+1s)"]);
        assert_eq!(text(28), [" 12 events are missing", " (+1s)"]);
        assert_eq!(text(14), [" 12 events are", " missing", " (+1s)"]);
        assert_eq!(text(5), [" 12", " even", " ts", " are", " miss", " ing", " (+1s", " )"]);
        assert_eq!(flowed(line(), 14, 1)[0].spans[0], Span::styled(" 12 ", red), "the styles stay");
        for width in 2..40 {
            let rows = text(width);
            let all: String = rows.iter().flat_map(|row| row.chars()).filter(|c| *c != ' ').collect();
            assert_eq!(all, "12eventsaremissing(+1s)", "nothing is lost at {width}");
            assert!(rows.iter().all(|row| row.chars().count() <= width), "{width}: {rows:?}");
        }
    }

    #[test]
    fn a_title_loses_its_last_parts() {
        let title = " sites · 12 · by live bytes (s) ";
        assert_eq!(first_parts(title, 32), title);
        assert_eq!(first_parts(title, 31), " sites · 12 ");
        assert_eq!(first_parts(title, 12), " sites · 12 ");
        assert_eq!(first_parts(title, 11), " sites ");
        assert_eq!(first_parts(title, 0), " sites ", "the first part stays");
        assert_eq!(first_parts(" one part only ", 5), " one part only ");
        let line = || Line::from(vec![Span::raw(" ▁▂ "), Span::raw("1s · 2 "), Span::raw("freed · 3%")]);
        let text = |line: Line| line.spans.iter().map(|s| s.content.as_ref()).collect::<String>();
        assert_eq!(text(first_parts_of(line(), 24)), " ▁▂ 1s · 2 freed · 3%");
        assert_eq!(text(first_parts_of(line(), 20)), " ▁▂ 1s · 2 freed ");
        assert_eq!(text(first_parts_of(line(), 10)), " ▁▂ 1s ");
    }

    #[test]
    fn a_cut_inside_a_number_is_told() {
        let cuts = |text: &str| -> Vec<String> {
            let widths = (0..=text.len()).filter(|&width| cuts_a_number(text, width));
            widths.map(|width| text[..width].to_string()).collect()
        };
        assert_eq!(cuts(" 1.6M in 21 blocks"), [" 1", " 1.", " 1.6", " 1.6M in 2"]);
        assert_eq!(cuts("26% freed"), ["2", "26"]);
        assert_eq!(cuts("arena 0x7f"), ["arena 0", "arena 0x", "arena 0x7"]);
        assert_eq!(cuts("demo.c:57"), ["demo.c:5"]);
        assert_eq!(cuts("crc32"), ["crc3"]);
        assert_eq!(cuts("libm.so.6.0"), ["libm.so.6"]);
        assert_eq!(cuts("utf8_text(int)"), [""; 0], "a name is cut without a number's end");
    }

    #[test]
    fn a_number_cut_short_is_marked() {
        let line = || Line::from(vec![Span::raw("free "), Span::raw("a.c:57"), Span::raw("2 b")]);
        let text = |width| numbers_whole(line(), width).to_string();
        assert_eq!(text(14), "free a.c:572 b");
        assert_eq!(text(12), "free a.c:572 b", "cut after a number: nothing to mark");
        assert_eq!(text(11), "free a.c:5…");
        assert_eq!(text(10), "free a.c:…");
        assert_eq!(text(9), "free a.c:572 b", "before one");
        assert_eq!(text(0), "free a.c:572 b");
        let text = |width| cut_marked(line(), width).to_string();
        assert_eq!(text(14), "free a.c:572 b");
        assert_eq!(text(12), "free a.c:57…");
        assert_eq!(text(9), "free a.c…");
        assert_eq!(text(1), "…");
        let text = |width| cut_marked(Line::raw("名前: Ana"), width).to_string();
        assert_eq!([9, 8, 5, 4, 3, 2].map(text), ["名前: Ana", "名前: A…", "名前…", "名…", "名…", "…"]);
    }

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
