//! The tab line: every tab's number and title. On a terminal too narrow for
//! all of it, the line closes up, then shortens the titles, then keeps the
//! numbers alone. The tab shown and Help keep their whole titles, so that
//! the way to Help is always in sight.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};

use crate::app::{App, Tab};
use crate::spots::Spot;
use crate::ui::dim;

/// How the line writes the tabs that are neither the one shown nor Help.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Titles {
    Whole,
    Short,
    /// The numbers alone.
    Numbers,
    /// Not at all.
    LeftOut,
}

/// The forms of the line, the widest first, each with what it puts between
/// two tabs.
const FORMS: [(Titles, &str); 6] = [
    (Titles::Whole, " │ "),
    (Titles::Whole, "  "),
    (Titles::Short, "  "),
    (Titles::Numbers, "  "),
    (Titles::Numbers, " "),
    (Titles::LeftOut, "  "),
];

/// A tab on the line: what is written of it, and the column that starts at.
struct Place {
    tab: Tab,
    x: u16,
    text: String,
}

impl Place {
    /// The first column after it.
    fn end(&self) -> u16 {
        self.x + self.text.chars().count() as u16
    }
}

/// Where a line `width` columns wide has each tab while `shown` is shown,
/// and what stands between two: the widest form that fits, or the narrowest,
/// which the screen then cuts.
fn places(shown: Tab, width: u16) -> (Vec<Place>, &'static str) {
    let form = |(titles, between): (Titles, &'static str)| {
        let mut line: Vec<Place> = Vec::new();
        for (i, tab) in Tab::ALL.into_iter().enumerate() {
            let number = i + 1;
            let text = match titles {
                _ if tab == shown || tab == Tab::Help => format!("{number} {}", tab.title()),
                Titles::Whole => format!("{number} {}", tab.title()),
                Titles::Short => format!("{number} {}", tab.short_title()),
                Titles::Numbers => number.to_string(),
                Titles::LeftOut => continue,
            };
            let x = line.last().map_or(1, |p| p.end() + between.chars().count() as u16);
            line.push(Place { tab, x, text });
        }
        (line, between)
    };
    let fits = |line: &[Place]| line.last().is_none_or(|p| p.end() <= width);
    let mut forms = FORMS.into_iter().map(form);
    forms.clone().find(|(line, _)| fits(line)).or_else(|| forms.next_back()).unwrap_or_default()
}

pub(super) fn draw_tabs(f: &mut Frame, area: Rect, app: &App) {
    if area.is_empty() {
        return;
    }
    let buf = f.buffer_mut();
    buf.set_style(area, dim());
    let (line, between) = places(app.tab, area.width);
    let mut write = |x: u16, text: &str, style: Style| {
        let room = area.width.saturating_sub(x) as usize;
        buf.set_stringn(area.x + x.min(area.width - 1), area.y, text, room, style);
    };
    for (i, place) in line.iter().enumerate() {
        if i > 0 {
            write(line[i - 1].end(), between, dim());
        }
        let shown = Style::new().fg(Color::White).bold().underlined();
        write(place.x, &place.text, if place.tab == app.tab { shown } else { dim() });
        let title = Rect { x: area.x + place.x, width: place.end() - place.x, ..area };
        app.note(title.intersection(area), Spot::Tab(place.tab));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line's text in `width` columns, cut where the screen ends.
    fn line(shown: Tab, width: u16) -> String {
        let (line, between) = places(shown, width);
        let texts: Vec<String> = line.into_iter().map(|p| p.text).collect();
        format!(" {}", texts.join(between)).chars().take(width as usize).collect()
    }

    #[test]
    fn titles_shorten_before_help_leaves_the_screen() {
        let whole = " 1 Map │ 2 Mappings │ 3 Sites │ 4 Threads │ 5 Events │ 6 Stats │ 7 Malloc │ 8 Help";
        assert_eq!(line(Tab::Sites, 82), whole);
        let closed_up = " 1 Map  2 Mappings  3 Sites  4 Threads  5 Events  6 Stats  7 Malloc  8 Help";
        assert_eq!(line(Tab::Sites, 81), closed_up);
        assert_eq!(line(Tab::Sites, 75), closed_up);
        assert_eq!(line(Tab::Mappings, 62), " 1 Map  2 Mappings  3 Site  4 Thr  5 Ev  6 Stat  7 Mal  8 Help");
        assert_eq!(line(Tab::Mappings, 40), " 1  2 Mappings  3  4  5  6  7  8 Help");
        assert_eq!(line(Tab::Mappings, 30), " 1 2 Mappings 3 4 5 6 7 8 Help");
        assert_eq!(line(Tab::Mappings, 20), " 2 Mappings  8 Help");
    }

    /// Down to the width of the longest title and Help's, every tab's line
    /// names the tab shown and ends with the way to Help.
    #[test]
    fn every_tab_s_line_ends_with_help() {
        for shown in Tab::ALL {
            for width in 19..=120 {
                let line = line(shown, width);
                assert!(line.ends_with("8 Help"), "{shown:?} at {width}: {line:?}");
                assert!(line.contains(shown.title()), "{shown:?} at {width}: {line:?}");
            }
        }
    }

    /// Each tab's place is where its text is on the line.
    #[test]
    fn places_are_where_the_texts_are() {
        for width in [20, 30, 40, 60, 80, 120] {
            let text: Vec<char> = line(Tab::Events, width).chars().collect();
            for p in places(Tab::Events, width).0 {
                let there: String = text[p.x as usize..p.end() as usize].iter().collect();
                assert_eq!(there, p.text, "{:?} at {width}", p.tab);
            }
        }
    }
}
