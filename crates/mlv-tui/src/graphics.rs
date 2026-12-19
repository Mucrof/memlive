//! The pixel minimap: where the terminal can show images, the minimap is an
//! image with a pixel per equal share of the mapped memory, instead of
//! braille's eight dots per character.
//!
//! Whether it can is asked of the terminal itself, once, when the interface
//! starts, and never of the user: kitty's graphics protocol (answered by
//! kitty and ghostty) or sixel (in the device attributes, answered by xterm
//! as a VT340, foot, mlterm, WezTerm, contour, and tmux when built with it).
//! A terminal that answers neither keeps braille, which works everywhere,
//! and so does `MEMLIVE_GRAPHICS=off`.
//!
//! ratatui-image encodes the images; the asking is done here, because its
//! own turns tmux's passthrough on for the pane (a setting of the user's)
//! and leaves a thread reading the keyboard when the terminal is slow to
//! answer. tmux and GNU screen take kitty's question for a title, so inside
//! them only tmux's own sixel is used, and only when tmux says the terminal
//! it draws to shows sixel.

use std::cell::{Cell, RefCell};
use std::io::{IsTerminal, Write};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use image::{DynamicImage, Rgb, RgbImage};
use ratatui::layout::{Rect, Size};
use ratatui_image::picker::cap_parser::{Parser, Response};
use ratatui_image::protocol::Protocol;
use ratatui_image::protocol::kitty::Kitty;
use ratatui_image::protocol::sixel::Sixel;

/// How the terminal shows images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Images {
    /// kitty's graphics protocol, placed with its Unicode placeholders,
    /// compressed where the terminal takes compressed images.
    Kitty {
        compress: bool,
    },
    Sixel,
}

#[derive(Clone, Copy, Debug)]
pub struct Graphics {
    pub images: Images,
    /// A character cell in pixels, as the terminal said when asked.
    pub cell: (u16, u16),
}

static GRAPHICS: OnceLock<Option<Graphics>> = OnceLock::new();

/// Asks the terminal whether it shows images, once. Call it with the
/// terminal in raw mode on the alternate screen, before its input is read,
/// and clear the screen after: a terminal that knows none of the questions
/// may print them.
pub fn detect() -> Option<Graphics> {
    *GRAPHICS.get_or_init(ask)
}

thread_local! {
    /// What this thread draws goes into a file (see [`without_images`]).
    static FOR_A_FILE: Cell<bool> = const { Cell::new(false) };
}

/// What [`detect`] found: `None` before it ran and where images cannot be
/// shown.
pub fn graphics() -> Option<Graphics> {
    if FOR_A_FILE.get() {
        return None;
    }
    GRAPHICS.get().copied().flatten()
}

/// Runs `draw` as on a terminal that shows no images, whatever this one
/// shows. The cells of an image hold the sequences that have a terminal draw
/// it, which are no characters a file could show.
pub fn without_images<T>(draw: impl FnOnce() -> T) -> T {
    let before = FOR_A_FILE.replace(true);
    let drawn = draw();
    FOR_A_FILE.set(before);
    drawn
}

fn set(var: &str) -> bool {
    std::env::var_os(var).is_some_and(|v| !v.is_empty())
}

fn ask() -> Option<Graphics> {
    if std::env::var("MEMLIVE_GRAPHICS").is_ok_and(|v| v == "off") {
        return None;
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return None;
    }
    // Konsole draws neither kitty's placeholders nor sixel reliably
    // (ratatui-image's table of terminals).
    if set("KONSOLE_VERSION") {
        return None;
    }
    // A multiplexer between memlive and the terminal. TMUX names tmux, but
    // a terminal started from inside tmux inherits it too, so the pane is
    // checked; TMUX and STY are gone under sudo, where TERM stays.
    let term = std::env::var("TERM").unwrap_or_default();
    let multiplexer =
        (set("TMUX") && in_tmux_pane()) || set("STY") || term.starts_with("tmux") || term.starts_with("screen");
    if multiplexer && !tmux_shows_sixel() {
        return None;
    }
    // WezTerm takes kitty's images but does not draw its placeholders.
    let wezterm = set("WEZTERM_EXECUTABLE") || std::env::var("TERM_PROGRAM").is_ok_and(|p| p == "WezTerm");
    let mut questions = String::new();
    if !multiplexer && !wezterm {
        // A one-pixel image of each kind, plain and compressed, only queried.
        questions.push_str("\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\");
        questions.push_str("\x1b_Gi=32,s=1,v=1,a=q,t=d,f=24,o=z;eJxjYGAAAAADAAE=\x1b\\");
    }
    // The device attributes (4: sixel), the cell's size in pixels, and the
    // status report, which every terminal answers, last.
    questions.push_str("\x1b[c\x1b[16t\x1b[5n");
    let (images, cell) = choose(&query(&questions, Duration::from_secs(2))?)?;
    // xterm does not say the cell's size (window reports are off there by
    // default) but fills in the window's.
    let cell = cell.or_else(cell_from_window).filter(|&(w, h)| (2..=200).contains(&w) && (4..=400).contains(&h))?;
    Some(Graphics { images, cell })
}

/// The images a terminal shows from its answers, kitty's before sixel,
/// and the cell's size if it said it.
fn choose(answers: &[Response]) -> Option<(Images, Option<(u16, u16)>)> {
    let (mut kitty, mut compress, mut sixel, mut cell) = (false, false, false, None);
    for answer in answers {
        match answer {
            Response::Kitty => kitty = true,
            Response::KittyCompression => compress = true,
            Response::Sixel => sixel = true,
            Response::CellSize(Some(size)) => cell = Some(*size),
            _ => {}
        }
    }
    let images = if kitty {
        Images::Kitty { compress }
    } else if sixel {
        Images::Sixel
    } else {
        return None;
    };
    Some((images, cell))
}

/// Writes `questions` to the terminal and reads the answers until the
/// status report's, or for `timeout`.
fn query(questions: &str, timeout: Duration) -> Option<Vec<Response>> {
    let mut out = std::io::stdout().lock();
    out.write_all(questions.as_bytes()).ok()?;
    out.flush().ok()?;
    let deadline = Instant::now() + timeout;
    let mut parser = Parser::new();
    let mut answers = Vec::new();
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let mut fd = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, valid for the call.
        let ready = unsafe { libc::poll(&mut fd, 1, left.as_millis().clamp(1, 60_000) as i32) };
        if ready < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if ready <= 0 {
            return None;
        }
        // A byte at a time, so that nothing typed after the answers is
        // taken from the interface.
        let mut byte = 0u8;
        // SAFETY: reads at most one byte into `byte`.
        if unsafe { libc::read(libc::STDIN_FILENO, (&raw mut byte).cast(), 1) } != 1 {
            return None;
        }
        for answer in parser.push(char::from(byte)) {
            if answer == Response::Status {
                return Some(answers);
            }
            answers.push(answer);
        }
    }
}

/// The cell's size from the window's size in pixels, where the terminal
/// fills it in.
fn cell_from_window() -> Option<(u16, u16)> {
    // SAFETY: an all-zero winsize is valid, and TIOCGWINSZ fills it.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } != 0 {
        return None;
    }
    if ws.ws_col == 0 || ws.ws_row == 0 || ws.ws_xpixel == 0 || ws.ws_ypixel == 0 {
        return None;
    }
    Some((ws.ws_xpixel / ws.ws_col, ws.ws_ypixel / ws.ws_row))
}

/// Whether this terminal is a pane of the tmux that TMUX names.
fn in_tmux_pane() -> bool {
    let Ok(tty) = std::fs::read_link("/proc/self/fd/0") else {
        return false;
    };
    Command::new("tmux")
        .args(["list-panes", "-a", "-F", "#{pane_tty}"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).lines().any(|l| std::path::Path::new(l) == tty)
        })
}

/// Whether tmux, which draws sixel images itself, was built with them and
/// knows the terminal it draws to shows them. Only reads tmux's state.
fn tmux_shows_sixel() -> bool {
    Command::new("tmux")
        .args(["display-message", "-p", "#{sixel_support} #{client_termfeatures}"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            let mut words = text.split_whitespace();
            o.status.success()
                && words.next() == Some("1")
                && words.next().is_some_and(|f| f.split(',').any(|f| f == "sixel"))
        })
}

/// The id of memlive's image in a kitty terminal: one per process, sent
/// again in place as the minimap changes.
fn kitty_id() -> u32 {
    0x6d00_0000 | (std::process::id() & 0x00ff_ffff)
}

/// Frees memlive's image in a kitty terminal, before leaving.
pub fn forget() {
    if let Some(Graphics { images: Images::Kitty { .. }, .. }) = graphics() {
        let mut out = std::io::stdout().lock();
        let _ = write!(out, "\x1b_Ga=d,d=I,i={},q=2\x1b\\", kitty_id());
        let _ = out.flush();
    }
}

/// How often the minimap's image is made again while the model changes:
/// encoding it (sixel above all) costs more than drawing braille.
const REFRESH: Duration = Duration::from_millis(500);

/// The minimap's image as last encoded for the terminal, and for what.
#[derive(Default)]
pub struct MinimapImage(RefCell<Option<Made>>);

struct Made {
    area: Rect,
    cell: (u16, u16),
    /// The state of the model it shows (see [`MinimapImage::with`]).
    state: (u64, u64),
    at: Instant,
    protocol: Protocol,
}

/// The size in pixels of an image filling `area`, and the cell's size it
/// takes. The window's own size in pixels, where the terminal keeps it,
/// follows a change of font; the answer at the start does not.
pub fn image_size(g: Graphics, area: Rect) -> ((u16, u16), u32, u32) {
    let cell = cell_from_window().unwrap_or(g.cell);
    let w = area.width as u32 * cell.0 as u32;
    let mut h = area.height as u32 * cell.1 as u32;
    // Sixel draws bands of six rows: no band may reach the row below.
    if g.images == Images::Sixel {
        h -= h % 6;
    }
    (cell, w, h)
}

impl MinimapImage {
    /// The image for `area`, made again by `make` (given its size in
    /// pixels) when the area or the cell's size changed, or when the
    /// model's `state` changed and the last one is older than [`REFRESH`];
    /// then `draw` gets it. The state is the model's count of events and the
    /// moment of its last: a count alone can be the same in two models, the
    /// present and a moment of the past. Returns when an image drawn behind
    /// its model is to be made again, for the frame then.
    pub fn with(
        &self,
        g: Graphics,
        area: Rect,
        state: (u64, u64),
        make: impl FnOnce(u32, u32) -> RgbImage,
        draw: impl FnOnce(&Protocol),
    ) -> Option<Instant> {
        let (cell, w, h) = image_size(g, area);
        let mut slot = self.0.borrow_mut();
        let stale = slot
            .as_ref()
            .is_none_or(|m| m.area != area || m.cell != cell || (m.state != state && m.at.elapsed() >= REFRESH));
        if stale {
            *slot = None;
            if w == 0 || h == 0 {
                return None;
            }
            let image = DynamicImage::ImageRgb8(make(w, h));
            let size = Size::new(area.width, area.height);
            let protocol = match g.images {
                Images::Sixel => Sixel::new(image, size, false).map(Protocol::Sixel),
                Images::Kitty { compress } => Kitty::new(image, size, kitty_id(), false, compress).map(Protocol::Kitty),
            };
            *slot = protocol.ok().map(|protocol| Made { area, cell, state, at: Instant::now(), protocol });
        }
        if let Some(m) = slot.as_ref() {
            draw(&m.protocol);
        }
        slot.as_ref().filter(|m| m.state != state).map(|m| m.at + REFRESH)
    }
}

/// `rgb` at a fraction `f` of its brightness.
pub fn dim((r, g, b): (u8, u8, u8), f: f32) -> (u8, u8, u8) {
    ((r as f32 * f) as u8, (g as f32 * f) as u8, (b as f32 * f) as u8)
}

/// `rgb` mixed with white by `f`.
pub fn lighten((r, g, b): (u8, u8, u8), f: f32) -> (u8, u8, u8) {
    let up = |c: u8| (c as f32 + (255.0 - c as f32) * f) as u8;
    (up(r), up(g), up(b))
}

/// `rgb` as a pixel.
pub fn pixel((r, g, b): (u8, u8, u8)) -> Rgb<u8> {
    Rgb([r, g, b])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answers up to the status report's, as `query` reads them.
    fn answers(bytes: &[u8]) -> Vec<Response> {
        let mut parser = Parser::new();
        let mut all = Vec::new();
        for &b in bytes {
            for answer in parser.push(char::from(b)) {
                if answer == Response::Status {
                    return all;
                }
                all.push(answer);
            }
        }
        panic!("no status report in {bytes:?}");
    }

    #[test]
    fn terminals_are_told_apart_by_their_answers() {
        // Recorded from each terminal to the questions `ask` sends: kitty
        // 0.45, xterm 407 as a VT340 and as itself, tmux 3.6 (asked
        // without kitty's question).
        let kitty = answers(b"\x1b_Gi=31;OK\x1b\\\x1b_Gi=32;OK\x1b\\\x1b[?62;52;c\x1b[6;18;9t\x1b[0n");
        assert_eq!(choose(&kitty), Some((Images::Kitty { compress: true }, Some((9, 18)))));
        let vt340 = answers(b"\x1b[?63;1;2;4;6;9;15;17;22;28c\x1b[0n");
        assert_eq!(choose(&vt340), Some((Images::Sixel, None)));
        let xterm = answers(b"\x1b[?64;1;2;6;9;15;17;18;21;22;28c\x1b[0n");
        assert_eq!(choose(&xterm), None);
        let tmux = answers(b"\x1b[?1;2;4c\x1b[6;32;16t\x1b[0n");
        assert_eq!(choose(&tmux), Some((Images::Sixel, Some((16, 32)))));
    }

    /// What takes out of each frame the characters that a terminal would act on
    /// leaves an image as it was drawn.
    #[test]
    fn an_image_reaches_the_terminal_whole() {
        use ratatui::buffer::Buffer;
        use ratatui::widgets::Widget;
        let area = Rect::new(0, 0, 62, 9);
        for images in [Images::Sixel, Images::Kitty { compress: true }, Images::Kitty { compress: false }] {
            let mut buf = Buffer::empty(area);
            let draw = |image: &Protocol| ratatui_image::Image::new(image).render(area, &mut buf);
            let black = |w, h| RgbImage::new(w, h);
            MinimapImage::default().with(Graphics { images, cell: (10, 20) }, area, (1, 10), black, draw);
            assert!(buf.content.iter().any(|cell| cell.symbol().contains('\x1b')), "{images:?}: none was drawn");
            let drawn = buf.clone();
            crate::ui::scrub(&mut buf);
            assert!(buf == drawn, "{images:?}");
        }
    }

    #[test]
    fn the_minimap_image_is_made_again_only_when_it_must() {
        let area = Rect::new(0, 0, 62, 9);
        for images in [Images::Sixel, Images::Kitty { compress: true }, Images::Kitty { compress: false }] {
            let g = Graphics { images, cell: (10, 20) };
            let image = MinimapImage::default();
            let made = std::cell::Cell::new(0);
            let make = |w: u32, h: u32| {
                made.set(made.get() + 1);
                RgbImage::from_fn(w, h, |x, y| {
                    pixel(if (x / 7 + y / 5) % 3 == 0 { (240, 171, 127) } else { (30, 60, 90) })
                })
            };
            let t = Instant::now();
            let mut drawn = 0;
            assert_eq!(image.with(g, area, (1, 10), make, |_| drawn += 1), None);
            let first = t.elapsed();
            // The same model: the image already made.
            image.with(g, area, (1, 10), make, |_| drawn += 1);
            // A changed model, within REFRESH of the last image: kept too,
            // until the frame it asks for.
            assert!(image.with(g, area, (2, 20), make, |_| drawn += 1).is_some(), "{images:?}");
            assert_eq!((made.get(), drawn), (1, 3), "{images:?}");
            // As many events at another moment are another model.
            assert!(image.with(g, area, (1, 30), make, |_| drawn += 1).is_some(), "{images:?}");
            // Another area: made again at once.
            image.with(g, Rect::new(0, 0, 40, 9), (2, 20), make, |_| drawn += 1);
            assert_eq!(made.get(), 2, "{images:?}");
            println!("{images:?}: made and encoded in {first:.2?}");
        }
    }
}
