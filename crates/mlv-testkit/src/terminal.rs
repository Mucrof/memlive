//! A program in a terminal of its own, for the tests of memlive's interface:
//! the screen it draws, and the keys typed at it.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Held while a test makes its terminal and starts its program in it: openpty
/// makes its descriptors without close-on-exec, and a program another test
/// starts meanwhile would keep a copy.
static SPAWNING: Mutex<()> = Mutex::new(());

/// A terminal's screen, as far as memlive's interface writes to one: text, and
/// where the cursor goes.
pub struct Screen {
    pub columns: usize,
    pub rows: Vec<Vec<char>>,
    x: usize,
    y: usize,
    /// The start of an escape sequence or a character whose rest is still to
    /// come.
    rest: Vec<u8>,
}

impl Screen {
    fn new((columns, rows): (u16, u16)) -> Screen {
        let columns = columns as usize;
        Screen { columns, rows: vec![vec![' '; columns]; rows as usize], x: 0, y: 0, rest: Vec::new() }
    }

    fn take(&mut self, bytes: &[u8]) {
        let mut all = std::mem::take(&mut self.rest);
        all.extend(bytes);
        let whole = match std::str::from_utf8(&all) {
            Ok(_) => all.len(),
            Err(e) => e.valid_up_to(),
        };
        let text = std::str::from_utf8(&all[..whole]).expect("cut where it is valid");
        let mut at = 0;
        while let Some(c) = text[at..].chars().next() {
            if c != '\x1b' {
                self.put(c);
                at += c.len_utf8();
                continue;
            }
            let Some(len) = sequence(&text[at..]) else { break };
            self.obey(&text[at..at + len]);
            at += len;
        }
        self.rest = all[at..].to_vec();
    }

    fn put(&mut self, c: char) {
        match c {
            '\r' => self.x = 0,
            '\n' => self.y = (self.y + 1).min(self.rows.len() - 1),
            c if c.is_control() => {}
            c => {
                if self.x < self.columns {
                    self.rows[self.y][self.x] = c;
                }
                self.x += 1;
            }
        }
    }

    /// Does what an escape sequence says, if it moves the cursor or clears.
    fn obey(&mut self, sequence: &str) {
        let Some(csi) = sequence.strip_prefix("\x1b[") else { return };
        let (parameters, what) = csi.split_at(csi.len() - 1);
        let mut numbers = parameters.split(';').map(|n| n.parse::<usize>().unwrap_or(0));
        match what {
            "H" => {
                self.y = numbers.next().unwrap_or(0).max(1).min(self.rows.len()) - 1;
                self.x = numbers.next().unwrap_or(0).max(1) - 1;
            }
            "J" => self.rows.iter_mut().for_each(|row| row.fill(' ')),
            "h" | "l" if parameters == "?1049" => self.rows.iter_mut().for_each(|row| row.fill(' ')),
            _ => {}
        }
    }

    pub fn text(&self) -> String {
        self.rows.iter().map(|row| row.iter().collect::<String>().trim_end().to_string() + "\n").collect()
    }
}

/// The length of the escape sequence `text` starts with, if it is all there.
fn sequence(text: &str) -> Option<usize> {
    let ends = |c: char| ('@'..='~').contains(&c);
    match text.as_bytes().get(1)? {
        b'[' => text[2..].find(ends).map(|i| i + 3),
        // A string, such as a title: up to BEL or ST.
        b']' | b'_' | b'P' => text.find('\x07').map(|i| i + 1).or_else(|| text[2..].find("\x1b\\").map(|i| i + 4)),
        b'(' | b')' => (text.len() > 2).then_some(3),
        _ => Some(2),
    }
}

/// A program in a terminal of its own, killed when dropped.
pub struct Terminal {
    pub program: Child,
    /// This end of it: what is written here is typed there.
    pub terminal: File,
    pub screen: Screen,
    /// All the program wrote so far, as the terminal got it.
    pub written: Vec<u8>,
    patience: Duration,
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

impl Terminal {
    /// Starts `cmd` in a terminal of `size` columns and rows. What the test
    /// waits for may take `patience`.
    pub fn start(cmd: &mut Command, size: (u16, u16), patience: Duration) -> Terminal {
        let spawning = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        let (mut master, mut slave) = (0, 0);
        let window = libc::winsize { ws_row: size.1, ws_col: size.0, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: valid out-pointers; the descriptors are owned below.
        let (terminal, slave) = unsafe {
            assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &window), 0);
            libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
        };
        cmd.stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave);
        let program = cmd.spawn().expect("starting the program");
        drop(spawning);
        Terminal { program, terminal, screen: Screen::new(size), written: Vec::new(), patience }
    }

    /// Leaves no room for what the program writes, as a terminal does that has
    /// stopped reading: its next write waits until [`Terminal::read`]. What fills
    /// the room shows nothing.
    pub fn stop_reading(&mut self) {
        let mut end = self.other_end();
        // The kernel makes room once more as it hands over what it was given,
        // which it does a little later.
        let mut full = 0;
        while full < 5 {
            full = if end.write(&[0; 4096]).is_ok() { 0 } else { full + 1 };
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Writes `text` to the terminal, as another program does that uses it.
    pub fn others_write(&mut self, text: &str) {
        self.other_end().write_all(text.as_bytes()).expect("room in the terminal");
    }

    /// The end of the terminal that programs write to, which this one never
    /// waits for.
    fn other_end(&self) -> File {
        let mut name = [0; 128];
        // SAFETY: writes the name of the terminal's other end into `name`, of
        // the length given.
        let named = unsafe { libc::ptsname_r(self.terminal.as_raw_fd(), name.as_mut_ptr().cast(), name.len()) };
        let name = std::ffi::CStr::from_bytes_until_nul(&name).ok().and_then(|n| n.to_str().ok());
        let Some(name) = name.filter(|_| named == 0) else { panic!("the terminal has no name") };
        let flags = libc::O_NOCTTY | libc::O_NONBLOCK;
        OpenOptions::new().write(true).custom_flags(flags).open(name).expect("the terminal's other end")
    }

    pub fn read(&mut self) {
        let mut buf = [0u8; 65536];
        while let Ok(n @ 1..) = self.terminal.read(&mut buf) {
            self.written.extend_from_slice(&buf[..n]);
            self.screen.take(&buf[..n]);
        }
    }

    /// Whether `seen` becomes true of the screen within `time`.
    pub fn shows_within(&mut self, time: Duration, seen: impl Fn(&Screen) -> bool) -> bool {
        let deadline = Instant::now() + time;
        loop {
            self.read();
            if seen(&self.screen) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits until `seen` is true of the screen; `what` says what that is.
    pub fn until(&mut self, what: &str, seen: impl Fn(&Screen) -> bool) {
        assert!(self.shows_within(self.patience, seen), "never saw {what}:\n{}", self.screen.text());
    }

    pub fn until_text(&mut self, text: &str) {
        self.until(text, |screen| screen.text().contains(text));
    }

    /// Types `bytes`.
    pub fn write(&mut self, bytes: &[u8]) {
        self.terminal.write_all(bytes).expect("a key");
    }

    /// How the program ended; waits until it has, as it does when its user
    /// leaves.
    pub fn status(&mut self) -> ExitStatus {
        let deadline = Instant::now() + self.patience;
        loop {
            self.read();
            if let Some(status) = self.program.try_wait().expect("the program's end") {
                self.read();
                return status;
            }
            assert!(Instant::now() < deadline, "the program did not end:\n{}", self.screen.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits until the program has ended well.
    pub fn ends(&mut self) {
        let status = self.status();
        assert!(status.success(), "{status}");
    }
}
