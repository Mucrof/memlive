//! The functions of Python programs, as the agents say what they are.
//!
//! In a call stack the agent puts a number in the place of a Python function
//! ([`mlv_ebpf_common::python`]), and says once what the number stands for: the
//! function's name, its file, and the table that tells the line of each of its
//! instructions. The reader of the agent's rings puts those together here
//! ([`Codes::take`]), and the symbolizer names stacks from them ([`Codes::name`]).
//!
//! No two processes of a session give the same number, so there is one collection
//! for all of them: a child that was forked has the numbers its parent gave.
//!
//! # A number that is not known yet
//!
//! A thread writes what a number stands for before any thread can use the number.
//! But the rings are read one after the other, so a stack can come here earlier than
//! what its numbers stand for. It is in a ring by then, and the symbolizer waits
//! for it ([`Patience`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use mlv_core::{FrameName, SourceLine};
use mlv_ebpf_common::python::{Code, Frame, ITSELF, MOST_BYTES};

/// The most that is kept, in bytes: a program that makes functions without end must
/// not fill the memory. Those that come later have no name.
const MOST_KEPT: usize = 128 << 20;

/// What is counted for each function besides what is said of it.
const FOR_EACH: usize = 128;

/// What the agents of a session have said.
#[derive(Default)]
pub struct Codes {
    said: Mutex<Said>,
    /// Another function is there.
    more: Condvar,
}

#[derive(Default)]
struct Said {
    functions: HashMap<u32, Arc<Function>>,
    /// Those of which the last part has not come: the bytes so far.
    unfinished: HashMap<u32, Vec<u8>>,
    /// The names of files, which many functions share.
    files: HashSet<Arc<str>>,
    kept: usize,
}

/// A function of a Python program.
#[derive(Debug)]
struct Function {
    /// Its name with those of the classes and functions around it: `Row.__init__`.
    name: Arc<str>,
    /// As the interpreter has it, if it has one.
    file: Option<Arc<str>>,
    first_line: i32,
    /// Which line each instruction belongs to, as the interpreter keeps it
    /// (`co_linetable`).
    lines: Box<[u8]>,
}

/// How long the symbolizer waits for a number that is not known yet.
///
/// What it stands for never comes if the program has damaged its ring. After one
/// such number it waits for no other, so that names do not stop for long.
pub struct Patience(Duration);

impl Default for Patience {
    fn default() -> Patience {
        Patience(Duration::from_secs(3))
    }
}

impl Codes {
    /// Takes a part of what the number `id` stands for: `bytes`, from `at` on, of
    /// `total`.
    pub fn take(&self, id: u64, at: u64, total: u64, bytes: &[u8]) {
        let (Ok(id), Ok(at), Ok(total)) = (u32::try_from(id), usize::try_from(at), usize::try_from(total)) else {
            return;
        };
        let said = &mut *self.said.lock().unwrap_or_else(PoisonError::into_inner);
        if total > MOST_BYTES || said.functions.contains_key(&id) {
            return;
        }
        if at == 0 {
            if said.kept + total + FOR_EACH > MOST_KEPT {
                return;
            }
            said.kept += total + FOR_EACH;
        }
        let mut so_far = said.unfinished.remove(&id).unwrap_or_default();
        if so_far.len() != at || at + bytes.len() > total {
            return;
        }
        so_far.extend_from_slice(bytes);
        if so_far.len() < total {
            said.unfinished.insert(id, so_far);
            return;
        }
        let Some(mut function) = Function::read(&so_far) else { return };
        if let Some(file) = &mut function.file {
            match said.files.get(file) {
                Some(known) => *file = known.clone(),
                None => _ = said.files.insert(file.clone()),
            }
        }
        said.functions.insert(id, Arc::new(function));
        self.more.notify_all();
    }

    /// The function that `frame` is in, with the line that it was at. One that is not
    /// known is waited for with `patience`. If it stays unknown, all that is said of it
    /// is that it is a Python function.
    pub fn name(&self, frame: Frame, patience: &mut Patience) -> FrameName {
        if frame.word() == ITSELF {
            return mlv_core::python::ITSELF_NAME.into();
        }
        let started = Instant::now();
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        let function = loop {
            if let Some(function) = said.functions.get(&frame.code) {
                break Some(function.clone());
            }
            let Some(left) = patience.0.checked_sub(started.elapsed()).filter(|d| !d.is_zero()) else { break None };
            said = self.more.wait_timeout(said, left).unwrap_or_else(PoisonError::into_inner).0;
        };
        drop(said);
        let Some(function) = function else {
            patience.0 = Duration::ZERO;
            return UNKNOWN.into();
        };
        let line = frame.instruction.and_then(|i| function.line(i)).unwrap_or(0);
        let source = SourceLine { function: function.name.clone(), file: function.file.clone(), line };
        FrameName::new(vec![source]).unwrap_or_else(|| UNKNOWN.into())
    }
}

/// How a Python function reads of which nothing is known.
const UNKNOWN: &str = "Python function";

impl Function {
    /// Reads what the agent said of a function, all parts of it.
    fn read(said: &[u8]) -> Option<Function> {
        let (code, rest) = said.split_at_checked(size_of::<Code>())?;
        // SAFETY: as many bytes as a `Code`, which is plain integers.
        let code: Code = unsafe { std::ptr::read_unaligned(code.as_ptr().cast()) };
        let (name, rest) = rest.split_at_checked(code.name_bytes as usize)?;
        let (file, rest) = rest.split_at_checked(code.file_bytes as usize)?;
        let lines = rest.get(..code.table_bytes as usize)?;
        let name = text(name, code.name_width);
        let file = text(file, code.file_width);
        Some(Function {
            name: if name.is_empty() { UNKNOWN.into() } else { name.into() },
            file: (!file.is_empty()).then(|| file.into()),
            first_line: code.first_line,
            lines: lines.into(),
        })
    }

    /// The line that the instruction `at` belongs to, if it belongs to one.
    ///
    /// The table has an entry for each run of up to eight instructions: a byte with
    /// its highest bit set, which holds the kind of the entry and the run's length,
    /// and then bytes without that bit. Each entry says how many lines on from the
    /// one before it is, which is 0 for the kinds not listed here.
    fn line(&self, at: u32) -> Option<u32> {
        let (mut line, mut end) = (i64::from(self.first_line), 0u64);
        for entry in self.lines.chunk_by(|_, next| next & 0x80 == 0) {
            let (&first, rest) = entry.split_first()?;
            let kind = first >> 3 & 15;
            line += match kind {
                // One line on, or two.
                11 | 12 => i64::from(kind) - 10,
                13 | 14 => signed(rest),
                _ => 0,
            };
            end += u64::from(first & 7) + 1;
            if u64::from(at) < end {
                // Kind 15 is code without a line, which the compiler adds.
                return (kind != 15).then(|| u32::try_from(line).ok().filter(|&l| l > 0)).flatten();
            }
        }
        None
    }
}

/// The first number in `bytes`, six bits in each byte, the lowest first. The next bit
/// says that another byte follows; the lowest bit of the number is its sign.
fn signed(bytes: &[u8]) -> i64 {
    let mut number = 0;
    for (i, &byte) in bytes.iter().take(10).enumerate() {
        number |= i64::from(byte & 0x3f) << (6 * i);
        if byte & 0x40 == 0 {
            break;
        }
    }
    if number & 1 != 0 { -(number >> 1) } else { number >> 1 }
}

/// The text whose characters have `width` bytes each. A half of a character that needs
/// two, which Python allows alone, is shown as one that is not known.
fn text(bytes: &[u8], width: u8) -> String {
    let character = |n: u32| char::from_u32(n).unwrap_or(char::REPLACEMENT_CHARACTER);
    match width {
        2 => bytes.as_chunks().0.iter().map(|&c| character(u16::from_ne_bytes(c).into())).collect(),
        4 => bytes.as_chunks().0.iter().map(|&c| character(u32::from_ne_bytes(c))).collect(),
        _ => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the agent says of a function named `name` in `file` that starts at line 5.
    fn said(name: (&[u8], u8), file: (&[u8], u8), table: &[u8]) -> Vec<u8> {
        let code = Code {
            first_line: 5,
            name_width: name.1,
            file_width: file.1,
            name_bytes: name.0.len() as u32,
            file_bytes: file.0.len() as u32,
            table_bytes: table.len() as u32,
            ..Code::default()
        };
        // SAFETY: a `Code` is plain integers without gaps.
        let code = unsafe { std::slice::from_raw_parts((&raw const code).cast::<u8>(), size_of::<Code>()) };
        [code, name.0, file.0, table].concat()
    }

    fn named(codes: &Codes, code: u32, instruction: Option<u32>) -> (String, Option<String>, u32) {
        let name = codes.name(Frame { code, instruction }, &mut Patience(Duration::ZERO));
        let [line] = name.lines() else { panic!("a Python function is one function: {name:?}") };
        (line.function.to_string(), line.file.as_ref().map(|f| f.to_string()), line.line)
    }

    /// The table of a function that CPython 3.14 compiled, with calls over several
    /// lines, two loops, and code that has no line; and where Python itself says that
    /// each line begins (`co_lines`).
    #[test]
    fn the_line_of_an_instruction_is_the_one_that_python_says() {
        const TABLE: &str = "8000f106001418f305040c06e113178843dc0b0ef70500090c8803d91317f005000509f000040c06f30a\
                             0010148803dc1013f10003140ae1181bf30503140af30003110a8805f008000c118e3ddc121cd8101ed8\
                             1217f503011118f30303130ef000030d0ef10d001014f414000a0e886bd7091ad4091a9863d8080b8f08\
                             89088c0af703000a1be00b0f804bf9f223040c06f71e000a1bd6091ae00b0f804bfa";
        const LINES: [(u32, u32); 28] = [
            (0, 5),
            (1, 8),
            (3, 6),
            (7, 8),
            (10, 9),
            (15, 7),
            (24, 8),
            (26, 6),
            (28, 11),
            (33, 12),
            (40, 14),
            (42, 12),
            (51, 16),
            (59, 17),
            (64, 18),
            (65, 19),
            (66, 18),
            (72, 17),
            (77, 11),
            (79, 21),
            (99, 22),
            (115, 21),
            (123, 23),
            (125, 0),
            (127, 6),
            (130, 21),
            (145, 23),
            (147, 0),
        ];
        const INSTRUCTIONS: u32 = 150;
        let table: Vec<u8> =
            (0..TABLE.len()).step_by(2).map(|i| u8::from_str_radix(&TABLE[i..i + 2], 16).unwrap()).collect();
        let codes = Codes::default();
        let said = said((b"load", 1), (b"/srv/rows.py", 1), &table);
        codes.take(9, 0, said.len() as u64, &said);
        for i in 0..INSTRUCTIONS {
            let line = LINES.iter().rev().find(|(from, _)| *from <= i).unwrap().1;
            assert_eq!(
                named(&codes, 9, Some(i)),
                ("load".into(), Some("/srv/rows.py".into()), line),
                "instruction {i}"
            );
        }
        assert_eq!(named(&codes, 9, None).2, 0);
        assert_eq!(named(&codes, 9, Some(INSTRUCTIONS)).2, 0);
    }

    #[test]
    fn a_function_is_known_once_its_last_part_is_there() {
        let codes = Codes::default();
        let name = "x".repeat(700);
        let said = said((name.as_bytes(), 1), (b"a.py", 1), &[]);
        let (first, rest) = said.split_at(512);
        let total = said.len() as u64;
        codes.take(3, 0, total, first);
        assert_eq!(named(&codes, 3, None), (UNKNOWN.into(), None, 0));
        codes.take(3, 512, total, rest);
        assert_eq!(named(&codes, 3, None), (name, Some("a.py".into()), 0));
        // A part without the one before it, and more than was said to come.
        codes.take(4, 512, total, rest);
        codes.take(5, 0, 8, &said);
        for unknown in [4, 5] {
            assert_eq!(named(&codes, unknown, None).0, UNKNOWN);
        }
    }

    #[test]
    fn names_have_characters_of_one_two_or_four_bytes() {
        let codes = Codes::default();
        let two: Vec<u8> = "Größe_Ω".encode_utf16().flat_map(u16::to_ne_bytes).collect();
        let four: Vec<u8> = "/srv/🐍.py".chars().flat_map(|c| (c as u32).to_ne_bytes()).collect();
        let said_of = [said((&two, 2), (&four, 4), &[]), said((b"caf\xe9", 1), (&[0xd8, 0xdc][..], 2), &[])];
        for (id, said) in (1..).zip(&said_of) {
            codes.take(id, 0, said.len() as u64, said);
        }
        assert_eq!(named(&codes, 1, None), ("Größe_Ω".into(), Some("/srv/🐍.py".into()), 0));
        // Latin-1, and half of a character that needs two.
        assert_eq!(named(&codes, 2, None), ("café".into(), Some("\u{fffd}".into()), 0));
    }

    #[test]
    fn python_itself_has_a_name_without_being_said() {
        let name = Codes::default().name(Frame::of(ITSELF).unwrap(), &mut Patience::default());
        assert_eq!(name, FrameName::from("Python itself"));
    }

    /// A ring can be read before the one that says what its numbers stand for.
    #[test]
    fn a_name_waits_for_what_its_number_stands_for() {
        let codes = Codes::default();
        let said = said((b"late", 1), (b"a.py", 1), &[]);
        std::thread::scope(|s| {
            let waiting = s.spawn(|| codes.name(Frame { code: 1, instruction: None }, &mut Patience::default()));
            std::thread::sleep(Duration::from_millis(20));
            codes.take(1, 0, said.len() as u64, &said);
            assert_eq!(&**waiting.join().unwrap().function(), "late");
        });
        // Of one that never comes, it waits once.
        let mut patience = Patience(Duration::from_millis(1));
        assert_eq!(&**codes.name(Frame { code: 2, instruction: None }, &mut patience).function(), UNKNOWN);
        assert!(patience.0.is_zero());
    }
}
