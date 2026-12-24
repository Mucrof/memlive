//! The functions of a Python program in its call stacks.
//!
//! The interpreter runs every Python function with the same few functions of its
//! own, so the return addresses on a thread's stack tell nothing of the program.
//! The preload agent reads the interpreter's own call stack instead. A frame of a
//! Python function takes the place of a return address in a stack: a word that no
//! address can be, with the number that the agent gave the function's code and
//! the instruction that was running.
//!
//! What a number stands for goes to memlive once, in records of its own
//! ([`crate::kind::PYTHON_CODE`]): the [`Code`], then the function's name, the
//! name of its file and its table of lines.
//!
//! The interpreter also allocates for itself while no function of Python runs, most of
//! all as it starts. [`ITSELF`] comes first in the stack of such a call, and its C
//! functions follow.

/// The top 16 bits of a word that stands for a Python function: `Py`. An address
/// of a program has zeros there.
const MARK: u64 = 0x5079;

/// The bits of the instruction, below those of the code's number.
const INSTRUCTION_BITS: u32 = 20;
const NO_INSTRUCTION: u32 = (1 << INSTRUCTION_BITS) - 1;

/// The largest number that a code can have.
pub const MOST_CODES: u32 = (1 << (48 - INSTRUCTION_BITS)) - 1;

/// A function in a call stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The number of its code, from 1 to [`MOST_CODES`], or 0 in [`ITSELF`].
    pub code: u32,
    /// The instruction that was running, counted from the start of its bytecode in
    /// units of two bytes. None if it is not known.
    pub instruction: Option<u32>,
}

impl Frame {
    /// The word that stands for the frame.
    #[inline(always)]
    pub const fn word(self) -> u64 {
        let instruction = match self.instruction {
            Some(i) if i < NO_INSTRUCTION => i,
            _ => NO_INSTRUCTION,
        };
        MARK << 48 | (self.code as u64) << INSTRUCTION_BITS | instruction as u64
    }

    /// The frame that `word` stands for, if it is no address.
    pub const fn of(word: u64) -> Option<Frame> {
        if !is_frame(word) {
            return None;
        }
        let instruction = word as u32 & NO_INSTRUCTION;
        Some(Frame {
            code: (word >> INSTRUCTION_BITS) as u32 & MOST_CODES,
            instruction: if instruction == NO_INSTRUCTION { None } else { Some(instruction) },
        })
    }
}

/// The word for Python itself, which no function of Python called.
pub const ITSELF: u64 = Frame { code: 0, instruction: None }.word();

/// Whether `word`, from a call stack, stands for a Python function or is [`ITSELF`].
#[inline(always)]
pub const fn is_frame(word: u64) -> bool {
    word >> 48 == MARK
}

/// What the agent says of a function's code first. The bytes of the function's
/// name, of its file's name and of its table of lines follow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Code {
    /// The line that the function starts at.
    pub first_line: i32,
    /// How many bytes each character of the names has: 1 (Latin-1), 2 or 4.
    pub name_width: u8,
    pub file_width: u8,
    pub _pad: u16,
    /// How many bytes each of the three has.
    pub name_bytes: u32,
    pub file_bytes: u32,
    pub table_bytes: u32,
    pub _pad2: u32,
}

/// The most bytes of a function's name and of a file's name that the agent sends.
/// What is longer is cut.
pub const MOST_NAME_BYTES: usize = 4096;
/// The most bytes of a table of lines: enough for a function of tens of thousands
/// of lines. The lines past its end are not known.
pub const MOST_TABLE_BYTES: usize = 128 << 10;

/// The most bytes of all that is said of a code.
pub const MOST_BYTES: usize = size_of::<Code>() + 2 * MOST_NAME_BYTES + MOST_TABLE_BYTES;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_survives_its_word_and_is_no_address() {
        assert_eq!(Frame::of(ITSELF), Some(Frame { code: 0, instruction: None }));
        for code in [1, 77, MOST_CODES] {
            for instruction in [Some(0), Some(1234), Some(NO_INSTRUCTION - 1), None] {
                let frame = Frame { code, instruction };
                assert_eq!(Frame::of(frame.word()), Some(frame));
            }
        }
        // An instruction too far on for the word is one that is not known.
        assert_eq!(Frame::of(Frame { code: 5, instruction: Some(1 << 24) }.word()).unwrap().instruction, None);
        // The highest addresses of a program with 4 and with 5 levels of page tables,
        // the vsyscall page and the kernel's.
        for address in [0, 0x40_1000, 0x7fff_ffff_ffff, 0xff_ffff_ffff_f000, 0xffff_ffff_ff60_0000, u64::MAX] {
            assert_eq!(Frame::of(address), None, "{address:#x}");
        }
    }
}
