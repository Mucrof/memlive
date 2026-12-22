//! Reads call frame information: how the function at an address keeps its frame.
//!
//! Compilers write it for every function, into the section `.eh_frame`, for C++
//! exceptions and for debuggers. It is a small program for each function: the
//! instructions say, address by address, where the caller's stack pointer was
//! (the CFA, canonical frame address), and where the function saved registers.
//! A sorted table in `.eh_frame_hdr` leads from an address to its function.
//!
//! The agent has little stack for this. A program can allocate on the smallest
//! stack that a thread can have, and on one of its own of a few KiB. So this
//! module follows only the registers that it is asked for, and keeps no more than
//! a few hundred bytes. It never reads outside the object that it is given, never
//! allocates, and gives up on what it does not understand: no answer is better
//! than a wrong one.

use mlv_ebpf_common::arch::native;

/// Where a function saved a register of its caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Saved {
    /// Nothing is said of it: it holds what it held in the caller.
    Unsaid,
    /// It is lost. A return address that is: the first frame of a stack.
    Undefined,
    /// It holds what it held in the caller.
    Same,
    /// At this distance from the CFA.
    At(i64),
    /// In another register, or where an expression says.
    Elsewhere,
}

/// How a function keeps its frame at one of its instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Row<const N: usize> {
    /// The CFA: a register, and the distance from what it holds. None if an
    /// expression says where it is.
    pub(crate) cfa: Option<(u16, i64)>,
    /// Where the registers asked for were saved, in their order.
    pub(crate) saved: [Saved; N],
}

/// What [`frame_at`] finds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame<const N: usize> {
    pub(crate) row: Row<N>,
    /// The code is a signal's trampoline: the registers of what the signal
    /// interrupted are in the signal's frame.
    pub(crate) signal: bool,
}

/// How often a function can put its row aside, one within the other. Compilers
/// do it once, around an early return.
const ASIDE: usize = 3;

/// How the function at the address `at` keeps its frame there, for `registers`,
/// by the numbers that call frame information gives them. `header` is where the
/// object that holds the address has its `.eh_frame_hdr`, and `end` where the
/// mappings that hold that end. None if it says nothing of the address, or in a
/// way that this module does not follow.
///
/// # Safety
/// The object is loaded, and stays so.
pub(crate) unsafe fn frame_at<const N: usize>(
    at: u64,
    header: u64,
    end: u64,
    registers: &[u16; N],
) -> Option<Frame<N>> {
    // SAFETY: the object is loaded, and stays so, as the caller promises.
    let entry = Bytes { at: unsafe { find(at, header, end)? }, end };
    let mut function = entry;
    let mut instructions = function.unit()?;
    let place = instructions.at;
    let common = Common::read(Bytes { at: place.checked_sub(instructions.u32()? as u64)?, end })?;
    let start = instructions.pointer(common.pointers, header)?;
    // A length has the format of an address, and nothing to add to it.
    let length = instructions.pointer(common.pointers & FORMAT, header)?;
    if at.wrapping_sub(start) >= length {
        return None;
    }
    if common.augmented {
        let skipped = instructions.uleb()?;
        instructions.skip(skipped)?;
    }
    let mut run = Run { registers, common: &common, header, row: Row { cfa: None, saved: [Saved::Unsaid; N] }, start };
    let mut first = common.instructions;
    run.until(None, &mut first, &Row { cfa: None, saved: [Saved::Unsaid; N] })?;
    let initial = run.row;
    run.until(Some(at), &mut instructions, &initial)?;
    Some(Frame { row: run.row, signal: common.signal })
}

// ----- the bytes ---------------------------------------------------------------

/// Bytes of a loaded object that are read from the start on.
#[derive(Clone, Copy)]
struct Bytes {
    at: u64,
    end: u64,
}

/// The format of a pointer, in the low bits of its encoding, and what it is
/// relative to, in the others.
const FORMAT: u8 = 0x0f;
const RELATIVE: u8 = 0x70;
const RELATIVE_TO_ITSELF: u8 = 0x10;
const RELATIVE_TO_HEADER: u8 = 0x30;
/// Not relative to anything, but at a multiple of a pointer's size.
const ALIGNED: u8 = 0x50;
/// The pointer leads to the pointer.
const INDIRECT: u8 = 0x80;
/// There is no pointer.
const OMITTED: u8 = 0xff;

impl Bytes {
    fn array<const L: usize>(&mut self) -> Option<[u8; L]> {
        let at = self.at;
        self.skip(L as u64)?;
        // SAFETY: inside the object (see `frame_at`); bytes need no alignment.
        Some(unsafe { *(at as *const [u8; L]) })
    }

    fn skip(&mut self, n: u64) -> Option<()> {
        if self.end.checked_sub(self.at)? < n {
            return None;
        }
        self.at += n;
        Some(())
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_ne_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_ne_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_ne_bytes)
    }

    /// The bits of a LEB128 number, and how many there are.
    fn leb(&mut self) -> Option<(u64, u32)> {
        let (mut value, mut bits) = (0, 0);
        loop {
            let byte = self.u8()?;
            // Nine bytes of seven bits. No number here is larger.
            if bits > 56 {
                return None;
            }
            value |= u64::from(byte & 0x7f) << bits;
            bits += 7;
            if byte & 0x80 == 0 {
                return Some((value, bits));
            }
        }
    }

    fn uleb(&mut self) -> Option<u64> {
        self.leb().map(|(value, _)| value)
    }

    fn sleb(&mut self) -> Option<i64> {
        // The topmost of the bits is the sign.
        self.leb().map(|(value, bits)| (value << (64 - bits)) as i64 >> (64 - bits))
    }

    /// A register's number.
    fn register(&mut self) -> Option<u16> {
        self.uleb()?.try_into().ok()
    }

    /// A pointer in the given encoding, in an object whose header is at `header`.
    fn pointer(&mut self, encoding: u8, header: u64) -> Option<u64> {
        let base = match encoding & RELATIVE {
            0 => 0,
            RELATIVE_TO_ITSELF => self.at,
            RELATIVE_TO_HEADER => header,
            _ => return None,
        };
        let value = match encoding & FORMAT {
            0x0 | 0x4 | 0xc => self.u64()?,
            0x1 => self.uleb()?,
            0x2 => self.u16()?.into(),
            0x3 => self.u32()?.into(),
            0x9 => self.sleb()? as u64,
            0xa => self.u16()? as i16 as u64,
            0xb => self.u32()? as i32 as u64,
            _ => return None,
        };
        (encoding & INDIRECT == 0).then(|| base.wrapping_add(value))
    }

    /// Takes the next entry of `.eh_frame`: its bytes after its length. None at
    /// the end of the section.
    fn unit(&mut self) -> Option<Bytes> {
        let length = match self.u32()? {
            0 => return None,
            u32::MAX => self.u64()?,
            n => n.into(),
        };
        let at = self.at;
        self.skip(length)?;
        Some(Bytes { at, end: self.at })
    }
}

// ----- the entries -------------------------------------------------------------

/// Where the entry of the function is that starts last before `at`, in the table
/// of `.eh_frame_hdr`.
unsafe fn find(at: u64, header: u64, end: u64) -> Option<u64> {
    let mut hdr = Bytes { at: header, end };
    let [version, frames, count, table] = hdr.array()?;
    if version != 1 || count == OMITTED {
        return None;
    }
    hdr.pointer(frames, header)?;
    let count = hdr.pointer(count, header)?;
    // Pairs of numbers of a fixed size: where a function starts, and its entry.
    let size = match table & FORMAT {
        0x3 | 0xb => 4,
        0x4 | 0xc => 8,
        _ => return None,
    };
    if table == OMITTED || count.checked_mul(2 * size)? > hdr.end - hdr.at {
        return None;
    }
    let pair = |i: u64| {
        let mut pair = Bytes { at: hdr.at + i * 2 * size, end };
        Some((pair.pointer(table, header)?, pair.pointer(table, header)?))
    };
    // The first function that starts after the address is at `after` or before.
    let (mut before, mut after) = (0, count);
    while before < after {
        let middle = before + (after - before) / 2;
        match pair(middle)?.0 <= at {
            true => before = middle + 1,
            false => after = middle,
        }
    }
    pair(before.checked_sub(1)?).map(|(_, entry)| entry)
}

/// What an entry says for all the functions that share it (a CIE).
struct Common {
    /// What the distances between addresses, and those from the CFA, are in.
    code: u64,
    data: i64,
    /// The encoding of a function's addresses.
    pointers: u8,
    /// A function's entry has data of its own before its instructions.
    augmented: bool,
    signal: bool,
    /// What holds at the start of each function.
    instructions: Bytes,
}

impl Common {
    fn read(mut section: Bytes) -> Option<Common> {
        let mut entry = section.unit()?;
        if entry.u32()? != 0 {
            return None;
        }
        let version = entry.u8()?;
        let mut names = entry;
        while entry.u8()? != 0 {}
        if version == 4 {
            // The size of an address, and of a segment selector.
            entry.skip(2)?;
        }
        let (code, data) = (entry.uleb()?, entry.sleb()?);
        let returns = match version {
            1 => entry.u8()?.into(),
            3 | 4 => entry.register()?,
            _ => return None,
        };
        if returns != native::DWARF_RETURN_ADDRESS {
            return None;
        }
        let mut common = Common { code, data, pointers: 0, augmented: false, signal: false, instructions: entry };
        let mut augmentation = entry;
        loop {
            match names.u8()? {
                0 => break,
                b'z' if !common.augmented => {
                    let length = augmentation.uleb()?;
                    common.instructions = augmentation;
                    common.instructions.skip(length)?;
                    common.augmented = true;
                }
                // Where exceptions are handled: how that is written.
                b'L' if common.augmented => _ = augmentation.u8()?,
                // The function that handles them.
                b'P' if common.augmented => {
                    let encoding = augmentation.u8()?;
                    if encoding & RELATIVE == ALIGNED {
                        return None;
                    }
                    augmentation.pointer(encoding & FORMAT, 0)?;
                }
                b'R' if common.augmented => common.pointers = augmentation.u8()?,
                b'S' => common.signal = true,
                // aarch64: return addresses are signed with the other key, and
                // the stack is tagged. Neither moves anything.
                b'B' | b'G' => {}
                _ => return None,
            }
        }
        Some(common)
    }
}

// ----- the instructions --------------------------------------------------------

/// The instructions of one function, run up to an address.
struct Run<'a, const N: usize> {
    registers: &'a [u16; N],
    common: &'a Common,
    header: u64,
    row: Row<N>,
    /// Where the row starts to hold.
    start: u64,
}

impl<const N: usize> Run<'_, N> {
    /// Runs the instructions as far as they hold at `at`, or all of them. What
    /// they restore is what `initial` says.
    fn until(&mut self, at: Option<u64>, code: &mut Bytes, initial: &Row<N>) -> Option<()> {
        let mut aside = [*initial; ASIDE];
        let mut depth = 0;
        while code.at < code.end {
            let byte = code.u8()?;
            // Three instructions have an operand in their low bits.
            let low = byte & 0x3f;
            match byte >> 6 {
                1 => {
                    if self.advance(low.into(), at)? {
                        break;
                    }
                    continue;
                }
                2 => {
                    let offset = self.factored(code.uleb()?.try_into().ok()?)?;
                    self.set(low.into(), Saved::At(offset));
                    continue;
                }
                3 => {
                    self.restore(low.into(), initial);
                    continue;
                }
                _ => {}
            }
            let far = match byte {
                NOP => false,
                SET_LOC => {
                    let next = code.pointer(self.common.pointers, self.header)?;
                    self.advance_to(next, at)
                }
                ADVANCE_LOC1 => self.advance(code.u8()?.into(), at)?,
                ADVANCE_LOC2 => self.advance(code.u16()?.into(), at)?,
                ADVANCE_LOC4 => self.advance(code.u32()?.into(), at)?,
                OFFSET_EXTENDED => {
                    let register = code.register()?;
                    let offset = self.factored(code.uleb()?.try_into().ok()?)?;
                    self.set(register, Saved::At(offset))
                }
                OFFSET_EXTENDED_SF => {
                    let register = code.register()?;
                    let offset = self.factored(code.sleb()?)?;
                    self.set(register, Saved::At(offset))
                }
                RESTORE_EXTENDED => self.restore(code.register()?, initial),
                UNDEFINED => self.set(code.register()?, Saved::Undefined),
                SAME_VALUE => self.set(code.register()?, Saved::Same),
                REGISTER | VAL_OFFSET => {
                    let register = code.register()?;
                    code.uleb()?;
                    self.set(register, Saved::Elsewhere)
                }
                VAL_OFFSET_SF => {
                    let register = code.register()?;
                    code.sleb()?;
                    self.set(register, Saved::Elsewhere)
                }
                EXPRESSION | VAL_EXPRESSION => {
                    let register = code.register()?;
                    let length = code.uleb()?;
                    code.skip(length)?;
                    self.set(register, Saved::Elsewhere)
                }
                REMEMBER_STATE => {
                    *aside.get_mut(depth)? = self.row;
                    depth += 1;
                    false
                }
                RESTORE_STATE => {
                    depth = depth.checked_sub(1)?;
                    self.row = *aside.get(depth)?;
                    false
                }
                DEF_CFA => {
                    let register = code.register()?;
                    self.row.cfa = Some((register, code.uleb()?.try_into().ok()?));
                    false
                }
                DEF_CFA_SF => {
                    let register = code.register()?;
                    self.row.cfa = Some((register, self.factored(code.sleb()?)?));
                    false
                }
                DEF_CFA_REGISTER => {
                    self.row.cfa = Some((code.register()?, self.row.cfa?.1));
                    false
                }
                DEF_CFA_OFFSET => {
                    self.row.cfa = Some((self.row.cfa?.0, code.uleb()?.try_into().ok()?));
                    false
                }
                DEF_CFA_OFFSET_SF => {
                    self.row.cfa = Some((self.row.cfa?.0, self.factored(code.sleb()?)?));
                    false
                }
                DEF_CFA_EXPRESSION => {
                    let length = code.uleb()?;
                    code.skip(length)?;
                    self.row.cfa = None;
                    false
                }
                // How much of the stack arguments take: moves nothing.
                GNU_ARGS_SIZE => {
                    code.uleb()?;
                    false
                }
                // The return address is signed from here on, or no longer.
                #[cfg(target_arch = "aarch64")]
                NEGATE_RA_STATE | NEGATE_RA_STATE_WITH_PC => false,
                _ => return None,
            };
            if far {
                break;
            }
        }
        Some(())
    }

    /// The row holds up to `delta` further on. Whether that is past the address.
    fn advance(&mut self, delta: u64, at: Option<u64>) -> Option<bool> {
        let next = self.start.wrapping_add(delta.checked_mul(self.common.code)?);
        Some(self.advance_to(next, at))
    }

    fn advance_to(&mut self, next: u64, at: Option<u64>) -> bool {
        self.start = next;
        at.is_some_and(|at| next > at)
    }

    fn factored(&self, offset: i64) -> Option<i64> {
        offset.checked_mul(self.common.data)
    }

    /// The register was saved so. Never past the address.
    fn set(&mut self, register: u16, saved: Saved) -> bool {
        for (to, &r) in self.row.saved.iter_mut().zip(self.registers) {
            if r == register {
                *to = saved;
            }
        }
        false
    }

    fn restore(&mut self, register: u16, initial: &Row<N>) -> bool {
        for ((to, &r), &saved) in self.row.saved.iter_mut().zip(self.registers).zip(&initial.saved) {
            if r == register {
                *to = saved;
            }
        }
        false
    }
}

const NOP: u8 = 0x00;
const SET_LOC: u8 = 0x01;
const ADVANCE_LOC1: u8 = 0x02;
const ADVANCE_LOC2: u8 = 0x03;
const ADVANCE_LOC4: u8 = 0x04;
const OFFSET_EXTENDED: u8 = 0x05;
const RESTORE_EXTENDED: u8 = 0x06;
const UNDEFINED: u8 = 0x07;
const SAME_VALUE: u8 = 0x08;
const REGISTER: u8 = 0x09;
const REMEMBER_STATE: u8 = 0x0a;
const RESTORE_STATE: u8 = 0x0b;
const DEF_CFA: u8 = 0x0c;
const DEF_CFA_REGISTER: u8 = 0x0d;
const DEF_CFA_OFFSET: u8 = 0x0e;
const DEF_CFA_EXPRESSION: u8 = 0x0f;
const EXPRESSION: u8 = 0x10;
const OFFSET_EXTENDED_SF: u8 = 0x11;
const DEF_CFA_SF: u8 = 0x12;
const DEF_CFA_OFFSET_SF: u8 = 0x13;
const VAL_OFFSET: u8 = 0x14;
const VAL_OFFSET_SF: u8 = 0x15;
const VAL_EXPRESSION: u8 = 0x16;
#[cfg(target_arch = "aarch64")]
const NEGATE_RA_STATE_WITH_PC: u8 = 0x2c;
#[cfg(target_arch = "aarch64")]
const NEGATE_RA_STATE: u8 = 0x2d;
const GNU_ARGS_SIZE: u8 = 0x2e;

#[cfg(test)]
mod tests {
    use gimli::{
        BaseAddresses, CfaRule, EhFrame, EhFrameHdr, NativeEndian, Pointer, RegisterRule, UnwindContext, UnwindSection,
    };

    use super::*;
    use crate::object;

    const N: usize = 1 + native::DWARF_CALLEE_SAVED.len();

    /// The registers that the agent ever asks for.
    fn registers() -> [u16; N] {
        let mut all = [native::DWARF_RETURN_ADDRESS; N];
        all[1..].copy_from_slice(&native::DWARF_CALLEE_SAVED);
        all
    }

    /// What gimli makes of the same bytes: its answer for the address `at`, or,
    /// without one, for the first and the last byte of every row, given to `each`.
    ///
    /// # Safety
    /// The object is loaded, and stays so.
    unsafe fn with_gimli(header: u64, end: u64, at: Option<u64>, mut each: impl FnMut(u64, Option<Frame<N>>)) {
        // SAFETY: all of the object from `from` to `end` is loaded, as the caller
        // promises.
        let bytes = |from: u64| unsafe { core::slice::from_raw_parts(from as *const u8, (end - from) as usize) };
        let bases = BaseAddresses::default().set_eh_frame_hdr(header);
        let hdr = EhFrameHdr::new(bytes(header), NativeEndian).parse(&bases, 8).unwrap();
        let Pointer::Direct(section) = hdr.eh_frame_ptr() else { panic!("an indirect pointer") };
        #[allow(unused_mut)]
        let mut eh_frame = EhFrame::new(bytes(section), NativeEndian);
        #[cfg(target_arch = "aarch64")]
        eh_frame.set_vendor(gimli::Vendor::AArch64);
        let bases = bases.set_eh_frame(section);
        let table = hdr.table().unwrap();
        let mut context = UnwindContext::new();
        let mut answer = |at: u64| {
            let fde = table.fde_for_address(&eh_frame, &bases, at, EhFrame::cie_from_offset).ok()?;
            let row = fde.unwind_info_for_address(&eh_frame, &bases, &mut context, at).ok()?;
            let cfa = match *row.cfa() {
                CfaRule::RegisterAndOffset { register, offset } => Some((register.0, offset)),
                CfaRule::Expression(_) => None,
            };
            let saved = registers().map(|r| match row.register(gimli::Register(r)) {
                None => Saved::Unsaid,
                Some(RegisterRule::Undefined) => Saved::Undefined,
                Some(RegisterRule::SameValue) => Saved::Same,
                Some(RegisterRule::Offset(offset)) => Saved::At(offset),
                Some(_) => Saved::Elsewhere,
            });
            Some(Frame { row: Row { cfa, saved }, signal: fde.cie().is_signal_trampoline() })
        };
        if let Some(at) = at {
            return each(at, answer(at));
        }
        let mut context = UnwindContext::new();
        let mut entries = table.iter(&bases);
        while let Some((_, entry)) = entries.next().unwrap() {
            let offset = table.pointer_to_offset(entry).unwrap();
            let fde = eh_frame.fde_from_offset(&bases, offset, EhFrame::cie_from_offset).unwrap();
            let mut rows = fde.rows(&eh_frame, &bases, &mut context).unwrap();
            while let Some(row) = rows.next_row().unwrap() {
                for at in [row.start_address(), row.end_address() - 1] {
                    each(at, answer(at));
                }
            }
        }
    }

    /// Every function of the test itself and of the C library, against gimli.
    #[test]
    fn it_reads_what_gimli_reads() {
        // SAFETY: objects of the test process, which stay loaded.
        unsafe {
            object::init();
            let function: unsafe extern "C" fn() -> libc::pid_t = libc::getpid;
            for address in [registers as *const () as u64, function as *const () as u64] {
                let object = object::at(address).unwrap();
                let object::Frames { header, end } = object.frames.unwrap();
                let mut rows = 0;
                with_gimli(header, end, None, |at, theirs| {
                    assert_eq!(frame_at(at, header, end, &registers()), theirs, "at {at:#x} in {object:x?}");
                    rows += 1;
                });
                assert!(rows > 1000, "{rows} rows in {object:x?}");
            }
        }
    }

    /// Numbers of no pattern, the same each time.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }

        fn pick<T: Copy>(&mut self, from: &[T]) -> T {
            from[self.below(from.len() as u64) as usize]
        }
    }

    fn leb(mut value: i64, signed: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let low = (value & 0x7f) as u8;
            value >>= 7;
            let sign = signed && low & 0x40 != 0;
            if value == if sign { -1 } else { 0 } {
                bytes.push(low);
                return bytes;
            }
            bytes.push(low | 0x80);
        }
    }

    /// An instruction with operands that make sense, of any kind that takes them.
    fn instruction(numbers: &mut Numbers) -> Vec<u8> {
        let register = numbers.pick(&registers()) as u8;
        let unsigned = leb(numbers.below(300) as i64, false);
        let signed = leb(numbers.below(300) as i64 - 150, true);
        let expression = [&[3u8][..], &[numbers.below(256) as u8; 3]].concat();
        let mut code = vec![];
        let mut put = |parts: &[&[u8]]| code.extend(parts.concat());
        match numbers.below(24) {
            0..4 => put(&[&[1 << 6 | numbers.below(20) as u8]]),
            4 => put(&[&[2 << 6 | register], &unsigned]),
            5 => put(&[&[3 << 6 | register]]),
            6 => put(&[&[ADVANCE_LOC1, numbers.below(20) as u8]]),
            7 => put(&[&[ADVANCE_LOC2], &(numbers.below(20) as u16).to_ne_bytes()]),
            8 => put(&[&[ADVANCE_LOC4], &(numbers.below(20) as u32).to_ne_bytes()]),
            9 => put(&[&[numbers.pick(&[OFFSET_EXTENDED, VAL_OFFSET]), register], &unsigned]),
            10 => put(&[&[numbers.pick(&[OFFSET_EXTENDED_SF, VAL_OFFSET_SF]), register], &signed]),
            11 => put(&[&[numbers.pick(&[RESTORE_EXTENDED, UNDEFINED, SAME_VALUE]), register]]),
            12 => put(&[&[REGISTER, register, 0]]),
            13 => put(&[&[numbers.pick(&[EXPRESSION, VAL_EXPRESSION]), register], &expression]),
            14 | 15 => put(&[&[REMEMBER_STATE]]),
            16 | 17 => put(&[&[RESTORE_STATE]]),
            18 => put(&[&[DEF_CFA, register], &unsigned]),
            19 => put(&[&[DEF_CFA_SF, register], &signed]),
            20 => put(&[&[DEF_CFA_REGISTER, register]]),
            21 => put(&[&[numbers.pick(&[DEF_CFA_OFFSET, GNU_ARGS_SIZE])], &unsigned]),
            22 => put(&[&[DEF_CFA_OFFSET_SF], &signed]),
            _ => put(&[&[numbers.pick(&[NOP, DEF_CFA_EXPRESSION])], &[0]]),
        }
        code
    }

    /// An entry of `.eh_frame`: its length first, filled up to a whole word.
    fn entry(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.resize(bytes.len().next_multiple_of(8) + 4, NOP);
        [&(bytes.len() as u32).to_ne_bytes()[..], &bytes].concat()
    }

    /// Every kind of instruction, those that no compiler here writes too, in a
    /// thousand functions made of them at random.
    #[test]
    fn it_follows_every_instruction() {
        let mut numbers = Numbers(1);
        let mut answers = 0;
        for _ in 0..1000 {
            let (stack, ra) = (native::DWARF_STACK_POINTER as u8, native::DWARF_RETURN_ADDRESS as u8);
            // Addresses are relative to themselves, in four bytes. The function
            // starts 4 KiB after the header, and is 200 bytes long.
            let common = [
                &[0, 0, 0, 0, 1, b'z', b'R', 0, numbers.pick(&[1, 4]), 0x78, ra, 1, 0x1b][..],
                &[DEF_CFA, stack, 8, 2 << 6 | ra, 1],
            ];
            let common = entry(common.concat());
            let at_entry = 20 + common.len();
            let at_start = at_entry + 8;
            let mut function =
                [(common.len() as u32 + 4).to_ne_bytes(), (4096 - at_start as i32).to_ne_bytes(), 200u32.to_ne_bytes()]
                    .concat();
            function.push(0);
            for _ in 0..numbers.below(16) {
                function.extend(instruction(&mut numbers));
            }
            // The header: the section lies 16 bytes after the pointer to it, and has one entry.
            let header =
                [[1, 0x1b, 0x03, 0x3b], 16u32.to_ne_bytes(), 1u32.to_ne_bytes(), 4096u32.to_ne_bytes()].concat();
            let section =
                [header, (at_entry as u32).to_ne_bytes().to_vec(), common, entry(function), vec![0; 4]].concat();
            let (start, end) = (section.as_ptr() as u64, section.as_ptr_range().end as u64);
            for _ in 0..10 {
                let at = start + 4096 + numbers.below(220);
                // SAFETY: a section of the test's own.
                unsafe {
                    with_gimli(start, end, Some(at), |_, theirs| {
                        answers += theirs.is_some() as u32;
                        let ours = frame_at(at, start, end, &registers());
                        // What a compiler does not write is no loss.
                        let deep = ours.is_none() && section.iter().filter(|&&b| b == REMEMBER_STATE).count() > ASIDE;
                        assert!(ours == theirs || deep, "{at:#x}: {ours:?}, gimli {theirs:?}\n{section:x?}");
                    });
                }
            }
        }
        assert!(answers > 4000, "{answers} answers");
    }
}
