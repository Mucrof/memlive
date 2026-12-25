//! Functions that do nothing but jump to another.
//!
//! An allocator's `delete[]` is often only a jump to its `free`. With a probe on both, one
//! call would be reported as two frees of the same block, as if the program had freed it
//! twice, and would stop the program twice. So such a function gets no probe: the one on
//! the function that it jumps to sees the call.

use crate::unwinders::open;

/// The most bytes of code that such a function has.
const LONGEST: usize = 24;

/// The most functions that a call can pass by jumps alone. mimalloc's aligned `delete`
/// jumps to a function that jumps to its `free`.
const MOST_JUMPS: usize = 4;

/// Those of `functions`, offsets in the file at `path`, that only jump to another of them,
/// maybe by way of functions that are not among them.
pub(crate) fn to_one_another(path: &str, functions: &[u64]) -> Vec<u64> {
    let Some((file, headers)) = open(path) else { return Vec::new() };
    let next = |at: &u64| {
        let mut code = [0; LONGEST];
        let read = file.read_at(*at, &mut code).ok()?;
        headers.offset_of(target(&code[..read], headers.address_of(*at)?)?)
    };
    let leads_to_another = |at: &u64| {
        let mut passed = std::iter::successors(next(at), next).take(MOST_JUMPS);
        passed.any(|to| to != *at && functions.contains(&to))
    };
    functions.iter().copied().filter(leads_to_another).collect()
}

/// Where the function at the address `at` jumps to, if its `code` does nothing else.
fn target(code: &[u8], at: u64) -> Option<u64> {
    if cfg!(target_arch = "aarch64") { of_aarch64(code, at) } else { of_x86_64(code, at) }
}

fn of_x86_64(code: &[u8], at: u64) -> Option<u64> {
    let endbr64 = [0xf3, 0x0f, 0x1e, 0xfa];
    let jump = code.strip_prefix(&endbr64).unwrap_or(code);
    let (size, far) = match *jump {
        [0xe9, a, b, c, d, ..] => (5, i32::from_le_bytes([a, b, c, d]) as i64),
        [0xeb, near, ..] => (2, near as i8 as i64),
        _ => return None,
    };
    let end = at + (code.len() - jump.len()) as u64 + size;
    end.checked_add_signed(far)
}

fn of_aarch64(code: &[u8], at: u64) -> Option<u64> {
    // Code that keeps frame pointers makes a frame first and leaves it again:
    // paciasp; stp x29, x30, [sp, #-16]!; mov x29, sp; ldp x29, x30, [sp], #16; autiasp.
    let frame: &[u32] = &[0xd503_233f, 0xa9bf_7bfd, 0x9100_03fd, 0xa8c1_7bfd, 0xd503_23bf];
    let bti_c: &[u32] = &[0xd503_245f];
    let code: Vec<u32> = code.as_chunks().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
    let before = [frame, bti_c].into_iter().find(|before| code.starts_with(before)).map_or(0, <[u32]>::len);
    let b = code.get(before).filter(|&&word| word >> 26 == 0b00_0101)?;
    // Its lower 26 bits count instructions, forward or back.
    let far = ((b << 6) as i32 >> 6) as i64 * 4;
    (at + 4 * before as u64).checked_add_signed(far)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code of jemalloc's operators delete, and code that does more before it jumps.
    #[test]
    fn a_function_that_only_jumps_is_told() {
        assert_eq!(of_x86_64(&[0xf3, 0x0f, 0x1e, 0xfa, 0xe9, 0x37, 0xe2, 0xf6, 0xff, 0x0f], 0xba080), Some(0x282c0));
        assert_eq!(of_x86_64(&[0xeb, 0x0e, 0x90], 0x1000), Some(0x1010));
        // test rdi, rdi, and a jump.
        assert_eq!(of_x86_64(&[0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x85, 0xff, 0xe9, 0, 0, 0, 0], 0x1000), None);
        assert_eq!(of_x86_64(&[0xf3, 0x0f, 0x1e, 0xfa, 0xe9, 0x37], 0x1000), None, "the end of the file");

        let bytes = |words: &[u32]| words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        let frame = [0xd503_233f, 0xa9bf_7bfd, 0x9100_03fd, 0xa8c1_7bfd, 0xd503_23bf, 0x17fe_cb45];
        assert_eq!(of_aarch64(&bytes(&frame), 0x69a80), Some(0x1c7a8));
        assert_eq!(of_aarch64(&bytes(&[0xd503_245f, 0x1400_0002]), 0x1000), Some(0x100c));
        assert_eq!(of_aarch64(&bytes(&[0x1400_0002]), 0x1000), Some(0x1008));
        // cbz x0, and a call (bl).
        assert_eq!(of_aarch64(&bytes(&[0xd503_245f, 0xb400_0040, 0x1400_0002]), 0x1000), None);
        assert_eq!(of_aarch64(&bytes(&[0xd503_245f, 0x9400_0002]), 0x1000), None);
    }
}
