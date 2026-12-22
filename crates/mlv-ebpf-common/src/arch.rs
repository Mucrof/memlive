//! What differs between the machines memlive collects on: x86-64 and 64-bit
//! ARM (aarch64). Each has a module of facts here, the numbers and names
//! the collectors, the eBPF programs and the agent read: where a thread's
//! stack pointer is, which registers the call frame information names, the
//! layout of the kernel's saved registers, where thread-local storage
//! lies. [`native`] is the module of the machine the build is for.
//!
//! # Facts and code
//!
//! Code that only one machine can run (its assembly: reading a register,
//! the instructions injected into a program, the agent's trampolines)
//! stays next to its callers. It names each machine in its `cfg`, never
//! "any machine but the other one", so that code for a third machine is
//! missing rather than wrong.
//!
//! # Other machines
//!
//! [`native`] exists with the `native` feature, which the crates that
//! collect turn on. A build for any other machine then fails here, with
//! one message, rather than compiling one machine's facts for another.
//! Without the feature both modules are still there: the interface names
//! a thread's registers after the machine that collected them, which a
//! recording or `serve` reports, so replay builds for any machine.

/// x86-64.
pub mod x86_64 {
    /// The machine's name as Rust gives it (`std::env::consts::ARCH`), and
    /// as recordings and `serve` report it.
    pub const NAME: &str = "x86_64";

    /// The general registers, in the order memlive reads a stopped thread's
    /// registers into, the stack pointer among them.
    pub const REGISTER_NAMES: [&str; 16] =
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

    /// Where the stack pointer is in [`REGISTER_NAMES`].
    pub const STACK_POINTER: usize = 7;

    /// The stack pointer's number in the call frame information (rsp).
    pub const DWARF_STACK_POINTER: u16 = 7;

    /// The frame pointer's number in the call frame information (rbp).
    pub const DWARF_FRAME_POINTER: u16 = 6;

    /// The numbers of [`REGISTER_NAMES`] in the call frame information.
    pub const DWARF_REGISTERS: [u16; 16] = [0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// The number there of a function's return address, which is in no
    /// register: the first one after them.
    pub const DWARF_RETURN_ADDRESS: u16 = 16;

    /// The number there of the instruction pointer.
    pub const DWARF_INSTRUCTION_POINTER: u16 = 16;

    /// The registers a function keeps for its caller, by their numbers in
    /// the call frame information: rbx, rbp and r12 to r15.
    pub const DWARF_CALLEE_SAVED: [u16; 6] = [3, 6, 12, 13, 14, 15];

    /// Where the kernel's `struct pt_regs` holds the stack pointer, in
    /// bytes: its 20th register slot.
    pub const PT_REGS_STACK_POINTER: u32 = 19 * 8;

    /// Where `struct pt_regs` holds the frame pointer: its 5th slot.
    pub const PT_REGS_FRAME_POINTER: u32 = 4 * 8;

    /// Where `struct pt_regs` holds the arguments of the system call a thread
    /// is in, until it has returned to the program: rdi, rsi, rdx, r10, r8
    /// and r9.
    pub const PT_REGS_ARGUMENTS: [u32; 6] = [14 * 8, 13 * 8, 12 * 8, 7 * 8, 9 * 8, 8 * 8];

    /// The machine in the header of a program's file, `EM_X86_64`.
    pub const MACHINE: u16 = 62;

    /// Whether a thread's static thread-local blocks lie below its thread
    /// pointer: they do here, in the ELF standard's variant II.
    pub const TLS_BELOW_THREAD_POINTER: bool = true;

    /// The relocation that writes the address of a symbol into data,
    /// `R_X86_64_64`.
    pub const R_ABS64: u32 = 1;

    /// The relocation that copies a variable of a library into the program,
    /// `R_X86_64_COPY`.
    pub const R_COPY: u32 = 5;

    /// The relocation that fills a global offset table's slot for data,
    /// `R_X86_64_GLOB_DAT`.
    pub const R_GLOB_DAT: u32 = 6;

    /// The relocation that fills a slot the program's calls jump through,
    /// `R_X86_64_JUMP_SLOT`.
    pub const R_JUMP_SLOT: u32 = 7;

    /// A return address read from a stack, as it is: this machine does not
    /// sign them.
    #[inline(always)]
    pub fn strip_signature(ret: u64) -> u64 {
        ret
    }
}

/// 64-bit ARM.
pub mod aarch64 {
    /// The machine's name as Rust gives it (`std::env::consts::ARCH`), and
    /// as recordings and `serve` report it.
    pub const NAME: &str = "aarch64";

    /// The general registers, in the order memlive reads a stopped thread's
    /// registers into (the kernel's `user_pt_regs`), the stack pointer
    /// among them.
    pub const REGISTER_NAMES: [&str; 32] = [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
        "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
    ];

    /// Where the stack pointer is in [`REGISTER_NAMES`].
    pub const STACK_POINTER: usize = 31;

    /// The stack pointer's number in the call frame information (sp).
    pub const DWARF_STACK_POINTER: u16 = 31;

    /// The frame pointer's number in the call frame information (x29).
    pub const DWARF_FRAME_POINTER: u16 = 29;

    /// The numbers of [`REGISTER_NAMES`] in the call frame information.
    pub const DWARF_REGISTERS: [u16; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31,
    ];

    /// The number there of a function's return address: the link register's.
    pub const DWARF_RETURN_ADDRESS: u16 = 30;

    /// The number there of the instruction pointer.
    pub const DWARF_INSTRUCTION_POINTER: u16 = 32;

    /// The registers a function keeps for its caller, by their numbers in
    /// the call frame information: x19 to x29.
    pub const DWARF_CALLEE_SAVED: [u16; 11] = [19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29];

    /// Where the kernel's `struct pt_regs` holds the stack pointer, in
    /// bytes: after x0 to x30.
    pub const PT_REGS_STACK_POINTER: u32 = 31 * 8;

    /// Where `struct pt_regs` holds the frame pointer, x29.
    pub const PT_REGS_FRAME_POINTER: u32 = 29 * 8;

    /// Where `struct pt_regs` holds the arguments of the system call a thread
    /// is in, until it has returned to the program. Its result takes the
    /// place of the first, x0, which the kernel keeps apart, behind the
    /// registers (`orig_x0`); the others are in x1 to x5.
    pub const PT_REGS_ARGUMENTS: [u32; 6] = [34 * 8, 8, 2 * 8, 3 * 8, 4 * 8, 5 * 8];

    /// Where `struct pt_regs` holds the link register x30, which holds a
    /// function's return address from its entry until it saves it.
    pub const PT_REGS_LINK_REGISTER: u32 = 30 * 8;

    /// The machine in the header of a program's file, `EM_AARCH64`.
    pub const MACHINE: u16 = 183;

    /// Whether a thread's static thread-local blocks lie below its thread
    /// pointer: here they lie above it, after a header of 16 bytes, in the
    /// ELF standard's variant I.
    pub const TLS_BELOW_THREAD_POINTER: bool = false;

    /// The relocation that writes the address of a symbol into data,
    /// `R_AARCH64_ABS64`.
    pub const R_ABS64: u32 = 257;

    /// The relocation that copies a variable of a library into the program,
    /// `R_AARCH64_COPY`.
    pub const R_COPY: u32 = 1024;

    /// The relocation that fills a global offset table's slot for data,
    /// `R_AARCH64_GLOB_DAT`.
    pub const R_GLOB_DAT: u32 = 1025;

    /// The relocation that fills a slot the program's calls jump through,
    /// `R_AARCH64_JUMP_SLOT`.
    pub const R_JUMP_SLOT: u32 = 1026;

    /// A return address read from a stack, without the signature that
    /// pointer authentication puts in its top bits. Code built with
    /// `-mbranch-protection`, as Ubuntu's is, signs its return address
    /// before saving it. `xpaclri` strips it as the machine's settings say,
    /// and does nothing on a processor without the feature. Only this
    /// machine can run it.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    pub fn strip_signature(ret: u64) -> u64 {
        let stripped: u64;
        // SAFETY: moves a value through x30, which is declared clobbered.
        unsafe {
            core::arch::asm!("mov x30, {r}", "xpaclri", "mov {s}, x30", r = in(reg) ret, s = out(reg) stripped,
                out("x30") _, options(nomem, nostack, preserves_flags))
        };
        stripped
    }
}

#[cfg(all(feature = "native", target_arch = "x86_64"))]
pub use self::x86_64 as native;

#[cfg(all(feature = "native", target_arch = "aarch64"))]
pub use self::aarch64 as native;

#[cfg(all(feature = "native", not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
compile_error!(
    "memlive can only watch programs on x86-64 and aarch64. For other machines, build it without its collectors \
     (`cargo build --release -p memlive --no-default-features`). It can then replay and export recordings, and show \
     what `memlive serve` sends."
);

/// The names of the general registers of the machine named `arch`, as
/// Rust names it ("x86_64", "aarch64"), in the order memlive reads them;
/// none for a machine memlive does not know.
pub fn register_names(arch: &str) -> &'static [&'static str] {
    match arch {
        x86_64::NAME => &x86_64::REGISTER_NAMES,
        aarch64::NAME => &aarch64::REGISTER_NAMES,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// The build's own machine is the one [`native`] describes.
    #[cfg(feature = "native")]
    #[test]
    fn the_native_facts_match_the_machine() {
        assert_eq!(native::NAME, std::env::consts::ARCH);
        let sp = match native::NAME {
            x86_64::NAME => "rsp",
            aarch64::NAME => "sp",
            _ => unreachable!(),
        };
        assert_eq!(native::REGISTER_NAMES[native::STACK_POINTER], sp);
        assert_eq!(native::DWARF_REGISTERS[native::STACK_POINTER], native::DWARF_STACK_POINTER);
        assert!(native::DWARF_CALLEE_SAVED.contains(&native::DWARF_FRAME_POINTER));
        assert_eq!(register_names(native::NAME), &native::REGISTER_NAMES[..]);
    }

    /// Register names follow the machine named, not the one the viewer runs
    /// on: an aarch64 frame pointer is x29 on any viewer.
    #[test]
    fn registers_are_named_by_the_machine_given() {
        assert_eq!(register_names("aarch64")[29], "x29");
        assert_eq!(register_names("x86_64")[6], "rbp");
        assert!(register_names("riscv64").is_empty());
    }
}
