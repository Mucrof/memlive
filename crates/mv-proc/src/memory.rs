//! Reading the target's memory with `process_vm_readv`.

use std::io;

use mv_core::memory::MemoryReader;

/// Reads another process's memory. This needs ptrace *attach* access: with
/// Yama `ptrace_scope=1` (Ubuntu's default) only for our own children or as
/// root. Reading never changes the target's memory, but it is not free of
/// side effects: reading a page that is not resident makes the kernel fault
/// it in (a zero page, a page-cache page, or a swap-in). The hex view
/// therefore only reads pages the residency scan reports as present.
pub struct ProcessMemory {
    pid: u32,
}

impl ProcessMemory {
    pub fn new(pid: u32) -> ProcessMemory {
        ProcessMemory { pid }
    }
}

impl MemoryReader for ProcessMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        if buf.is_empty() {
            return Ok(0);
        }
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: `local` describes `buf`, which is valid and writable for
        // its length; `remote` is only interpreted by the kernel in the
        // target's address space.
        let n = unsafe { libc::process_vm_readv(self.pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        Err(match err.raw_os_error() {
            Some(libc::EPERM) => {
                "memory contents are not readable: this needs root, or starting the program with `mviewer run`"
                    .to_string()
            }
            Some(libc::EFAULT) => "address not readable".to_string(),
            Some(libc::ESRCH) => "the process has exited".to_string(),
            _ => err.to_string(),
        })
    }
}
