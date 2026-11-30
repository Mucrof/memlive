//! Turning the kernel side's raw records into model events.
//!
//! This is where the effect-timestamp rule is applied: a record carries both
//! the entry and the exit time of its system call, and a removal is stamped
//! with the entry time, a creation with the exit time.

use std::sync::Arc;

use mv_core::vma::classify;
use mv_core::{Body, Event, Perms, Source, Vma};
use mv_ebpf_common::{Record, kind};

const PAGE: u64 = 4096;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_TYPE: u64 = 0x0f;
const MAP_SHARED_VALIDATE: u64 = 0x03;
const MAP_ANONYMOUS: u64 = 0x20;
const CLONE_VM: u64 = 0x100;
const CLONE_THREAD: u64 = 0x10000;

fn page_up(n: u64) -> u64 {
    n.saturating_add(PAGE - 1) & !(PAGE - 1)
}

/// What the loader can find out about a mapped file while the descriptor
/// is still open: path, device and inode.
#[derive(Clone, Debug, Default)]
pub struct FileInfo {
    pub path: Arc<str>,
    pub dev: (u32, u32),
    pub inode: u64,
}

pub struct Translator {
    /// The current program break (end of the brk heap), once known.
    brk: Option<u64>,
    /// Looks up an open file descriptor of the target: `(tgid, fd)`.
    resolve_fd: Box<dyn FnMut(u32, i32) -> Option<FileInfo> + Send>,
}

fn perms(prot: u64, shared: bool) -> Perms {
    Perms { read: prot & PROT_READ != 0, write: prot & PROT_WRITE != 0, exec: prot & PROT_EXEC != 0, shared }
}

fn name(words: [u64; 2]) -> Arc<str> {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&words[0].to_le_bytes());
    bytes[8..].copy_from_slice(&words[1].to_le_bytes());
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&bytes[..len]).into()
}

impl Translator {
    /// `brk` is the program break when tracing starts (the end of `[heap]`
    /// in the maps, or the start of the heap area if it is still empty).
    pub fn new(brk: Option<u64>, resolve_fd: impl FnMut(u32, i32) -> Option<FileInfo> + Send + 'static) -> Translator {
        Translator { brk, resolve_fd: Box::new(resolve_fd) }
    }

    pub fn translate(&mut self, r: &Record, out: &mut Vec<Event>) {
        let a = r.args;
        let mut push = |ts: u64, body: Body| out.push(Event { ts_ns: ts, tid: r.tid, src: Source::Ebpf, body });
        match r.kind {
            kind::MMAP => {
                let (start, len, prot, flags, fd) = (r.ret as u64, page_up(a[1]), a[2], a[3], a[4] as i32);
                let shared = matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE);
                let perms = perms(prot, shared);
                let anonymous = flags & MAP_ANONYMOUS != 0 || fd < 0;
                let mut vma = Vma {
                    start,
                    end: start + len,
                    perms,
                    offset: 0,
                    dev: (0, 0),
                    inode: 0,
                    name: None,
                    kind: classify(perms, 0, None),
                };
                if !anonymous {
                    vma.offset = a[5];
                    match (self.resolve_fd)(r.tgid, fd) {
                        Some(f) => {
                            vma.name = Some(f.path);
                            vma.dev = f.dev;
                            vma.inode = f.inode;
                        }
                        // The descriptor was closed before it could be
                        // looked up (the dynamic loader closes libraries
                        // right after mapping them). The next /proc
                        // snapshot names the file.
                        None => vma.name = Some(format!("[file, fd {fd}]").into()),
                    }
                    vma.kind = classify(perms, vma.inode.max(1), vma.name.as_deref());
                }
                push(r.ts_ns, Body::Map(vma));
            }
            kind::MUNMAP => push(r.entry_ns, Body::Unmap { start: a[0], len: page_up(a[1]) }),
            kind::MREMAP => push(
                r.ts_ns,
                Body::Remap {
                    old_start: a[0],
                    old_len: page_up(a[1]),
                    new_start: r.ret as u64,
                    new_len: page_up(a[2]),
                    begin_ns: r.entry_ns,
                },
            ),
            kind::MPROTECT => {
                push(r.ts_ns, Body::Protect { start: a[0], len: page_up(a[1]), perms: perms(a[2], false) })
            }
            kind::BRK => {
                let new = r.ret as u64;
                if let Some(old) = self.brk.replace(new) {
                    let (old_end, new_end) = (page_up(old), page_up(new));
                    if new_end > old_end {
                        let perms = Perms { read: true, write: true, exec: false, shared: false };
                        let name: Arc<str> = "[heap]".into();
                        let kind = classify(perms, 0, Some(&name));
                        let heap = Vma {
                            start: old_end,
                            end: new_end,
                            perms,
                            offset: 0,
                            dev: (0, 0),
                            inode: 0,
                            name: Some(name),
                            kind,
                        };
                        push(r.ts_ns, Body::Map(heap));
                    } else if new_end < old_end {
                        push(r.entry_ns, Body::Unmap { start: new_end, len: old_end - new_end });
                    }
                }
            }
            kind::MADVISE => push(r.entry_ns, Body::Discard { start: a[0], len: page_up(a[1]) }),
            kind::CLONE3 => {
                let (flags, stack, size, tls) = (a[0], a[1], a[2], a[3]);
                if flags & CLONE_VM != 0 && stack != 0 && size != 0 {
                    push(r.ts_ns, Body::ThreadStack { tid: r.ret as u32, start: stack, end: stack + size, tls });
                }
            }
            kind::CLONE => {
                // clone(flags, newsp, parent_tid, child_tid, tls) on x86-64.
                let (flags, sp, tls) = (a[0], a[1], a[4]);
                if flags & CLONE_VM != 0 && sp != 0 {
                    push(r.ts_ns, Body::ThreadStack { tid: r.ret as u32, start: 0, end: sp, tls });
                }
            }
            kind::TASK_NEW => {
                let (child, flags) = (a[0] as u32, a[1]);
                let mut n = name([a[2], a[3]]);
                if flags & CLONE_THREAD == 0 {
                    // A process sharing the address space (vfork, posix_spawn).
                    n = format!("{n} (shares memory)").into();
                }
                push(r.ts_ns, Body::ThreadStart { tid: child, name: n });
            }
            kind::TASK_EXIT => push(r.ts_ns, Body::ThreadExit { tid: a[0] as u32 }),
            kind::TASK_RENAME => push(r.ts_ns, Body::ThreadRename { tid: a[0] as u32, name: name([a[1], a[2]]) }),
            kind::EXEC => {
                if a[1] != 0 {
                    // A process that shared the address space now has its own.
                    push(r.ts_ns, Body::ThreadExit { tid: a[0] as u32 });
                } else {
                    // The target executed a new program: its whole address
                    // space was replaced. The kernel maps the new program
                    // without system calls, so the next /proc snapshot
                    // brings it in.
                    self.brk = None;
                    push(r.ts_ns, Body::Unmap { start: 0, len: u64::MAX });
                }
            }
            kind::STACK_POINTER => push(r.ts_ns, Body::StackPointer { tid: r.tid, sp: a[0] }),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: u32, entry: u64, exit: u64, args: [u64; 6], ret: i64) -> Record {
        Record { kind, tid: 11, tgid: 10, _pad: 0, entry_ns: entry, ts_ns: exit, args, ret }
    }

    fn run(t: &mut Translator, r: Record) -> Vec<Event> {
        let mut out = Vec::new();
        t.translate(&r, &mut out);
        out
    }

    #[test]
    fn removals_take_the_entry_time_and_creations_the_exit_time() {
        let mut t = Translator::new(None, |_, _| None);
        let m = run(&mut t, rec(kind::MMAP, 100, 200, [0, 5000, 3, 0x22, u64::MAX, 0], 0x7f00_0000_0000));
        assert_eq!(m[0].ts_ns, 200);
        let Body::Map(v) = &m[0].body else { panic!() };
        assert_eq!((v.start, v.end, v.perms.to_string()), (0x7f00_0000_0000, 0x7f00_0000_2000, "rw-p".into()));
        let u = run(&mut t, rec(kind::MUNMAP, 300, 400, [0x7f00_0000_0000, 4096, 0, 0, 0, 0], 0));
        assert_eq!(u[0].ts_ns, 300);
        assert_eq!(u[0].body, Body::Unmap { start: 0x7f00_0000_0000, len: 4096 });
    }

    #[test]
    fn file_mappings_are_named_when_the_descriptor_is_still_open() {
        let mut t = Translator::new(None, |_, fd| {
            (fd == 3).then(|| FileInfo { path: "/lib/libc.so.6".into(), dev: (8, 1), inode: 42 })
        });
        let m = run(&mut t, rec(kind::MMAP, 1, 2, [0, 8192, 5, 0x02, 3, 4096], 0x1000_0000));
        let Body::Map(v) = &m[0].body else { panic!() };
        assert_eq!((v.display_name(), v.inode, v.offset, v.kind), ("/lib/libc.so.6", 42, 4096, mv_core::VmaKind::Code));
        let m = run(&mut t, rec(kind::MMAP, 1, 2, [0, 8192, 1, 0x02, 7, 0], 0x2000_0000));
        let Body::Map(v) = &m[0].body else { panic!() };
        assert_eq!((v.display_name(), v.kind), ("[file, fd 7]", mv_core::VmaKind::ReadOnly));
    }

    #[test]
    fn brk_growth_and_shrinking_become_heap_changes() {
        let mut t = Translator::new(Some(0x55_0000_1000), |_, _| None);
        let grow = run(&mut t, rec(kind::BRK, 10, 20, [0x55_0002_2000, 0, 0, 0, 0, 0], 0x55_0002_2000));
        let Body::Map(v) = &grow[0].body else { panic!() };
        assert_eq!((v.start, v.end, v.display_name()), (0x55_0000_1000, 0x55_0002_2000, "[heap]"));
        let shrink = run(&mut t, rec(kind::BRK, 30, 40, [0x55_0001_0000, 0, 0, 0, 0, 0], 0x55_0001_0000));
        assert_eq!(shrink[0].ts_ns, 30);
        assert_eq!(shrink[0].body, Body::Unmap { start: 0x55_0001_0000, len: 0x12000 });
        assert!(run(&mut t, rec(kind::BRK, 50, 60, [0, 0, 0, 0, 0, 0], 0x55_0001_0000)).is_empty(), "a query");
    }

    #[test]
    fn threads_and_their_stacks() {
        let mut t = Translator::new(None, |_, _| None);
        let comm = u64::from_le_bytes(*b"worker\0\0");
        let start = run(&mut t, rec(kind::TASK_NEW, 0, 5, [12, CLONE_VM | CLONE_THREAD, comm, 0, 0, 0], 0));
        assert_eq!(start[0].body, Body::ThreadStart { tid: 12, name: "worker".into() });
        let st = run(
            &mut t,
            rec(kind::CLONE3, 4, 6, [CLONE_VM | CLONE_THREAD, 0x7000_0000, 0x80_0000, 0x7080_0640, 0, 0], 12),
        );
        assert_eq!(st[0].body, Body::ThreadStack { tid: 12, start: 0x7000_0000, end: 0x7080_0000, tls: 0x7080_0640 });
        let vfork = run(&mut t, rec(kind::TASK_NEW, 0, 7, [13, CLONE_VM, comm, 0, 0, 0], 0));
        assert_eq!(vfork[0].body, Body::ThreadStart { tid: 13, name: "worker (shares memory)".into() });
    }
}
