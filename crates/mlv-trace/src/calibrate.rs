//! What a uprobe costs a traced program per call, measured on this machine and
//! shown live (about 1 to 3 µs a call was expected).
//!
//! A uprobe replaces the first instruction of a function with a
//! breakpoint: every call traps into the kernel, which runs the eBPF
//! program and returns, and a return probe traps a second time when the
//! function returns. That time is the traced program's, out of memlive's
//! sight, and it depends on the machine (on a virtual machine, the trap
//! dominates). So memlive measures it once when it starts tracing
//! allocations, on itself: it attaches the very programs that trace
//! allocations to two functions of its own, calls them, and times the
//! calls with and without. For that moment memlive counts as a target, so
//! that the programs do all they do for one: they write their records and
//! capture the call stack. The reader drops the records of memlive's own
//! process, and the target's counters are read only afterwards. What is
//! not measured: the cache misses a busy program suffers on top, and calls
//! inside the allocator, which report nothing.

use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::OnceLock;
use std::time::Instant;

use aya::Ebpf;
use aya::maps::{HashMap, RingBuf};
use aya::programs::UProbe;
use aya::programs::uprobe::UProbeScope;
use mlv_ebpf_common::role;

/// What a traced call costs the program, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UprobeCost {
    /// A function probed at its entry only, as `free` is.
    pub entry_ns: f64,
    /// A function probed at its entry and its return, as `malloc` and the
    /// other allocation functions are.
    pub entry_and_return_ns: f64,
}

/// Probed at its entry while calibrating. Never inlined, and different from
/// the other, so that each is a function of its own in the binary.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn memlive_uprobe_calibration_entry(x: u64) -> u64 {
    black_box(x).wrapping_mul(3).wrapping_add(1)
}

/// Probed at its entry and its return while calibrating.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn memlive_uprobe_calibration_call(x: u64) -> u64 {
    black_box(x).wrapping_mul(5).wrapping_add(2)
}

/// Calls per round of timing, a few milliseconds with probes, and rounds.
const CALLS: u64 = 1_000;
const ROUNDS: usize = 7;

/// The mean time of a call of `f`, in the median round. Before each round,
/// `between` runs: it empties the ring buffer, as the reader would, since a
/// ring with more than 1 MiB waiting wakes the reader at every record,
/// which costs more than writing one.
fn time(f: extern "C" fn(u64) -> u64, mut between: impl FnMut()) -> f64 {
    let f = black_box(f);
    // The calls pass addresses inside a buffer of memlive's, as a free
    // passes a block: the probe of free reads the word before it (glibc's
    // chunk header), and reading an unmapped address would cost a fault.
    let buffer = [0u64; 64];
    let base = black_box(buffer.as_ptr()) as u64 + 64;
    let mut rounds: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            between();
            let start = Instant::now();
            let mut acc = 0u64;
            for i in 0..CALLS {
                acc ^= f(black_box(base + (i & 15) * 16));
            }
            black_box(acc);
            start.elapsed().as_nanos() as f64 / CALLS as f64
        })
        .collect();
    rounds.sort_by(f64::total_cmp);
    rounds[ROUNDS / 2]
}

/// Makes `pid` a target of `ebpf`'s programs, or no longer one.
fn set_target(ebpf: &mut Ebpf, pid: u32, on: bool) -> Result<(), String> {
    let map = ebpf.map_mut("TARGETS").ok_or("TARGETS map missing")?;
    let mut targets = HashMap::<_, u32, u32>::try_from(map).map_err(|e| format!("{e}"))?;
    if on { targets.insert(&pid, &role::TARGET, 0) } else { targets.remove(&pid) }.map_err(|e| format!("{e}"))
}

/// Reads and drops what waits in the ring buffer `EVENTS` of `ebpf`.
fn drain(ebpf: &mut Ebpf) {
    let Some(map) = ebpf.map_mut("EVENTS") else { return };
    let Ok(mut ring) = RingBuf::try_from(map) else { return };
    while ring.next().is_some() {}
}

/// What was measured, once per memlive process: it is the machine's, not a
/// target's, and children followed with `-f` would each wait for it.
static MEASURED: OnceLock<UprobeCost> = OnceLock::new();

/// Measures the cost with the allocation programs of `ebpf`, which must be
/// loaded, or says why it could not; once measured, gives that again. The
/// probes are detached again.
pub fn measure(ebpf: &mut Ebpf) -> Result<UprobeCost, String> {
    if let Some(cost) = MEASURED.get() {
        return Ok(*cost);
    }
    let cost = measure_now(ebpf)?;
    Ok(*MEASURED.get_or_init(|| cost))
}

fn measure_now(ebpf: &mut Ebpf) -> Result<UprobeCost, String> {
    let exe = std::fs::read_link("/proc/self/exe").map_err(|e| format!("cannot find memlive's own binary: {e}"))?;
    let pid = NonZeroU32::new(std::process::id()).ok_or("pid 0")?;
    let scope = UProbeScope::OneProcess(pid);
    let (bare_entry, bare_call) =
        (time(memlive_uprobe_calibration_entry, || {}), time(memlive_uprobe_calibration_call, || {}));
    let mut attached = Vec::new();
    let mut attach = |prog: &str, symbol: &str| -> Result<(), String> {
        let p: &mut UProbe = ebpf
            .program_mut(prog)
            .ok_or_else(|| format!("{prog} missing from the object"))?
            .try_into()
            .map_err(|e| format!("{e}"))?;
        let link = p.attach([symbol], &exe, scope).map_err(|e| format!("{symbol}: {e}"))?;
        attached.push((prog.to_string(), link));
        Ok(())
    };
    let result = attach("free_entry", "memlive_uprobe_calibration_entry")
        .and_then(|()| attach("malloc_enter", "memlive_uprobe_calibration_call"))
        .and_then(|()| attach("alloc_return", "memlive_uprobe_calibration_call"))
        .and_then(|()| {
            set_target(ebpf, pid.get(), true)?;
            let entry = time(memlive_uprobe_calibration_entry, || drain(ebpf));
            let call = time(memlive_uprobe_calibration_call, || drain(ebpf));
            set_target(ebpf, pid.get(), false)?;
            drain(ebpf);
            Ok(UprobeCost { entry_ns: (entry - bare_entry).max(0.0), entry_and_return_ns: (call - bare_call).max(0.0) })
        });
    for (prog, link) in attached {
        if let Some(Ok(p)) = ebpf.program_mut(&prog).map(<&mut UProbe>::try_from) {
            let _ = p.detach(link);
        }
    }
    result
}
