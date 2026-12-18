//! The rewind buffer's file: its directory, its size limit, the quota, and whose user it
//! belongs to.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use mlv_format::RecordingStats;
use mlv_tui::history::{BufferLimit, LimitBy};

/// The user memlive works for when it runs as root through sudo, doas or
/// pkexec: their user and group IDs. The files memlive writes are handed
/// to them, and the rewind buffer is kept in their runtime directory.
pub(super) fn invoking_user() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let var = |k: &str| std::env::var(k).ok();
    if let (Some(uid), Some(gid)) = (var("SUDO_UID"), var("SUDO_GID")) {
        return Some((uid.parse().ok()?, gid.parse().ok()?));
    }
    if let Some(uid) = var("PKEXEC_UID") {
        return user_ids(User::Id(uid.parse().ok()?));
    }
    user_ids(User::Name(&std::ffi::CString::new(var("DOAS_USER")?).ok()?))
}

enum User<'a> {
    Id(u32),
    Name(&'a std::ffi::CStr),
}

/// A user's user and group IDs, from the user database.
fn user_ids(user: User) -> Option<(u32, u32)> {
    // SAFETY: passwd is plain data, which the lookup fills.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 << 10];
    let mut found = std::ptr::null_mut();
    // SAFETY: both lookups write only into the buffers they are given.
    let status = unsafe {
        match user {
            User::Id(uid) => libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
            User::Name(name) => libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found),
        }
    };
    (status == 0 && !found.is_null()).then_some((pw.pw_uid, pw.pw_gid))
}

/// Where the temporary rewind recordings go: the runtime directory of the
/// user memlive works for, a RAM-backed tmpfs of their own on most systems,
/// else the temp directory. sudo, doas and pkexec remove `XDG_RUNTIME_DIR`
/// from the environment, but the directory is still at /run/user/UID; the
/// temp directory instead is shared by all users, often with a quota per
/// user, which the rewind buffer would eat into.
pub(super) fn rewind_dir() -> PathBuf {
    if let Some((uid, _)) = invoking_user() {
        use std::os::unix::fs::MetadataExt;
        let dir = PathBuf::from(format!("/run/user/{uid}"));
        if std::fs::metadata(&dir).is_ok_and(|m| m.is_dir() && m.uid() == uid) {
            return dir;
        }
    }
    std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

pub(super) fn rewind_path(pid: u32) -> PathBuf {
    rewind_dir().join(format!("memlive-rewind-{pid}-{}.mlvr", std::process::id()))
}

/// Deletes rewind recordings left behind by memlive processes that no
/// longer run (killed by a signal or for lack of memory, they could not
/// clean up). Their names end in the pid of the memlive that wrote them; a
/// file that names this process is left from an earlier one with the same
/// pid, since this one has not written it yet.
pub(super) fn remove_stale_rewind_files() {
    let Ok(entries) = std::fs::read_dir(rewind_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("memlive-rewind-").and_then(|r| r.strip_suffix(".mlvr")) else { continue };
        let Some(Ok(owner)) = rest.rsplit('-').next().map(str::parse::<u32>) else { continue };
        if is_gone(owner) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Whether the memlive that left a file with its pid, `owner`, in the name no
/// longer runs: the pid is free, another program's, or this process's, which
/// has made none yet. Where there is no /proc, none is known to live.
pub(super) fn is_gone(owner: u32) -> bool {
    let comm = std::fs::read(format!("/proc/{owner}/comm")).map(|b| String::from_utf8_lossy(&b).into_owned());
    owner == std::process::id() || comm.unwrap_or_default().trim() != "memlive"
}

/// The most a rewind buffer takes by default.
const DEFAULT_MOST: u64 = 1 << 30;

/// The share of the memory available that the rewind buffers of a session
/// may take where they are kept in RAM: an eighth. Without swap a tmpfs
/// never gives memory back, so what the buffers hold is memory the program
/// watched cannot have, while what one watches is how that program uses
/// memory as it grows: it keeps seven eighths. Under logind the runtime
/// directory holds a tenth of RAM, half of which, the other bound, is a
/// twentieth: an eighth of what is available is the lower once less than
/// two fifths of RAM is available, when memory is short.
const RAM_SHARE: u64 = 8;

/// How large a rewind buffer may grow, and what of the session it shares.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RewindSize {
    /// What the user asked for (`--rewind-limit`).
    pub(super) asked: Option<u64>,
    /// The limits of the session's other rewind buffers, added up (with
    /// `-f`, and under `view`).
    pub(super) limits: u64,
    /// What those buffers hold now, added up.
    pub(super) held: u64,
    /// Buffers of other processes may start later in the session (`-f`,
    /// `view`): this one leaves them half of what is left.
    pub(super) shared: bool,
}

impl RewindSize {
    /// For a buffer of a session whose other buffers are `buffers`, their
    /// limits with what each holds, and to whom more may come.
    pub(super) fn sharing(asked: Option<u64>, buffers: &[(u64, Arc<RecordingStats>)]) -> RewindSize {
        RewindSize {
            asked,
            limits: buffers.iter().map(|(limit, _)| limit).sum(),
            held: buffers.iter().map(|(_, stats)| stats.bytes.load(Ordering::Relaxed)).sum(),
            shared: true,
        }
    }
}

/// How large the temporary rewind recording at `path` may grow, and what
/// set that (see `limit_from`). What can be written there is the free
/// space of its file system, or less when `owner`, who will own the file,
/// has a quota there that leaves less; where that is in RAM, what bounds it
/// too is the memory available. It lives in RAM on most systems, and a
/// program allocating millions of times a second fills that quickly.
pub(super) fn rewind_limit(path: &Path, owner: u32, size: RewindSize) -> BufferLimit {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return limit_from(size, 256 << 20, None);
    };
    // SAFETY: statvfs is plain data, which the call fills.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid path and an out-parameter of the right type.
    let free = if unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0 {
        st.f_bavail as u64 * st.f_frsize as u64
    } else {
        256 << 20
    };
    let room = quota_left(dir, owner).map_or(free, |left| left.min(free));
    let available = if in_ram(dir) { mem_available() } else { None };
    limit_from(size, room, available)
}

/// The limit of a new rewind buffer, and what set it. By default it is at
/// most [`DEFAULT_MOST`], or what the user asked for; and the session's
/// buffers together take at most half of `room`, what can still be written
/// where they are kept, and, where that is in RAM, at most `available`, the
/// memory available, divided by [`RAM_SHARE`]. What the session's other
/// buffers hold (`size.held`) is part of what `room` and `available` lack
/// now, and what their limits allow them (`size.limits`) is theirs: this one
/// takes what is left, or half of it when more may come, so that all of them
/// together stay within those bounds, however many come.
fn limit_from(size: RewindSize, room: u64, available: Option<u64>) -> BufferLimit {
    let shared = size.shared;
    let by_room = (room + size.held) / 2;
    let (bound, by) = match available.map(|a| (a + size.held) / RAM_SHARE) {
        Some(by_memory) if by_memory < by_room => (by_memory, LimitBy::Memory { shared }),
        _ => (by_room, LimitBy::Room { shared }),
    };
    let left = bound.saturating_sub(size.limits);
    let share = if shared { left / 2 } else { left };
    let most = size.asked.unwrap_or(DEFAULT_MOST);
    match size.asked {
        _ if share < most => BufferLimit { bytes: share, by },
        Some(_) => BufferLimit { bytes: most, by: LimitBy::Asked },
        None => BufferLimit { bytes: most, by: LimitBy::Default },
    }
}

/// The memory available for programs to grow into without swapping, from
/// `/proc/meminfo`; None where the kernel does not say.
pub(super) fn mem_available() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = info.lines().find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kib * 1024)
}

/// Whether the file system that holds `dir` keeps its files in RAM: a
/// tmpfs, as the runtime directory and often the temporary one are, or a
/// ramfs. A rewind buffer there takes memory, as memlive itself does.
#[cfg(target_os = "linux")]
pub(super) fn in_ram(dir: &Path) -> bool {
    const TMPFS: u32 = 0x0102_1994;
    const RAMFS: u32 = 0x8584_58f6;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: statfs is plain data, which the call fills.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid path and an out-parameter of the right type.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return false;
    }
    // The magic numbers are 32 bits wide, whatever the field's type.
    matches!(st.f_type as u32, TMPFS | RAMFS)
}

/// Told by statfs on Linux only.
#[cfg(not(target_os = "linux"))]
pub(super) fn in_ram(_dir: &Path) -> bool {
    false
}

/// Bytes `uid` may still write on the file system that holds `dir`, if a
/// quota limits that user there (as on a tmpfs mounted with `usrquota`).
#[cfg(target_os = "linux")]
fn quota_left(dir: &Path, uid: u32) -> Option<u64> {
    use std::os::fd::AsRawFd;
    const USRQUOTA: libc::c_int = 0;
    let d = std::fs::File::open(dir).ok()?;
    // SAFETY: dqblk is plain data, which the call fills.
    let mut q: libc::dqblk = unsafe { std::mem::zeroed() };
    // SAFETY: quotactl_fd (Linux 5.14) with an open descriptor of the file
    // system and an out-parameter of the type Q_GETQUOTA writes.
    let status = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            d.as_raw_fd(),
            libc::QCMD(libc::Q_GETQUOTA, USRQUOTA),
            uid as libc::c_uint,
            &mut q as *mut libc::dqblk,
        )
    };
    if status != 0 || q.dqb_valid & libc::QIF_BLIMITS == 0 {
        return None;
    }
    // Limits are in blocks of 1 KiB; 0 means no limit. Writing beyond the
    // soft limit is refused once its grace time is over.
    let limit = [q.dqb_bhardlimit, q.dqb_bsoftlimit].into_iter().filter(|&l| l > 0).min()?;
    Some((limit * 1024).saturating_sub(q.dqb_curspace))
}

/// Quotas are read through Linux's quotactl_fd only.
#[cfg(not(target_os = "linux"))]
fn quota_left(_dir: &Path, _uid: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = 1 << 20;

    /// Alone, a buffer takes half the free space, an eighth of the memory
    /// available where that is less and the buffer in RAM, and the most by
    /// default, or what was asked for, where that is less still.
    #[test]
    fn the_limit_is_the_least_of_the_room_the_memory_and_the_most() {
        let alone = |asked| RewindSize { asked, ..RewindSize::default() };
        let room = |shared| LimitBy::Room { shared };
        // On disk, the memory does not count: half of 800M.
        assert_eq!(limit_from(alone(None), 800 * M, None), BufferLimit { bytes: 400 * M, by: room(false) });
        // In RAM with 4G available, an eighth is 512M: the room binds.
        assert_eq!(limit_from(alone(None), 800 * M, Some(4096 * M)), BufferLimit { bytes: 400 * M, by: room(false) });
        // With 1G available, an eighth is 128M.
        let short = limit_from(alone(None), 800 * M, Some(1024 * M));
        assert_eq!(short, BufferLimit { bytes: 128 * M, by: LimitBy::Memory { shared: false } });
        // Plenty of both: the most by default, or what was asked for.
        let most = limit_from(alone(None), 64 << 30, Some(64 << 30));
        assert_eq!(most, BufferLimit { bytes: 1 << 30, by: LimitBy::Default });
        let asked = limit_from(alone(Some(100 * M)), 800 * M, Some(4096 * M));
        assert_eq!(asked, BufferLimit { bytes: 100 * M, by: LimitBy::Asked });
        // Asking for more than the bounds allow gets the bound.
        assert_eq!(limit_from(alone(Some(4 << 30)), 800 * M, None), BufferLimit { bytes: 400 * M, by: room(false) });
    }

    /// With `-f` the buffers share one budget, the bounds of a buffer alone:
    /// each takes half of what the others left of it, so that however many
    /// children come, all of them together stay within it. What the others
    /// hold, gone from the room and the memory meanwhile, is counted back.
    #[test]
    fn the_buffers_of_followed_children_share_one_budget() {
        // 800M of room and 2G available: the budget is an eighth, 256M.
        let (room, available) = (800 * M, 2048 * M);
        let mut buffers: Vec<(u64, Arc<RecordingStats>)> = Vec::new();
        for _ in 0..12 {
            let size = RewindSize::sharing(None, &buffers);
            let limit = limit_from(size, room - size.held, Some(available - size.held));
            assert_eq!(limit.by, LimitBy::Memory { shared: true });
            // Each fills half of its limit before the next one starts.
            let stats = Arc::new(RecordingStats::default());
            stats.bytes.store(limit.bytes / 2, Ordering::Relaxed);
            buffers.push((limit.bytes, stats));
        }
        let limits: Vec<u64> = buffers.iter().map(|(limit, _)| *limit).collect();
        assert_eq!(limits[..3], [128 * M, 64 * M, 32 * M], "the program's buffer leaves half to its children");
        assert!(limits.iter().sum::<u64>() < 256 * M, "together they outgrew the budget: {limits:?}");
        // Without children to come, the program's buffer takes it all.
        let alone = limit_from(RewindSize::default(), room, Some(available));
        assert_eq!(alone, BufferLimit { bytes: 256 * M, by: LimitBy::Memory { shared: false } });
    }
}
