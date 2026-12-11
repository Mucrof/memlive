//! The rewind buffer's file: its directory, its size limit, the quota, and whose user it
//! belongs to.

use std::path::{Path, PathBuf};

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
        // A buffer whose memlive is gone: its pid is free, or another
        // program's now. Where there is no /proc, none is known to live.
        let comm = std::fs::read(format!("/proc/{owner}/comm")).map(|b| String::from_utf8_lossy(&b).into_owned());
        let comm = comm.unwrap_or_default();
        if owner == std::process::id() || comm.trim() != "memlive" {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// How large a rewind buffer may grow.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RewindSize {
    /// What the user asked for (`--rewind-limit`).
    pub(super) asked: Option<u64>,
    /// What the rewind buffers of the session's other processes may still
    /// grow by (with `-f`).
    pub(super) reserved: u64,
}

/// How large the temporary rewind recording may grow: half of what can
/// still be written where it is kept, once the other buffers of the session
/// have taken what they may still grow by, and by default at most 1 GiB,
/// or what the user asked for if that is less than the half. What can be
/// written is the free space of the file system, or less when `owner`, who
/// will own the file, has a quota there that leaves less. It lives in RAM
/// on most systems, and a program allocating millions of times a second
/// fills that quickly.
pub(super) fn rewind_limit(path: &Path, owner: u32, size: RewindSize) -> u64 {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { return 256 << 20 };
    // SAFETY: a valid path and an out-parameter of the right type.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let free = if unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0 {
        st.f_bavail as u64 * st.f_frsize as u64
    } else {
        256 << 20
    };
    let room = quota_left(dir, owner).map_or(free, |left| left.min(free));
    size.asked.unwrap_or(1 << 30).min(room.saturating_sub(size.reserved) / 2)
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
