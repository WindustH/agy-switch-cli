use crate::store::fs_atomic::is_single_normal_filename;
use rusqlite::{ffi, Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString, OsStr};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const VFS_NAME: &CStr = c"agy_pinned_ro";
const MAX_MEMORY_TEMP_BYTES: usize = 64 * 1024 * 1024;

const PENDING_BYTE: i64 = 0x4000_0000;
const RESERVED_BYTE: i64 = PENDING_BYTE + 1;
const SHARED_FIRST: i64 = PENDING_BYTE + 2;
const SHARED_SIZE: i64 = 510;

const UNIX_SHM_BASE: i64 = 120;
const UNIX_SHM_DMS: i64 = UNIX_SHM_BASE + 8;

/// SQLite `WAL_READ_LOCK(0..5)` maps to SHM lock slots `3..8` (`sqlite3.c:67170`).
const WAL_READ_LOCK_BITS: u32 = 0b1111_1000;

const MAIN_HEADER_PREFIX_BYTES: usize = 100;
const WAL_HEADER_PREFIX_BYTES: usize = 32;
const JOURNAL_HEADER_PREFIX_BYTES: usize = 28;

// Linux Open File Description (OFD) advisory lock commands (`<linux/fcntl.h>`):
// per-open-file-description locks interact with cross-process POSIX locks AND never
// strip locks held on other file descriptors in the same process upon `close()`.
const LINUX_F_OFD_GETLK: c_int = 36;
const LINUX_F_OFD_SETLK: c_int = 37;

pub(crate) fn is_transient_sqlite_err(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(
            rusqlite::ErrorCode::DatabaseBusy
                | rusqlite::ErrorCode::DatabaseLocked
                | rusqlite::ErrorCode::CannotOpen
                | rusqlite::ErrorCode::FileLockingProtocolFailed
                | rusqlite::ErrorCode::SchemaChanged
        )
    ) || matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _)
            if matches!(
                e.extended_code,
                ffi::SQLITE_IOERR_SHORT_READ
                    | ffi::SQLITE_IOERR_SHMSIZE
                    | ffi::SQLITE_PROTOCOL
                    | ffi::SQLITE_READONLY_RECOVERY
                    | ffi::SQLITE_READONLY_CANTINIT
            )
    )
}

pub(crate) enum PinnedSqliteOpen {
    Absent,
    SkippedUnsafeOrDuplicate,
    TransientRetry,
    Unreadable,
    Opened(PinnedSqliteConnection),
}

pub(crate) struct PinnedSqliteConnection {
    conn: Option<Connection>,
    slot_id: u64,
    ctx: Arc<PinnedSlotContext>,
}

impl PinnedSqliteConnection {
    pub(crate) fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("connection active before drop")
    }

    pub(crate) fn main_file_id(&self) -> (u64, u64) {
        (self.ctx.main_file.dev, self.ctx.main_file.ino)
    }

    pub(crate) fn saw_unsafe_companion(&self) -> bool {
        self.ctx.saw_unsafe_companion.load(Ordering::SeqCst)
    }

    pub(crate) fn saw_cohort_change(&self) -> bool {
        self.ctx.saw_cohort_change.load(Ordering::SeqCst)
    }

    /// Verify before committing aggregated stats (while the SQLite read transaction `tx` is STILL open!)
    /// that the database cohort in `dir_fd` remained bound to the exact verified inodes:
    /// - Only skips byte/mtime unchanged checks when this connection CURRENTLY holds a real OS `F_RDLCK`
    ///   on `WAL_READ_LOCK(0..5)` of the live pinned `<leaf>-shm` inode AND `<leaf>`, `<leaf>-wal`,
    ///   and `<leaf>-shm` still resolve to their exact pinned `(dev, ino)` in `dir_fd`.
    /// - In all unshmed / unlocked cases, verifies `<leaf>-shm` did not appear and `<leaf>`, `<leaf>-wal`,
    ///   and `<leaf>-journal` match exact `(dev, ino, size, mtime)` AND header bytes.
    pub(crate) fn verify_snapshot_consistent(&self) -> Result<(), rusqlite::Error> {
        self.ctx.verify_snapshot_consistent()
    }
}

impl Drop for PinnedSqliteConnection {
    fn drop(&mut self) {
        // Drop `Connection` FIRST so SQLite invokes `xClose`/`xShmUnmap` while `slot_id` is registered,
        // then remove the slot context so all FDs are deterministically released (`O(1)` FD footprint).
        let _ = self.conn.take();
        if let Ok(mut map) = pinned_slots().lock() {
            map.remove(&self.slot_id);
        }
    }
}

struct PinnedRegularFile {
    fd: OwnedFd,
    dev: u64,
    ino: u64,
    initial_size: i64,
    initial_mtime_sec: i64,
    initial_mtime_nsec: i64,
    initial_ctime_sec: i64,
    initial_ctime_nsec: i64,
    initial_header: Vec<u8>,
}

struct PinnedSlotContext {
    dir_fd: OwnedFd,
    leaf_bytes: Vec<u8>,
    main_file: PinnedRegularFile,
    main_opened_once: AtomicBool,
    wal_file: Option<PinnedRegularFile>,
    shm_file: Option<PinnedRegularFile>,
    journal_file: Option<PinnedRegularFile>,
    saw_unsafe_companion: AtomicBool,
    saw_cohort_change: AtomicBool,
    opened_virtual_empty_wal: AtomicBool,
    shm_reliable_dms_locked: AtomicBool,
    active_shm_lock_mask: AtomicU32,
}

impl PinnedSlotContext {
    fn cohort_members(&self) -> [(&'static [u8], Option<&PinnedRegularFile>, usize); 4] {
        [
            (b"", Some(&self.main_file), MAIN_HEADER_PREFIX_BYTES),
            (b"-wal", self.wal_file.as_ref(), WAL_HEADER_PREFIX_BYTES),
            (b"-shm", self.shm_file.as_ref(), 0),
            (
                b"-journal",
                self.journal_file.as_ref(),
                JOURNAL_HEADER_PREFIX_BYTES,
            ),
        ]
    }

    /// Verify before committing aggregated stats (while the SQLite read transaction `tx` is open)
    /// that the database cohort in `dir_fd` remained bound to the exact verified inodes:
    /// - Skips byte/mtime/ctime unchanged checks only when this connection holds a real OFD
    ///   `F_RDLCK` on `WAL_READ_LOCK(0..5)` of the live pinned `<leaf>-shm` inode and all cohort
    ///   members still resolve to their pinned `(dev, ino)`.
    /// - In unshmed / virtual-empty-WAL cases, verifies every pinned member still matches its
    ///   exact `(dev, ino, size, mtime, ctime)` and initial header bytes.
    fn verify_snapshot_consistent(&self) -> Result<(), rusqlite::Error> {
        let protocol_err = || {
            rusqlite::Error::SqliteFailure(
                ffi::Error {
                    code: ffi::ErrorCode::FileLockingProtocolFailed,
                    extended_code: ffi::SQLITE_PROTOCOL,
                },
                None,
            )
        };

        if verify_all_cohort_entries_in_dir(self).is_err() {
            return Err(protocol_err());
        }

        let holds_real_wal_read_lock = self.wal_file.is_some()
            && self.shm_file.is_some()
            && !self.opened_virtual_empty_wal.load(Ordering::SeqCst)
            && self.shm_reliable_dms_locked.load(Ordering::SeqCst)
            && (self.active_shm_lock_mask.load(Ordering::SeqCst) & WAL_READ_LOCK_BITS) != 0;

        if holds_real_wal_read_lock {
            return Ok(());
        }

        if let Some(ref pinned_shm) = self.shm_file {
            if ofd_get_lock(pinned_shm.fd.as_raw_fd(), libc::F_WRLCK, UNIX_SHM_DMS, 1)
                != Some(libc::F_UNLCK)
            {
                self.saw_cohort_change.store(true, Ordering::SeqCst);
                return Err(protocol_err());
            }
        }

        for (suffix, member, hdr_cap) in self.cohort_members() {
            if let Some(pinned_file) = member {
                if !verify_pinned_file_unchanged(self, suffix, pinned_file, hdr_cap) {
                    self.saw_cohort_change.store(true, Ordering::SeqCst);
                    return Err(protocol_err());
                }
            }
        }

        Ok(())
    }
}

static NEXT_SLOT_ID: AtomicU64 = AtomicU64::new(1);
static PINNED_SLOTS: OnceLock<Mutex<HashMap<u64, Arc<PinnedSlotContext>>>> = OnceLock::new();
static VFS_REGISTERED: OnceLock<Result<(), ()>> = OnceLock::new();

fn pinned_slots() -> &'static Mutex<HashMap<u64, Arc<PinnedSlotContext>>> {
    PINNED_SLOTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn effective_os_page_size() -> u64 {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw >= 4096 {
        let val = raw as u64;
        if val.is_power_of_two() {
            return val;
        }
    }
    4096
}

fn align_shm_mmap_region(
    logical_offset: u64,
    pgsz: usize,
    os_pgsz: u64,
) -> Option<(libc::off_t, usize, usize)> {
    let aligned_base = (logical_offset / os_pgsz) * os_pgsz;
    let in_map_delta = usize::try_from(logical_offset - aligned_base).ok()?;
    let map_len = in_map_delta.checked_add(pgsz)?;
    let mmap_off = libc::off_t::try_from(aligned_base).ok()?;
    Some((mmap_off, map_len, in_map_delta))
}

fn fstat_raw(fd: RawFd) -> Option<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    unsafe { (libc::fstat(fd, st.as_mut_ptr()) == 0).then(|| st.assume_init()) }
}

fn fstatat_nofollow(dir_fd: RawFd, c_name: &CStr) -> Result<libc::stat, Option<i32>> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    unsafe {
        if libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) == 0
        {
            Ok(st.assume_init())
        } else {
            Err(std::io::Error::last_os_error().raw_os_error())
        }
    }
}

fn ensure_vfs_registered() -> bool {
    VFS_REGISTERED
        .get_or_init(|| unsafe {
            if ffi::sqlite3_initialize() != ffi::SQLITE_OK {
                return Err(());
            }
            let base_unix = ffi::sqlite3_vfs_find(c"unix".as_ptr());
            if base_unix.is_null() {
                return Err(());
            }
            // Permanently transfer raw pointer provenance to SQLite via `Box::into_raw` so SQLite's
            // internal `pNext` link mutation never aliases an active Rust `Box` / `&mut` reference.
            let vfs_ptr = Box::into_raw(Box::new(ffi::sqlite3_vfs {
                iVersion: 2,
                szOsFile: std::mem::size_of::<PinnedVfsFile>() as c_int,
                mxPathname: 256,
                pNext: ptr::null_mut(),
                zName: VFS_NAME.as_ptr(),
                pAppData: base_unix.cast::<c_void>(),
                xOpen: Some(vfs_open),
                xDelete: Some(vfs_delete),
                xAccess: Some(vfs_access),
                xFullPathname: Some(vfs_full_pathname),
                xDlOpen: None,
                xDlError: None,
                xDlSym: None,
                xDlClose: None,
                xRandomness: (*base_unix).xRandomness,
                xSleep: (*base_unix).xSleep,
                xCurrentTime: (*base_unix).xCurrentTime,
                xGetLastError: Some(vfs_get_last_error),
                xCurrentTimeInt64: (*base_unix).xCurrentTimeInt64,
                xSetSystemCall: None,
                xGetSystemCall: None,
                xNextSystemCall: None,
            }));
            if ffi::sqlite3_vfs_register(vfs_ptr, 0) == ffi::SQLITE_OK {
                Ok(())
            } else {
                drop(Box::from_raw(vfs_ptr));
                Err(())
            }
        })
        .is_ok()
}

fn clear_nonblock(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
}

fn dup_fd_cloexec(fd: RawFd) -> Option<OwnedFd> {
    unsafe {
        let raw = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
        (raw >= 0).then(|| OwnedFd::from_raw_fd(raw))
    }
}

fn pread_header_prefix(fd: RawFd, max_len: usize) -> Result<Vec<u8>, ()> {
    if max_len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0_u8; max_len];
    let mut total = 0usize;
    while total < max_len {
        let n = unsafe {
            libc::pread(
                fd,
                buf[total..].as_mut_ptr().cast::<c_void>(),
                max_len - total,
                total as libc::off_t,
            )
        };
        if n > 0 {
            total += n as usize;
        } else if n == 0 {
            break;
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(());
        }
    }
    buf.truncate(total);
    Ok(buf)
}

enum CohortMemberOpen {
    Absent,
    Unsafe,
    Unreadable,
    Present(PinnedRegularFile),
}

fn open_cohort_member_in_dir(
    dir_fd: RawFd,
    leaf_bytes: &[u8],
    suffix: &[u8],
    header_cap: usize,
) -> CohortMemberOpen {
    let Some(c_name) = build_companion_cstring(leaf_bytes, suffix) else {
        return CohortMemberOpen::Unsafe;
    };
    let fd = unsafe {
        let raw_fd = libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
        if raw_fd < 0 {
            return match std::io::Error::last_os_error().raw_os_error() {
                Some(code) if code == libc::ENOENT => CohortMemberOpen::Absent,
                Some(code)
                    if code == libc::ELOOP || code == libc::ENXIO || code == libc::EISDIR =>
                {
                    CohortMemberOpen::Unsafe
                }
                _ => CohortMemberOpen::Unreadable,
            };
        }
        OwnedFd::from_raw_fd(raw_fd)
    };
    let Some(st) = fstat_raw(fd.as_raw_fd()) else {
        return CohortMemberOpen::Unreadable;
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return CohortMemberOpen::Unsafe;
    }
    clear_nonblock(fd.as_raw_fd());
    let Ok(initial_header) = pread_header_prefix(fd.as_raw_fd(), header_cap) else {
        return CohortMemberOpen::Unreadable;
    };
    #[allow(clippy::unnecessary_cast)]
    CohortMemberOpen::Present(PinnedRegularFile {
        fd,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        initial_size: st.st_size as i64,
        initial_mtime_sec: st.st_mtime as i64,
        initial_mtime_nsec: st.st_mtime_nsec as i64,
        initial_ctime_sec: st.st_ctime as i64,
        initial_ctime_nsec: st.st_ctime_nsec as i64,
        initial_header,
    })
}

enum CohortVerify {
    Matches,
    Changed,
    Unsafe,
    Unreadable,
}

fn verify_cohort_entry_at_open(
    dir_fd: RawFd,
    leaf_bytes: &[u8],
    suffix: &[u8],
    expected: Option<(u64, u64)>,
) -> CohortVerify {
    let Some(c_name) = build_companion_cstring(leaf_bytes, suffix) else {
        return CohortVerify::Unsafe;
    };
    match fstatat_nofollow(dir_fd, &c_name) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return CohortVerify::Unsafe;
            }
            #[allow(clippy::unnecessary_cast)]
            let actual = (st.st_dev as u64, st.st_ino as u64);
            if expected == Some(actual) {
                CohortVerify::Matches
            } else {
                CohortVerify::Changed
            }
        }
        Err(Some(code)) if code == libc::ENOENT => {
            if expected.is_none() {
                CohortVerify::Matches
            } else {
                CohortVerify::Changed
            }
        }
        Err(Some(code)) if code == libc::ELOOP || code == libc::ENOTDIR => CohortVerify::Unsafe,
        Err(_) => CohortVerify::Unreadable,
    }
}

#[derive(Clone, Copy)]
enum CompanionOpenErr {
    Unsafe,
    Unreadable,
}

impl CompanionOpenErr {
    fn into_open(self) -> PinnedSqliteOpen {
        match self {
            Self::Unsafe => PinnedSqliteOpen::SkippedUnsafeOrDuplicate,
            Self::Unreadable => PinnedSqliteOpen::Unreadable,
        }
    }
}

fn open_optional_companion(
    dir_fd: RawFd,
    leaf_bytes: &[u8],
    suffix: &[u8],
    header_cap: usize,
) -> Result<Option<PinnedRegularFile>, CompanionOpenErr> {
    match open_cohort_member_in_dir(dir_fd, leaf_bytes, suffix, header_cap) {
        CohortMemberOpen::Absent => Ok(None),
        CohortMemberOpen::Unsafe => Err(CompanionOpenErr::Unsafe),
        CohortMemberOpen::Unreadable => Err(CompanionOpenErr::Unreadable),
        CohortMemberOpen::Present(f) => Ok(Some(f)),
    }
}

fn classify_open_failure(ctx: &PinnedSlotContext, is_transient: bool) -> PinnedSqliteOpen {
    if ctx.saw_unsafe_companion.load(Ordering::SeqCst) {
        PinnedSqliteOpen::SkippedUnsafeOrDuplicate
    } else if ctx.saw_cohort_change.load(Ordering::SeqCst) || is_transient {
        PinnedSqliteOpen::TransientRetry
    } else {
        PinnedSqliteOpen::Unreadable
    }
}

/// Open a SQLite database cohort strictly through an already-verified directory FD (`dir_fd`) using
/// the zero-write `"agy_pinned_ro"` VFS:
/// - Main DB, `-wal`, `-shm`, and `-journal` are opened and pinned together as a verified cohort via
///   `openat(dir_fd, ...)` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and `S_IFREG` checks;
/// - Zero files are ever created, truncated, written, `PROT_WRITE`-mapped, or deleted on disk.
pub(crate) fn open_pinned_readonly_sqlite(
    dir_fd: &OwnedFd,
    leaf_name: &OsStr,
    seen_inodes: &HashSet<(u64, u64)>,
) -> PinnedSqliteOpen {
    if !ensure_vfs_registered() {
        return PinnedSqliteOpen::Unreadable;
    }

    let leaf_bytes = leaf_name.as_bytes();
    if !is_single_normal_filename(leaf_bytes) {
        return PinnedSqliteOpen::SkippedUnsafeOrDuplicate;
    }

    let dir_raw = dir_fd.as_raw_fd();
    let main_file =
        match open_cohort_member_in_dir(dir_raw, leaf_bytes, b"", MAIN_HEADER_PREFIX_BYTES) {
            CohortMemberOpen::Absent => return PinnedSqliteOpen::Absent,
            CohortMemberOpen::Unsafe => return PinnedSqliteOpen::SkippedUnsafeOrDuplicate,
            CohortMemberOpen::Unreadable => return PinnedSqliteOpen::Unreadable,
            CohortMemberOpen::Present(f) => f,
        };

    if seen_inodes.contains(&(main_file.dev, main_file.ino)) {
        return PinnedSqliteOpen::SkippedUnsafeOrDuplicate;
    }

    let wal_file =
        match open_optional_companion(dir_raw, leaf_bytes, b"-wal", WAL_HEADER_PREFIX_BYTES) {
            Ok(f) => f,
            Err(e) => return e.into_open(),
        };
    let shm_file = match open_optional_companion(dir_raw, leaf_bytes, b"-shm", 0) {
        Ok(f) => f,
        Err(e) => return e.into_open(),
    };
    let journal_file = match open_optional_companion(
        dir_raw,
        leaf_bytes,
        b"-journal",
        JOURNAL_HEADER_PREFIX_BYTES,
    ) {
        Ok(f) => f,
        Err(e) => return e.into_open(),
    };

    let Some(owned_dir_fd) = dup_fd_cloexec(dir_raw) else {
        return PinnedSqliteOpen::Unreadable;
    };

    let ctx = Arc::new(PinnedSlotContext {
        dir_fd: owned_dir_fd,
        leaf_bytes: leaf_bytes.to_vec(),
        main_file,
        main_opened_once: AtomicBool::new(false),
        wal_file,
        shm_file,
        journal_file,
        saw_unsafe_companion: AtomicBool::new(false),
        saw_cohort_change: AtomicBool::new(false),
        opened_virtual_empty_wal: AtomicBool::new(false),
        shm_reliable_dms_locked: AtomicBool::new(false),
        active_shm_lock_mask: AtomicU32::new(0),
    });

    // Verify the entire 4-member cohort simultaneously in `dir_fd` so any concurrent companion
    // creation, unlinking, or replacement during open triggers a clean bounded retry.
    for (suffix, member, _) in ctx.cohort_members() {
        let exp = member.map(|f| (f.dev, f.ino));
        match verify_cohort_entry_at_open(dir_raw, leaf_bytes, suffix, exp) {
            CohortVerify::Matches => {}
            CohortVerify::Changed => return PinnedSqliteOpen::TransientRetry,
            CohortVerify::Unsafe => return PinnedSqliteOpen::SkippedUnsafeOrDuplicate,
            CohortVerify::Unreadable => return PinnedSqliteOpen::Unreadable,
        }
    }

    let slot_id = NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut map) = pinned_slots().lock() {
        map.insert(slot_id, Arc::clone(&ctx));
    } else {
        return PinnedSqliteOpen::Unreadable;
    }

    let synthetic_path = format!("/{slot_id}/db");
    // Explicitly omit `SQLITE_OPEN_URI` and use a non-URI synthetic key `/<slot_id>/db`
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match Connection::open_with_flags_and_vfs(&synthetic_path, flags, "agy_pinned_ro") {
        Ok(c) => c,
        Err(err) => {
            if let Ok(mut map) = pinned_slots().lock() {
                map.remove(&slot_id);
            }
            return classify_open_failure(&ctx, is_transient_sqlite_err(&err));
        }
    };

    let guard = PinnedSqliteConnection {
        conn: Some(conn),
        slot_id,
        ctx,
    };

    let init_res: Result<i32, rusqlite::Error> = (|| {
        let c = guard.conn();
        c.busy_timeout(Duration::from_secs(2))?;
        c.pragma_update(None, "query_only", true)?;
        // Force SQLite temporary tables/indices to stay in memory (`MEMORY` = 2) and verify applied.
        c.pragma_update(None, "temp_store", 2_i32)?;
        c.pragma_query_value(None, "temp_store", |row| row.get::<_, i32>(0))
    })();
    if !matches!(init_res, Ok(2)) {
        let transient_err = init_res.as_ref().err().is_some_and(is_transient_sqlite_err);
        return classify_open_failure(&guard.ctx, transient_err);
    }

    PinnedSqliteOpen::Opened(guard)
}

// ==================== VFS Implementation Details ====================

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetRole {
    MainDb,
    Wal,
    Journal,
}

fn parse_synthetic_vfs_path(z_name: *const c_char) -> Option<(u64, TargetRole)> {
    if z_name.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(z_name) }.to_str().ok()?;
    let rest = s.strip_prefix('/')?;
    let (id_str, tail) = rest.split_once('/')?;
    let slot_id = id_str.parse::<u64>().ok()?;
    let role = match tail {
        "db" => TargetRole::MainDb,
        "db-wal" => TargetRole::Wal,
        "db-journal" => TargetRole::Journal,
        _ => return None,
    };
    Some((slot_id, role))
}

fn lookup_slot(slot_id: u64) -> Option<Arc<PinnedSlotContext>> {
    pinned_slots().lock().ok()?.get(&slot_id).cloned()
}

fn build_companion_cstring(leaf_bytes: &[u8], suffix: &[u8]) -> Option<CString> {
    let mut buf = Vec::with_capacity(leaf_bytes.len() + suffix.len());
    buf.extend_from_slice(leaf_bytes);
    buf.extend_from_slice(suffix);
    if !is_single_normal_filename(&buf) {
        return None;
    }
    CString::new(buf).ok()
}

fn verify_dir_entry_matches_cohort(
    ctx: &PinnedSlotContext,
    suffix: &[u8],
    expected: Option<(u64, u64)>,
) -> Result<(), c_int> {
    match verify_cohort_entry_at_open(ctx.dir_fd.as_raw_fd(), &ctx.leaf_bytes, suffix, expected) {
        CohortVerify::Matches => Ok(()),
        CohortVerify::Changed => {
            ctx.saw_cohort_change.store(true, Ordering::SeqCst);
            Err(ffi::SQLITE_PROTOCOL)
        }
        CohortVerify::Unsafe => {
            ctx.saw_unsafe_companion.store(true, Ordering::SeqCst);
            Err(ffi::SQLITE_CANTOPEN)
        }
        CohortVerify::Unreadable => Err(ffi::SQLITE_IOERR_ACCESS),
    }
}

fn verify_all_cohort_entries_in_dir(ctx: &PinnedSlotContext) -> Result<(), c_int> {
    for (suffix, member, _) in ctx.cohort_members() {
        verify_dir_entry_matches_cohort(ctx, suffix, member.map(|f| (f.dev, f.ino)))?;
    }
    Ok(())
}

fn verify_pinned_file_unchanged(
    ctx: &PinnedSlotContext,
    suffix: &[u8],
    pinned: &PinnedRegularFile,
    header_cap: usize,
) -> bool {
    let Some(c_name) = build_companion_cstring(&ctx.leaf_bytes, suffix) else {
        ctx.saw_unsafe_companion.store(true, Ordering::SeqCst);
        return false;
    };
    let cur_st = match fstatat_nofollow(ctx.dir_fd.as_raw_fd(), &c_name) {
        Ok(st) => st,
        Err(Some(c)) if c == libc::ELOOP || c == libc::ENOTDIR => {
            ctx.saw_unsafe_companion.store(true, Ordering::SeqCst);
            return false;
        }
        Err(_) => return false,
    };
    if (cur_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        ctx.saw_unsafe_companion.store(true, Ordering::SeqCst);
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let stat_same = (cur_st.st_dev as u64) == pinned.dev
        && (cur_st.st_ino as u64) == pinned.ino
        && (cur_st.st_size as i64) == pinned.initial_size
        && (cur_st.st_mtime as i64) == pinned.initial_mtime_sec
        && (cur_st.st_mtime_nsec as i64) == pinned.initial_mtime_nsec
        && (cur_st.st_ctime as i64) == pinned.initial_ctime_sec
        && (cur_st.st_ctime_nsec as i64) == pinned.initial_ctime_nsec;
    if !stat_same {
        return false;
    }
    header_cap == 0
        || pread_header_prefix(pinned.fd.as_raw_fd(), header_cap).as_deref()
            == Ok(pinned.initial_header.as_slice())
}

#[derive(Clone, Copy)]
struct ShmRegionMapping {
    map_base: *mut c_void,
    map_len: usize,
    region_ptr: *mut c_void,
}

impl Default for ShmRegionMapping {
    fn default() -> Self {
        Self {
            map_base: ptr::null_mut(),
            map_len: 0,
            region_ptr: ptr::null_mut(),
        }
    }
}

#[repr(C)]
struct PinnedVfsFile {
    base: ffi::sqlite3_file,
    state: *mut VfsFileState,
}

enum VfsFileState {
    MainDb {
        ctx: Arc<PinnedSlotContext>,
        fd: OwnedFd,
        shared_locked: bool,
        shm_fd: Option<OwnedFd>,
        dms_shared_locked: bool,
        shm_lock_mask: u32,
        shm_regions: Vec<ShmRegionMapping>,
    },
    ReadOnlyCompanion {
        fd: OwnedFd,
    },
    EmptyVirtualWal,
    MemoryTemp {
        buf: Vec<u8>,
    },
}

impl Drop for VfsFileState {
    fn drop(&mut self) {
        unsafe {
            cleanup_main_shm_and_locks(self);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfdLockResult {
    Ok,
    Busy,
    Err,
}

fn make_flock(lock_type: c_int, start: i64, len: i64) -> libc::flock {
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = lock_type as _;
    fl.l_whence = libc::SEEK_SET as _;
    fl.l_start = start as _;
    fl.l_len = len as _;
    fl.l_pid = 0;
    fl
}

/// Strictly acquire/release a Linux OFD advisory lock (`F_OFD_SETLK`, kernel >= 3.15).
/// Never falls back to process-scoped POSIX `F_SETLK`; unsupported kernels fail closed so the
/// database degrades cleanly to `unreadable_databases`.
fn ofd_set_lock(fd: RawFd, lock_type: c_int, start: i64, len: i64) -> OfdLockResult {
    let fl = make_flock(lock_type, start, len);
    loop {
        if unsafe { libc::fcntl(fd, LINUX_F_OFD_SETLK, &fl) } == 0 {
            return OfdLockResult::Ok;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return match err.raw_os_error() {
            Some(c) if c == libc::EACCES || c == libc::EAGAIN => OfdLockResult::Busy,
            _ => OfdLockResult::Err,
        };
    }
}

/// Probe conflicting locks held by other open file descriptions via `F_OFD_GETLK`.
fn ofd_get_lock(fd: RawFd, lock_type: c_int, start: i64, len: i64) -> Option<c_int> {
    loop {
        let mut fl = make_flock(lock_type, start, len);
        if unsafe { libc::fcntl(fd, LINUX_F_OFD_GETLK, &mut fl) } == 0 {
            return Some(c_int::from(fl.l_type));
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return None;
        }
    }
}

/// Read into an FFI output buffer (`&mut [MaybeUninit<u8>]`) WITHOUT assuming caller-initialized
/// memory, zero-filling the unread tail on short reads or I/O errors per SQLite `xRead` contract.
fn pread_exact_or_zero_tail_uninit(fd: RawFd, out: &mut [MaybeUninit<u8>], offset: i64) -> c_int {
    if offset < 0 {
        out.fill(MaybeUninit::new(0));
        return ffi::SQLITE_IOERR_READ;
    }
    let mut total = 0usize;
    while total < out.len() {
        let Some(cur_off) = offset.checked_add(total as i64) else {
            out[total..].fill(MaybeUninit::new(0));
            return ffi::SQLITE_IOERR_READ;
        };
        let n = unsafe {
            libc::pread(
                fd,
                out[total..].as_mut_ptr().cast::<c_void>(),
                out.len() - total,
                cur_off as libc::off_t,
            )
        };
        if n > 0 {
            total += n as usize;
        } else if n == 0 {
            out[total..].fill(MaybeUninit::new(0));
            return ffi::SQLITE_IOERR_SHORT_READ;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            out[total..].fill(MaybeUninit::new(0));
            return ffi::SQLITE_IOERR_READ;
        }
    }
    ffi::SQLITE_OK
}

static MAIN_IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(io_close),
    xRead: Some(io_read),
    xWrite: Some(io_write_readonly),
    xTruncate: Some(io_truncate_readonly),
    xSync: Some(io_sync_noop),
    xFileSize: Some(io_file_size),
    xLock: Some(io_lock),
    xUnlock: Some(io_unlock),
    xCheckReservedLock: Some(io_check_reserved_lock),
    xFileControl: Some(io_file_control),
    xSectorSize: Some(io_sector_size),
    xDeviceCharacteristics: Some(io_device_characteristics),
    xShmMap: Some(io_shm_map),
    xShmLock: Some(io_shm_lock),
    xShmBarrier: Some(io_shm_barrier),
    xShmUnmap: Some(io_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};

static COMPANION_IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(io_close),
    xRead: Some(io_read),
    xWrite: Some(io_write_readonly),
    xTruncate: Some(io_truncate_readonly),
    xSync: Some(io_sync_noop),
    xFileSize: Some(io_file_size),
    xLock: Some(io_lock_noop),
    xUnlock: Some(io_unlock_noop),
    xCheckReservedLock: Some(io_check_reserved_noop),
    xFileControl: Some(io_file_control),
    xSectorSize: Some(io_sector_size),
    xDeviceCharacteristics: Some(io_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

static TEMP_IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(io_close),
    xRead: Some(io_read),
    xWrite: Some(io_write_temp),
    xTruncate: Some(io_truncate_temp),
    xSync: Some(io_sync_noop),
    xFileSize: Some(io_file_size),
    xLock: Some(io_lock_noop),
    xUnlock: Some(io_unlock_noop),
    xCheckReservedLock: Some(io_check_reserved_noop),
    xFileControl: Some(io_file_control),
    xSectorSize: Some(io_sector_size),
    xDeviceCharacteristics: Some(io_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

unsafe fn install_vfs_file(
    pf: *mut PinnedVfsFile,
    state: VfsFileState,
    methods: &'static ffi::sqlite3_io_methods,
    p_out_flags: *mut c_int,
    out_flags: c_int,
) -> c_int {
    (*pf).state = Box::into_raw(Box::new(state));
    (*pf).base.pMethods = methods;
    if !p_out_flags.is_null() {
        *p_out_flags = out_flags;
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn vfs_open(
    _vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    p_file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() {
            return ffi::SQLITE_CANTOPEN;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        (*pf).base.pMethods = ptr::null();
        (*pf).state = ptr::null_mut();

        let is_temp = z_name.is_null()
            || (flags
                & (ffi::SQLITE_OPEN_TEMP_DB
                    | ffi::SQLITE_OPEN_TEMP_JOURNAL
                    | ffi::SQLITE_OPEN_TRANSIENT_DB
                    | ffi::SQLITE_OPEN_SUBJOURNAL
                    | ffi::SQLITE_OPEN_SUPER_JOURNAL))
                != 0;
        if is_temp {
            return install_vfs_file(
                pf,
                VfsFileState::MemoryTemp { buf: Vec::new() },
                &TEMP_IO_METHODS,
                p_out_flags,
                flags,
            );
        }

        let Some((slot_id, role)) = parse_synthetic_vfs_path(z_name) else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some(ctx) = lookup_slot(slot_id) else {
            return ffi::SQLITE_CANTOPEN;
        };

        match role {
            TargetRole::MainDb => {
                if (flags & ffi::SQLITE_OPEN_MAIN_DB) == 0
                    || ctx.main_opened_once.swap(true, Ordering::SeqCst)
                    || verify_dir_entry_matches_cohort(
                        &ctx,
                        b"",
                        Some((ctx.main_file.dev, ctx.main_file.ino)),
                    )
                    .is_err()
                {
                    return ffi::SQLITE_CANTOPEN;
                }
                let Some(fd) = dup_fd_cloexec(ctx.main_file.fd.as_raw_fd()) else {
                    return ffi::SQLITE_CANTOPEN;
                };
                install_vfs_file(
                    pf,
                    VfsFileState::MainDb {
                        ctx,
                        fd,
                        shared_locked: false,
                        shm_fd: None,
                        dms_shared_locked: false,
                        shm_lock_mask: 0,
                        shm_regions: Vec::new(),
                    },
                    &MAIN_IO_METHODS,
                    p_out_flags,
                    ffi::SQLITE_OPEN_READONLY,
                )
            }
            TargetRole::Wal => {
                if (flags & ffi::SQLITE_OPEN_WAL) == 0
                    || verify_dir_entry_matches_cohort(
                        &ctx,
                        b"-wal",
                        ctx.wal_file.as_ref().map(|f| (f.dev, f.ino)),
                    )
                    .is_err()
                {
                    return ffi::SQLITE_CANTOPEN;
                }
                let state = match ctx.wal_file.as_ref() {
                    Some(wf) => {
                        let Some(fd) = dup_fd_cloexec(wf.fd.as_raw_fd()) else {
                            return ffi::SQLITE_CANTOPEN;
                        };
                        ctx.opened_virtual_empty_wal.store(false, Ordering::SeqCst);
                        VfsFileState::ReadOnlyCompanion { fd }
                    }
                    None => {
                        // Closed WAL database (`page1[19] == 2` without `-wal` on disk):
                        // serve a 0-byte read-only virtual WAL so SQLite reads `MAIN_DB` cleanly
                        // without creating companion files in the source directory.
                        ctx.opened_virtual_empty_wal.store(true, Ordering::SeqCst);
                        VfsFileState::EmptyVirtualWal
                    }
                };
                install_vfs_file(
                    pf,
                    state,
                    &COMPANION_IO_METHODS,
                    p_out_flags,
                    ffi::SQLITE_OPEN_READONLY,
                )
            }
            TargetRole::Journal => {
                if (flags & ffi::SQLITE_OPEN_MAIN_JOURNAL) == 0
                    || verify_dir_entry_matches_cohort(
                        &ctx,
                        b"-journal",
                        ctx.journal_file.as_ref().map(|f| (f.dev, f.ino)),
                    )
                    .is_err()
                {
                    return ffi::SQLITE_CANTOPEN;
                }
                let Some(fd) = ctx
                    .journal_file
                    .as_ref()
                    .and_then(|jf| dup_fd_cloexec(jf.fd.as_raw_fd()))
                else {
                    return ffi::SQLITE_CANTOPEN;
                };
                install_vfs_file(
                    pf,
                    VfsFileState::ReadOnlyCompanion { fd },
                    &COMPANION_IO_METHODS,
                    p_out_flags,
                    ffi::SQLITE_OPEN_READONLY,
                )
            }
        }
    }))
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_delete(
    _vfs: *mut ffi::sqlite3_vfs,
    _z_name: *const c_char,
    _sync_dir: c_int,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn vfs_access(
    _vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_res_out.is_null() {
            return ffi::SQLITE_IOERR_ACCESS;
        }
        *p_res_out = 0;

        if flags == ffi::SQLITE_ACCESS_READWRITE {
            return ffi::SQLITE_OK;
        }

        let Some((slot_id, role)) = parse_synthetic_vfs_path(z_name) else {
            return ffi::SQLITE_IOERR_ACCESS;
        };
        let Some(ctx) = lookup_slot(slot_id) else {
            return ffi::SQLITE_IOERR_ACCESS;
        };

        let (suffix, member): (&[u8], Option<&PinnedRegularFile>) = match role {
            TargetRole::MainDb => (b"", Some(&ctx.main_file)),
            TargetRole::Wal => (b"-wal", ctx.wal_file.as_ref()),
            TargetRole::Journal => (b"-journal", ctx.journal_file.as_ref()),
        };

        if verify_dir_entry_matches_cohort(&ctx, suffix, member.map(|f| (f.dev, f.ino))).is_err() {
            return ffi::SQLITE_IOERR_ACCESS;
        }

        match member {
            Some(pf) => {
                let Some(st) = fstat_raw(pf.fd.as_raw_fd()) else {
                    return ffi::SQLITE_IOERR_ACCESS;
                };
                *p_res_out = c_int::from(st.st_size > 0);
                ffi::SQLITE_OK
            }
            None => {
                *p_res_out = 0;
                ffi::SQLITE_OK
            }
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_ACCESS)
}

unsafe extern "C" fn vfs_full_pathname(
    _vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if z_name.is_null() || z_out.is_null() || n_out <= 1 {
            return ffi::SQLITE_CANTOPEN;
        }
        let Some((slot_id, TargetRole::MainDb)) = parse_synthetic_vfs_path(z_name) else {
            return ffi::SQLITE_CANTOPEN;
        };
        if lookup_slot(slot_id).is_none() {
            return ffi::SQLITE_CANTOPEN;
        }
        let canonical = format!("/{slot_id}/db");
        let bytes = canonical.as_bytes();
        if bytes.len() + 1 > (n_out as usize) {
            return ffi::SQLITE_CANTOPEN;
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), z_out.cast::<u8>(), bytes.len());
        *z_out.add(bytes.len()) = 0;
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_get_last_error(
    _vfs: *mut ffi::sqlite3_vfs,
    _n_byte: c_int,
    _z_err_msg: *mut c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }))
    .unwrap_or(0)
}

unsafe fn unmap_all_shm_regions(shm_regions: &mut Vec<ShmRegionMapping>) {
    for entry in shm_regions.drain(..) {
        if !entry.map_base.is_null() && entry.map_len > 0 {
            let _ = libc::munmap(entry.map_base, entry.map_len);
        }
    }
}

unsafe fn release_shm_mappings_and_locks(
    ctx: &PinnedSlotContext,
    shm_fd: &mut Option<OwnedFd>,
    dms_shared_locked: &mut bool,
    shm_lock_mask: &mut u32,
    shm_regions: &mut Vec<ShmRegionMapping>,
) {
    unmap_all_shm_regions(shm_regions);
    // `shm_fd` shares the same kernel Open File Description as `ctx.shm_file.fd`: closing `shm_fd`
    // alone does not release OFD locks while `ctx.shm_file` remains open, so explicitly unlock
    // all SHM slots plus `UNIX_SHM_DMS` (`SQLITE_SHM_NLOCK + 1` bytes).
    if let Some(ref dup_shm) = *shm_fd {
        let _ = ofd_set_lock(
            dup_shm.as_raw_fd(),
            libc::F_UNLCK,
            UNIX_SHM_BASE,
            i64::from(ffi::SQLITE_SHM_NLOCK) + 1,
        );
    }
    *shm_fd = None;
    *dms_shared_locked = false;
    *shm_lock_mask = 0;
    ctx.shm_reliable_dms_locked.store(false, Ordering::SeqCst);
    ctx.active_shm_lock_mask.store(0, Ordering::SeqCst);
}

unsafe fn cleanup_main_shm_and_locks(state: &mut VfsFileState) {
    if let VfsFileState::MainDb {
        ctx,
        fd,
        shared_locked,
        shm_fd,
        dms_shared_locked,
        shm_lock_mask,
        shm_regions,
    } = state
    {
        release_shm_mappings_and_locks(ctx, shm_fd, dms_shared_locked, shm_lock_mask, shm_regions);
        if *shared_locked {
            let _ = ofd_set_lock(fd.as_raw_fd(), libc::F_UNLCK, PENDING_BYTE, 2 + SHARED_SIZE);
            *shared_locked = false;
        }
    }
}

unsafe extern "C" fn io_close(p_file: *mut ffi::sqlite3_file) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() {
            return ffi::SQLITE_OK;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if !(*pf).state.is_null() {
            let mut boxed = Box::from_raw((*pf).state);
            cleanup_main_shm_and_locks(&mut boxed);
            drop(boxed);
            (*pf).state = ptr::null_mut();
        }
        (*pf).base.pMethods = ptr::null();
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_CLOSE)
}

unsafe extern "C" fn io_read(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *mut c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || z_buf.is_null() || i_amt < 0 {
            return ffi::SQLITE_IOERR_READ;
        }
        let amt = i_amt as usize;
        if amt == 0 {
            return ffi::SQLITE_OK;
        }
        // Sound FFI boundary: SQLite passes uninitialized stack/heap buffers (`sqlite3.c:69826`, `69842`).
        // `MaybeUninit<u8>` imposes ZERO initialization precondition on `z_buf`.
        let out = std::slice::from_raw_parts_mut(z_buf.cast::<MaybeUninit<u8>>(), amt);
        if i_ofst < 0 {
            out.fill(MaybeUninit::new(0));
            return ffi::SQLITE_IOERR_READ;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            out.fill(MaybeUninit::new(0));
            return ffi::SQLITE_IOERR_READ;
        }
        match &*(*pf).state {
            VfsFileState::MainDb { fd, .. } | VfsFileState::ReadOnlyCompanion { fd } => {
                pread_exact_or_zero_tail_uninit(fd.as_raw_fd(), out, i_ofst)
            }
            VfsFileState::EmptyVirtualWal => {
                out.fill(MaybeUninit::new(0));
                ffi::SQLITE_IOERR_SHORT_READ
            }
            VfsFileState::MemoryTemp { buf } => {
                let start = usize::try_from(i_ofst).unwrap_or(usize::MAX);
                if start >= buf.len() {
                    out.fill(MaybeUninit::new(0));
                    return ffi::SQLITE_IOERR_SHORT_READ;
                }
                let avail = (buf.len() - start).min(amt);
                ptr::copy_nonoverlapping(
                    buf[start..start + avail].as_ptr(),
                    out.as_mut_ptr().cast::<u8>(),
                    avail,
                );
                if avail < amt {
                    out[avail..].fill(MaybeUninit::new(0));
                    return ffi::SQLITE_IOERR_SHORT_READ;
                }
                ffi::SQLITE_OK
            }
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_READ)
}

unsafe extern "C" fn io_write_readonly(
    _p_file: *mut ffi::sqlite3_file,
    _z_buf: *const c_void,
    _i_amt: c_int,
    _i_ofst: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn io_truncate_readonly(
    _p_file: *mut ffi::sqlite3_file,
    _size: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn io_write_temp(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *const c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || z_buf.is_null() || i_amt < 0 || i_ofst < 0 {
            return ffi::SQLITE_IOERR_WRITE;
        }
        let amt = i_amt as usize;
        let Ok(start) = usize::try_from(i_ofst) else {
            return ffi::SQLITE_FULL;
        };
        let Some(end) = start.checked_add(amt) else {
            return ffi::SQLITE_FULL;
        };
        if end > MAX_MEMORY_TEMP_BYTES {
            return ffi::SQLITE_FULL;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_WRITE;
        }
        let VfsFileState::MemoryTemp { buf } = &mut *(*pf).state else {
            return ffi::SQLITE_READONLY;
        };
        if end > buf.len() {
            if buf.try_reserve(end - buf.len()).is_err() {
                return ffi::SQLITE_NOMEM;
            }
            buf.resize(end, 0);
        }
        let src = std::slice::from_raw_parts(z_buf.cast::<u8>(), amt);
        buf[start..end].copy_from_slice(src);
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_WRITE)
}

unsafe extern "C" fn io_truncate_temp(
    p_file: *mut ffi::sqlite3_file,
    size: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || size < 0 {
            return ffi::SQLITE_IOERR_TRUNCATE;
        }
        let Ok(sz) = usize::try_from(size) else {
            return ffi::SQLITE_FULL;
        };
        if sz > MAX_MEMORY_TEMP_BYTES {
            return ffi::SQLITE_FULL;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_TRUNCATE;
        }
        let VfsFileState::MemoryTemp { buf } = &mut *(*pf).state else {
            return ffi::SQLITE_READONLY;
        };
        buf.truncate(sz);
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_TRUNCATE)
}

unsafe extern "C" fn io_sync_noop(_p_file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_file_size(
    p_file: *mut ffi::sqlite3_file,
    p_size: *mut ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || p_size.is_null() {
            return ffi::SQLITE_IOERR_FSTAT;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_FSTAT;
        }
        match &*(*pf).state {
            VfsFileState::MainDb { fd, .. } | VfsFileState::ReadOnlyCompanion { fd } => {
                let Some(st) = fstat_raw(fd.as_raw_fd()) else {
                    return ffi::SQLITE_IOERR_FSTAT;
                };
                *p_size = st.st_size as ffi::sqlite3_int64;
                ffi::SQLITE_OK
            }
            VfsFileState::EmptyVirtualWal => {
                *p_size = 0;
                ffi::SQLITE_OK
            }
            VfsFileState::MemoryTemp { buf } => {
                *p_size = buf.len() as ffi::sqlite3_int64;
                ffi::SQLITE_OK
            }
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_FSTAT)
}

unsafe extern "C" fn io_lock(p_file: *mut ffi::sqlite3_file, e_lock: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if e_lock <= ffi::SQLITE_LOCK_NONE {
            return ffi::SQLITE_OK;
        }
        if e_lock > ffi::SQLITE_LOCK_SHARED {
            return ffi::SQLITE_READONLY;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_LOCK;
        }
        let VfsFileState::MainDb {
            fd, shared_locked, ..
        } = &mut *(*pf).state
        else {
            return ffi::SQLITE_OK;
        };
        if *shared_locked {
            return ffi::SQLITE_OK;
        }

        match ofd_set_lock(fd.as_raw_fd(), libc::F_RDLCK, PENDING_BYTE, 1) {
            OfdLockResult::Ok => {}
            OfdLockResult::Busy => return ffi::SQLITE_BUSY,
            OfdLockResult::Err => return ffi::SQLITE_IOERR_LOCK,
        }
        let shared_res = ofd_set_lock(fd.as_raw_fd(), libc::F_RDLCK, SHARED_FIRST, SHARED_SIZE);
        let _ = ofd_set_lock(fd.as_raw_fd(), libc::F_UNLCK, PENDING_BYTE, 1);

        match shared_res {
            OfdLockResult::Ok => {
                *shared_locked = true;
                ffi::SQLITE_OK
            }
            OfdLockResult::Busy => ffi::SQLITE_BUSY,
            OfdLockResult::Err => ffi::SQLITE_IOERR_LOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_LOCK)
}

unsafe extern "C" fn io_unlock(p_file: *mut ffi::sqlite3_file, e_lock: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if e_lock >= ffi::SQLITE_LOCK_SHARED {
            return ffi::SQLITE_OK;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_OK;
        }
        if let VfsFileState::MainDb {
            fd, shared_locked, ..
        } = &mut *(*pf).state
        {
            if *shared_locked {
                if ofd_set_lock(fd.as_raw_fd(), libc::F_UNLCK, SHARED_FIRST, SHARED_SIZE)
                    == OfdLockResult::Err
                {
                    return ffi::SQLITE_IOERR_UNLOCK;
                }
                *shared_locked = false;
            }
        }
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_UNLOCK)
}

unsafe extern "C" fn io_check_reserved_lock(
    p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || p_res_out.is_null() {
            return ffi::SQLITE_IOERR_CHECKRESERVEDLOCK;
        }
        *p_res_out = 0;
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_CHECKRESERVEDLOCK;
        }
        if let VfsFileState::MainDb { fd, .. } = &*(*pf).state {
            let Some(l_type) = ofd_get_lock(fd.as_raw_fd(), libc::F_WRLCK, RESERVED_BYTE, 1) else {
                return ffi::SQLITE_IOERR_CHECKRESERVEDLOCK;
            };
            *p_res_out = c_int::from(l_type != libc::F_UNLCK);
        }
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_CHECKRESERVEDLOCK)
}

unsafe extern "C" fn io_lock_noop(_p_file: *mut ffi::sqlite3_file, _e_lock: c_int) -> c_int {
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_unlock_noop(_p_file: *mut ffi::sqlite3_file, _e_lock: c_int) -> c_int {
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_check_reserved_noop(
    _p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    if !p_res_out.is_null() {
        *p_res_out = 0;
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_file_control(
    _p_file: *mut ffi::sqlite3_file,
    op: c_int,
    p_arg: *mut c_void,
) -> c_int {
    if op == ffi::SQLITE_FCNTL_HAS_MOVED && !p_arg.is_null() {
        *p_arg.cast::<c_int>() = 0;
        return ffi::SQLITE_OK;
    }
    ffi::SQLITE_NOTFOUND
}

unsafe extern "C" fn io_sector_size(_p_file: *mut ffi::sqlite3_file) -> c_int {
    4096
}

unsafe extern "C" fn io_device_characteristics(_p_file: *mut ffi::sqlite3_file) -> c_int {
    0
}

unsafe extern "C" fn io_shm_map(
    p_file: *mut ffi::sqlite3_file,
    i_pg: c_int,
    pgsz: c_int,
    _b_extend: c_int,
    pp: *mut *mut c_void,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if pp.is_null() {
            return ffi::SQLITE_IOERR_SHMMAP;
        }
        *pp = ptr::null_mut();
        if p_file.is_null() || i_pg < 0 || pgsz <= 0 {
            return ffi::SQLITE_IOERR_SHMMAP;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_SHMMAP;
        }
        let VfsFileState::MainDb {
            ctx,
            shm_fd,
            dms_shared_locked,
            shm_regions,
            ..
        } = &mut *(*pf).state
        else {
            return ffi::SQLITE_IOERR_SHMMAP;
        };

        // Strictly verify `-shm` in `ctx.dir_fd` still matches the initial pinned cohort:
        // - Absent `-shm` (normal closed WAL or WAL without SHM) -> `SQLITE_READONLY_CANTINIT`
        //   (SQLite uses its private in-memory WAL-index; zero source-dir writes).
        // - Cohort changed -> `SQLITE_PROTOCOL` so the caller reopens with bounded backoff.
        let expected_shm = ctx.shm_file.as_ref().map(|f| (f.dev, f.ino));
        if let Err(rc) = verify_dir_entry_matches_cohort(ctx, b"-shm", expected_shm) {
            return rc;
        }

        let Some(ref pinned_shm) = ctx.shm_file else {
            return ffi::SQLITE_READONLY_CANTINIT;
        };

        // Transient mid-close or orphaned `-shm` without `-wal`: fail closed with `SQLITE_PROTOCOL`
        // so `scan_with_bounded_retry` reopens after brief backoff and counts persistent states in
        // `unreadable_databases`.
        if ctx.opened_virtual_empty_wal.load(Ordering::SeqCst) {
            ctx.saw_cohort_change.store(true, Ordering::SeqCst);
            return ffi::SQLITE_PROTOCOL;
        }

        if shm_fd.is_none() {
            let Some(dup) = dup_fd_cloexec(pinned_shm.fd.as_raw_fd()) else {
                return ffi::SQLITE_IOERR_SHMMAP;
            };
            *shm_fd = Some(dup);
        }
        let fd_raw = shm_fd.as_ref().unwrap().as_raw_fd();

        let Some(logical_offset) = u64::try_from(i_pg)
            .ok()
            .and_then(|pg| u64::try_from(pgsz).ok().and_then(|sz| pg.checked_mul(sz)))
        else {
            return ffi::SQLITE_IOERR_SHMSIZE;
        };
        let Some(req_end) = logical_offset.checked_add(pgsz as u64) else {
            return ffi::SQLITE_IOERR_SHMSIZE;
        };

        if !*dms_shared_locked {
            let Some(dms_state) = ofd_get_lock(fd_raw, libc::F_WRLCK, UNIX_SHM_DMS, 1) else {
                return ffi::SQLITE_IOERR_SHMLOCK;
            };
            if dms_state == libc::F_WRLCK {
                return ffi::SQLITE_BUSY;
            }
            if dms_state == libc::F_UNLCK {
                // Unlocked `-shm` (e.g. post-crash orphaned companion without an active writer):
                // leave DMS unlocked and `shm_reliable_dms_locked = false` so SQLite uses its
                // private in-memory WAL-index and `verify_snapshot_consistent` checks every file.
                return ffi::SQLITE_READONLY_CANTINIT;
            }
            match ofd_set_lock(fd_raw, libc::F_RDLCK, UNIX_SHM_DMS, 1) {
                OfdLockResult::Ok => {
                    if let Err(rc) = verify_all_cohort_entries_in_dir(ctx) {
                        let _ = ofd_set_lock(fd_raw, libc::F_UNLCK, UNIX_SHM_DMS, 1);
                        return rc;
                    }
                    // Guard the narrow window where the last writer released DMS between
                    // `ofd_get_lock` and `ofd_set_lock`.
                    match ofd_get_lock(fd_raw, libc::F_WRLCK, UNIX_SHM_DMS, 1) {
                        Some(state) if state != libc::F_UNLCK => {}
                        Some(_) => {
                            let _ = ofd_set_lock(fd_raw, libc::F_UNLCK, UNIX_SHM_DMS, 1);
                            ctx.saw_cohort_change.store(true, Ordering::SeqCst);
                            return ffi::SQLITE_PROTOCOL;
                        }
                        None => {
                            let _ = ofd_set_lock(fd_raw, libc::F_UNLCK, UNIX_SHM_DMS, 1);
                            return ffi::SQLITE_IOERR_SHMLOCK;
                        }
                    }
                    *dms_shared_locked = true;
                    ctx.shm_reliable_dms_locked.store(true, Ordering::SeqCst);
                }
                OfdLockResult::Busy => return ffi::SQLITE_BUSY,
                OfdLockResult::Err => return ffi::SQLITE_IOERR_SHMLOCK,
            }
        }

        let idx = i_pg as usize;
        if let Some(existing) = shm_regions.get(idx) {
            if !existing.region_ptr.is_null() {
                *pp = existing.region_ptr;
                return ffi::SQLITE_READONLY;
            }
        }

        let no_mapped_regions = shm_regions.iter().all(|r| r.region_ptr.is_null());
        let release_unmapped_dms = |dms_locked: &mut bool| {
            if no_mapped_regions && *dms_locked {
                let _ = ofd_set_lock(fd_raw, libc::F_UNLCK, UNIX_SHM_DMS, 1);
                *dms_locked = false;
                ctx.shm_reliable_dms_locked.store(false, Ordering::SeqCst);
            }
        };

        let Some(st) = fstat_raw(fd_raw) else {
            release_unmapped_dms(dms_shared_locked);
            return ffi::SQLITE_IOERR_SHMSIZE;
        };
        #[allow(clippy::unnecessary_cast)]
        let cur_shm_size = (st.st_size as i64).max(0) as u64;
        if cur_shm_size < req_end {
            release_unmapped_dms(dms_shared_locked);
            ctx.saw_cohort_change.store(true, Ordering::SeqCst);
            return ffi::SQLITE_PROTOCOL;
        }

        if shm_regions.len() <= idx {
            let extra = idx + 1 - shm_regions.len();
            if shm_regions.try_reserve(extra).is_err() {
                release_unmapped_dms(dms_shared_locked);
                return ffi::SQLITE_NOMEM;
            }
            shm_regions.resize(idx + 1, ShmRegionMapping::default());
        }

        // Align `mmap` file offset downward to the actual OS base page size (e.g. 64 KiB on arm64
        // 64k kernels), track `(map_base, map_len)` for `munmap`, and return the intra-mapping pointer.
        let Some((mmap_off, map_len, in_map_delta)) =
            align_shm_mmap_region(logical_offset, pgsz as usize, effective_os_page_size())
        else {
            release_unmapped_dms(dms_shared_locked);
            return ffi::SQLITE_IOERR_SHMMAP;
        };

        let mapped = libc::mmap(
            ptr::null_mut(),
            map_len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd_raw,
            mmap_off,
        );
        if mapped == libc::MAP_FAILED {
            release_unmapped_dms(dms_shared_locked);
            return ffi::SQLITE_IOERR_SHMMAP;
        }

        let region_ptr = mapped.cast::<u8>().add(in_map_delta).cast::<c_void>();
        shm_regions[idx] = ShmRegionMapping {
            map_base: mapped,
            map_len,
            region_ptr,
        };
        *pp = region_ptr;
        ffi::SQLITE_READONLY
    }))
    .unwrap_or(ffi::SQLITE_IOERR_SHMMAP)
}

unsafe extern "C" fn io_shm_lock(
    p_file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() || offset < 0 || n <= 0 || offset + n > ffi::SQLITE_SHM_NLOCK {
            return ffi::SQLITE_IOERR_SHMLOCK;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_IOERR_SHMLOCK;
        }
        let VfsFileState::MainDb {
            ctx,
            shm_fd,
            shm_lock_mask,
            ..
        } = &mut *(*pf).state
        else {
            return ffi::SQLITE_IOERR_SHMLOCK;
        };

        let is_unlock = (flags & ffi::SQLITE_SHM_UNLOCK) != 0;
        let is_exclusive = (flags & ffi::SQLITE_SHM_EXCLUSIVE) != 0;

        if is_exclusive && !is_unlock {
            return ffi::SQLITE_BUSY;
        }

        let expected_shm = ctx.shm_file.as_ref().map(|f| (f.dev, f.ino));
        let bits = (((1_u32) << (n as u32)) - 1) << (offset as u32);

        if is_unlock {
            let had_bits = (*shm_lock_mask & bits) != 0;
            *shm_lock_mask &= !bits;
            ctx.active_shm_lock_mask
                .store(*shm_lock_mask, Ordering::SeqCst);
            if !had_bits {
                return ffi::SQLITE_OK;
            }
            let Some(ref dup_shm) = *shm_fd else {
                return ffi::SQLITE_OK;
            };
            return match ofd_set_lock(
                dup_shm.as_raw_fd(),
                libc::F_UNLCK,
                UNIX_SHM_BASE + i64::from(offset),
                i64::from(n),
            ) {
                OfdLockResult::Ok => ffi::SQLITE_OK,
                OfdLockResult::Busy => ffi::SQLITE_BUSY,
                OfdLockResult::Err => ffi::SQLITE_IOERR_SHMLOCK,
            };
        }

        if let Err(rc) = verify_dir_entry_matches_cohort(ctx, b"-shm", expected_shm) {
            return rc;
        }

        let Some(ref pinned_shm) = ctx.shm_file else {
            return ffi::SQLITE_OK;
        };

        if shm_fd.is_none() {
            let Some(dup) = dup_fd_cloexec(pinned_shm.fd.as_raw_fd()) else {
                return ffi::SQLITE_IOERR_SHMLOCK;
            };
            *shm_fd = Some(dup);
        }
        let fd_raw = shm_fd.as_ref().unwrap().as_raw_fd();

        match ofd_set_lock(
            fd_raw,
            libc::F_RDLCK,
            UNIX_SHM_BASE + i64::from(offset),
            i64::from(n),
        ) {
            OfdLockResult::Ok => {
                if let Err(rc) = verify_dir_entry_matches_cohort(ctx, b"-shm", expected_shm) {
                    let _ = ofd_set_lock(
                        fd_raw,
                        libc::F_UNLCK,
                        UNIX_SHM_BASE + i64::from(offset),
                        i64::from(n),
                    );
                    return rc;
                }
                *shm_lock_mask |= bits;
                ctx.active_shm_lock_mask
                    .store(*shm_lock_mask, Ordering::SeqCst);
                ffi::SQLITE_OK
            }
            OfdLockResult::Busy => ffi::SQLITE_BUSY,
            OfdLockResult::Err => ffi::SQLITE_IOERR_SHMLOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_SHMLOCK)
}

unsafe extern "C" fn io_shm_barrier(_p_file: *mut ffi::sqlite3_file) {
    std::sync::atomic::fence(Ordering::SeqCst);
}

unsafe extern "C" fn io_shm_unmap(p_file: *mut ffi::sqlite3_file, _delete_flag: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if p_file.is_null() {
            return ffi::SQLITE_OK;
        }
        let pf = p_file.cast::<PinnedVfsFile>();
        if (*pf).state.is_null() {
            return ffi::SQLITE_OK;
        }
        if let VfsFileState::MainDb {
            ctx,
            shm_fd,
            dms_shared_locked,
            shm_lock_mask,
            shm_regions,
            ..
        } = &mut *(*pf).state
        {
            release_shm_mappings_and_locks(
                ctx,
                shm_fd,
                dms_shared_locked,
                shm_lock_mask,
                shm_regions,
            );
        }
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::fs_atomic::open_existing_dir_nofollow;
    use std::fs;
    use std::path::Path;

    struct TestOfdLockGuard {
        file: fs::File,
        start: i64,
        len: i64,
    }

    impl TestOfdLockGuard {
        fn lock_shared(file: fs::File, start: i64, len: i64) -> Self {
            assert_eq!(
                ofd_set_lock(file.as_raw_fd(), libc::F_RDLCK, start, len),
                OfdLockResult::Ok
            );
            Self { file, start, len }
        }
    }

    impl Drop for TestOfdLockGuard {
        fn drop(&mut self) {
            let _ = ofd_set_lock(self.file.as_raw_fd(), libc::F_UNLCK, self.start, self.len);
        }
    }

    fn read_vfs<const N: usize>(
        vf: &mut PinnedVfsFile,
        fill: Option<u8>,
        off: i64,
    ) -> (c_int, [u8; N]) {
        let mut buf = match fill {
            Some(b) => [MaybeUninit::new(b); N],
            None => [MaybeUninit::uninit(); N],
        };
        let rc = unsafe {
            io_read(
                (&raw mut *vf).cast(),
                buf.as_mut_ptr().cast(),
                N as c_int,
                off,
            )
        };
        let out = buf.map(|slot| unsafe { slot.assume_init() });
        (rc, out)
    }

    fn make_raw_main_vfile(
        dir: &Path,
        leaf: &[u8],
        with_wal: bool,
        with_shm: bool,
    ) -> (Arc<PinnedSlotContext>, PinnedVfsFile) {
        let dir_fd = open_existing_dir_nofollow(dir).unwrap().unwrap();
        let raw = dir_fd.as_raw_fd();
        let CohortMemberOpen::Present(main_file) = open_cohort_member_in_dir(raw, leaf, b"", 16)
        else {
            panic!("expected main present");
        };
        let wal_file = with_wal.then(|| {
            let CohortMemberOpen::Present(f) = open_cohort_member_in_dir(raw, leaf, b"-wal", 32)
            else {
                panic!("expected wal present");
            };
            f
        });
        let shm_file = with_shm.then(|| {
            let CohortMemberOpen::Present(f) = open_cohort_member_in_dir(raw, leaf, b"-shm", 0)
            else {
                panic!("expected shm present");
            };
            f
        });
        let main_dup = dup_fd_cloexec(main_file.fd.as_raw_fd()).unwrap();
        let ctx = Arc::new(PinnedSlotContext {
            dir_fd,
            leaf_bytes: leaf.to_vec(),
            main_file,
            main_opened_once: AtomicBool::new(true),
            wal_file,
            shm_file,
            journal_file: None,
            saw_unsafe_companion: AtomicBool::new(false),
            saw_cohort_change: AtomicBool::new(false),
            opened_virtual_empty_wal: AtomicBool::new(false),
            shm_reliable_dms_locked: AtomicBool::new(false),
            active_shm_lock_mask: AtomicU32::new(0),
        });
        let vf = PinnedVfsFile {
            base: ffi::sqlite3_file {
                pMethods: &MAIN_IO_METHODS,
            },
            state: Box::into_raw(Box::new(VfsFileState::MainDb {
                ctx: Arc::clone(&ctx),
                fd: main_dup,
                shared_locked: false,
                shm_fd: None,
                dms_shared_locked: false,
                shm_lock_mask: 0,
                shm_regions: Vec::new(),
            })),
        };
        (ctx, vf)
    }

    fn create_wal_db(path: &Path, val: i64, keep_open: bool) -> Option<Connection> {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER);",
        )
        .unwrap();
        conn.execute("INSERT INTO items VALUES (1, ?1)", [val])
            .unwrap();
        keep_open.then_some(conn)
    }

    #[test]
    fn xread_handles_uninitialized_buffers_and_zero_fills_short_reads_across_all_file_kinds() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("main.bin"), b"0123456789abcdef").unwrap();
        let wal_path = tmp.path().join("wal.bin");
        fs::write(&wal_path, b"WALHDR").unwrap();

        let (_ctx, mut main_vf) = make_raw_main_vfile(tmp.path(), b"main.bin", false, false);
        assert_eq!(
            read_vfs::<16>(&mut main_vf, None, 0),
            (ffi::SQLITE_OK, *b"0123456789abcdef")
        );
        let (rc, short) = read_vfs::<16>(&mut main_vf, Some(0xAA), 10);
        assert_eq!(
            (rc, &short[..6], &short[6..]),
            (
                ffi::SQLITE_IOERR_SHORT_READ,
                b"abcdef".as_slice(),
                [0u8; 10].as_slice()
            )
        );
        unsafe { assert_eq!(io_close((&raw mut main_vf).cast()), ffi::SQLITE_OK) };

        let wal_fd: OwnedFd = fs::File::open(&wal_path).unwrap().into();
        let mut wal_vf = PinnedVfsFile {
            base: ffi::sqlite3_file {
                pMethods: &COMPANION_IO_METHODS,
            },
            state: Box::into_raw(Box::new(VfsFileState::ReadOnlyCompanion { fd: wal_fd })),
        };
        let (rc, wbuf) = read_vfs::<12>(&mut wal_vf, None, 0);
        assert_eq!(
            (rc, &wbuf[..6], &wbuf[6..]),
            (
                ffi::SQLITE_IOERR_SHORT_READ,
                b"WALHDR".as_slice(),
                [0u8; 6].as_slice()
            )
        );
        unsafe { assert_eq!(io_close((&raw mut wal_vf).cast()), ffi::SQLITE_OK) };

        let mut vwal_vf = PinnedVfsFile {
            base: ffi::sqlite3_file {
                pMethods: &COMPANION_IO_METHODS,
            },
            state: Box::into_raw(Box::new(VfsFileState::EmptyVirtualWal)),
        };
        assert_eq!(
            read_vfs::<32>(&mut vwal_vf, None, 0),
            (ffi::SQLITE_IOERR_SHORT_READ, [0u8; 32])
        );
        unsafe { assert_eq!(io_close((&raw mut vwal_vf).cast()), ffi::SQLITE_OK) };

        let mut tmp_vf = PinnedVfsFile {
            base: ffi::sqlite3_file {
                pMethods: &TEMP_IO_METHODS,
            },
            state: Box::into_raw(Box::new(VfsFileState::MemoryTemp { buf: Vec::new() })),
        };
        let payload = b"TEMP_DATA_99";
        let rc_tw = unsafe {
            io_write_temp(
                (&raw mut tmp_vf).cast(),
                payload.as_ptr().cast(),
                payload.len() as c_int,
                0,
            )
        };
        assert_eq!(rc_tw, ffi::SQLITE_OK);
        assert_eq!(
            read_vfs::<12>(&mut tmp_vf, None, 0),
            (ffi::SQLITE_OK, *payload)
        );
        let (rc, tshort) = read_vfs::<10>(&mut tmp_vf, Some(0xFF), 8);
        assert_eq!(
            (rc, &tshort[..4], &tshort[4..]),
            (
                ffi::SQLITE_IOERR_SHORT_READ,
                b"A_99".as_slice(),
                [0u8; 6].as_slice()
            )
        );
        assert_eq!(
            read_vfs::<8>(&mut tmp_vf, Some(0xCC), 64),
            (ffi::SQLITE_IOERR_SHORT_READ, [0u8; 8])
        );
        unsafe { assert_eq!(io_close((&raw mut tmp_vf).cast()), ffi::SQLITE_OK) };
    }

    #[test]
    fn shm_alignment_and_wal_snapshot_modes_preserve_zero_write_consistency() {
        // Pure offset alignment for both 4 KiB and 64 KiB OS page sizes across 32 KiB SHM regions.
        assert_eq!(
            align_shm_mmap_region(0, 32_768, 65_536),
            Some((0, 32_768, 0))
        );
        assert_eq!(
            align_shm_mmap_region(32_768, 32_768, 65_536),
            Some((0, 65_536, 32_768))
        );
        assert_eq!(
            align_shm_mmap_region(65_536, 32_768, 65_536),
            Some((65_536, 32_768, 0))
        );
        assert_eq!(
            align_shm_mmap_region(98_304, 32_768, 65_536),
            Some((65_536, 65_536, 32_768))
        );
        assert_eq!(
            align_shm_mmap_region(32_768, 32_768, 4_096),
            Some((32_768, 32_768, 0))
        );

        let tmp = tempfile::tempdir().unwrap();
        let seen = HashSet::new();

        // 1. Closed WAL database (virtual empty WAL, zero companion creation).
        let closed_dir = tmp.path().join("closed");
        fs::create_dir_all(&closed_dir).unwrap();
        create_wal_db(&closed_dir.join("closed.db"), 42, false);
        let c_fd = open_existing_dir_nofollow(&closed_dir).unwrap().unwrap();
        let PinnedSqliteOpen::Opened(cp) =
            open_pinned_readonly_sqlite(&c_fd, OsStr::new("closed.db"), &seen)
        else {
            panic!("expected Opened on closed WAL");
        };
        let cv: i64 = cp
            .conn()
            .query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cv, 42);
        cp.verify_snapshot_consistent().unwrap();
        assert!(
            !closed_dir.join("closed.db-wal").exists()
                && !closed_dir.join("closed.db-shm").exists()
        );
        drop(cp);

        // 2. WAL without `-shm` reads cleanly; subsequent writer creating `-shm` invalidates snapshot;
        //    reopening acquires real OFD DMS + `WAL_READ_LOCK` and reads the new sum.
        let src_dir = tmp.path().join("src");
        let dst_dir = tmp.path().join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        let src_db = src_dir.join("sync.db");
        let keep = create_wal_db(&src_db, 100, true).unwrap();
        fs::copy(&src_db, dst_dir.join("sync.db")).unwrap();
        fs::copy(src_dir.join("sync.db-wal"), dst_dir.join("sync.db-wal")).unwrap();
        drop(keep);

        let d_fd = open_existing_dir_nofollow(&dst_dir).unwrap().unwrap();
        let PinnedSqliteOpen::Opened(p1) =
            open_pinned_readonly_sqlite(&d_fd, OsStr::new("sync.db"), &seen)
        else {
            panic!("expected Opened on unshmed WAL");
        };
        let tx1 = p1.conn().unchecked_transaction().unwrap();
        let v1: i64 = tx1
            .query_row("SELECT SUM(val) FROM items", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v1, 100);
        assert!(!dst_dir.join("sync.db-shm").exists());
        p1.verify_snapshot_consistent().unwrap();

        let live_w = Connection::open(dst_dir.join("sync.db")).unwrap();
        live_w
            .execute("INSERT INTO items VALUES (2, 200)", [])
            .unwrap();
        assert!(p1.verify_snapshot_consistent().is_err());
        assert!(p1.saw_cohort_change());
        drop(tx1);
        drop(p1);

        let PinnedSqliteOpen::Opened(p2) =
            open_pinned_readonly_sqlite(&d_fd, OsStr::new("sync.db"), &seen)
        else {
            panic!("expected Opened on live WAL with -shm");
        };
        let tx2 = p2.conn().unchecked_transaction().unwrap();
        let v2: i64 = tx2
            .query_row("SELECT SUM(val) FROM items", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v2, 300);
        assert!(p2.ctx.shm_reliable_dms_locked.load(Ordering::SeqCst));
        p2.verify_snapshot_consistent().unwrap();
        drop(tx2);
        drop(p2);
        drop(live_w);
    }

    #[test]
    fn nonstandard_shm_states_fail_closed_for_retry_and_unlock_releases_ofd_locks() {
        let tmp = tempfile::tempdir().unwrap();
        let seen = HashSet::new();

        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let src_db = src_dir.join("base.db");
        let wconn = create_wal_db(&src_db, 314, true).unwrap();

        let assert_fails_closed = |dir: &Path, leaf: &str| {
            let fd = open_existing_dir_nofollow(dir).unwrap().unwrap();
            match open_pinned_readonly_sqlite(&fd, OsStr::new(leaf), &seen) {
                PinnedSqliteOpen::TransientRetry => {}
                PinnedSqliteOpen::Opened(p) => {
                    assert!(p
                        .conn()
                        .query_row("SELECT val FROM items", [], |r| r.get::<_, i64>(0))
                        .is_err());
                    assert!(p.saw_cohort_change());
                    assert!(!p.ctx.shm_reliable_dms_locked.load(Ordering::SeqCst));
                }
                _ => panic!("expected TransientRetry or Opened->protocol failure for {leaf}"),
            }
        };

        // 1. Orphaned unlocked `-shm` (no DMS holder) reads via private heap WAL-index with
        //    `shm_reliable_dms_locked = false` and still catches mid-tx `-wal` mutation.
        let orph_dir = tmp.path().join("orph");
        fs::create_dir_all(&orph_dir).unwrap();
        for sfx in ["", "-wal", "-shm"] {
            fs::copy(
                src_dir.join(format!("base.db{sfx}")),
                orph_dir.join(format!("base.db{sfx}")),
            )
            .unwrap();
        }
        let o_fd = open_existing_dir_nofollow(&orph_dir).unwrap().unwrap();
        let PinnedSqliteOpen::Opened(op) =
            open_pinned_readonly_sqlite(&o_fd, OsStr::new("base.db"), &seen)
        else {
            panic!("expected Opened on orphaned unlocked -shm");
        };
        let o_tx = op.conn().unchecked_transaction().unwrap();
        assert_eq!(
            o_tx.query_row("SELECT val FROM items WHERE id = 1", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            314
        );
        assert!(!op.ctx.shm_reliable_dms_locked.load(Ordering::SeqCst));
        op.verify_snapshot_consistent().unwrap();
        let mut wal_bytes = fs::read(orph_dir.join("base.db-wal")).unwrap();
        wal_bytes[16] ^= 0xFF;
        fs::write(orph_dir.join("base.db-wal"), &wal_bytes).unwrap();
        assert!(op.verify_snapshot_consistent().is_err());
        assert!(op.saw_cohort_change());
        drop(o_tx);
        drop(op);

        // 2. 0-byte DMS-locked `-shm` -> fails closed without keeping DMS.
        let z_dir = tmp.path().join("zero_shm");
        fs::create_dir_all(&z_dir).unwrap();
        for sfx in ["", "-wal"] {
            fs::copy(
                src_dir.join(format!("base.db{sfx}")),
                z_dir.join(format!("base.db{sfx}")),
            )
            .unwrap();
        }
        drop(wconn);
        let z_shm = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(z_dir.join("base.db-shm"))
            .unwrap();
        let _z_guard = TestOfdLockGuard::lock_shared(z_shm, UNIX_SHM_DMS, 1);
        assert_fails_closed(&z_dir, "base.db");

        // 3. Absent `-wal` with DMS-locked `-shm` -> fails closed.
        let nw_dir = tmp.path().join("nowal_shm");
        fs::create_dir_all(&nw_dir).unwrap();
        create_wal_db(&nw_dir.join("c.db"), 2718, false);
        let nw_shm = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(nw_dir.join("c.db-shm"))
            .unwrap();
        nw_shm.set_len(32_768).unwrap();
        let _nw_guard = TestOfdLockGuard::lock_shared(nw_shm, UNIX_SHM_DMS, 1);
        assert_fails_closed(&nw_dir, "c.db");

        // 4. `io_shm_lock(UNLOCK)` after unlink and `io_shm_unmap` release OFD locks while `ctx` lives.
        let lk_dir = tmp.path().join("lk");
        fs::create_dir_all(&lk_dir).unwrap();
        fs::write(lk_dir.join("m.db"), b"0123456789abcdef").unwrap();
        fs::write(lk_dir.join("m.db-wal"), b"0123456789abcdef0123456789abcdef").unwrap();
        let lk_shm = lk_dir.join("m.db-shm");
        fs::write(&lk_shm, vec![0_u8; 32_768]).unwrap();
        let peer = TestOfdLockGuard::lock_shared(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lk_shm)
                .unwrap(),
            UNIX_SHM_DMS,
            1,
        );
        let probe: OwnedFd = fs::File::open(&lk_shm).unwrap().into();
        let (lk_ctx, mut vf) = make_raw_main_vfile(&lk_dir, b"m.db", true, true);
        let mut rptr: *mut c_void = ptr::null_mut();
        unsafe {
            assert_eq!(
                io_shm_map((&raw mut vf).cast(), 0, 32_768, 0, &raw mut rptr),
                ffi::SQLITE_READONLY
            );
            assert!(!rptr.is_null());
            assert_eq!(
                io_shm_lock(
                    (&raw mut vf).cast(),
                    3,
                    1,
                    ffi::SQLITE_SHM_LOCK | ffi::SQLITE_SHM_SHARED
                ),
                ffi::SQLITE_OK
            );
        }
        drop(peer);
        assert_eq!(
            ofd_get_lock(probe.as_raw_fd(), libc::F_WRLCK, UNIX_SHM_DMS, 1),
            Some(libc::F_RDLCK)
        );
        assert_eq!(
            ofd_get_lock(probe.as_raw_fd(), libc::F_WRLCK, UNIX_SHM_BASE + 3, 1),
            Some(libc::F_RDLCK)
        );
        fs::remove_file(&lk_shm).unwrap();
        unsafe {
            assert_eq!(
                io_shm_lock(
                    (&raw mut vf).cast(),
                    3,
                    1,
                    ffi::SQLITE_SHM_UNLOCK | ffi::SQLITE_SHM_SHARED
                ),
                ffi::SQLITE_OK
            );
            assert_eq!(
                ofd_get_lock(probe.as_raw_fd(), libc::F_WRLCK, UNIX_SHM_BASE + 3, 1),
                Some(libc::F_UNLCK)
            );
            assert_eq!(io_shm_unmap((&raw mut vf).cast(), 0), ffi::SQLITE_OK);
            assert_eq!(
                ofd_get_lock(probe.as_raw_fd(), libc::F_WRLCK, UNIX_SHM_DMS, 1),
                Some(libc::F_UNLCK)
            );
            assert_eq!(io_close((&raw mut vf).cast()), ffi::SQLITE_OK);
        }
        drop(lk_ctx);
    }
}
