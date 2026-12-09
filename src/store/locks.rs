use crate::error::{CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::store::fs_atomic::{ensure_private_dir, map_io_error};
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::marker::PhantomData;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn open_lock_file(lock_path: &Path) -> CliResult<File> {
    let parent = lock_path.parent().ok_or_else(|| {
        CliError::data(format!(
            "Lock path '{}' has no parent directory.",
            lock_path.display()
        ))
    })?;
    ensure_private_dir(parent)?;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                CliError::data(format!(
                    "Refusing to open symlink lock file '{}'.",
                    lock_path.display()
                ))
            } else {
                map_io_error(
                    e,
                    &format!("Cannot open lock file '{}'", lock_path.display()),
                )
            }
        })?;
    let meta = file.metadata().map_err(|e| {
        map_io_error(
            e,
            &format!("Cannot stat lock file '{}'", lock_path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::data(format!(
            "Refusing to use non-regular lock file '{}'.",
            lock_path.display()
        )));
    }
    Ok(file)
}

fn acquire_flock_opt_deadline(
    file: &File,
    lock_path: &Path,
    deadline: Option<Instant>,
    busy_message: &str,
    err_label: &str,
) -> CliResult<()> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if deadline.is_none_or(|d| Instant::now() >= d) {
                    return Err(CliError::lock_busy(busy_message.to_string()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(TryLockError::Error(e)) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot lock {err_label} '{}'", lock_path.display()),
                ));
            }
        }
    }
}

/// **L1: `ActiveSlotLock`** (`~/.cache/agy-switch-cli/locks/slot-<sha256>.lock` [+ optional `keyring.lock`])
/// Coordinates all writes to the active credential slot across `--data-dir` instances and backends
/// while keeping the official slot directory clean.
pub struct ActiveSlotLock {
    slot_file: File,
    keyring_file: Option<File>,
    path: PathBuf,
}

impl ActiveSlotLock {
    fn acquire_inner(
        paths: &HeadlessPaths,
        include_keyring_scope: bool,
        deadline: Option<Instant>,
    ) -> CliResult<Self> {
        let slot_lock_path = paths.active_slot_lock_file();
        let slot_file = open_lock_file(&slot_lock_path)?;
        acquire_flock_opt_deadline(
            &slot_file,
            &slot_lock_path,
            deadline,
            "Another process is currently modifying the active agy credential slot. Retry shortly.",
            "active slot",
        )?;

        let mut guard = Self {
            slot_file,
            keyring_file: None,
            path: slot_lock_path,
        };
        if !include_keyring_scope {
            return Ok(guard);
        }
        let kr_path = paths.keyring_lock_file();
        let kr_file = open_lock_file(&kr_path)?;
        acquire_flock_opt_deadline(
            &kr_file,
            &kr_path,
            deadline,
            "Another process is currently modifying the Linux Secret Service credential slot. Retry shortly.",
            "keyring scope",
        )?;
        guard.keyring_file = Some(kr_file);
        Ok(guard)
    }

    pub fn try_acquire(paths: &HeadlessPaths, include_keyring_scope: bool) -> CliResult<Self> {
        Self::acquire_inner(paths, include_keyring_scope, None)
    }

    pub fn acquire(
        paths: &HeadlessPaths,
        include_keyring_scope: bool,
        timeout: Duration,
    ) -> CliResult<Self> {
        Self::acquire_inner(paths, include_keyring_scope, Some(Instant::now() + timeout))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn includes_keyring_scope(&self) -> bool {
        self.keyring_file.is_some()
    }
}

impl Drop for ActiveSlotLock {
    fn drop(&mut self) {
        if let Some(ref kr) = self.keyring_file {
            let _ = kr.unlock();
        }
        let _ = self.slot_file.unlock();
    }
}

/// Non-constructible proof token that the current synchronous stack frame holds **L3: `StoreWriteLock`**.
pub struct StoreWriteGuard<'a> {
    _not_send_or_sync: PhantomData<*const &'a ()>,
}

struct RawStoreWriteLock(File);

impl Drop for RawStoreWriteLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Scoped synchronous L3 store write lock (`<data_dir>/locks/store.lock`).
/// Synchronous `FnOnce` prevents holding L3 across `.await`.
pub fn with_store_write_lock<F, T>(paths: &HeadlessPaths, timeout: Duration, f: F) -> CliResult<T>
where
    F: FnOnce(&StoreWriteGuard<'_>) -> CliResult<T>,
{
    paths.ensure_not_legacy_store_dir()?;
    let lock_path = paths.store_lock_file();
    let file = open_lock_file(&lock_path)?;
    acquire_flock_opt_deadline(
        &file,
        &lock_path,
        Some(Instant::now() + timeout),
        "Local account store is locked by another write operation. Retry shortly.",
        "store write lock",
    )?;
    let _raw_guard = RawStoreWriteLock(file);
    let proof = StoreWriteGuard {
        _not_send_or_sync: PhantomData,
    };
    f(&proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_slot_lock_collides_across_data_dirs_and_mixed_backends_leaving_slot_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cache = tmp.path().join("cache");
        let slot_dir = home.join(".gemini").join("antigravity-cli");
        std::fs::create_dir_all(&slot_dir).unwrap();

        let paths_a =
            HeadlessPaths::with_explicit(home.clone(), tmp.path().join("data-a"), cache.clone());
        let paths_b =
            HeadlessPaths::with_explicit(home.clone(), tmp.path().join("data-b"), cache.clone());
        assert_eq!(
            paths_a.active_slot_lock_file(),
            paths_b.active_slot_lock_file()
        );
        assert_eq!(
            paths_a.keyring_lock_file().file_name().unwrap(),
            "keyring.lock"
        );

        let lock_a = ActiveSlotLock::try_acquire(&paths_a, false).unwrap();
        assert_eq!(
            ActiveSlotLock::try_acquire(&paths_b, false)
                .err()
                .unwrap()
                .exit_code,
            crate::error::ExitCode::LockBusyOrConflict
        );
        assert_eq!(
            ActiveSlotLock::try_acquire(&paths_b, true)
                .err()
                .unwrap()
                .exit_code,
            crate::error::ExitCode::LockBusyOrConflict
        );
        assert_eq!(std::fs::read_dir(&slot_dir).unwrap().count(), 0);

        let lock_path = lock_a.path().to_path_buf();
        drop(lock_a);
        assert!(lock_path.exists());

        let lock_kr = ActiveSlotLock::try_acquire(&paths_b, true).unwrap();
        assert_eq!(
            ActiveSlotLock::try_acquire(&paths_a, false)
                .err()
                .unwrap()
                .exit_code,
            crate::error::ExitCode::LockBusyOrConflict
        );
        drop(lock_kr);
    }

    #[test]
    fn journal_keyring_scope_detection_covers_corrupt_legacy_and_explicit_journals() {
        use crate::session::journal::{
            journal_on_disk_may_need_keyring, write_journal, SwitchJournal,
        };

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let paths =
            HeadlessPaths::with_explicit(home, tmp.path().join("data"), tmp.path().join("cache"));
        std::fs::create_dir_all(paths.state_dir()).unwrap();

        assert!(!journal_on_disk_may_need_keyring(&paths));
        let l_file = ActiveSlotLock::try_acquire(&paths, false).unwrap();
        assert!(!l_file.includes_keyring_scope());
        drop(l_file);

        let j_file = SwitchJournal::new_file(
            "op-1".into(),
            "acc-1".into(),
            None,
            Some("dig-target".into()),
            1_700_000,
        );
        write_journal(&paths, &j_file).unwrap();
        assert!(!journal_on_disk_may_need_keyring(&paths));

        let mut j_kr = j_file;
        j_kr.backend = "keyring".into();
        write_journal(&paths, &j_kr).unwrap();
        assert!(journal_on_disk_may_need_keyring(&paths));
        let l_kr = ActiveSlotLock::try_acquire(&paths, true).unwrap();
        assert!(l_kr.includes_keyring_scope());
        drop(l_kr);

        std::fs::write(
            paths.switch_journal_file(),
            br#"{"schema_version":1,"operation_id":"legacy","phase":"prepared"}"#,
        )
        .unwrap();
        assert!(journal_on_disk_may_need_keyring(&paths));

        std::fs::write(paths.switch_journal_file(), b"{truncated-json").unwrap();
        assert!(journal_on_disk_may_need_keyring(&paths));
    }
}
