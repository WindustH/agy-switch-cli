use crate::error::{CliError, CliResult};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

pub const MAX_STORE_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Exact ownership marker embedded in temporary files created by `agy-switch-cli`.
pub const OWNED_TMP_MARKER: &str = ".tmp.agy-switch-cli.";

pub(crate) fn is_single_normal_filename(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0)
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn split_parent_and_name<'a>(target: &'a Path, label: &str) -> CliResult<(&'a Path, &'a str)> {
    let raw_parent = target.parent().ok_or_else(|| {
        CliError::data(format!(
            "{label} '{}' has no parent directory.",
            target.display()
        ))
    })?;
    let parent_dir = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| is_single_normal_filename(s.as_bytes()))
        .ok_or_else(|| {
            CliError::data(format!(
                "{label} '{}' has an invalid file name.",
                target.display()
            ))
        })?;
    Ok((parent_dir, name))
}

/// Fsync a directory handle so renames and unlinks inside it are durable.
pub(crate) fn fsync_dir(dir: &Path) -> CliResult<()> {
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| {
            map_io_error(
                e,
                &format!("Failed to open directory '{}' for fsync", dir.display()),
            )
        })?;
    dir_file
        .sync_all()
        .map_err(|e| map_io_error(e, &format!("Failed to fsync directory '{}'", dir.display())))
}

/// Create a managed private directory recursively with `0700` permissions.
/// Strips group/other bits if an existing directory is looser than `0700` without lifting owner read-only bits.
pub fn ensure_private_dir(dir: &Path) -> CliResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode & 0o700));
            }
            return Ok(());
        }
        Ok(_) => {
            return Err(CliError::data(format!(
                "Directory path '{}' must be a real directory, not a symlink or file.",
                dir.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
            return Err(CliError::data(format!(
                "Directory path '{}' has a non-directory ancestor.",
                dir.display()
            )));
        }
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot inspect directory '{}'", dir.display()),
            ));
        }
    }

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| map_io_error(e, &format!("Cannot create directory '{}'", dir.display())))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// Read an optional regular file bounded by `max_bytes`, rejecting symlinks and non-regular leaves.
pub fn read_regular_file_opt_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> CliResult<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CliError::data(format!(
                "{label} '{}' must be a regular file, not a symlink.",
                path.display()
            )));
        }
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENXIO | libc::EISDIR | libc::ENOTDIR)
            ) =>
        {
            return Err(CliError::data(format!(
                "{label} '{}' must be a regular file, not a special file or directory.",
                path.display()
            )));
        }
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot open {label} '{}'", path.display()),
            ));
        }
    };

    let meta = file.metadata().map_err(|e| {
        map_io_error(
            e,
            &format!("Cannot stat opened {label} '{}'", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::data(format!(
            "{label} '{}' must be a regular file (found special file or directory).",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::data(format!(
            "{label} '{}' exceeds maximum allowed size ({max_bytes} bytes).",
            path.display()
        )));
    }

    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| map_io_error(e, &format!("Cannot read {label} '{}'", path.display())))?;
    if buf.len() > max_bytes {
        return Err(CliError::data(format!(
            "{label} '{}' exceeds maximum allowed size ({max_bytes} bytes).",
            path.display()
        )));
    }
    Ok(Some(buf))
}

pub fn read_regular_file_bounded(path: &Path, max_bytes: usize, label: &str) -> CliResult<Vec<u8>> {
    match read_regular_file_opt_bounded(path, max_bytes, label)? {
        Some(bytes) => Ok(bytes),
        None => Err(map_io_error(
            io::Error::from(io::ErrorKind::NotFound),
            &format!("Cannot find {label} '{}'", path.display()),
        )),
    }
}

pub fn map_io_error(err: io::Error, context: &str) -> CliError {
    match err.raw_os_error() {
        Some(code) if code == libc::ENOSPC => CliError::io(
            "disk_full_enospc",
            format!("{context}: No space left on device (ENOSPC)."),
        ),
        Some(code) if code == libc::EROFS => CliError::io(
            "read_only_fs_erofs",
            format!("{context}: Read-only file system (EROFS)."),
        ),
        Some(code) if code == libc::EACCES || code == libc::EPERM => CliError::io(
            "permission_denied",
            format!("{context}: Permission denied ({err})."),
        ),
        _ => CliError::io("io_error", format!("{context}: {err}")),
    }
}

fn check_target_leaf(target: &Path, allow_existing: bool) -> CliResult<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) if !meta.file_type().is_file() => Err(CliError::data(format!(
            "Refusing to write '{}': target exists and is not a regular file (symlink, FIFO, or directory).",
            target.display()
        ))),
        Ok(_) if !allow_existing => Err(CliError::io(
            "target_already_exists",
            format!("Target '{}' already exists.", target.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Err(CliError::data(format!(
            "Refusing to write '{}': target ancestor is not a directory.",
            target.display()
        ))),
        Err(e) => Err(map_io_error(
            e,
            &format!("Cannot inspect target file '{}'", target.display()),
        )),
    }
}

fn write_synced_temp(
    parent_dir: &Path,
    file_name: &str,
    content: &[u8],
) -> CliResult<TempFileGuard> {
    let temp_path = parent_dir.join(format!("{file_name}{OWNED_TMP_MARKER}{}", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|e| {
            map_io_error(
                e,
                &format!("Failed to create temporary file '{}'", temp_path.display()),
            )
        })?;
    let guard = TempFileGuard {
        path: temp_path.clone(),
        armed: true,
    };
    file.write_all(content).map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to write temporary file '{}'", temp_path.display()),
        )
    })?;
    file.sync_all().map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to fsync temporary file '{}'", temp_path.display()),
        )
    })?;
    drop(file);
    Ok(guard)
}

/// Durable single-file atomic write (`0600` temp file, `sync_all`, `rename`, parent dir `fsync`).
pub fn write_atomic_durable(target: &Path, content: &[u8]) -> CliResult<()> {
    let (parent_dir, file_name) = split_parent_and_name(target, "Target path")?;
    check_target_leaf(target, true)?;
    let mut guard = write_synced_temp(parent_dir, file_name, content)?;
    fs::rename(&guard.path, target).map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to atomically replace '{}'", target.display()),
        )
    })?;
    guard.armed = false;
    fsync_dir(parent_dir)
}

/// Durable single-file atomic write that fails with `target_already_exists` if `target` already exists.
pub fn write_atomic_durable_create_new(target: &Path, content: &[u8]) -> CliResult<()> {
    let (parent_dir, file_name) = split_parent_and_name(target, "Target path")?;
    check_target_leaf(target, false)?;
    let mut guard = write_synced_temp(parent_dir, file_name, content)?;
    match fs::hard_link(&guard.path, target) {
        Ok(()) => {
            let _ = fs::remove_file(&guard.path);
            guard.armed = false;
            fsync_dir(parent_dir)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(CliError::io(
            "target_already_exists",
            format!("Target '{}' already exists.", target.display()),
        )),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) => {
            drop(guard);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(target)
                .map_err(|err| {
                    if err.kind() == io::ErrorKind::AlreadyExists {
                        CliError::io(
                            "target_already_exists",
                            format!("Target '{}' already exists.", target.display()),
                        )
                    } else {
                        map_io_error(
                            err,
                            &format!("Failed to atomically create '{}'", target.display()),
                        )
                    }
                })?;
            file.write_all(content)
                .and_then(|()| file.sync_all())
                .map_err(|err| {
                    let _ = fs::remove_file(target);
                    map_io_error(err, &format!("Failed to write '{}'", target.display()))
                })?;
            drop(file);
            fsync_dir(parent_dir)
        }
        Err(e) => Err(map_io_error(
            e,
            &format!("Failed to atomically create '{}'", target.display()),
        )),
    }
}

/// Remove a regular file if present and fsync its parent directory.
pub fn remove_file_durable(target: &Path, label: &str) -> CliResult<bool> {
    let (parent_dir, _) = split_parent_and_name(target, label)?;
    match fs::symlink_metadata(target) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(CliError::data(format!(
                "Refusing to remove non-regular {label} '{}'.",
                target.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot inspect {label} '{}'", target.display()),
            ));
        }
    }
    match fs::remove_file(target) {
        Ok(()) => {
            fsync_dir(parent_dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(map_io_error(
            e,
            &format!("Failed to remove {label} '{}'", target.display()),
        )),
    }
}

/// Returns `true` strictly for temporary filenames owned by `agy-switch-cli`
/// (`<target_prefix>.tmp.agy-switch-cli.<uuid>`).
pub fn is_owned_temp_filename(name: &str, allowed_target_prefix: Option<&str>) -> bool {
    let Some((prefix, uuid_part)) = name.split_once(OWNED_TMP_MARKER) else {
        return false;
    };
    if prefix.is_empty() {
        return false;
    }
    if let Some(expected_prefix) = allowed_target_prefix {
        if prefix != expected_prefix {
            return false;
        }
    }
    Uuid::parse_str(uuid_part).is_ok()
}

/// Clean expired temporary files owned by `agy-switch-cli` inside `dir` and fsync `dir` if any were removed.
pub fn cleanup_owned_orphan_temp_files(
    dir: &Path,
    allowed_target_prefix: Option<&str>,
    max_age: Duration,
) -> CliResult<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot read directory '{}'", dir.display()),
            ));
        }
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Failed reading directory '{}'", dir.display()),
                ));
            }
        };
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !is_owned_temp_filename(name_str, allowed_target_prefix) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot inspect temporary file '{}'", path.display()),
                ));
            }
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let expired = max_age.is_zero()
            || meta
                .modified()
                .ok()
                .and_then(|mt| now.duration_since(mt).ok())
                .is_some_and(|age| age >= max_age);
        if !expired {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!(
                        "Failed to remove orphan temporary file '{}'",
                        path.display()
                    ),
                ));
            }
        }
    }
    if removed > 0 {
        fsync_dir(dir)?;
    }
    Ok(removed)
}

/// Best-effort cleanup of expired `agy-switch-cli`-owned temporary files in private store directories.
pub fn cleanup_orphan_temp_files(dir: &Path, max_age: Duration) -> usize {
    cleanup_owned_orphan_temp_files(dir, None, max_age).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_symlink_and_dir_leaves_while_allowing_symlinked_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("real.txt");
        fs::write(&original, b"keep-me").unwrap();

        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        let err = write_atomic_durable(&link, b"overwrite").unwrap_err();
        assert!(err.message.contains("not a regular file"));
        assert_eq!(fs::read(&original).unwrap(), b"keep-me");
        assert!(link.is_symlink());
        assert!(read_regular_file_bounded(&link, MAX_STORE_FILE_BYTES, "Link").is_err());

        let subdir = tmp.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        let err2 = write_atomic_durable(&subdir, b"overwrite").unwrap_err();
        assert!(err2.message.contains("not a regular file"));

        let real_dir = tmp.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let symlink_parent = tmp.path().join("symlink_parent");
        std::os::unix::fs::symlink(&real_dir, &symlink_parent).unwrap();
        let via_link = symlink_parent.join("allowed.json");
        write_atomic_durable(&via_link, b"{\"ok\":true}").unwrap();
        assert_eq!(
            fs::read(real_dir.join("allowed.json")).unwrap(),
            b"{\"ok\":true}"
        );
    }

    #[test]
    fn enforces_0600_permissions_and_leaves_zero_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("secret.json");
        write_atomic_durable(&target, b"{\"v\":1}").unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic_durable(&target, b"{\"v\":2}").unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":2}");
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_atomic_durable_create_new_is_atomic_under_concurrency() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let payload_a = br#"{"writer":"A","accounts":["alice@example.com"]}"#.to_vec();
        let payload_b =
            br#"{"writer":"B","accounts":["bob@example.com","charlie@example.com"]}"#.to_vec();

        for round in 0..8 {
            let target = tmp.path().join(format!("concurrent-export-{round}.json"));
            let barrier = Arc::new(Barrier::new(2));
            let spawn_writer = |payload: Vec<u8>| {
                let t = target.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    write_atomic_durable_create_new(&t, &payload)
                })
            };
            let h_a = spawn_writer(payload_a.clone());
            let h_b = spawn_writer(payload_b.clone());
            let (res_a, res_b) = (h_a.join().unwrap(), h_b.join().unwrap());
            let final_bytes = fs::read(&target).unwrap();
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
            match (res_a, res_b) {
                (Ok(()), Err(e)) => {
                    assert_eq!(e.error_code, "target_already_exists");
                    assert_eq!(final_bytes, payload_a);
                }
                (Err(e), Ok(())) => {
                    assert_eq!(e.error_code, "target_already_exists");
                    assert_eq!(final_bytes, payload_b);
                }
                pair => panic!("round {round}: expected one winner, got {pair:?}"),
            }
        }

        let names: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 8);
        assert!(names.iter().all(|n| !n.contains(OWNED_TMP_MARKER)));
    }
}
