use crate::error::{CliError, CliResult};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const MAX_STORE_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Exact ownership marker embedded in temporary files created by `agy-switch-cli`.
pub const OWNED_TMP_MARKER: &str = ".tmp.agy-switch-cli.";

#[cfg(feature = "stats")]
#[derive(Debug)]
pub(crate) enum ChildDirOpen {
    Opened(OwnedFd),
    Absent,
    Unsafe,
    IoError,
}

pub(crate) fn is_single_normal_filename(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0)
}

fn fstat_fd(fd: &OwnedFd) -> std::io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    unsafe {
        if libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) == 0 {
            Ok(st.assume_init())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn fstatat_nofollow(dir_fd: &OwnedFd, c_leaf: &CStr) -> std::io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    unsafe {
        if libc::fstatat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) == 0
        {
            Ok(st.assume_init())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn openat_readonly_nofollow(dir_fd: &OwnedFd, c_leaf: &CStr) -> std::io::Result<fs::File> {
    unsafe {
        let raw = libc::openat(
            dir_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
        if raw >= 0 {
            Ok(fs::File::from_raw_fd(raw))
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn openat_create_excl_0600(dir_fd: &OwnedFd, c_name: &CStr) -> std::io::Result<fs::File> {
    unsafe {
        let raw = libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        );
        if raw >= 0 {
            Ok(fs::File::from_raw_fd(raw))
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn openat_dir_readonly(dir_fd: &OwnedFd) -> std::io::Result<OwnedFd> {
    unsafe {
        let raw = libc::openat(
            dir_fd.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if raw >= 0 {
            Ok(OwnedFd::from_raw_fd(raw))
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

fn unlinkat_raw(dir_fd: &OwnedFd, c_name: &CStr) -> std::io::Result<()> {
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn renameat_raw(dir_fd: &OwnedFd, c_src: &CStr, c_dst: &CStr) -> std::io::Result<()> {
    let raw = dir_fd.as_raw_fd();
    if unsafe { libc::renameat(raw, c_src.as_ptr(), raw, c_dst.as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[allow(clippy::unnecessary_cast)]
fn stat_matches_regular_inode(st: &libc::stat, dev: u64, ino: u64) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (st.st_dev as u64) == dev
        && (st.st_ino as u64) == ino
}

fn split_parent_and_leaf<'a>(
    target: &'a Path,
    label: &str,
) -> CliResult<(&'a Path, &'a std::ffi::OsStr, CString)> {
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
    let leaf = target.file_name().ok_or_else(|| {
        CliError::data(format!("{label} '{}' has no file name.", target.display()))
    })?;
    if !is_single_normal_filename(leaf.as_bytes()) {
        return Err(CliError::data(format!(
            "{label} '{}' has an invalid file name.",
            target.display()
        )));
    }
    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
        CliError::data(format!(
            "{label} '{}' contains an invalid NUL byte.",
            target.display()
        ))
    })?;
    Ok((parent_dir, leaf, c_leaf))
}

fn verify_pinned_or_drift(
    parent_dir: &Path,
    dir_dev: u64,
    dir_ino: u64,
    context: &str,
) -> CliResult<()> {
    verify_dir_still_pinned(parent_dir, dir_dev, dir_ino)
        .map_err(|drift_err| dir_identity_changed_error(context, &drift_err))
}

struct TempUnlinkGuard<'a> {
    dir_fd: &'a OwnedFd,
    c_name: &'a CStr,
    armed: bool,
}

impl Drop for TempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat_raw(self.dir_fd, self.c_name);
        }
    }
}

/// Open a single child directory inside an already-verified `parent_fd` strictly via
/// `openat(..., (O_RDONLY | O_PATH) | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
#[cfg(feature = "stats")]
pub(crate) fn open_child_dir_nofollow(
    parent_fd: &OwnedFd,
    child_name: &str,
    readable: bool,
) -> ChildDirOpen {
    if !is_single_normal_filename(child_name.as_bytes()) {
        return ChildDirOpen::Unsafe;
    }
    let Ok(c_name) = CString::new(child_name.as_bytes()) else {
        return ChildDirOpen::Unsafe;
    };
    let access_mode = if readable {
        libc::O_RDONLY
    } else {
        libc::O_PATH
    };
    let fd = unsafe {
        let raw_fd = libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            access_mode | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if raw_fd < 0 {
            return match std::io::Error::last_os_error().raw_os_error() {
                Some(code) if code == libc::ENOENT => ChildDirOpen::Absent,
                Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => ChildDirOpen::Unsafe,
                _ => ChildDirOpen::IoError,
            };
        }
        OwnedFd::from_raw_fd(raw_fd)
    };
    let Ok(st) = fstat_fd(&fd) else {
        return ChildDirOpen::IoError;
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return ChildDirOpen::Unsafe;
    }
    ChildDirOpen::Opened(fd)
}

/// Walk every existing ancestor component of `dir_path` top-down using chained `openat` handles
/// (`O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), returning the verified handle to `dir_path`:
/// - Eliminates TOCTOU between ancestor verification and directory opening;
/// - Opens the first top-level component `/<first>` directly rather than literal `"/"` so user-mode
///   QEMU `-L <sysroot>` emulation never redirects `"/"` to `/usr/aarch64-linux-gnu`;
/// - Deterministically rejects ANY symlink or non-directory component at ANY depth;
/// - Returns `Ok(None)` when a component does not exist yet (`ENOENT`), AFTER proving all existing higher ancestors are real directories.
pub(crate) fn open_existing_dir_nofollow(dir_path: &Path) -> CliResult<Option<OwnedFd>> {
    let effective = if dir_path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir_path
    };

    let resolved = if effective.is_absolute() {
        crate::paths::normalize_components(effective)
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| map_io_error(e, "Cannot resolve current working directory"))?;
        crate::paths::normalize_components(&cwd.join(effective))
    };

    let mut walked = PathBuf::new();
    let mut cur_fd: Option<OwnedFd> = None;

    for comp in resolved.components() {
        match comp {
            Component::RootDir => {
                walked.push("/");
                continue;
            }
            Component::CurDir => continue,
            Component::Prefix(p) => {
                walked.push(p.as_os_str());
                continue;
            }
            Component::ParentDir => {
                walked.push("..");
                return Err(CliError::data(format!(
                    "Directory path '{}' must not traverse '..' or symlinked ancestors.",
                    walked.display()
                )));
            }
            Component::Normal(part) => {
                if !is_single_normal_filename(part.as_bytes()) {
                    return Err(CliError::data(format!(
                        "Directory path '{}' contains an invalid component.",
                        resolved.display()
                    )));
                }
                walked.push(part);
                let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let raw_fd = if let Some(ref parent) = cur_fd {
                    let c_part = CString::new(part.as_bytes()).map_err(|_| {
                        CliError::data(format!(
                            "Path '{}' contains an invalid NUL byte.",
                            walked.display()
                        ))
                    })?;
                    unsafe { libc::openat(parent.as_raw_fd(), c_part.as_ptr(), flags) }
                } else {
                    let c_first = CString::new(walked.as_os_str().as_bytes()).map_err(|_| {
                        CliError::data(format!(
                            "Path '{}' contains an invalid NUL byte.",
                            walked.display()
                        ))
                    })?;
                    unsafe { libc::open(c_first.as_ptr(), flags) }
                };

                if raw_fd < 0 {
                    let err = std::io::Error::last_os_error();
                    return match err.raw_os_error() {
                        Some(code) if code == libc::ENOENT => Ok(None),
                        Some(code) if code == libc::ENOTDIR || code == libc::ELOOP => {
                            Err(CliError::data(format!(
                                "Directory path '{}' must be a real directory, not a symlink or file.",
                                walked.display()
                            )))
                        }
                        _ => Err(map_io_error(
                            err,
                            &format!("Cannot open directory component '{}'", walked.display()),
                        )),
                    };
                }

                let next_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                let st = fstat_fd(&next_fd).map_err(|err| {
                    map_io_error(
                        err,
                        &format!("Cannot stat directory '{}'", walked.display()),
                    )
                })?;
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    return Err(CliError::data(format!(
                        "Directory path '{}' must be a real directory, not a symlink or file.",
                        walked.display()
                    )));
                }
                cur_fd = Some(next_fd);
            }
        }
    }

    if let Some(fd) = cur_fd {
        return Ok(Some(fd));
    }

    let c_root = CString::new("/").unwrap();
    let root_raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_io_error(err, "Cannot open root directory '/'"));
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(root_raw) }))
}

/// Verify that every existing directory component of `dir_path` from `/` (or `.`) down is a real directory
/// (never a symlink or non-directory). Missing trailing components are allowed (e.g. before initialization).
pub fn ensure_no_symlink_ancestors(dir_path: &Path) -> CliResult<()> {
    let _ = open_existing_dir_nofollow(dir_path)?;
    Ok(())
}

/// Pin an already-opened regular file's `(dev, ino)` against `fstatat(AT_SYMLINK_NOFOLLOW)` inside an
/// `O_PATH | O_DIRECTORY | O_NOFOLLOW` handle of its parent directory (rejecting any ancestor symlink or inode swap).
pub(crate) fn verify_opened_regular_file_pinned(
    path: &Path,
    meta: &fs::Metadata,
    label: &str,
) -> CliResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(parent_fd) = open_existing_dir_nofollow(parent)? else {
        return Err(map_io_error(
            std::io::Error::from(std::io::ErrorKind::NotFound),
            &format!(
                "Parent directory of {label} '{}' disappeared",
                path.display()
            ),
        ));
    };
    let Some(leaf_name) = path.file_name() else {
        return Err(CliError::data(format!(
            "{label} '{}' has no regular file name.",
            path.display()
        )));
    };
    let c_leaf = CString::new(leaf_name.as_bytes()).map_err(|_| {
        CliError::data(format!(
            "{label} '{}' contains an invalid NUL byte.",
            path.display()
        ))
    })?;
    let pinned_st = fstatat_nofollow(&parent_fd, &c_leaf).map_err(|err| {
        map_io_error(
            err,
            &format!(
                "Cannot verify directory entry for {label} '{}'",
                path.display()
            ),
        )
    })?;
    if !stat_matches_regular_inode(&pinned_st, meta.dev(), meta.ino()) {
        return Err(CliError::data(format!(
            "{label} '{}' changed inode or resolved through a replaced ancestor during open.",
            path.display()
        )));
    }
    Ok(())
}

/// Verify that all existing ancestors above `base`, `base` itself (if it exists), and every relative
/// component from `base` down to `target` (inclusive of intermediate directories and leaf) are free of symlinks.
pub fn ensure_no_symlink_components_under(base: &Path, target: &Path) -> CliResult<()> {
    ensure_no_symlink_ancestors(base)?;
    check_not_symlink_if_exists(base)?;
    let Ok(rel) = target.strip_prefix(base) else {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_no_symlink_ancestors(parent)?;
            }
        }
        check_not_symlink_if_exists(target)?;
        return Ok(());
    };
    let mut cur = base.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            let is_last = idx + 1 == comps.len();
            if !is_last {
                check_not_symlink_dir_if_exists(&cur)?;
            } else {
                check_not_symlink_if_exists(&cur)?;
            }
        }
    }
    Ok(())
}

fn check_not_symlink_if_exists(path: &Path) -> CliResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::data(format!(
            "Refusing to traverse symlink path '{}'.",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(map_io_error(
            e,
            &format!("Cannot inspect path '{}'", path.display()),
        )),
    }
}

fn check_not_symlink_dir_if_exists(path: &Path) -> CliResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                Err(CliError::data(format!(
                    "Directory path '{}' must be a real directory, not a symlink or file.",
                    path.display()
                )))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(map_io_error(
            e,
            &format!("Cannot inspect directory '{}'", path.display()),
        )),
    }
}

/// Create directory recursively with `0700` permissions, rejecting symlinks on the target
/// AND on EVERY existing ancestor directory from `/` (or `.`) downward.
pub fn ensure_private_dir(dir: &Path) -> CliResult<()> {
    ensure_no_symlink_ancestors(dir)?;

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CliError::data(format!(
                    "Directory path '{}' must be a real directory, not a symlink or file.",
                    dir.display()
                )));
            }
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot inspect directory '{}'", dir.display()),
            ))
        }
    }

    let mut missing_stack: Vec<&Path> = Vec::new();
    let mut probe = dir;
    loop {
        match fs::symlink_metadata(probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CliError::data(format!(
                        "Ancestor path '{}' must be a real directory, not a symlink or file.",
                        probe.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing_stack.push(probe);
                match probe.parent() {
                    Some(p) if !p.as_os_str().is_empty() => probe = p,
                    _ => break,
                }
            }
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot inspect ancestor directory '{}'", probe.display()),
                ));
            }
        }
    }

    for to_create in missing_stack.into_iter().rev() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(to_create) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot create directory '{}'", to_create.display()),
                ));
            }
        }
        let created_meta = fs::symlink_metadata(to_create).map_err(|e| {
            map_io_error(
                e,
                &format!("Cannot verify created directory '{}'", to_create.display()),
            )
        })?;
        if created_meta.file_type().is_symlink() || !created_meta.file_type().is_dir() {
            return Err(CliError::data(format!(
                "Directory path '{}' resolved to a symlink or non-directory during creation.",
                to_create.display()
            )));
        }
        let _ = fs::set_permissions(to_create, fs::Permissions::from_mode(0o700));
    }

    // Re-verify full ancestor chain via `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW)` after creation.
    ensure_no_symlink_ancestors(dir)?;
    Ok(())
}

/// Safe non-blocking regular-file reader (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` `S_ISREG` + bounded read).
/// Deterministically rejects symlinks, FIFOs (without ever blocking in `open()`!), sockets, devices, directories,
/// symlinked ancestor directories at ANY depth, and oversized files (`> max_bytes`).
pub fn read_regular_file_opt_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> CliResult<Option<Vec<u8>>> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(parent_fd) = open_existing_dir_nofollow(parent)? else {
        return Ok(None);
    };
    let Some(leaf_name) = path.file_name() else {
        return Err(CliError::data(format!(
            "{label} '{}' has no regular file name.",
            path.display()
        )));
    };
    let c_leaf = CString::new(leaf_name.as_bytes()).map_err(|_| {
        CliError::data(format!(
            "{label} '{}' contains an invalid NUL byte.",
            path.display()
        ))
    })?;

    let file = match openat_readonly_nofollow(&parent_fd, &c_leaf) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CliError::data(format!(
                "{label} '{}' must be a regular file, not a symlink.",
                path.display()
            )));
        }
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENXIO | libc::EISDIR)) => {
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
            "{label} '{}' must be a regular file (found FIFO, socket, device, or directory).",
            path.display()
        )));
    }

    // Confirm the opened fd matches the exact regular-file inode inside the `openat`-verified real `parent_fd`.
    let pinned_st = match fstatat_nofollow(&parent_fd, &c_leaf) {
        Ok(st) => st,
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(err) => {
            return Err(map_io_error(
                err,
                &format!(
                    "Cannot verify directory entry for {label} '{}'",
                    path.display()
                ),
            ));
        }
    };
    if !stat_matches_regular_inode(&pinned_st, meta.dev(), meta.ino()) {
        return Err(CliError::data(format!(
            "{label} '{}' changed inode or resolved through a replaced ancestor during open.",
            path.display()
        )));
    }

    if meta.len() > max_bytes as u64 {
        return Err(CliError::data(format!(
            "{label} '{}' exceeds maximum allowed size ({max_bytes} bytes).",
            path.display()
        )));
    }

    // Clear O_NONBLOCK now that `fstat` proved the fd is an ordinary regular file.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
            let _ = libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }

    let cap = (meta.len() as usize).min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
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
            std::io::Error::from(std::io::ErrorKind::NotFound),
            &format!("Cannot find {label} '{}'", path.display()),
        )),
    }
}

/// Fault-injection hook used strictly in automated debug/test fault-injection builds via `AGY_SWITCH_CLI_FAULT_SPEC`.
/// Format: `<stage>:<filename_substr>:<action>` where action is `enospc`, `erofs`, `io`, `corrupt_after_rename`, `corrupt_once`, or `abort`.
/// Compiled out completely (`Ok(())` no-op) in release binaries (`not(any(test, debug_assertions))`).
#[cfg(any(test, debug_assertions))]
pub fn check_fault_injection(stage: &str, target: &Path) -> CliResult<()> {
    let Ok(spec) = std::env::var("AGY_SWITCH_CLI_FAULT_SPEC") else {
        return Ok(());
    };
    for rule in spec.split(';') {
        let parts: Vec<&str> = rule.trim().split(':').collect();
        if parts.len() != 3 {
            continue;
        }
        let (rule_stage, name_match, action) = (parts[0], parts[1], parts[2]);
        let target_str = target.to_string_lossy();
        if rule_stage == stage && (name_match == "*" || target_str.contains(name_match)) {
            match action {
                "enospc" => {
                    return Err(map_io_error(
                        std::io::Error::from_raw_os_error(libc::ENOSPC),
                        &format!("Injected ENOSPC at {stage} for '{}'", target.display()),
                    ));
                }
                "erofs" => {
                    return Err(map_io_error(
                        std::io::Error::from_raw_os_error(libc::EROFS),
                        &format!("Injected EROFS at {stage} for '{}'", target.display()),
                    ));
                }
                "io" => {
                    return Err(CliError::io(
                        "io_error",
                        format!("Injected I/O error at {stage} for '{}'", target.display()),
                    ));
                }
                "corrupt_after_rename" if stage == "after_rename" => {
                    let _ = fs::write(target, b"corrupted-by-fault-injector");
                }
                "corrupt_once" if stage == "after_rename" => {
                    use std::sync::atomic::{AtomicBool, Ordering};
                    static FIRED_ONCE: AtomicBool = AtomicBool::new(false);
                    if !FIRED_ONCE.swap(true, Ordering::SeqCst) {
                        let _ = fs::write(target, b"corrupted-once-by-fault-injector");
                    }
                }
                "abort" => {
                    std::process::exit(137);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Production release no-op: fault-injection hooks and `AGY_SWITCH_CLI_FAULT_SPEC` are compiled out.
#[cfg(not(any(test, debug_assertions)))]
#[inline(always)]
pub fn check_fault_injection(_stage: &str, _target: &Path) -> CliResult<()> {
    Ok(())
}

pub fn map_io_error(err: std::io::Error, context: &str) -> CliError {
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

pub(crate) const DIR_IDENTITY_CHANGED_REASON: &str = "dir_identity_changed";

pub(crate) fn dir_identity_changed_error(context: &str, drift_err: &CliError) -> CliError {
    CliError::partial_commit(
        "recovery_incomplete",
        format!(
            "{context} ({}); refusing disk compensation and preserving switch journal.",
            drift_err.message
        ),
    )
    .with_details(serde_json::json!({
        "reason": DIR_IDENTITY_CHANGED_REASON,
    }))
}

#[cfg(feature = "secret-service-backend")]
pub(crate) fn is_dir_identity_drift_error(err: &CliError) -> bool {
    err.exit_code == crate::error::ExitCode::PartialCommitOrRecovery
        && err
            .details
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(|v| v.as_str())
            == Some(DIR_IDENTITY_CHANGED_REASON)
}

#[derive(Clone, Copy)]
enum AtomicWriteMode<'a> {
    Replace,
    CreateNew,
    PinnedUnder(&'a Path),
}

fn check_leaf_in_dir(
    parent_fd: &OwnedFd,
    c_leaf: &CStr,
    target: &Path,
    allow_existing: bool,
) -> CliResult<()> {
    match fstatat_nofollow(parent_fd, c_leaf) {
        Ok(st) if (st.st_mode & libc::S_IFMT) != libc::S_IFREG => Err(CliError::data(format!(
            "Refusing to write '{}': target exists and is not a regular file (symlink, FIFO, or directory).",
            target.display()
        ))),
        Ok(_) if !allow_existing => Err(CliError::io(
            "target_already_exists",
            format!("Target '{}' already exists.", target.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            Err(CliError::data(format!(
                "Refusing to write '{}': target exists and is not a regular file (symlink, FIFO, or directory).",
                target.display()
            )))
        }
        Err(err) => Err(map_io_error(
            err,
            &format!("Cannot inspect target file '{}'", target.display()),
        )),
    }
}

fn readback_regular_file_pinned(
    parent_fd: &OwnedFd,
    c_leaf: &CStr,
    target: &Path,
    max_bytes: usize,
) -> CliResult<Vec<u8>> {
    let file = match openat_readonly_nofollow(parent_fd, c_leaf) {
        Ok(f) => f,
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
            return Err(CliError::io(
                "readback_missing",
                format!(
                    "Readback verification failed for '{}': file missing immediately after rename.",
                    target.display()
                ),
            ));
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::ENXIO)
            ) =>
        {
            return Err(CliError::io(
                "readback_not_regular_file",
                format!(
                    "Readback verification failed for '{}': target is not a regular file.",
                    target.display()
                ),
            ));
        }
        Err(err) => {
            return Err(map_io_error(
                err,
                &format!("Failed to open '{}' for readback", target.display()),
            ));
        }
    };
    let meta = file.metadata().map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to inspect '{}' during readback", target.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::io(
            "readback_not_regular_file",
            format!(
                "Readback verification failed for '{}': target is not a regular file.",
                target.display()
            ),
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            map_io_error(
                e,
                &format!("Failed to read '{}' during readback", target.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(CliError::io(
            "readback_too_large",
            format!(
                "Readback verification failed for '{}': file exceeded size limit ({} bytes).",
                target.display(),
                max_bytes
            ),
        ));
    }
    Ok(buf)
}

fn commit_temp_noreplace_in_dir(
    parent_fd: &OwnedFd,
    c_tmp: &CStr,
    c_target: &CStr,
    target: &Path,
) -> CliResult<()> {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    let dir_fd = parent_fd.as_raw_fd();
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir_fd,
            c_tmp.as_ptr(),
            dir_fd,
            c_target.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    let exists_err = || {
        CliError::io(
            "target_already_exists",
            format!("Target '{}' already exists.", target.display()),
        )
    };
    match err.raw_os_error() {
        Some(libc::EEXIST) => Err(exists_err()),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => {
            if unsafe { libc::linkat(dir_fd, c_tmp.as_ptr(), dir_fd, c_target.as_ptr(), 0) } == 0 {
                let _ = unlinkat_raw(parent_fd, c_tmp);
                Ok(())
            } else {
                let link_err = std::io::Error::last_os_error();
                if link_err.raw_os_error() == Some(libc::EEXIST) {
                    Err(exists_err())
                } else {
                    Err(map_io_error(
                        link_err,
                        &format!("Failed to atomically create '{}'", target.display()),
                    ))
                }
            }
        }
        _ => Err(map_io_error(
            err,
            &format!("Failed to atomically create '{}'", target.display()),
        )),
    }
}

fn write_atomic_durable_core(
    mode: AtomicWriteMode<'_>,
    target: &Path,
    content: &[u8],
) -> CliResult<()> {
    if let AtomicWriteMode::PinnedUnder(base_dir) = mode {
        ensure_no_symlink_components_under(base_dir, target)?;
    }
    let (parent_dir, leaf, c_leaf) = split_parent_and_leaf(target, "Target path")?;
    let file_name = leaf
        .to_str()
        .ok_or_else(|| CliError::data("Invalid target file name."))?;

    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Err(map_io_error(
            std::io::Error::from(std::io::ErrorKind::NotFound),
            &format!(
                "Parent directory '{}' is not accessible",
                parent_dir.display()
            ),
        ));
    };
    let pinned_id = match mode {
        AtomicWriteMode::PinnedUnder(_) => Some(stat_dir_fd(&parent_fd, parent_dir)?),
        AtomicWriteMode::Replace | AtomicWriteMode::CreateNew => None,
    };

    let allow_existing = !matches!(mode, AtomicWriteMode::CreateNew);
    check_leaf_in_dir(&parent_fd, &c_leaf, target, allow_existing)?;
    check_fault_injection("before_write", target)?;

    let temp_name = format!("{file_name}{OWNED_TMP_MARKER}{}", Uuid::new_v4());
    let temp_path = parent_dir.join(&temp_name);
    let c_tmp = CString::new(temp_name.as_bytes())
        .map_err(|_| CliError::data("Temporary file name contains an invalid NUL byte."))?;

    let mut file = openat_create_excl_0600(&parent_fd, &c_tmp).map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to create temporary file '{}'", temp_path.display()),
        )
    })?;
    let mut tmp_guard = TempUnlinkGuard {
        dir_fd: &parent_fd,
        c_name: &c_tmp,
        armed: true,
    };

    file.write_all(content).map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to write temporary file '{}'", temp_path.display()),
        )
    })?;
    check_fault_injection("before_fsync", target)?;
    file.sync_all().map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to fsync temporary file '{}'", temp_path.display()),
        )
    })?;
    drop(file);

    check_fault_injection("before_rename", target)?;

    match mode {
        AtomicWriteMode::PinnedUnder(_) => {
            let (dir_dev, dir_ino) = pinned_id.unwrap();
            verify_pinned_or_drift(
                parent_dir,
                dir_dev,
                dir_ino,
                "Parent directory identity changed before atomic rename",
            )?;
            check_leaf_in_dir(&parent_fd, &c_leaf, target, true)?;
            renameat_raw(&parent_fd, &c_tmp, &c_leaf).map_err(|err| {
                map_io_error(
                    err,
                    &format!("Failed to atomically replace '{}'", target.display()),
                )
            })?;
        }
        AtomicWriteMode::Replace => {
            renameat_raw(&parent_fd, &c_tmp, &c_leaf).map_err(|err| {
                map_io_error(
                    err,
                    &format!("Failed to atomically replace '{}'", target.display()),
                )
            })?;
        }
        AtomicWriteMode::CreateNew => {
            commit_temp_noreplace_in_dir(&parent_fd, &c_tmp, &c_leaf, target)?;
        }
    }
    tmp_guard.armed = false;

    check_fault_injection("sync_parent_dir", target)?;
    fsync_pinned_dir_fd(&parent_fd, parent_dir)?;
    if let Some((dir_dev, dir_ino)) = pinned_id {
        verify_pinned_or_drift(
            parent_dir,
            dir_dev,
            dir_ino,
            "Parent directory identity changed after atomic rename",
        )?;
    }

    check_fault_injection("after_rename", target)?;

    let max_rb = content.len().max(MAX_STORE_FILE_BYTES);
    let actual = readback_regular_file_pinned(&parent_fd, &c_leaf, target, max_rb)?;
    if actual != content {
        return Err(CliError::io(
            "readback_mismatch",
            format!(
                "Readback verification mismatch for '{}' (expected {} bytes, got {} bytes).",
                target.display(),
                content.len(),
                actual.len()
            ),
        ));
    }

    if let Some((dir_dev, dir_ino)) = pinned_id {
        verify_pinned_or_drift(
            parent_dir,
            dir_dev,
            dir_ino,
            "Parent directory identity changed during atomic readback",
        )?;
    }

    Ok(())
}

/// Durable single-file atomic replacement anchored to one verified parent directory FD
/// (`O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) with directory-identity drift detection
/// (`exit 7`, `reason = "dir_identity_changed"`).
pub fn write_atomic_durable_pinned_under(
    base_dir: &Path,
    target: &Path,
    content: &[u8],
) -> CliResult<()> {
    write_atomic_durable_core(AtomicWriteMode::PinnedUnder(base_dir), target, content)
}

/// Durable single-file atomic write (`0600`, `O_NOFOLLOW`, dual `fsync`, readback verification).
pub fn write_atomic_durable(target: &Path, content: &[u8]) -> CliResult<()> {
    write_atomic_durable_core(AtomicWriteMode::Replace, target, content)
}

/// Durable single-file atomic write that never replaces an existing target path (`RENAME_NOREPLACE`
/// with `linkat` + `unlinkat` fallback on `ENOSYS`/`EINVAL`/`EOPNOTSUPP`, returning
/// `error_code == "target_already_exists"` on `EEXIST`).
pub fn write_atomic_durable_create_new(target: &Path, content: &[u8]) -> CliResult<()> {
    write_atomic_durable_core(AtomicWriteMode::CreateNew, target, content)
}

pub(crate) fn stat_dir_fd(dir_fd: &OwnedFd, dir_path: &Path) -> CliResult<(u64, u64)> {
    let st = fstat_fd(dir_fd).map_err(|err| {
        map_io_error(
            err,
            &format!("Cannot stat directory '{}'", dir_path.display()),
        )
    })?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(CliError::data(format!(
            "Directory path '{}' must be a real directory.",
            dir_path.display()
        )));
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino as u64))
}

pub(crate) fn fsync_pinned_dir_fd(dir_fd: &OwnedFd, dir_path: &Path) -> CliResult<()> {
    let rd_fd = openat_dir_readonly(dir_fd).map_err(|err| {
        map_io_error(
            err,
            &format!(
                "Failed to open directory '{}' for fsync",
                dir_path.display()
            ),
        )
    })?;
    fs::File::from(rd_fd).sync_all().map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to fsync directory '{}'", dir_path.display()),
        )
    })
}

pub(crate) fn verify_dir_still_pinned(
    dir_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> CliResult<()> {
    let Some(reopened) = open_existing_dir_nofollow(dir_path)? else {
        return Err(CliError::data(format!(
            "Directory '{}' disappeared during operation.",
            dir_path.display()
        )));
    };
    let (cur_dev, cur_ino) = stat_dir_fd(&reopened, dir_path)?;
    if (cur_dev, cur_ino) != (expected_dev, expected_ino) {
        return Err(CliError::data(format!(
            "Directory '{}' changed inode or resolved through a replaced ancestor.",
            dir_path.display()
        )));
    }
    Ok(())
}

/// Remove a regular file strictly through an `openat`-pinned parent directory handle,
/// propagating parent directory `fsync` errors (even when the target was already unlinked in dcache!)
/// so post-removal absence is durably confirmed on stable storage.
pub fn remove_regular_file_durable_under(
    base_dir: &Path,
    target: &Path,
    label: &str,
) -> CliResult<bool> {
    ensure_no_symlink_components_under(base_dir, target)?;
    let (parent_dir, _, c_leaf) = split_parent_and_leaf(target, label)?;

    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Ok(false);
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&parent_fd, parent_dir)?;

    let mut removed = false;
    match fstatat_nofollow(&parent_fd, &c_leaf) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(CliError::data(format!(
                    "Refusing to remove non-regular {label} '{}'.",
                    target.display()
                )));
            }
            verify_pinned_or_drift(
                parent_dir,
                dir_dev,
                dir_ino,
                "Parent directory identity changed before atomic removal",
            )?;
            match unlinkat_raw(&parent_fd, &c_leaf) {
                Ok(()) => removed = true,
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                Err(err) => {
                    return Err(map_io_error(
                        err,
                        &format!("Failed to remove {label} '{}'", target.display()),
                    ));
                }
            }
        }
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Err(CliError::data(format!(
                "Refusing to remove non-regular {label} '{}'.",
                target.display()
            )));
        }
        Err(err) => {
            return Err(map_io_error(
                err,
                &format!("Cannot inspect {label} '{}'", target.display()),
            ));
        }
    }

    verify_pinned_or_drift(
        parent_dir,
        dir_dev,
        dir_ino,
        "Parent directory identity changed after atomic removal",
    )?;
    check_fault_injection("sync_parent_dir", target)?;
    fsync_pinned_dir_fd(&parent_fd, parent_dir)?;

    match fstatat_nofollow(&parent_fd, &c_leaf) {
        Ok(_) => Err(CliError::io(
            "remove_readback_present",
            format!("{label} '{}' still exists after removal.", target.display()),
        )),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(removed),
        Err(err) => Err(map_io_error(
            err,
            &format!("Cannot verify removal of {label} '{}'", target.display()),
        )),
    }
}

/// Best-effort, non-overwriting restoration of a regular `0600` file via an `openat`-pinned
/// parent directory handle (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
///
/// Used when `remove_regular_file_durable_under` already unlinked a recovery journal in dcache
/// before a subsequent parent-directory `fsync` failure: re-creating the missing journal file
/// without requiring the failing parent-directory `fsync` keeps a visible recovery entry for
/// subsequent retries, while `O_EXCL` guarantees it never overwrites an existing or concurrent file.
/// Returns `Ok(true)` if the file already exists or was recreated cleanly.
pub fn restore_regular_file_if_absent_under(
    base_dir: &Path,
    target: &Path,
    bytes: &[u8],
    label: &str,
) -> CliResult<bool> {
    ensure_no_symlink_components_under(base_dir, target)?;
    let (parent_dir, _, c_leaf) = split_parent_and_leaf(target, label)?;

    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Ok(false);
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&parent_fd, parent_dir)?;
    verify_dir_still_pinned(parent_dir, dir_dev, dir_ino)?;

    let mut file = match openat_create_excl_0600(&parent_fd, &c_leaf) {
        Ok(f) => f,
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => return Ok(true),
        Err(err) => {
            return Err(map_io_error(
                err,
                &format!("Failed to restore {label} '{}'", target.display()),
            ));
        }
    };
    let mut guard = TempUnlinkGuard {
        dir_fd: &parent_fd,
        c_name: &c_leaf,
        armed: true,
    };
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            map_io_error(
                e,
                &format!(
                    "Failed to enforce 0600 permissions on restored {label} '{}'",
                    target.display()
                ),
            )
        })?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            map_io_error(
                e,
                &format!("Failed to write restored {label} '{}'", target.display()),
            )
        })?;
    guard.armed = false;
    Ok(true)
}

/// Confirm that already-updated entries inside `parent_dir` (and each target path) pass symlink
/// safety checks and `sync_parent_dir` durability confirmation via a pinned directory handle.
pub fn confirm_dir_entries_durable_under(
    base_dir: &Path,
    parent_dir: &Path,
    targets: &[&Path],
) -> CliResult<()> {
    ensure_no_symlink_components_under(base_dir, parent_dir)?;
    for target in targets {
        ensure_no_symlink_components_under(base_dir, target)?;
    }
    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Err(CliError::io(
            "io_error",
            format!(
                "Parent directory '{}' does not exist while confirming durability.",
                parent_dir.display()
            ),
        ));
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&parent_fd, parent_dir)?;
    for target in targets {
        check_fault_injection("sync_parent_dir", target)?;
    }
    verify_dir_still_pinned(parent_dir, dir_dev, dir_ino)?;
    fsync_pinned_dir_fd(&parent_fd, parent_dir)?;
    Ok(())
}

/// Confirm via ONE pinned parent directory FD that `target` is a real regular file, read its
/// bounded bytes from that opened descriptor, durably sync BOTH the file descriptor and its pinned
/// parent directory (`sync_parent_dir` + `fsync_pinned_dir_fd`), and verify neither the directory
/// identity nor the directory entry's `(dev, ino)` drifted during confirmation.
pub fn confirm_regular_file_and_parent_durable_under(
    base_dir: &Path,
    target: &Path,
    max_bytes: usize,
    label: &str,
) -> CliResult<Vec<u8>> {
    ensure_no_symlink_components_under(base_dir, target)?;
    let (parent_dir, _, c_leaf) = split_parent_and_leaf(target, label)?;

    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Err(map_io_error(
            std::io::Error::from(std::io::ErrorKind::NotFound),
            &format!(
                "Parent directory '{}' for {label} is not accessible",
                parent_dir.display()
            ),
        ));
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&parent_fd, parent_dir)?;

    let file = match openat_readonly_nofollow(&parent_fd, &c_leaf) {
        Ok(f) => f,
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ELOOP | libc::ENOTDIR | libc::ENXIO)
            ) =>
        {
            return Err(CliError::data(format!(
                "Refusing to sync non-regular {label} '{}'.",
                target.display()
            )));
        }
        Err(err) => {
            return Err(map_io_error(
                err,
                &format!(
                    "Cannot open {label} '{}' for durability sync",
                    target.display()
                ),
            ));
        }
    };
    let meta = file.metadata().map_err(|e| {
        map_io_error(
            e,
            &format!(
                "Cannot inspect {label} '{}' for durability sync",
                target.display()
            ),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::data(format!(
            "Refusing to sync non-regular {label} '{}'.",
            target.display()
        )));
    }
    let (file_dev, file_ino) = (meta.dev(), meta.ino());

    let mut buf = Vec::new();
    file.try_clone()
        .map_err(|e| map_io_error(e, &format!("Cannot read {label} '{}'", target.display())))?
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| map_io_error(e, &format!("Cannot read {label} '{}'", target.display())))?;
    if buf.len() > max_bytes {
        return Err(CliError::data(format!(
            "{label} '{}' exceeded maximum size ({max_bytes} bytes).",
            target.display()
        )));
    }

    file.sync_all().map_err(|e| {
        map_io_error(
            e,
            &format!("Failed to fsync {label} '{}'", target.display()),
        )
    })?;
    drop(file);

    let check_leaf_same_inode = || -> CliResult<()> {
        let st = fstatat_nofollow(&parent_fd, &c_leaf).map_err(|err| {
            map_io_error(
                err,
                &format!(
                    "Cannot verify {label} '{}' entry after sync",
                    target.display()
                ),
            )
        })?;
        if !stat_matches_regular_inode(&st, file_dev, file_ino) {
            return Err(CliError::partial_commit(
                "recovery_incomplete",
                format!(
                    "{label} '{}' changed identity during durability confirmation; switch journal preserved.",
                    target.display()
                ),
            ));
        }
        Ok(())
    };

    check_leaf_same_inode()?;
    verify_pinned_or_drift(
        parent_dir,
        dir_dev,
        dir_ino,
        "Parent directory identity changed before durability sync",
    )?;
    check_fault_injection("sync_parent_dir", target)?;
    fsync_pinned_dir_fd(&parent_fd, parent_dir)?;
    check_leaf_same_inode()?;
    verify_pinned_or_drift(
        parent_dir,
        dir_dev,
        dir_ino,
        "Parent directory identity changed after durability sync",
    )?;

    Ok(buf)
}

/// Confirm via pinned `openat`/`fstatat(AT_SYMLINK_NOFOLLOW)` and parent directory `fsync` that
/// `target` is absent without unlinking any newly appeared file.
pub fn confirm_file_absent_and_parent_durable_under(
    base_dir: &Path,
    target: &Path,
    label: &str,
) -> CliResult<()> {
    ensure_no_symlink_components_under(base_dir, target)?;
    let (parent_dir, _, c_leaf) = split_parent_and_leaf(target, label)?;

    let Some(parent_fd) = open_existing_dir_nofollow(parent_dir)? else {
        return Ok(());
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&parent_fd, parent_dir)?;

    let check_absent = |present_msg: &str, err_verb: &str| -> CliResult<()> {
        match fstatat_nofollow(&parent_fd, &c_leaf) {
            Ok(_) => Err(CliError::partial_commit(
                "recovery_incomplete",
                format!("{label} '{}' {present_msg}", target.display()),
            )),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                Err(CliError::data(format!(
                    "Refusing to traverse non-regular {label} '{}'.",
                    target.display()
                )))
            }
            Err(err) => Err(map_io_error(
                err,
                &format!("Cannot {err_verb} {label} '{}'", target.display()),
            )),
        }
    };

    check_absent(
        "is present on disk while confirming absence durability; journal preserved.",
        "inspect",
    )?;
    verify_dir_still_pinned(parent_dir, dir_dev, dir_ino)?;
    check_fault_injection("sync_parent_dir", target)?;
    fsync_pinned_dir_fd(&parent_fd, parent_dir)?;
    check_absent(
        "appeared concurrently during parent directory sync; journal preserved.",
        "verify absence of",
    )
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

/// Full durability preflight for a pinned directory matching the real persistence protocol:
/// create (`O_CREAT | O_EXCL | O_NOFOLLOW`) -> write -> file `sync_all` -> atomic `renameat`
/// -> parent dir `fsync` -> `unlinkat` (error-propagating) -> parent dir `fsync`.
pub(crate) fn verify_dir_writable_and_durable_nofollow(dir: &Path) -> CliResult<()> {
    let Some(dir_fd) = open_existing_dir_nofollow(dir)? else {
        return Err(CliError::io(
            "io_error",
            format!("Store directory '{}' does not exist.", dir.display()),
        ));
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&dir_fd, dir)?;

    let probe_a_name = format!(".write-probe-a{OWNED_TMP_MARKER}{}", Uuid::new_v4());
    let probe_b_name = format!(".write-probe-b{OWNED_TMP_MARKER}{}", Uuid::new_v4());
    let probe_b_path = dir.join(&probe_b_name);
    let c_a = CString::new(probe_a_name.as_bytes())
        .map_err(|_| CliError::data("Invalid write probe filename."))?;
    let c_b = CString::new(probe_b_name.as_bytes())
        .map_err(|_| CliError::data("Invalid write probe filename."))?;

    let mut file_a = openat_create_excl_0600(&dir_fd, &c_a).map_err(|err| {
        map_io_error(
            err,
            &format!("Store directory '{}' is not writable", dir.display()),
        )
    })?;
    let mut guard_a = TempUnlinkGuard {
        dir_fd: &dir_fd,
        c_name: &c_a,
        armed: true,
    };
    file_a
        .write_all(b"ok")
        .and_then(|()| file_a.sync_all())
        .map_err(|e| {
            map_io_error(
                e,
                &format!(
                    "Store directory '{}' failed durability probe",
                    dir.display()
                ),
            )
        })?;
    drop(file_a);

    verify_dir_still_pinned(dir, dir_dev, dir_ino)?;
    renameat_raw(&dir_fd, &c_a, &c_b).map_err(|err| {
        map_io_error(
            err,
            &format!(
                "Store directory '{}' failed atomic rename probe",
                dir.display()
            ),
        )
    })?;
    guard_a.armed = false;

    let sync_after_rename = check_fault_injection("sync_parent_dir", &probe_b_path)
        .and_then(|()| fsync_pinned_dir_fd(&dir_fd, dir));
    let unlink_err = unlinkat_raw(&dir_fd, &c_b).err();

    sync_after_rename?;
    if let Some(err) = unlink_err {
        return Err(map_io_error(
            err,
            &format!(
                "Store directory '{}' failed probe cleanup unlink",
                dir.display()
            ),
        ));
    }

    verify_dir_still_pinned(dir, dir_dev, dir_ino)?;
    fsync_pinned_dir_fd(&dir_fd, dir)?;
    Ok(())
}

/// Clean ONLY expired temporary files demonstrably owned by `agy-switch-cli`
/// (`<target_prefix>.tmp.agy-switch-cli.<uuid>`) strictly through an `openat`-pinned directory FD,
/// propagating unlink and parent directory `fsync` errors instead of swallowing them.
/// MUST ONLY be called while holding the corresponding write lock (`ActiveSlotLock` or `StoreWriteLock`).
pub fn cleanup_owned_orphan_temp_files_pinned(
    dir: &Path,
    allowed_target_prefix: Option<&str>,
    max_age: Duration,
) -> CliResult<usize> {
    let Some(dir_fd) = open_existing_dir_nofollow(dir)? else {
        return Ok(0);
    };
    let (dir_dev, dir_ino) = stat_dir_fd(&dir_fd, dir)?;

    let rd_fd = openat_dir_readonly(&dir_fd).map_err(|err| {
        map_io_error(
            err,
            &format!("Cannot open directory '{}' for reading", dir.display()),
        )
    })?;
    let rd_raw = std::os::fd::IntoRawFd::into_raw_fd(rd_fd);
    let dir_ptr = unsafe { libc::fdopendir(rd_raw) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::close(rd_raw);
        }
        return Err(map_io_error(
            err,
            &format!("Cannot iterate directory '{}'", dir.display()),
        ));
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::closedir(self.0);
            }
        }
    }
    let _dir_guard = DirGuard(dir_ptr);

    let mut owned_names: Vec<CString> = Vec::new();
    loop {
        let ent = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(dir_ptr)
        };
        if ent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(map_io_error(
                    err,
                    &format!("Failed reading directory '{}'", dir.display()),
                ));
            }
            break;
        }
        let raw_name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if !is_single_normal_filename(raw_name) {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            continue;
        };
        if !is_owned_temp_filename(name_str, allowed_target_prefix) {
            continue;
        }
        if let Ok(cname) = CString::new(raw_name) {
            owned_names.push(cname);
        }
    }
    drop(_dir_guard);

    let now = SystemTime::now();
    let mut removed = 0usize;
    for c_name in owned_names {
        let st = match fstatat_nofollow(&dir_fd, &c_name) {
            Ok(st) => st,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(err) => {
                return Err(map_io_error(
                    err,
                    &format!("Cannot inspect temporary file in '{}'", dir.display()),
                ));
            }
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            continue;
        }
        #[allow(clippy::unnecessary_cast)]
        let is_expired = max_age.is_zero()
            || (st.st_mtime >= 0
                && UNIX_EPOCH
                    .checked_add(Duration::new(
                        st.st_mtime as u64,
                        (st.st_mtime_nsec as i64).clamp(0, 999_999_999) as u32,
                    ))
                    .and_then(|mt| now.duration_since(mt).ok())
                    .is_some_and(|age| age >= max_age));
        if !is_expired {
            continue;
        }
        verify_dir_still_pinned(dir, dir_dev, dir_ino)?;
        match unlinkat_raw(&dir_fd, &c_name) {
            Ok(()) => removed += 1,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
            Err(err) => {
                return Err(map_io_error(
                    err,
                    &format!(
                        "Failed to remove orphan temporary file in '{}'",
                        dir.display()
                    ),
                ));
            }
        }
    }

    if removed > 0 {
        verify_dir_still_pinned(dir, dir_dev, dir_ino)?;
        check_fault_injection("sync_parent_dir", &dir.join(OWNED_TMP_MARKER))?;
        fsync_pinned_dir_fd(&dir_fd, dir)?;
    }

    Ok(removed)
}

/// Best-effort wrapper for internal private store maintenance (still restricted strictly to
/// expired `agy-switch-cli`-owned temporary files via pinned directory FD).
pub fn cleanup_orphan_temp_files(dir: &Path, max_age: Duration) -> usize {
    cleanup_owned_orphan_temp_files_pinned(dir, None, max_age).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_symlink_fifo_and_symlink_parent_without_modifying_or_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("real.txt");
        fs::write(&original, b"keep-me").unwrap();

        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        let err = write_atomic_durable(&link, b"overwrite").unwrap_err();
        assert!(err.message.contains("not a regular file"));
        assert_eq!(fs::read(&original).unwrap(), b"keep-me");
        assert!(link.is_symlink());

        let subdir = tmp.path().join("subdir");
        fs::create_dir(&subdir).unwrap();
        let err2 = write_atomic_durable(&subdir, b"overwrite").unwrap_err();
        assert!(err2.message.contains("not a regular file"));
        assert!(subdir.is_dir());

        // Symlinked parent directory MUST be rejected on both write and read!
        let real_dir = tmp.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let symlink_parent = tmp.path().join("symlink_parent");
        std::os::unix::fs::symlink(&real_dir, &symlink_parent).unwrap();
        assert!(write_atomic_durable(&symlink_parent.join("victim.json"), b"{}").is_err());
        assert!(!real_dir.join("victim.json").exists());
        assert!(ensure_private_dir(&symlink_parent.join("nested")).is_err());

        // FIFO MUST be rejected immediately without blocking even with zero writers!
        let fifo_path = tmp.path().join("pipe.json");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_read_err =
            read_regular_file_bounded(&fifo_path, MAX_STORE_FILE_BYTES, "Test file").unwrap_err();
        assert!(fifo_read_err.message.contains("regular file"));
        let fifo_write_err = write_atomic_durable(&fifo_path, b"{}").unwrap_err();
        assert!(fifo_write_err.message.contains("not a regular file"));
    }

    #[test]
    fn enforces_0600_permissions_and_leaves_zero_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("secret.json");
        write_atomic_durable(&target, b"{\"v\":1}").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic_durable(&target, b"{\"v\":2}").unwrap();
        let mode2 = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o600);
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

        for round in 0..12 {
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
                pair => panic!("round {round}: expected one winner and one target_already_exists, got {pair:?}"),
            }
        }

        let names: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 12);
        assert!(names.iter().all(|n| !n.contains(OWNED_TMP_MARKER)));

        let existing = tmp.path().join("existing.json");
        write_atomic_durable(&existing, b"original-bytes").unwrap();
        let err = write_atomic_durable_create_new(&existing, b"new-bytes").unwrap_err();
        assert_eq!(err.error_code, "target_already_exists");
        assert_eq!(fs::read(&existing).unwrap(), b"original-bytes");

        // Direct commit_temp_noreplace_in_dir check past preflight.
        let dir_fd = open_existing_dir_nofollow(tmp.path()).unwrap().unwrap();
        let temp_name = format!("existing.json{OWNED_TMP_MARKER}race");
        let temp_path = tmp.path().join(&temp_name);
        fs::write(&temp_path, b"raced-loser-bytes").unwrap();
        let c_tmp = CString::new(temp_name.as_bytes()).unwrap();
        let commit_err =
            commit_temp_noreplace_in_dir(&dir_fd, &c_tmp, c"existing.json", &existing).unwrap_err();
        let _ = fs::remove_file(&temp_path);
        assert_eq!(commit_err.error_code, "target_already_exists");
        assert_eq!(fs::read(&existing).unwrap(), b"original-bytes");
    }

    #[test]
    fn pinned_write_enforces_0600_rejects_nonregular_leaf_and_detects_dir_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let gemini = home.join(".gemini");
        fs::create_dir_all(&gemini).unwrap();
        let target = gemini.join("jetski-standalone-oauth-token");

        write_atomic_durable_pinned_under(&home, &target, b"{\"v\":1}").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":1}");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_atomic_durable_pinned_under(&home, &target, b"{\"v\":2}").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"v\":2}");

        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"keep-outside").unwrap();
        let link_leaf = gemini.join("link-slot");
        std::os::unix::fs::symlink(&outside, &link_leaf).unwrap();
        let fifo_leaf = gemini.join("fifo-slot");
        let c_fifo = CString::new(fifo_leaf.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let dir_leaf = gemini.join("dir-slot");
        fs::create_dir(&dir_leaf).unwrap();

        for bad in [&link_leaf, &fifo_leaf, &dir_leaf] {
            let err = write_atomic_durable_pinned_under(&home, bad, b"bad").unwrap_err();
            assert_eq!(err.error_code, "data_error");
        }
        assert_eq!(fs::read(&outside).unwrap(), b"keep-outside");

        let sym_home = tmp.path().join("sym-home");
        fs::create_dir_all(&sym_home).unwrap();
        let sym_gemini = sym_home.join(".gemini");
        std::os::unix::fs::symlink(&gemini, &sym_gemini).unwrap();
        let err_parent = write_atomic_durable_pinned_under(
            &sym_home,
            &sym_gemini.join("jetski-standalone-oauth-token"),
            b"bad",
        )
        .unwrap_err();
        assert_eq!(err_parent.error_code, "data_error");

        // Direct directory-identity drift check (without production test hooks).
        let pinned_fd = open_existing_dir_nofollow(&gemini).unwrap().unwrap();
        let (dev, ino) = stat_dir_fd(&pinned_fd, &gemini).unwrap();
        verify_pinned_or_drift(&gemini, dev, ino, "unchanged").unwrap();
        let swapped_old = home.join(".gemini.old");
        fs::rename(&gemini, &swapped_old).unwrap();
        fs::create_dir(&gemini).unwrap();
        let drift_err = verify_pinned_or_drift(&gemini, dev, ino, "swapped").unwrap_err();
        assert_eq!(
            drift_err.exit_code,
            crate::error::ExitCode::PartialCommitOrRecovery
        );
        assert_eq!(drift_err.error_code, "recovery_incomplete");
        assert_eq!(
            drift_err
                .details
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(|v| v.as_str()),
            Some(DIR_IDENTITY_CHANGED_REASON)
        );
    }
}
