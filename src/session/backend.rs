use crate::error::{CliError, CliResult};
use crate::paths::{HeadlessPaths, SlotKind};
use crate::session::payload::{
    bytes_sha256_hex, extract_session_token_from_bytes, parse_session_payload_bytes,
    ExtractedSessionToken, ParsedSessionPayload,
};
use crate::store::fs_atomic::{
    is_single_normal_filename, map_io_error, read_regular_file_opt_bounded, remove_file_durable,
    write_atomic_durable, MAX_STORE_FILE_BYTES,
};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum SlotInspectState {
    /// Session directory does not exist yet.
    Uninitialized,
    /// Session directory exists, active credential file/item does not exist.
    AbsentInInitializedDir,
    /// Valid regular file or keyring secret parsed cleanly.
    Present(ParsedSessionPayload),
    /// Invalid JSON, symlink, directory obstruction, or conflicting keyring collections.
    Corrupt(String),
    /// Permission, locked keyring, timeout, or backend inspection failure.
    Unverified(String),
}

impl SlotInspectState {
    pub fn raw_digest(&self) -> Option<&str> {
        match self {
            Self::Present(p) => Some(p.raw_digest.as_str()),
            _ => None,
        }
    }

    pub fn is_absent_clean(&self) -> bool {
        matches!(self, Self::Uninitialized | Self::AbsentInInitializedDir)
    }
}

/// Read-only multi-replica state used by journal diagnosis and reconciliation.
#[derive(Debug, Clone)]
pub struct BackendReplicaInspection {
    pub backend_name: &'static str,
    pub uses_keyring: bool,
    pub uses_file: bool,
    pub keyring: Option<SlotInspectState>,
    pub keyring_all_collections_uniform: bool,
    pub file: SlotInspectState,
}

impl BackendReplicaInspection {
    /// Project effective slot precedence without extra I/O:
    /// `keyring` -> keyring only; `dual` -> keyring unless cleanly absent, then `file`; `file` -> `file`.
    pub fn effective_slot_state(&self) -> &SlotInspectState {
        if self.uses_keyring {
            if let Some(ref kr) = self.keyring {
                if !self.uses_file || !kr.is_absent_clean() {
                    return kr;
                }
            }
        }
        &self.file
    }
}

/// Pre-switch replica byte snapshots held strictly in memory while `L1` is locked.
pub struct BackendPreWriteSnapshot {
    pub backend_name: &'static str,
    pub uses_keyring: bool,
    pub uses_file: bool,
    pub keyring_bytes: Option<Vec<u8>>,
    pub keyring_uniform: bool,
    pub file_bytes: Option<Vec<u8>>,
}

impl BackendPreWriteSnapshot {
    /// Raw bytes of the single effective active slot (`keyring` when present & uniform, else `file`).
    pub fn effective_slot_bytes(&self) -> Option<&[u8]> {
        if self.uses_keyring {
            if !self.keyring_uniform {
                return None;
            }
            if let Some(ref kr) = self.keyring_bytes {
                return Some(kr.as_slice());
            }
        }
        self.uses_file
            .then_some(self.file_bytes.as_deref())
            .flatten()
    }

    pub fn keyring_digest(&self) -> Option<String> {
        self.uses_keyring
            .then_some(self.keyring_bytes.as_deref())
            .flatten()
            .map(bytes_sha256_hex)
    }

    pub fn file_digest(&self) -> Option<String> {
        self.uses_file
            .then_some(self.file_bytes.as_deref())
            .flatten()
            .map(bytes_sha256_hex)
    }
}

pub trait CredentialBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn uses_keyring(&self) -> bool;
    fn uses_file(&self) -> bool {
        true
    }
    /// Pure read-only effective identity inspection with zero unlock/activation/write side effects.
    fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState;
    /// Pure read-only inspection of all replicas managed by this backend.
    fn inspect_replicas(&self, paths: &HeadlessPaths) -> BackendReplicaInspection {
        BackendReplicaInspection {
            backend_name: self.name(),
            uses_keyring: self.uses_keyring(),
            uses_file: self.uses_file(),
            keyring: None,
            keyring_all_collections_uniform: true,
            file: self.inspect_slot(paths),
        }
    }
    /// Validate active slot directory is initialized and return effective raw bytes before write.
    fn snapshot_before_write(&self, paths: &HeadlessPaths) -> CliResult<Option<Vec<u8>>>;
    /// Capture pre-write snapshots of all replicas managed by this backend.
    fn snapshot_replicas_before_write(
        &self,
        paths: &HeadlessPaths,
    ) -> CliResult<BackendPreWriteSnapshot> {
        Ok(BackendPreWriteSnapshot {
            backend_name: self.name(),
            uses_keyring: false,
            uses_file: self.uses_file(),
            keyring_bytes: None,
            keyring_uniform: true,
            file_bytes: self.snapshot_before_write(paths)?,
        })
    }
    /// Atomically replace active slot payload (caller MUST hold `L1` `ActiveSlotLock`).
    fn write_slot(&self, paths: &HeadlessPaths, payload: &str) -> CliResult<()>;
    /// Remove active slot file/items (caller MUST hold `L1` `ActiveSlotLock`).
    fn remove_slot(&self, paths: &HeadlessPaths) -> CliResult<()>;
    /// Read raw credential bytes from system keyring when applicable.
    fn read_raw_keyring_secret(&self) -> CliResult<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Return a keyring-only view bound to the same local D-Bus socket when reconciling a `keyring` journal.
    fn keyring_only_view(&self) -> Option<Box<dyn CredentialBackend>> {
        None
    }
}

/// Default headless file session backend (`antigravity-oauth-token` / `jetski-standalone-oauth-token`).
#[derive(Debug, Clone, Default)]
pub struct FileSessionBackend;

impl FileSessionBackend {
    pub(crate) fn ensure_slot_dir_initialized(paths: &HeadlessPaths) -> CliResult<()> {
        let slot_label = paths.slot_kind.display_name();
        match fs::symlink_metadata(&paths.active_slot_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => Ok(()),
            Ok(_) => Err(CliError::data(format!(
                "The {slot_label} session directory '{}' must be a real directory, not a file or symlink.",
                paths.active_slot_dir.display()
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CliError::env_not_ready(
                "agy_uninitialized",
                if paths.slot_kind.is_app() {
                    format!(
                        "No initialized Antigravity App session directory found at '{}'. Launch Antigravity App once to initialize its directory before switching accounts.",
                        paths.active_slot_dir.display()
                    )
                } else {
                    format!(
                        "No initialized agy CLI session directory found at '{}'. Launch `agy` once to initialize its directory before switching accounts.",
                        paths.active_slot_dir.display()
                    )
                },
            )),
            Err(e) => Err(map_io_error(
                e,
                &format!(
                    "Cannot inspect {slot_label} session directory '{}'",
                    paths.active_slot_dir.display()
                ),
            )),
        }
    }
}

impl CredentialBackend for FileSessionBackend {
    fn name(&self) -> &'static str {
        "file"
    }

    fn uses_keyring(&self) -> bool {
        false
    }

    fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
        match fs::symlink_metadata(&paths.active_slot_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
            Ok(_) => {
                return SlotInspectState::Corrupt(format!(
                    "'{}' is not a real directory.",
                    paths.active_slot_dir.display()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return SlotInspectState::Uninitialized
            }
            Err(e) => {
                return SlotInspectState::Unverified(format!(
                    "Cannot inspect '{}': {e}",
                    paths.active_slot_dir.display()
                ))
            }
        }
        match read_regular_file_opt_bounded(
            &paths.active_slot_file,
            MAX_STORE_FILE_BYTES,
            "Active session file",
        ) {
            Ok(Some(bytes)) => match parse_session_payload_bytes(&bytes) {
                Ok(parsed) => SlotInspectState::Present(parsed),
                Err(reason) => SlotInspectState::Corrupt(reason),
            },
            Ok(None) => SlotInspectState::AbsentInInitializedDir,
            Err(e) if e.error_code == "data_error" => SlotInspectState::Corrupt(e.message),
            Err(e) => SlotInspectState::Unverified(e.message),
        }
    }

    fn snapshot_before_write(&self, paths: &HeadlessPaths) -> CliResult<Option<Vec<u8>>> {
        Self::ensure_slot_dir_initialized(paths)?;
        read_regular_file_opt_bounded(
            &paths.active_slot_file,
            MAX_STORE_FILE_BYTES,
            "Active session file",
        )
    }

    fn write_slot(&self, paths: &HeadlessPaths, payload: &str) -> CliResult<()> {
        Self::ensure_slot_dir_initialized(paths)?;
        write_atomic_durable(&paths.active_slot_file, payload.as_bytes())
    }

    fn remove_slot(&self, paths: &HeadlessPaths) -> CliResult<()> {
        let _ = remove_file_durable(&paths.active_slot_file, "active session file")?;
        Ok(())
    }
}

fn percent_decode_dbus_value(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = if bytes[i] == b'%' {
            let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
            i += 3;
            ((hi << 4) | lo) as u8
        } else {
            let cur = bytes[i];
            i += 1;
            cur
        };
        if b == 0 {
            return None;
        }
        out.push(b);
    }
    Some(out)
}

fn is_valid_unix_socket_path(path: &Path) -> bool {
    let raw = path.as_os_str().as_bytes();
    raw.len() >= 2
        && raw.starts_with(b"/")
        && !raw.ends_with(b"/")
        && !raw.contains(&0)
        && path != Path::new("/dev/null")
        && raw[1..]
            .split(|&b| b == b'/')
            .all(is_single_normal_filename)
}

fn extract_dbus_socket_candidates_from_address_str(addr: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in addr.trim().split(';') {
        let Some(opts) = entry.trim().strip_prefix("unix:") else {
            continue;
        };
        let mut path_val = None;
        let mut ok = true;
        for kv in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match kv.split_once('=') {
                Some(("path", val)) => match percent_decode_dbus_value(val) {
                    Some(decoded) => path_val = Some(PathBuf::from(OsStr::from_bytes(&decoded))),
                    None => {
                        ok = false;
                        break;
                    }
                },
                Some(("guid", _)) => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            if let Some(cand) = path_val.filter(|p| is_valid_unix_socket_path(p)) {
                out.push(cand);
            }
        }
    }
    out
}

fn extract_candidate_dbus_socket_paths() -> Vec<PathBuf> {
    if let Some(addr) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        return addr
            .to_str()
            .map(extract_dbus_socket_candidates_from_address_str)
            .unwrap_or_default();
    }
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
        if let Some(trimmed) = rt.to_str().map(|s| s.trim().trim_end_matches('/')) {
            if !trimmed.is_empty() {
                let bus = PathBuf::from(format!("{trimmed}/bus"));
                if is_valid_unix_socket_path(&bus) {
                    return vec![bus];
                }
            }
        }
    }
    Vec::new()
}

fn is_local_unix_socket(sock: &Path) -> bool {
    is_valid_unix_socket_path(sock)
        && fs::symlink_metadata(sock).is_ok_and(|m| m.file_type().is_socket())
}

/// Resolve a verified local filesystem Unix domain socket for the user's D-Bus session bus.
/// Rejects `tcp:`, `unixexec:`, abstract sockets, `/dev/null`, relative/`..` paths, and non-socket leaves.
pub fn resolve_verified_local_dbus_socket() -> Option<PathBuf> {
    extract_candidate_dbus_socket_paths()
        .into_iter()
        .find(|p| is_local_unix_socket(p))
}

/// Read-only check (never activates or unlocks any keyring service) warning when a session D-Bus
/// socket could supply `org.freedesktop.secrets` ahead of `antigravity-oauth-token`.
pub fn detect_dbus_session_socket_warning() -> Option<String> {
    let sock = resolve_verified_local_dbus_socket()?;
    #[cfg(feature = "secret-service-backend")]
    if let Ok(false) = keyring_impl::probe_bus_secret_service_availability(&sock) {
        return None;
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        Some(format!(
            "Detected live D-Bus session socket via DBUS_SESSION_BUS_ADDRESS ('{}'). Official `agy` queries D-Bus Secret Service before `~/.gemini/antigravity-cli/antigravity-oauth-token`; use `--backend auto` (or `--backend dual`) to sync keyring, or launch via `agy-switch-cli --backend file run -- agy` to isolate child D-Bus.",
            sock.display()
        ))
    } else {
        Some(format!(
            "Detected systemd user D-Bus socket at '{}'. Official `agy` queries D-Bus Secret Service before falling back to `antigravity-oauth-token`; launch via `agy-switch-cli --backend file run -- agy` if stale desktop keyring entries exist.",
            sock.display()
        ))
    }
}

pub fn has_reachable_dbus_session_bus() -> bool {
    resolve_verified_local_dbus_socket().is_some()
}

pub fn should_isolate_child_dbus_for_explicit_file_backend() -> bool {
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() || has_reachable_dbus_session_bus()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendChoice {
    Auto,
    Dual,
    File,
    Keyring,
}

pub fn parse_backend_choice_literal(raw: &str) -> CliResult<BackendChoice> {
    match raw {
        "auto" => Ok(BackendChoice::Auto),
        "file" => Ok(BackendChoice::File),
        "dual" => Ok(BackendChoice::Dual),
        "keyring" => Ok(BackendChoice::Keyring),
        _ => Err(CliError::usage(
            "Unsupported credential backend. Supported values: `auto`, `dual`, `file`, `keyring`.",
        )),
    }
}

pub fn validate_backend_choice_syntax(
    cli_backend: Option<&str>,
    cfg_backend: Option<&str>,
) -> CliResult<BackendChoice> {
    let env_os = std::env::var_os("AGY_SWITCH_CLI_BACKEND");
    let chosen = if let Some(v) = cli_backend {
        v
    } else if let Some(ref raw_env) = env_os {
        raw_env.to_str().ok_or_else(|| {
            CliError::usage(
                "Unsupported credential backend. Supported values: `auto`, `dual`, `file`, `keyring`.",
            )
        })?
    } else {
        cfg_backend.unwrap_or("auto")
    };
    parse_backend_choice_literal(chosen)
}

pub fn validate_backend_choice(
    cli_backend: Option<&str>,
    cfg_backend: Option<&str>,
) -> CliResult<BackendChoice> {
    let choice = validate_backend_choice_syntax(cli_backend, cfg_backend)?;
    #[cfg(not(feature = "secret-service-backend"))]
    if matches!(choice, BackendChoice::Dual | BackendChoice::Keyring) {
        let name = if choice == BackendChoice::Dual {
            "dual"
        } else {
            "keyring"
        };
        return Err(CliError::usage(format!(
            "Backend `{name}` requires compiling with `--features secret-service-backend` (enabled by default in standard builds)."
        )));
    }
    Ok(choice)
}

/// Resolve the configured `CredentialBackend` respecting `slot_kind` (`app` is strictly file-backed).
pub fn resolve_credential_backend_for_slot(
    cli_backend: Option<&str>,
    cfg_backend: Option<&str>,
    slot_kind: SlotKind,
) -> CliResult<Box<dyn CredentialBackend>> {
    match validate_backend_choice(cli_backend, cfg_backend)? {
        BackendChoice::File => Ok(Box::new(FileSessionBackend)),
        choice @ (BackendChoice::Dual | BackendChoice::Keyring) => {
            if slot_kind.is_app() {
                return Err(CliError::usage(
                    "Credential slot `app` (`~/.gemini/jetski-standalone-oauth-token`) is file-backed and does not use Linux Secret Service keyring. Pass `--backend auto` or `--backend file`.",
                ));
            }
            #[cfg(feature = "secret-service-backend")]
            {
                let sock = resolve_verified_local_dbus_socket();
                Ok(Box::new(if choice == BackendChoice::Dual {
                    SecretServiceSessionBackend::with_socket(sock)
                } else {
                    SecretServiceSessionBackend::keyring_only_with_socket(sock)
                }))
            }
            #[cfg(not(feature = "secret-service-backend"))]
            {
                let _ = choice;
                unreachable!("validate_backend_choice gated secret-service-backend")
            }
        }
        BackendChoice::Auto => {
            #[cfg(feature = "secret-service-backend")]
            if !slot_kind.is_app() {
                if let Some(sock) =
                    keyring_impl::probe_auto_socket(resolve_verified_local_dbus_socket())
                {
                    return Ok(Box::new(SecretServiceSessionBackend::auto_with_socket(
                        Some(sock),
                    )));
                }
            }
            Ok(Box::new(FileSessionBackend))
        }
    }
}

/// Read the local active credential payload following the active backend and slot boundary.
pub fn read_local_active_session_token(
    paths: &HeadlessPaths,
    backend: &dyn CredentialBackend,
) -> CliResult<(ExtractedSessionToken, &'static str)> {
    if backend.uses_keyring() {
        if let Some(bytes) = backend.read_raw_keyring_secret()? {
            return Ok((
                extract_session_token_from_bytes(&bytes, "Linux Secret Service keyring")?,
                "secret_service_keyring",
            ));
        }
        if !backend.uses_file() {
            return Err(CliError::not_found(
                "No Antigravity credential found in Linux Secret Service keyring. Sign in first, or use `--backend auto` / `--backend file` if your credential is stored in `~/.gemini/antigravity-cli/antigravity-oauth-token`.",
            ));
        }
    }

    let (source_desc, source_tag) = if paths.slot_kind.is_app() {
        ("Local Antigravity App session file", "app_session_file")
    } else {
        ("Local agy session file", "agy_session_file")
    };
    if let Some(bytes) =
        read_regular_file_opt_bounded(&paths.active_slot_file, MAX_STORE_FILE_BYTES, source_desc)?
    {
        return Ok((
            extract_session_token_from_bytes(&bytes, source_desc)?,
            source_tag,
        ));
    }

    if !paths.slot_kind.is_app()
        && !backend.uses_keyring()
        && detect_dbus_session_socket_warning().is_some()
    {
        return Err(CliError::not_found(format!(
            "No local agy credential file found at '{}'. Detected an active desktop D-Bus session: omit `--backend file` (or pass `--backend auto` / `--backend keyring`) so `--from-local` can read directly from the system keyring, or sign in via `agy-switch-cli auth login`.",
            paths.active_slot_file.display()
        )));
    }
    let kind_label = if paths.slot_kind.is_app() {
        "Antigravity App"
    } else {
        "agy"
    };
    Err(CliError::not_found(format!(
        "No local {kind_label} credential found at '{}'. Sign in first or add an account via `agy-switch-cli auth login`.",
        paths.active_slot_file.display()
    )))
}

#[cfg(feature = "secret-service-backend")]
#[derive(Debug, Clone)]
pub struct SecretServiceSessionBackend {
    socket_path: Option<PathBuf>,
    include_file: bool,
    fail_closed_when_locked: bool,
}

#[cfg(feature = "secret-service-backend")]
impl SecretServiceSessionBackend {
    pub fn with_socket(socket_path: Option<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.filter(|p| is_local_unix_socket(p)),
            include_file: true,
            fail_closed_when_locked: false,
        }
    }

    pub fn auto_with_socket(socket_path: Option<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.filter(|p| is_local_unix_socket(p)),
            include_file: true,
            fail_closed_when_locked: true,
        }
    }

    pub fn keyring_only_with_socket(socket_path: Option<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.filter(|p| is_local_unix_socket(p)),
            include_file: false,
            fail_closed_when_locked: false,
        }
    }
}

#[cfg(feature = "secret-service-backend")]
mod keyring_impl {
    use super::*;
    use crate::session::process::current_euid;
    use secret_service::{Collection, EncryptionType, SecretService};
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::mpsc;
    use std::time::Duration;

    const KEYRING_TIMEOUT: Duration = Duration::from_secs(10);
    const AUTO_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
    const SECRET_SERVICE_BUS_NAME: &str = "org.freedesktop.secrets";

    fn keyring_attributes() -> HashMap<&'static str, &'static str> {
        HashMap::from([("service", "gemini"), ("username", "antigravity")])
    }

    fn unavail(msg: &str) -> CliError {
        CliError::env_not_ready("secret_service_unavailable", msg)
    }

    fn timeout_err(mutating: bool) -> CliError {
        if mutating {
            CliError::partial_commit(
                "recovery_incomplete",
                "Linux Secret Service write/delete timed out; switch journal preserved. Retry once Secret Service is responsive.",
            )
        } else {
            CliError::env_not_ready(
                "secret_service_timeout",
                "Linux Secret Service operation timed out.",
            )
        }
    }

    /// Single timeout convergence wrapper: readonly timeouts -> exit 8; mutating timeouts -> exit 7.
    pub(super) fn run_dbus<T: Send + 'static>(
        timeout: Duration,
        mutating: bool,
        fut: impl Future<Output = CliResult<T>> + Send + 'static,
    ) -> CliResult<T> {
        let (tx, rx) = mpsc::sync_channel::<CliResult<T>>(1);
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = tx.send(Err(CliError::io(
                    "keyring_rt_failed",
                    "Failed to initialize async runtime for Secret Service.",
                )));
                return;
            };
            let outcome = rt.block_on(async {
                tokio::time::timeout(timeout, fut)
                    .await
                    .map_err(|_| timeout_err(mutating))?
            });
            let _ = tx.send(outcome);
            rt.shutdown_timeout(Duration::from_millis(50));
        });
        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(timeout_err(mutating)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(if mutating {
                CliError::partial_commit(
                    "recovery_incomplete",
                    "Keyring worker thread terminated during write/delete; switch journal preserved.",
                )
            } else {
                CliError::io(
                    "keyring_worker_panicked",
                    "Keyring worker thread terminated unexpectedly.",
                )
            }),
        }
    }

    async fn connect_session_dbus(
        sock: &Path,
        method_timeout: Duration,
    ) -> CliResult<zbus::Connection> {
        if !is_local_unix_socket(sock) {
            return Err(unavail("Linux Secret Service D-Bus session socket is unavailable or not a local Unix socket."));
        }
        let stream = tokio::net::UnixStream::connect(sock)
            .await
            .map_err(|_| unavail("Linux Secret Service D-Bus session socket connection failed."))?;
        let peer_uid = stream
            .peer_cred()
            .map_err(|_| unavail("Linux Secret Service D-Bus peer credential check failed."))?
            .uid();
        if Some(peer_uid) != current_euid() {
            return Err(unavail(
                "Linux Secret Service D-Bus session socket is owned by a different user UID.",
            ));
        }
        zbus::connection::Builder::unix_stream(stream)
            .method_timeout(method_timeout)
            .build()
            .await
            .map_err(|_| unavail("Linux Secret Service D-Bus handshake failed."))
    }

    async fn connect_secret_service(
        socket: Option<&Path>,
        timeout: Duration,
    ) -> CliResult<SecretService<'static>> {
        let sock = socket.ok_or_else(|| {
            unavail("Linux Secret Service D-Bus session socket is unavailable or not a verified local Unix socket.")
        })?;
        let conn = connect_session_dbus(sock, timeout).await?;
        SecretService::connect_with_existing(EncryptionType::Dh, conn)
            .await
            .map_err(|e| describe_ss_err(&e))
    }

    fn describe_ss_err(err: &secret_service::Error) -> CliError {
        match err {
            secret_service::Error::Locked => CliError::env_not_ready(
                "keyring_locked",
                "Linux Secret Service keyring is locked; unlock the keyring, or set `\"backend\": \"file\"` in `config.json` (and launch `agy` via `agy-switch-cli --backend file run -- agy` to isolate D-Bus).",
            ),
            secret_service::Error::Prompt | secret_service::Error::PromptDisconnected => {
                CliError::env_not_ready(
                    "keyring_prompt_unavailable",
                    "Linux Secret Service unlock prompt is unavailable in headless mode.",
                )
            }
            secret_service::Error::NoResult => CliError::env_not_ready(
                "secret_service_no_result",
                "Requested Linux Secret Service collection or item was not found.",
            ),
            secret_service::Error::Zvariant(_) => CliError::env_not_ready(
                "secret_service_invalid_response",
                "Linux Secret Service returned a malformed D-Bus message payload.",
            ),
            secret_service::Error::Crypto(_) => CliError::env_not_ready(
                "secret_service_crypto_error",
                "Linux Secret Service DH/AES session encryption failed.",
            ),
            _ => unavail("Linux Secret Service D-Bus backend is unavailable."),
        }
    }

    fn is_uncertain_err(err: &secret_service::Error) -> bool {
        match err {
            secret_service::Error::PromptDisconnected => true,
            secret_service::Error::Zbus(
                zbus::Error::InputOutput(_) | zbus::Error::InvalidReply,
            ) => true,
            secret_service::Error::Zbus(zbus::Error::MethodError(name, _, _)) => matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.NoReply"
                    | "org.freedesktop.DBus.Error.Timeout"
                    | "org.freedesktop.DBus.Error.TimedOut"
                    | "org.freedesktop.DBus.Error.Disconnected"
            ),
            secret_service::Error::ZbusFdo(f) => matches!(
                f,
                zbus::fdo::Error::NoReply(_)
                    | zbus::fdo::Error::Timeout(_)
                    | zbus::fdo::Error::TimedOut(_)
                    | zbus::fdo::Error::Disconnected(_)
                    | zbus::fdo::Error::IOError(_)
            ),
            _ => false,
        }
    }

    async fn bus_has_secret_service(
        conn: &zbus::Connection,
        include_activatable: bool,
    ) -> CliResult<bool> {
        let proxy = zbus::fdo::DBusProxy::new(conn)
            .await
            .map_err(|_| unavail("D-Bus proxy failed."))?;
        let active = proxy
            .list_names()
            .await
            .map_err(|_| unavail("D-Bus ListNames failed."))?;
        if active.iter().any(|n| n.as_str() == SECRET_SERVICE_BUS_NAME) {
            return Ok(true);
        }
        if !include_activatable {
            return Ok(false);
        }
        let activatable = proxy
            .list_activatable_names()
            .await
            .map_err(|_| unavail("D-Bus ListActivatableNames failed."))?;
        Ok(activatable
            .iter()
            .any(|n| n.as_str() == SECRET_SERVICE_BUS_NAME))
    }

    pub(super) fn probe_bus_secret_service_availability(sock: &Path) -> CliResult<bool> {
        let sock_owned = sock.to_path_buf();
        run_dbus(AUTO_PROBE_TIMEOUT, false, async move {
            let conn = connect_session_dbus(&sock_owned, AUTO_PROBE_TIMEOUT).await?;
            bus_has_secret_service(&conn, true).await
        })
    }

    /// Non-activating, zero-unlock auto-probe: checks `ListNames` first so dormant `gnome-keyring`
    /// is never auto-activated and never calls `.unlock()`.
    pub(super) fn probe_auto_socket(sock: Option<PathBuf>) -> Option<PathBuf> {
        let sock = sock?;
        let sock_clone = sock.clone();
        let ok = run_dbus(AUTO_PROBE_TIMEOUT, false, async move {
            let conn = connect_session_dbus(&sock_clone, AUTO_PROBE_TIMEOUT).await?;
            if !bus_has_secret_service(&conn, false).await? {
                return Ok(false);
            }
            let svc = SecretService::connect_with_existing(EncryptionType::Dh, conn)
                .await
                .map_err(|e| describe_ss_err(&e))?;
            let _ = open_collections(&svc).await?;
            Ok(true)
        })
        .unwrap_or(false);
        ok.then_some(sock)
    }

    async fn open_collections<'a>(
        service: &'a SecretService<'_>,
    ) -> CliResult<Vec<Collection<'a>>> {
        let mut cols: Vec<_> = service
            .get_all_collections()
            .await
            .map_err(|e| describe_ss_err(&e))?
            .into_iter()
            .filter(|c| c.collection_path.as_str().ends_with("/login"))
            .collect();
        match service.get_default_collection().await {
            Ok(def)
                if !cols
                    .iter()
                    .any(|c| c.collection_path == def.collection_path) =>
            {
                cols.push(def);
            }
            Ok(_) | Err(secret_service::Error::NoResult) => {}
            Err(err) => return Err(describe_ss_err(&err)),
        }
        if cols.is_empty() {
            return Err(CliError::env_not_ready(
                "keyring_no_collection",
                "No persistent login/default Secret Service collection exists.",
            ));
        }
        Ok(cols)
    }

    async fn ensure_unlocked(col: &Collection<'_>, fail_closed: bool) -> CliResult<()> {
        if col.is_locked().await.map_err(|e| describe_ss_err(&e))? {
            if fail_closed {
                return Err(describe_ss_err(&secret_service::Error::Locked));
            }
            col.unlock().await.map_err(|e| describe_ss_err(&e))?;
        }
        Ok(())
    }

    async fn read_collection(
        col: &Collection<'_>,
        fail_closed: bool,
    ) -> CliResult<Option<Vec<u8>>> {
        ensure_unlocked(col, fail_closed).await?;
        let items = col
            .search_items(keyring_attributes())
            .await
            .map_err(|e| describe_ss_err(&e))?;
        if items.len() > 1 {
            return Err(CliError::data(
                "Multiple Antigravity credentials exist in one Linux keyring collection.",
            ));
        }
        let Some(item) = items.first() else {
            return Ok(None);
        };
        if item.is_locked().await.map_err(|e| describe_ss_err(&e))? {
            if fail_closed {
                return Err(describe_ss_err(&secret_service::Error::Locked));
            }
            item.unlock().await.map_err(|e| describe_ss_err(&e))?;
        }
        item.get_secret()
            .await
            .map(Some)
            .map_err(|e| describe_ss_err(&e))
    }

    fn read_all_keyring_summary(
        socket: Option<PathBuf>,
        fail_closed: bool,
    ) -> CliResult<(Option<Vec<u8>>, bool, bool)> {
        run_dbus(KEYRING_TIMEOUT, false, async move {
            let svc = connect_secret_service(socket.as_deref(), KEYRING_TIMEOUT).await?;
            let cols = open_collections(&svc).await?;
            let mut found: Option<Vec<u8>> = None;
            let (mut saw_none, mut saw_conflict) = (false, false);
            for c in &cols {
                match read_collection(c, fail_closed).await? {
                    Some(sec) => match found.as_deref() {
                        Some(prev) if prev != sec.as_slice() => saw_conflict = true,
                        None => found = Some(sec),
                        _ => {}
                    },
                    None => saw_none = true,
                }
            }
            let uniform = !saw_conflict && (found.is_none() || !saw_none);
            Ok((found, saw_conflict, uniform))
        })
    }

    fn inspect_keyring_readonly(socket: Option<PathBuf>) -> (SlotInspectState, bool) {
        match read_all_keyring_summary(socket, true) {
            Ok((_, true, _)) => (
                SlotInspectState::Corrupt(
                    "Conflicting Antigravity credentials exist across Linux keyring collections."
                        .into(),
                ),
                false,
            ),
            Ok((Some(bytes), false, uniform)) => match parse_session_payload_bytes(&bytes) {
                Ok(parsed) => (SlotInspectState::Present(parsed), uniform),
                Err(reason) => (SlotInspectState::Corrupt(reason), false),
            },
            Ok((None, false, _)) => (SlotInspectState::AbsentInInitializedDir, true),
            Err(e) if e.error_code == "data_error" => (SlotInspectState::Corrupt(e.message), false),
            Err(e) => (SlotInspectState::Unverified(e.message), false),
        }
    }

    fn map_mut_err(err: &secret_service::Error, mutated: bool, op_label: &str) -> CliError {
        let base = describe_ss_err(err);
        if mutated || is_uncertain_err(err) {
            CliError::partial_commit(
                "recovery_incomplete",
                format!(
                    "{} Linux Secret Service {op_label} outcome was incomplete or uncertain; switch journal preserved.",
                    base.message
                ),
            )
        } else {
            base
        }
    }

    impl SecretServiceSessionBackend {
        fn mutate_slot(&self, paths: &HeadlessPaths, payload: Option<String>) -> CliResult<()> {
            let (include_file, fail_closed) = (self.include_file, self.fail_closed_when_locked);
            let op_label = if payload.is_some() {
                "write"
            } else {
                "removal"
            };
            if include_file && payload.is_some() {
                FileSessionBackend::ensure_slot_dir_initialized(paths)?;
            }
            let (socket, paths_owned) = (self.socket_path.clone(), paths.clone());
            run_dbus(KEYRING_TIMEOUT, true, async move {
                let svc = connect_secret_service(socket.as_deref(), KEYRING_TIMEOUT).await?;
                let cols = open_collections(&svc).await?;
                for c in &cols {
                    ensure_unlocked(c, fail_closed).await?;
                }
                let mut mutated = false;
                for c in &cols {
                    if let Some(body) = payload.as_deref() {
                        c.create_item(
                            "Password for 'antigravity' on 'gemini'",
                            keyring_attributes(),
                            body.as_bytes(),
                            true,
                            "text/plain",
                        )
                        .await
                        .map_err(|e| map_mut_err(&e, mutated, op_label))?;
                        mutated = true;
                    } else {
                        let items = c
                            .search_items(keyring_attributes())
                            .await
                            .map_err(|e| map_mut_err(&e, mutated, op_label))?;
                        for item in items {
                            item.delete()
                                .await
                                .map_err(|e| map_mut_err(&e, mutated, op_label))?;
                            mutated = true;
                        }
                    }
                }
                if include_file {
                    let file_res = match payload.as_deref() {
                        Some(body) => FileSessionBackend.write_slot(&paths_owned, body),
                        None => FileSessionBackend.remove_slot(&paths_owned),
                    };
                    if let Err(file_err) = file_res {
                        return Err(if mutated {
                            CliError::partial_commit(
                                "recovery_incomplete",
                                format!(
                                    "{} Keyring was updated before local file {op_label} failed; switch journal preserved.",
                                    file_err.message
                                ),
                            )
                        } else {
                            file_err
                        });
                    }
                }
                Ok(())
            })
        }
    }

    impl CredentialBackend for SecretServiceSessionBackend {
        fn name(&self) -> &'static str {
            if self.include_file {
                "dual"
            } else {
                "keyring"
            }
        }

        fn uses_keyring(&self) -> bool {
            true
        }

        fn uses_file(&self) -> bool {
            self.include_file
        }

        fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
            let (kr, _) = inspect_keyring_readonly(self.socket_path.clone());
            if self.include_file && kr.is_absent_clean() {
                FileSessionBackend.inspect_slot(paths)
            } else {
                kr
            }
        }

        fn inspect_replicas(&self, paths: &HeadlessPaths) -> BackendReplicaInspection {
            let (kr, uniform) = inspect_keyring_readonly(self.socket_path.clone());
            let file = if self.include_file {
                FileSessionBackend.inspect_slot(paths)
            } else {
                SlotInspectState::AbsentInInitializedDir
            };
            BackendReplicaInspection {
                backend_name: self.name(),
                uses_keyring: true,
                uses_file: self.include_file,
                keyring: Some(kr),
                keyring_all_collections_uniform: uniform,
                file,
            }
        }

        fn snapshot_before_write(&self, paths: &HeadlessPaths) -> CliResult<Option<Vec<u8>>> {
            let snap = self.snapshot_replicas_before_write(paths)?;
            Ok(snap.effective_slot_bytes().map(ToOwned::to_owned))
        }

        fn snapshot_replicas_before_write(
            &self,
            paths: &HeadlessPaths,
        ) -> CliResult<BackendPreWriteSnapshot> {
            let file_bytes = if self.include_file {
                FileSessionBackend.snapshot_before_write(paths)?
            } else {
                None
            };
            let (keyring_bytes, saw_conflict, keyring_uniform) =
                read_all_keyring_summary(self.socket_path.clone(), self.fail_closed_when_locked)?;
            if saw_conflict {
                return Err(CliError::data(
                    "Conflicting Antigravity credentials exist across Linux keyring collections; resolve duplicate entries before switching.",
                ));
            }
            Ok(BackendPreWriteSnapshot {
                backend_name: self.name(),
                uses_keyring: true,
                uses_file: self.include_file,
                keyring_bytes,
                keyring_uniform,
                file_bytes,
            })
        }

        fn write_slot(&self, paths: &HeadlessPaths, payload: &str) -> CliResult<()> {
            self.mutate_slot(paths, Some(payload.to_string()))
        }

        fn remove_slot(&self, paths: &HeadlessPaths) -> CliResult<()> {
            self.mutate_slot(paths, None)
        }

        fn read_raw_keyring_secret(&self) -> CliResult<Option<Vec<u8>>> {
            let (found, saw_conflict, _) =
                read_all_keyring_summary(self.socket_path.clone(), self.fail_closed_when_locked)?;
            if saw_conflict {
                return Err(CliError::data(
                    "Conflicting Antigravity credentials exist across Linux keyring collections.",
                ));
            }
            Ok(found)
        }

        fn keyring_only_view(&self) -> Option<Box<dyn CredentialBackend>> {
            Some(Box::new(Self {
                socket_path: self.socket_path.clone(),
                include_file: false,
                fail_closed_when_locked: self.fail_closed_when_locked,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_verified_socket(addr: &str) -> Option<PathBuf> {
        extract_dbus_socket_candidates_from_address_str(addr)
            .into_iter()
            .find(|p| is_local_unix_socket(p))
    }

    #[test]
    fn dbus_address_parser_accepts_local_unix_sockets_and_rejects_unsafe_forms() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("session.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let valid = format!("unix:path={},guid=0123456789abcdef", sock.display());
        assert_eq!(
            parse_verified_socket(&valid).as_deref(),
            Some(sock.as_path())
        );

        let dotdot = format!("unix:path={}/../session.sock", tmp.path().display());
        let trailing = format!("unix:path={}/", sock.display());
        for bad in [
            "",
            "tcp:host=127.0.0.1,port=12345",
            "unixexec:path=/bin/sh",
            "unix:abstract=/tmp/dbus-abc",
            "unix:path=/dev/null",
            "unix:path=relative/bus.sock",
            dotdot.as_str(),
            trailing.as_str(),
        ] {
            assert_eq!(parse_verified_socket(bad), None, "expected reject: {bad}");
        }

        let reg = tmp.path().join("plain");
        fs::write(&reg, b"x").unwrap();
        assert_eq!(
            parse_verified_socket(&format!("unix:path={}", reg.display())),
            None
        );

        let sym = tmp.path().join("sym.sock");
        std::os::unix::fs::symlink(&sock, &sym).unwrap();
        assert_eq!(
            parse_verified_socket(&format!("unix:path={}", sym.display())),
            None
        );
    }

    #[test]
    fn backend_choice_requires_exact_four_literals() {
        assert_eq!(
            validate_backend_choice(None, None).unwrap(),
            BackendChoice::Auto
        );
        assert_eq!(
            validate_backend_choice(Some("file"), None).unwrap(),
            BackendChoice::File
        );
        #[cfg(feature = "secret-service-backend")]
        {
            assert_eq!(
                validate_backend_choice(Some("dual"), None).unwrap(),
                BackendChoice::Dual
            );
            assert_eq!(
                validate_backend_choice(Some("keyring"), None).unwrap(),
                BackendChoice::Keyring
            );
        }
        for bad in ["", " file", "FILE", "AUTO", "secret-service"] {
            assert!(validate_backend_choice(Some(bad), None).is_err());
            assert!(validate_backend_choice(None, Some(bad)).is_err());
        }
    }

    #[cfg(feature = "secret-service-backend")]
    #[test]
    fn dbus_timeout_converges_to_exit_8_readonly_and_exit_7_mutating() {
        use crate::error::ExitCode;
        use std::time::Duration;
        let ro = keyring_impl::run_dbus(Duration::from_millis(50), false, async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(ro.exit_code, ExitCode::EnvironmentNotReady);

        let rw = keyring_impl::run_dbus(Duration::from_millis(50), true, async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(rw.exit_code, ExitCode::PartialCommitOrRecovery);
    }

    #[test]
    fn effective_slot_state_matches_backend_precedence() {
        let sample = |tag: &str| {
            SlotInspectState::Present(ParsedSessionPayload {
                raw_digest: format!("raw-{tag}"),
                refresh_token_digest: format!("rt-{tag}"),
                expiry: None,
                auth_method: None,
                email_hint: None,
            })
        };
        let mk = |name, kr_on, file_on, kr, file| BackendReplicaInspection {
            backend_name: name,
            uses_keyring: kr_on,
            uses_file: file_on,
            keyring: kr,
            keyring_all_collections_uniform: true,
            file,
        };
        assert_eq!(
            mk("file", false, true, None, sample("f"))
                .effective_slot_state()
                .raw_digest(),
            Some("raw-f")
        );
        assert_eq!(
            mk("dual", true, true, Some(sample("k")), sample("f"))
                .effective_slot_state()
                .raw_digest(),
            Some("raw-k")
        );
        assert_eq!(
            mk(
                "dual",
                true,
                true,
                Some(SlotInspectState::AbsentInInitializedDir),
                sample("f")
            )
            .effective_slot_state()
            .raw_digest(),
            Some("raw-f")
        );
        assert!(matches!(
            mk(
                "dual",
                true,
                true,
                Some(SlotInspectState::Unverified("locked".into())),
                sample("f")
            )
            .effective_slot_state(),
            SlotInspectState::Unverified(_)
        ));
        assert!(matches!(
            mk(
                "keyring",
                true,
                false,
                Some(SlotInspectState::AbsentInInitializedDir),
                sample("f")
            )
            .effective_slot_state(),
            SlotInspectState::AbsentInInitializedDir
        ));
    }
}
