use crate::error::{CliError, CliResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

/// Resolved active credential slot target:
/// - `Cli`: `~/.gemini/antigravity-cli/antigravity-oauth-token` (official `agy` CLI + optional Linux keyring)
/// - `App`: `~/.gemini/jetski-standalone-oauth-token` (Antigravity App 2.x standalone / WSL2 backend, pure file)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    #[default]
    Cli,
    App,
}

impl SlotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::App => "app",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Cli => "agy CLI",
            Self::App => "Antigravity App",
        }
    }

    pub fn is_app(self) -> bool {
        matches!(self, Self::App)
    }
}

/// Configured credential slot selection (`--slot`, `AGY_SWITCH_CLI_SLOT`, or `config.json` `"slot"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SlotChoice {
    #[default]
    Auto,
    Cli,
    App,
}

impl SlotChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cli => "cli",
            Self::App => "app",
        }
    }
}

/// Strictly parse a credential slot literal (`auto`, `cli`, or `app`).
pub fn parse_slot_choice_literal(raw: &str) -> CliResult<SlotChoice> {
    match raw {
        "auto" => Ok(SlotChoice::Auto),
        "cli" => Ok(SlotChoice::Cli),
        "app" => Ok(SlotChoice::App),
        _ => Err(CliError::usage(
            "Unsupported credential slot. Supported values: `auto`, `cli`, `app`.",
        )),
    }
}

/// Strictly validate `--slot`, `AGY_SWITCH_CLI_SLOT`, and `config.json` `slot` syntax against
/// the three exact literal values (`auto`, `cli`, `app`) with zero secret echoing.
pub fn validate_slot_choice_syntax(
    cli_slot: Option<&str>,
    cfg_slot: Option<&str>,
) -> CliResult<SlotChoice> {
    let env_os = std::env::var_os("AGY_SWITCH_CLI_SLOT");
    let chosen: &str = if let Some(cli_val) = cli_slot {
        cli_val
    } else if let Some(ref raw_env) = env_os {
        raw_env.to_str().ok_or_else(|| {
            CliError::usage("Unsupported credential slot. Supported values: `auto`, `cli`, `app`.")
        })?
    } else if let Some(cfg_val) = cfg_slot {
        cfg_val
    } else {
        "auto"
    };

    parse_slot_choice_literal(chosen)
}

fn path_entry_exists_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Canonicalize an existing directory once; fall back to its lexically normalized path when missing,
/// non-directory, dangling symlink, or unreadable so downstream validation preserves existing errors.
fn resolve_trusted_base_dir(path: &Path) -> PathBuf {
    let normalized = normalize_components(path);
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        if std::fs::metadata(&canon).is_ok_and(|m| m.is_dir()) {
            return canon;
        }
    }
    normalized
}

/// Resolve the trusted `.gemini` root once:
/// - When `<home_dir>/.gemini` resolves to an existing directory (including via a legal symlink),
///   return its canonical path so symlinked `~/.gemini` or symlinked `HOME` ancestors share one
///   real root and one L1 slot lock while keeping strict no-follow checks below the root.
/// - Otherwise anchor `.gemini` under canonicalized `<home_dir>` (when `<home_dir>` is an
///   existing directory) so missing `.gemini` preserves `agy_uninitialized` and broken/file
///   `.gemini` fails closed downstream.
pub(crate) fn resolve_trusted_gemini_root(home_dir: &Path) -> PathBuf {
    let raw_gemini = home_dir.join(".gemini");
    if let Ok(canon) = std::fs::canonicalize(&raw_gemini) {
        if std::fs::metadata(&canon).is_ok_and(|m| m.is_dir()) {
            return canon;
        }
    }
    resolve_trusted_base_dir(home_dir).join(".gemini")
}

/// Resolve `SlotChoice` into a concrete `SlotKind` purely read-only (never creating directories).
/// Under `SlotChoice::Auto` (Policy 3A):
/// - only `cli` slot file exists -> `Cli`;
/// - only `app` slot file exists -> `App` (never creates `~/.gemini/antigravity-cli/`);
/// - both slot files exist -> exit code 2 (`ambiguous_slot`) listing both paths with explicit `--slot` guidance;
/// - neither exists -> `App` when `~/.gemini/antigravity/` or `~/.antigravity-server/` exists and `agy` is absent, else `Cli`.
pub fn resolve_slot_kind_for_home(
    home_dir: &Path,
    choice: SlotChoice,
    has_local_agy_bin: bool,
) -> CliResult<SlotKind> {
    match choice {
        SlotChoice::Cli => Ok(SlotKind::Cli),
        SlotChoice::App => Ok(SlotKind::App),
        SlotChoice::Auto => {
            let gemini_root = resolve_trusted_gemini_root(home_dir);
            let cli_file = gemini_root
                .join("antigravity-cli")
                .join("antigravity-oauth-token");
            let app_file = gemini_root.join("jetski-standalone-oauth-token");
            let cli_exists = path_entry_exists_nofollow(&cli_file);
            let app_exists = path_entry_exists_nofollow(&app_file);
            match (cli_exists, app_exists) {
                (true, false) => Ok(SlotKind::Cli),
                (false, true) => Ok(SlotKind::App),
                (true, true) => Err(CliError::new(
                    crate::error::ExitCode::InvalidUsageOrAmbiguous,
                    "ambiguous_slot",
                    format!(
                        "Both `cli` ('{}') and `app` ('{}') credential slot files exist. Pass `--slot cli` or `--slot app` (or set `\"slot\": \"cli\"` / `\"slot\": \"app\"` in `config.json`) to choose which slot to operate on.",
                        cli_file.display(),
                        app_file.display()
                    ),
                )),
                (false, false) => {
                    let has_app_markers =
                        path_entry_exists_nofollow(&gemini_root.join("antigravity"))
                            || path_entry_exists_nofollow(&home_dir.join(".antigravity-server"));
                    if has_app_markers && !has_local_agy_bin {
                        Ok(SlotKind::App)
                    } else {
                        Ok(SlotKind::Cli)
                    }
                }
            }
        }
    }
}

/// Resolved directory topology for `agy-switch-cli` per Blueprint §2.1.
/// All paths can be explicitly overridden or derived from isolated `HOME` / `XDG_*` env vars.
#[derive(Debug, Clone)]
pub struct HeadlessPaths {
    pub home_dir: PathBuf,
    /// Independent versioned store (`~/.local/share/agy-switch-cli`, 0700)
    pub data_dir: PathBuf,
    /// User-global lock and cache scope (`~/.cache/agy-switch-cli`, 0700), never overridden by `--data-dir`
    pub cache_dir: PathBuf,
    /// Trusted canonical `.gemini` slot root (or `<canonical_home>/.gemini` before initialization)
    pub slot_root: PathBuf,
    /// Active credential slot kind (`Cli` or `App`)
    pub slot_kind: SlotKind,
    /// Active slot parent directory (`<slot_root>/antigravity-cli` for `Cli`, `<slot_root>` for `App`)
    pub active_slot_dir: PathBuf,
    /// Active slot token file (`.../antigravity-oauth-token` for `Cli`, `.../jetski-standalone-oauth-token` for `App`)
    pub active_slot_file: PathBuf,
}

impl HeadlessPaths {
    pub fn resolve(explicit_data_dir: Option<&Path>) -> CliResult<Self> {
        let home_dir = resolve_home_dir()?;
        let trusted_home = resolve_trusted_base_dir(&home_dir);
        let data_dir = if let Some(explicit) = explicit_data_dir {
            if crate::error::path_looks_like_accidental_secret(explicit) {
                return Err(CliError::usage(
                    "`--data-dir` expects a filesystem directory path, not a literal credential value (redacted).",
                ));
            }
            normalize_lexical(explicit, &home_dir)
        } else if let Some(env_dir) = non_empty_env_path("AGY_SWITCH_CLI_DATA_DIR") {
            normalize_lexical(&env_dir, &home_dir)
        } else if let Some(xdg_data) = non_empty_env_path("XDG_DATA_HOME") {
            resolve_trusted_base_dir(&normalize_lexical(&xdg_data, &home_dir))
                .join("agy-switch-cli")
        } else {
            trusted_home
                .join(".local")
                .join("share")
                .join("agy-switch-cli")
        };

        let cache_dir = if let Some(xdg_cache) = non_empty_env_path("XDG_CACHE_HOME") {
            resolve_trusted_base_dir(&normalize_lexical(&xdg_cache, &home_dir))
                .join("agy-switch-cli")
        } else {
            trusted_home.join(".cache").join("agy-switch-cli")
        };

        Ok(Self::with_explicit(home_dir, data_dir, cache_dir))
    }

    pub fn with_explicit(home_dir: PathBuf, data_dir: PathBuf, cache_dir: PathBuf) -> Self {
        let slot_root = resolve_trusted_gemini_root(&home_dir);
        let active_slot_dir = slot_root.join("antigravity-cli");
        let active_slot_file = active_slot_dir.join("antigravity-oauth-token");
        Self {
            home_dir,
            data_dir,
            cache_dir,
            slot_root,
            slot_kind: SlotKind::Cli,
            active_slot_dir,
            active_slot_file,
        }
    }

    pub fn with_slot_kind(mut self, slot_kind: SlotKind) -> Self {
        self.slot_kind = slot_kind;
        match slot_kind {
            SlotKind::Cli => {
                self.active_slot_dir = self.cli_slot_dir();
                self.active_slot_file = self.cli_slot_file();
            }
            SlotKind::App => {
                self.active_slot_dir = self.app_slot_dir();
                self.active_slot_file = self.app_slot_file();
            }
        }
        self
    }

    pub fn cli_slot_dir(&self) -> PathBuf {
        self.slot_root.join("antigravity-cli")
    }

    pub fn cli_slot_file(&self) -> PathBuf {
        self.cli_slot_dir().join("antigravity-oauth-token")
    }

    pub fn app_slot_dir(&self) -> PathBuf {
        self.slot_root.clone()
    }

    pub fn app_slot_file(&self) -> PathBuf {
        self.app_slot_dir().join("jetski-standalone-oauth-token")
    }

    pub fn active_slot_filename(&self) -> &'static str {
        match self.slot_kind {
            SlotKind::Cli => "antigravity-oauth-token",
            SlotKind::App => "jetski-standalone-oauth-token",
        }
    }

    pub fn index_file(&self) -> PathBuf {
        self.data_dir.join("index.json")
    }

    pub fn accounts_dir(&self) -> PathBuf {
        self.data_dir.join("accounts")
    }

    pub fn account_file(&self, id: &str) -> PathBuf {
        self.accounts_dir().join(format!("{id}.json"))
    }

    pub fn config_file(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.data_dir.join("state")
    }

    pub fn switch_journal_file(&self) -> PathBuf {
        self.state_dir().join("switch_journal.json")
    }

    pub fn auth_sequence_file(&self) -> PathBuf {
        self.state_dir().join("auth_sequence.json")
    }

    pub fn leases_dir(&self) -> PathBuf {
        self.state_dir().join("leases")
    }

    pub fn pending_auth_dir(&self) -> PathBuf {
        self.state_dir().join("pending_auth")
    }

    pub fn pending_auth_file(&self, id: &str) -> PathBuf {
        self.pending_auth_dir().join(format!("{id}.json"))
    }

    pub fn token_lineage_dir(&self) -> PathBuf {
        self.state_dir().join("token_lineage")
    }

    pub fn token_lineage_file(&self, account_id: &str) -> PathBuf {
        self.token_lineage_dir().join(format!("{account_id}.json"))
    }

    pub fn pending_lineage_dir(&self) -> PathBuf {
        self.state_dir().join("pending_lineage")
    }

    pub fn pending_lineage_file(&self, pending_id: &str) -> PathBuf {
        self.pending_lineage_dir()
            .join(format!("{pending_id}.json"))
    }

    pub fn store_locks_dir(&self) -> PathBuf {
        self.data_dir.join("locks")
    }

    pub fn store_lock_file(&self) -> PathBuf {
        self.store_locks_dir().join("store.lock")
    }

    pub fn account_refresh_lock_file(&self, account_id: &str) -> PathBuf {
        self.store_locks_dir()
            .join(format!("refresh-{account_id}.lock"))
    }

    pub fn pending_auth_lock_file(&self, pending_id: &str) -> PathBuf {
        self.store_locks_dir()
            .join(format!("pending-{pending_id}.lock"))
    }

    pub fn global_locks_dir(&self) -> PathBuf {
        self.cache_dir.join("locks")
    }

    /// Derive the unified L1 `ActiveSlotLock` path in `~/.cache/agy-switch-cli/locks/slot-<sha256>.lock`.
    /// Hashes the slot path derived from the trusted canonical `slot_root` so symlinked `~/.gemini`
    /// and direct directory access collide on the exact same lock file while `cli` and `app` isolate cleanly.
    pub fn active_slot_lock_file(&self) -> PathBuf {
        self.active_slot_lock_file_for(self.slot_kind)
    }

    pub fn active_slot_lock_file_for(&self, slot_kind: SlotKind) -> PathBuf {
        let normalized_slot = match slot_kind {
            SlotKind::Cli => self.cli_slot_file(),
            SlotKind::App => self.app_slot_file(),
        };
        let mut hasher = Sha256::new();
        hasher.update(normalized_slot.to_string_lossy().as_bytes());
        let digest = hex_encode(&hasher.finalize());
        self.global_locks_dir().join(format!("slot-{digest}.lock"))
    }

    /// Additional UID-scoped lock acquired SECOND (after `active_slot_lock_file`) when using a keyring backend (`dual` / `keyring`).
    pub fn keyring_lock_file(&self) -> PathBuf {
        let uid = unsafe { libc::geteuid() };
        self.global_locks_dir().join(format!("keyring-{uid}.lock"))
    }

    pub fn default_legacy_dir(&self) -> PathBuf {
        self.home_dir.join(".antigravity_tools")
    }

    /// Guard against accidentally pointing `--data-dir` at a desktop `agy-switch` directory (`~/.antigravity_tools`).
    /// Per Blueprint §2.1: if legacy `accounts.json` exists and headless `index.json` is absent, reject in-place writes.
    pub fn ensure_not_legacy_store_dir(&self) -> CliResult<()> {
        let index_exists = self.index_file().exists();
        let legacy_accounts = self.data_dir.join("accounts.json");
        if !index_exists && legacy_accounts.exists() {
            return Err(CliError::data(format!(
                "Refusing to overwrite legacy desktop store at '{}'. Run `agy-switch-cli accounts import --from-legacy \"{}\"` into an independent data directory instead.",
                self.data_dir.display(),
                self.data_dir.display()
            )));
        }
        Ok(())
    }
}

fn resolve_home_dir() -> CliResult<PathBuf> {
    if let Some(home) = non_empty_env_path("HOME") {
        if home.is_absolute() {
            return Ok(normalize_components(&home));
        }
        return Err(CliError::env_not_ready(
            "invalid_home",
            "User HOME environment variable must be an absolute path.",
        ));
    }
    dirs::home_dir()
        .filter(|p| p.is_absolute())
        .map(|p| normalize_components(&p))
        .ok_or_else(|| {
            CliError::env_not_ready("missing_home", "Cannot resolve user HOME directory.")
        })
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub fn normalize_lexical(path: &Path, base_if_relative: &Path) -> PathBuf {
    if path.is_absolute() {
        normalize_components(path)
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| base_if_relative.to_path_buf());
        normalize_components(&cwd.join(path))
    }
}

pub fn normalize_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::RootDir) => {}
                Some(Component::Normal(_))
                    if !std::fs::symlink_metadata(&out)
                        .is_ok_and(|m| m.file_type().is_symlink()) =>
                {
                    out.pop();
                }
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn slot_choice_parsing_and_policy_3a_resolution_and_lock_isolation() {
        assert_eq!(parse_slot_choice_literal("auto").unwrap(), SlotChoice::Auto);
        assert_eq!(parse_slot_choice_literal("cli").unwrap(), SlotChoice::Cli);
        assert_eq!(parse_slot_choice_literal("app").unwrap(), SlotChoice::App);
        for bad in ["", "AUTO", " cli ", "both", "1//SECRET_SLOT_TOKEN"] {
            let err = parse_slot_choice_literal(bad).unwrap_err();
            assert_eq!(err.exit_code.as_i32(), 2);
            assert!(!err.message.contains("SECRET_SLOT_TOKEN"));
        }

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        // 1. Empty home -> default Cli
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Auto, false).unwrap(),
            SlotKind::Cli
        );

        // 2. `.gemini/antigravity` or `.antigravity-server` without `agy` -> App; with `agy` -> Cli
        fs::create_dir_all(home.join(".gemini").join("antigravity")).unwrap();
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Auto, false).unwrap(),
            SlotKind::App
        );
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Auto, true).unwrap(),
            SlotKind::Cli
        );
        fs::remove_dir_all(home.join(".gemini").join("antigravity")).unwrap();

        // 3. Only `app` slot file exists -> Auto picks App and NEVER creates `.gemini/antigravity-cli`
        let app_file = home.join(".gemini").join("jetski-standalone-oauth-token");
        fs::write(&app_file, b"{}").unwrap();
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Auto, true).unwrap(),
            SlotKind::App
        );
        assert!(!home.join(".gemini").join("antigravity-cli").exists());

        // 4. Both `cli` and `app` slot files exist -> Policy 3A rejects guessing with exit 2
        let cli_dir = home.join(".gemini").join("antigravity-cli");
        fs::create_dir_all(&cli_dir).unwrap();
        let cli_file = cli_dir.join("antigravity-oauth-token");
        fs::write(&cli_file, b"{}").unwrap();
        let amb = resolve_slot_kind_for_home(&home, SlotChoice::Auto, true).unwrap_err();
        assert_eq!(amb.exit_code.as_i32(), 2);
        assert_eq!(amb.error_code, "ambiguous_slot");
        assert!(amb.message.contains("antigravity-oauth-token"));
        assert!(amb.message.contains("jetski-standalone-oauth-token"));
        assert!(amb.message.contains("--slot cli"));
        assert!(amb.message.contains("--slot app"));
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Cli, true).unwrap(),
            SlotKind::Cli
        );
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::App, true).unwrap(),
            SlotKind::App
        );

        // 5. Only `cli` slot file exists -> Auto picks Cli
        fs::remove_file(&app_file).unwrap();
        assert_eq!(
            resolve_slot_kind_for_home(&home, SlotChoice::Auto, false).unwrap(),
            SlotKind::Cli
        );

        // 6. Distinct L1 lock paths for Cli vs App under the same HOME
        let base =
            HeadlessPaths::with_explicit(home, tmp.path().join("data"), tmp.path().join("cache"));
        let p_cli = base.clone().with_slot_kind(SlotKind::Cli);
        let p_app = base.with_slot_kind(SlotKind::App);
        assert_eq!(p_cli.active_slot_filename(), "antigravity-oauth-token");
        assert_eq!(
            p_app.active_slot_filename(),
            "jetski-standalone-oauth-token"
        );
        assert_ne!(p_cli.active_slot_lock_file(), p_app.active_slot_lock_file());
    }
}
