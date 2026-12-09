use crate::domain::account::{
    validate_account_id, AccountRecord, DisableReasonCode, PendingAuthRecord, StoreIndex,
    MAX_PREVIOUS_RT_DIGESTS, STORE_SCHEMA_VERSION,
};
use crate::domain::config::HeadlessConfig;
use crate::domain::quota::QuotaObservation;
use crate::domain::token::{token_digest, TokenRecord};
use crate::error::{format_safe_json_error, CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::store::fs_atomic::{
    cleanup_orphan_temp_files, ensure_private_dir, map_io_error, read_regular_file_opt_bounded,
    remove_file_durable, write_atomic_durable, MAX_STORE_FILE_BYTES,
};
use crate::store::locks::{with_store_write_lock, StoreWriteGuard};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

pub const DEFAULT_STORE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct StoreSnapshot {
    pub index: StoreIndex,
    pub accounts: Vec<AccountRecord>,
}

impl StoreSnapshot {
    pub fn selected_account(&self) -> Option<&AccountRecord> {
        let id = self.index.selected_account_id.as_deref()?;
        self.accounts.iter().find(|a| a.id == id)
    }

    pub fn select<'a>(&'a self, selector: &str) -> CliResult<&'a AccountRecord> {
        select_from_slice(&self.accounts, selector)
    }
}

/// Strictly validate account selector morphology (`AccountId` or email address) before lookup.
/// Rejects raw OAuth refresh tokens (`1//...`), access tokens (`ya29....`), JWTs (`eyJ...`), URLs, etc.
pub fn is_valid_account_selector_syntax(selector: &str) -> bool {
    if validate_account_id(selector).is_ok() {
        return true;
    }
    if selector.is_empty() || selector.len() > 254 {
        return false;
    }
    if selector.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(
                b,
                b'/' | b'\\' | b':' | b'?' | b'=' | b'&' | b'|' | b';' | b'\'' | b'"'
            )
    }) {
        return false;
    }
    let Some((local, domain)) = selector.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
}

/// Resolve an account by exact `AccountId` or case-insensitive `email`.
/// Never echoes the raw `selector` string in any error message so accidental secret paste cannot leak.
pub fn select_from_slice<'a>(
    accounts: &'a [AccountRecord],
    selector: &str,
) -> CliResult<&'a AccountRecord> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("Account selector cannot be empty."));
    }
    if !is_valid_account_selector_syntax(trimmed) {
        return Err(CliError::usage(
            "Invalid account selector format (expected an account ID or email address; never pass tokens or URLs as selectors).",
        ));
    }
    if let Some(exact_id) = accounts.iter().find(|a| a.id == trimmed) {
        return Ok(exact_id);
    }
    let mut email_matches = accounts
        .iter()
        .filter(|a| a.email.eq_ignore_ascii_case(trimmed));
    let Some(first) = email_matches.next() else {
        return Err(CliError::not_found(
            "No account matches the specified selector. Run `agy-switch-cli accounts list` to inspect saved accounts.",
        ));
    };
    if email_matches.next().is_some() {
        return Err(CliError::ambiguous(
            "Multiple accounts share that email address. Specify the exact account ID from `agy-switch-cli accounts list` instead.",
        ));
    }
    Ok(first)
}

#[derive(Debug, Clone)]
pub enum ImportUpsertOutcome {
    Imported(AccountRecord),
    Updated(AccountRecord),
    SkippedDuplicate(AccountRecord),
}

#[derive(Debug, Clone)]
pub struct StoreRepository {
    paths: HeadlessPaths,
    lock_timeout: Duration,
}

impl StoreRepository {
    pub fn new(paths: HeadlessPaths) -> Self {
        Self {
            paths,
            lock_timeout: DEFAULT_STORE_LOCK_TIMEOUT,
        }
    }

    pub fn paths(&self) -> &HeadlessPaths {
        &self.paths
    }

    pub fn lock_timeout(&self) -> Duration {
        self.lock_timeout
    }

    /// Pure read-only snapshot: zero file/dir creation, zero repairs, zero network.
    pub fn read_snapshot(&self) -> CliResult<StoreSnapshot> {
        let index_path = self.paths.index_file();
        let Some(bytes) =
            read_regular_file_opt_bounded(&index_path, MAX_STORE_FILE_BYTES, "Store index")?
        else {
            if self.paths.data_dir.join("accounts.json").exists() {
                return Err(CliError::data(format!(
                    "Data directory '{}' contains a legacy desktop `accounts.json` without headless `index.json`. Run `agy-switch-cli accounts import --from-legacy \"{}\"` into an independent directory.",
                    self.paths.data_dir.display(),
                    self.paths.data_dir.display()
                )));
            }
            match fs::read_dir(self.paths.accounts_dir()) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(mut entries) => {
                    if entries.any(|ent| {
                        ent.ok()
                            .and_then(|x| x.file_name().into_string().ok())
                            .is_some_and(|n| n.ends_with(".json") && !n.contains(".tmp."))
                    }) {
                        return Err(CliError::data(
                            "Account index `index.json` is missing while account files exist.",
                        ));
                    }
                }
                Err(e) => return Err(map_io_error(e, "Cannot inspect accounts directory")),
            }
            return Ok(StoreSnapshot {
                index: StoreIndex::new(0),
                accounts: Vec::new(),
            });
        };

        let index = parse_index_bytes(&bytes)?;
        let mut accounts = Vec::with_capacity(index.account_order.len());
        let mut seen = HashSet::with_capacity(index.account_order.len());

        for id in &index.account_order {
            validate_account_id(id).map_err(CliError::data)?;
            if !seen.insert(id.as_str()) {
                return Err(CliError::data(format!(
                    "Store index contains duplicate account ID '{id}'."
                )));
            }
            accounts.push(self.read_account_unchecked(id)?);
        }

        if let Some(ref sel) = index.selected_account_id {
            validate_account_id(sel).map_err(CliError::data)?;
            if !seen.contains(sel.as_str()) {
                return Err(CliError::data(format!(
                    "Store index `selected_account_id` ('{sel}') does not exist in `account_order`."
                )));
            }
        }

        Ok(StoreSnapshot { index, accounts })
    }

    fn read_account_opt_readonly(&self, id: &str) -> CliResult<Option<AccountRecord>> {
        validate_account_id(id).map_err(CliError::data)?;
        let path = self.paths.account_file(id);
        let Some(bytes) =
            read_regular_file_opt_bounded(&path, MAX_STORE_FILE_BYTES, "Account file")?
        else {
            return Ok(None);
        };
        let acc: AccountRecord = serde_json::from_slice(&bytes).map_err(|e| {
            CliError::data(format_safe_json_error(
                &format!("Account file '{}'", path.display()),
                &e,
            ))
        })?;
        if acc.schema_version != STORE_SCHEMA_VERSION {
            return Err(CliError::data(format!(
                "Unsupported account schema_version {} in '{}'.",
                acc.schema_version,
                path.display()
            )));
        }
        if acc.id != id {
            return Err(CliError::data(format!(
                "Account file ID mismatch: expected '{id}', found '{}'.",
                acc.id
            )));
        }
        Ok(Some(acc))
    }

    pub fn read_account_unchecked(&self, id: &str) -> CliResult<AccountRecord> {
        self.read_account_opt_readonly(id)?.ok_or_else(|| {
            CliError::data(format!(
                "Indexed account file '{}' is missing.",
                self.paths.account_file(id).display()
            ))
        })
    }

    /// Locate an existing account matching `refresh_token` and report whether it matched the
    /// active token (`false`) or inline superseded rotation history (`true`).
    pub fn find_account_match_by_refresh_token_readonly(
        &self,
        refresh_token: &str,
    ) -> CliResult<Option<(AccountRecord, bool)>> {
        let trimmed = refresh_token.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let fp = token_digest(trimmed);
        let snap = self.read_snapshot()?;
        for acc in snap.accounts {
            if acc.token.refresh_token_fingerprint() == fp {
                return Ok(Some((acc, false)));
            }
            if acc.has_superseded_refresh_token_digest(&fp) {
                return Ok(Some((acc, true)));
            }
        }
        Ok(None)
    }

    /// Pure read-only strict listing of durable `PendingAuthRecord` files (`<data_dir>/state/pending_auth/*.json`).
    pub fn list_pending_auth_readonly(&self) -> CliResult<Vec<PendingAuthRecord>> {
        let dir = self.paths.pending_auth_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot inspect pending_auth directory '{}'", dir.display()),
                ))
            }
        };
        let mut records = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name_str.ends_with(".json") || name_str.contains(".tmp.") {
                continue;
            }
            if let Some(bytes) =
                read_regular_file_opt_bounded(&path, MAX_STORE_FILE_BYTES, "Pending auth file")?
            {
                let rec: PendingAuthRecord = serde_json::from_slice(&bytes).map_err(|e| {
                    CliError::data(format_safe_json_error(
                        &format!("Pending auth file '{}'", path.display()),
                        &e,
                    ))
                })?;
                if rec.schema_version != STORE_SCHEMA_VERSION {
                    return Err(CliError::data(format!(
                        "Unsupported pending auth schema_version {} in '{}'.",
                        rec.schema_version,
                        path.display()
                    )));
                }
                validate_account_id(&rec.id).map_err(CliError::data)?;
                if name_str != format!("{}.json", rec.id) {
                    return Err(CliError::data(format!(
                        "Pending auth file name '{}' does not match record ID '{}'.",
                        name_str, rec.id
                    )));
                }
                records.push(rec);
            }
        }
        records.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(records)
    }

    /// Best-effort read-only scan of valid `PendingAuthRecord` files used when checking whether
    /// `accounts add` resumes an interrupted token exchange without failing on unrelated corrupt files.
    pub fn list_valid_pending_auth_lossy(&self) -> Vec<PendingAuthRecord> {
        let Ok(entries) = fs::read_dir(self.paths.pending_auth_dir()) else {
            return Vec::new();
        };
        let mut records = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name_str.ends_with(".json") || name_str.contains(".tmp.") {
                continue;
            }
            let Ok(Some(bytes)) =
                read_regular_file_opt_bounded(&path, MAX_STORE_FILE_BYTES, "Pending auth file")
            else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<PendingAuthRecord>(&bytes) else {
                continue;
            };
            if rec.schema_version == STORE_SCHEMA_VERSION
                && validate_account_id(&rec.id).is_ok()
                && name_str == format!("{}.json", rec.id)
            {
                records.push(rec);
            }
        }
        records.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        records
    }

    /// Pure read-only config fetch (`<data_dir>/config.json`): returns `HeadlessConfig::default()` when absent.
    pub fn read_config(&self) -> CliResult<HeadlessConfig> {
        let (cfg, _) = self.read_config_with_warnings()?;
        Ok(cfg)
    }

    pub fn read_config_with_warnings(&self) -> CliResult<(HeadlessConfig, Vec<String>)> {
        read_headless_config_readonly(&self.paths)
    }

    /// Execute a synchronous write transaction protected by L3 `StoreWriteLock`.
    /// Legacy `state/token_lineage/` and `state/pending_lineage/` directories on disk are silently ignored.
    pub fn with_write_lock<T>(
        &self,
        f: impl FnOnce(&StoreWriteTx<'_>) -> CliResult<T>,
    ) -> CliResult<T> {
        self.paths.ensure_not_legacy_store_dir()?;
        with_store_write_lock(&self.paths, self.lock_timeout, |guard| {
            ensure_private_dir(&self.paths.data_dir)?;
            ensure_private_dir(&self.paths.accounts_dir())?;
            ensure_private_dir(&self.paths.state_dir())?;
            ensure_private_dir(&self.paths.leases_dir())?;
            ensure_private_dir(&self.paths.pending_auth_dir())?;
            ensure_private_dir(&self.paths.store_locks_dir())?;

            cleanup_orphan_temp_files(&self.paths.data_dir, Duration::from_secs(60));
            cleanup_orphan_temp_files(&self.paths.accounts_dir(), Duration::from_secs(60));
            cleanup_orphan_temp_files(&self.paths.state_dir(), Duration::from_secs(60));
            cleanup_orphan_temp_files(&self.paths.pending_auth_dir(), Duration::from_secs(60));
            crate::session::process::cleanup_stale_leases_under_write_lock(&self.paths);

            let tx = StoreWriteTx {
                repo: self,
                _guard: guard,
            };
            f(&tx)
        })
    }
}

fn find_matching_account_in_slice<'a>(
    accounts: &'a [AccountRecord],
    candidate_id: Option<&str>,
    refresh_token: &str,
    email: &str,
    client_key: Option<&str>,
) -> Option<&'a AccountRecord> {
    let rt_trimmed = refresh_token.trim();
    let email_trimmed = email.trim();
    accounts.iter().find(|acc| {
        let same_id = candidate_id.is_some_and(|cid| acc.id == cid);
        let same_rt = !rt_trimmed.is_empty()
            && (acc.token.refresh_token.trim() == rt_trimmed
                || acc.has_superseded_refresh_token(rt_trimmed));
        let same_email_and_compatible_client = !email_trimmed.is_empty()
            && acc.email.eq_ignore_ascii_case(email_trimmed)
            && (acc.token.oauth_client_key.as_deref() == client_key
                || acc.token.oauth_client_key.is_none()
                || client_key.is_none());
        same_id || same_rt || same_email_and_compatible_client
    })
}

pub struct StoreWriteTx<'a> {
    repo: &'a StoreRepository,
    _guard: &'a StoreWriteGuard<'a>,
}

impl<'a> StoreWriteTx<'a> {
    pub fn paths(&self) -> &HeadlessPaths {
        &self.repo.paths
    }

    pub fn load_index_or_init(&self, now_unix: i64) -> CliResult<StoreIndex> {
        let index_path = self.repo.paths.index_file();
        match read_regular_file_opt_bounded(&index_path, MAX_STORE_FILE_BYTES, "Store index")? {
            Some(bytes) => parse_index_bytes(&bytes),
            None => Ok(StoreIndex::new(now_unix)),
        }
    }

    pub fn save_index(&self, index: &mut StoreIndex, now_unix: i64) -> CliResult<()> {
        index.schema_version = STORE_SCHEMA_VERSION;
        index.revision = index.revision.saturating_add(1);
        index.updated_at = now_unix;
        let bytes = serde_json::to_vec_pretty(index)
            .map_err(|_| CliError::data("Failed to serialize index.json."))?;
        write_atomic_durable(&self.repo.paths.index_file(), &bytes)
    }

    pub fn save_account(&self, account: &AccountRecord) -> CliResult<()> {
        validate_account_id(&account.id).map_err(CliError::data)?;
        if account.token.expiry_timestamp <= 0 {
            return Err(CliError::data(format!(
                "Invalid expiry_timestamp ({}) for account '{}': must be positive Unix seconds.",
                account.token.expiry_timestamp, account.id
            )));
        }

        let compact_owned;
        let to_write = if account.previous_refresh_token_digests.len() > MAX_PREVIOUS_RT_DIGESTS {
            let mut compact = account.clone();
            let excess = compact.previous_refresh_token_digests.len() - MAX_PREVIOUS_RT_DIGESTS;
            compact.previous_refresh_token_digests.drain(0..excess);
            compact_owned = compact;
            &compact_owned
        } else {
            account
        };

        let bytes = serde_json::to_vec_pretty(to_write).map_err(|_| {
            CliError::data(format!("Failed to serialize account '{}'.", to_write.id))
        })?;
        write_atomic_durable(&self.repo.paths.account_file(&to_write.id), &bytes)
    }

    pub fn load_account_opt(&self, id: &str) -> CliResult<Option<AccountRecord>> {
        self.repo.read_account_opt_readonly(id)
    }

    pub fn save_pending_auth(&self, pending: &PendingAuthRecord) -> CliResult<()> {
        validate_account_id(&pending.id).map_err(CliError::data)?;
        ensure_private_dir(&self.repo.paths.pending_auth_dir())?;
        let target = self.repo.paths.pending_auth_file(&pending.id);
        let bytes = serde_json::to_vec_pretty(pending)
            .map_err(|_| CliError::data("Failed to serialize pending auth record."))?;
        write_atomic_durable(&target, &bytes)
    }

    pub fn remove_pending_auth(&self, pending_id: &str) -> CliResult<()> {
        validate_account_id(pending_id).map_err(CliError::data)?;
        let path = self.repo.paths.pending_auth_file(pending_id);
        let _ = remove_file_durable(&path, "pending auth file")?;
        Ok(())
    }

    pub(crate) fn find_existing_in_index(
        &self,
        index: &StoreIndex,
        candidate_id: Option<&str>,
        refresh_token: &str,
        email: &str,
        client_key: Option<&str>,
    ) -> CliResult<Option<AccountRecord>> {
        let mut loaded = Vec::with_capacity(index.account_order.len());
        for existing_id in &index.account_order {
            if let Some(acc) = self.load_account_opt(existing_id)? {
                loaded.push(acc);
            }
        }
        Ok(
            find_matching_account_in_slice(&loaded, candidate_id, refresh_token, email, client_key)
                .cloned(),
        )
    }

    /// Upsert a verified account record (insert new or merge into existing by matching ID,
    /// active/inline-superseded `refresh_token`, or `email` + compatible client).
    /// Rejects superseded rotated refresh tokens while preserving `Manual` / `AccountSuspended` disablement.
    pub fn upsert_account(
        &self,
        candidate: AccountRecord,
        select_if_first: bool,
        now_unix: i64,
    ) -> CliResult<(AccountRecord, bool)> {
        validate_account_id(&candidate.id).map_err(CliError::data)?;
        let mut index = self.load_index_or_init(now_unix)?;
        let existing_match = self.find_existing_in_index(
            &index,
            Some(&candidate.id),
            &candidate.token.refresh_token,
            &candidate.email,
            candidate.token.oauth_client_key.as_deref(),
        )?;

        if let Some(mut latest) = existing_match {
            if latest.has_superseded_refresh_token(&candidate.token.refresh_token) {
                return Err(CliError::conflict(
                    "stale_rotated_refresh_token",
                    format!(
                        "Refusing to overwrite rotated refresh_token on account '{}' with a previously superseded token.",
                        latest.id
                    ),
                ));
            }
            let token_changed_or_verified = latest.token.refresh_token.trim()
                != candidate.token.refresh_token.trim()
                || candidate.token.granted_scopes.is_some();
            if !candidate.email.trim().is_empty() {
                latest.email = candidate.email;
            }
            if candidate.name.is_some() {
                latest.name = candidate.name;
            }
            if candidate.custom_label.is_some() {
                latest.custom_label = candidate.custom_label;
            }
            let preserved_project = candidate
                .token
                .project_id
                .clone()
                .or_else(|| latest.token.project_id.clone());
            latest.record_token_transition(TokenRecord {
                project_id: preserved_project,
                ..candidate.token
            });
            for sup_dig in &candidate.previous_refresh_token_digests {
                latest.record_superseded_digest(sup_dig);
            }
            if let Some(q) = candidate.quota {
                latest.update_quota(q);
            }
            merge_disable_flags(
                &mut latest,
                candidate.disabled,
                candidate.disabled_code,
                candidate.disabled_detail,
                candidate.disabled_at,
                token_changed_or_verified,
            );
            self.save_account(&latest)?;
            return Ok((latest, false));
        }

        self.save_account(&candidate)?;
        index.account_order.push(candidate.id.clone());
        if select_if_first && index.selected_account_id.is_none() {
            index.selected_account_id = Some(candidate.id.clone());
        }
        self.save_index(&mut index, now_unix)?;
        Ok((candidate, true))
    }

    /// Safe backup/legacy import entry point:
    /// - Rejects inline-superseded rotated refresh tokens (even when `overwrite == true`);
    /// - When `overwrite == false` (default), skips duplicates without modifying disk (`SkippedDuplicate`);
    /// - When `overwrite == true`, preserves fresher `access_token`/`expiry_timestamp` if `refresh_token` matches.
    pub fn import_account_checked(
        &self,
        candidate: AccountRecord,
        overwrite: bool,
        select_if_first: bool,
        now_unix: i64,
    ) -> CliResult<ImportUpsertOutcome> {
        validate_account_id(&candidate.id).map_err(CliError::data)?;
        let mut index = self.load_index_or_init(now_unix)?;
        let existing_match = self.find_existing_in_index(
            &index,
            Some(&candidate.id),
            &candidate.token.refresh_token,
            &candidate.email,
            candidate.token.oauth_client_key.as_deref(),
        )?;

        if let Some(mut latest) = existing_match {
            if !overwrite {
                return Ok(ImportUpsertOutcome::SkippedDuplicate(latest));
            }
            if latest.has_superseded_refresh_token(&candidate.token.refresh_token) {
                return Err(CliError::conflict(
                    "stale_rotated_refresh_token",
                    format!(
                        "Refusing to overwrite rotated refresh_token on account '{}' with a superseded backup token.",
                        latest.id
                    ),
                ));
            }

            let same_rt = latest.token.refresh_token.trim() == candidate.token.refresh_token.trim();
            if !candidate.email.trim().is_empty() {
                latest.email = candidate.email;
            }
            if candidate.name.is_some() {
                latest.name = candidate.name;
            }
            if candidate.custom_label.is_some() {
                latest.custom_label = candidate.custom_label;
            }
            if same_rt && latest.token.expiry_timestamp >= candidate.token.expiry_timestamp {
                if latest.token.project_id.is_none() {
                    latest.token.project_id = candidate.token.project_id;
                }
                if latest.token.oauth_client_key.is_none() {
                    latest.token.oauth_client_key = candidate.token.oauth_client_key;
                }
                if latest.token.granted_scopes.is_none() {
                    latest.token.granted_scopes = candidate.token.granted_scopes;
                }
            } else {
                let preserved_project = candidate
                    .token
                    .project_id
                    .clone()
                    .or_else(|| latest.token.project_id.clone());
                let preserved_client = candidate.token.oauth_client_key.clone().or_else(|| {
                    same_rt
                        .then(|| latest.token.oauth_client_key.clone())
                        .flatten()
                });
                let preserved_scopes = candidate.token.granted_scopes.clone().or_else(|| {
                    same_rt
                        .then(|| latest.token.granted_scopes.clone())
                        .flatten()
                });
                latest.record_token_transition(TokenRecord {
                    project_id: preserved_project,
                    oauth_client_key: preserved_client,
                    granted_scopes: preserved_scopes,
                    ..candidate.token
                });
            }
            if let Some(q) = candidate.quota {
                latest.update_quota(q);
            }
            merge_disable_flags(
                &mut latest,
                candidate.disabled,
                candidate.disabled_code,
                candidate.disabled_detail,
                candidate.disabled_at,
                !same_rt,
            );
            self.save_account(&latest)?;
            return Ok(ImportUpsertOutcome::Updated(latest));
        }

        self.save_account(&candidate)?;
        index.account_order.push(candidate.id.clone());
        if select_if_first && index.selected_account_id.is_none() {
            index.selected_account_id = Some(candidate.id.clone());
        }
        self.save_index(&mut index, now_unix)?;
        Ok(ImportUpsertOutcome::Imported(candidate))
    }

    /// Field-level merge of a refreshed/rotated `TokenRecord` into the latest disk `AccountRecord`.
    /// Preserves concurrent `quota`, `custom_label`, and `Manual` / `AccountSuspended` disablement.
    pub fn merge_refreshed_token(
        &self,
        account_id: &str,
        new_token: TokenRecord,
        discovered_name: Option<String>,
        now_unix: i64,
    ) -> CliResult<AccountRecord> {
        let index = self.load_index_or_init(now_unix)?;
        if !index.account_order.iter().any(|id| id == account_id) {
            return Err(CliError::not_found(format!(
                "Account '{account_id}' was removed before token persistence."
            )));
        }
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!("Account file for '{account_id}' is missing."))
        })?;

        if latest.has_superseded_refresh_token(&new_token.refresh_token) {
            return Err(CliError::conflict(
                "stale_rotated_refresh_token",
                format!("Refusing to merge superseded refresh_token into account '{account_id}'."),
            ));
        }

        let preserved_project = new_token
            .project_id
            .clone()
            .or_else(|| latest.token.project_id.clone());
        latest.record_token_transition(TokenRecord {
            project_id: preserved_project,
            ..new_token
        });
        if latest
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            if let Some(name) = discovered_name.filter(|n| !n.trim().is_empty()) {
                latest.name = Some(name);
            }
        }
        if latest.disabled
            && matches!(
                latest.disabled_code,
                Some(DisableReasonCode::RevokedOrExpiredGrant)
            )
        {
            latest.disabled = false;
            latest.disabled_code = None;
            latest.disabled_detail = None;
            latest.disabled_at = None;
        }
        self.save_account(&latest)?;
        Ok(latest)
    }

    /// Merge a newly issued token from `auth reauthorize`, clearing only auth-grant/scope disablement
    /// while preserving `Manual` / `AccountSuspended`.
    pub fn merge_reauthorized_token(
        &self,
        account_id: &str,
        new_token: TokenRecord,
        discovered_name: Option<String>,
        missing_scopes: &[String],
        now_unix: i64,
    ) -> CliResult<AccountRecord> {
        let mut merged =
            self.merge_refreshed_token(account_id, new_token, discovered_name, now_unix)?;
        if missing_scopes.is_empty() {
            if merged.disabled
                && matches!(
                    merged.disabled_code,
                    Some(
                        DisableReasonCode::RevokedOrExpiredGrant
                            | DisableReasonCode::ScopeReauthRequired
                    )
                )
            {
                merged.disabled = false;
                merged.disabled_code = None;
                merged.disabled_detail = None;
                merged.disabled_at = None;
            }
        } else {
            merged.disabled = true;
            if !matches!(
                merged.disabled_code,
                Some(DisableReasonCode::Manual | DisableReasonCode::AccountSuspended)
            ) {
                merged.disabled_code = Some(DisableReasonCode::ScopeReauthRequired);
                merged.disabled_detail = Some(format!(
                    "Reauthorization still missing required scope(s): {}",
                    missing_scopes.join(", ")
                ));
                merged.disabled_at = Some(now_unix);
            }
        }
        self.save_account(&merged)?;
        Ok(merged)
    }

    pub fn mark_account_disabled(
        &self,
        account_id: &str,
        code: DisableReasonCode,
        detail: Option<String>,
        now_unix: i64,
    ) -> CliResult<AccountRecord> {
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!("Account '{account_id}' does not exist."))
        })?;
        let preserve_manual_or_suspended = latest.disabled
            && matches!(
                latest.disabled_code,
                Some(DisableReasonCode::Manual | DisableReasonCode::AccountSuspended)
            )
            && !matches!(
                code,
                DisableReasonCode::Manual | DisableReasonCode::AccountSuspended
            );
        latest.disabled = true;
        if !preserve_manual_or_suspended {
            latest.disabled_code = Some(code);
            latest.disabled_detail = detail;
            latest.disabled_at = Some(now_unix);
        }
        self.save_account(&latest)?;
        Ok(latest)
    }

    pub fn mark_account_enabled(&self, account_id: &str) -> CliResult<AccountRecord> {
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!("Account '{account_id}' does not exist."))
        })?;
        latest.disabled = false;
        latest.disabled_code = None;
        latest.disabled_detail = None;
        latest.disabled_at = None;
        latest.validation_blocked = false;
        latest.validation_blocked_until = None;
        latest.validation_blocked_reason = None;
        latest.validation_url = None;
        self.save_account(&latest)?;
        Ok(latest)
    }

    /// Update or clear an account's `custom_label` inside `L3`.
    pub fn set_account_custom_label(
        &self,
        account_id: &str,
        custom_label: Option<&str>,
    ) -> CliResult<AccountRecord> {
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!("Account '{account_id}' does not exist."))
        })?;
        latest.custom_label = custom_label
            .map(|raw| {
                crate::cli::dto::terminal_text(raw)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|s| !s.is_empty());
        self.save_account(&latest)?;
        Ok(latest)
    }

    pub fn update_account_identity_metadata(
        &self,
        account_id: &str,
        discovered_email: Option<&str>,
        discovered_name: Option<&str>,
        custom_label: Option<&str>,
    ) -> CliResult<AccountRecord> {
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!("Account '{account_id}' does not exist."))
        })?;
        if let Some(email) = discovered_email.map(str::trim).filter(|s| !s.is_empty()) {
            latest.email = email.to_string();
        }
        if let Some(name) = discovered_name.map(str::trim).filter(|s| !s.is_empty()) {
            if latest
                .name
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                latest.name = Some(name.to_string());
            }
        }
        if let Some(label) = custom_label.map(str::trim).filter(|s| !s.is_empty()) {
            latest.custom_label = Some(label.to_string());
        }
        self.save_account(&latest)?;
        Ok(latest)
    }

    /// Field-level merge of a fresh `QuotaObservation` without touching rotated tokens.
    pub fn merge_quota_observation(
        &self,
        account_id: &str,
        quota: QuotaObservation,
        discovered_project_id: Option<String>,
        validation_block: Option<(String, Option<String>)>,
        allow_clear_validation_block: bool,
    ) -> CliResult<AccountRecord> {
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!(
                "Account '{account_id}' was removed during quota refresh."
            ))
        })?;
        if let Some(pid) = discovered_project_id.filter(|s| !s.trim().is_empty()) {
            if allow_clear_validation_block || latest.token.project_id.is_none() {
                latest.token.project_id = Some(pid);
            }
        }
        if let Some((reason, validation_url)) = validation_block {
            latest.validation_blocked = true;
            latest.validation_blocked_reason = Some(reason);
            if validation_url.is_some() {
                latest.validation_url = validation_url;
            }
        } else if allow_clear_validation_block && !quota.is_forbidden && latest.validation_blocked {
            latest.validation_blocked = false;
            latest.validation_blocked_until = None;
            latest.validation_blocked_reason = None;
            latest.validation_url = None;
        }
        latest.update_quota(quota);
        self.save_account(&latest)?;
        Ok(latest)
    }

    pub fn commit_selected_account(
        &self,
        account_id: &str,
        now_unix: i64,
    ) -> CliResult<(StoreIndex, AccountRecord)> {
        self.commit_selected_account_with_slot_owner(account_id, None, now_unix)
    }

    /// Commit `selected_account_id` and per-account switch timestamps inside a single `L3` transaction.
    pub fn commit_selected_account_with_slot_owner(
        &self,
        account_id: &str,
        observed_slot_owner: Option<Option<&str>>,
        now_unix: i64,
    ) -> CliResult<(StoreIndex, AccountRecord)> {
        let mut index = self.load_index_or_init(now_unix)?;
        if !index.account_order.iter().any(|id| id == account_id) {
            return Err(CliError::not_found(format!(
                "Target account '{account_id}' was removed before index commit."
            )));
        }
        let outgoing_id = match observed_slot_owner {
            Some(owner) => owner,
            None => index.selected_account_id.as_deref(),
        };
        if let Some(prev_id) = outgoing_id.filter(|prev| *prev != account_id) {
            match self.load_account_opt(prev_id) {
                Ok(Some(mut prev_acc))
                    if prev_acc.id == prev_id
                        && prev_acc.schema_version == STORE_SCHEMA_VERSION
                        && prev_acc.token.expiry_timestamp > 0 =>
                {
                    prev_acc.last_switched_out_at = Some(now_unix);
                    prev_acc.last_used = now_unix;
                    self.save_account(&prev_acc)?;
                }
                Ok(_) => {}
                Err(e) if e.error_code == "data_error" => {}
                Err(e) => return Err(e),
            }
        }
        let mut latest = self.load_account_opt(account_id)?.ok_or_else(|| {
            CliError::not_found(format!(
                "Target account file '{account_id}' is missing before index commit."
            ))
        })?;
        let selected_matches_or_unset = index
            .selected_account_id
            .as_deref()
            .is_none_or(|sel| sel == account_id);
        let already_active_session = outgoing_id == Some(account_id)
            && selected_matches_or_unset
            && latest.last_switched_in_at.is_some_and(|in_at| {
                in_at > 0
                    && latest
                        .last_switched_out_at
                        .is_none_or(|out_at| in_at > out_at)
            });
        if !already_active_session {
            latest.last_switched_in_at = Some(now_unix);
        }
        latest.last_switched_out_at = None;
        latest.last_used = now_unix;
        self.save_account(&latest)?;
        index.selected_account_id = Some(account_id.to_string());
        self.save_index(&mut index, now_unix)?;
        Ok((index, latest))
    }

    pub fn reorder_accounts(
        &self,
        ordered_ids: Vec<String>,
        now_unix: i64,
    ) -> CliResult<StoreIndex> {
        let mut index = self.load_index_or_init(now_unix)?;
        if ordered_ids.len() != index.account_order.len() {
            return Err(CliError::usage(format!(
                "`accounts list --order` requires every saved account exactly once (expected {}, got {}).",
                index.account_order.len(),
                ordered_ids.len()
            )));
        }
        let existing_set: HashSet<&str> = index.account_order.iter().map(String::as_str).collect();
        let mut seen = HashSet::with_capacity(ordered_ids.len());
        for id in &ordered_ids {
            if !existing_set.contains(id.as_str()) {
                return Err(CliError::not_found(format!(
                    "Account '{id}' is not in the current store index."
                )));
            }
            if !seen.insert(id.as_str()) {
                return Err(CliError::usage(format!(
                    "Duplicate account '{id}' in order arguments."
                )));
            }
        }
        index.account_order = ordered_ids;
        self.save_index(&mut index, now_unix)?;
        Ok(index)
    }

    /// Delete account and propagate index save, file removal, and parent dir `fsync` errors.
    pub fn delete_account(&self, account_id: &str, force: bool, now_unix: i64) -> CliResult<bool> {
        self.delete_account_impl(account_id, force, false, now_unix)
    }

    /// Idempotent account deletion replay used after clearing active credential replicas.
    pub fn complete_account_deletion_idempotent(
        &self,
        account_id: &str,
        now_unix: i64,
    ) -> CliResult<bool> {
        self.delete_account_impl(account_id, true, true, now_unix)
    }

    fn delete_account_impl(
        &self,
        account_id: &str,
        force: bool,
        idempotent_replay: bool,
        now_unix: i64,
    ) -> CliResult<bool> {
        validate_account_id(account_id).map_err(CliError::data)?;
        let mut index = self.load_index_or_init(now_unix)?;
        let in_index = index.account_order.iter().any(|id| id == account_id);
        let was_selected = index.selected_account_id.as_deref() == Some(account_id);
        if !idempotent_replay {
            if !in_index {
                return Err(CliError::not_found(format!(
                    "Account '{account_id}' does not exist."
                )));
            }
            if was_selected && !force {
                return Err(CliError::usage(format!(
                    "Account '{account_id}' is currently selected. Switch to another account first, or pass `--force` (and `--clear-active-slot` to also remove the active credential file)."
                )));
            }
        }

        let acc_path = self.repo.paths.account_file(account_id);
        match fs::symlink_metadata(&acc_path) {
            Ok(m) if !m.file_type().is_file() => {
                return Err(CliError::data(format!(
                    "Refusing to delete non-regular store file '{}'.",
                    acc_path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot inspect store file '{}'", acc_path.display()),
                ))
            }
        }

        if in_index || was_selected {
            index.account_order.retain(|id| id != account_id);
            if was_selected {
                index.selected_account_id = None;
            }
            self.save_index(&mut index, now_unix)?;
        }

        let _ = remove_file_durable(&acc_path, "account file")?;
        Ok(was_selected)
    }
}

fn merge_disable_flags(
    latest: &mut AccountRecord,
    cand_disabled: bool,
    cand_code: Option<DisableReasonCode>,
    cand_detail: Option<String>,
    cand_at: Option<i64>,
    allow_clear_auth_disable: bool,
) {
    if cand_disabled {
        latest.disabled = true;
        if !matches!(
            latest.disabled_code,
            Some(DisableReasonCode::Manual | DisableReasonCode::AccountSuspended)
        ) || matches!(
            cand_code,
            Some(DisableReasonCode::Manual | DisableReasonCode::AccountSuspended)
        ) {
            latest.disabled_code = cand_code;
            latest.disabled_detail = cand_detail;
            latest.disabled_at = cand_at;
        }
    } else if allow_clear_auth_disable
        && latest.disabled
        && matches!(
            latest.disabled_code,
            Some(DisableReasonCode::RevokedOrExpiredGrant | DisableReasonCode::ScopeReauthRequired)
        )
    {
        latest.disabled = false;
        latest.disabled_code = None;
        latest.disabled_detail = None;
        latest.disabled_at = None;
    }
}

fn parse_index_bytes(bytes: &[u8]) -> CliResult<StoreIndex> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CliError::data("Store index `index.json` is not valid UTF-8."))?;
    let index: StoreIndex = serde_json::from_str(text.trim_start_matches(['\u{feff}', '\0']))
        .map_err(|e| CliError::data(format_safe_json_error("Store index `index.json`", &e)))?;
    if index.schema_version != STORE_SCHEMA_VERSION {
        return Err(CliError::data(format!(
            "Unsupported index.json schema_version {} (expected {}).",
            index.schema_version, STORE_SCHEMA_VERSION
        )));
    }
    Ok(index)
}

pub fn read_headless_config_readonly(
    paths: &HeadlessPaths,
) -> CliResult<(HeadlessConfig, Vec<String>)> {
    let path = paths.config_file();
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((HeadlessConfig::default(), Vec::new()));
        }
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot inspect config file '{}'", path.display()),
            ))
        }
    };
    if !meta.file_type().is_file() {
        return Err(CliError::data(format!(
            "Config file '{}' must be a regular file, not a symlink, FIFO, or directory.",
            path.display()
        )));
    }
    let Some(bytes) = read_regular_file_opt_bounded(&path, MAX_STORE_FILE_BYTES, "Config file")?
    else {
        return Ok((HeadlessConfig::default(), Vec::new()));
    };
    let cfg: HeadlessConfig = serde_json::from_slice(&bytes).map_err(|e| {
        CliError::data(format_safe_json_error(
            &format!("Config file '{}'", path.display()),
            &e,
        ))
    })?;
    if cfg.schema_version != STORE_SCHEMA_VERSION {
        return Err(CliError::data(format!(
            "Unsupported config schema_version {} in '{}' (expected {}).",
            cfg.schema_version,
            path.display(),
            STORE_SCHEMA_VERSION
        )));
    }
    if let Some(ref raw_backend) = cfg.backend {
        if !matches!(raw_backend.as_str(), "auto" | "dual" | "file" | "keyring") {
            return Err(CliError::data(format!(
                "Unsupported `backend` setting in '{}'. Supported values: `auto`, `dual`, `file`, `keyring`.",
                path.display()
            )));
        }
    }
    if let Some(ref raw_slot) = cfg.slot {
        if !matches!(raw_slot.as_str(), "auto" | "cli" | "app") {
            return Err(CliError::data(format!(
                "Unsupported `slot` setting in '{}'. Supported values: `auto`, `cli`, `app`.",
                path.display()
            )));
        }
    }
    let mut warnings = Vec::new();
    let mode = meta.permissions().mode() & 0o777;
    let has_sensitive_cfg = !cfg.oauth.clients.is_empty()
        || cfg
            .network
            .proxy_url
            .as_deref()
            .is_some_and(|u| u.contains('@'));
    if has_sensitive_cfg && (mode & 0o077) != 0 {
        warnings.push(format!(
            "Config file '{}' contains sensitive settings with mode {:04o}; run `chmod 600 \"{}\"`.",
            path.display(),
            mode,
            path.display()
        ));
    }
    Ok((cfg, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_lineage_caps_at_512_fifo_and_ignores_legacy_lineage_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        let legacy_tok_lin = paths.state_dir().join("token_lineage");
        let legacy_pend_lin = paths.state_dir().join("pending_lineage");
        fs::create_dir_all(&legacy_tok_lin).unwrap();
        fs::create_dir_all(&legacy_pend_lin).unwrap();
        fs::write(legacy_tok_lin.join("corrupt.json"), b"{not-json").unwrap();
        fs::write(legacy_pend_lin.join("corrupt.json"), b"{not-json").unwrap();

        let repo = StoreRepository::new(paths);
        let now = 1_900_000_000i64;
        let mk_tok = |rt: &str| TokenRecord {
            access_token: "ya29.at".into(),
            refresh_token: rt.into(),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        };
        let mut acc = AccountRecord::new(
            "acc-0001".into(),
            "alice@example.com".into(),
            mk_tok("1//rt-0"),
            now,
        );
        for i in 1..=(MAX_PREVIOUS_RT_DIGESTS + 5) {
            acc.record_token_transition(mk_tok(&format!("1//rt-{i}")));
        }
        assert_eq!(
            acc.previous_refresh_token_digests.len(),
            MAX_PREVIOUS_RT_DIGESTS
        );
        assert!(!acc.has_superseded_refresh_token("1//rt-0"));
        assert!(acc.has_superseded_refresh_token("1//rt-5"));
        assert!(acc.has_superseded_refresh_token(&format!("1//rt-{}", MAX_PREVIOUS_RT_DIGESTS + 4)));

        repo.with_write_lock(|tx| {
            tx.upsert_account(acc, true, now)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(repo.read_snapshot().unwrap().accounts.len(), 1);
        assert!(legacy_tok_lin.join("corrupt.json").exists());
        assert!(legacy_pend_lin.join("corrupt.json").exists());
    }
}
