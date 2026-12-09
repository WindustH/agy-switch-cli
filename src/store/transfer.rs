use crate::domain::account::{
    validate_account_id, AccountRecord, DisableReasonCode, TransferAccountItem, TransferBundle,
    STORE_SCHEMA_VERSION, TRANSFER_SCHEMA_VERSION,
};
use crate::domain::quota::QuotaObservation;
use crate::domain::token::TokenRecord;
use crate::error::{format_safe_json_error, CliError, CliResult};
use crate::store::fs_atomic::{
    ensure_private_dir, map_io_error, read_regular_file_bounded, write_atomic_durable,
    write_atomic_durable_create_new, MAX_STORE_FILE_BYTES,
};
use crate::store::repository::{select_from_slice, ImportUpsertOutcome, StoreRepository};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportItemFailure {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub source: String,
    pub imported_count: usize,
    pub updated_count: usize,
    #[serde(default)]
    pub skipped_count: usize,
    pub failed_count: usize,
    pub imported_ids: Vec<String>,
    pub updated_ids: Vec<String>,
    #[serde(default)]
    pub skipped_ids: Vec<String>,
    pub failures: Vec<ImportItemFailure>,
}

impl ImportReport {
    fn new(source: &Path) -> Self {
        Self {
            source: source.to_string_lossy().into_owned(),
            ..Self::default()
        }
    }

    fn record_failure(
        &mut self,
        index: usize,
        identifier: Option<String>,
        reason: impl Into<String>,
    ) {
        self.failed_count += 1;
        self.failures.push(ImportItemFailure {
            index,
            identifier,
            reason: reason.into(),
        });
    }

    fn record_outcome(
        &mut self,
        index: usize,
        identifier: String,
        res: CliResult<ImportUpsertOutcome>,
    ) -> Option<String> {
        let (count, ids, saved) = match res {
            Ok(ImportUpsertOutcome::Imported(s)) => {
                (&mut self.imported_count, &mut self.imported_ids, s)
            }
            Ok(ImportUpsertOutcome::Updated(s)) => {
                (&mut self.updated_count, &mut self.updated_ids, s)
            }
            Ok(ImportUpsertOutcome::SkippedDuplicate(s)) => {
                (&mut self.skipped_count, &mut self.skipped_ids, s)
            }
            Err(e) => {
                self.record_failure(index, Some(identifier), e.message);
                return None;
            }
        };
        *count += 1;
        ids.push(saved.id.clone());
        Some(saved.id)
    }
}

fn normalize_opt_client_key(raw: Option<String>) -> Option<String> {
    raw.map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
}

fn non_empty_opt(raw: Option<String>) -> Option<String> {
    raw.filter(|s| !s.trim().is_empty())
}

/// Read-only import from a `TransferBundle` v1/v2 backup JSON file.
/// Skips duplicates by default (without `--overwrite`) and rejects inline-superseded rotated refresh tokens
/// even when `--overwrite` is requested.
pub fn import_transfer_bundle_file(
    repo: &StoreRepository,
    bundle_path: &Path,
    overwrite: bool,
    now_unix: i64,
) -> CliResult<ImportReport> {
    if crate::error::path_looks_like_accidental_secret(bundle_path) {
        return Err(CliError::usage(
            "`--from-file` expects a filesystem path to a transfer bundle JSON file, not a literal credential value (redacted).",
        ));
    }
    let bytes = read_regular_file_bounded(bundle_path, MAX_STORE_FILE_BYTES, "Import file")
        .map_err(|e| {
            if e.is_code(crate::error::codes::DATA_ERROR) {
                CliError::usage(e.message)
            } else {
                e
            }
        })?;

    // Support both `{ "schema_version": 1|2, "accounts": [...] }` and bare v1 array `[...]`
    let bundle: TransferBundle = if let Ok(b) = serde_json::from_slice::<TransferBundle>(&bytes) {
        if !matches!(b.schema_version, 0..=2) {
            return Err(CliError::data(format!(
                "Unsupported transfer bundle schema_version {} (supported: 1, 2).",
                b.schema_version
            )));
        }
        b
    } else if let Ok(items) = serde_json::from_slice::<Vec<TransferAccountItem>>(&bytes) {
        TransferBundle {
            schema_version: 1,
            accounts: items,
        }
    } else {
        return Err(CliError::data(format!(
            "Import file '{}' is not a valid v1/v2 transfer bundle JSON.",
            bundle_path.display()
        )));
    };

    let mut report = ImportReport::new(bundle_path);

    for (idx, item) in bundle.accounts.into_iter().enumerate() {
        let email = item.email.trim().to_string();
        let rt = item.refresh_token.trim().to_string();
        let ident = (!email.is_empty()).then(|| email.clone());

        if email.is_empty() || !email.contains('@') {
            report.record_failure(idx, ident, "Missing or invalid email address.");
            continue;
        }
        if rt.is_empty() {
            report.record_failure(idx, Some(email), "Empty refresh_token.");
            continue;
        }

        let id = format!("acc-{}", Uuid::new_v4().simple());
        let token = TokenRecord {
            access_token: String::new(),
            refresh_token: rt,
            expires_in: 0,
            // Positive minimal Unix timestamp so serialization invariants hold while marking token expired
            expiry_timestamp: 1,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: normalize_opt_client_key(item.oauth_client_key),
            // Imported from refresh_token only -> granted_scopes strictly unknown (`None`)
            granted_scopes: None,
            project_id: non_empty_opt(item.project_id),
            is_gcp_tos: item.is_gcp_tos,
        };
        let mut record = AccountRecord::new(id, email.clone(), token, now_unix);
        record.name = non_empty_opt(item.name);
        record.custom_label = non_empty_opt(item.custom_label);

        let res =
            repo.with_write_lock(|tx| tx.import_account_checked(record, overwrite, true, now_unix));
        report.record_outcome(idx, email, res);
    }

    Ok(report)
}

#[derive(Deserialize)]
struct LegacyIndex {
    #[serde(default)]
    accounts: Vec<LegacySummary>,
    #[serde(default)]
    current_account_id: Option<String>,
}

#[derive(Deserialize)]
struct LegacySummary {
    id: String,
}

#[derive(Deserialize)]
struct LegacyTokenData {
    #[serde(default)]
    access_token: String,
    refresh_token: String,
    #[serde(default)]
    expires_in: i64,
    #[serde(default)]
    expiry_timestamp: i64,
    #[serde(default = "default_bearer")]
    token_type: String,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    is_gcp_tos: bool,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    oauth_client_key: Option<String>,
}

fn default_bearer() -> String {
    "Bearer".to_string()
}

#[derive(Deserialize)]
struct LegacyAccount {
    id: String,
    email: String,
    #[serde(default)]
    name: Option<String>,
    token: LegacyTokenData,
    #[serde(default)]
    quota: Option<QuotaObservation>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    disabled_reason: Option<String>,
    #[serde(default)]
    disabled_at: Option<i64>,
    #[serde(default)]
    validation_blocked: bool,
    #[serde(default)]
    validation_blocked_until: Option<i64>,
    #[serde(default)]
    validation_blocked_reason: Option<String>,
    #[serde(default)]
    validation_url: Option<String>,
    #[serde(default)]
    created_at: i64,
    #[serde(default)]
    last_used: i64,
    #[serde(default)]
    custom_label: Option<String>,
}

/// Strictly read-only migration from a legacy desktop `agy-switch` directory (e.g. `~/.antigravity_tools`).
/// Never writes, locks, or touches any file inside `legacy_dir`.
pub fn import_from_legacy_dir(
    repo: &StoreRepository,
    legacy_dir: &Path,
    overwrite: bool,
    now_unix: i64,
) -> CliResult<ImportReport> {
    if crate::error::path_looks_like_accidental_secret(legacy_dir) {
        return Err(CliError::usage(
            "`--from-legacy` expects a filesystem directory path, not a literal credential value (redacted).",
        ));
    }
    if legacy_dir == repo.paths().data_dir {
        return Err(CliError::usage(
            "Source `--from-legacy` directory cannot be the same as target `--data-dir`.",
        ));
    }
    let meta = fs::metadata(legacy_dir).map_err(|e| {
        map_io_error(
            e,
            &format!("Cannot access legacy directory '{}'", legacy_dir.display()),
        )
    })?;
    if !meta.is_dir() {
        return Err(CliError::usage(format!(
            "Legacy path '{}' must be a directory.",
            legacy_dir.display()
        )));
    }

    let legacy_index_path = legacy_dir.join("accounts.json");
    let index_bytes =
        read_regular_file_bounded(&legacy_index_path, MAX_STORE_FILE_BYTES, "Legacy index")?;
    let legacy_index: LegacyIndex = serde_json::from_slice(&index_bytes).map_err(|e| {
        CliError::data(format_safe_json_error(
            &format!("Legacy '{}'", legacy_index_path.display()),
            &e,
        ))
    })?;

    let mut report = ImportReport::new(legacy_dir);
    let mut preferred_selected: Option<String> = None;

    for (idx, summary) in legacy_index.accounts.iter().enumerate() {
        if let Err(reason) = validate_account_id(&summary.id) {
            report.record_failure(idx, Some(summary.id.clone()), reason);
            continue;
        }
        let acc_path = legacy_dir
            .join("accounts")
            .join(format!("{}.json", summary.id));
        let bytes =
            match read_regular_file_bounded(&acc_path, MAX_STORE_FILE_BYTES, "Legacy account") {
                Ok(b) => b,
                Err(e) => {
                    report.record_failure(
                        idx,
                        Some(summary.id.clone()),
                        format!("Cannot read legacy account file: {}", e.message),
                    );
                    continue;
                }
            };
        let leg: LegacyAccount = match serde_json::from_slice(&bytes) {
            Ok(a) => a,
            Err(e) => {
                report.record_failure(
                    idx,
                    Some(summary.id.clone()),
                    format_safe_json_error("Legacy account file", &e),
                );
                continue;
            }
        };
        if leg.id != summary.id {
            report.record_failure(
                idx,
                Some(summary.id.clone()),
                "Legacy account ID does not match index entry.",
            );
            continue;
        }
        if leg.token.refresh_token.trim().is_empty() {
            report.record_failure(idx, Some(leg.id), "Legacy account has empty refresh_token.");
            continue;
        }

        let disabled_code = if leg.disabled {
            let r = leg.disabled_reason.as_deref().unwrap_or("");
            if r.to_ascii_lowercase().contains("invalid_grant") {
                Some(DisableReasonCode::RevokedOrExpiredGrant)
            } else {
                Some(DisableReasonCode::Manual)
            }
        } else {
            None
        };

        let record = AccountRecord {
            schema_version: STORE_SCHEMA_VERSION,
            id: leg.id.clone(),
            email: leg.email,
            name: leg.name,
            custom_label: leg.custom_label,
            token: TokenRecord {
                access_token: leg.token.access_token,
                refresh_token: leg.token.refresh_token,
                expires_in: leg.token.expires_in.max(0),
                expiry_timestamp: if leg.token.expiry_timestamp > 0 {
                    leg.token.expiry_timestamp
                } else {
                    1
                },
                token_type: if leg.token.token_type.trim().is_empty() {
                    "Bearer".into()
                } else {
                    leg.token.token_type
                },
                id_token: leg.token.id_token,
                oauth_client_key: normalize_opt_client_key(leg.token.oauth_client_key),
                granted_scopes: None,
                project_id: non_empty_opt(leg.token.project_id),
                is_gcp_tos: leg.token.is_gcp_tos,
            },
            previous_refresh_token_digests: Vec::new(),
            quota: leg.quota,
            disabled: leg.disabled,
            disabled_code,
            disabled_detail: leg.disabled_reason,
            disabled_at: leg.disabled_at,
            validation_blocked: leg.validation_blocked,
            validation_blocked_until: leg.validation_blocked_until,
            validation_blocked_reason: leg.validation_blocked_reason,
            validation_url: leg.validation_url,
            created_at: if leg.created_at > 0 {
                leg.created_at
            } else {
                now_unix
            },
            last_used: if leg.last_used > 0 { leg.last_used } else { 0 },
            last_switched_in_at: None,
            last_switched_out_at: None,
        };

        let res = repo
            .with_write_lock(|tx| tx.import_account_checked(record, overwrite, false, now_unix));
        if let Some(saved_id) = report.record_outcome(idx, summary.id.clone(), res) {
            if legacy_index.current_account_id.as_deref() == Some(summary.id.as_str()) {
                preferred_selected = Some(saved_id);
            }
        }
    }

    if report.imported_count > 0 || report.updated_count > 0 || report.skipped_count > 0 {
        repo.with_write_lock(|tx| {
            let mut index = tx.load_index_or_init(now_unix)?;
            if index.selected_account_id.is_none() {
                if let Some(ref sel) = preferred_selected {
                    if index.account_order.contains(sel) {
                        index.selected_account_id = Some(sel.clone());
                        tx.save_index(&mut index, now_unix)?;
                    }
                } else if let Some(first) = index.account_order.first().cloned() {
                    index.selected_account_id = Some(first);
                    tx.save_index(&mut index, now_unix)?;
                }
            }
            Ok(())
        })?;
    }

    Ok(report)
}

/// Private secret export (`0600` file, requires `--include-secrets`, refuses overwrite without `--overwrite`).
pub fn export_transfer_bundle_file(
    repo: &StoreRepository,
    output_path: &Path,
    include_secrets: bool,
    overwrite: bool,
    selectors: &[String],
) -> CliResult<usize> {
    if crate::error::path_looks_like_accidental_secret(output_path) {
        return Err(CliError::usage(
            "`--output` expects a filesystem file path, not a literal credential value (redacted).",
        ));
    }
    if !include_secrets {
        return Err(CliError::usage(
            "Exporting account refresh tokens requires explicit `--include-secrets` confirmation and `--output <FILE>`.",
        ));
    }

    match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(CliError::usage(format!(
                    "Export output '{}' must be a regular file path, not a symlink, FIFO, or directory.",
                    output_path.display()
                )));
            }
            if !overwrite {
                return Err(CliError::usage(format!(
                    "Export output '{}' already exists. Pass `--overwrite` to overwrite.",
                    output_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(map_io_error(
                e,
                &format!("Cannot inspect export path '{}'", output_path.display()),
            ))
        }
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_private_dir(parent)?;
        }
    }

    let snapshot = repo.read_snapshot()?;
    let selected_records: Vec<&AccountRecord> = if selectors.is_empty() {
        snapshot.accounts.iter().collect()
    } else {
        let mut out = Vec::with_capacity(selectors.len());
        let mut seen = HashSet::new();
        for sel in selectors {
            let acc = select_from_slice(&snapshot.accounts, sel)?;
            if seen.insert(acc.id.as_str()) {
                out.push(acc);
            }
        }
        out
    };

    let bundle = TransferBundle {
        schema_version: TRANSFER_SCHEMA_VERSION,
        accounts: selected_records
            .iter()
            .map(|acc| TransferAccountItem {
                email: acc.email.clone(),
                refresh_token: acc.token.refresh_token.clone(),
                name: acc.name.clone(),
                oauth_client_key: acc.token.oauth_client_key.clone(),
                is_gcp_tos: acc.token.is_gcp_tos,
                project_id: acc.token.project_id.clone(),
                custom_label: acc.custom_label.clone(),
            })
            .collect(),
    };

    let count = bundle.accounts.len();
    let bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|_| CliError::data("Failed to serialize transfer bundle."))?;
    if overwrite {
        write_atomic_durable(output_path, &bytes)?;
    } else if let Err(e) = write_atomic_durable_create_new(output_path, &bytes) {
        if e.is_code(crate::error::codes::TARGET_ALREADY_EXISTS) {
            return Err(CliError::usage(format!(
                "Export output '{}' already exists. Pass `--overwrite` to overwrite.",
                output_path.display()
            )));
        }
        return Err(e);
    }
    Ok(count)
}
