use crate::domain::account::{AccountRecord, DisableReasonCode, RuntimeState};
use crate::domain::clock::{AnchoredClock, Clock};
use crate::domain::token::TokenRecord;
use crate::error::{CliError, CliResult, ExitCode};
use crate::oauth::refresh::persist_disable_or_report_io_error;
use crate::oauth::registry::OAuthClientRegistry;
use crate::paths::SlotKind;
use crate::session::backend::{BackendPreWriteSnapshot, CredentialBackend, SlotInspectState};
use crate::session::journal::{
    clear_journal, diagnose_journal, journal_on_disk_may_need_keyring, read_journal_readonly,
    reconcile_journal_locked, reconcile_pending_journal_before_write, write_journal_create_new,
    JournalDiagnosis, SwitchJournal,
};
use crate::session::payload::{
    bytes_sha256_hex, extract_session_token_from_bytes, serialize_session_payload_for_slot,
    ExtractedSessionToken, ParsedSessionPayload,
};
use crate::session::process::observe_runtime_state;
use crate::store::fs_atomic::{
    cleanup_owned_orphan_temp_files, read_regular_file_opt_bounded, MAX_STORE_FILE_BYTES,
};
use crate::store::locks::ActiveSlotLock;
use crate::store::repository::{StoreRepository, StoreSnapshot};
use serde::Serialize;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SwitchOptions {
    pub dry_run: bool,
    pub allow_running: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunningGuardMode {
    RequireIdle,
    AllowVerifiedRunning,
    ForceAllowRunningAndUnverified,
}

impl RunningGuardMode {
    fn from_flags(allow_running: bool, require_idle: bool) -> Self {
        if allow_running {
            Self::ForceAllowRunningAndUnverified
        } else if require_idle {
            Self::RequireIdle
        } else {
            Self::AllowVerifiedRunning
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchOutcome {
    pub dry_run: bool,
    pub previous_selected_id: Option<String>,
    pub target_account_id: String,
    pub target_email: String,
    pub token_refreshed: bool,
    pub refresh_token_rotated: bool,
    pub runtime_warning: Option<String>,
    pub validation_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_warning: Option<String>,
}

pub(crate) fn format_validation_blocked_warning(target_id: &str) -> String {
    format!(
        "Note: account `{target_id}` is currently marked verification-required (`verify-blocked`). Open `agy` to complete Google verification, then run `agy-switch-cli refresh` (or `agy-switch-cli quota --refresh`) to clear this status."
    )
}

#[derive(Debug, Clone, Default)]
pub struct SlotSyncBackOutcome {
    pub synced_account_id: Option<String>,
    pub token_updated: bool,
    pub refresh_token_rotated: bool,
}

fn slot_access_token_is_fresher(extracted: &ExtractedSessionToken, existing: &TokenRecord) -> bool {
    extracted.access_token.as_deref().is_some_and(|at| {
        let trimmed = at.trim();
        if trimmed.is_empty() {
            return false;
        }
        if existing.access_token.trim().is_empty() {
            return true;
        }
        match extracted.expiry_unix {
            Some(exp) if exp > existing.expiry_timestamp => true,
            Some(exp)
                if exp == existing.expiry_timestamp && trimmed != existing.access_token.trim() =>
            {
                true
            }
            _ => false,
        }
    })
}

fn slot_token_updates_account(
    extracted: &ExtractedSessionToken,
    account: &AccountRecord,
) -> (bool, bool) {
    let new_rt = extracted.refresh_token.trim();
    let rt_rotated = !new_rt.is_empty() && new_rt != account.token.refresh_token.trim();
    let at_fresher = slot_access_token_is_fresher(extracted, &account.token);
    let id_added = extracted.id_token.is_some() && account.token.id_token.is_none();
    (rt_rotated || at_fresher || id_added, rt_rotated)
}

fn build_synced_token_record(
    extracted: &ExtractedSessionToken,
    existing: &TokenRecord,
    now_unix: i64,
) -> TokenRecord {
    let new_rt = extracted.refresh_token.trim();
    let rt_rotated = !new_rt.is_empty() && new_rt != existing.refresh_token.trim();
    let at_fresher = slot_access_token_is_fresher(extracted, existing);
    let extracted_at = extracted
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (access_token, expiry_timestamp, expires_in) = if rt_rotated || at_fresher {
        let at = if rt_rotated {
            extracted_at.map(str::to_owned).unwrap_or_default()
        } else {
            extracted_at
                .map(str::to_owned)
                .unwrap_or_else(|| existing.access_token.clone())
        };
        let exp = extracted.expiry_unix.filter(|&e| e > 0).unwrap_or(1);
        let exp_in = if exp > now_unix {
            exp.saturating_sub(now_unix).max(60)
        } else {
            0
        };
        (at, exp, exp_in)
    } else {
        (
            existing.access_token.clone(),
            existing.expiry_timestamp.max(1),
            existing.expires_in,
        )
    };

    TokenRecord {
        access_token,
        refresh_token: new_rt.to_string(),
        expires_in,
        expiry_timestamp,
        token_type: if existing.token_type.trim().is_empty() {
            "Bearer".into()
        } else {
            existing.token_type.clone()
        },
        id_token: extracted
            .id_token
            .clone()
            .or_else(|| existing.id_token.clone()),
        oauth_client_key: existing.oauth_client_key.clone(),
        granted_scopes: existing.granted_scopes.clone(),
        project_id: existing.project_id.clone(),
        is_gcp_tos: existing.is_gcp_tos,
    }
}

fn resolve_owner_for_extracted<'a>(
    extracted: &ExtractedSessionToken,
    snapshot: &'a StoreSnapshot,
    pinned_owner_id: Option<&str>,
) -> Option<&'a AccountRecord> {
    let owned_by = |acc: &AccountRecord| {
        acc.token.refresh_token_fingerprint() == extracted.refresh_token_digest
    };
    let rotated_match = |acc: &AccountRecord| {
        !snapshot
            .accounts
            .iter()
            .any(|other| other.id != acc.id && owned_by(other))
            && extracted
                .email_hint
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(&acc.email))
            && !acc.has_superseded_refresh_token_digest(&extracted.refresh_token_digest)
    };

    if let Some(target_id) = pinned_owner_id {
        let acc = snapshot.accounts.iter().find(|a| a.id == target_id)?;
        return (owned_by(acc) || rotated_match(acc)).then_some(acc);
    }
    if let Some(sel) = snapshot.selected_account().filter(|a| owned_by(a)) {
        return Some(sel);
    }
    if let Some(other) = snapshot.accounts.iter().find(|a| owned_by(a)) {
        return Some(other);
    }
    snapshot.selected_account().filter(|a| rotated_match(a))
}

/// Returns `true` when an active slot payload reflects a non-superseded rotated RT for `selected`.
pub(crate) fn slot_matches_selected_rotated_account(
    _repo: &StoreRepository,
    snapshot: &StoreSnapshot,
    parsed: &ParsedSessionPayload,
    selected: &AccountRecord,
) -> bool {
    parsed
        .email_hint
        .as_deref()
        .is_some_and(|hint| hint.eq_ignore_ascii_case(&selected.email))
        && !snapshot
            .accounts
            .iter()
            .any(|a| a.token.refresh_token_fingerprint() == parsed.refresh_token_digest)
        && !selected.has_superseded_refresh_token_digest(&parsed.refresh_token_digest)
}

fn sync_back_extracted(
    repo: &StoreRepository,
    owner: &AccountRecord,
    extracted: &ExtractedSessionToken,
    now_unix: i64,
) -> CliResult<SlotSyncBackOutcome> {
    let (needs_update, _) = slot_token_updates_account(extracted, owner);
    if !needs_update {
        return Ok(SlotSyncBackOutcome {
            synced_account_id: Some(owner.id.clone()),
            token_updated: false,
            refresh_token_rotated: false,
        });
    }
    let owner_id = owner.id.as_str();
    let (accepted, token_updated, refresh_token_rotated) = repo.with_write_lock(|tx| {
        let Some(latest) = tx.load_account_opt(owner_id)? else {
            return Ok((false, false, false));
        };
        if latest.has_superseded_refresh_token(&extracted.refresh_token) {
            return Ok((false, false, false));
        }
        let (still_needs, rt_rotated) = slot_token_updates_account(extracted, &latest);
        if !still_needs {
            return Ok((true, false, false));
        }
        let merged = build_synced_token_record(extracted, &latest.token, now_unix);
        let _ = tx.merge_refreshed_token(owner_id, merged, None, now_unix)?;
        Ok((true, true, rt_rotated))
    })?;
    Ok(if accepted {
        SlotSyncBackOutcome {
            synced_account_id: Some(owner.id.clone()),
            token_updated,
            refresh_token_rotated,
        }
    } else {
        SlotSyncBackOutcome::default()
    })
}

/// Single-path effective-slot pre-switch sync-back under `L1`.
pub(crate) fn sync_back_pre_switch_snapshot(
    repo: &StoreRepository,
    pre_snap: &BackendPreWriteSnapshot,
    snapshot: &StoreSnapshot,
    now_unix: i64,
) -> CliResult<SlotSyncBackOutcome> {
    let Some(bytes) = pre_snap.effective_slot_bytes() else {
        return Ok(SlotSyncBackOutcome::default());
    };
    let Ok(extracted) = extract_session_token_from_bytes(bytes, "Active session slot") else {
        return Ok(SlotSyncBackOutcome::default());
    };
    let Some(owner) = resolve_owner_for_extracted(&extracted, snapshot, None) else {
        return Ok(SlotSyncBackOutcome::default());
    };
    sync_back_extracted(repo, owner, &extracted, now_unix)
}

/// Single-path effective-slot post-`/usage` sync-back for a known active account.
pub(crate) fn sync_back_active_slot_for_account(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    account_id: &str,
    now_unix: i64,
) -> CliResult<SlotSyncBackOutcome> {
    let raw_bytes = if backend.uses_keyring() {
        match backend.read_raw_keyring_secret() {
            Ok(Some(b)) => Some(b),
            Ok(None) if backend.uses_file() => read_regular_file_opt_bounded(
                &repo.paths().active_slot_file,
                MAX_STORE_FILE_BYTES,
                "Active session file",
            )
            .ok()
            .flatten(),
            _ => None,
        }
    } else {
        read_regular_file_opt_bounded(
            &repo.paths().active_slot_file,
            MAX_STORE_FILE_BYTES,
            "Active session file",
        )
        .ok()
        .flatten()
    };
    let Some(bytes) = raw_bytes else {
        return Ok(SlotSyncBackOutcome::default());
    };
    let Ok(extracted) = extract_session_token_from_bytes(&bytes, "Active session slot") else {
        return Ok(SlotSyncBackOutcome::default());
    };
    let snapshot = repo.read_snapshot()?;
    let Some(owner) = resolve_owner_for_extracted(&extracted, &snapshot, Some(account_id)) else {
        return Ok(SlotSyncBackOutcome::default());
    };
    sync_back_extracted(repo, owner, &extracted, now_unix)
}

fn acquire_slot_lock_for_backend(
    paths: &crate::paths::HeadlessPaths,
    backend: &dyn CredentialBackend,
) -> CliResult<ActiveSlotLock> {
    let lock = ActiveSlotLock::try_acquire(
        paths,
        backend.uses_keyring() || journal_on_disk_may_need_keyring(paths),
    )?;
    if !lock.includes_keyring_scope() && journal_on_disk_may_need_keyring(paths) {
        drop(lock);
        return ActiveSlotLock::try_acquire(paths, true);
    }
    Ok(lock)
}

/// Strictly read-only, zero-network dry-run preview for manual credential switching.
pub fn preview_switch_dry_run(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    selector: &str,
    allow_running: bool,
    require_idle: bool,
    now_unix: i64,
) -> CliResult<SwitchOutcome> {
    let paths = repo.paths();
    let guard_mode = RunningGuardMode::from_flags(allow_running, require_idle);
    let replicas = backend.inspect_replicas(paths);
    let journal = read_journal_readonly(paths)?;
    let journal_diag = diagnose_journal(journal.as_ref(), &replicas);
    if let JournalDiagnosis::RecoveryIncomplete { reason, .. } = journal_diag {
        return Err(CliError::partial_commit(
            "recovery_incomplete",
            format!("Previous switch recovery is incomplete ({reason}). Inspect and reconcile before switching."),
        ));
    }

    let snapshot = repo.read_snapshot()?;
    let target = snapshot.select(selector)?;
    validate_target_usable(target, now_unix, true)?;
    let missing_scopes = registry.missing_required_scopes(&target.token);
    if !missing_scopes.is_empty() {
        return Err(missing_scopes_error(target, &missing_scopes));
    }

    if replicas.uses_file && matches!(replicas.file, SlotInspectState::Uninitialized) {
        return Err(CliError::env_not_ready(
            "agy_uninitialized",
            format!(
                "No initialized {} session directory found at '{}'.",
                paths.slot_kind.display_name(),
                paths.active_slot_dir.display()
            ),
        ));
    }
    if let SlotInspectState::Corrupt(detail) = replicas.effective_slot_state() {
        return Err(CliError::data(format!(
            "Active credential slot is corrupt: {detail}"
        )));
    }
    if replicas.uses_file {
        if let SlotInspectState::Corrupt(ref detail) = replicas.file {
            return Err(CliError::data(format!(
                "Active credential file replica is corrupt: {detail}"
            )));
        }
    }
    if replicas.uses_keyring {
        if let Some(SlotInspectState::Unverified(ref detail)) = replicas.keyring {
            return Err(CliError::env_not_ready(
                "secret_service_unavailable",
                detail.clone(),
            ));
        }
    }

    let runtime = observe_runtime_state(paths);
    let runtime_warning = check_running_guard(&runtime, guard_mode, paths.slot_kind)?;
    let clear_intent = journal.as_ref().is_some_and(|j| j.clear_slot);
    let previous_selected_id = match journal_diag {
        JournalDiagnosis::CommittedIndexPending { target_account_id } => {
            if clear_intent {
                snapshot
                    .index
                    .selected_account_id
                    .as_ref()
                    .filter(|s| *s != &target_account_id)
                    .cloned()
            } else {
                Some(target_account_id)
            }
        }
        _ => snapshot.index.selected_account_id.clone(),
    };
    let validation_blocked = target.is_validation_blocked_at(now_unix);
    Ok(SwitchOutcome {
        dry_run: true,
        previous_selected_id,
        target_account_id: target.id.clone(),
        target_email: target.email.clone(),
        token_refreshed: false,
        refresh_token_rotated: false,
        runtime_warning,
        validation_blocked,
        validation_warning: validation_blocked
            .then(|| format_validation_blocked_warning(&target.id)),
    })
}

pub fn execute_switch(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    selector: &str,
    options: &SwitchOptions,
    now_unix: i64,
) -> CliResult<SwitchOutcome> {
    execute_switch_with_idle_policy(repo, backend, registry, selector, options, false, now_unix)
}

pub fn execute_switch_with_idle_policy(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    selector: &str,
    options: &SwitchOptions,
    require_idle: bool,
    now_unix: i64,
) -> CliResult<SwitchOutcome> {
    if options.dry_run {
        return preview_switch_dry_run(
            repo,
            backend,
            registry,
            selector,
            options.allow_running,
            require_idle,
            now_unix,
        );
    }
    let slot_lock = acquire_slot_lock_for_backend(repo.paths(), backend)?;
    execute_switch_with_slot_lock_and_guard(
        &slot_lock,
        repo,
        backend,
        registry,
        selector,
        RunningGuardMode::from_flags(options.allow_running, require_idle),
        true,
        now_unix,
    )
}

pub fn execute_switch_with_slot_lock(
    slot_lock: &ActiveSlotLock,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    selector: &str,
    allow_running: bool,
    now_unix: i64,
) -> CliResult<SwitchOutcome> {
    execute_switch_with_slot_lock_and_guard(
        slot_lock,
        repo,
        backend,
        registry,
        selector,
        RunningGuardMode::from_flags(allow_running, false),
        false,
        now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_switch_with_slot_lock_and_guard(
    slot_lock: &ActiveSlotLock,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    selector: &str,
    guard_mode: RunningGuardMode,
    allow_validation_blocked: bool,
    now_unix: i64,
) -> CliResult<SwitchOutcome> {
    let paths = repo.paths();
    let clock = AnchoredClock::new(now_unix);

    reconcile_journal_locked(slot_lock, repo, backend, clock.now_unix())?;
    repo.with_write_lock(|_| Ok(()))?;

    let runtime = observe_runtime_state(paths);
    let runtime_warning = check_running_guard(&runtime, guard_mode, paths.slot_kind)?;

    let snapshot = repo.read_snapshot()?;
    let target_initial = snapshot.select(selector)?.clone();
    validate_target_usable(&target_initial, clock.now_unix(), allow_validation_blocked)?;

    enforce_required_scopes(repo, &target_initial, registry, clock.now_unix())?;

    let pre_snap = backend.snapshot_replicas_before_write(paths)?;
    let outgoing_owner = pre_snap
        .effective_slot_bytes()
        .and_then(|b| extract_session_token_from_bytes(b, "Active session slot").ok())
        .and_then(|ex| resolve_owner_for_extracted(&ex, &snapshot, None))
        .map(|acc| acc.id.clone());
    let _ = sync_back_pre_switch_snapshot(repo, &pre_snap, &snapshot, clock.now_unix())?;

    let commit_now = clock.now_unix();
    let latest_target = repo.read_account_unchecked(&target_initial.id)?;
    validate_target_usable(&latest_target, commit_now, allow_validation_blocked)?;

    let payload = serialize_session_payload_for_slot(&latest_target, paths.slot_kind, commit_now)?;
    let target_digest = bytes_sha256_hex(payload.as_bytes());
    let journal = SwitchJournal::new_switch(
        Uuid::new_v4().to_string(),
        &pre_snap,
        latest_target.id.clone(),
        outgoing_owner.clone(),
        target_digest,
        commit_now,
    );
    repo.with_write_lock(|tx| write_journal_create_new(tx.paths(), &journal))?;

    if let Err(write_err) = backend.write_slot(paths, &payload) {
        return Err(handle_slot_mutation_err(
            repo, backend, &journal, write_err, "write",
        ));
    }

    if backend.uses_file() {
        let _ = cleanup_owned_orphan_temp_files(
            &paths.active_slot_dir,
            Some(paths.active_slot_filename()),
            Duration::from_secs(60),
        );
    }

    let post_now = clock.now_unix();
    if let Err(idx_err) = repo.with_write_lock(|tx| {
        tx.commit_selected_account_with_slot_owner(
            &latest_target.id,
            Some(outgoing_owner.as_deref()),
            post_now,
        )?;
        clear_journal(tx.paths())
    }) {
        return Err(CliError::partial_commit(
            "committed_index_pending",
            format!(
                "生效位凭据已切换至目标账号，但本地索引更新未完成（{}）；下次执行切号或写入操作时将自动完成对账",
                idx_err.message
            ),
        )
        .with_details(serde_json::json!({
            "state": "committed_index_pending",
            "target_account_id": latest_target.id,
            "target_email": latest_target.email,
        })));
    }

    let validation_blocked = latest_target.is_validation_blocked_at(commit_now);
    Ok(SwitchOutcome {
        dry_run: false,
        previous_selected_id: snapshot.index.selected_account_id,
        target_account_id: latest_target.id.clone(),
        target_email: latest_target.email,
        token_refreshed: false,
        refresh_token_rotated: false,
        runtime_warning,
        validation_blocked,
        validation_warning: validation_blocked
            .then(|| format_validation_blocked_warning(&latest_target.id)),
    })
}

fn missing_scopes_error(target: &AccountRecord, missing: &[String]) -> CliError {
    CliError::auth(
        "scope_reauth_required",
        format!(
            "Account '{}' ({}) lacks required OAuth scope(s) ({}). Token refresh cannot upgrade scopes (RFC 6749 §6); run `agy-switch-cli auth reauthorize {}`.",
            target.id,
            target.email,
            missing.join(", "),
            target.id
        ),
    )
}

pub(crate) fn enforce_required_scopes(
    repo: &StoreRepository,
    target: &AccountRecord,
    registry: &OAuthClientRegistry,
    now_unix: i64,
) -> CliResult<()> {
    let missing = registry.missing_required_scopes(&target.token);
    if missing.is_empty() {
        return Ok(());
    }
    Err(persist_disable_or_report_io_error(
        repo,
        &target.id,
        DisableReasonCode::ScopeReauthRequired,
        format!(
            "Known granted_scopes missing required scope(s): {}",
            missing.join(", ")
        ),
        now_unix,
        missing_scopes_error(target, &missing),
    ))
}

fn handle_slot_mutation_err(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    journal: &SwitchJournal,
    err: CliError,
    op_label: &str,
) -> CliError {
    if err.exit_code == ExitCode::PartialCommitOrRecovery {
        return err;
    }
    if journal.replicas_match_prev(&backend.inspect_replicas(repo.paths())) {
        let _ = repo.with_write_lock(|tx| clear_journal(tx.paths()));
        return err;
    }
    CliError::partial_commit(
        "recovery_incomplete",
        format!(
            "Active slot {op_label} failed ({}); switch journal preserved.",
            err.message
        ),
    )
}

pub(crate) fn validate_target_usable(
    target: &AccountRecord,
    now_unix: i64,
    allow_validation_blocked: bool,
) -> CliResult<()> {
    if target.disabled {
        return match target.disabled_code {
            Some(DisableReasonCode::ScopeReauthRequired) => Err(CliError::auth(
                "scope_reauth_required",
                format!(
                    "Account '{}' ({}) lacks required OAuth scopes (token refresh cannot upgrade scopes). Run `agy-switch-cli auth reauthorize {}`.",
                    target.id, target.email, target.id
                ),
            )),
            Some(DisableReasonCode::RevokedOrExpiredGrant) => Err(CliError::auth(
                "account_reauth_required",
                format!(
                    "Account '{}' ({}) requires reauthorization. Run `agy-switch-cli auth reauthorize {}`.",
                    target.id, target.email, target.id
                ),
            )),
            _ => Err(CliError::usage(format!(
                "Account '{}' ({}) is disabled. Enable it with `agy-switch-cli accounts enable {}` first.",
                target.id, target.email, target.id
            ))),
        };
    }
    if !allow_validation_blocked && target.is_validation_blocked_at(now_unix) {
        return Err(CliError::auth(
            "account_validation_blocked",
            format!(
                "Account '{}' ({}) is blocked pending Google account verification.",
                target.id, target.email
            ),
        ));
    }
    Ok(())
}

fn check_running_guard(
    runtime: &RuntimeState,
    guard_mode: RunningGuardMode,
    slot_kind: SlotKind,
) -> CliResult<Option<String>> {
    match runtime {
        RuntimeState::Idle => Ok(None),
        RuntimeState::ManagedRunning { pids, .. } | RuntimeState::UnmanagedRunning { pids, .. } => {
            if guard_mode != RunningGuardMode::RequireIdle {
                return Ok(Some(if slot_kind.is_app() {
                    format!(
                        "Note: active Antigravity App backend process(es) {pids:?} detected; close Antigravity App (wait for its backend process to exit) and reopen it so the switched account takes effect."
                    )
                } else {
                    format!(
                        "Note: active `agy` process(es) {pids:?} detected; running `agy` sessions keep their startup login and newly opened `agy` sessions will use the switched account."
                    )
                }));
            }
            if slot_kind.is_app() {
                Err(CliError::env_not_ready(
                    "active_app_running",
                    format!(
                        "Detected running Antigravity App backend process(es) {pids:?} while `--require-idle` is active. Close Antigravity App and wait for its backend process to exit before switching, or omit `--require-idle`."
                    ),
                ))
            } else {
                Err(CliError::env_not_ready(
                    "active_agy_running",
                    format!(
                        "Detected running `agy` process(es) {pids:?} while `--require-idle` is active. Wait for them to exit or omit `--require-idle` to switch credentials for newly opened `agy` sessions."
                    ),
                ))
            }
        }
        RuntimeState::Unverified { detail } => {
            if guard_mode == RunningGuardMode::ForceAllowRunningAndUnverified {
                Ok(Some(format!(
                    "Warning: process state unverified ({detail})."
                )))
            } else {
                let target = if slot_kind.is_app() {
                    "Antigravity App backend"
                } else {
                    "`agy`"
                };
                Err(CliError::env_not_ready(
                    "runtime_state_unverified",
                    format!(
                        "Cannot verify whether {target} is currently running ({detail}). Pass `--allow-running` to override."
                    ),
                ))
            }
        }
    }
}

/// Shared transactional account deletion used by CLI `accounts delete` and TUI `x`/`Delete`.
pub fn execute_account_delete(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    selector: &str,
    force: bool,
    clear_active_slot: bool,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let paths = repo.paths();
    if !clear_active_slot {
        reconcile_pending_journal_before_write(repo, backend, now_unix)?;
        let snap = repo.read_snapshot()?;
        let t = snap.select(selector)?.clone();
        repo.with_write_lock(|tx| tx.delete_account(&t.id, force, now_unix))?;
        return Ok((t, false));
    }

    let slot_lock = acquire_slot_lock_for_backend(paths, backend)?;
    reconcile_journal_locked(&slot_lock, repo, backend, now_unix)?;
    let snap = repo.read_snapshot()?;
    let t = snap.select(selector)?.clone();
    if snap.index.selected_account_id.as_deref() == Some(t.id.as_str()) && !force {
        return Err(CliError::usage(format!(
            "Account '{}' is currently selected. Switch to another account first, or pass `--force` (and `--clear-active-slot` to also remove the active credential file).",
            t.id
        )));
    }

    let replicas = backend.inspect_replicas(paths);
    if replicas.uses_file {
        if let SlotInspectState::Unverified(detail) = &replicas.file {
            return Err(CliError::env_not_ready("slot_unverified", detail.clone()));
        }
    }
    if replicas.uses_keyring {
        match &replicas.keyring {
            None => {
                return Err(CliError::env_not_ready(
                    "secret_service_unavailable",
                    "Linux Secret Service keyring replica could not be verified.",
                ));
            }
            Some(SlotInspectState::Unverified(detail)) => {
                return Err(CliError::env_not_ready(
                    "secret_service_unavailable",
                    detail.clone(),
                ));
            }
            Some(SlotInspectState::Corrupt(detail)) => {
                return Err(CliError::partial_commit(
                    "conflicting_slot_replicas",
                    detail.clone(),
                ));
            }
            _ => {}
        }
    }

    let fp = t.token.refresh_token_fingerprint();
    let matches_fp = |s: &SlotInspectState| matches!(s, SlotInspectState::Present(p) if p.refresh_token_digest == fp);
    let has_other = |s: &SlotInspectState| matches!(s, SlotInspectState::Present(p) if p.refresh_token_digest != fp);
    let file_has_t = replicas.uses_file && matches_fp(&replicas.file);
    let file_other = replicas.uses_file && has_other(&replicas.file);
    let kr_has_t = replicas.uses_keyring && replicas.keyring.as_ref().is_some_and(matches_fp);
    let kr_other = replicas.uses_keyring && replicas.keyring.as_ref().is_some_and(has_other);
    let target_present = file_has_t || kr_has_t;
    if target_present
        && (file_other
            || kr_other
            || (replicas.uses_keyring && !replicas.keyring_all_collections_uniform))
    {
        return Err(CliError::partial_commit(
            "conflicting_slot_replicas",
            "Active credential replicas hold conflicting credentials; synchronize replicas before `--clear-active-slot`.",
        ));
    }

    if !target_present {
        repo.with_write_lock(|tx| tx.delete_account(&t.id, force, now_unix))?;
        return Ok((t, false));
    }

    let pre_snap = backend.snapshot_replicas_before_write(paths)?;
    let journal = SwitchJournal::new_clear(
        Uuid::new_v4().to_string(),
        &pre_snap,
        t.id.clone(),
        now_unix,
    );
    repo.with_write_lock(|tx| write_journal_create_new(tx.paths(), &journal))?;

    if let Err(rm_err) = backend.remove_slot(paths) {
        return Err(handle_slot_mutation_err(
            repo, backend, &journal, rm_err, "clear",
        ));
    }

    repo.with_write_lock(|tx| {
        tx.complete_account_deletion_idempotent(&t.id, now_unix)?;
        clear_journal(tx.paths())
    })
    .map_err(|del_err| {
        CliError::partial_commit(
            "committed_index_pending",
            format!(
                "Active credential slot was cleared, but deleting account record failed ({}).",
                del_err.message
            ),
        )
    })?;
    Ok((t, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::HeadlessPaths;
    use crate::session::backend::FileSessionBackend;
    use crate::session::payload::serialize_session_payload_for_account;

    fn mk_acc(id: &str, email: &str, at: &str, rt: &str, exp: i64) -> AccountRecord {
        AccountRecord::new(
            id.into(),
            email.into(),
            TokenRecord {
                access_token: at.into(),
                refresh_token: rt.into(),
                expires_in: 3600,
                expiry_timestamp: exp,
                token_type: "Bearer".into(),
                id_token: None,
                oauth_client_key: None,
                granted_scopes: None,
                project_id: None,
                is_gcp_tos: true,
            },
            1_700_000_000,
        )
    }

    #[test]
    fn offline_switch_syncs_back_fresher_and_rotated_slot_and_ignores_superseded_rt() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        std::fs::create_dir_all(&paths.active_slot_dir).unwrap();
        let repo = StoreRepository::new(paths.clone());
        let backend = FileSessionBackend;
        let reg = OAuthClientRegistry::parse_from_raw(None, None);
        let now = 1_800_000_000i64;

        let mut a = mk_acc(
            "acc-a",
            "alice@example.com",
            "ya29.old",
            "1//rt-a1",
            now + 600,
        );
        a.previous_refresh_token_digests
            .push(crate::domain::token::token_digest("1//rt-a0"));
        let b = mk_acc("acc-b", "bob@example.com", "ya29.b", "1//rt-b", now + 3600);
        repo.with_write_lock(|tx| {
            tx.upsert_account(a.clone(), true, now)?;
            tx.upsert_account(b.clone(), false, now)?;
            Ok(())
        })
        .unwrap();

        // Superseded historical RT in active slot must NOT overwrite `acc-a` or stamp `last_switched_out_at`.
        let stale_a = mk_acc(
            "acc-a",
            "alice@example.com",
            "ya29.stale",
            "1//rt-a0",
            now + 9999,
        );
        backend
            .write_slot(
                &paths,
                &serialize_session_payload_for_account(&stale_a).unwrap(),
            )
            .unwrap();
        let out1 = execute_switch(
            &repo,
            &backend,
            &reg,
            "acc-b",
            &SwitchOptions {
                dry_run: false,
                allow_running: true,
            },
            now + 10,
        )
        .unwrap();
        assert_eq!(out1.target_account_id, "acc-b");
        let a_after_stale = repo.read_account_unchecked("acc-a").unwrap();
        assert_eq!(a_after_stale.token.refresh_token, "1//rt-a1");
        assert_eq!(a_after_stale.last_switched_out_at, None);

        // Rotated RT on effective slot for `acc-b` IS synced back before switching to `acc-a`.
        let rotated_b = mk_acc(
            "acc-b",
            "bob@example.com",
            "ya29.b2",
            "1//rt-b2",
            now + 7200,
        );
        backend
            .write_slot(
                &paths,
                &serialize_session_payload_for_account(&rotated_b).unwrap(),
            )
            .unwrap();
        execute_switch(
            &repo,
            &backend,
            &reg,
            "acc-a",
            &SwitchOptions {
                dry_run: false,
                allow_running: true,
            },
            now + 20,
        )
        .unwrap();
        let b_after = repo.read_account_unchecked("acc-b").unwrap();
        assert_eq!(b_after.token.refresh_token, "1//rt-b2");
        assert_eq!(b_after.token.access_token, "ya29.b2");
        assert_eq!(b_after.last_switched_out_at, Some(now + 20));
        assert!(!paths.switch_journal_file().exists());
    }

    #[test]
    fn running_guard_distinguishes_default_require_idle_and_allow_running() {
        let busy = RuntimeState::UnmanagedRunning {
            pids: vec![123],
            managed_account_ids: Vec::new(),
        };
        assert!(
            check_running_guard(&busy, RunningGuardMode::AllowVerifiedRunning, SlotKind::Cli)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            check_running_guard(&busy, RunningGuardMode::RequireIdle, SlotKind::Cli)
                .unwrap_err()
                .error_code,
            "active_agy_running"
        );
        assert_eq!(
            check_running_guard(&busy, RunningGuardMode::RequireIdle, SlotKind::App)
                .unwrap_err()
                .error_code,
            "active_app_running"
        );
        let unv = RuntimeState::Unverified {
            detail: "no proc".into(),
        };
        assert_eq!(
            check_running_guard(&unv, RunningGuardMode::AllowVerifiedRunning, SlotKind::Cli)
                .unwrap_err()
                .error_code,
            "runtime_state_unverified"
        );
        assert!(check_running_guard(
            &unv,
            RunningGuardMode::ForceAllowRunningAndUnverified,
            SlotKind::Cli
        )
        .unwrap()
        .is_some());
    }
}
