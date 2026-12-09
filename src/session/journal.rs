use crate::domain::account::STORE_SCHEMA_VERSION;
use crate::error::{format_safe_json_error, CliError, CliResult, ExitCode};
use crate::paths::HeadlessPaths;
use crate::session::backend::{
    BackendPreWriteSnapshot, BackendReplicaInspection, CredentialBackend, FileSessionBackend,
    SlotInspectState,
};
use crate::store::fs_atomic::{
    read_regular_file_opt_bounded, remove_file_durable, write_atomic_durable,
    write_atomic_durable_create_new, MAX_STORE_FILE_BYTES,
};
use crate::store::locks::ActiveSlotLock;
use crate::store::repository::{StoreRepository, DEFAULT_STORE_LOCK_TIMEOUT};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

/// Per-slot single-phase switch journal (`state/switch_journal.json` for `cli`,
/// `state/switch_journal_app.json` for `app`), written once with `0600` permissions before
/// mutating the active credential slot. Contains zero plaintext tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchJournal {
    pub schema_version: u32,
    pub operation_id: String,
    /// Backend scope recorded at transaction start (`"file"`, `"dual"`, or `"keyring"`).
    pub backend: String,
    pub target_account_id: String,
    /// Genuine pre-switch owner of the effective active slot (avoids fabricating `last_switched_out_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outgoing_owner: Option<String>,
    /// Pre-switch file digest (`file`/`dual`), or keyring digest (`keyring`); `None` if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_digest: Option<String>,
    /// Pre-switch keyring digest when `backend == "dual"`; `None` if keyring was absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_keyring_digest: Option<String>,
    /// `false` if keyring collections were already non-uniform prior to mutation.
    #[serde(default = "default_true")]
    pub prev_keyring_uniform: bool,
    /// Target serialized payload SHA-256 digest (`None` iff `clear_slot == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_digest: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clear_slot: bool,
    pub started_at: i64,
}

impl SwitchJournal {
    pub fn new_switch(
        operation_id: String,
        pre_snap: &BackendPreWriteSnapshot,
        target_account_id: String,
        outgoing_owner: Option<String>,
        target_digest: String,
        started_at: i64,
    ) -> Self {
        let (prev_digest, prev_keyring_digest) = if pre_snap.uses_file {
            (pre_snap.file_digest(), pre_snap.keyring_digest())
        } else {
            (pre_snap.keyring_digest(), None)
        };
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            operation_id,
            backend: pre_snap.backend_name.to_string(),
            target_account_id,
            outgoing_owner,
            prev_digest,
            prev_keyring_digest,
            prev_keyring_uniform: !pre_snap.uses_keyring || pre_snap.keyring_uniform,
            target_digest: Some(target_digest),
            clear_slot: false,
            started_at,
        }
    }

    pub fn new_clear(
        operation_id: String,
        pre_snap: &BackendPreWriteSnapshot,
        target_account_id: String,
        started_at: i64,
    ) -> Self {
        Self {
            target_digest: None,
            clear_slot: true,
            ..Self::new_switch(
                operation_id,
                pre_snap,
                target_account_id,
                None,
                String::new(),
                started_at,
            )
        }
    }

    pub fn new_file(
        operation_id: String,
        target_account_id: String,
        prev_digest: Option<String>,
        target_digest: Option<String>,
        started_at: i64,
    ) -> Self {
        let clear_slot = target_digest.is_none();
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            operation_id,
            backend: "file".to_string(),
            target_account_id,
            outgoing_owner: None,
            prev_digest,
            prev_keyring_digest: None,
            prev_keyring_uniform: true,
            target_digest,
            clear_slot,
            started_at,
        }
    }

    pub fn needs_keyring(&self) -> bool {
        self.backend != "file"
    }

    pub fn needs_file(&self) -> bool {
        self.backend != "keyring"
    }

    fn validate(&self, path: &std::path::Path) -> CliResult<()> {
        let valid_backend = matches!(self.backend.as_str(), "file" | "dual" | "keyring");
        let valid_target = if self.clear_slot {
            self.target_digest.is_none()
        } else {
            self.target_digest.as_deref().is_some_and(|d| !d.is_empty())
        };
        if self.schema_version != STORE_SCHEMA_VERSION
            || !valid_backend
            || self.operation_id.is_empty()
            || self.target_account_id.is_empty()
            || !valid_target
        {
            return Err(CliError::partial_commit(
                "recovery_incomplete",
                format!(
                    "Switch journal '{}' is invalid or uses an unsupported format; preserve it and inspect credentials before removing manually.",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    fn state_matches(state: &SlotInspectState, expected: Option<&str>) -> bool {
        match expected {
            Some(d) => state.raw_digest() == Some(d),
            None => state.is_absent_clean(),
        }
    }

    fn replicas_match(&self, replicas: &BackendReplicaInspection, target: bool) -> bool {
        let (exp_file, exp_kr) = if target {
            let t = (!self.clear_slot)
                .then_some(self.target_digest.as_deref())
                .flatten();
            (t, t)
        } else {
            let kr = if self.needs_file() {
                self.prev_keyring_digest.as_deref()
            } else {
                self.prev_digest.as_deref()
            };
            (self.prev_digest.as_deref(), kr)
        };
        if self.needs_file()
            && (!replicas.uses_file || !Self::state_matches(&replicas.file, exp_file))
        {
            return false;
        }
        if self.needs_keyring() {
            let uniform_ok = (target || self.prev_keyring_uniform)
                && replicas.uses_keyring
                && replicas.keyring_all_collections_uniform;
            return uniform_ok
                && replicas
                    .keyring
                    .as_ref()
                    .is_some_and(|kr| Self::state_matches(kr, exp_kr));
        }
        true
    }

    pub fn replicas_match_prev(&self, replicas: &BackendReplicaInspection) -> bool {
        self.replicas_match(replicas, false)
    }

    pub fn replicas_match_target(&self, replicas: &BackendReplicaInspection) -> bool {
        self.replicas_match(replicas, true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JournalDiagnosis {
    Clean,
    AbortedUncommitted {
        target_account_id: String,
        token_rotated: bool,
    },
    CommittedIndexPending {
        target_account_id: String,
    },
    RecoveryIncomplete {
        target_account_id: String,
        reason: String,
    },
}

pub fn read_journal_readonly(paths: &HeadlessPaths) -> CliResult<Option<SwitchJournal>> {
    let path = paths.switch_journal_file();
    let Some(bytes) = read_regular_file_opt_bounded(&path, MAX_STORE_FILE_BYTES, "Switch journal")?
    else {
        return Ok(None);
    };
    let journal: SwitchJournal = serde_json::from_slice(&bytes).map_err(|e| {
        CliError::partial_commit(
            "recovery_incomplete",
            format!(
                "{} Switch journal is corrupt or legacy; inspect the active slot and remove '{}' manually after confirming credentials.",
                format_safe_json_error(&format!("Switch journal '{}'", path.display()), &e),
                path.display()
            ),
        )
    })?;
    journal.validate(&path)?;
    if paths.slot_kind.is_app() && journal.needs_keyring() {
        return Err(CliError::partial_commit(
            "recovery_incomplete",
            format!(
                "App slot journal '{}' cannot use keyring backend `{}`; inspect and resolve manually.",
                path.display(),
                journal.backend
            ),
        ));
    }
    Ok(Some(journal))
}

/// Returns `true` when an existing journal on disk requires (or is corrupt and may require) `keyring.lock`.
pub fn journal_on_disk_may_need_keyring(paths: &HeadlessPaths) -> bool {
    match read_journal_readonly(paths) {
        Ok(Some(j)) => j.needs_keyring(),
        Ok(None) => false,
        Err(_) => true,
    }
}

fn encode_journal(
    paths: &HeadlessPaths,
    journal: &SwitchJournal,
) -> CliResult<(std::path::PathBuf, Vec<u8>)> {
    let path = paths.switch_journal_file();
    journal.validate(&path)?;
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|_| CliError::data("Failed to serialize switch journal."))?;
    Ok((path, bytes))
}

pub fn write_journal(paths: &HeadlessPaths, journal: &SwitchJournal) -> CliResult<()> {
    let (path, bytes) = encode_journal(paths, journal)?;
    write_atomic_durable(&path, &bytes)
}

pub fn write_journal_create_new(paths: &HeadlessPaths, journal: &SwitchJournal) -> CliResult<()> {
    let (path, bytes) = encode_journal(paths, journal)?;
    write_atomic_durable_create_new(&path, &bytes).map_err(|err| {
        if err.is_code(crate::error::codes::TARGET_ALREADY_EXISTS) {
            CliError::partial_commit(
                "recovery_incomplete",
                format!(
                    "Existing switch journal '{}' already present; preserving journal.",
                    path.display()
                ),
            )
        } else {
            err
        }
    })
}

pub fn clear_journal(paths: &HeadlessPaths) -> CliResult<()> {
    let _ = remove_file_durable(&paths.switch_journal_file(), "switch journal")?;
    Ok(())
}

/// Pure read-only Option A classification:
/// - matches target across required replicas -> `CommittedIndexPending`
/// - matches pre-switch digests across required replicas -> `AbortedUncommitted`
/// - anything else (backend mismatch, unverified, corrupt, diverged, external login) -> `RecoveryIncomplete`
pub fn diagnose_journal(
    journal: Option<&SwitchJournal>,
    replicas: &BackendReplicaInspection,
) -> JournalDiagnosis {
    let Some(j) = journal else {
        return JournalDiagnosis::Clean;
    };
    if j.needs_keyring() && !replicas.uses_keyring {
        return JournalDiagnosis::RecoveryIncomplete {
            target_account_id: j.target_account_id.clone(),
            reason: format!(
                "Journal requires `{}` backend (keyring unavailable under `{}`); rerun with `--backend {}`.",
                j.backend, replicas.backend_name, j.backend
            ),
        };
    }
    if j.needs_file() && !replicas.uses_file {
        return JournalDiagnosis::RecoveryIncomplete {
            target_account_id: j.target_account_id.clone(),
            reason: format!(
                "Journal requires `{}` backend (file slot unavailable under `{}`); rerun with `--backend {}`.",
                j.backend, replicas.backend_name, j.backend
            ),
        };
    }
    if j.replicas_match_target(replicas) {
        return JournalDiagnosis::CommittedIndexPending {
            target_account_id: j.target_account_id.clone(),
        };
    }
    if j.replicas_match_prev(replicas) {
        return JournalDiagnosis::AbortedUncommitted {
            target_account_id: j.target_account_id.clone(),
            token_rotated: false,
        };
    }
    let reason = if j.needs_keyring()
        && matches!(replicas.keyring, Some(SlotInspectState::Unverified(_)))
    {
        "Keyring replica is locked or unavailable.".to_string()
    } else if j.needs_file() && matches!(replicas.file, SlotInspectState::Unverified(_)) {
        "Active credential file cannot be verified.".to_string()
    } else if j.needs_keyring() && !replicas.keyring_all_collections_uniform {
        "Keyring collections are diverged or inconsistent.".to_string()
    } else {
        "Active credential slot matches neither pre-switch nor target digest (partial write or external login); refusing to overwrite.".to_string()
    };
    JournalDiagnosis::RecoveryIncomplete {
        target_account_id: j.target_account_id.clone(),
        reason,
    }
}

pub fn reconcile_pending_journal_before_write(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    now_unix: i64,
) -> CliResult<JournalDiagnosis> {
    reconcile_pending_inner(repo, backend, true, now_unix)
}

pub fn reconcile_pending_journal_for_slot_consumer(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    now_unix: i64,
) -> CliResult<JournalDiagnosis> {
    reconcile_pending_inner(repo, backend, false, now_unix)
}

fn reconcile_pending_inner(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    allow_live_switch_bypass: bool,
    now_unix: i64,
) -> CliResult<JournalDiagnosis> {
    let paths = repo.paths();
    let Some(peek) = read_journal_readonly(paths)? else {
        return Ok(JournalDiagnosis::Clean);
    };
    let lock_keyring = backend.uses_keyring() || peek.needs_keyring();
    let slot_lock = match ActiveSlotLock::try_acquire(paths, lock_keyring) {
        Ok(lock) => lock,
        Err(err) if err.exit_code == ExitCode::LockBusyOrConflict => {
            if allow_live_switch_bypass && !peek.clear_slot {
                return Ok(JournalDiagnosis::Clean);
            }
            ActiveSlotLock::acquire(paths, lock_keyring, DEFAULT_STORE_LOCK_TIMEOUT)?
        }
        Err(err) => return Err(err),
    };
    let slot_lock =
        if !slot_lock.includes_keyring_scope() && journal_on_disk_may_need_keyring(paths) {
            drop(slot_lock);
            ActiveSlotLock::acquire(paths, true, DEFAULT_STORE_LOCK_TIMEOUT)?
        } else {
            slot_lock
        };
    reconcile_journal_locked(&slot_lock, repo, backend, now_unix)
}

/// Reconcile any pending single-phase journal under `L1`:
/// - `CommittedIndexPending`: commit `index.json` (or idempotent delete) & clear journal under `L3`.
/// - `AbortedUncommitted`: clear journal under `L3`.
/// - `RecoveryIncomplete` / corrupt: preserve journal & return exit `7` with recovery guidance.
pub fn reconcile_journal_locked(
    slot_lock: &ActiveSlotLock,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    now_unix: i64,
) -> CliResult<JournalDiagnosis> {
    let paths = repo.paths();
    let Some(journal) = read_journal_readonly(paths)? else {
        return Ok(JournalDiagnosis::Clean);
    };
    if journal.needs_keyring() && !slot_lock.includes_keyring_scope() {
        return Err(CliError::partial_commit(
            "recovery_incomplete",
            "Pending keyring/dual switch journal requires keyring lock scope; preserving journal.",
        ));
    }

    let kr_view;
    let effective_backend: &dyn CredentialBackend = match journal.backend.as_str() {
        "file" => &FileSessionBackend,
        "keyring" => {
            kr_view = backend.keyring_only_view();
            kr_view.as_deref().unwrap_or(backend)
        }
        _ => backend,
    };
    let replicas = effective_backend.inspect_replicas(paths);
    let diag = diagnose_journal(Some(&journal), &replicas);

    match &diag {
        JournalDiagnosis::Clean => Ok(diag),
        JournalDiagnosis::AbortedUncommitted { .. } => {
            repo.with_write_lock(|tx| clear_journal(tx.paths()))
                .map_err(|e| {
                    CliError::partial_commit(
                        "recovery_incomplete",
                        format!(
                            "Failed to clear uncommitted switch journal '{}': {}",
                            paths.switch_journal_file().display(),
                            e.message
                        ),
                    )
                })?;
            Ok(diag)
        }
        JournalDiagnosis::CommittedIndexPending { target_account_id } => {
            repo.with_write_lock(|tx| {
                if journal.clear_slot {
                    tx.complete_account_deletion_idempotent(target_account_id, now_unix)?;
                } else {
                    tx.commit_selected_account_with_slot_owner(
                        target_account_id,
                        Some(journal.outgoing_owner.as_deref()),
                        now_unix,
                    )?;
                }
                clear_journal(tx.paths())
            })
            .map_err(|e| {
                CliError::partial_commit(
                    "committed_index_pending",
                    format!(
                        "Active slot matches target '{}' but committing local store failed ({}); switch journal preserved.",
                        target_account_id, e.message
                    ),
                )
            })?;
            Ok(diag)
        }
        JournalDiagnosis::RecoveryIncomplete { reason, .. } => Err(CliError::partial_commit(
            "recovery_incomplete",
            format!(
                "Incomplete switch recovery: {reason} Preserve and inspect the active slot, then remove '{}' manually after confirming credentials (or rerun with `--backend {}`).",
                paths.switch_journal_file().display(),
                journal.backend
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::account::AccountRecord;
    use crate::domain::token::TokenRecord;
    use crate::paths::SlotKind;
    use crate::session::payload::{bytes_sha256_hex, serialize_session_payload_for_account};

    fn make_acc(id: &str, email: &str, rt: &str) -> AccountRecord {
        AccountRecord::new(
            id.into(),
            email.into(),
            TokenRecord {
                access_token: format!("ya29.{id}"),
                refresh_token: rt.into(),
                expires_in: 3600,
                expiry_timestamp: 2_000_000_000,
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
    fn option_a_reconciles_target_prev_preserves_external_and_isolates_cli_app_journals() {
        let tmp = tempfile::tempdir().unwrap();
        let cli_paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        let app_paths = cli_paths.clone().with_slot_kind(SlotKind::App);
        std::fs::create_dir_all(&cli_paths.active_slot_dir).unwrap();
        std::fs::create_dir_all(&app_paths.active_slot_dir).unwrap();
        assert_ne!(
            cli_paths.switch_journal_file(),
            app_paths.switch_journal_file()
        );

        let repo = StoreRepository::new(cli_paths.clone());
        let a = make_acc("acc-a", "alice@example.com", "1//rt-a");
        let b = make_acc("acc-b", "bob@example.com", "1//rt-b");
        let ext = make_acc("acc-ext", "carol@example.com", "1//rt-ext");
        repo.with_write_lock(|tx| {
            tx.upsert_account(a.clone(), true, 100)?;
            tx.upsert_account(b.clone(), false, 100)?;
            Ok(())
        })
        .unwrap();

        let pa = serialize_session_payload_for_account(&a).unwrap();
        let pb = serialize_session_payload_for_account(&b).unwrap();
        let pe = serialize_session_payload_for_account(&ext).unwrap();
        let (da, db) = (
            bytes_sha256_hex(pa.as_bytes()),
            bytes_sha256_hex(pb.as_bytes()),
        );
        let backend = FileSessionBackend;

        // 1. Target match -> commits index & clears journal, recording outgoing_owner timestamp only.
        backend.write_slot(&cli_paths, &pb).unwrap();
        let mut j = SwitchJournal::new_file(
            "op-1".into(),
            "acc-b".into(),
            Some(da.clone()),
            Some(db.clone()),
            200,
        );
        j.outgoing_owner = Some("acc-a".into());
        write_journal_create_new(&cli_paths, &j).unwrap();
        let dup_err = write_journal_create_new(&cli_paths, &j).unwrap_err();
        assert_eq!(
            dup_err.exit_code,
            crate::error::ExitCode::PartialCommitOrRecovery
        );
        assert_eq!(dup_err.error_code, "recovery_incomplete");

        // Independent app journal does not collide with cli journal.
        std::fs::write(app_paths.switch_journal_file(), b"{corrupt-app").unwrap();
        let l1 = ActiveSlotLock::try_acquire(&cli_paths, false).unwrap();
        assert!(matches!(
            reconcile_journal_locked(&l1, &repo, &backend, 250).unwrap(),
            JournalDiagnosis::CommittedIndexPending { ref target_account_id } if target_account_id == "acc-b"
        ));
        assert!(!cli_paths.switch_journal_file().exists());
        assert!(app_paths.switch_journal_file().exists());
        assert_eq!(
            repo.read_snapshot()
                .unwrap()
                .index
                .selected_account_id
                .as_deref(),
            Some("acc-b")
        );
        assert_eq!(
            repo.read_account_unchecked("acc-a")
                .unwrap()
                .last_switched_out_at,
            Some(250)
        );

        // 2. Prev match -> clears journal without changing index.
        let j_prev = SwitchJournal::new_file(
            "op-2".into(),
            "acc-a".into(),
            Some(db.clone()),
            Some(da.clone()),
            300,
        );
        write_journal(&cli_paths, &j_prev).unwrap();
        assert!(matches!(
            reconcile_journal_locked(&l1, &repo, &backend, 310).unwrap(),
            JournalDiagnosis::AbortedUncommitted { .. }
        ));
        assert!(!cli_paths.switch_journal_file().exists());
        assert_eq!(
            repo.read_snapshot()
                .unwrap()
                .index
                .selected_account_id
                .as_deref(),
            Some("acc-b")
        );

        // 3. External login -> preserved, returns exit 7, never overwrites slot.
        backend.write_slot(&cli_paths, &pe).unwrap();
        write_journal(&cli_paths, &j_prev).unwrap();
        let err = reconcile_journal_locked(&l1, &repo, &backend, 320).unwrap_err();
        assert_eq!(err.exit_code, ExitCode::PartialCommitOrRecovery);
        assert!(cli_paths.switch_journal_file().exists());
        assert_eq!(
            std::fs::read_to_string(&cli_paths.active_slot_file).unwrap(),
            pe
        );

        // 4. Legacy/corrupt journal fails closed with exit 7.
        std::fs::write(
            cli_paths.switch_journal_file(),
            br#"{"schema_version":1,"operation_id":"old","phase":"prepared","target_account_id":"acc-a"}"#,
        )
        .unwrap();
        assert_eq!(
            read_journal_readonly(&cli_paths).unwrap_err().exit_code,
            ExitCode::PartialCommitOrRecovery
        );
        assert!(journal_on_disk_may_need_keyring(&cli_paths));
    }
}
