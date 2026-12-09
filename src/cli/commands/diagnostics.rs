use super::*;

pub(super) struct CurrentDiagnosticView {
    pub(super) view: StatusViewDto,
    pub(super) journal_diag: JournalDiagnosis,
    pub(super) supported_models: Option<Vec<String>>,
    pub(super) display_groups: Vec<DisplayQuotaGroup>,
    pub(super) has_model_source_acc: bool,
}

pub(super) fn collect_current_view(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    now_unix: i64,
) -> CliResult<CurrentDiagnosticView> {
    let paths = repo.paths();
    let snap = repo.read_snapshot()?;
    let replica_state = backend.inspect_replicas(paths);
    let slot_state = replica_state.effective_slot_state();
    let session_identity = resolve_session_identity(slot_state, &snap);
    let runtime_state = observe_runtime_state(paths);
    let journal = read_journal_readonly(paths)?;
    let journal_diag = diagnose_journal(journal.as_ref(), &replica_state);

    let model_source_acc = match &session_identity {
        crate::domain::account::SessionIdentity::Matched { account_id, .. }
        | crate::domain::account::SessionIdentity::DriftedKnown { account_id, .. } => snap
            .accounts
            .iter()
            .find(|a| &a.id == account_id)
            .or_else(|| snap.selected_account()),
        _ => snap.selected_account(),
    };
    let effective_quota = model_source_acc
        .and_then(|a| a.quota.as_ref())
        .filter(|q| !is_empty_quota_placeholder(q));
    let supported_models = effective_quota.map(extract_supported_models);
    let display_groups = effective_quota
        .map(extract_display_quota_groups)
        .unwrap_or_default();
    let has_model_source_acc = model_source_acc.is_some();

    let view = StatusViewDto {
        selected_account: snap
            .selected_account()
            .map(|acc| SelectedAccountBriefDto::from_record_at(acc, now_unix)),
        session_identity,
        runtime_state,
    };

    Ok(CurrentDiagnosticView {
        view,
        journal_diag,
        supported_models,
        display_groups,
        has_model_source_acc,
    })
}

pub(super) fn handle_current(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    json_mode: bool,
    now_unix: i64,
) -> CliResult<()> {
    let current = collect_current_view(repo, backend, now_unix)?;
    let paths = repo.paths();
    if json_mode {
        print_json(&serde_json::json!({
            "slot": paths.slot_kind.as_str(),
            "slot_path": paths.active_slot_file.to_string_lossy().into_owned(),
            "selected_account": current.view.selected_account,
            "session_identity": current.view.session_identity,
            "runtime_state": current.view.runtime_state,
            "journal_status": current.journal_diag,
            "supported_models": current.supported_models,
        }))?;
    } else {
        match &current.view.selected_account {
            Some(sel) => {
                let label_part = sel
                    .custom_label
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|l| format!("  ({})", terminal_text(l)))
                    .unwrap_or_default();
                let flag_part = if sel.disabled {
                    "  [disabled]"
                } else if sel.validation_blocked {
                    "  [verification required]"
                } else {
                    ""
                };
                println!(
                    "Selected account : {}{}{}  ({})",
                    terminal_text(&sel.email),
                    label_part,
                    flag_part,
                    terminal_text(&sel.id)
                );
            }
            None => println!("Selected account : none"),
        }
        let (slot_row_label, runtime_row_label) = if paths.slot_kind.is_app() {
            ("Active app slot  :", "Live app runtime :")
        } else {
            ("Active agy slot  :", "Live agy runtime :")
        };
        println!(
            "{slot_row_label} {}",
            format_session_identity_human(&current.view.session_identity)
        );
        println!(
            "{runtime_row_label} {}",
            format_runtime_state_human(&current.view.runtime_state)
        );
        if current.journal_diag != JournalDiagnosis::Clean {
            println!("Pending journal  : {:?}", current.journal_diag);
        }
        if current.has_model_source_acc {
            for line in format_supported_models_or_display_groups_human(
                current.supported_models.as_deref(),
                &current.display_groups,
                detect_stdout_terminal_cols(),
            ) {
                println!("{line}");
            }
        }
    }
    Ok(())
}

pub(super) async fn handle_status(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    json_mode: bool,
) -> CliResult<()> {
    let paths = repo.paths();
    let snap_res = repo.read_snapshot();
    let pending_auth_res = repo.list_pending_auth_readonly();
    let pending_auth_count = pending_auth_res.as_ref().map(|v| v.len()).unwrap_or(0);
    let cfg_res = repo.read_config_with_warnings();
    let replica_state = backend.inspect_replicas(paths);
    let slot_state = replica_state.effective_slot_state();
    let journal_diag = match read_journal_readonly(paths) {
        Ok(journal) => diagnose_journal(journal.as_ref(), &replica_state),
        Err(err) if err.exit_code == ExitCode::PartialCommitOrRecovery => {
            JournalDiagnosis::RecoveryIncomplete {
                target_account_id: String::new(),
                reason: err.message,
            }
        }
        Err(err) => return Err(err),
    };
    let dbus_warning = (!paths.slot_kind.is_app() && !backend.uses_keyring())
        .then(detect_dbus_session_socket_warning)
        .flatten();
    let keyring_warning = if replica_state.uses_keyring {
        match &replica_state.keyring {
            Some(SlotInspectState::Unverified(detail)) => Some(detail.clone()),
            _ => None,
        }
    } else {
        None
    };
    let agy_probe = probe_local_agy_for_status().await;
    let app_probe = probe_local_antigravity_app_for_status();

    let agy_json = match &agy_probe {
        LocalAgyProbeOutcome::Detected {
            executable,
            version,
        } => serde_json::json!({
            "checked": true,
            "found": true,
            "executable": executable.to_string_lossy().into_owned(),
            "version": version,
        }),
        LocalAgyProbeOutcome::NotFound => serde_json::json!({
            "checked": true,
            "found": false,
            "error": "Official `agy` executable not found in PATH.",
        }),
        LocalAgyProbeOutcome::Failed { executable, error } => serde_json::json!({
            "checked": true,
            "found": true,
            "executable": executable.to_string_lossy().into_owned(),
            "error": error,
        }),
    };

    let app_json = match &app_probe {
        LocalAntigravityAppProbeOutcome::Detected { path, version } => serde_json::json!({
            "checked": true,
            "found": true,
            "path": path.to_string_lossy().into_owned(),
            "version": version,
        }),
        LocalAntigravityAppProbeOutcome::NotFound => serde_json::json!({
            "checked": true,
            "found": false,
        }),
    };

    let store_ok = snap_res.is_ok();
    let slot_initialized = !matches!(slot_state, SlotInspectState::Uninitialized);
    let slot_corrupt = matches!(slot_state, SlotInspectState::Corrupt(_))
        || (replica_state.uses_file && matches!(replica_state.file, SlotInspectState::Corrupt(_)));

    let config_warnings = cfg_res
        .as_ref()
        .ok()
        .map(|(_, w)| w.clone())
        .unwrap_or_default();

    let report = serde_json::json!({
        "cli_version": CLI_PKG_VERSION,
        "backend": backend.name(),
        "slot": paths.slot_kind.as_str(),
        "slot_path": paths.active_slot_file.to_string_lossy().into_owned(),
        "store_ok": store_ok,
        "store_error": snap_res.as_ref().err().map(|e| &e.message),
        "pending_auth_ok": pending_auth_res.is_ok(),
        "pending_auth_count": pending_auth_count,
        "pending_auth_error": pending_auth_res.as_ref().err().map(|e| &e.message),
        "pending_auth_warnings": Vec::<String>::new(),
        "config_ok": cfg_res.is_ok(),
        "config_error": cfg_res.as_ref().err().map(|e| &e.message),
        "config_warnings": config_warnings,
        "token_lineage_ok": true,
        "token_lineage_error": serde_json::Value::Null,
        "journal_status": journal_diag,
        "slot_initialized": slot_initialized,
        "slot_corrupt": slot_corrupt,
        "dbus_keyring_warning": dbus_warning,
        "keyring_warning": keyring_warning,
        "agy_probe": agy_json,
        "antigravity_app_probe": app_json,
    });

    if matches!(
        journal_diag,
        JournalDiagnosis::CommittedIndexPending { .. }
            | JournalDiagnosis::RecoveryIncomplete { .. }
    ) {
        return Err(CliError::partial_commit(
            "pending_journal_reconciliation",
            format!(
                "Switch journal requires reconciliation ({journal_diag:?}). Run `agy-switch-cli switch <ID|EMAIL>` to reconcile."
            ),
        )
        .with_details(report));
    }

    if let Err(store_err) = snap_res {
        return Err(store_err.with_details(report));
    }

    if let Err(cfg_err) = cfg_res {
        return Err(cfg_err.with_details(report));
    }

    if let Err(pa_err) = pending_auth_res {
        return Err(pa_err.with_details(report));
    }

    if let SlotInspectState::Corrupt(detail) = slot_state {
        return Err(
            CliError::data(format!("Active agy credential slot is corrupt: {detail}"))
                .with_details(report),
        );
    }

    if replica_state.uses_file {
        if let SlotInspectState::Corrupt(ref detail) = replica_state.file {
            return Err(CliError::data(format!(
                "Active agy credential file replica is corrupt: {detail}"
            ))
            .with_details(report));
        }
    }

    if let LocalAgyProbeOutcome::Failed { ref error, .. } = agy_probe {
        return Err(CliError::env_not_ready("agy_probe_failed", error.clone()).with_details(report));
    }

    if json_mode {
        print_json(&report)?;
    } else {
        println!("agy-switch-cli status (v{CLI_PKG_VERSION})");
        println!("  Backend:           {}", backend.name());
        println!(
            "  Slot:              {} ({})",
            paths.slot_kind.as_str(),
            terminal_text(&paths.active_slot_file.to_string_lossy())
        );
        println!("  Store status:      OK");
        println!("  Journal status:    {:?}", journal_diag);
        println!("  Slot initialized:  {}", slot_initialized);
        match &agy_probe {
            LocalAgyProbeOutcome::Detected {
                executable,
                version,
            } => {
                println!(
                    "  Antigravity CLI:   {} v{}",
                    terminal_text(&executable.to_string_lossy()),
                    terminal_text(version)
                );
            }
            LocalAgyProbeOutcome::NotFound => {
                println!("  Antigravity CLI:   not found in PATH");
            }
            LocalAgyProbeOutcome::Failed { .. } => unreachable!(),
        }
        if let LocalAntigravityAppProbeOutcome::Detected { path, version } = &app_probe {
            println!(
                "  Antigravity App:   {} v{}",
                terminal_text(&path.to_string_lossy()),
                terminal_text(version)
            );
        }
        for cw in &config_warnings {
            println!("  Config warning:    {}", terminal_text(cw));
        }
        if let Some(ref w) = dbus_warning {
            println!("  D-Bus note:        {}", terminal_text(w));
        }
        if let Some(ref kw) = keyring_warning {
            println!("  Keyring note:      {}", terminal_text(kw));
        }
    }

    Ok(())
}
