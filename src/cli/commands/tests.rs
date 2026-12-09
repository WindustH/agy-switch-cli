use super::accounts::import_local_session_offline;
use super::auth::plan_browser_open_commands;
use super::diagnostics::{collect_current_view, handle_current, handle_status};
use super::*;
use crate::domain::account::{AccountRecord, SessionIdentity};
use crate::domain::token::TokenRecord;

fn make_fresh_acc(id: &str, email: &str, now: i64) -> AccountRecord {
    let tok = TokenRecord {
        access_token: format!("ya29.{id}"),
        refresh_token: format!("1//rt-{id}"),
        expires_in: 7200,
        expiry_timestamp: now + 7200,
        token_type: "Bearer".into(),
        id_token: None,
        oauth_client_key: Some("antigravity_enterprise".into()),
        granted_scopes: Some(vec![
            "openid".into(),
            "https://www.googleapis.com/auth/cloud-platform".into(),
        ]),
        project_id: Some("proj-synth".into()),
        is_gcp_tos: true,
    };
    AccountRecord::new(id.into(), email.into(), tok, now)
}

#[tokio::test]
async fn readonly_diagnostics_probe_replicas_once_and_preserve_precedence() {
    use crate::session::backend::BackendReplicaInspection;
    use crate::session::payload::{parse_session_payload_bytes, serialize_session_payload};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingBackend {
        backend_name: &'static str,
        uses_keyring_flag: bool,
        uses_file_flag: bool,
        keyring_state: Option<SlotInspectState>,
        inspect_slot_calls: AtomicUsize,
        inspect_replicas_calls: AtomicUsize,
        file_probe_calls: AtomicUsize,
    }

    impl CountingBackend {
        fn file_mode() -> Self {
            Self {
                backend_name: "file",
                uses_keyring_flag: false,
                uses_file_flag: true,
                keyring_state: None,
                inspect_slot_calls: AtomicUsize::new(0),
                inspect_replicas_calls: AtomicUsize::new(0),
                file_probe_calls: AtomicUsize::new(0),
            }
        }

        fn dual(kr: SlotInspectState) -> Self {
            Self {
                backend_name: "dual",
                uses_keyring_flag: true,
                uses_file_flag: true,
                keyring_state: Some(kr),
                inspect_slot_calls: AtomicUsize::new(0),
                inspect_replicas_calls: AtomicUsize::new(0),
                file_probe_calls: AtomicUsize::new(0),
            }
        }

        fn keyring_only(kr: SlotInspectState) -> Self {
            Self {
                backend_name: "keyring",
                uses_keyring_flag: true,
                uses_file_flag: false,
                keyring_state: Some(kr),
                inspect_slot_calls: AtomicUsize::new(0),
                inspect_replicas_calls: AtomicUsize::new(0),
                file_probe_calls: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.inspect_slot_calls.store(0, Ordering::SeqCst);
            self.inspect_replicas_calls.store(0, Ordering::SeqCst);
            self.file_probe_calls.store(0, Ordering::SeqCst);
        }

        fn counts(&self) -> (usize, usize, usize) {
            (
                self.inspect_slot_calls.load(Ordering::SeqCst),
                self.inspect_replicas_calls.load(Ordering::SeqCst),
                self.file_probe_calls.load(Ordering::SeqCst),
            )
        }
    }

    impl CredentialBackend for CountingBackend {
        fn name(&self) -> &'static str {
            self.backend_name
        }

        fn uses_keyring(&self) -> bool {
            self.uses_keyring_flag
        }

        fn uses_file(&self) -> bool {
            self.uses_file_flag
        }

        fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
            self.inspect_slot_calls.fetch_add(1, Ordering::SeqCst);
            if self.uses_keyring_flag {
                if let Some(ref kr) = self.keyring_state {
                    if !self.uses_file_flag {
                        return kr.clone();
                    }
                    match kr {
                        SlotInspectState::AbsentInInitializedDir
                        | SlotInspectState::Uninitialized => {
                            self.file_probe_calls.fetch_add(1, Ordering::SeqCst);
                            return FileSessionBackend.inspect_slot(paths);
                        }
                        other => return other.clone(),
                    }
                }
            }
            self.file_probe_calls.fetch_add(1, Ordering::SeqCst);
            FileSessionBackend.inspect_slot(paths)
        }

        fn inspect_replicas(&self, paths: &HeadlessPaths) -> BackendReplicaInspection {
            self.inspect_replicas_calls.fetch_add(1, Ordering::SeqCst);
            let file = if self.uses_file_flag {
                self.file_probe_calls.fetch_add(1, Ordering::SeqCst);
                FileSessionBackend.inspect_slot(paths)
            } else {
                SlotInspectState::AbsentInInitializedDir
            };
            BackendReplicaInspection {
                backend_name: self.backend_name,
                uses_keyring: self.uses_keyring_flag,
                uses_file: self.uses_file_flag,
                keyring: self.keyring_state.clone(),
                keyring_all_collections_uniform: true,
                file,
            }
        }

        fn snapshot_replicas_before_write(
            &self,
            _paths: &HeadlessPaths,
        ) -> CliResult<crate::session::backend::BackendPreWriteSnapshot> {
            Err(CliError::data("Unexpected write probe in read-only test"))
        }

        fn write_slot(&self, _paths: &HeadlessPaths, _payload: &str) -> CliResult<()> {
            Err(CliError::data("Unexpected write_slot in read-only test"))
        }

        fn remove_slot(&self, _paths: &HeadlessPaths) -> CliResult<()> {
            Err(CliError::data("Unexpected remove_slot in read-only test"))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let paths = HeadlessPaths::with_explicit(
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("cache"),
    );
    let repo = StoreRepository::new(paths.clone());
    let now = 1_900_000_000i64;
    let acc1 = make_fresh_acc("acc-0001", "alice@example.com", now);
    let acc2 = make_fresh_acc("acc-0002", "bob@example.com", now);
    let acc1_payload = serialize_session_payload(&acc1.token).unwrap();
    let acc1_parsed = parse_session_payload_bytes(acc1_payload.as_bytes()).unwrap();
    let acc2_payload = serialize_session_payload(&acc2.token).unwrap();
    let acc2_parsed = parse_session_payload_bytes(acc2_payload.as_bytes()).unwrap();

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1.clone(), true, now)?;
        tx.upsert_account(acc2.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    let registry = OAuthClientRegistry::load(&paths).unwrap();

    // 1. `file` backend before slot dir exists: single probe per command and strictly zero slot dir creation.
    assert!(!paths.active_slot_dir.exists());
    let file_backend = CountingBackend::file_mode();

    let view = collect_current_view(&repo, &file_backend, now).unwrap();
    assert_eq!(file_backend.counts(), (0, 1, 1));
    assert!(matches!(
        view.view.session_identity,
        SessionIdentity::Uninitialized
    ));
    file_backend.reset_counts();

    handle_current(&repo, &file_backend, true, now).unwrap();
    assert_eq!(file_backend.counts(), (0, 1, 1));
    file_backend.reset_counts();

    handle_status(&repo, &file_backend, true).await.unwrap();
    assert_eq!(file_backend.counts(), (0, 1, 1));
    file_backend.reset_counts();

    let uninit_dry_err = preview_switch_dry_run(
        &repo,
        &file_backend,
        &registry,
        "acc-0002",
        true,
        false,
        now,
    )
    .unwrap_err();
    assert_eq!(uninit_dry_err.error_code, "agy_uninitialized");
    assert_eq!(file_backend.counts(), (0, 1, 1));
    assert!(
        !paths.active_slot_dir.exists(),
        "Read-only diagnostics must not create active_slot_dir"
    );

    // Materialize valid `active_slot_file` for `acc-0001`.
    fs::create_dir_all(&paths.active_slot_dir).unwrap();
    fs::write(&paths.active_slot_file, &acc1_payload).unwrap();
    file_backend.reset_counts();

    let view_ok = collect_current_view(&repo, &file_backend, now).unwrap();
    assert_eq!(file_backend.counts(), (0, 1, 1));
    assert!(matches!(
        view_ok.view.session_identity,
        SessionIdentity::Matched { ref account_id, .. } if account_id == "acc-0001"
    ));
    file_backend.reset_counts();

    handle_status(&repo, &file_backend, true).await.unwrap();
    assert_eq!(file_backend.counts(), (0, 1, 1));
    file_backend.reset_counts();

    let dry_ok = preview_switch_dry_run(
        &repo,
        &file_backend,
        &registry,
        "acc-0002",
        true,
        false,
        now,
    )
    .unwrap();
    assert!(dry_ok.dry_run);
    assert_eq!(dry_ok.target_account_id, "acc-0002");
    assert!(!dry_ok.validation_blocked);
    assert_eq!(file_backend.counts(), (0, 1, 1));

    // 2. `dual` backend:
    // (a) Cleanly absent keyring falls back to file replica (`acc-0001`).
    let dual_absent = CountingBackend::dual(SlotInspectState::AbsentInInitializedDir);
    let view_dual_fb = collect_current_view(&repo, &dual_absent, now).unwrap();
    assert_eq!(dual_absent.counts(), (0, 1, 1));
    assert!(matches!(
        view_dual_fb.view.session_identity,
        SessionIdentity::Matched { ref account_id, .. } if account_id == "acc-0001"
    ));
    dual_absent.reset_counts();
    let dry_dual_fb =
        preview_switch_dry_run(&repo, &dual_absent, &registry, "acc-0002", true, false, now)
            .unwrap();
    assert!(dry_dual_fb.dry_run);
    assert_eq!(dual_absent.counts(), (0, 1, 1));

    // (b) Corrupt keyring is NEVER masked by valid file replica.
    let dual_kr_corrupt = CountingBackend::dual(SlotInspectState::Corrupt("kr-corrupt".into()));
    let view_kr_bad = collect_current_view(&repo, &dual_kr_corrupt, now).unwrap();
    assert_eq!(dual_kr_corrupt.counts(), (0, 1, 1));
    assert!(matches!(
        view_kr_bad.view.session_identity,
        SessionIdentity::Corrupt { ref detail } if detail == "kr-corrupt"
    ));
    dual_kr_corrupt.reset_counts();
    let st_kr_bad = handle_status(&repo, &dual_kr_corrupt, true)
        .await
        .unwrap_err();
    assert_eq!(st_kr_bad.exit_code, ExitCode::GeneralOrDataError);
    assert_eq!(st_kr_bad.details.as_ref().unwrap()["slot_corrupt"], true);
    assert_eq!(dual_kr_corrupt.counts(), (0, 1, 1));
    dual_kr_corrupt.reset_counts();
    let dry_kr_bad = preview_switch_dry_run(
        &repo,
        &dual_kr_corrupt,
        &registry,
        "acc-0002",
        true,
        false,
        now,
    )
    .unwrap_err();
    assert_eq!(dry_kr_bad.exit_code, ExitCode::GeneralOrDataError);
    assert_eq!(dual_kr_corrupt.counts(), (0, 1, 1));

    // (c) Unverified keyring fails `switch --dry-run` with `secret_service_unavailable` and shows `Unverified` in `current`.
    let dual_kr_unv = CountingBackend::dual(SlotInspectState::Unverified("kr-locked".into()));
    let view_kr_unv = collect_current_view(&repo, &dual_kr_unv, now).unwrap();
    assert_eq!(dual_kr_unv.counts(), (0, 1, 1));
    assert!(matches!(
        view_kr_unv.view.session_identity,
        SessionIdentity::Unverified { ref detail } if detail == "kr-locked"
    ));
    dual_kr_unv.reset_counts();
    let dry_kr_unv =
        preview_switch_dry_run(&repo, &dual_kr_unv, &registry, "acc-0002", true, false, now)
            .unwrap_err();
    assert_eq!(dry_kr_unv.error_code, "secret_service_unavailable");
    assert_eq!(dual_kr_unv.counts(), (0, 1, 1));

    // (d) Valid keyring (`acc-0002`) + corrupt disk file: `status` & `switch --dry-run` still report corrupt disk!
    fs::write(&paths.active_slot_file, b"{corrupt-disk-replica").unwrap();
    let dual_disk_bad = CountingBackend::dual(SlotInspectState::Present(acc2_parsed.clone()));
    let view_disk_bad = collect_current_view(&repo, &dual_disk_bad, now).unwrap();
    assert_eq!(dual_disk_bad.counts(), (0, 1, 1));
    assert!(matches!(
        view_disk_bad.view.session_identity,
        SessionIdentity::DriftedKnown { ref account_id, .. } if account_id == "acc-0002"
    ));
    dual_disk_bad.reset_counts();
    let st_disk_bad = handle_status(&repo, &dual_disk_bad, true)
        .await
        .unwrap_err();
    assert_eq!(st_disk_bad.exit_code, ExitCode::GeneralOrDataError);
    assert_eq!(st_disk_bad.details.as_ref().unwrap()["slot_corrupt"], true);
    assert_eq!(dual_disk_bad.counts(), (0, 1, 1));
    dual_disk_bad.reset_counts();
    let dry_disk_bad = preview_switch_dry_run(
        &repo,
        &dual_disk_bad,
        &registry,
        "acc-0002",
        true,
        false,
        now,
    )
    .unwrap_err();
    assert_eq!(dry_disk_bad.exit_code, ExitCode::GeneralOrDataError);
    assert_eq!(dual_disk_bad.counts(), (0, 1, 1));

    // 3. `keyring` backend: zero disk probes even when disk file is corrupt (`status`, `current`, `switch --dry-run` all succeed).
    let kr_present = CountingBackend::keyring_only(SlotInspectState::Present(acc1_parsed));
    let view_kr_only = collect_current_view(&repo, &kr_present, now).unwrap();
    assert_eq!(kr_present.counts(), (0, 1, 0));
    assert!(matches!(
        view_kr_only.view.session_identity,
        SessionIdentity::Matched { ref account_id, .. } if account_id == "acc-0001"
    ));
    kr_present.reset_counts();
    handle_current(&repo, &kr_present, true, now).unwrap();
    assert_eq!(kr_present.counts(), (0, 1, 0));
    kr_present.reset_counts();
    handle_status(&repo, &kr_present, true).await.unwrap();
    assert_eq!(kr_present.counts(), (0, 1, 0));
    kr_present.reset_counts();
    let dry_kr_only =
        preview_switch_dry_run(&repo, &kr_present, &registry, "acc-0002", true, false, now)
            .unwrap();
    assert!(dry_kr_only.dry_run);
    assert_eq!(kr_present.counts(), (0, 1, 0));

    // Keyring absent with valid file on disk MUST NOT fall back to file and makes zero disk probes.
    fs::write(&paths.active_slot_file, &acc1_payload).unwrap();
    let kr_absent = CountingBackend::keyring_only(SlotInspectState::AbsentInInitializedDir);
    let view_kr_absent = collect_current_view(&repo, &kr_absent, now).unwrap();
    assert_eq!(kr_absent.counts(), (0, 1, 0));
    assert!(matches!(
        view_kr_absent.view.session_identity,
        SessionIdentity::Uninitialized
    ));
    kr_absent.reset_counts();
    handle_status(&repo, &kr_absent, true).await.unwrap();
    assert_eq!(kr_absent.counts(), (0, 1, 0));
}

fn mk_local_ex(at: &str, rt: &str, email: Option<&str>, exp: &str) -> ExtractedSessionToken {
    let mut obj = serde_json::json!({
        "token": { "access_token": at, "token_type": "Bearer", "refresh_token": rt, "expiry": exp },
        "auth_method": "consumer",
        "user_tier": "PRO"
    });
    if let Some(e) = email {
        obj["id_token_email"] = serde_json::json!(e);
    }
    let bytes = serde_json::to_vec(&obj).unwrap();
    crate::session::payload::extract_session_token_from_bytes(&bytes, "local").unwrap()
}

fn temp_repo() -> (tempfile::TempDir, StoreRepository) {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    let repo = StoreRepository::new(HeadlessPaths::with_explicit(
        p.join("home"),
        p.join("data"),
        p.join("cache"),
    ));
    (tmp, repo)
}

#[test]
fn offline_from_local_import_sets_switched_in_and_guards_lineage() {
    use crate::domain::quota::{QuotaBucket, QuotaGroup, QuotaObservation, QuotaSourceEnv};
    let (_tmp, repo) = temp_repo();
    let now = 1_900_000_000i64;
    let ex1 = mk_local_ex(
        "ya29.local-v1",
        "1//rt-local-v1",
        Some("alice@example.com"),
        "2099-01-01T00:00:00Z",
    );
    let (acc1, created1) =
        import_local_session_offline(&repo, ex1.clone(), None, Some("main"), now).unwrap();
    assert!(
        created1
            && acc1.email == "alice@example.com"
            && acc1.custom_label.as_deref() == Some("main")
    );
    assert_eq!(
        (
            acc1.token.refresh_token.as_str(),
            acc1.last_switched_in_at,
            acc1.last_switched_out_at,
            acc1.last_used
        ),
        ("1//rt-local-v1", Some(now), None, now)
    );
    assert_eq!(
        evaluate_account_quota(&acc1, "all", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Unknown {
            reason: "no_quota".into()
        }
    );

    let mut real_q = QuotaObservation::new(now - 30, QuotaSourceEnv::OfficialCli);
    real_q.quota_groups = Some(vec![QuotaGroup {
        display_name: "Gemini Models".into(),
        description: None,
        buckets: vec![QuotaBucket {
            bucket_id: "gemini-weekly".into(),
            window: "weekly".into(),
            remaining_fraction: 0.92,
            remaining_fraction_known: Some(true),
            reset_time: "2099-01-07T00:00:00Z".into(),
            display_name: None,
            description: None,
        }],
    }]);
    repo.with_write_lock(|tx| tx.merge_quota_observation(&acc1.id, real_q, None, None, true))
        .unwrap();

    let ex2 = mk_local_ex(
        "ya29.local-v2",
        "1//rt-local-v2",
        Some("alice@example.com"),
        "2099-01-02T00:00:00Z",
    );
    let (acc2, created2) = import_local_session_offline(&repo, ex2, None, None, now + 10).unwrap();
    assert!(!created2 && acc2.id == acc1.id && acc2.token.refresh_token == "1//rt-local-v2");
    assert_eq!(
        (acc2.last_switched_in_at, acc2.last_used),
        (Some(now), now + 10)
    );
    assert!(acc2.quota.as_ref().unwrap().quota_groups.is_some());

    let stale_err = import_local_session_offline(&repo, ex1, None, None, now + 20).unwrap_err();
    assert_eq!(
        (stale_err.exit_code, stale_err.error_code.as_str()),
        (ExitCode::LockBusyOrConflict, "stale_rotated_refresh_token")
    );

    let no_email = mk_local_ex(
        "ya29.no-email",
        "1//rt-no-email",
        None,
        "2099-01-01T00:00:00Z",
    );
    let err = import_local_session_offline(&repo, no_email, None, None, now + 30).unwrap_err();
    assert_eq!(err.exit_code, ExitCode::GeneralOrDataError);
    assert!(err.message.contains("email"));
}

#[test]
fn import_local_session_offline_clears_switched_out_and_resets_in_at_when_other_selected() {
    let (_tmp, repo) = temp_repo();
    let t0 = 1_900_000_000i64;
    let imp = |rt: &str, ts: i64| {
        import_local_session_offline(
            &repo,
            mk_local_ex(
                &format!("ya29.{rt}"),
                rt,
                Some("alice@example.com"),
                "2099-01-01T00:00:00Z",
            ),
            None,
            None,
            ts,
        )
        .unwrap()
    };
    let (alice0, created_a) = imp("1//rt-a1", t0);
    assert!(
        created_a
            && alice0.last_switched_in_at == Some(t0)
            && alice0.last_switched_out_at.is_none()
    );
    let bob = AccountRecord::new(
        "acc-bob-0002".into(),
        "bob@example.com".into(),
        TokenRecord {
            access_token: "ya29.b1".into(),
            refresh_token: "1//rt-b1".into(),
            expires_in: 3600,
            expiry_timestamp: t0 + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        },
        t0,
    );
    repo.with_write_lock(|tx| {
        tx.upsert_account(bob, false, t0)?;
        tx.commit_selected_account_with_slot_owner(
            "acc-bob-0002",
            Some(Some(&alice0.id)),
            t0 + 600,
        )?;
        Ok(())
    })
    .unwrap();
    let (alice1, c1) = imp("1//rt-a2", t0 + 600);
    assert!(
        !c1 && alice1.last_switched_in_at == Some(t0 + 600)
            && alice1.last_switched_out_at.is_none()
    );
    let (alice2, c2) = imp("1//rt-a3", t0 + 1800);
    assert!(
        !c2 && alice2.last_switched_in_at == Some(t0 + 1800)
            && alice2.last_switched_out_at.is_none()
    );
    repo.with_write_lock(|tx| {
        tx.commit_selected_account_with_slot_owner(&alice0.id, None, t0 + 2000)
    })
    .unwrap();
    let (alice3, _) = imp("1//rt-a4", t0 + 2400);
    assert_eq!(alice3.last_switched_in_at, Some(t0 + 2000));
    assert_eq!(alice3.last_switched_out_at, None);
}

#[test]
fn wsl_browser_open_planner_orders_launchers() {
    let ok_url = "https://accounts.google.com/o/oauth2/v2/auth?client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A54545%2Foauth-callback&state=abc&code_challenge=xyz";

    // Non-WSL launches only `xdg-open`
    let linux_cmds = plan_browser_open_commands(ok_url, false, None, None);
    assert_eq!(
        linux_cmds,
        vec![(PathBuf::from("xdg-open"), vec![ok_url.to_string()])]
    );

    // WSL with both `wslview` and `rundll32.exe`: tries `wslview` -> `rundll32.exe` -> `xdg-open`
    let wsl_both = plan_browser_open_commands(
        ok_url,
        true,
        Some(PathBuf::from("/usr/bin/wslview")),
        Some(PathBuf::from("/mnt/c/Windows/System32/rundll32.exe")),
    );
    assert_eq!(
        wsl_both,
        vec![
            (PathBuf::from("/usr/bin/wslview"), vec![ok_url.to_string()]),
            (
                PathBuf::from("/mnt/c/Windows/System32/rundll32.exe"),
                vec![
                    "url.dll,FileProtocolHandler".to_string(),
                    ok_url.to_string()
                ],
            ),
            (PathBuf::from("xdg-open"), vec![ok_url.to_string()]),
        ]
    );
}
