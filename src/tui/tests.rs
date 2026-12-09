use super::*;
use crate::domain::account::{AccountRecord, RuntimeState, SessionIdentity};
use crate::domain::quota::{QuotaBucket, QuotaGroup, QuotaObservation, QuotaSourceEnv};
use crate::domain::token::TokenRecord;

fn mk_bucket(id: &str, window: &str, frac: f64, reset_time: &str) -> QuotaBucket {
    QuotaBucket {
        bucket_id: id.into(),
        display_name: Some(id.into()),
        description: None,
        window: window.into(),
        remaining_fraction: frac,
        remaining_fraction_known: Some(true),
        reset_time: reset_time.into(),
    }
}

fn mk_account(idx: usize) -> AccountRecord {
    let now = 1_800_000_000i64;
    let mut acc = AccountRecord::new(
        format!("00000000-0000-4000-8000-{idx:012}"),
        format!("user{idx}@example.com"),
        TokenRecord {
            access_token: format!("ya29.tok-{idx}"),
            refresh_token: format!("1//rt-{idx}"),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        },
        now - 7200,
    );
    acc.last_used = now - (idx as i64) * 300;
    acc
}

struct TestRender<'a> {
    accounts: &'a [AccountRecord],
    session_id: &'a SessionIdentity,
    backend_tag: &'a str,
    marked: &'a HashSet<String>,
    detail_view: bool,
    cursor_idx: usize,
    notice: Option<&'a str>,
    now_unix: i64,
}

impl<'a> TestRender<'a> {
    fn new(
        accounts: &'a [AccountRecord],
        session_id: &'a SessionIdentity,
        backend_tag: &'a str,
        marked: &'a HashSet<String>,
        now_unix: i64,
    ) -> Self {
        Self {
            accounts,
            session_id,
            backend_tag,
            marked,
            detail_view: false,
            cursor_idx: 0,
            notice: None,
            now_unix,
        }
    }

    fn render(
        &self,
        scroll: &mut usize,
        detail_scroll: &mut usize,
        cols: u16,
        rows: u16,
    ) -> String {
        build_dashboard_frame_full(
            &mut TuiFrameView {
                accounts: self.accounts,
                session_id: self.session_id,
                rotated_active_id: None,
                runtime_st: &RuntimeState::Idle,
                backend_tag: self.backend_tag,
                marked_ids: self.marked,
                detail_view: self.detail_view,
                detail_scroll,
                cursor_idx: self.cursor_idx,
                scroll_offset: scroll,
                transient_notice: self.notice,
                now_unix: self.now_unix,
            },
            cols,
            rows,
        )
    }
}

fn assert_bounds(frame: &str, cols: u16, rows: u16) -> Vec<&str> {
    let lines: Vec<&str> = if frame.is_empty() {
        Vec::new()
    } else {
        frame.split("\r\n").collect()
    };
    assert!(
        lines.len() <= rows as usize,
        "height {} > {rows}",
        lines.len()
    );
    for line in &lines {
        assert!(
            display_width(line) <= cols as usize,
            "width {} > {cols}: {line:?}",
            display_width(line)
        );
    }
    lines
}

#[test]
fn below_80x24_shows_single_line_prompt_and_disables_export_confirm() {
    let accounts = vec![mk_account(1)];
    let sess = SessionIdentity::Matched {
        account_id: accounts[0].id.clone(),
        email: accounts[0].email.clone(),
        expiry: "2099-01-01T00:00:00Z".into(),
    };
    let empty = HashSet::new();
    let now = 1_800_000_000i64;
    let base = TestRender::new(&accounts, &sess, "file", &empty, now);
    for (cols, rows) in [(0u16, 0u16), (0, 24), (80, 0)] {
        let (mut s, mut d) = (0, 0);
        assert!(base.render(&mut s, &mut d, cols, rows).is_empty());
    }
    for (cols, rows) in [(79u16, 24u16), (80, 23), (50, 12), (20, 4), (1, 1)] {
        assert!(!export_confirm_warning_fits(cols as usize, rows as usize));
        for detail in [false, true] {
            let (mut s, mut d) = (0, 0);
            let cfg = TestRender {
                detail_view: detail,
                notice: Some("PLAINTEXT [y/N]"),
                ..TestRender::new(&accounts, &sess, "file", &empty, now)
            };
            let frame = cfg.render(&mut s, &mut d, cols, rows);
            let lines = assert_bounds(&frame, cols, rows);
            assert_eq!(lines.len(), 1);
            if cols >= 46 {
                assert_eq!(lines[0], TUI_TOO_SMALL_LINE);
            }
            assert!(!frame.contains("PLAINTEXT"));
        }
    }
    assert!(export_confirm_warning_fits(80, 24));
}

#[test]
fn supported_viewport_bounds_scrolling_height_and_unicode_truncation() {
    let mut accounts: Vec<AccountRecord> = (1..=18).map(mk_account).collect();
    accounts[0].email =
        "very.long.unicode.email.⌚🎉👩‍💻.example.address@subdomain.example.com".into();
    accounts[0].custom_label = Some("主号 🚀".into());
    let sess = SessionIdentity::Matched {
        account_id: accounts[0].id.clone(),
        email: accounts[0].email.clone(),
        expiry: "2099-01-01T00:00:00Z".into(),
    };
    let empty = HashSet::new();
    let now = 1_800_000_000i64;

    for (cols, rows) in [(80u16, 24u16), (120, 24), (152, 28)] {
        let (mut s, mut d) = (0, 0);
        let mut heights = HashSet::new();
        for cur in [0, 3, 9, 17] {
            let cfg = TestRender {
                cursor_idx: cur,
                ..TestRender::new(&accounts, &sess, "dual", &empty, now)
            };
            let frame = cfg.render(&mut s, &mut d, cols, rows);
            let lines = assert_bounds(&frame, cols, rows);
            heights.insert(lines.len());
            assert!(frame.contains("Session [dual]"));
            if cols >= 152 {
                assert!(frame.contains("00000000-0000-4000-8000"));
            } else {
                assert!(!frame.contains("00000000-0000-4000-8000"));
            }
        }
        assert_eq!(
            heights.len(),
            1,
            "frame height must stay constant at {cols}x{rows}"
        );
    }

    let wide = truncate_to_cols("⌚🎉👩‍💻abcdef", 6);
    assert!(display_width(&wide) <= 6);
    assert_eq!(truncate_to_cols("abcdef", 1), "…");
    assert_eq!(truncate_to_cols("abcdef", 0), "");

    // Empty list renders cleanly at 80x24
    let (mut s, mut d) = (0, 0);
    let empty_sess = SessionIdentity::Uninitialized;
    let empty_frame =
        TestRender::new(&[], &empty_sess, "app", &empty, now).render(&mut s, &mut d, 80, 24);
    assert_bounds(&empty_frame, 80, 24);
    assert!(empty_frame.contains("Session [app]"));
}

#[test]
fn detail_card_quota_header_last_used_and_verify_blocked_notice_fit_80_cols() {
    let now = 1_800_000_000i64;
    let mut a1 = mk_account(1);
    a1.last_switched_in_at = Some(now - 3900);
    a1.quota = Some(QuotaObservation {
        last_updated: now - 600,
        source_env: QuotaSourceEnv::OfficialCli,
        summary_source_env: None,
        is_forbidden: false,
        models: Vec::new(),
        quota_groups: Some(vec![
            QuotaGroup {
                display_name: "Gemini 3.1".into(),
                description: Some("Gemini 3.1 Pro, Gemini 3 Flash".into()),
                buckets: vec![
                    mk_bucket("gemini-5h", "5h", 0.75, "2027-01-15T12:00:00Z"),
                    mk_bucket("gemini-weekly", "Weekly", 0.50, "2027-01-20T08:00:00Z"),
                ],
            },
            QuotaGroup {
                display_name: "Claude / GPT".into(),
                description: None,
                buckets: vec![mk_bucket(
                    "3p-weekly",
                    "Weekly",
                    1.0,
                    "2027-01-20T08:00:00Z",
                )],
            },
        ]),
    });
    let mut a2 = mk_account(2);
    a2.last_switched_in_at = Some(now - 7200);
    a2.last_switched_out_at = Some(now - 1800);
    a2.validation_blocked = true;

    assert_eq!(format_last_used_cell(&a1, true, now), "active (1h5m)");
    assert!(format_last_used_cell(&a2, false, now).contains("(1h30m)"));

    let accounts = vec![a1.clone(), a2.clone()];
    let sess = SessionIdentity::Matched {
        account_id: a1.id.clone(),
        email: a1.email.clone(),
        expiry: "2099-01-01T00:00:00Z".into(),
    };
    let mut marked = HashSet::new();
    marked.insert(a2.id.clone());

    let (mut s, mut d) = (0, 0);
    let mut cfg = TestRender::new(&accounts, &sess, "file", &marked, now);
    let list_frame = cfg.render(&mut s, &mut d, 80, 24);
    assert_bounds(&list_frame, 80, 24);
    assert!(list_frame.contains("Marked (1):"));

    cfg.detail_view = true;
    let detail_frame = cfg.render(&mut s, &mut d, 80, 24);
    let dlines = assert_bounds(&detail_frame, 80, 24);
    assert!(dlines
        .iter()
        .any(|l| l.starts_with('┌') && l.ends_with('┐')));
    assert!(detail_frame.contains("Gemini"));
    assert!(detail_frame.contains("Claude/GPT"));

    // Transient status TTL expiry & r-refresh dormant guard
    let mut ts = TransientStatus::default();
    let t0 = Instant::now();
    ts.set_info("ok".into(), t0);
    assert!(!ts.expire_if_due(t0 + Duration::from_secs(1)));
    assert!(ts.expire_if_due(t0 + TRANSIENT_INFO_TTL));
    assert!(resolve_r_refresh_target(&accounts, &sess, None, 0).is_ok());
    assert_eq!(
        resolve_r_refresh_target(&accounts, &sess, None, 1).unwrap_err(),
        TUI_DORMANT_REFRESH_HINT
    );

    // Verify-blocked switch status notice fits 80 columns
    let out = crate::switching::executor::SwitchOutcome {
        dry_run: false,
        previous_selected_id: Some(a1.id),
        target_account_id: "acc-2".into(),
        target_email: "bob@example.com".into(),
        token_refreshed: false,
        refresh_token_rotated: false,
        runtime_warning: None,
        validation_blocked: true,
        validation_warning: None,
    };
    let notice = format_tui_switch_status_notice(&out);
    let status_80 = truncate_to_cols(&format!("Status: {notice}"), 80);
    assert!(status_80.contains("verify-blocked") && status_80.contains("press r"));
    assert!(display_width(&status_80) <= 80);

    // Secret-looking export path is redacted in prompt
    let inp = PendingTuiInput::ExportPath {
        account_ids: vec!["acc-1".into()],
        scope_label: "1 account".into(),
        buffer: "1//0gSUPER_SECRET_REFRESH_TOKEN_VALUE_1234567890".into(),
    };
    let prompt = inp.prompt_message(Path::new("/tmp"));
    assert!(prompt.contains("[REDACTED]") && !prompt.contains("SUPER_SECRET"));
}

#[test]
fn tui_delete_active_account_preserves_journal_on_partial_commit() {
    use crate::paths::HeadlessPaths;
    use crate::session::backend::{
        BackendPreWriteSnapshot, BackendReplicaInspection, FileSessionBackend,
    };
    use crate::session::payload::serialize_session_payload_for_account;

    struct DualClearFailBackend;
    impl CredentialBackend for DualClearFailBackend {
        fn name(&self) -> &'static str {
            "dual"
        }
        fn uses_keyring(&self) -> bool {
            true
        }
        fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
            FileSessionBackend.inspect_slot(paths)
        }
        fn inspect_replicas(&self, paths: &HeadlessPaths) -> BackendReplicaInspection {
            let f = self.inspect_slot(paths);
            BackendReplicaInspection {
                backend_name: "dual",
                uses_keyring: true,
                uses_file: true,
                keyring: Some(f.clone()),
                keyring_all_collections_uniform: true,
                file: f,
            }
        }
        fn snapshot_replicas_before_write(
            &self,
            paths: &HeadlessPaths,
        ) -> CliResult<BackendPreWriteSnapshot> {
            let fb = FileSessionBackend::read_initialized_slot_bytes(paths)?;
            Ok(BackendPreWriteSnapshot {
                backend_name: "dual",
                uses_keyring: true,
                uses_file: true,
                keyring_bytes: fb.clone(),
                keyring_uniform: true,
                file_bytes: fb,
            })
        }
        fn write_slot(&self, paths: &HeadlessPaths, payload: &str) -> CliResult<()> {
            FileSessionBackend.write_slot(paths, payload)
        }
        fn remove_slot(&self, _paths: &HeadlessPaths) -> CliResult<()> {
            Err(CliError::partial_commit(
                "recovery_incomplete",
                "simulated NoReply",
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let paths = HeadlessPaths::with_explicit(
        tmp.path().join("home"),
        tmp.path().join("data"),
        tmp.path().join("cache"),
    );
    std::fs::create_dir_all(&paths.active_slot_dir).unwrap();
    let repo = StoreRepository::new(paths.clone());
    let a1 = mk_account(1);
    repo.with_write_lock(|tx| tx.upsert_account(a1.clone(), true, 100))
        .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload_for_account(&a1).unwrap())
        .unwrap();

    let mut cursor = 0usize;
    let mut status = TransientStatus::default();
    let ok = delete_account_in_tui(
        &repo,
        &DualClearFailBackend,
        &a1.id,
        true,
        &mut cursor,
        &mut status,
    );
    assert!(!ok);
    assert!(status.active_text().unwrap_or("").contains("Delete error:"));
    assert!(paths.switch_journal_file().exists());
    assert!(repo.read_account_unchecked(&a1.id).is_ok());
}
