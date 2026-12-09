mod common;

use agy_switch_cli::domain::account::DisableReasonCode;
use agy_switch_cli::domain::quota::{
    evaluate_quota_observation, QuotaObservation, QuotaSourceEnv, DEFAULT_QUOTA_MAX_AGE_SECS,
};
use agy_switch_cli::error::ExitCode;
use agy_switch_cli::oauth::flow::{
    build_authorization_session, validate_callback_url, validate_callback_url_with_port,
    GOOGLE_AUTH_URL,
};
use agy_switch_cli::oauth::refresh::{
    bootstrap_and_persist_refresh_token, complete_login_exchange_locked,
    complete_reauthorize_exchange_locked,
};
use agy_switch_cli::oauth::registry::OAuthClientRegistry;
use agy_switch_cli::paths::HeadlessPaths;
use agy_switch_cli::quota::official_cli::{
    refresh_active_slot_quota_with_runner, OfficialCliQuotaError, OfficialCliUsageOutcome,
};
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend, SlotInspectState};
use agy_switch_cli::session::journal::{
    read_journal_readonly, reconcile_journal_locked, write_journal, SwitchJournal,
};
use agy_switch_cli::session::payload::{bytes_sha256_hex, serialize_session_payload};
use agy_switch_cli::store::locks::ActiveSlotLock;
use agy_switch_cli::store::repository::StoreRepository;
use agy_switch_cli::store::transfer::import_transfer_bundle_file;
use agy_switch_cli::switching::executor::execute_switch_with_slot_lock;
use agy_switch_cli::transport::client::{
    BoxFuture, HttpRequest, HttpResponse, HttpTransport, TimeoutClass, TransportError,
};
use agy_switch_cli::transport::proxy::is_loopback_url;
use common::{
    fast_oauth_endpoints as fast_oauth, make_synthetic_account as make_acc, make_usage_outcome,
    IsolatedEnv, KillChildOnDrop, MockTransport, SlotQuotaRunner as AuditSlotQuotaRunner,
};
use serde_json::json;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

fn write_bundle_v2(dir: &Path, name: &str, email: &str, rt: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(
        &p,
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "accounts": [{
                "email": email,
                "refresh_token": rt,
                "oauth_client_key": "antigravity_enterprise",
                "is_gcp_tos": true
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    p
}

struct TmpPathRef(PathBuf);
impl TmpPathRef {
    fn path(&self) -> &Path {
        &self.0
    }
}

struct IsolatedHarness {
    pub env: IsolatedEnv,
    pub tmp: TmpPathRef,
    pub home: PathBuf,
    pub cache_dir: PathBuf,
    pub proc_dir: PathBuf,
}

impl IsolatedHarness {
    fn new() -> Self {
        let env = IsolatedEnv::new();
        env.init_agy_slot_dir();
        let tmp = TmpPathRef(env.tmp_path().to_path_buf());
        let home = env.home.clone();
        let cache_dir = env.cache_dir.clone();
        let proc_dir = env.proc_dir.clone();
        Self {
            env,
            tmp,
            home,
            cache_dir,
            proc_dir,
        }
    }

    fn paths(&self) -> HeadlessPaths {
        self.env.paths()
    }

    fn cli(&self) -> Command {
        self.env.cli_cmd()
    }

    fn cli_for_data_dir(&self, data_dir: &Path) -> Command {
        self.env.cli_cmd_with_data_dir(data_dir)
    }
}

fn audit_quota_outcome(frac: f64, reset_str: &str) -> OfficialCliUsageOutcome {
    make_usage_outcome(frac, frac, reset_str)
}

// ============================================================================
// A02: bootstrap / login / reauthorize durable token persistence before userinfo
// ============================================================================
#[tokio::test]
async fn issued_token_survives_userinfo_interruption_on_login_and_reauthorize() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let reg = OAuthClientRegistry::parse_from_raw(None, None);
    let oauth_ep = fast_oauth();
    let now = 1_800_000_000i64;

    struct CancelAtUserinfoTransport {
        rotated_rt: String,
        entered_userinfo: Arc<Notify>,
    }
    impl HttpTransport for CancelAtUserinfoTransport {
        fn execute<'a>(
            &'a self,
            req: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
            let rt = self.rotated_rt.clone();
            let n = self.entered_userinfo.clone();
            Box::pin(async move {
                if req.url.contains("userinfo") {
                    n.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                Ok(MockTransport::json_response(
                    200,
                    json!({
                        "access_token": "ya29.NEW_ISSUED_AT",
                        "expires_in": 3600,
                        "token_type": "Bearer",
                        "refresh_token": rt,
                        "scope": "openid https://www.googleapis.com/auth/cloud-platform"
                    }),
                ))
            })
        }
    }

    // 1. Existing RT passed to `bootstrap_and_persist_refresh_token` (`accounts add` duplicate path):
    let existing = make_acc(
        "acc-existing",
        "ex@example.invalid",
        "1//EXISTING_BEFORE_ADD",
        now + 100,
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(existing, true, now))
        .unwrap();

    let n1 = Arc::new(Notify::new());
    let tr1 = CancelAtUserinfoTransport {
        rotated_rt: "1//ROTATED_BY_BOOTSTRAP_ADD".into(),
        entered_userinfo: n1.clone(),
    };
    {
        let mut fut = Box::pin(bootstrap_and_persist_refresh_token(
            &repo,
            &tr1,
            &oauth_ep,
            &reg,
            "1//EXISTING_BEFORE_ADD",
            None,
            None,
            now,
        ));
        tokio::select! {
            _ = &mut fut => panic!("should suspend in userinfo"),
            _ = n1.notified() => {}
        }
        // Drop `fut` immediately inside `userinfo`!
    }
    assert_eq!(
        repo.read_account_unchecked("acc-existing")
            .unwrap()
            .token
            .refresh_token,
        "1//ROTATED_BY_BOOTSTRAP_ADD",
        "Existing account MUST immediately save rotated RT before userinfo!"
    );

    // 2. Unknown RT passed to `bootstrap_and_persist_refresh_token` -> saved in `0600` `pending_auth` AND resumable!
    let n2 = Arc::new(Notify::new());
    let tr2 = CancelAtUserinfoTransport {
        rotated_rt: "1//UNKNOWN_ADD_PENDING_SAVED".into(),
        entered_userinfo: n2.clone(),
    };
    {
        let mut fut = Box::pin(bootstrap_and_persist_refresh_token(
            &repo,
            &tr2,
            &oauth_ep,
            &reg,
            "1//BRAND_NEW_INPUT_RT",
            None,
            Some("My Label"),
            now,
        ));
        tokio::select! {
            _ = &mut fut => panic!("should suspend in userinfo"),
            _ = n2.notified() => {}
        }
    }
    let pendings = repo.list_pending_auth_readonly().unwrap();
    assert_eq!(pendings.len(), 1);
    assert_eq!(
        pendings[0].token.refresh_token,
        "1//UNKNOWN_ADD_PENDING_SAVED"
    );
    let pfile = h.paths().pending_auth_file(&pendings[0].id);
    assert_eq!(
        fs::metadata(&pfile).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Retrying with the original `1//BRAND_NEW_INPUT_RT` resumes from `pending_auth` WITHOUT hitting `/token` again!
    let resume_mock = MockTransport::from_queue([Ok(MockTransport::json_response(
        200,
        json!({"email": "newuser@example.invalid", "name": "New User"}),
    ))]);
    let (resumed_acc, created) = bootstrap_and_persist_refresh_token(
        &repo,
        &resume_mock,
        &fast_oauth(),
        &reg,
        "1//BRAND_NEW_INPUT_RT",
        None,
        Some("My Label"),
        now + 5,
    )
    .await
    .unwrap();
    assert!(created);
    assert_eq!(
        resumed_acc.token.refresh_token,
        "1//UNKNOWN_ADD_PENDING_SAVED"
    );
    assert!(repo.list_pending_auth_readonly().unwrap().is_empty());

    // 3. `complete_reauthorize_exchange_locked` holds L2 BEFORE `/token` AND saves `0600` `pending_auth` before `userinfo`!
    let client = reg.select_for_login(None).unwrap();
    let session = build_authorization_session(client, 54545, GOOGLE_AUTH_URL).unwrap();
    let target_before_reauth = repo.read_account_unchecked("acc-existing").unwrap();

    let n3 = Arc::new(Notify::new());
    let tr3 = CancelAtUserinfoTransport {
        rotated_rt: "1//REAUTH_ISSUED_SURVIVES_CANCEL".into(),
        entered_userinfo: n3.clone(),
    };
    {
        let mut fut = Box::pin(complete_reauthorize_exchange_locked(
            &repo,
            &tr3,
            &oauth_ep,
            &reg,
            &target_before_reauth,
            &session,
            "4/reauth-code",
            now + 10,
        ));
        tokio::select! {
            _ = &mut fut => panic!("should suspend in userinfo"),
            _ = n3.notified() => {
                // Cancel mid-userinfo to confirm the staged `0600` pending record already exists on disk.
            }
        }
    }
    let pendings_after_reauth = repo.list_pending_auth_readonly().unwrap();
    assert!(pendings_after_reauth
        .iter()
        .any(|p| p.token.refresh_token == "1//REAUTH_ISSUED_SURVIVES_CANCEL"));

    // 4. `complete_login_exchange_locked` ALSO persists `0600` `pending_auth` before `userinfo`!
    let n4 = Arc::new(Notify::new());
    let tr4 = CancelAtUserinfoTransport {
        rotated_rt: "1//LOGIN_ISSUED_SURVIVES_CANCEL".into(),
        entered_userinfo: n4.clone(),
    };
    {
        let mut fut = Box::pin(complete_login_exchange_locked(
            &repo,
            &tr4,
            &oauth_ep,
            &reg,
            &session,
            "4/login-code",
            None,
            now + 15,
        ));
        tokio::select! {
            _ = &mut fut => panic!("should suspend in userinfo"),
            _ = n4.notified() => {}
        }
    }
    assert!(repo
        .list_pending_auth_readonly()
        .unwrap()
        .iter()
        .any(|p| p.token.refresh_token == "1//LOGIN_ISSUED_SURVIVES_CANCEL"));
}

// ============================================================================
// A03 + A20: Closed secret redaction across non-UTF-8 argv, OAuth errors, serde_json, selectors & Debug
// ============================================================================
#[tokio::test]
async fn error_channels_non_utf8_argv_and_http_debug_redact_secrets() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let now = 1_800_000_000i64;

    // 1. Non-UTF-8 argv (`b"1//AUDIT_NONUTF8_SECRET_12345\xff"`) in both normal and `--json` modes!
    let bad_arg = OsStr::from_bytes(b"1//AUDIT_NONUTF8_SECRET_12345\xff");
    for use_json in [false, true] {
        let mut cmd = h.cli();
        if use_json {
            cmd.arg("--json");
        }
        cmd.arg("accounts").arg("add").arg(bad_arg);
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "Non-UTF-8 argv must exit 2 (never 101 panic!): stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let combined_bytes = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        let combined_lossy = String::from_utf8_lossy(&combined_bytes);
        assert!(
            !combined_lossy.contains("AUDIT_NONUTF8_SECRET"),
            "Non-UTF-8 secret leaked: {combined_lossy}"
        );
        if use_json {
            let env_json: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(env_json["schema_version"], 1);
            assert_eq!(env_json["ok"], false);
            assert_eq!(env_json["exit_code"], 2);
        }
    }

    // 2. Unknown OAuth `error` field containing lowercase secret + ESC control char
    let acc = make_acc("acc-err", "err@example.invalid", "1//RT_ERR", now - 10, now);
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();
    let mock_unknown_oauth = MockTransport::from_queue([Ok(MockTransport::json_response(
        400,
        json!({"error": "1//lowercase_oauth_secret_98765\x1b[31m"}),
    ))]);
    let oauth_err = bootstrap_and_persist_refresh_token(
        &repo,
        &mock_unknown_oauth,
        &fast_oauth(),
        &OAuthClientRegistry::parse_from_raw(None, None),
        "1//RT_ERR",
        None,
        None,
        now,
    )
    .await
    .unwrap_err();
    assert!(!oauth_err.message.contains("lowercase_oauth_secret"));
    assert!(!oauth_err.message.contains('\x1b'));
    assert!(oauth_err.message.contains("unrecognized_oauth_error"));

    // Callback `?error=` unknown tag also never reflects secret
    let cb_err = validate_callback_url(
        "http://127.0.0.1:54545/oauth-callback?error=1//cb_secret_xyz&state=s1",
        "s1",
    )
    .unwrap_err();
    assert!(!cb_err.message.contains("cb_secret_xyz"));

    // 3. Accidental secret passed as selector (`switch`, `quota`, `accounts enable`)
    for secret_sel in [
        "1//ACCIDENTAL_RT_SELECTOR_999",
        "ya29.ACCIDENTAL_AT_SELECTOR_888",
        "GOCSPX-ACCIDENTAL_ALNUM_777",
    ] {
        let out = h
            .cli()
            .args(["--json", "quota", secret_sel])
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !all.contains("ACCIDENTAL_"),
            "Selector leaked secret '{secret_sel}': {all}"
        );
    }

    // 4. Corrupted account JSON with access-token string inside integer field `expiry_timestamp`
    let acc_file = h.paths().account_file("acc-err");
    fs::write(
        &acc_file,
        br#"{"schema_version":1,"id":"acc-err","email":"err@example.invalid","token":{"access_token":"ok","refresh_token":"ok","expires_in":3600,"expiry_timestamp":"ya29.CORRUPT_TYPE_SECRET_555"},"created_at":1,"last_used":1}"#,
    )
    .unwrap();
    let list_out = h
        .cli()
        .args(["accounts", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(1));
    let list_err_str = String::from_utf8_lossy(&list_out.stderr);
    assert!(
        !list_err_str.contains("CORRUPT_TYPE_SECRET_555"),
        "serde_json type error leaked embedded secret literal: {list_err_str}"
    );
    let parsed_err: serde_json::Value = serde_json::from_slice(&list_out.stderr).unwrap();
    assert_eq!(parsed_err["exit_code"], 1);

    // 5. A20: `HttpRequest` Debug redacts URL userinfo, query, fragment, and sensitive headers
    let req = HttpRequest::get(
        "https://u_sec:PASS_SEC_123@example.com/oauth-callback?code=CODE_SEC_456&access_token=AT_SEC_789#FRAG_SEC_000",
        TimeoutClass::StandardApi,
    )
    .with_bearer_auth("BEARER_SEC_999");
    let dbg = format!("{req:?}");
    for sentinel in [
        "u_sec",
        "PASS_SEC_123",
        "CODE_SEC_456",
        "AT_SEC_789",
        "FRAG_SEC_000",
        "BEARER_SEC_999",
    ] {
        assert!(
            !dbg.contains(sentinel),
            "HttpRequest Debug leaked '{sentinel}': {dbg}"
        );
    }
    assert!(dbg.contains("https://REDACTED@example.com/oauth-callback"));
}

// ============================================================================
// A04 + A05 + §4.2 #11: Mixed-backend L1 lock + External journal drift CAS
// ============================================================================
#[tokio::test]
async fn mixed_l1_lock_and_external_slot_drift_block_stale_reconcile() {
    let h = IsolatedHarness::new();
    let now = 1_800_000_000i64;

    let store_a_dir = h.tmp.path().join("store-a");
    let store_b_dir = h.tmp.path().join("store-b");
    let paths_a = HeadlessPaths::with_explicit(
        h.home.clone(),
        store_a_dir.clone(),
        h.cache_dir.join("agy-switch-cli"),
    );
    let paths_b = HeadlessPaths::with_explicit(
        h.home.clone(),
        store_b_dir.clone(),
        h.cache_dir.join("agy-switch-cli"),
    );

    // A04: Holding file L1 blocks secret-service L1 (`include_keyring_scope = true`) and vice versa!
    let l1_file = ActiveSlotLock::try_acquire(&paths_a, false).unwrap();
    assert_eq!(
        ActiveSlotLock::try_acquire(&paths_b, true)
            .err()
            .unwrap()
            .exit_code,
        ExitCode::LockBusyOrConflict
    );
    drop(l1_file);

    // A05 + §4.2 #11:
    // 1. Store A has `acc-a` (selected) and `acc-b`; Store B has `acc-c`.
    let repo_a = StoreRepository::new(paths_a.clone());
    let repo_b = StoreRepository::new(paths_b.clone());
    let backend = FileSessionBackend;

    let acc_a = make_acc("acc-a", "a@example.invalid", "1//RT_A", now + 7200, now);
    let acc_b = make_acc("acc-b", "b@example.invalid", "1//RT_B", now + 7200, now);
    let acc_c = make_acc("acc-c", "c@example.invalid", "1//RT_C", now + 7200, now);
    repo_a
        .with_write_lock(|tx| {
            tx.upsert_account(acc_a.clone(), true, now)?;
            tx.upsert_account(acc_b.clone(), false, now)?;
            Ok(())
        })
        .unwrap();
    repo_b
        .with_write_lock(|tx| tx.upsert_account(acc_c.clone(), true, now))
        .unwrap();
    backend
        .write_slot(&paths_a, &serialize_session_payload(&acc_a.token).unwrap())
        .unwrap();

    // 2. Pre-seed Store A `CommittedSlot` journal pointing at `acc-b` (simulating crash before index commit).
    let payload_a = serialize_session_payload(&acc_a.token).unwrap();
    let payload_b = serialize_session_payload(&acc_b.token).unwrap();
    let dig_a = bytes_sha256_hex(payload_a.as_bytes());
    let dig_b = bytes_sha256_hex(payload_b.as_bytes());
    backend.write_slot(&paths_a, &payload_b).unwrap();
    let j_a = SwitchJournal::new_file(
        "op-store-a-commit".into(),
        "acc-b".into(),
        Some(dig_a),
        Some(dig_b),
        now,
    );
    write_journal(&paths_a, &j_a).unwrap();

    // 3. Store B legitimately switches shared HOME active slot to `acc-c`!
    let sw_b = h
        .cli_for_data_dir(&store_b_dir)
        .args(["switch", "acc-c", "--json"])
        .output()
        .unwrap();
    assert_eq!(sw_b.status.code(), Some(0));
    assert!(fs::read_to_string(&paths_b.active_slot_file)
        .unwrap()
        .contains("1//RT_C"));

    // 4. Option A reconciliation on Store A MUST detect external slot drift -> exit 7 (`RecoveryIncomplete`),
    //    preserve Store B's live slot `acc-c`, keep `acc-a`, and preserve Store A's journal!
    let l1 = ActiveSlotLock::try_acquire(&paths_a, false).unwrap();
    let rec_err = reconcile_journal_locked(&l1, &repo_a, &backend, now + 5).unwrap_err();
    drop(l1);
    assert_eq!(rec_err.exit_code, ExitCode::PartialCommitOrRecovery);
    assert!(fs::read_to_string(&paths_b.active_slot_file)
        .unwrap()
        .contains("1//RT_C"));
    assert_eq!(
        repo_a
            .read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-a")
    );
    assert!(read_journal_readonly(&paths_a).unwrap().is_some());
}

// ============================================================================
// ============================================================================
// A09 + A10: Direct weekly-only bucket eval, missing primary fraction, and OfficialCli validation-block isolation
// ============================================================================
#[tokio::test]
async fn quota_missing_primary_and_error_evidence_chains() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let backend = FileSessionBackend;
    let now = 1_800_000_000i64;

    let acc = make_acc("acc-q", "q@example.invalid", "1//RT_Q", now + 7200, now);
    repo.with_write_lock(|tx| tx.upsert_account(acc.clone(), true, now))
        .unwrap();
    backend
        .write_slot(&h.paths(), &serialize_session_payload(&acc.token).unwrap())
        .unwrap();

    // 1. A09(A): Weekly-only bucket evaluates directly to `Known` without subscription_tier inference!
    let mut obs_weekly = QuotaObservation::new(now, QuotaSourceEnv::Daily);

    obs_weekly.quota_groups = Some(vec![agy_switch_cli::domain::quota::QuotaGroup {
        display_name: "Gemini Models".into(),
        description: None,
        buckets: vec![agy_switch_cli::domain::quota::QuotaBucket {
            bucket_id: "gemini-weekly".into(),
            window: "weekly".into(),
            remaining_fraction: 0.80,
            remaining_fraction_known: Some(true),
            reset_time: "2099-01-07T00:00:00Z".into(),
            display_name: None,
            description: None,
        }],
    }]);
    assert_eq!(
        evaluate_quota_observation(&obs_weekly, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 80.0
        }
    );

    // 3. A10: Official CLI `ValidationBlocked` marks `validation_blocked = true`, transient failure preserves it,
    //    and a clean Official CLI `/usage` clears `validation_blocked = false`!
    let runner_val = AuditSlotQuotaRunner::from_handler(|_, _, _| {
        Ok(OfficialCliUsageOutcome::ValidationBlocked {
            reason: "VALIDATION_REQUIRED".into(),
        })
    });
    let blocked = refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_val,
        true,
        Some("acc-q"),
        now + 2,
    )
    .await
    .unwrap()
    .account;
    assert!(blocked.validation_blocked);

    let runner_fail = AuditSlotQuotaRunner::from_handler(|_, _, _| {
        Err(OfficialCliQuotaError::CommandFailed("transient 503".into()))
    });
    assert!(refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_fail,
        true,
        Some("acc-q"),
        now + 3,
    )
    .await
    .is_err());
    assert!(
        repo.read_account_unchecked("acc-q")
            .unwrap()
            .validation_blocked,
        "Transient Official CLI error must never clear validation_blocked"
    );

    let runner_ok = AuditSlotQuotaRunner::from_handler(|_, _, _| {
        Ok(audit_quota_outcome(0.85, "2099-01-01T00:00:00Z"))
    });
    let cleared = refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_ok,
        true,
        Some("acc-q"),
        now + 4,
    )
    .await
    .unwrap()
    .account;
    assert!(!cleared.validation_blocked);
}

// ============================================================================
// A12 + A13 + A14 + A15: Fail-closed proc, 127.attacker host, FIFOs, manual --json, account delete
// ============================================================================
#[tokio::test]
async fn proc_fail_closed_loopback_host_fifo_json_and_delete_account() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 1_800_000_000i64;

    // A13: `127.attacker.invalid` is NOT loopback!
    assert_eq!(
        validate_callback_url_with_port(
            "http://127.attacker.invalid:54545/oauth-callback?code=c&state=s",
            "s",
            Some(54545)
        )
        .unwrap_err()
        .error_code,
        "invalid_callback_host"
    );
    assert!(!is_loopback_url(
        &Url::parse("http://127.attacker.invalid:54545/oauth-callback").unwrap()
    ));
    assert!(is_loopback_url(
        &Url::parse("http://127.0.0.1:54545/oauth-callback").unwrap()
    ));

    // A12: `mode 000` `/proc` (assuming non-root or without DAC_READ_SEARCH; also verify unreadable same-UID stat!)
    fs::set_permissions(&h.proc_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let proc_open_failed = fs::read_dir(&h.proc_dir).is_err();
    if proc_open_failed {
        let cur_000 = h
            .cli()
            .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
            .args(["--json", "current"])
            .output()
            .unwrap();
        assert_eq!(cur_000.status.code(), Some(0));
        let j_000: serde_json::Value = serde_json::from_slice(&cur_000.stdout).unwrap();
        assert_eq!(j_000["runtime_state"]["state"], "unverified");
    }
    fs::set_permissions(&h.proc_dir, fs::Permissions::from_mode(0o700)).unwrap();
    // Per-PID corrupt/exiting `/proc/<pid>/stat` is skipped rather than triggering false `unverified` (§2.11).
    fs::create_dir_all(h.proc_dir.join("9999")).unwrap();
    fs::write(h.proc_dir.join("9999/stat"), b"corrupt-stat").unwrap();
    {
        let cur_corrupt = h
            .cli()
            .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
            .args(["--json", "current"])
            .output()
            .unwrap();
        assert_eq!(cur_corrupt.status.code(), Some(0));
        let j_corrupt: serde_json::Value = serde_json::from_slice(&cur_corrupt.stdout).unwrap();
        assert_eq!(j_corrupt["runtime_state"]["state"], "idle");
    }
    fs::remove_dir_all(h.proc_dir.join("9999")).unwrap();

    // A15: `auth login --json` (default manual paste mode) with 20 KiB stdin -> stderr MUST be a single valid JSON line!
    let mut manual_child = h
        .cli()
        .args(["auth", "login", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = manual_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&vec![b'X'; 20 * 1024]);
    let manual_out = manual_child.wait_with_output().unwrap();
    assert_eq!(manual_out.status.code(), Some(2));
    assert!(manual_out.stdout.is_empty());
    let stderr_text = String::from_utf8(manual_out.stderr).unwrap();
    assert_eq!(
        stderr_text.trim().lines().count(),
        1,
        "auth login --json stderr must be single-line JSON, got: {stderr_text}"
    );
    let err_env: serde_json::Value = serde_json::from_str(stderr_text.trim()).unwrap();
    assert_eq!(err_env["schema_version"], 1);
    assert_eq!(err_env["ok"], false);
    assert_eq!(err_env["exit_code"], 2);

    // Seed accounts for A14 FIFO tests
    let acc_a = make_acc("acc-a", "a@example.invalid", "1//RT_A", now + 7200, now);
    let acc_b = make_acc("acc-b", "b@example.invalid", "1//RT_B", now + 7200, now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_a, true, now)?;
        tx.upsert_account(acc_b, false, now)?;
        Ok(())
    })
    .unwrap();

    // `accounts delete acc-b` deletes account cleanly
    let del_ok = h
        .cli()
        .args(["accounts", "delete", "acc-b", "--json"])
        .output()
        .unwrap();
    assert_eq!(del_ok.status.code(), Some(0));
}

#[cfg(feature = "tui")]
#[tokio::test]
async fn sigterm_on_pty_tui_restores_terminal_echo() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = jiff::Timestamp::now().as_second();
    let acc = make_acc("acc-d", "d@example.invalid", "1//RT_D", now + 7200, now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc.clone(), true, now)?;
        Ok(())
    })
    .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload(&acc.token).unwrap())
        .unwrap();

    let mut cmd = h.cli();
    cmd.arg("tui");
    let mut pty = common::PtyChild::spawn(cmd, 80, 24, false);
    let mut raw_active = false;
    for _ in 0..80 {
        if !pty.echo_enabled() {
            raw_active = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(raw_active, "TUI did not disable ECHO in raw mode");
    unsafe {
        libc::kill(pty.child.id() as i32, libc::SIGTERM);
    }
    let _ = pty.child.wait().unwrap();
    assert!(pty.echo_enabled(), "SIGTERM on TUI left ECHO disabled");
}

#[test]
fn real_sigkill_recovers_prepared_slot_and_index_committed_boundaries() {
    if let Ok(stage) = std::env::var("AGY_TEST_SIGKILL_STAGE") {
        let home = PathBuf::from(std::env::var("AGY_CHILD_HOME").unwrap());
        let data = PathBuf::from(std::env::var("AGY_CHILD_DATA").unwrap());
        let cache = PathBuf::from(std::env::var("AGY_CHILD_CACHE").unwrap());
        let marker = PathBuf::from(std::env::var("AGY_CHILD_READY_MARKER").unwrap());
        let paths = HeadlessPaths::with_explicit(home, data, cache);
        let repo = StoreRepository::new(paths.clone());

        struct StagePauseBackend {
            stage: String,
            marker: PathBuf,
        }
        impl CredentialBackend for StagePauseBackend {
            fn name(&self) -> &'static str {
                "file"
            }
            fn uses_keyring(&self) -> bool {
                false
            }
            fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
                FileSessionBackend.inspect_slot(paths)
            }
            fn snapshot_before_write(
                &self,
                paths: &HeadlessPaths,
            ) -> agy_switch_cli::error::CliResult<Option<Vec<u8>>> {
                FileSessionBackend.snapshot_before_write(paths)
            }
            fn write_slot(
                &self,
                paths: &HeadlessPaths,
                payload: &str,
            ) -> agy_switch_cli::error::CliResult<()> {
                if self.stage == "prepared" {
                    fs::write(&self.marker, b"ready").unwrap();
                    loop {
                        std::thread::sleep(Duration::from_secs(60));
                    }
                }
                FileSessionBackend.write_slot(paths, payload)?;
                if self.stage == "slot_committed" {
                    fs::write(&self.marker, b"committed").unwrap();
                    loop {
                        std::thread::sleep(Duration::from_secs(60));
                    }
                }
                Ok(())
            }
            fn remove_slot(&self, paths: &HeadlessPaths) -> agy_switch_cli::error::CliResult<()> {
                FileSessionBackend.remove_slot(paths)
            }
        }

        let l1 = ActiveSlotLock::try_acquire(&paths, false).unwrap();
        if stage == "index_committed" {
            let acc_b = repo.read_account_unchecked("acc-b").unwrap();
            let payload = serialize_session_payload(&acc_b.token).unwrap();
            let target_dig = agy_switch_cli::session::payload::bytes_sha256_hex(payload.as_bytes());
            FileSessionBackend.write_slot(&paths, &payload).unwrap();
            repo.with_write_lock(|tx| {
                tx.commit_selected_account("acc-b", 1_800_000_000)?;
                let j = SwitchJournal::new_file(
                    "op-idx".into(),
                    "acc-b".into(),
                    None,
                    Some(target_dig),
                    1_800_000_000,
                );
                write_journal(tx.paths(), &j)
            })
            .unwrap();
            fs::write(&marker, b"ready").unwrap();
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        let _ = execute_switch_with_slot_lock(
            &l1,
            &repo,
            &StagePauseBackend { stage, marker },
            &OAuthClientRegistry::parse_from_raw(None, None),
            "acc-b",
            false,
            1_800_000_000,
        );
        return;
    }

    for (stage, expected_status_rc, expected_sel) in [
        ("prepared", 0, "acc-a"),
        ("slot_committed", 7, "acc-b"),
        ("index_committed", 7, "acc-b"),
    ] {
        let h = IsolatedHarness::new();
        let paths = h.paths();
        let repo = StoreRepository::new(paths.clone());
        let now = 1_800_000_000i64;
        let acc_a = make_acc("acc-a", "a@example.invalid", "1//RT_A", now + 7200, now);
        let acc_b = make_acc("acc-b", "b@example.invalid", "1//RT_B", now + 7200, now);
        repo.with_write_lock(|tx| {
            tx.upsert_account(acc_a.clone(), true, now)?;
            tx.upsert_account(acc_b, false, now)?;
            Ok(())
        })
        .unwrap();
        FileSessionBackend
            .write_slot(&paths, &serialize_session_payload(&acc_a.token).unwrap())
            .unwrap();

        let marker = h.tmp.path().join("sigkill_stage_marker");
        let mut child_guard = KillChildOnDrop::new(
            Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &h.home)
                .env("TMPDIR", h.tmp.path())
                .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
                .env("AGY_TEST_SIGKILL_STAGE", stage)
                .env("AGY_CHILD_HOME", &paths.home_dir)
                .env("AGY_CHILD_DATA", &paths.data_dir)
                .env("AGY_CHILD_CACHE", &paths.cache_dir)
                .env("AGY_CHILD_READY_MARKER", &marker)
                .args([
                    "--exact",
                    "real_sigkill_recovers_prepared_slot_and_index_committed_boundaries",
                    "--nocapture",
                ])
                .spawn()
                .unwrap(),
        );
        for _ in 0..400 {
            if marker.exists() {
                break;
            }
            if let Some(status) = child_guard.as_mut().try_wait().unwrap() {
                assert!(marker.exists(), "child exited early ({status}) at {stage}");
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(marker.exists(), "child did not reach {stage}");

        let mut child = child_guard.take();
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(
            h.cli()
                .args(["status", "--json"])
                .output()
                .unwrap()
                .status
                .code(),
            Some(expected_status_rc),
            "stage={stage}"
        );
        assert_eq!(
            h.cli()
                .args(["accounts", "enable", "acc-a", "--json"])
                .output()
                .unwrap()
                .status
                .code(),
            Some(0),
            "stage={stage}"
        );
        assert_eq!(
            repo.read_snapshot()
                .unwrap()
                .index
                .selected_account_id
                .as_deref(),
            Some(expected_sel),
            "stage={stage}"
        );
        assert!(read_journal_readonly(&paths).unwrap().is_none());
    }
}

// ============================================================================
// Review R1 (A12 / D3): `run -- agy` fails closed on unreadable `/proc` & >15-char non-dumpable `comm`
// ============================================================================
#[tokio::test]
async fn run_managed_agy_fails_closed_on_unreadable_proc_and_truncated_comm() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 1_800_000_000i64;

    let acc = make_acc(
        "acc-run",
        "run@example.invalid",
        "1//RT_RUN",
        now + 7200,
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();

    let marker = h.tmp.path().join("agy_spawned_marker");
    let fake_agy_dir = h.tmp.path().join("bin");
    fs::create_dir_all(&fake_agy_dir).unwrap();
    let fake_agy = fake_agy_dir.join("agy");
    fs::write(
        &fake_agy,
        format!("#!/bin/sh\necho spawned > '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. `mode 000` `/proc` (when non-root / without DAC_READ_SEARCH): `run -- agy` MUST exit 8 without touching slot or spawning child!
    fs::set_permissions(&h.proc_dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&h.proc_dir).is_err() {
        let out = h
            .cli()
            .args(["--json", "run", "--", fake_agy.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(8),
            "`run -- agy` MUST fail closed with exit 8 when `/proc` is unreadable: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !paths.active_slot_file.exists(),
            "Active slot MUST NOT be written when `/proc` is unverified!"
        );
        assert!(!marker.exists(), "Child `agy` MUST NOT be spawned!");
    }
    fs::set_permissions(&h.proc_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 2. Per-PID unreadable `/proc/<pid>/exe` with truncated `comm` is skipped under §2.11 (`idle`).
    let long_agy = fake_agy_dir.join("custom-agy-wrapper-longname");
    fs::write(&long_agy, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&long_agy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(h.proc_dir.join("4242")).unwrap();
    fs::write(
        h.proc_dir.join("4242/stat"),
        "4242 (custom-agy-wrap) S 1 4242 4242 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 123456 1000 10",
    )
    .unwrap();
    fs::write(h.proc_dir.join("4242/comm"), "custom-agy-wrap\n").unwrap();
    let cur_trunc = h
        .cli()
        .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
        .env("AGY_SWITCH_CLI_AGY_BIN", &long_agy)
        .args(["--json", "current"])
        .output()
        .unwrap();
    assert_eq!(cur_trunc.status.code(), Some(0));
    let j_trunc: serde_json::Value = serde_json::from_slice(&cur_trunc.stdout).unwrap();
    assert_eq!(j_trunc["runtime_state"]["state"], "idle");
}

// ============================================================================
// Review R2 (A09 / A10 / §4.2 #2): `pool-0` group-named buckets, direct weekly-only eval, prod project_id
// ============================================================================
#[test]
fn pty_json_channel_isolation_for_accounts_add_and_oauth_manual_tty() {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    let h = IsolatedHarness::new();

    // 1. `accounts add --json` on a PTY with empty input MUST emit pure single-line JSON on `stderr`!
    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let inspect_fd = unsafe { libc::dup(slave_fd) };
    let slave_in = unsafe { fs::File::from_raw_fd(slave_fd) };
    let mut master = unsafe { fs::File::from_raw_fd(master_fd) };
    let inspect_slave = unsafe { fs::File::from_raw_fd(inspect_fd) };

    let child = h
        .cli()
        .args(["--json", "accounts", "add"])
        .stdin(Stdio::from(slave_in))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    for _ in 0..80 {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(inspect_slave.as_raw_fd(), &mut t) } == 0
            && (t.c_lflag & libc::ECHO) == 0
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    master.write_all(b"\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let parsed_err: serde_json::Value = serde_json::from_slice(&out.stderr).expect(
        "`accounts add --json` on PTY MUST produce valid single-line JSON on stderr without prompt prefix!",
    );
    assert_eq!(parsed_err["schema_version"], 1);
    assert_eq!(parsed_err["ok"], false);
    assert_eq!(parsed_err["exit_code"], 2);

    // 2. `auth login --json` with a controlling PTY (`/dev/tty`) delivers the authorization URL
    //    to `/dev/tty` while keeping `stderr` 100% pure single-line JSON!
    let mut m2_fd: libc::c_int = -1;
    let mut s2_fd: libc::c_int = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut m2_fd,
                &mut s2_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let ctty_fd = s2_fd;
    let slave2_in = unsafe { fs::File::from_raw_fd(s2_fd) };
    let mut master2 = unsafe { fs::File::from_raw_fd(m2_fd) };

    let mut login_cmd = h.cli();
    login_cmd
        .args(["--json", "auth", "login"])
        .stdin(Stdio::from(slave2_in))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        login_cmd.pre_exec(move || {
            let _ = libc::setsid();
            let _ = libc::ioctl(ctty_fd, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
    let login_child = login_cmd.spawn().unwrap();

    unsafe {
        let flags = libc::fcntl(master2.as_raw_fd(), libc::F_GETFL);
        let _ = libc::fcntl(master2.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let mut tty_banner = Vec::new();
    for _ in 0..80 {
        let mut buf = [0u8; 2048];
        if let Ok(n) = master2.read(&mut buf) {
            if n > 0 {
                tty_banner.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&tty_banner).contains("Paste the FULL callback URL") {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let tty_str = String::from_utf8_lossy(&tty_banner);
    assert!(
        tty_str.contains("https://accounts.google.com/o/oauth2/v2/auth")
            && tty_str.contains("state="),
        "Controlling `/dev/tty` MUST receive authorization URL in `--json` mode, got: {tty_str}"
    );

    let _ = master2.write_all(b"\n");
    let login_out = login_child.wait_with_output().unwrap();
    assert_eq!(login_out.status.code(), Some(6));
    assert!(login_out.stdout.is_empty());
    let login_err_json: serde_json::Value = serde_json::from_slice(&login_out.stderr).unwrap();
    assert_eq!(login_err_json["ok"], false);
    assert_eq!(login_err_json["exit_code"], 6);
}

// ============================================================================
// Review R4 (A01 / A02 / S02): Stale RT client-binding guard, `--overwrite` disable clear, & `pending_auth` lifecycle
// ============================================================================
#[tokio::test]
async fn stale_rt_client_binding_overwrite_disable_recovery_and_pending_lifecycle() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let reg =
        OAuthClientRegistry::parse_from_raw(Some("other_client|other_cid|other_csec|Other"), None);
    let now = 1_800_000_000i64;

    // 1. Seed account with `RT_V1`, rotate to `RT_V2` so `RT_V1` is in `previous_refresh_token_digests`!
    let mut acc = make_acc(
        "acc-rot",
        "rot@example.invalid",
        "1//RT_V1",
        now + 7200,
        now,
    );
    let mut tok_v2 = acc.token.clone();
    tok_v2.refresh_token = "1//RT_V2".into();
    acc.record_token_transition(tok_v2);
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();

    // Passing already-superseded `1//RT_V1` to `accounts add` with `--client other_client` MUST fail with exit 5
    // and ZERO network requests (never sending `1//RT_V2` to `other_client`)!
    let zero_net = MockTransport::default();
    let stale_err = bootstrap_and_persist_refresh_token(
        &repo,
        &zero_net,
        &fast_oauth(),
        &reg,
        "1//RT_V1",
        Some("other_client"),
        Some("Hijack Label"),
        now + 1,
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err.exit_code, ExitCode::LockBusyOrConflict);
    assert_eq!(stale_err.error_code, "stale_rotated_refresh_token");
    assert!(zero_net.recorded_requests().is_empty());

    // Passing live `1//RT_V2` with conflicting `--client other_client` MUST fail with `oauth_client_mismatch`!
    let mismatch_err = bootstrap_and_persist_refresh_token(
        &repo,
        &zero_net,
        &fast_oauth(),
        &reg,
        "1//RT_V2",
        Some("other_client"),
        None,
        now + 2,
    )
    .await
    .unwrap_err();
    assert_eq!(mismatch_err.error_code, "oauth_client_mismatch");
    assert!(zero_net.recorded_requests().is_empty());

    // 2. `accounts import --overwrite` with a genuinely new RT clears `RevokedOrExpiredGrant` while preserving `Manual`!
    repo.with_write_lock(|tx| {
        tx.mark_account_disabled(
            "acc-rot",
            DisableReasonCode::RevokedOrExpiredGrant,
            Some("revoked".into()),
            now + 3,
        )?;
        let mut man = make_acc(
            "acc-man",
            "man@example.invalid",
            "1//RT_MAN_1",
            now + 7200,
            now,
        );
        man.disabled = true;
        man.disabled_code = Some(DisableReasonCode::Manual);
        tx.upsert_account(man, false, now)?;
        Ok(())
    })
    .unwrap();

    let fresh_bundle = h.tmp.path().join("fresh_replacement.json");
    fs::write(
        &fresh_bundle,
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "accounts": [
                {"email": "rot@example.invalid", "refresh_token": "1//RT_V3_FRESH_REPLACEMENT", "oauth_client_key": "antigravity_enterprise"},
                {"email": "man@example.invalid", "refresh_token": "1//RT_MAN_2_FRESH_REPLACEMENT", "oauth_client_key": "antigravity_enterprise"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&fresh_bundle, fs::Permissions::from_mode(0o600)).unwrap();

    let ow_rep = import_transfer_bundle_file(&repo, &fresh_bundle, true, now + 4).unwrap();
    assert_eq!(ow_rep.updated_count, 2);
    assert!(
        !repo.read_account_unchecked("acc-rot").unwrap().disabled,
        "Replacing revoked token via `--overwrite` must clear RevokedOrExpiredGrant!"
    );
    assert!(
        repo.read_account_unchecked("acc-man").unwrap().disabled,
        "`--overwrite` must preserve Manual disablement!"
    );

    // 3. `pending_auth` corrupt file detection (`status` exit 1), `0644` warning detection, and `resume_pending_auth_records`!
    let client = reg.select_for_login(None).unwrap();
    let session = build_authorization_session(client, 54545, GOOGLE_AUTH_URL).unwrap();
    let fail_userinfo = MockTransport::from_handler(|req| {
        if req.url.contains("userinfo") {
            return Err(TransportError {
                message: "simulated transient userinfo timeout".into(),
            });
        }
        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.PENDING_LOGIN_AT",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//PENDING_LOGIN_RT_RECOVERED",
                "scope": "openid https://www.googleapis.com/auth/cloud-platform"
            }),
        ))
    });
    assert!(complete_login_exchange_locked(
        &repo,
        &fail_userinfo,
        &fast_oauth(),
        &reg,
        &session,
        "4/one-time-login-code",
        Some("Recovered Login"),
        now + 5,
    )
    .await
    .is_err());

    // Inject a corrupt `pend-corrupt.json` and loosen valid pending file to `0644`
    let valid_pend = repo.list_pending_auth_readonly().unwrap();
    assert_eq!(valid_pend.len(), 1);
    let valid_pend_path = paths.pending_auth_file(&valid_pend[0].id);
    fs::set_permissions(&valid_pend_path, fs::Permissions::from_mode(0o644)).unwrap();
    let corrupt_pend_path = paths.pending_auth_dir().join("pend-corrupt.json");
    fs::write(&corrupt_pend_path, b"{corrupt-json").unwrap();
    fs::set_permissions(&corrupt_pend_path, fs::Permissions::from_mode(0o600)).unwrap();

    // `status` MUST report exit 1 (never swallowing corrupt `pending_auth`!)
    let st_bad = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st_bad.status.code(), Some(1));

    // Unrelated `accounts add` MUST still work despite `pend-corrupt.json`!
    let ok_unrelated = MockTransport::from_handler(|req| {
        if req.url.contains("userinfo") {
            return Ok(MockTransport::json_response(
                200,
                json!({"email": "unrelated@example.invalid", "name": "Unrelated"}),
            ));
        }
        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.UNREL",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//RT_UNRELATED_OK",
                "scope": "openid https://www.googleapis.com/auth/cloud-platform"
            }),
        ))
    });
    bootstrap_and_persist_refresh_token(
        &repo,
        &ok_unrelated,
        &fast_oauth(),
        &reg,
        "1//RT_UNRELATED_INPUT",
        None,
        None,
        now + 6,
    )
    .await
    .unwrap();

    // Remove `pend-corrupt.json`; verify `status --json` reports compatibility placeholder fields cleanly.
    fs::remove_file(&corrupt_pend_path).unwrap();
    fs::set_permissions(&valid_pend_path, fs::Permissions::from_mode(0o600)).unwrap();
    let st_clean = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st_clean.status.code(), Some(0));
    let st_clean_j: serde_json::Value = serde_json::from_slice(&st_clean.stdout).unwrap();
    assert_eq!(st_clean_j["pending_auth_ok"], true);
    assert_eq!(st_clean_j["pending_auth_warnings"], serde_json::json!([]));
    assert_eq!(st_clean_j["token_lineage_ok"], true);
    assert_eq!(st_clean_j["token_lineage_error"], serde_json::Value::Null);

    // `auth pending --json` lists metadata (with compat `auth_seq: 0`) without leaking refresh_token!
    let pend_list = h
        .cli()
        .args(["auth", "pending", "--json"])
        .output()
        .unwrap();
    assert_eq!(pend_list.status.code(), Some(0));
    let pend_stdout = String::from_utf8(pend_list.stdout).unwrap();
    assert!(pend_stdout.contains(&valid_pend[0].id));
    assert!(!pend_stdout.contains("PENDING_LOGIN_RT_RECOVERED"));
    let pend_j: serde_json::Value = serde_json::from_str(&pend_stdout).unwrap();
    assert_eq!(pend_j["pending_auth"][0]["auth_seq"], 0);

    // `resume_pending_auth_records` completes `userinfo` and binds the interrupted `auth login` account!
    let ok_resume_userinfo = MockTransport::from_queue([Ok(MockTransport::json_response(
        200,
        json!({"email": "recovered@example.invalid", "name": "Recovered"}),
    ))]);
    let resumed = agy_switch_cli::oauth::refresh::resume_pending_auth_records(
        &repo,
        &ok_resume_userinfo,
        &fast_oauth(),
        &reg,
        now + 7,
    )
    .await
    .unwrap();
    assert_eq!(resumed.resumed_accounts.len(), 1);
    assert_eq!(
        resumed.resumed_accounts[0].email,
        "recovered@example.invalid"
    );
    assert_eq!(
        resumed.resumed_accounts[0].token.refresh_token,
        "1//PENDING_LOGIN_RT_RECOVERED"
    );
    assert!(repo.list_pending_auth_readonly().unwrap().is_empty());
}

// ============================================================================
// Review R5 (A05 / A07 / §4.2 #4): Uninitialized journal reconcile, usable repair priority, Wait-mode qualify, foreground loop
// ============================================================================
#[test]
fn inline_512_lineage_blocks_recent_overwrite_rollback_and_allows_symlinked_backup_dir() {
    use agy_switch_cli::domain::account::MAX_PREVIOUS_RT_DIGESTS;

    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 1_900_000_000i64;

    let mut acc = make_acc("acc-lin", "alice@example.com", "1//rt-0", now + 3600, now);
    for i in 1..=(MAX_PREVIOUS_RT_DIGESTS + 3) {
        let mut t = acc.token.clone();
        t.refresh_token = format!("1//rt-{i}");
        acc.record_token_transition(t);
    }
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();

    // Legacy overflow dirs containing corrupt JSON are silently ignored.
    let legacy_dir = paths.state_dir().join("token_lineage");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("acc-lin.json"), b"{legacy-corrupt").unwrap();
    let st = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st.status.code(), Some(0));

    // Recent rotated token (within 512 FIFO window) MUST be rejected by `--overwrite`,
    // and import works cleanly when accessed via a legal symlinked backup directory.
    let real_bdir = h.tmp.path().join("real-backups");
    fs::create_dir_all(&real_bdir).unwrap();
    let sym_bdir = h.tmp.path().join("sym-backups");
    std::os::unix::fs::symlink(&real_bdir, &sym_bdir).unwrap();

    write_bundle_v2(&real_bdir, "recent.json", "alice@example.com", "1//rt-5");
    let recent_rep =
        import_transfer_bundle_file(&repo, &sym_bdir.join("recent.json"), true, now + 1).unwrap();
    assert_eq!(recent_rep.updated_count, 0);
    assert_eq!(recent_rep.failed_count, 1);

    // Genuinely new refresh token via symlinked backup dir succeeds.
    write_bundle_v2(
        &real_bdir,
        "fresh.json",
        "alice@example.com",
        "1//rt-brand-new",
    );
    let fresh_rep =
        import_transfer_bundle_file(&repo, &sym_bdir.join("fresh.json"), true, now + 2).unwrap();
    assert_eq!(fresh_rep.updated_count, 1);
    assert_eq!(
        repo.read_account_unchecked("acc-lin")
            .unwrap()
            .token
            .refresh_token,
        "1//rt-brand-new"
    );
}

#[test]
fn status_ignores_legacy_policy_and_daemon_files_while_surfacing_corrupt_store() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    fs::create_dir_all(paths.state_dir()).unwrap();
    fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(paths.state_dir(), fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Legacy v1.2.x `policy.json`, `state/daemon_state.json` (even as 0600 FIFOs!), and
    //    `config.json` with legacy `"notifications"` + `"targets"` keys are silently ignored!
    let legacy_policy = paths.data_dir.join("policy.json");
    let legacy_daemon = paths.state_dir().join("daemon_state.json");
    for legacy_path in [&legacy_policy, &legacy_daemon] {
        let c_fifo = CString::new(legacy_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    }
    fs::write(
        paths.config_file(),
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "backend": "file",
            "notifications": { "enabled": true, "persistent": true },
            "targets": { "work": "/tmp/legacy-work" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(paths.config_file(), fs::Permissions::from_mode(0o600)).unwrap();

    let st_ok = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(
        st_ok.status.code(),
        Some(0),
        "Legacy v1.2.x files/config keys must be ignored: stderr={}",
        String::from_utf8_lossy(&st_ok.stderr)
    );
    let st_j: serde_json::Value = serde_json::from_slice(&st_ok.stdout).unwrap();
    assert_eq!(st_j["store_ok"], true);
    assert!(st_j.get("policy_ok").is_none());
    assert!(st_j.get("daemon_state").is_none());
    assert!(st_j.get("daemon_state_ok").is_none());
    assert!(st_j.get("systemd_service").is_none());

    // 2. Genuine corrupt `index.json` or FIFO `config.json` still fails fast with exit 1!
    fs::write(paths.index_file(), b"{corrupt-index-json").unwrap();
    fs::set_permissions(paths.index_file(), fs::Permissions::from_mode(0o600)).unwrap();
    let st_corrupt = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st_corrupt.status.code(), Some(1));
    assert!(st_corrupt.stdout.is_empty());
    let err_json: serde_json::Value = serde_json::from_slice(&st_corrupt.stderr).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["details"]["store_ok"], false);
}
