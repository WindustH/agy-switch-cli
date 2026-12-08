mod common;

use agy_switch_cli::domain::account::DisableReasonCode;
use agy_switch_cli::domain::quota::{
    evaluate_quota_observation, QuotaObservation, QuotaSourceEnv, DEFAULT_QUOTA_MAX_AGE_SECS,
};
use agy_switch_cli::domain::token::TokenRecord;
use agy_switch_cli::error::ExitCode;
use agy_switch_cli::oauth::flow::{
    build_authorization_session, validate_callback_url, validate_callback_url_with_port,
    PreparedAuthSession, GOOGLE_AUTH_URL,
};
use agy_switch_cli::oauth::refresh::{
    bootstrap_and_persist_refresh_token, complete_login_exchange_locked,
    complete_reauthorize_exchange_locked, ensure_account_token_fresh_locked, OAuthEndpoints,
};
use agy_switch_cli::oauth::registry::OAuthClientRegistry;
use agy_switch_cli::paths::HeadlessPaths;
use agy_switch_cli::quota::official_cli::{
    refresh_active_slot_quota_with_runner, OfficialCliQuotaError, OfficialCliUsageOutcome,
};
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend, SlotInspectState};
use agy_switch_cli::session::journal::{read_journal_readonly, reconcile_journal_locked};
use agy_switch_cli::session::payload::serialize_session_payload;
use agy_switch_cli::store::locks::{
    with_account_refresh_lock, with_store_write_lock, ActiveSlotLock,
};
use agy_switch_cli::store::repository::StoreRepository;
use agy_switch_cli::store::transfer::{export_transfer_bundle_file, import_transfer_bundle_file};
use agy_switch_cli::switching::executor::execute_switch_with_slot_lock;
use agy_switch_cli::transport::client::{
    BoxFuture, HttpRequest, HttpResponse, HttpTransport, MockTransport, TimeoutClass,
    TransportError,
};
use agy_switch_cli::transport::proxy::ProxyMode;
use common::{
    fast_oauth_endpoints as fast_oauth, make_synthetic_account as make_acc, make_usage_outcome,
    run_isolated_subtest, IsolatedEnv, KillChildOnDrop, SlotQuotaRunner as AuditSlotQuotaRunner,
};
use serde_json::json;
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

fn tok_resp(at: &str, rt: &str, expires_in: i64) -> Result<HttpResponse, TransportError> {
    Ok(MockTransport::json_response(
        200,
        json!({
            "access_token": at,
            "refresh_token": rt,
            "expires_in": expires_in,
            "scope": "openid https://www.googleapis.com/auth/cloud-platform"
        }),
    ))
}

fn uinfo_ok(email: &str) -> Result<HttpResponse, TransportError> {
    Ok(MockTransport::json_response(200, json!({ "email": email })))
}

fn uinfo_down() -> Result<HttpResponse, TransportError> {
    Ok(MockTransport::json_response(
        500,
        json!({ "error": "down" }),
    ))
}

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

fn mk_auth_sess(reg: &OAuthClientRegistry, port: u16) -> PreparedAuthSession {
    PreparedAuthSession {
        client: reg
            .select_for_login(Some("antigravity_enterprise"))
            .unwrap(),
        redirect_uri: format!("http://127.0.0.1:{port}/oauth-callback"),
        port,
        state: "st".into(),
        code_verifier: "ver".into(),
        code_challenge: "chal".into(),
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
    }
}

struct GatedAuthTransport {
    issued_at: String,
    issued_rt: String,
    expires_in: i64,
    email: String,
    token_posts: Arc<AtomicUsize>,
    userinfo_gets: Arc<AtomicUsize>,
    entered_userinfo: Arc<Notify>,
    release_userinfo: Arc<Notify>,
    gate_userinfo: bool,
    fail_userinfo: bool,
}

impl GatedAuthTransport {
    fn gated(at: &str, rt: &str, email: &str, entered: Arc<Notify>, release: Arc<Notify>) -> Self {
        Self {
            issued_at: at.into(),
            issued_rt: rt.into(),
            expires_in: 3600,
            email: email.into(),
            token_posts: Arc::new(AtomicUsize::new(0)),
            userinfo_gets: Arc::new(AtomicUsize::new(0)),
            entered_userinfo: entered,
            release_userinfo: release,
            gate_userinfo: true,
            fail_userinfo: false,
        }
    }

    fn counting(rt: &str, email: &str, posts: Arc<AtomicUsize>, gets: Arc<AtomicUsize>) -> Self {
        Self {
            issued_at: "at-resumed".into(),
            issued_rt: rt.into(),
            expires_in: 3600,
            email: email.into(),
            token_posts: posts,
            userinfo_gets: gets,
            entered_userinfo: Arc::new(Notify::new()),
            release_userinfo: Arc::new(Notify::new()),
            gate_userinfo: false,
            fail_userinfo: false,
        }
    }
}

impl HttpTransport for GatedAuthTransport {
    fn execute<'a>(
        &'a self,
        req: HttpRequest,
    ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
        Box::pin(async move {
            if req.url.ends_with("/token") {
                self.token_posts.fetch_add(1, Ordering::SeqCst);
                return tok_resp(&self.issued_at, &self.issued_rt, self.expires_in);
            }
            self.userinfo_gets.fetch_add(1, Ordering::SeqCst);
            if self.fail_userinfo {
                return uinfo_down();
            }
            if self.gate_userinfo {
                self.entered_userinfo.notify_one();
                self.release_userinfo.notified().await;
            }
            Ok(HttpResponse {
                status: 200,
                headers: HashMap::new(),
                body: serde_json::to_vec(&json!({ "email": self.email })).unwrap(),
            })
        })
    }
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
    pub runtime_dir: PathBuf,
    pub proc_dir: PathBuf,
}

impl IsolatedHarness {
    fn new() -> Self {
        let env = IsolatedEnv::new();
        env.init_agy_slot_dir();
        let tmp = TmpPathRef(env.tmp_path().to_path_buf());
        let home = env.home.clone();
        let cache_dir = env.cache_dir.clone();
        let runtime_dir = env.runtime_dir.clone();
        let proc_dir = env.proc_dir.clone();
        Self {
            env,
            tmp,
            home,
            cache_dir,
            runtime_dir,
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
// A01: Old backup import NEVER overwrites a rotated refresh_token
// ============================================================================
#[tokio::test]
async fn old_backup_import_never_rolls_back_rotated_refresh_token() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let now = 1_800_000_000i64;

    // Seed account with `name = None` so `ensure_account_token_fresh_locked` enters `fetch_userinfo` while holding L2!
    let acc = make_acc(
        "acc-1",
        "alice@example.invalid",
        "1//OLD_BACKUP_RT_V1",
        now + 10,
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();

    let bundle_path = h.tmp.path().join("old_bundle.json");
    export_transfer_bundle_file(&repo, &bundle_path, true, true, &[]).unwrap();

    let entered_userinfo = Arc::new(Notify::new());
    let release_userinfo = Arc::new(Notify::new());

    struct PauseUserinfoTransport {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }
    impl HttpTransport for PauseUserinfoTransport {
        fn execute<'a>(
            &'a self,
            req: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
            Box::pin(async move {
                if req.url.contains("userinfo") {
                    self.entered.notify_one();
                    self.release.notified().await;
                    return Ok(MockTransport::json_response(
                        200,
                        json!({"email": "alice@example.invalid", "name": "Alice"}),
                    ));
                }
                Ok(MockTransport::json_response(
                    200,
                    json!({
                        "access_token": "ya29.ROTATED_AT_V2",
                        "expires_in": 3600,
                        "token_type": "Bearer",
                        "refresh_token": "1//ROTATED_NEW_RT_V2",
                        "scope": "openid https://www.googleapis.com/auth/cloud-platform"
                    }),
                ))
            })
        }
    }

    let tr = PauseUserinfoTransport {
        entered: entered_userinfo.clone(),
        release: release_userinfo.clone(),
    };
    let repo_refresh = repo.clone();
    let refresh_task = tokio::spawn(async move {
        ensure_account_token_fresh_locked(
            &repo_refresh,
            &tr,
            &fast_oauth(),
            &OAuthClientRegistry::parse_from_raw(None, None),
            "acc-1",
            true,
            now,
        )
        .await
    });

    entered_userinfo.notified().await;
    // Confirm rotated token is already persisted on disk BEFORE import starts, while L2 is held by refresh_task
    assert_eq!(
        repo.read_account_unchecked("acc-1")
            .unwrap()
            .token
            .refresh_token,
        "1//ROTATED_NEW_RT_V2"
    );

    let repo_imp = repo.clone();
    let bp = bundle_path.clone();
    let import_started = Arc::new(Notify::new());
    let import_started_c = import_started.clone();
    let import_task = tokio::spawn(async move {
        import_started_c.notify_one();
        import_transfer_bundle_file(&repo_imp, &bp, false, now + 1).await
    });
    import_started.notified().await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    // Import MUST wait on L2 while refresh_task is still in userinfo!
    assert!(!import_task.is_finished());

    release_userinfo.notify_one();
    let refresh_out = refresh_task.await.unwrap().unwrap();
    assert_eq!(
        refresh_out.account.token.refresh_token,
        "1//ROTATED_NEW_RT_V2"
    );

    let imp_report = import_task.await.unwrap().unwrap();
    assert_eq!(imp_report.updated_count, 0);
    assert_eq!(imp_report.skipped_count, 1);
    assert_eq!(imp_report.failed_count, 0);

    // Disk MUST retain `1//ROTATED_NEW_RT_V2` and positive expiry > now (NEVER rolled back to V1 / expiry=1)!
    let after_default_imp = repo.read_account_unchecked("acc-1").unwrap();
    assert_eq!(
        after_default_imp.token.refresh_token,
        "1//ROTATED_NEW_RT_V2"
    );
    assert!(after_default_imp.token.expiry_timestamp >= now + 3600);

    // Even with explicit `overwrite = true` (`--overwrite` / `--force`), stale superseded V1 backup MUST be rejected!
    let forced_report = import_transfer_bundle_file(&repo, &bundle_path, true, now + 2)
        .await
        .unwrap();
    assert_eq!(forced_report.updated_count, 0);
    assert_eq!(forced_report.failed_count, 1);
    let after_forced_imp = repo.read_account_unchecked("acc-1").unwrap();
    assert_eq!(after_forced_imp.token.refresh_token, "1//ROTATED_NEW_RT_V2");
    assert!(after_forced_imp.token.expiry_timestamp >= now + 3600);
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
                // Verify L2 IS held on `acc-existing` while `reauthorize` is still in flight!
                let l2_busy = with_account_refresh_lock(
                    repo.paths(),
                    "acc-existing",
                    Duration::from_millis(30),
                    || async { Ok(()) },
                )
                .await;
                assert_eq!(l2_busy.unwrap_err().exit_code, ExitCode::LockBusyOrConflict);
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
    let oauth_err = ensure_account_token_fresh_locked(
        &repo,
        &mock_unknown_oauth,
        &fast_oauth(),
        &OAuthClientRegistry::parse_from_raw(None, None),
        "acc-err",
        true,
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
    assert!(dbg.contains("https://example.com/oauth-callback"));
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

    // 2. Store A switches to `acc-b` and injects `after_slot_commit:index.json:io` -> MUST exit 7 (`CommittedIndexPending`)!
    let sw_a = h
        .cli_for_data_dir(&store_a_dir)
        .env(
            "AGY_SWITCH_CLI_FAULT_SPEC",
            "after_slot_commit:index.json:io",
        )
        .args(["switch", "acc-b", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        sw_a.status.code(),
        Some(7),
        "after_slot_commit:index.json:io MUST return exit 7: stderr={}",
        String::from_utf8_lossy(&sw_a.stderr)
    );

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

    // 4. Non-fix reconciliation on Store A MUST detect external slot digest drift -> exit 7 (`RecoveryIncomplete`),
    //    NOT overwrite Store A `selected_account_id` to `acc-b`, and NOT clear the journal!
    let l1 = ActiveSlotLock::try_acquire(&paths_a, false).unwrap();
    let rec_err = reconcile_journal_locked(&l1, &repo_a, &backend, false, now + 5).unwrap_err();
    assert_eq!(rec_err.exit_code, ExitCode::PartialCommitOrRecovery);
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

    // 5. Full repair reconciliation on Store A preserves Store B's valid live slot `acc-c`, keeps `acc-a` (not `acc-b`!), and clears journal!
    reconcile_journal_locked(&l1, &repo_a, &backend, true, now + 6).unwrap();
    drop(l1);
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
    assert!(read_journal_readonly(&paths_a).unwrap().is_none());
}

// ============================================================================
// A06: Lock hierarchy invariants on single-thread runtime without cross-task false positives
// ============================================================================
#[tokio::test(flavor = "current_thread")]
async fn lock_hierarchy_invariants_hold_on_current_thread_executor() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let paths_t1 = paths.clone();
    let paths_t2 = paths.clone();

    let entered_l2 = Arc::new(Notify::new());
    let entered_l2_c = entered_l2.clone();
    let release_l2 = Arc::new(Notify::new());
    let release_l2_c = release_l2.clone();

    let t1 = tokio::spawn(async move {
        with_account_refresh_lock(&paths_t1, "acc-1", Duration::from_secs(2), || async {
            entered_l2_c.notify_one();
            tokio::task::yield_now().await;
            // Attempting L1 inside L2 is ALWAYS rejected!
            let e = ActiveSlotLock::try_acquire(&paths_t1, false).err().unwrap();
            assert_eq!(e.error_code, "lock_order_violation");
            release_l2_c.notified().await;
            Ok(())
        })
        .await
        .unwrap();
    });

    entered_l2.notified().await;
    // Unrelated task on the SAME single-threaded executor can acquire L1 or L3 without false thread-local error!
    let independent_l1 = ActiveSlotLock::try_acquire(&paths_t2, false).unwrap();
    with_store_write_lock(&paths_t2, Duration::from_millis(200), |_| Ok(())).unwrap();
    drop(independent_l1);

    release_l2.notify_one();
    t1.await.unwrap();
}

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
    obs_weekly
        .models
        .push(agy_switch_cli::domain::quota::ModelQuota {
            name: "gemini-3.8-flash".into(),
            percentage: 80,
            percentage_known: Some(true),
            observed_remaining_fraction: Some(0.80),
            primary_quota: Some(agy_switch_cli::domain::quota::PrimaryModelQuota {
                remaining_fraction: Some(0.80),
                reset_time: "2099-01-01T00:00:00Z".into(),
            }),
            quota_bucket_id: Some("gemini-weekly".into()),
            reset_time: "2099-01-01T00:00:00Z".into(),
            display_name: None,
            supports_images: None,
            supports_thinking: None,
            thinking_budget: None,
            recommended: None,
            max_tokens: None,
            max_output_tokens: None,
            supported_mime_types: None,
        });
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

    // 2. A09(B): Model `primary_quota.remaining_fraction == None` MUST remain Unknown even with complete summary!
    let mut obs_mp = obs_weekly.clone();
    obs_mp.models[0].primary_quota = Some(agy_switch_cli::domain::quota::PrimaryModelQuota {
        remaining_fraction: None,
        reset_time: "2099-01-01T00:00:00Z".into(),
    });
    obs_mp.quota_groups.as_mut().unwrap()[0].buckets.push(
        agy_switch_cli::domain::quota::QuotaBucket {
            bucket_id: "gemini-5h".into(),
            window: "5h".into(),
            remaining_fraction: 0.80,
            remaining_fraction_known: Some(true),
            reset_time: "2099-01-01T05:00:00Z".into(),
            display_name: None,
            description: None,
        },
    );
    assert!(matches!(
        evaluate_quota_observation(&obs_mp, "gemini", now + 1, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Unknown { .. }
    ));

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
// A11: reauthorize preserves concurrent Manual disable & propagates EROFS on state write
// ============================================================================
#[tokio::test]
async fn reauthorize_preserves_manual_disable_and_propagates_state_write_erofs() {
    if let Some(sub_dir) = std::env::var_os("AGY_SUBTEST_A11_EROFS_DIR") {
        let base = PathBuf::from(sub_dir);
        let paths = HeadlessPaths::with_explicit(
            base.join("home"),
            base.join("data"),
            base.join("cache").join("agy-switch-cli"),
        );
        let repo = StoreRepository::new(paths);
        let reg = OAuthClientRegistry::parse_from_raw(None, None);
        let now = 1_800_000_000i64;
        let erofs_err = ensure_account_token_fresh_locked(
            &repo,
            &MockTransport::default(),
            &fast_oauth(),
            &reg,
            "acc-erofs",
            false,
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(erofs_err.exit_code, ExitCode::GeneralOrDataError);
        assert_eq!(erofs_err.error_code, "read_only_fs_erofs");
        return;
    }

    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let reg = OAuthClientRegistry::parse_from_raw(None, None);
    let now = 1_800_000_000i64;

    let mut acc = make_acc(
        "acc-m",
        "manual@example.invalid",
        "1//RT_M0",
        now + 7200,
        now,
    );
    acc.disabled = true;
    acc.disabled_code = Some(DisableReasonCode::ScopeReauthRequired);
    repo.with_write_lock(|tx| tx.upsert_account(acc.clone(), true, now))
        .unwrap();

    let client = reg.select_for_login(None).unwrap();
    let session = build_authorization_session(client, 54545, GOOGLE_AUTH_URL).unwrap();

    // Concurrent `Manual` disable occurs while `reauthorize` is awaiting `userinfo`!
    let repo_concurrent = repo.clone();
    let mock_reauth = MockTransport::from_handler(move |req| {
        if req.url.contains("userinfo") {
            repo_concurrent
                .with_write_lock(|tx| {
                    tx.mark_account_disabled(
                        "acc-m",
                        DisableReasonCode::Manual,
                        Some("Operator manually disabled".into()),
                        now + 1,
                    )
                })
                .unwrap();
            return Ok(MockTransport::json_response(
                200,
                json!({"email": "manual@example.invalid", "name": "Manual User"}),
            ));
        }
        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.REAUTH_M1",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//RT_M1_NEW",
                "scope": "openid https://www.googleapis.com/auth/cloud-platform"
            }),
        ))
    });

    let updated = complete_reauthorize_exchange_locked(
        &repo,
        &mock_reauth,
        &fast_oauth(),
        &reg,
        &acc,
        &session,
        "4/ok-code",
        now + 2,
    )
    .await
    .unwrap();

    assert_eq!(updated.token.refresh_token, "1//RT_M1_NEW");
    assert!(
        updated.disabled,
        "Concurrent Manual disable MUST NOT be cleared by reauthorize!"
    );
    assert_eq!(updated.disabled_code, Some(DisableReasonCode::Manual));

    // Part 2: Missing scope + EROFS injected on account write -> MUST return exit 1 (`read_only_fs_erofs`), NOT exit 6!
    let mut acc_erofs = make_acc(
        "acc-erofs",
        "erofs@example.invalid",
        "1//RT_EROFS",
        now + 7200,
        now,
    );
    acc_erofs.token.granted_scopes = Some(vec!["openid".into()]); // Missing cloud-platform!
    repo.with_write_lock(|tx| tx.upsert_account(acc_erofs, false, now))
        .unwrap();

    run_isolated_subtest(
        "reauthorize_preserves_manual_disable_and_propagates_state_write_erofs",
        "AGY_SUBTEST_A11_EROFS",
        &[
            ("AGY_SUBTEST_A11_EROFS_DIR", h.tmp.path().as_os_str()),
            (
                "AGY_SWITCH_CLI_FAULT_SPEC",
                OsStr::new("before_write:acc-erofs.json:erofs"),
            ),
        ],
    );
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
    let pmode = ProxyMode::Explicit {
        proxy_url: "socks5h://127.0.0.1:1080".into(),
        no_proxy: None,
    };
    assert!(!pmode
        .should_bypass(&Url::parse("http://127.attacker.invalid:54545/oauth-callback").unwrap()));
    assert!(pmode.should_bypass(&Url::parse("http://127.0.0.1:54545/oauth-callback").unwrap()));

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
    // Also test a live numeric PID dir with malformed/empty `stat` (works even if container root has DAC_OVERRIDE!)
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
        assert_eq!(j_corrupt["runtime_state"]["state"], "unverified");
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

    // Non-regular FIFO at `index.json` fails fast with exit 1 instead of blocking on open.
    let idx_path = paths.index_file();
    let backup = fs::read(&idx_path).ok();
    let _ = fs::remove_file(&idx_path);
    let c = CString::new(idx_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let out = h
        .cli()
        .args(["accounts", "enable", "acc-a"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    fs::remove_file(&idx_path).unwrap();
    if let Some(orig) = backup {
        fs::write(&idx_path, orig).unwrap();
        fs::set_permissions(&idx_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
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
                "file_session"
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
                let j = agy_switch_cli::session::journal::SwitchJournal {
                    schema_version: 1,
                    operation_id: "op-idx".into(),
                    phase: agy_switch_cli::session::journal::JournalPhase::CommittedSlot,
                    slot_kind: None,
                    prev_selected_account_id: Some("acc-a".into()),
                    observed_outgoing_slot_owner: None,
                    target_account_id: "acc-b".into(),
                    prev_slot_digest: None,
                    target_slot_digest: Some(target_dig),
                    token_rotated: false,
                    started_at: 1_800_000_000,
                    updated_at: 1_800_000_000,
                    note: None,
                };
                agy_switch_cli::session::journal::write_journal(tx.paths(), &j)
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

    // 2. Same-UID process with unreadable `/proc/<pid>/exe` (`PR_SET_DUMPABLE=0`) and 15-byte truncated `comm`
    //    matching a >15-char `AGY_SWITCH_CLI_AGY_BIN` basename MUST ALSO fail closed (`Unverified` -> exit 8)!
    let long_agy = fake_agy_dir.join("custom-agy-wrapper-longname");
    fs::write(&long_agy, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&long_agy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(h.proc_dir.join("4242")).unwrap();
    // Kernel truncates `comm` to 15 bytes: `"custom-agy-wrap"`
    fs::write(
        h.proc_dir.join("4242/stat"),
        "4242 (custom-agy-wrap) S 1 4242 4242 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 123456 1000 10",
    )
    .unwrap();
    fs::write(h.proc_dir.join("4242/comm"), "custom-agy-wrap\n").unwrap();

    {
        let cur_trunc = h
            .cli()
            .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
            .env("AGY_SWITCH_CLI_AGY_BIN", &long_agy)
            .args(["--json", "current"])
            .output()
            .unwrap();
        assert_eq!(cur_trunc.status.code(), Some(0));
        let j_trunc: serde_json::Value = serde_json::from_slice(&cur_trunc.stdout).unwrap();
        assert_eq!(
            j_trunc["runtime_state"]["state"], "unverified",
            "15-byte truncated comm on non-dumpable candidate must return Unverified!"
        );
    }

    let out_trunc = h
        .cli()
        .env("AGY_SWITCH_CLI_AGY_BIN", &long_agy)
        .args(["--json", "run", "--", fake_agy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_trunc.status.code(), Some(8));
    assert!(!paths.active_slot_file.exists());
    assert!(!marker.exists());
}

// ============================================================================
// Review R2 (A09 / A10 / §4.2 #2): `pool-0` group-named buckets, direct weekly-only eval, prod project_id
// ============================================================================
#[tokio::test]
async fn quota_eval_supports_group_named_buckets_and_weekly_only_direct() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let backend = FileSessionBackend;
    let now = 1_800_000_000i64;

    // 1. Official CLI `pool-0`, `pool-1`, `pool-2` buckets (classified via `group.display_name`) evaluate to `Known`!
    let mut acc = make_acc("acc-p0", "p0@example.invalid", "1//RT_P0", now + 7200, now);
    acc.token.project_id = Some("prod-proj-1".into());
    repo.with_write_lock(|tx| tx.upsert_account(acc.clone(), true, now))
        .unwrap();
    backend
        .write_slot(&h.paths(), &serialize_session_payload(&acc.token).unwrap())
        .unwrap();

    let runner_pool0 = AuditSlotQuotaRunner::from_handler(|p, _, _| {
        // Official `agy` writes `user_tier` + rotated RT into slot during `/usage`
        fs::write(
            &p.active_slot_file,
            serde_json::to_vec(&json!({
                "access_token": "ya29.SUM_RENEWED",
                "refresh_token": "1//RT_P0_ROTATED_IN_AGY",
                "token_type": "Bearer",
                "expiry": "2099-01-01T00:00:00Z",
                "id_token_email": "p0@example.invalid",
                "user_tier": "Google AI Pro"
            }))
            .unwrap(),
        )
        .unwrap();
        Ok(OfficialCliUsageOutcome::Quota {
            description: None,
            groups: vec![
                agy_switch_cli::domain::quota::QuotaGroup {
                    display_name: "Gemini Models".into(),
                    description: None,
                    buckets: vec![
                        agy_switch_cli::domain::quota::QuotaBucket {
                            bucket_id: "pool-0".into(),
                            window: "weekly".into(),
                            remaining_fraction: 0.75,
                            remaining_fraction_known: Some(true),
                            reset_time: "2099-01-07T00:00:00Z".into(),
                            display_name: None,
                            description: None,
                        },
                        agy_switch_cli::domain::quota::QuotaBucket {
                            bucket_id: "pool-0".into(),
                            window: "5h".into(),
                            remaining_fraction: 0.60,
                            remaining_fraction_known: Some(true),
                            reset_time: "2099-01-01T05:00:00Z".into(),
                            display_name: None,
                            description: None,
                        },
                    ],
                },
                agy_switch_cli::domain::quota::QuotaGroup {
                    display_name: "Claude / GPT".into(),
                    description: None,
                    buckets: vec![
                        agy_switch_cli::domain::quota::QuotaBucket {
                            bucket_id: "pool-1".into(),
                            window: "weekly".into(),
                            remaining_fraction: 0.55,
                            remaining_fraction_known: Some(true),
                            reset_time: "2099-01-07T00:00:00Z".into(),
                            display_name: None,
                            description: None,
                        },
                        agy_switch_cli::domain::quota::QuotaBucket {
                            bucket_id: "pool-1".into(),
                            window: "5h".into(),
                            remaining_fraction: 0.50,
                            remaining_fraction_known: Some(true),
                            reset_time: "2099-01-01T05:00:00Z".into(),
                            display_name: None,
                            description: None,
                        },
                    ],
                },
                agy_switch_cli::domain::quota::QuotaGroup {
                    display_name: "Gemini 4 Argon".into(),
                    description: None,
                    buckets: vec![agy_switch_cli::domain::quota::QuotaBucket {
                        bucket_id: "pool-2".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.40,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-07T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    }],
                },
            ],
        })
    });

    let updated = refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_pool0,
        true,
        Some("acc-p0"),
        now,
    )
    .await
    .unwrap()
    .account;
    let obs = updated.quota.as_ref().unwrap();
    assert_eq!(updated.token.project_id.as_deref(), Some("prod-proj-1"));
    assert_eq!(updated.token.refresh_token, "1//RT_P0_ROTATED_IN_AGY");
    assert_eq!(
        evaluate_quota_observation(obs, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 60.0
        }
    );
    assert_eq!(
        evaluate_quota_observation(obs, "claude", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 50.0
        }
    );
    assert_eq!(
        evaluate_quota_observation(obs, "argon", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 40.0
        }
    );

    // Expired `pool-0` 5h bucket MUST mark observation `Stale(reset_deadline_passed)`!
    let mut expired_pool0 = obs.clone();
    expired_pool0.quota_groups.as_mut().unwrap()[0].buckets[1].reset_time =
        "2020-01-01T00:00:00Z".into();
    assert_eq!(
        evaluate_quota_observation(&expired_pool0, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Stale {
            reason: "reset_deadline_passed".into()
        }
    );

    // 2. Weekly-only pool-0 bucket evaluates directly to `Known(75%)` without tier inference!
    let mut weekly_only = obs.clone();
    weekly_only.quota_groups.as_mut().unwrap()[0]
        .buckets
        .retain(|b| b.window == "weekly");
    assert_eq!(
        evaluate_quota_observation(&weekly_only, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 75.0
        }
    );
}

// ============================================================================
// Review R3 (A15 / E2): PTY `--json` channel isolation on `accounts add --json` & `/dev/tty` OAuth URL delivery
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

    let ow_rep = import_transfer_bundle_file(&repo, &fresh_bundle, true, now + 4)
        .await
        .unwrap();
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
                is_timeout: true,
                is_connect: false,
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

    // Remove `pend-corrupt.json`; verify `status --json` reports `pending_auth_ok == false` on `0644`, then `true` after `chmod 600`!
    fs::remove_file(&corrupt_pend_path).unwrap();
    let st_warn = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st_warn.status.code(), Some(0));
    let st_warn_j: serde_json::Value = serde_json::from_slice(&st_warn.stdout).unwrap();
    assert_eq!(st_warn_j["pending_auth_ok"], false);
    fs::set_permissions(&valid_pend_path, fs::Permissions::from_mode(0o600)).unwrap();
    let st_clean = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(st_clean.status.code(), Some(0));
    let st_clean_j: serde_json::Value = serde_json::from_slice(&st_clean.stdout).unwrap();
    assert_eq!(st_clean_j["pending_auth_ok"], true);

    // `auth pending --json` lists metadata without leaking refresh_token!
    let pend_list = h
        .cli()
        .args(["auth", "pending", "--json"])
        .output()
        .unwrap();
    assert_eq!(pend_list.status.code(), Some(0));
    let pend_stdout = String::from_utf8(pend_list.stdout).unwrap();
    assert!(pend_stdout.contains(&valid_pend[0].id));
    assert!(!pend_stdout.contains("PENDING_LOGIN_RT_RECOVERED"));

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
#[tokio::test]
async fn journal_reconcile_uninitialized_slot_and_usable_priority() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 1_800_000_000i64;

    let mut disabled_prev = make_acc(
        "acc-dis",
        "dis@example.invalid",
        "1//RT_DIS",
        now + 7200,
        now,
    );
    disabled_prev.disabled = true;
    disabled_prev.disabled_code = Some(DisableReasonCode::Manual);
    let usable_alt = make_acc("acc-ok", "ok@example.invalid", "1//RT_OK", now + 7200, now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(disabled_prev, true, now)?;
        tx.upsert_account(usable_alt.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    // 1. Stuck `RecoveryIncomplete` journal when `~/.gemini/antigravity-cli` is `Uninitialized` (removed)
    //    MUST unwedge cleanly via pre-write journal reconciliation (exit 0)!
    fs::remove_dir_all(h.home.join(".gemini")).unwrap();
    let stuck_j = agy_switch_cli::session::journal::SwitchJournal {
        schema_version: 1,
        operation_id: "op-uninit".into(),
        phase: agy_switch_cli::session::journal::JournalPhase::RecoveryIncomplete,
        slot_kind: None,
        prev_selected_account_id: Some("acc-dis".into()),
        observed_outgoing_slot_owner: None,
        target_account_id: "acc-ok".into(),
        prev_slot_digest: Some("abc".into()),
        target_slot_digest: None,
        token_rotated: false,
        started_at: now,
        updated_at: now,
        note: Some("simulated".into()),
    };
    repo.with_write_lock(|tx| {
        agy_switch_cli::session::journal::write_journal(tx.paths(), &stuck_j)
    })
    .unwrap();

    let fix_uninit = h
        .cli()
        .args(["accounts", "enable", "acc-ok", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        fix_uninit.status.code(),
        Some(0),
        "Journal reconciliation MUST succeed when slot dir is Uninitialized: stderr={}",
        String::from_utf8_lossy(&fix_uninit.stderr)
    );
    assert!(read_journal_readonly(&paths).unwrap().is_none());

    // 2. When slot dir IS initialized (`AbsentInInitializedDir`), journal repair prefers usable `acc-ok` over disabled `acc-dis`!
    fs::create_dir_all(&paths.active_slot_dir).unwrap();
    fs::set_permissions(&paths.active_slot_dir, fs::Permissions::from_mode(0o700)).unwrap();
    repo.with_write_lock(|tx| {
        agy_switch_cli::session::journal::write_journal(tx.paths(), &stuck_j)
    })
    .unwrap();
    let fix_usable = h
        .cli()
        .args(["accounts", "enable", "acc-ok", "--json"])
        .output()
        .unwrap();
    assert_eq!(fix_usable.status.code(), Some(0));
    assert!(fs::read_to_string(&paths.active_slot_file)
        .unwrap()
        .contains("1//RT_OK"));
    assert_eq!(
        repo.read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-ok")
    );
}

// ============================================================================
// Review R6 (§4.2 #8): Real `libc::SIGKILL` (-9) at `prepared` and `index_committed` boundaries
// ============================================================================
// Merged into `real_sigkill_recovers_prepared_slot_and_index_committed_boundaries`.

#[tokio::test]
async fn single_quote_clap_redaction_and_client_key_guards() {
    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 1_800_000_000i64;

    // 1. Embedded single quote `'` inside invalid CLI / env options MUST NEVER leak secret suffix!
    for (extra_env, args, forbidden) in [
        (
            None,
            vec!["auth", "login", "4/PART1'LEAKED_OAUTH_SECRET_99999"],
            "leaked_oauth_secret_99999",
        ),
        (
            None,
            vec![
                "--json",
                "auth",
                "login",
                "4/PART1'LEAKED_OAUTH_JSON_SECRET_99999",
            ],
            "leaked_oauth_json_secret_99999",
        ),
        (
            None,
            vec![
                "accounts",
                "list",
                "--to",
                "1//PART1'LEAKED_ARGV_SECRET_99999",
            ],
            "leaked_argv_secret_99999",
        ),
        (
            Some(("AGY_SWITCH_CLI_BACKEND", "1//PART1'LEAKED_ENV_SECRET_99999")),
            vec!["status"],
            "leaked_env_secret_99999",
        ),
    ] {
        let mut cmd = h.cli();
        if let Some((k, v)) = extra_env {
            cmd.env(k, v);
        }
        let out = cmd.args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .to_ascii_lowercase();
        assert!(
            !combined.contains(forbidden),
            "Leaked {forbidden} for {args:?}: {combined}"
        );
        assert!(
            !combined.contains("error: error:"),
            "Double error prefix for {args:?}: {combined}"
        );
    }

    // 2. Malformed `ANTIGRAVITY_OAUTH_CLIENTS`, accidental `--client <SECRET>`, `--from-file <SECRET>`,
    //    and bound-account client mismatch MUST NEVER echo secrets (case-insensitive)!
    let clients_out = h
        .cli()
        .env(
            "ANTIGRAVITY_OAUTH_CLIENTS",
            "GOCSPX-DirectClientSecret77777;bad_entry_GOCSPX_SUPER_SECRET_88888",
        )
        .args(["auth", "clients"])
        .output()
        .unwrap();
    assert_eq!(clients_out.status.code(), Some(0));
    let clients_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&clients_out.stdout),
        String::from_utf8_lossy(&clients_out.stderr)
    )
    .to_ascii_lowercase();
    assert!(!clients_combined.contains("directclientsecret77777"));
    assert!(!clients_combined.contains("super_secret_88888"));

    let bad_client_flag = h
        .cli()
        .args(["auth", "login", "--client", "GOCSPX-FlagClientSecret66666"])
        .output()
        .unwrap();
    assert_eq!(bad_client_flag.status.code(), Some(6));
    assert!(!String::from_utf8_lossy(&bad_client_flag.stderr)
        .to_ascii_lowercase()
        .contains("flagclientsecret66666"));

    let bad_token_file = h
        .cli()
        .args([
            "accounts",
            "add",
            "--from-file",
            "1//0gLiteralTokenPassedToTokenFile55555",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_token_file.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_token_file.stderr)
        .to_ascii_lowercase()
        .contains("literaltokenpassedtotokenfile55555"));

    let acc_bound = make_acc(
        "acc-bound",
        "bound@example.invalid",
        "1//RT_BOUND_1",
        now + 3600,
        now,
    );
    let acc_other = make_acc(
        "acc-other",
        "other@example.invalid",
        "1//RT_OTHER_1",
        now + 3600,
        now,
    );
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_bound, true, now)?;
        tx.upsert_account(acc_other, false, now)?;
        Ok(())
    })
    .unwrap();

    let mismatch_err = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::default(),
        &OAuthEndpoints::default(),
        &OAuthClientRegistry::from_config_and_raw(None, None, None, None, Vec::new()),
        "1//RT_BOUND_1",
        Some("1//0gAccidentalRefreshTokenInClientFlag44444"),
        None,
        now,
    )
    .await
    .unwrap_err();
    assert!(!mismatch_err
        .message
        .to_ascii_lowercase()
        .contains("accidentalrefreshtokeninclientflag44444"));

    // 3. `accounts delete` succeeds cleanly even when legacy `policy.json` exists on disk
    fs::write(
        paths.data_dir.join("policy.json"),
        b"{\"schema_version\":1,\"candidate_account_ids\":[\"acc-other\"]}",
    )
    .unwrap();
    let del_out = h
        .cli()
        .args(["accounts", "delete", "acc-other", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        del_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&del_out.stderr)
    );

    // 4. Removed `--no-remote-version`, `daemon`, and `policy` flags/subcommands exit `2` without echoing secrets!
    for removed_args in [
        vec!["--no-remote-version", "status"],
        vec!["daemon", "--once"],
        vec!["policy", "show"],
    ] {
        let out = h.cli().args(&removed_args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={removed_args:?}");
    }
}

#[tokio::test]
async fn pending_resume_and_add_interleaving_serializes_and_enforces_cas() {
    use agy_switch_cli::domain::account::{PendingAuthFlow, PendingAuthRecord};
    use agy_switch_cli::oauth::refresh::{
        bind_verified_account_from_pending, purge_all_pending_auth_records,
        resume_pending_auth_records, UserInfo,
    };

    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let now = 2_000_000_000i64;
    let reg = OAuthClientRegistry::parse_from_raw(None, None);
    let endpoints = fast_oauth();

    let mut r0_tok = make_acc("tmp", "race@example.invalid", "1//r2-rot-0", now - 1, now).token;
    r0_tok.expires_in = 60;
    r0_tok.oauth_client_key = Some("antigravity_enterprise".into());
    let r0 = PendingAuthRecord {
        schema_version: 1,
        id: "pend-race".into(),
        flow: PendingAuthFlow::AddToken,
        token: r0_tok,
        auth_seq: 0,
        email_mismatch: false,
        input_rt_digest: None,
        custom_label: None,
        created_at: now - 100,
    };
    repo.with_write_lock(|tx| tx.save_pending_auth(&r0))
        .unwrap();

    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let mut step_a = GatedAuthTransport::gated(
        "at-1",
        "1//r2-rot-1",
        "race@example.invalid",
        entered.clone(),
        release.clone(),
    );
    step_a.expires_in = 60;
    let a_calls = step_a.token_posts.clone();
    let b_calls = Arc::new(AtomicUsize::new(0));
    let mut step_b = GatedAuthTransport::counting(
        "1//r2-rot-2",
        "race@example.invalid",
        b_calls.clone(),
        Arc::new(AtomicUsize::new(0)),
    );
    step_b.fail_userinfo = true;

    let mut fut_a = Box::pin(resume_pending_auth_records(
        &repo, &step_a, &endpoints, &reg, now,
    ));
    tokio::select! {
        _ = entered.notified() => {}
        _ = &mut fut_a => panic!("fut_a finished before userinfo barrier"),
    }
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        repo.list_pending_auth_readonly().unwrap()[0]
            .token
            .refresh_token,
        "1//r2-rot-1"
    );
    assert_eq!(
        purge_all_pending_auth_records(&repo).unwrap_err().exit_code,
        ExitCode::LockBusyOrConflict
    );

    let rep_b = resume_pending_auth_records(&repo, &step_b, &endpoints, &reg, now)
        .await
        .unwrap();
    assert_eq!(
        (
            b_calls.load(Ordering::SeqCst),
            rep_b.resumed_accounts.len(),
            rep_b.failures.len()
        ),
        (0, 0, 1)
    );
    release.notify_one();
    let rep_a = fut_a.await.unwrap();
    assert_eq!(rep_a.resumed_accounts[0].token.refresh_token, "1//r2-rot-1");
    assert!(repo.list_pending_auth_readonly().unwrap().is_empty());

    let p_v1 = PendingAuthRecord {
        id: "pend-cas".into(),
        token: TokenRecord {
            access_token: "at-v1".into(),
            refresh_token: "1//cas-v1".into(),
            expiry_timestamp: now + 60,
            ..r0.token.clone()
        },
        created_at: now,
        ..r0
    };
    let stale_fp = p_v1.cas_fingerprint();
    let p_v2 = PendingAuthRecord {
        token: TokenRecord {
            access_token: "at-v2".into(),
            refresh_token: "1//cas-v2-newest".into(),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            ..p_v1.token.clone()
        },
        created_at: now + 10,
        ..p_v1.clone()
    };
    repo.with_write_lock(|tx| tx.save_pending_auth(&p_v2))
        .unwrap();

    let uinfo = UserInfo {
        email: "cas@example.invalid".into(),
        name: Some("CAS User".into()),
        given_name: None,
        family_name: None,
    };
    let stale_err = bind_verified_account_from_pending(
        &repo,
        "pend-cas",
        &stale_fp,
        None,
        &[],
        p_v1.token,
        &uinfo,
        None,
        &[],
        now + 15,
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err.error_code, "pending_auth_version_conflict");
    assert_eq!(
        repo.list_pending_auth_readonly().unwrap()[0]
            .token
            .refresh_token,
        "1//cas-v2-newest"
    );
    let resumed_v2 = resume_pending_auth_records(
        &repo,
        &MockTransport::from_queue([uinfo_ok("cas@example.invalid")]),
        &endpoints,
        &reg,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        resumed_v2.resumed_accounts[0].token.refresh_token,
        "1//cas-v2-newest"
    );

    let _ = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::from_queue([tok_resp("at-add-1", "1//add-rot-1", 60), uinfo_down()]),
        &endpoints,
        &reg,
        "1//add-initial-0",
        Some("antigravity_enterprise"),
        None,
        now,
    )
    .await
    .unwrap_err();
    let (add_ent, add_rel) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let add_step_2 = GatedAuthTransport::gated(
        "at-2",
        "1//r2-rot-2",
        "race@example.invalid",
        add_ent.clone(),
        add_rel.clone(),
    );
    let mut add_fut = Box::pin(bootstrap_and_persist_refresh_token(
        &repo,
        &add_step_2,
        &endpoints,
        &reg,
        "1//add-initial-0",
        Some("antigravity_enterprise"),
        None,
        now,
    ));
    tokio::select! {
        _ = add_ent.notified() => {}
        _ = &mut add_fut => panic!("add_fut ended before barrier"),
    }
    assert_eq!(
        resume_pending_auth_records(&repo, &step_b, &endpoints, &reg, now)
            .await
            .unwrap()
            .failures
            .len(),
        1
    );
    add_rel.notify_one();
    let (bound, _) = add_fut.await.unwrap();
    assert_eq!(bound.token.refresh_token, "1//r2-rot-2");
    assert!(repo
        .account_has_superseded_rt(&bound, "1//add-initial-0")
        .unwrap());
    assert!(repo
        .account_has_superseded_rt(&bound, "1//add-rot-1")
        .unwrap());
}

#[tokio::test]
async fn superseded_lineage_overflow_archive_prevents_overwrite_rollback() {
    use agy_switch_cli::domain::account::MAX_PREVIOUS_RT_DIGESTS;

    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 2_000_000_000i64;
    let initial = make_acc(
        "acc-lin",
        "lineage@example.invalid",
        "1//lineage-rt-0",
        now + 3600,
        now,
    );
    repo.with_write_lock(|tx| {
        tx.upsert_account(initial, true, now)?;
        Ok(())
    })
    .unwrap();

    let bundle_0 = write_bundle_v2(
        h.tmp.path(),
        "b0.json",
        "lineage@example.invalid",
        "1//lineage-rt-0",
    );
    let bundle_1 = write_bundle_v2(
        h.tmp.path(),
        "b1.json",
        "lineage@example.invalid",
        "1//lineage-rt-1",
    );
    let merge_rt = |rt: &str, step: i64| {
        repo.with_write_lock(|tx| {
            let mut tok = make_acc(
                "acc-lin",
                "lineage@example.invalid",
                rt,
                now + 3600 + step,
                now,
            )
            .token;
            tok.oauth_client_key = Some("antigravity_enterprise".into());
            tx.merge_refreshed_token("acc-lin", tok, None, now)?;
            Ok(())
        })
        .unwrap();
    };

    merge_rt("1//lineage-rt-1", 1);
    merge_rt("1//lineage-rt-2", 2);
    let mut padded = repo.read_account_unchecked("acc-lin").unwrap();
    padded
        .previous_refresh_token_digests
        .extend((0..(MAX_PREVIOUS_RT_DIGESTS - 4)).map(|i| format!("{i:064x}")));
    repo.with_write_lock(|tx| tx.save_account(&padded)).unwrap();

    let def_out = h
        .cli()
        .args([
            "accounts",
            "import",
            "--from-file",
            bundle_0.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(def_out.status.code(), Some(0));
    let def_j: serde_json::Value = serde_json::from_slice(&def_out.stdout).unwrap();
    assert_eq!(
        (
            &def_j["report"]["skipped_count"],
            &def_j["report"]["updated_count"]
        ),
        (&json!(1), &json!(0))
    );
    let ow_inline = h
        .cli()
        .args([
            "accounts",
            "import",
            "--from-file",
            bundle_0.to_str().unwrap(),
            "--overwrite",
            "--json",
        ])
        .output()
        .unwrap();
    let ow_j: serde_json::Value = serde_json::from_slice(&ow_inline.stdout).unwrap();
    assert_eq!(
        (
            &ow_j["report"]["updated_count"],
            &ow_j["report"]["failed_count"]
        ),
        (&json!(0), &json!(1))
    );

    for i in 3..=7 {
        merge_rt(&format!("1//lineage-rt-{i}"), i);
    }
    let after = repo.read_account_unchecked("acc-lin").unwrap();
    assert_eq!(
        after.previous_refresh_token_digests.len(),
        MAX_PREVIOUS_RT_DIGESTS
    );
    let archive = repo
        .read_token_lineage_readonly("acc-lin")
        .unwrap()
        .expect("overflow archive must exist");
    assert_eq!(archive.digests.len(), 3);
    assert!(!archive.truncated);

    for b in [&bundle_0, &bundle_1] {
        let rep = import_transfer_bundle_file(&repo, b, true, now)
            .await
            .unwrap();
        assert_eq!((rep.updated_count, rep.failed_count), (0, 1));
    }
    assert_eq!(
        repo.read_account_unchecked("acc-lin")
            .unwrap()
            .token
            .refresh_token,
        "1//lineage-rt-7"
    );

    let bundle_new = write_bundle_v2(
        h.tmp.path(),
        "bnew.json",
        "lineage@example.invalid",
        "1//genuinely-new-external-rt",
    );
    let ow_new = import_transfer_bundle_file(&repo, &bundle_new, true, now)
        .await
        .unwrap();
    assert_eq!((ow_new.updated_count, ow_new.failed_count), (1, 0));

    let mut trunc = repo
        .read_token_lineage_readonly("acc-lin")
        .unwrap()
        .unwrap();
    trunc.truncated = true;
    fs::write(
        paths.token_lineage_file("acc-lin"),
        serde_json::to_vec(&trunc).unwrap(),
    )
    .unwrap();
    let bundle_unp = write_bundle_v2(
        h.tmp.path(),
        "bunp.json",
        "lineage@example.invalid",
        "1//unproven-after-truncation",
    );
    let ow_trunc = import_transfer_bundle_file(&repo, &bundle_unp, true, now)
        .await
        .unwrap();
    assert_eq!((ow_trunc.updated_count, ow_trunc.failed_count), (0, 1));
    assert!(ow_trunc.failures[0]
        .reason
        .contains("historical rotation lineage exceeded retention capacity"));

    assert_eq!(
        h.cli()
            .args(["accounts", "delete", "acc-lin", "--force", "--json"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert!(!paths.token_lineage_file("acc-lin").exists());
}

#[test]
fn explicit_data_dir_ancestor_symlinks_are_rejected() {
    use agy_switch_cli::store::fs_atomic::{
        ensure_private_dir, read_regular_file_bounded, write_atomic_durable, MAX_STORE_FILE_BYTES,
    };

    let h = IsolatedHarness::new();
    let real_root = h.tmp.path().join("real");
    let real_deep_data = real_root.join("deep").join("data");
    fs::create_dir_all(&real_deep_data).unwrap();

    // Seed a valid store in `real/deep/data`
    let real_paths =
        HeadlessPaths::with_explicit(h.home.clone(), real_deep_data.clone(), h.cache_dir.clone());
    let real_repo = StoreRepository::new(real_paths);
    let now = 2_000_000_000i64;
    let seeded = make_acc(
        "acc-real",
        "real@example.invalid",
        "1//real-rt-1",
        now + 3600,
        now,
    );
    real_repo
        .with_write_lock(|tx| {
            tx.upsert_account(seeded, true, now)?;
            Ok(())
        })
        .unwrap();
    let orig_acc_bytes = fs::read(real_deep_data.join("accounts").join("acc-real.json")).unwrap();

    // Create symlink `alias -> real` so `alias/deep/data` has REAL immediate parent `deep` and REAL leaf `data`,
    // with symlink ONLY at deep ancestor `alias`!
    let alias_root = h.tmp.path().join("alias");
    std::os::unix::fs::symlink(&real_root, &alias_root).unwrap();
    let aliased_data_dir = alias_root.join("deep").join("data");

    // 1. Store read & write CLI commands via `--data-dir alias/deep/data` MUST reject the deep symlink ancestor!
    for args in [
        vec!["accounts", "list", "--json"],
        vec!["status", "--json"],
        vec!["auth", "pending", "--json"],
        vec!["accounts", "disable", "acc-real", "--json"],
        vec!["accounts", "enable", "acc-real", "--json"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_agy-switch-cli"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &h.home)
            .env("XDG_CACHE_HOME", &h.cache_dir)
            .env("XDG_RUNTIME_DIR", &h.runtime_dir)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/no-dbus", h.runtime_dir.display()),
            )
            .env("AGY_SWITCH_CLI_PROC_ROOT", &h.proc_dir)
            .arg("--data-dir")
            .arg(&aliased_data_dir)
            .arg("--no-remote-version")
            .args(&args)
            .output()
            .unwrap();
        assert_ne!(
            out.status.code(),
            Some(0),
            "Deep ancestor symlink must be rejected for {args:?}"
        );
    }
    assert_eq!(
        fs::read(real_deep_data.join("accounts").join("acc-real.json")).unwrap(),
        orig_acc_bytes
    );

    // 2. Import, legacy import, export, and `--from-file` through `alias/deep/...` MUST ALSO reject!
    let real_io_dir = real_root.join("deep").join("io");
    fs::create_dir_all(&real_io_dir).unwrap();
    let real_bundle = real_io_dir.join("bundle.json");
    fs::write(
        &real_bundle,
        b"{\"schema_version\":2,\"accounts\":[{\"email\":\"x@example.invalid\",\"refresh_token\":\"1//x\"}]}",
    )
    .unwrap();
    let real_tok = real_io_dir.join("tok.txt");
    fs::write(&real_tok, b"1//tok-secret\n").unwrap();
    fs::set_permissions(&real_tok, fs::Permissions::from_mode(0o600)).unwrap();

    let alias_io_dir = alias_root.join("deep").join("io");
    let imp_out = h
        .cli()
        .args([
            "accounts",
            "import",
            "--from-file",
            alias_io_dir.join("bundle.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(imp_out.status.code(), Some(0));

    let exp_target = alias_io_dir.join("exported.json");
    let exp_out = h
        .cli()
        .args([
            "accounts",
            "export",
            "--include-secrets",
            "--output",
            exp_target.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(exp_out.status.code(), Some(0));
    assert!(!real_io_dir.join("exported.json").exists());

    let tf_out = h
        .cli()
        .args([
            "accounts",
            "add",
            "--from-file",
            alias_io_dir.join("tok.txt").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(tf_out.status.code(), Some(2));

    // 3. Direct low-level `fs_atomic` primitives reject deep symlink ancestors too
    assert!(write_atomic_durable(&alias_io_dir.join("atomic.json"), b"{}").is_err());
    assert!(!real_io_dir.join("atomic.json").exists());
    assert!(read_regular_file_bounded(
        &alias_io_dir.join("bundle.json"),
        MAX_STORE_FILE_BYTES,
        "B"
    )
    .is_err());
    assert!(ensure_private_dir(&alias_io_dir.join("new_sub")).is_err());
    assert!(!real_io_dir.join("new_sub").exists());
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

#[test]
fn explicit_help_never_echoes_misconfigured_env_values() {
    let h = IsolatedHarness::new();
    let synthetic_backend = "1//synthetic_secret_fixture'equals=tail\nnext_line_0123456789";
    let synthetic_proxy = "GOCSPX-ProxyHelpSecret987654";

    for args in [
        vec!["--help"],
        vec!["switch", "--help"],
        vec!["status", "--help"],
    ] {
        let out = h
            .cli()
            .env("AGY_SWITCH_CLI_BACKEND", synthetic_backend)
            .env("AGY_SWITCH_CLI_PROXY", synthetic_proxy)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let lower = combined.to_ascii_lowercase();
        assert!(
            !lower.contains("synthetic_secret_fixture"),
            "Help echoed AGY_SWITCH_CLI_BACKEND value for {args:?}: {combined}"
        );
        assert!(
            !lower.contains("next_line_0123456789"),
            "Help echoed multiline env tail for {args:?}: {combined}"
        );
        assert!(
            !lower.contains("proxyhelpsecret987654"),
            "Help echoed AGY_SWITCH_CLI_PROXY value for {args:?}: {combined}"
        );
    }
}

#[tokio::test]
async fn multi_step_pending_lineage_and_sigkill_lock_recovery() {
    use agy_switch_cli::domain::account::{
        MAX_ARCHIVED_RT_DIGESTS, MAX_IN_MEMORY_RT_DIGESTS, MAX_PREVIOUS_RT_DIGESTS,
        STORE_SCHEMA_VERSION,
    };
    use agy_switch_cli::oauth::refresh::resume_pending_auth_records;
    use agy_switch_cli::store::locks::is_pending_auth_lock_busy;
    use std::io::BufRead;

    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 2_000_000_000i64;
    let reg = OAuthClientRegistry::parse_from_raw(None, None);
    let endpoints = fast_oauth();

    // 1. Multi-step pending rotation R0 -> R1 -> R2 -> R3 persists intermediate digests and rejects rollback.
    let _ = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::from_queue([tok_resp("at-m1", "1//multi-r1", 60), uinfo_down()]),
        &endpoints,
        &reg,
        "1//multi-r0",
        Some("antigravity_enterprise"),
        None,
        now,
    )
    .await
    .unwrap_err();
    let rep1 = resume_pending_auth_records(
        &repo,
        &MockTransport::from_queue([tok_resp("at-m2", "1//multi-r2", 60), uinfo_down()]),
        &endpoints,
        &reg,
        now + 10,
    )
    .await
    .unwrap();
    assert_eq!(rep1.failures.len(), 1);

    let stale_mid = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::default(),
        &endpoints,
        &reg,
        "1//multi-r1",
        Some("antigravity_enterprise"),
        None,
        now + 15,
    )
    .await
    .unwrap_err();
    assert_eq!(stale_mid.error_code, "stale_rotated_refresh_token");

    let (bound, _) = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-m3", "1//multi-r3", 3600),
            uinfo_ok("multi@example.invalid"),
        ]),
        &endpoints,
        &reg,
        "1//multi-r2",
        Some("antigravity_enterprise"),
        None,
        now + 20,
    )
    .await
    .unwrap();
    assert_eq!(bound.token.refresh_token, "1//multi-r3");
    assert!(repo.list_pending_auth_readonly().unwrap().is_empty());
    for sup in ["1//multi-r0", "1//multi-r1", "1//multi-r2"] {
        let bp = write_bundle_v2(h.tmp.path(), "sup.json", "multi@example.invalid", sup);
        let ow = import_transfer_bundle_file(&repo, &bp, true, now + 30)
            .await
            .unwrap();
        assert_eq!((ow.updated_count, ow.failed_count), (0, 1), "sup={sup}");
    }

    // 2. Abandoned reauthorize #1 does not overwrite newer completed reauthorize #2.
    let _ = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-re1", "1//reauth-abandoned-1", 3600),
            uinfo_down(),
        ]),
        &endpoints,
        &reg,
        &bound,
        &mk_auth_sess(&reg, 14001),
        "c1",
        now + 40,
    )
    .await
    .unwrap_err();
    let re2 = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-re2", "1//reauth-newest-2", 3600),
            uinfo_ok("multi@example.invalid"),
        ]),
        &endpoints,
        &reg,
        &bound,
        &mk_auth_sess(&reg, 14002),
        "c2",
        now + 50,
    )
    .await
    .unwrap();
    assert_eq!(re2.token.refresh_token, "1//reauth-newest-2");
    assert!(repo.list_pending_auth_readonly().unwrap().is_empty());
    let post_re = repo.read_account_unchecked(&bound.id).unwrap();
    assert!(repo
        .account_has_superseded_rt(&post_re, "1//reauth-abandoned-1")
        .unwrap());

    // 3. Cross-process `flock` held on `PendingAuthLock` releases immediately on real `SIGKILL`.
    let _ = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::from_queue([tok_resp("at-pk", "1//pk-surviving", 3600), uinfo_down()]),
        &endpoints,
        &reg,
        "1//pk-init",
        Some("antigravity_enterprise"),
        None,
        now + 70,
    )
    .await
    .unwrap_err();
    let pk_id = repo.list_pending_auth_readonly().unwrap()[0].id.clone();
    let pk_lock = paths.pending_auth_lock_file(&pk_id);
    let mut holder_guard = KillChildOnDrop::new(
        Command::new("python3")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args([
                "-c",
                "import fcntl, os, sys, time\nfd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\nfcntl.flock(fd, fcntl.LOCK_EX)\nsys.stdout.write('LOCKED\\n')\nsys.stdout.flush()\ntime.sleep(30)\n",
                pk_lock.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut ready = String::new();
    std::io::BufReader::new(holder_guard.as_mut().stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "LOCKED");
    assert!(is_pending_auth_lock_busy(&paths, &pk_id).unwrap());
    let mut holder = holder_guard.take();
    unsafe {
        libc::kill(holder.id() as i32, libc::SIGKILL);
    }
    let _ = holder.wait();
    assert!(!is_pending_auth_lock_busy(&paths, &pk_id).unwrap());
    let pk_resumed = resume_pending_auth_records(
        &repo,
        &MockTransport::from_queue([uinfo_ok("pk@example.invalid")]),
        &endpoints,
        &reg,
        now + 80,
    )
    .await
    .unwrap();
    assert_eq!(
        pk_resumed.resumed_accounts[0].token.refresh_token,
        "1//pk-surviving"
    );

    // 4. In-memory ceiling caps at `MAX_IN_MEMORY_RT_DIGESTS`, and spilling past `MAX_ARCHIVED_RT_DIGESTS`
    //    sets `archive.truncated = true` (seed the archive file near capacity to avoid 65k O(N^2) single-shot debug insert).
    let mut mem_acc = make_acc(
        "acc-mem",
        "mem@example.invalid",
        "1//cap-pre",
        now + 3600,
        now,
    );
    mem_acc.previous_refresh_token_digests = (0..(MAX_IN_MEMORY_RT_DIGESTS - 1))
        .map(|i| format!("{i:064x}"))
        .collect();
    for suffix in ["1//cap-at-ceiling", "1//cap-past-ceiling"] {
        mem_acc.record_token_transition(
            make_acc("acc-mem", "mem@example.invalid", suffix, now + 3600, now).token,
        );
    }
    assert_eq!(
        mem_acc.previous_refresh_token_digests.len(),
        MAX_IN_MEMORY_RT_DIGESTS
    );

    fs::create_dir_all(paths.token_lineage_dir()).unwrap();
    fs::set_permissions(paths.token_lineage_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    let seeded_arch = agy_switch_cli::store::repository::TokenLineageArchive {
        schema_version: STORE_SCHEMA_VERSION,
        account_id: "acc-cap".into(),
        digests: (0..MAX_ARCHIVED_RT_DIGESTS)
            .map(|i| format!("{i:064x}"))
            .collect(),
        truncated: false,
    };
    fs::write(
        paths.token_lineage_file("acc-cap"),
        serde_json::to_vec(&seeded_arch).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        paths.token_lineage_file("acc-cap"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut cap_acc = make_acc(
        "acc-cap",
        "cap@example.invalid",
        "1//cap-pre",
        now + 3600,
        now,
    );
    cap_acc.previous_refresh_token_digests = (MAX_ARCHIVED_RT_DIGESTS
        ..MAX_ARCHIVED_RT_DIGESTS + MAX_PREVIOUS_RT_DIGESTS + 2)
        .map(|i| format!("{i:064x}"))
        .collect();
    repo.with_write_lock(|tx| {
        tx.upsert_account(cap_acc, false, now)?;
        Ok(())
    })
    .unwrap();
    assert!(
        repo.read_token_lineage_readonly("acc-cap")
            .unwrap()
            .unwrap()
            .truncated
    );

    // 5. Symlinked `--data-dir` traversal and symlinked `config.json` are rejected without chmodding target.
    let ext_dir = h.tmp.path().join("ext_victim");
    fs::create_dir_all(ext_dir.join("nested")).unwrap();
    fs::set_permissions(&ext_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let ext_file = ext_dir.join("ext.json");
    fs::write(&ext_file, b"{}").unwrap();
    fs::set_permissions(&ext_file, fs::Permissions::from_mode(0o644)).unwrap();
    let sym_alias = h.tmp.path().join("alias_sym");
    std::os::unix::fs::symlink(ext_dir.join("nested"), &sym_alias).unwrap();
    assert!(StoreRepository::new(
        HeadlessPaths::resolve(Some(&sym_alias.join("..").join("store"))).unwrap()
    )
    .read_snapshot()
    .is_err());
    std::os::unix::fs::symlink(&ext_file, paths.config_file()).unwrap();
    assert_eq!(
        h.cli()
            .args(["status", "--json"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        fs::metadata(&ext_file).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[tokio::test]
async fn busy_old_pending_never_rolls_back_newer_generation() {
    use agy_switch_cli::domain::account::{
        PendingAuthFlow, PendingAuthRecord, MAX_PREVIOUS_RT_DIGESTS,
    };
    use agy_switch_cli::oauth::refresh::resume_pending_auth_records;
    use agy_switch_cli::store::locks::is_pending_auth_lock_busy;

    let h = IsolatedHarness::new();
    let paths = h.paths();
    let repo = StoreRepository::new(paths.clone());
    let now = 2_100_000_000i64;
    let reg = OAuthClientRegistry::parse_from_raw(None, None);
    let endpoints = fast_oauth();

    let race_reauth_against_busy_pending =
        |repo: StoreRepository,
         paths: HeadlessPaths,
         reg: OAuthClientRegistry,
         endpoints: OAuthEndpoints,
         target: agy_switch_cli::domain::account::AccountRecord,
         pending_id: String,
         winner_rt: &'static str,
         email: &'static str,
         port: u16,
         ts: i64,
         expect_gets: usize| async move {
            let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
            let new_tr = GatedAuthTransport::gated(
                "at-win",
                winner_rt,
                email,
                entered.clone(),
                release.clone(),
            );
            let sess = mk_auth_sess(&reg, port);
            let mut new_fut = Box::pin(complete_reauthorize_exchange_locked(
                &repo, &new_tr, &endpoints, &reg, &target, &sess, "code-win", ts,
            ));
            tokio::select! {
                _ = entered.notified() => {}
                _ = &mut new_fut => panic!("winner finished before barrier"),
            }
            let (posts, gets) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let old_tr =
                GatedAuthTransport::counting("1//unused", email, posts.clone(), gets.clone());
            let mut resume_fut = Box::pin(resume_pending_auth_records(
                &repo,
                &old_tr,
                &endpoints,
                &reg,
                ts + 5,
            ));
            for _ in 0..30 {
                assert!(
                    tokio::time::timeout(Duration::from_millis(10), &mut resume_fut)
                        .await
                        .is_err()
                );
                if gets.load(Ordering::SeqCst) >= expect_gets
                    && is_pending_auth_lock_busy(&paths, &pending_id).unwrap()
                {
                    break;
                }
            }
            assert!(is_pending_auth_lock_busy(&paths, &pending_id).unwrap());
            release.notify_one();
            let saved = new_fut.await.unwrap();
            assert_eq!(saved.token.refresh_token, winner_rt);
            let rep = resume_fut.await.unwrap();
            assert_eq!(
                (posts.load(Ordering::SeqCst), gets.load(Ordering::SeqCst)),
                (0, expect_gets)
            );
            assert!(rep.resumed_accounts.is_empty() && rep.failures.is_empty());
            assert!(repo.list_pending_auth_readonly().unwrap().is_empty());
            repo.read_account_unchecked(&target.id).unwrap()
        };

    let seeded = make_acc(
        "acc-r3",
        "r3@example.invalid",
        "1//r3-initial-0",
        now + 3600,
        now,
    );
    let (acc_r3, _) = repo
        .with_write_lock(|tx| tx.upsert_account(seeded, true, now))
        .unwrap();

    // 1. Variant A (non-expiring old pending) & Variant B (expiring pending + `pending_lineage`) busy-lock races.
    let _ = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([tok_resp("at-a", "1//r3-old-fresh", 3600), uinfo_down()]),
        &endpoints,
        &reg,
        &acc_r3,
        &mk_auth_sess(&reg, 15001),
        "c-a",
        now + 10,
    )
    .await
    .unwrap_err();
    let pid_a = repo.list_pending_auth_readonly().unwrap()[0].id.clone();
    let post_a = race_reauth_against_busy_pending(
        repo.clone(),
        paths.clone(),
        reg.clone(),
        endpoints.clone(),
        acc_r3,
        pid_a,
        "1//r3-new-fresh-winner",
        "r3@example.invalid",
        15002,
        now + 20,
        0,
    )
    .await;
    assert!(repo
        .account_has_superseded_rt(&post_a, "1//r3-old-fresh")
        .unwrap());
    assert!(!repo
        .account_has_superseded_rt(&post_a, "1//r3-new-fresh-winner")
        .unwrap());

    let _ = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([tok_resp("at-b0", "1//r3-old-exp-0", 60), uinfo_down()]),
        &endpoints,
        &reg,
        &post_a,
        &mk_auth_sess(&reg, 15003),
        "c-b0",
        now + 30,
    )
    .await
    .unwrap_err();
    let p_b0 = repo.list_pending_auth_readonly().unwrap()[0].clone();
    let mid = resume_pending_auth_records(
        &repo,
        &MockTransport::from_queue([tok_resp("at-b1", "1//r3-old-exp-1", 60), uinfo_down()]),
        &endpoints,
        &reg,
        now + 100,
    )
    .await
    .unwrap();
    assert_eq!(mid.failures.len(), 1);
    assert_eq!(
        repo.list_pending_auth_readonly().unwrap()[0].auth_seq,
        p_b0.auth_seq
    );
    assert!(paths.pending_lineage_file(&p_b0.id).exists());
    let post_b = race_reauth_against_busy_pending(
        repo.clone(),
        paths.clone(),
        reg.clone(),
        endpoints.clone(),
        post_a,
        p_b0.id.clone(),
        "1//r3-new-rot-winner",
        "r3@example.invalid",
        15004,
        now + 190,
        0,
    )
    .await;
    assert!(!paths.pending_lineage_file(&p_b0.id).exists());
    assert!(repo
        .account_has_superseded_rt(&post_b, "1//r3-old-exp-0")
        .unwrap());
    assert!(repo
        .account_has_superseded_rt(&post_b, "1//r3-old-exp-1")
        .unwrap());

    // 2. Legacy v1 schema (`auth_seq == 0` / missing `auth_generation`): upgrade & busy-lock race.
    let leg_acc = make_acc(
        "acc-legacy-v1",
        "legacyv1@example.invalid",
        "1//leg-init-0",
        now + 3600,
        now,
    );
    repo.with_write_lock(|tx| {
        let mut idx = tx.load_index_or_init(now)?;
        idx.account_order.push("acc-legacy-v1".into());
        tx.save_index(&mut idx, now)
    })
    .unwrap();
    fs::write(
        paths.account_file("acc-legacy-v1"),
        serde_json::to_vec(&json!({
            "schema_version": 1, "id": "acc-legacy-v1", "email": "legacyv1@example.invalid",
            "token": leg_acc.token, "token_version": 1, "created_at": now, "last_used": now
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        paths.account_file("acc-legacy-v1"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let write_raw_v1 =
        |pid: &str, rt: &str| {
            fs::create_dir_all(paths.pending_auth_dir()).unwrap();
            fs::set_permissions(paths.pending_auth_dir(), fs::Permissions::from_mode(0o700))
                .unwrap();
            let p = paths.pending_auth_file(pid);
            fs::write(&p, serde_json::to_vec(&json!({
            "schema_version": 1, "id": pid,
            "flow": { "kind": "reauthorize", "target_account_id": "acc-legacy-v1" },
            "token": {
                "access_token": "at-v1", "refresh_token": rt, "expires_in": 3600,
                "expiry_timestamp": now + 7200, "token_type": "Bearer",
                "oauth_client_key": "antigravity_enterprise",
                "granted_scopes": ["https://www.googleapis.com/auth/cloud-platform", "openid"],
                "is_gcp_tos": true
            },
            "created_at": now + 210
        })).unwrap()).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        };
    write_raw_v1("pend-leg-seq", "1//leg-upgraded-1");
    assert_eq!(
        resume_pending_auth_records(
            &repo,
            &MockTransport::from_queue([uinfo_ok("legacyv1@example.invalid")]),
            &endpoints,
            &reg,
            now + 215
        )
        .await
        .unwrap()
        .resumed_accounts
        .len(),
        1
    );
    let leg_after = repo.read_account_unchecked("acc-legacy-v1").unwrap();
    assert_eq!(
        (
            leg_after.token.refresh_token.as_str(),
            leg_after.auth_generation
        ),
        ("1//leg-upgraded-1", 1)
    );
    write_raw_v1("pend-leg-race", "1//leg-stale-v1");
    let leg_win = race_reauth_against_busy_pending(
        repo.clone(),
        paths.clone(),
        reg.clone(),
        endpoints.clone(),
        leg_after,
        "pend-leg-race".into(),
        "1//leg-new-winner",
        "legacyv1@example.invalid",
        15005,
        now + 220,
        0,
    )
    .await;
    assert_eq!(leg_win.token.refresh_token, "1//leg-new-winner");

    // 3. Cross-flow `AddToken` pending superseded by `import --overwrite`; routine refresh preserves `auth_generation`.
    let _ = bootstrap_and_persist_refresh_token(
        &repo,
        &MockTransport::from_queue([tok_resp("at-add", "1//r3-old-add-rot", 3600), uinfo_down()]),
        &endpoints,
        &reg,
        "1//r3-old-add-in",
        Some("antigravity_enterprise"),
        None,
        now + 260,
    )
    .await
    .unwrap_err();
    let ext_b = write_bundle_v2(
        h.tmp.path(),
        "r3-ow.json",
        "r3@example.invalid",
        "1//r3-imported-winner",
    );
    assert_eq!(
        import_transfer_bundle_file(&repo, &ext_b, true, now + 270)
            .await
            .unwrap()
            .updated_count,
        1
    );
    let rep_imp = resume_pending_auth_records(
        &repo,
        &MockTransport::from_queue([uinfo_ok("r3@example.invalid")]),
        &endpoints,
        &reg,
        now + 275,
    )
    .await
    .unwrap();
    assert!(rep_imp.resumed_accounts.is_empty() && rep_imp.failures.is_empty());
    let post_imp = repo.read_account_unchecked("acc-r3").unwrap();
    assert_eq!(post_imp.token.refresh_token, "1//r3-imported-winner");
    assert!(repo
        .account_has_superseded_rt(&post_imp, "1//r3-old-add-in")
        .unwrap());
    assert!(repo
        .account_has_superseded_rt(&post_imp, "1//r3-old-add-rot")
        .unwrap());

    let _ = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-surv", "1//r3-reauth-survives", 3600),
            uinfo_down(),
        ]),
        &endpoints,
        &reg,
        &post_imp,
        &mk_auth_sess(&reg, 15008),
        "c-surv",
        now + 280,
    )
    .await
    .unwrap_err();
    let (gen0, ver0) = (post_imp.auth_generation, post_imp.token_version);
    let _ = ensure_account_token_fresh_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-r1", "1//r3-routine-1", 3600),
            uinfo_ok("r3@example.invalid"),
        ]),
        &endpoints,
        &reg,
        "acc-r3",
        true,
        now + 282,
    )
    .await
    .unwrap();
    let after_rt = repo.read_account_unchecked("acc-r3").unwrap();
    assert_eq!(
        (after_rt.auth_generation, after_rt.token_version),
        (gen0, ver0 + 1)
    );
    assert_eq!(
        resume_pending_auth_records(
            &repo,
            &MockTransport::from_queue([uinfo_ok("r3@example.invalid")]),
            &endpoints,
            &reg,
            now + 290
        )
        .await
        .unwrap()
        .resumed_accounts
        .len(),
        1
    );
    let post_routine = repo.read_account_unchecked("acc-r3").unwrap();
    assert_eq!(post_routine.token.refresh_token, "1//r3-reauth-survives");
    assert!(post_routine.auth_generation > gen0);

    // 4. Monotonic `auth_seq` ordering under backwards clock skew + `email_mismatch` foreign token isolation.
    for (idx, skewed_ts) in [(1, now + 900), (2, now + 800)] {
        let _ = complete_reauthorize_exchange_locked(
            &repo,
            &MockTransport::from_queue([
                tok_resp(&format!("at-sk-{idx}"), &format!("1//r3-skew-{idx}"), 3600),
                uinfo_down(),
            ]),
            &endpoints,
            &reg,
            &post_routine,
            &mk_auth_sess(&reg, 15010 + idx as u16),
            &format!("c-sk-{idx}"),
            skewed_ts,
        )
        .await
        .unwrap_err();
    }
    let _ = complete_reauthorize_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-mismatch-4", "1//r3-mismatch-foreign", 3600),
            uinfo_down(),
        ]),
        &endpoints,
        &reg,
        &post_routine,
        &mk_auth_sess(&reg, 15020),
        "c-mm",
        now + 800,
    )
    .await
    .unwrap_err();
    struct MultiOrderTransport(Arc<AtomicUsize>);
    impl HttpTransport for MultiOrderTransport {
        fn execute<'a>(
            &'a self,
            req: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::SeqCst);
                let auth = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let email = if auth.contains("at-mismatch-4") {
                    "wrong@example.invalid"
                } else {
                    "r3@example.invalid"
                };
                uinfo_ok(email)
            })
        }
    }
    let gets = Arc::new(AtomicUsize::new(0));
    let mrep = resume_pending_auth_records(
        &repo,
        &MultiOrderTransport(gets.clone()),
        &endpoints,
        &reg,
        now + 950,
    )
    .await
    .unwrap();
    assert_eq!(
        (
            gets.load(Ordering::SeqCst),
            mrep.resumed_accounts.len(),
            mrep.failures.len()
        ),
        (2, 1, 1)
    );
    let post_m = repo.read_account_unchecked("acc-r3").unwrap();
    assert_eq!(post_m.token.refresh_token, "1//r3-skew-2");
    assert!(repo
        .account_has_superseded_rt(&post_m, "1//r3-skew-1")
        .unwrap());
    let surv = repo.list_pending_auth_readonly().unwrap();
    assert_eq!(surv.len(), 1);
    assert!(surv[0].email_mismatch && surv[0].token.refresh_token == "1//r3-mismatch-foreign");
    let (foreign_acc, foreign_new) = bootstrap_and_persist_refresh_token(
        &repo,
        &GatedAuthTransport::counting(
            "1//unused",
            "wrong@example.invalid",
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        ),
        &endpoints,
        &reg,
        "1//r3-mismatch-foreign",
        None,
        None,
        now + 956,
    )
    .await
    .unwrap();
    assert!(foreign_new && foreign_acc.email == "wrong@example.invalid");

    // 5. Corrupt `auth_sequence.json` aborts preflight before `/token` POST, and `0644` flags `pending_auth_ok: false`.
    let seq_path = paths.auth_sequence_file();
    let orig_seq = fs::read(&seq_path).unwrap();
    fs::write(&seq_path, b"{corrupt").unwrap();
    assert_eq!(
        h.cli()
            .args(["status", "--json"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let pf_posts = Arc::new(AtomicUsize::new(0));
    let pf_err = bootstrap_and_persist_refresh_token(
        &repo,
        &GatedAuthTransport::counting(
            "1//no",
            "pf@example.invalid",
            pf_posts.clone(),
            Arc::new(AtomicUsize::new(0)),
        ),
        &endpoints,
        &reg,
        "1//pf-in",
        Some("antigravity_enterprise"),
        None,
        now + 959,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (pf_err.error_code.as_str(), pf_posts.load(Ordering::SeqCst)),
        ("data_error", 0)
    );
    fs::write(&seq_path, &orig_seq).unwrap();
    fs::set_permissions(&seq_path, fs::Permissions::from_mode(0o644)).unwrap();
    let pw_out = h.cli().args(["status", "--json"]).output().unwrap();
    assert_eq!(pw_out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&pw_out.stdout).unwrap()["pending_auth_ok"],
        false
    );
    fs::set_permissions(&seq_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 6. Concurrent brand-new `auth login` same email -> loser hits `superseded_authorization`;
    //    corrupt unrelated account keeps newly issued token staged; `absorb` save failure keeps pending record.
    let (ent_l, rel_l) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let tr_old = GatedAuthTransport::gated(
        "at-bn-old",
        "1//bn-old",
        "brandnew@example.invalid",
        ent_l.clone(),
        rel_l.clone(),
    );
    let sess_l = mk_auth_sess(&reg, 15030);
    let mut fut_old = Box::pin(complete_login_exchange_locked(
        &repo,
        &tr_old,
        &endpoints,
        &reg,
        &sess_l,
        "c-o",
        None,
        now + 960,
    ));
    tokio::select! {
        _ = ent_l.notified() => {}
        _ = &mut fut_old => panic!("older login finished early"),
    }
    let (bn_win, bn_new) = complete_login_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-bn-new", "1//bn-new", 3600),
            uinfo_ok("brandnew@example.invalid"),
        ]),
        &endpoints,
        &reg,
        &mk_auth_sess(&reg, 15031),
        "c-n",
        None,
        now + 961,
    )
    .await
    .unwrap();
    assert!(bn_new && bn_win.token.refresh_token == "1//bn-new");
    rel_l.notify_one();
    assert_eq!(
        fut_old.await.unwrap_err().error_code,
        "superseded_authorization"
    );
    let bn_after = repo.read_account_unchecked(&bn_win.id).unwrap();
    assert!(repo
        .account_has_superseded_rt(&bn_after, "1//bn-old")
        .unwrap());

    let saved_foreign = fs::read(paths.account_file(&foreign_acc.id)).unwrap();
    fs::write(paths.account_file(&foreign_acc.id), b"{corrupt").unwrap();
    assert!(complete_login_exchange_locked(
        &repo,
        &MockTransport::from_queue([
            tok_resp("at-surv-c", "1//surv-corrupt", 3600),
            uinfo_ok("surv@example.invalid")
        ]),
        &endpoints,
        &reg,
        &mk_auth_sess(&reg, 15032),
        "c-s",
        None,
        now + 970,
    )
    .await
    .is_err());
    assert!(repo
        .list_valid_pending_auth_lossy()
        .iter()
        .any(|p| p.token.refresh_token == "1//surv-corrupt"));
    fs::write(paths.account_file(&foreign_acc.id), saved_foreign).unwrap();
    fs::set_permissions(
        paths.account_file(&foreign_acc.id),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        resume_pending_auth_records(
            &repo,
            &MockTransport::from_queue([uinfo_ok("surv@example.invalid")]),
            &endpoints,
            &reg,
            now + 971
        )
        .await
        .unwrap()
        .resumed_accounts
        .len(),
        1
    );

    let mut spill = bn_after;
    spill.previous_refresh_token_digests = (0..MAX_PREVIOUS_RT_DIGESTS)
        .map(|i| format!("{i:064x}"))
        .collect();
    repo.with_write_lock(|tx| tx.save_account(&spill)).unwrap();
    let staged = PendingAuthRecord {
        schema_version: 1,
        id: "pend-save-guard".into(),
        flow: PendingAuthFlow::Reauthorize {
            target_account_id: spill.id.clone(),
        },
        token: make_acc(
            "tmp",
            "brandnew@example.invalid",
            "1//sup-keep",
            now + 3600,
            now,
        )
        .token,
        auth_seq: 1,
        email_mismatch: false,
        input_rt_digest: None,
        custom_label: None,
        created_at: now,
    };
    let fp = staged.cas_fingerprint();
    repo.with_write_lock(|tx| tx.save_pending_auth(&staged))
        .unwrap();
    let _ = fs::remove_dir_all(paths.token_lineage_dir());
    fs::write(paths.token_lineage_dir(), b"block").unwrap();
    assert!(repo
        .with_write_lock(|tx| tx.absorb_superseded_pending_into_account_cas(
            "pend-save-guard",
            &fp,
            &spill.id,
            None,
            &[]
        ))
        .is_err());
    assert!(paths.pending_auth_file("pend-save-guard").exists());
    fs::remove_file(paths.token_lineage_dir()).unwrap();
}

#[test]
fn cli_defaults_token_parser_builtin_client_and_order_contract() {
    let h = IsolatedHarness::new();
    let repo = StoreRepository::new(h.paths());
    let now = 1_800_010_000i64;

    assert_eq!(DEFAULT_QUOTA_MAX_AGE_SECS, 3600);

    // 1. Unpooled `gemini-4-carbon-high` and `-disabled` models never pollute shared Gemini or evaluate as Known
    let mut obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
    obs.quota_groups = Some(vec![
        agy_switch_cli::domain::quota::QuotaGroup {
            display_name: "Gemini Models".into(),
            description: Some("Models within this group: gemini-3.1-pro".into()),
            buckets: vec![
                agy_switch_cli::domain::quota::QuotaBucket {
                    bucket_id: "gemini-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 0.64,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-07T00:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
                agy_switch_cli::domain::quota::QuotaBucket {
                    bucket_id: "gemini-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.90,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-01T05:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
            ],
        },
        agy_switch_cli::domain::quota::QuotaGroup {
            display_name: "Gemini 4 Carbon".into(),
            description: None,
            buckets: vec![
                agy_switch_cli::domain::quota::QuotaBucket {
                    bucket_id: "gemini-carbon-wtu-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 0.41,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-07T00:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
                agy_switch_cli::domain::quota::QuotaBucket {
                    bucket_id: "gemini-carbon-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.80,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-01T05:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
            ],
        },
    ]);
    assert_eq!(
        evaluate_quota_observation(&obs, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        agy_switch_cli::domain::quota::QuotaEval::Known {
            remaining_percentage: 64.0
        }
    );
    assert!(matches!(
        evaluate_quota_observation(
            &obs,
            "gemini-4-carbon-high",
            now,
            DEFAULT_QUOTA_MAX_AGE_SECS
        ),
        agy_switch_cli::domain::quota::QuotaEval::Unknown { .. }
    ));
    assert!(matches!(
        evaluate_quota_observation(
            &obs,
            "gemini-4-hydrogen-disabled",
            now,
            DEFAULT_QUOTA_MAX_AGE_SECS
        ),
        agy_switch_cli::domain::quota::QuotaEval::Unknown { .. }
    ));

    // 2. Multi-line batch refresh_token parser with inline `# label` comments AND literal `#` without space
    let parsed_batch = agy_switch_cli::cli::secret_input::parse_token_lines_from_text(
        "\n# comment line\n1//synthetic_tok_a  # Work Account\n1//synthetic#literal_b\n\n",
        "test",
    )
    .unwrap();
    assert_eq!(
        parsed_batch,
        vec![
            (
                "1//synthetic_tok_a".to_string(),
                Some("Work Account".to_string())
            ),
            ("1//synthetic#literal_b".to_string(), None),
        ]
    );

    // 3. Builtin OAuth client key in `config.json` (`antigravity_enterprise`) produces zero warnings,
    //    and incomplete `accounts list --order` reports the unified `accounts list --order` command name.
    let acc1 = make_acc(
        "acc-inc-1",
        "inc1@example.invalid",
        "1//RT_INC_1",
        now + 7200,
        now,
    );
    let acc2 = make_acc(
        "acc-inc-2",
        "inc2@example.invalid",
        "1//RT_INC_2",
        now + 7200,
        now,
    );
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1, true, now)?;
        tx.upsert_account(acc2, false, now)
    })
    .unwrap();

    let cfg_path = h.paths().config_file();
    fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "oauth": {
                "active_client_key": "antigravity_enterprise",
                "required_scopes": ["openid", "https://www.googleapis.com/auth/cloud-platform"],
                "clients": []
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded_reg = OAuthClientRegistry::load(&h.paths()).unwrap();
    assert!(
        loaded_reg.warnings().is_empty(),
        "expected zero warnings for antigravity_enterprise, got: {:?}",
        loaded_reg.warnings()
    );

    let order_err = repo
        .with_write_lock(|tx| tx.reorder_accounts(vec!["acc-inc-1".to_string()], now + 3))
        .unwrap_err();
    assert_eq!(order_err.exit_code, ExitCode::InvalidUsageOrAmbiguous);
    assert!(
        order_err
            .message
            .contains("`accounts list --order` requires every saved account exactly once"),
        "unexpected error message: {}",
        order_err.message
    );
    assert!(!order_err.message.contains("`accounts order`"));
}
