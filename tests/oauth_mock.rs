mod common;

use agy_switch_cli::domain::account::{AccountRecord, DisableReasonCode};
use agy_switch_cli::domain::quota::{QuotaBucket, QuotaGroup};
use agy_switch_cli::domain::token::TokenRecord;
use agy_switch_cli::error::ExitCode;
use agy_switch_cli::oauth::flow::{
    bind_loopback_listener, build_authorization_session, wait_for_loopback_callback,
    GOOGLE_AUTH_URL,
};
use agy_switch_cli::oauth::refresh::{
    complete_reauthorize_exchange_locked, exchange_authorization_code,
};
use agy_switch_cli::oauth::registry::OAuthClientRegistry;
use agy_switch_cli::paths::HeadlessPaths;
use agy_switch_cli::quota::official_cli::{
    refresh_active_slot_quota_with_runner, OfficialCliQuotaError, OfficialCliQuotaRunner,
    OfficialCliUsageOutcome,
};
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend};
use agy_switch_cli::session::payload::serialize_session_payload;
use agy_switch_cli::store::repository::StoreRepository;
use agy_switch_cli::transport::client::RequestBody;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::{fast_oauth_endpoints, run_isolated_subtest, MockTransport};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn new_repo(tmp: &std::path::Path) -> StoreRepository {
    let paths = HeadlessPaths::with_explicit(tmp.join("home"), tmp.join("data"), tmp.join("cache"));
    StoreRepository::new(paths)
}

#[tokio::test]
async fn loopback_oauth_ignores_stray_requests_verifies_pkce_s256_and_records_true_scopes() {
    let reg = OAuthClientRegistry::parse_from_raw(
        Some("custom_cli|cid-123|csec-456|Custom CLI"),
        Some("custom_cli"),
    );
    let client = reg.select_for_login(Some("custom_cli")).unwrap();
    let (listener, port) = bind_loopback_listener(None).await.unwrap();
    let session = build_authorization_session(client, port, GOOGLE_AUTH_URL).unwrap();
    let expected_state = session.state.clone();

    let driver = tokio::spawn(async move {
        // 1. Idle preconnect EOF -> must be ignored without closing listener
        let s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(s1);

        // 2. Unrelated `/favicon.ico` -> 404, listener stays alive
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s2.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let _ = s2.read(&mut buf).await;

        // 3. Wrong `state` parameter -> 400, listener stays alive for legitimate browser redirect
        let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s3.write_all(
            b"GET /oauth-callback?code=wrong&state=spoofed HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = s3.read(&mut buf).await;

        // 4. Legitimate callback with matching single `state`
        let mut s4 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "GET /oauth-callback?code=AUTH_CODE_OK&state={expected_state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        s4.write_all(req.as_bytes()).await.unwrap();
        let n = s4.read(&mut buf).await.unwrap();
        let reply = String::from_utf8_lossy(&buf[..n]);
        assert!(reply.starts_with("HTTP/1.1 200 OK"));
    });

    let code = wait_for_loopback_callback(listener, &session.state, Duration::from_secs(5))
        .await
        .unwrap();
    driver.await.unwrap();
    assert_eq!(code, "AUTH_CODE_OK");

    // Verify `exchange_authorization_code` sends exact PKCE `code_verifier` matching `code_challenge`
    let expected_challenge = session.code_challenge.clone();
    let mock = MockTransport::from_handler(move |req| {
        let RequestBody::Form(ref pairs) = req.body else {
            panic!("expected form body");
        };
        let map: HashMap<_, _> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(map.get("client_id"), Some(&"cid-123"));
        assert_eq!(map.get("code"), Some(&"AUTH_CODE_OK"));
        let verifier = *map
            .get("code_verifier")
            .expect("missing PKCE code_verifier");
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(computed, expected_challenge);

        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.pkce_ok",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//pkce_rt",
                "scope": "openid https://www.googleapis.com/auth/userinfo.email"
            }),
        ))
    });

    let token = exchange_authorization_code(
        &mock,
        &fast_oauth_endpoints(),
        &session,
        &code,
        1_800_000_000,
    )
    .await
    .unwrap();

    assert_eq!(token.oauth_client_key.as_deref(), Some("custom_cli"));
    assert_eq!(
        token.granted_scopes,
        Some(vec![
            "https://www.googleapis.com/auth/userinfo.email".to_string(),
            "openid".to_string()
        ])
    );
}

#[tokio::test]
async fn validation_required_403_marks_blocked_hides_url_clears_on_200_and_merges_legacy_email() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = new_repo(tmp.path());
    let now = 1_800_000_000i64;

    // 1. Legacy account imported with `oauth_client_key: None`, then re-upserted with `Some("antigravity_enterprise")`
    //    and a NEW refresh_token -> MUST merge into existing account rather than creating duplicate email!
    let legacy = AccountRecord::new(
        "acc-leg".into(),
        "user@example.invalid".into(),
        TokenRecord {
            access_token: "ya29.leg".into(),
            refresh_token: "1//OLD_LEG_RT".into(),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        },
        now,
    );
    let fresh_login = AccountRecord::new(
        "acc-new-uuid".into(),
        "USER@example.invalid".into(),
        TokenRecord {
            access_token: "ya29.fresh".into(),
            refresh_token: "1//NEW_LOGIN_RT".into(),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: Some("antigravity_enterprise".into()),
            granted_scopes: Some(vec![
                "openid".into(),
                "https://www.googleapis.com/auth/cloud-platform".into(),
            ]),
            project_id: None,
            is_gcp_tos: true,
        },
        now + 1,
    );
    repo.with_write_lock(|tx| {
        let (_, created1) = tx.upsert_account(legacy, true, now)?;
        assert!(created1);
        let (merged, created2) = tx.upsert_account(fresh_login, true, now + 1)?;
        assert!(
            !created2,
            "Re-login must merge into legacy record instead of duplicating email"
        );
        assert_eq!(merged.id, "acc-leg");
        assert_eq!(merged.token.refresh_token, "1//NEW_LOGIN_RT");
        Ok(())
    })
    .unwrap();
    assert_eq!(repo.read_snapshot().unwrap().accounts.len(), 1);

    // 2. Official CLI `ValidationBlocked` sets `validation_blocked = true` and hides `validation_url` from DTOs
    struct StaticOfficialRunner(OfficialCliUsageOutcome);
    impl OfficialCliQuotaRunner for StaticOfficialRunner {
        fn query_active_usage<'a>(
            &'a self,
            _paths: &'a HeadlessPaths,
            _explicit_file_backend: bool,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<OfficialCliUsageOutcome, OfficialCliQuotaError>,
                    > + Send
                    + 'a,
            >,
        > {
            let out = self.0.clone();
            Box::pin(async move { Ok(out) })
        }
    }

    let backend = FileSessionBackend;
    let active_rec = repo.read_account_unchecked("acc-leg").unwrap();
    std::fs::create_dir_all(&repo.paths().active_slot_dir).unwrap();
    backend
        .write_slot(
            repo.paths(),
            &serialize_session_payload(&active_rec.token).unwrap(),
        )
        .unwrap();

    let runner_blocked = StaticOfficialRunner(OfficialCliUsageOutcome::ValidationBlocked {
        reason: "Verify your account to continue (VALIDATION_REQUIRED)".into(),
    });
    let blocked = refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_blocked,
        true,
        Some("acc-leg"),
        now + 2,
    )
    .await
    .unwrap()
    .account;
    assert!(blocked.validation_blocked);
    let dto_json = serde_json::to_string(
        &agy_switch_cli::cli::dto::AccountViewDto::from_record_at(&blocked, true, now + 2),
    )
    .unwrap();
    assert!(!dto_json.contains("validation_url"));

    // 3. Subsequent clean Official CLI `/usage` response automatically clears `validation_blocked`!
    let runner_ok = StaticOfficialRunner(OfficialCliUsageOutcome::Quota {
        description: None,
        groups: vec![QuotaGroup {
            display_name: "Gemini Models".into(),
            description: Some("Models within this group: gemini-3.1-pro".into()),
            buckets: vec![
                QuotaBucket {
                    bucket_id: "gemini-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.9,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-01T00:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
                QuotaBucket {
                    bucket_id: "gemini-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 0.9,
                    remaining_fraction_known: Some(true),
                    reset_time: "2099-01-07T00:00:00Z".into(),
                    display_name: None,
                    description: None,
                },
            ],
        }],
    });
    let cleared = refresh_active_slot_quota_with_runner(
        &repo,
        &backend,
        &runner_ok,
        true,
        Some("acc-leg"),
        now + 10,
    )
    .await
    .unwrap()
    .account;
    assert!(!cleared.validation_blocked);
    assert!(cleared.validation_url.is_none());
}

#[tokio::test]
async fn scope_reauth_required_is_set_on_missing_known_scopes_and_upstream_insufficient_scope() {
    if std::env::var_os("AGY_SUBTEST_SCOPE_REAUTH").is_none() {
        run_isolated_subtest(
            "scope_reauth_required_is_set_on_missing_known_scopes_and_upstream_insufficient_scope",
            "AGY_SUBTEST_SCOPE_REAUTH",
            &[],
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = new_repo(tmp.path());
    let now = 1_800_000_000i64;

    // 0. Default `OAuthClientRegistry` (with ZERO `config.json`!) MUST require `cloud-platform` when `granted_scopes` is `Some(...)`!
    let default_reg = OAuthClientRegistry::load(repo.paths()).unwrap();
    let acc_missing_cp = AccountRecord::new(
        "acc-missing-cp".into(),
        "nocp@example.invalid".into(),
        TokenRecord {
            access_token: "ya29.only_openid".into(),
            refresh_token: "1//ONLY_OPENID_RT".into(),
            expires_in: 7200,
            expiry_timestamp: now + 7200,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: Some("antigravity_enterprise".into()),
            granted_scopes: Some(vec![
                "openid".into(),
                "https://www.googleapis.com/auth/userinfo.email".into(),
            ]),
            project_id: None,
            is_gcp_tos: true,
        },
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(acc_missing_cp, true, now))
        .unwrap();
    let acc_cp = repo.read_account_unchecked("acc-missing-cp").unwrap();
    assert!(default_reg
        .missing_required_scopes(&acc_cp.token)
        .iter()
        .any(|s| s.contains("cloud-platform")));

    // Write `config.json` requiring `aicode` scope on a custom client profile (Blueprint §4.1)
    std::fs::create_dir_all(&repo.paths().data_dir).unwrap();
    std::fs::write(
        repo.paths().config_file(),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "oauth": {
                "active_client_key": "custom_agy_v2",
                "clients": [{
                    "key": "custom_agy_v2",
                    "client_id": "cid-v2.apps.googleusercontent.com",
                    "client_secret": "GOCSPX-v2-secret-never-leaked",
                    "label": "Custom Agy v2",
                    "request_scopes": [
                        "openid",
                        "https://www.googleapis.com/auth/cloud-platform",
                        "https://www.googleapis.com/auth/aicode"
                    ],
                    "required_scopes": [
                        "openid",
                        "https://www.googleapis.com/auth/cloud-platform",
                        "https://www.googleapis.com/auth/aicode"
                    ]
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let reg = OAuthClientRegistry::load(repo.paths()).unwrap();
    assert_eq!(reg.select_for_login(None).unwrap().key, "custom_agy_v2");

    // 1. Legacy account whose refresh returns a ROTATED refresh_token, but granted `scope` lacks `aicode`!
    //    RFC 6749 §6: refresh cannot upgrade scopes -> MUST save rotated refresh_token AND mark `ScopeReauthRequired`!
    let acc_legacy_scope = AccountRecord::new(
        "acc-scope-known".into(),
        "scope1@example.invalid".into(),
        TokenRecord {
            access_token: "ya29.expired".into(),
            refresh_token: "1//OLD_SCOPE_RT".into(),
            expires_in: 60,
            expiry_timestamp: now - 10,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: Some("custom_agy_v2".into()),
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        },
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(acc_legacy_scope, true, now))
        .unwrap();

    let mock_narrow_scope = MockTransport::from_queue([Ok(MockTransport::json_response(
        200,
        json!({
            "access_token": "ya29.new_narrow_at",
            "expires_in": 3600,
            "token_type": "Bearer",
            "refresh_token": "1//ROTATED_SCOPE_RT_PRESERVED",
            "scope": "openid https://www.googleapis.com/auth/cloud-platform"
        }),
    ))]);

    let err_known = agy_switch_cli::oauth::refresh::bootstrap_and_persist_refresh_token(
        &repo,
        &mock_narrow_scope,
        &fast_oauth_endpoints(),
        &reg,
        "1//OLD_SCOPE_RT",
        Some("custom_agy_v2"),
        None,
        now,
    )
    .await
    .unwrap_err();
    assert_eq!(err_known.exit_code, ExitCode::AuthOrClientError);
    assert_eq!(err_known.error_code, "scope_reauth_required");
    let saved1 = repo.read_account_unchecked("acc-scope-known").unwrap();
    assert_eq!(saved1.token.refresh_token, "1//ROTATED_SCOPE_RT_PRESERVED");
    assert!(saved1.disabled);
    assert_eq!(
        saved1.disabled_code,
        Some(DisableReasonCode::ScopeReauthRequired)
    );

    // 2. `auth reauthorize` (`complete_reauthorize_exchange_locked`):
    //    - If user still leaves required `aicode` unchecked on consent screen, MUST save newly issued
    //      `refresh_token`, keep `disabled = true` + `ScopeReauthRequired`, and fail with exit code 6!
    //    - Once user approves all required scopes, clears `disabled` cleanly!
    let custom_client = reg.select_for_login(Some("custom_agy_v2")).unwrap();
    let reauth_session =
        build_authorization_session(custom_client, 54545, GOOGLE_AUTH_URL).unwrap();
    let existing_scope_acc = repo.read_account_unchecked("acc-scope-known").unwrap();

    let mock_reauth_incomplete = MockTransport::from_queue([
        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.reauth_still_narrow",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//REAUTH_STILL_NARROW_RT_SAVED",
                "scope": "openid https://www.googleapis.com/auth/cloud-platform"
            }),
        )),
        Ok(MockTransport::json_response(
            200,
            json!({"email": "scope1@example.invalid", "name": "Scope One"}),
        )),
    ]);

    let reauth_err = complete_reauthorize_exchange_locked(
        &repo,
        &mock_reauth_incomplete,
        &fast_oauth_endpoints(),
        &reg,
        &existing_scope_acc,
        &reauth_session,
        "4/reauth-incomplete-code",
        now + 20,
    )
    .await
    .unwrap_err();
    assert_eq!(reauth_err.exit_code, ExitCode::AuthOrClientError);
    assert_eq!(reauth_err.error_code, "scope_reauth_required");
    let still_disabled = repo.read_account_unchecked("acc-scope-known").unwrap();
    assert!(
        still_disabled.disabled,
        "Reauthorization missing required scope MUST NOT re-enable account!"
    );
    assert_eq!(
        still_disabled.disabled_code,
        Some(DisableReasonCode::ScopeReauthRequired)
    );
    assert_eq!(
        still_disabled.token.refresh_token,
        "1//REAUTH_STILL_NARROW_RT_SAVED"
    );

    let mock_reauth_full = MockTransport::from_queue([
        Ok(MockTransport::json_response(
            200,
            json!({
                "access_token": "ya29.reauth_full_ok",
                "expires_in": 3600,
                "token_type": "Bearer",
                "refresh_token": "1//REAUTH_FULL_OK_RT",
                "scope": "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/aicode"
            }),
        )),
        Ok(MockTransport::json_response(
            200,
            json!({"email": "scope1@example.invalid", "name": "Scope One"}),
        )),
    ]);

    let reauthed = complete_reauthorize_exchange_locked(
        &repo,
        &mock_reauth_full,
        &fast_oauth_endpoints(),
        &reg,
        &still_disabled,
        &reauth_session,
        "4/reauth-full-code",
        now + 30,
    )
    .await
    .unwrap();
    assert!(!reauthed.disabled);
    assert_eq!(reauthed.disabled_code, None);
    assert_eq!(reauthed.token.refresh_token, "1//REAUTH_FULL_OK_RT");
}

#[tokio::test]
async fn socks5h_remote_dns_config_file_proxy_no_proxy_and_loopback_bypass_work_end_to_end() {
    use agy_switch_cli::transport::client::{
        HttpRequest, HttpTransport, ReqwestTransport, TimeoutClass,
    };
    use agy_switch_cli::transport::proxy::ProxyMode;
    use tokio::net::TcpListener;

    if std::env::var_os("AGY_SUBTEST_SOCKS_E").is_some() {
        let http_port: u16 = std::env::var("AGY_SUBTEST_HTTP_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let env_mode = ProxyMode::resolve_with_config_and_warnings(None, None)
            .unwrap()
            .0;
        let env_transport = ReqwestTransport::build(env_mode).unwrap();
        let ok_env_resp = env_transport
            .execute(HttpRequest::get(
                format!("http://env-proxied.example.invalid:{http_port}/env"),
                TimeoutClass::StandardApi,
            ))
            .await
            .unwrap();
        assert_eq!(ok_env_resp.status, 200);
        let bypass_env_res = env_transport
            .execute(HttpRequest::get(
                format!("http://env-bypass.example.invalid:{http_port}/direct"),
                TimeoutClass::StandardApi,
            ))
            .await;
        assert!(bypass_env_res.is_err());
        return;
    }
    if std::env::var_os("AGY_SUBTEST_SOCKS_E2B").is_some() {
        let mixed_mode = ProxyMode::resolve_with_config_and_warnings(None, None)
            .unwrap()
            .0;
        assert!(ReqwestTransport::build(mixed_mode).is_ok());
        return;
    }
    if std::env::var_os("AGY_SUBTEST_SOCKS_MAIN").is_none() {
        run_isolated_subtest(
            "socks5h_remote_dns_config_file_proxy_no_proxy_and_loopback_bypass_work_end_to_end",
            "AGY_SUBTEST_SOCKS_MAIN",
            &[],
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let repo = new_repo(tmp.path());
    std::fs::create_dir_all(&repo.paths().data_dir).unwrap();

    // 1. Spawn a local mock HTTP server on `127.0.0.1:0`
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let first_line = String::from_utf8_lossy(&req_buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = format!("{{\"seen\":\"{first_line}\"}}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });

    // 2. Spawn a local RFC 1928 SOCKS5 server on `127.0.0.1:0` that records `(atyp, target_host, target_port)`
    //    and relays all proxied streams to our local `127.0.0.1:http_port` server!
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let observed_socks: Arc<Mutex<Vec<(u8, String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_clone = observed_socks.clone();

    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = socks_listener.accept().await else {
                break;
            };
            let obs = obs_clone.clone();
            tokio::spawn(async move {
                // Greeting: [VER=0x05, NMETHODS, METHODS...]
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Reply: [0x05, 0x00 (NO AUTH)]
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                // Request: [VER=0x05, CMD=0x01, RSV=0x00, ATYP]
                let mut req_head = [0u8; 4];
                if client.read_exact(&mut req_head).await.is_err()
                    || req_head[0] != 0x05
                    || req_head[1] != 0x01
                {
                    return;
                }
                let atyp = req_head[3];
                let host = match atyp {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut domain).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&domain).into_owned()
                    }
                    0x04 => {
                        let mut ip6 = [0u8; 16];
                        if client.read_exact(&mut ip6).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip6).to_string()
                    }
                    _ => return,
                };
                let mut port_bytes = [0u8; 2];
                if client.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let dst_port = u16::from_be_bytes(port_bytes);
                obs.lock().unwrap().push((atyp, host, dst_port));

                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", http_port)).await else {
                    return;
                };
                // Reply SUCCEEDED: [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    // 3. Configure `<data_dir>/config.json` with `network.proxy_url = socks5h://...` and `network.no_proxy`!
    std::fs::write(
        repo.paths().config_file(),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "network": {
                "proxy_url": format!("socks5h://127.0.0.1:{socks_port}"),
                "no_proxy": "bypassed-via-config.example.invalid"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = repo.read_config().unwrap();
    let proxy_mode = ProxyMode::resolve_with_config_and_warnings(None, Some(&cfg.network))
        .unwrap()
        .0;
    let transport = ReqwestTransport::build(proxy_mode).unwrap();

    // A. Request to an unresolvable `.invalid` domain succeeds via `socks5h://` remote DNS (`ATYP == 0x03`)!
    let remote_resp = transport
        .execute(HttpRequest::get(
            format!("http://remote-dns-only.example.invalid:{http_port}/proxied-check"),
            TimeoutClass::StandardApi,
        ))
        .await
        .unwrap();
    assert_eq!(remote_resp.status, 200);
    {
        let log = observed_socks.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(
            log[0],
            (
                0x03,
                "remote-dns-only.example.invalid".to_string(),
                http_port
            ),
            "socks5h:// MUST send ATYP=0x03 domain name to proxy without local DNS lookup!"
        );
    }

    // B. Loopback URLs (`127.0.0.1` and `localhost`) MUST bypass SOCKS5 proxy completely!
    for loop_url in [
        format!("http://127.0.0.1:{http_port}/oauth-callback"),
        format!("http://localhost:{http_port}/oauth-callback"),
    ] {
        let loop_resp = transport
            .execute(HttpRequest::get(loop_url, TimeoutClass::StandardApi))
            .await
            .unwrap();
        assert_eq!(loop_resp.status, 200);
    }
    assert_eq!(
        observed_socks.lock().unwrap().len(),
        1,
        "Loopback requests MUST NEVER traverse the SOCKS5 proxy!"
    );

    // C. Host matching `no_proxy` bypasses the SOCKS5 proxy (fails local DNS for `.invalid` with 0 SOCKS5 hits)
    let bypass_res = transport
        .execute(HttpRequest::get(
            format!("http://bypassed-via-config.example.invalid:{http_port}/direct"),
            TimeoutClass::StandardApi,
        ))
        .await;
    assert!(bypass_res.is_err());
    assert_eq!(
        observed_socks.lock().unwrap().len(),
        1,
        "NO_PROXY matching host MUST bypass the SOCKS5 proxy!"
    );

    // D. CLI `--proxy direct` overrides `config.json` `network.proxy_url`
    assert_eq!(
        ProxyMode::resolve_with_config_and_warnings(Some("direct"), Some(&cfg.network))
            .unwrap()
            .0,
        ProxyMode::Direct
    );

    // E. Standard `ALL_PROXY=socks5h://...` + `NO_PROXY=env-bypass.example.invalid` env vars
    //    route non-bypassed domains via remote DNS (`ATYP == 0x03`) and bypass `NO_PROXY` hosts!
    let http_port_str = http_port.to_string();
    let socks_proxy_url = format!("socks5h://127.0.0.1:{socks_port}");
    {
        let hp = http_port_str.clone();
        let sp = socks_proxy_url.clone();
        tokio::task::spawn_blocking(move || {
            run_isolated_subtest(
                "socks5h_remote_dns_config_file_proxy_no_proxy_and_loopback_bypass_work_end_to_end",
                "AGY_SUBTEST_SOCKS_E",
                &[
                    ("AGY_SUBTEST_HTTP_PORT", OsStr::new(&hp)),
                    ("ALL_PROXY", OsStr::new(&sp)),
                    ("NO_PROXY", OsStr::new("env-bypass.example.invalid")),
                ],
            );
        })
        .await
        .unwrap();
    }
    assert_eq!(
        observed_socks.lock().unwrap().len(),
        2,
        "NO_PROXY env host MUST bypass SOCKS5 proxy!"
    );
    assert_eq!(
        observed_socks.lock().unwrap()[1],
        (0x03, "env-proxied.example.invalid".to_string(), http_port)
    );

    let bare_https_proxy = format!("127.0.0.1:{http_port}");
    {
        let bp = bare_https_proxy.clone();
        tokio::task::spawn_blocking(move || {
            run_isolated_subtest(
                "socks5h_remote_dns_config_file_proxy_no_proxy_and_loopback_bypass_work_end_to_end",
                "AGY_SUBTEST_SOCKS_E2B",
                &[
                    ("HTTPS_PROXY", OsStr::new(&bp)),
                    ("ALL_PROXY", OsStr::new("pac+http://127.0.0.1/wpad.dat")),
                ],
            );
        })
        .await
        .unwrap();
    }

    // F. Authenticated RFC 1929 `socks5h://user:pass@127.0.0.1:<port>`:
    //    verifies username/password subnegotiation (`METHOD=0x02`, `VER=0x01`), `ATYP=0x03` remote DNS,
    //    and zero proxy-password leak when auth fails!
    let auth_socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_socks_port = auth_socks_listener.local_addr().unwrap().port();
    type SeenAuthEntry = (String, String, u8, String);
    let seen_auth: Arc<Mutex<Vec<SeenAuthEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_auth_c = seen_auth.clone();
    let auth_socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = auth_socks_listener.accept().await else {
                break;
            };
            let sa = seen_auth_c.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() || !methods.contains(&0x02) {
                    let _ = client.write_all(&[0x05, 0xFF]).await;
                    return;
                }
                if client.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }
                // RFC 1929: [VER=0x01, ULEN, UNAME..., PLEN, PASSWD...]
                let mut sub_hdr = [0u8; 2];
                if client.read_exact(&mut sub_hdr).await.is_err() || sub_hdr[0] != 0x01 {
                    return;
                }
                let mut uname = vec![0u8; sub_hdr[1] as usize];
                if client.read_exact(&mut uname).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if client.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut passwd = vec![0u8; plen[0] as usize];
                if client.read_exact(&mut passwd).await.is_err() {
                    return;
                }
                let u_str = String::from_utf8_lossy(&uname).into_owned();
                let p_str = String::from_utf8_lossy(&passwd).into_owned();
                if u_str != "socksuser" || p_str != "PROXY_PASS_SECRET_777" {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if client.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }
                let mut req_head = [0u8; 4];
                if client.read_exact(&mut req_head).await.is_err() || req_head[3] != 0x03 {
                    return;
                }
                let mut dlen = [0u8; 1];
                if client.read_exact(&mut dlen).await.is_err() {
                    return;
                }
                let mut dom = vec![0u8; dlen[0] as usize];
                if client.read_exact(&mut dom).await.is_err() {
                    return;
                }
                let mut pbytes = [0u8; 2];
                if client.read_exact(&mut pbytes).await.is_err() {
                    return;
                }
                sa.lock().unwrap().push((
                    u_str,
                    p_str,
                    req_head[3],
                    String::from_utf8_lossy(&dom).into_owned(),
                ));
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", http_port)).await else {
                    return;
                };
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let auth_ok_mode = ProxyMode::resolve_with_config_and_warnings(
        Some(&format!(
            "socks5h://socksuser:PROXY_PASS_SECRET_777@127.0.0.1:{auth_socks_port}"
        )),
        None,
    )
    .unwrap()
    .0;
    let auth_ok_transport = ReqwestTransport::build(auth_ok_mode).unwrap();
    let auth_resp = auth_ok_transport
        .execute(HttpRequest::get(
            format!("http://rfc1929-remote.example.invalid:{http_port}/auth-ok"),
            TimeoutClass::StandardApi,
        ))
        .await
        .unwrap();
    assert_eq!(auth_resp.status, 200);
    assert_eq!(
        seen_auth.lock().unwrap().as_slice(),
        &[(
            "socksuser".to_string(),
            "PROXY_PASS_SECRET_777".to_string(),
            0x03,
            "rfc1929-remote.example.invalid".to_string(),
        )]
    );

    let auth_bad_mode = ProxyMode::resolve_with_config_and_warnings(
        Some(&format!(
            "socks5h://socksuser:WRONG_SECRET_DO_NOT_LEAK@127.0.0.1:{auth_socks_port}"
        )),
        None,
    )
    .unwrap()
    .0;
    let auth_bad_transport = ReqwestTransport::build(auth_bad_mode).unwrap();
    let auth_err = auth_bad_transport
        .execute(HttpRequest::get(
            format!("http://rfc1929-remote.example.invalid:{http_port}/auth-fail"),
            TimeoutClass::StandardApi,
        ))
        .await
        .unwrap_err();
    assert!(
        !auth_err.message.contains("WRONG_SECRET_DO_NOT_LEAK"),
        "Transport error leaked proxy password: {}",
        auth_err.message
    );

    auth_socks_task.abort();
    socks_task.abort();
    http_task.abort();
}

#[tokio::test]
async fn synthetic_accounts_add_from_local_reads_agy_slot_and_rejects_symlinks() {
    use agy_switch_cli::oauth::refresh::bootstrap_and_persist_refresh_token;
    use agy_switch_cli::session::backend::{read_local_active_session_token, FileSessionBackend};
    use base64::engine::general_purpose::STANDARD;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let repo = new_repo(tmp.path());
    let paths = repo.paths().clone();
    let backend = FileSessionBackend;

    // 1. Missing `antigravity-oauth-token` (even if `jetski-standalone-oauth-token` exists) -> AccountNotFound (exit 3)
    let gemini_dir = paths.home_dir.join(".gemini");
    std::fs::create_dir_all(&gemini_dir).unwrap();
    let standalone_path = gemini_dir.join("jetski-standalone-oauth-token");
    std::fs::write(
        &standalone_path,
        r#"{"token":{"refresh_token":"1//ignored"}}"#,
    )
    .unwrap();
    let err_missing = read_local_active_session_token(&paths, &backend).unwrap_err();
    assert_eq!(err_missing.exit_code, ExitCode::AccountNotFound);

    // 2. Official `~/.gemini/antigravity-cli/antigravity-oauth-token` (including `go-keyring-base64:` prefix) works
    std::fs::create_dir_all(&paths.active_slot_dir).unwrap();
    let agy_json = r#"{"token":{"access_token":"ya29.agy","token_type":"Bearer","refresh_token":"1//synthetic-agy-local-rt","expiry":"2099-01-01T00:00:00Z"},"auth_method":"consumer"}"#;
    let b64_payload = format!("go-keyring-base64:{}", STANDARD.encode(agy_json));
    std::fs::write(&paths.active_slot_file, b64_payload).unwrap();
    std::fs::set_permissions(
        &paths.active_slot_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let (tok_agy, src_agy) = read_local_active_session_token(&paths, &backend).unwrap();
    let rt_agy = tok_agy.refresh_token;
    assert_eq!(src_agy, "agy_session_file");
    assert_eq!(rt_agy, "1//synthetic-agy-local-rt");

    // Verify end-to-end bootstrap + persistence with MockTransport
    let transport = MockTransport::from_handler(|req| {
        if req.url.ends_with("/token") {
            Ok(MockTransport::json_response(
                200,
                json!({
                    "access_token": "ya29.fresh-from-local",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email"
                }),
            ))
        } else {
            Ok(MockTransport::json_response(
                200,
                json!({
                    "email": "alice@example.com",
                    "name": "Alice Local"
                }),
            ))
        }
    });
    let registry = OAuthClientRegistry::parse_from_raw(None, None);
    let (saved, created) = bootstrap_and_persist_refresh_token(
        &repo,
        &transport,
        &fast_oauth_endpoints(),
        &registry,
        &rt_agy,
        None,
        Some("local-main"),
        1_800_000_000,
    )
    .await
    .unwrap();
    assert!(created);
    assert_eq!(saved.email, "alice@example.com");
    assert_eq!(saved.custom_label.as_deref(), Some("local-main"));

    // 3. Symlinked `antigravity-oauth-token` MUST be rejected
    std::fs::remove_file(&paths.active_slot_file).unwrap();
    std::os::unix::fs::symlink(&standalone_path, &paths.active_slot_file).unwrap();
    assert!(read_local_active_session_token(&paths, &backend).is_err());
}

#[tokio::test]
async fn unwritable_pending_dir_returns_exit_7_short_circuits_resume_and_warns_bad_env_proxy() {
    use agy_switch_cli::domain::account::{
        PendingAuthFlow, PendingAuthRecord, STORE_SCHEMA_VERSION,
    };
    use agy_switch_cli::oauth::refresh::{
        bootstrap_and_persist_refresh_token, resume_pending_auth_records,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let registry = OAuthClientRegistry::parse_from_raw(None, None);
    let now = 1_900_000_000i64;

    // 1. Unwritable `state/pending_auth` (chmod 0500) after `/token` exchange returns exit 7
    //    (`issued_token_unpersisted`) with `refresh_token_rotated: true` and zero secret echo.
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = new_repo(tmp.path());
        repo.with_write_lock(|_| Ok(())).unwrap();
        let pdir = repo.paths().pending_auth_dir();
        std::fs::set_permissions(&pdir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let transport = MockTransport::from_handler(|_req| {
            Ok(MockTransport::json_response(
                200,
                json!({
                    "access_token": "ya29.SUBPROC_AT_SECRET",
                    "refresh_token": "1//ROTATED_NEW_RT_SECRET_888",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email"
                }),
            ))
        });
        let post_err = bootstrap_and_persist_refresh_token(
            &repo,
            &transport,
            &fast_oauth_endpoints(),
            &registry,
            "1//ORIG_LOCAL_RT_SECRET_777",
            None,
            None,
            now,
        )
        .await
        .unwrap_err();
        let _ = std::fs::set_permissions(&pdir, std::fs::Permissions::from_mode(0o700));

        assert_eq!(post_err.exit_code, ExitCode::PartialCommitOrRecovery);
        assert_eq!(post_err.error_code, "issued_token_unpersisted");
        let err_line = post_err.to_json_line();
        assert!(!err_line.contains("ORIG_LOCAL_RT_SECRET_777"));
        assert!(!err_line.contains("ROTATED_NEW_RT_SECRET_888"));
        assert!(!err_line.contains("SUBPROC_AT_SECRET"));
        let parsed_err: serde_json::Value = serde_json::from_str(&err_line).unwrap();
        assert_eq!(parsed_err["exit_code"], 7);
        assert_eq!(parsed_err["details"]["refresh_token_rotated"], true);
    }

    // 2. `resume_pending_auth_records` with 2 expiring records and `chmod 0500` pending_auth stops
    //    immediately after the first exit-7 without refreshing the second record.
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = new_repo(tmp.path());
        repo.with_write_lock(|_| Ok(())).unwrap();
        let paths = repo.paths().clone();
        let make_pend = |id: &str, rt: &str| PendingAuthRecord {
            schema_version: STORE_SCHEMA_VERSION,
            id: id.into(),
            flow: PendingAuthFlow::AddToken,
            token: TokenRecord {
                access_token: format!("ya29.old-{id}"),
                refresh_token: rt.into(),
                expires_in: 3600,
                expiry_timestamp: now + 5,
                token_type: "Bearer".into(),
                id_token: None,
                oauth_client_key: Some("antigravity_enterprise".into()),
                granted_scopes: Some(vec![
                    "openid".into(),
                    "https://www.googleapis.com/auth/cloud-platform".into(),
                    "https://www.googleapis.com/auth/userinfo.email".into(),
                ]),
                project_id: None,
                is_gcp_tos: true,
            },
            email_mismatch: false,
            input_rt_digest: None,
            custom_label: None,
            created_at: now - 50,
        };
        for (id, rt) in [
            ("pend-01-ro", "1//PEND_01_RT"),
            ("pend-02-untouched", "1//PEND_02_RT"),
        ] {
            let p = paths.pending_auth_file(id);
            std::fs::write(&p, serde_json::to_vec_pretty(&make_pend(id, rt)).unwrap()).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::set_permissions(
            paths.pending_auth_dir(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let transport = MockTransport::from_handler(move |_req| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(MockTransport::json_response(
                200,
                json!({
                    "access_token": "ya29.rot-pend",
                    "refresh_token": "1//ROTATED_PEND_01",
                    "expires_in": 3600,
                    "token_type": "Bearer"
                }),
            ))
        });
        let rep =
            resume_pending_auth_records(&repo, &transport, &fast_oauth_endpoints(), &registry, now)
                .await
                .unwrap();
        let _ = std::fs::set_permissions(
            paths.pending_auth_dir(),
            std::fs::Permissions::from_mode(0o700),
        );

        let unp = rep.unpersisted_error.expect("expected unpersisted_error");
        assert_eq!(unp.exit_code, ExitCode::PartialCommitOrRecovery);
        assert_eq!(unp.error_code, "issued_token_unpersisted");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let pend2_raw =
            std::fs::read_to_string(paths.pending_auth_file("pend-02-untouched")).unwrap();
        assert!(pend2_raw.contains("1//PEND_02_RT"));
    }

    // 3. `complete_reauthorize_exchange_locked` persists `0600` pending BEFORE `userinfo`,
    //    cleans up after commit, and returns exit 7 on `chmod 0500` pending_auth without echoing secrets.
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = new_repo(tmp.path());
        let client = registry.select_for_login(None).unwrap();
        let session = build_authorization_session(client, 54546, GOOGLE_AUTH_URL).unwrap();
        let acc = AccountRecord::new(
            "acc-reauth-stage".into(),
            "alice@example.com".into(),
            TokenRecord {
                access_token: "ya29.orig".into(),
                refresh_token: "1//ORIG_REAUTH_RT".into(),
                expires_in: 3600,
                expiry_timestamp: now + 3600,
                token_type: "Bearer".into(),
                id_token: None,
                oauth_client_key: Some("antigravity_enterprise".into()),
                granted_scopes: Some(vec![
                    "openid".into(),
                    "https://www.googleapis.com/auth/cloud-platform".into(),
                    "https://www.googleapis.com/auth/userinfo.email".into(),
                ]),
                project_id: Some("proj-synth".into()),
                is_gcp_tos: true,
            },
            now,
        );
        repo.with_write_lock(|tx| tx.upsert_account(acc.clone(), true, now))
            .unwrap();

        let pending_dir = repo.paths().pending_auth_dir();
        let saw_staged = Arc::new(AtomicUsize::new(0));
        let saw_c = saw_staged.clone();
        let ok_transport = MockTransport::from_handler(move |req| {
            if req.url.contains("token") {
                Ok(MockTransport::json_response(
                    200,
                    json!({
                        "access_token": "ya29.reauth-ok-at",
                        "refresh_token": "1//REAUTH_ROTATED_RT",
                        "expires_in": 3600,
                        "token_type": "Bearer",
                        "scope": "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email"
                    }),
                ))
            } else {
                let staged_0600 = std::fs::read_dir(&pending_dir)
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|e| {
                        let s = e.file_name().to_string_lossy().into_owned();
                        s.starts_with("pend-") && s.ends_with(".json")
                    })
                    .filter(|e| {
                        std::fs::symlink_metadata(e.path())
                            .map(|m| m.is_file() && (m.permissions().mode() & 0o777) == 0o600)
                            .unwrap_or(false)
                    })
                    .count();
                assert_eq!(staged_0600, 1);
                saw_c.fetch_add(1, Ordering::SeqCst);
                Ok(MockTransport::json_response(
                    200,
                    json!({"email": "alice@example.com", "name": "Alice"}),
                ))
            }
        });
        let updated = complete_reauthorize_exchange_locked(
            &repo,
            &ok_transport,
            &fast_oauth_endpoints(),
            &registry,
            &acc,
            &session,
            "4/code-ok",
            now + 10,
        )
        .await
        .unwrap();
        assert_eq!(saw_staged.load(Ordering::SeqCst), 1);
        assert_eq!(updated.token.refresh_token, "1//REAUTH_ROTATED_RT");
        assert!(repo.list_pending_auth_readonly().unwrap().is_empty());

        std::fs::set_permissions(
            repo.paths().pending_auth_dir(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let ro_transport = MockTransport::from_handler(move |req| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            assert!(req.url.contains("token"));
            Ok(MockTransport::json_response(
                200,
                json!({
                    "access_token": "ya29.REAUTH_RO_AT",
                    "refresh_token": "1//REAUTH_UNPERSISTED_SECRET_RT",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email"
                }),
            ))
        });
        let err = complete_reauthorize_exchange_locked(
            &repo,
            &ro_transport,
            &fast_oauth_endpoints(),
            &registry,
            &updated,
            &session,
            "4/code-ro",
            now + 20,
        )
        .await
        .unwrap_err();
        let _ = std::fs::set_permissions(
            repo.paths().pending_auth_dir(),
            std::fs::Permissions::from_mode(0o700),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(err.exit_code, ExitCode::PartialCommitOrRecovery);
        assert_eq!(err.error_code, "issued_token_unpersisted");
        let err_json = err.to_json_line();
        assert!(!err_json.contains("1//REAUTH_UNPERSISTED_SECRET_RT"));
        assert!(!err_json.contains("ya29.REAUTH_RO_AT"));
    }

    // 4. Malformed ambient `HTTPS_PROXY` emits variable-name-only stderr warning in human mode,
    //    while keeping `--json` stderr a pure single-line JSON error envelope.
    let tmp3 = tempfile::tempdir().unwrap();
    let home3 = tmp3.path().join("home");
    let data3 = tmp3.path().join("data");
    let cache3 = tmp3.path().join("cache");
    let run3 = tmp3.path().join("run");
    std::fs::create_dir_all(&home3).unwrap();
    std::fs::create_dir_all(&run3).unwrap();
    let repo3 = StoreRepository::new(agy_switch_cli::paths::HeadlessPaths::with_explicit(
        home3.clone(),
        data3.clone(),
        cache3.join("agy-switch-cli"),
    ));
    let seed_acc = AccountRecord::new(
        "acc-prx".into(),
        "alice@example.com".into(),
        TokenRecord {
            access_token: "ya29.seed".into(),
            refresh_token: "1//seed".into(),
            expires_in: 3600,
            expiry_timestamp: 1_900_000_000,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: Some("antigravity_enterprise".into()),
            granted_scopes: Some(vec![
                "openid".into(),
                "https://www.googleapis.com/auth/cloud-platform".into(),
            ]),
            project_id: None,
            is_gcp_tos: true,
        },
        1_800_000_000,
    );
    repo3
        .with_write_lock(|tx| tx.upsert_account(seed_acc, true, 1_800_000_000))
        .unwrap();

    let spawn_proxy_warn = |extra: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_agy-switch-cli"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home3)
            .env("XDG_CACHE_HOME", &cache3)
            .env("XDG_RUNTIME_DIR", &run3)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/no-bus", run3.display()),
            )
            .env(
                "HTTPS_PROXY",
                "badscheme://PROXY_SECRET_CRED_555@example.invalid:8080",
            )
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .args(["--data-dir", data3.to_str().unwrap()])
            .args(extra)
            .args(["accounts", "add", "--from-stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::io::Write::write_all(&mut stdin, b"1//SYNTHETIC_RT_PROXY_WARN\n").unwrap();
        drop(stdin);
        child
    };
    let human_child = spawn_proxy_warn(&[]);
    let json_child = spawn_proxy_warn(&["--json"]);
    let human_out = human_child.wait_with_output().unwrap();
    let human_stderr = String::from_utf8_lossy(&human_out.stderr);
    assert!(
        human_stderr
            .contains("warning: Ignored unsupported or malformed proxy URL in `HTTPS_PROXY`"),
        "Expected variable-name-only proxy warning in human stderr, got: {human_stderr}"
    );
    assert!(!human_stderr.contains("PROXY_SECRET_CRED_555"));

    let json_out = json_child.wait_with_output().unwrap();
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert_eq!(json_stderr.trim().lines().count(), 1);
    let _: serde_json::Value = serde_json::from_str(json_stderr.trim()).unwrap();
    assert!(!json_stderr.contains("PROXY_SECRET_CRED_555"));
}
