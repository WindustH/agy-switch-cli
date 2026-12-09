use crate::domain::account::{
    AccountRecord, DisableReasonCode, PendingAuthFlow, PendingAuthRecord, STORE_SCHEMA_VERSION,
};
use crate::domain::clock::{AnchoredClock, Clock};
use crate::domain::token::{parse_scope_string, token_digest, TokenRecord};
use crate::error::{CliError, CliResult};
use crate::oauth::flow::PreparedAuthSession;
use crate::oauth::registry::{OAuthClientConfig, OAuthClientRegistry};
use crate::store::fs_atomic::{map_io_error, remove_file_durable};
use crate::store::repository::StoreRepository;
use crate::transport::client::{
    HttpRequest, HttpResponse, HttpTransport, TimeoutClass, TransportError,
};
use serde::Deserialize;
use std::time::Duration;
use uuid::Uuid;

pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
pub const TOKEN_REFRESH_SKEW_SECONDS: i64 = 900; // 15 minutes

#[derive(Debug, Clone)]
pub struct OAuthEndpoints {
    pub token_url: String,
    pub userinfo_url: String,
    /// Base backoff unit (default `500ms` in production; tests can shrink to `5ms`).
    pub base_backoff: Duration,
}

impl Default for OAuthEndpoints {
    fn default() -> Self {
        Self {
            token_url: GOOGLE_TOKEN_URL.to_string(),
            userinfo_url: GOOGLE_USERINFO_URL.to_string(),
            base_backoff: Duration::from_millis(500),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthErrorKind {
    InvalidGrant,
    InsufficientScope,
    ClientAuthMismatch,
    RateLimited { retry_after_secs: Option<u64> },
    ServerOrTransport,
    ProtocolError,
}

#[derive(Debug, Clone)]
pub struct StructuredOAuthError {
    pub kind: OAuthErrorKind,
    pub http_status: Option<u16>,
    pub oauth_error_code: Option<String>,
    pub safe_summary: String,
}

impl StructuredOAuthError {
    pub fn into_cli_error(self) -> CliError {
        match self.kind {
            OAuthErrorKind::InvalidGrant => CliError::auth(
                "oauth_invalid_grant",
                format!(
                    "{} Run `agy-switch-cli auth reauthorize <ID|EMAIL>` to re-authenticate.",
                    self.safe_summary
                ),
            ),
            OAuthErrorKind::InsufficientScope => CliError::auth(
                "scope_reauth_required",
                format!(
                    "{} Token refresh cannot upgrade scopes (RFC 6749 §6); run `agy-switch-cli auth reauthorize <ID|EMAIL>`.",
                    self.safe_summary
                ),
            ),
            OAuthErrorKind::ClientAuthMismatch => CliError::auth(
                "oauth_client_mismatch",
                format!(
                    "{} Check `ANTIGRAVITY_OAUTH_CLIENTS` configuration.",
                    self.safe_summary
                ),
            ),
            OAuthErrorKind::RateLimited { .. } => CliError::io(
                "oauth_rate_limited",
                format!("{} Retry later.", self.safe_summary),
            ),
            OAuthErrorKind::ServerOrTransport => {
                CliError::io("oauth_network_error", self.safe_summary)
            }
            OAuthErrorKind::ProtocolError => {
                CliError::auth("oauth_protocol_error", self.safe_summary)
            }
        }
    }
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    expires_in: i64,
    #[serde(default)]
    token_type: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct RawOAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserInfo {
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
}

impl UserInfo {
    pub fn display_name(&self) -> Option<String> {
        if let Some(ref n) = self.name {
            if !n.trim().is_empty() {
                return Some(n.trim().to_string());
            }
        }
        match (&self.given_name, &self.family_name) {
            (Some(g), Some(f)) if !g.trim().is_empty() && !f.trim().is_empty() => {
                Some(format!("{} {}", g.trim(), f.trim()))
            }
            (Some(g), _) if !g.trim().is_empty() => Some(g.trim().to_string()),
            (_, Some(f)) if !f.trim().is_empty() => Some(f.trim().to_string()),
            _ => None,
        }
    }
}

/// Compile-time RFC 6749 error code allowlist; unknown upstream strings are never echoed.
pub(crate) fn canonical_oauth_error_tag(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => "unspecified",
        Some("access_denied") => "access_denied",
        Some("invalid_request") => "invalid_request",
        Some("invalid_client") => "invalid_client",
        Some("invalid_grant") => "invalid_grant",
        Some("unauthorized_client") => "unauthorized_client",
        Some("invalid_scope") => "invalid_scope",
        Some("insufficient_scope") => "insufficient_scope",
        Some(_) => "unrecognized_oauth_error",
    }
}

fn response_indicates_insufficient_scope(resp: &HttpResponse) -> bool {
    if resp
        .header("www-authenticate")
        .is_some_and(|h| h.to_ascii_lowercase().contains("insufficient_scope"))
    {
        return true;
    }
    std::str::from_utf8(&resp.body).ok().is_some_and(|raw| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("insufficient_scope")
            || lower.contains("access_token_scope_insufficient")
            || lower.contains("insufficient authentication scopes")
    })
}

fn classify_oauth_http_failure(resp: &HttpResponse, client_key: &str) -> StructuredOAuthError {
    let status = resp.status;
    let raw_err = serde_json::from_slice::<RawOAuthErrorBody>(&resp.body)
        .ok()
        .and_then(|b| b.error);
    let safe_tag = canonical_oauth_error_tag(raw_err.as_deref());
    let opt_tag = (safe_tag != "unspecified").then(|| safe_tag.to_string());

    if status == 429 {
        let retry_after_secs = resp
            .header("retry-after")
            .and_then(|v| v.trim().parse::<u64>().ok());
        return StructuredOAuthError {
            kind: OAuthErrorKind::RateLimited { retry_after_secs },
            http_status: Some(status),
            oauth_error_code: opt_tag,
            safe_summary: format!(
                "OAuth endpoint rate-limited (HTTP 429) for client '{client_key}'."
            ),
        };
    }

    if status >= 500 {
        return StructuredOAuthError {
            kind: OAuthErrorKind::ServerOrTransport,
            http_status: Some(status),
            oauth_error_code: opt_tag,
            safe_summary: format!(
                "OAuth server returned transient HTTP {status} for client '{client_key}'."
            ),
        };
    }

    match safe_tag {
        "invalid_grant" if status == 400 => StructuredOAuthError {
            kind: OAuthErrorKind::InvalidGrant,
            http_status: Some(status),
            oauth_error_code: Some("invalid_grant".into()),
            safe_summary: format!(
                "OAuth grant is expired or revoked (`invalid_grant`) for client '{client_key}'."
            ),
        },
        "invalid_scope" | "insufficient_scope" => StructuredOAuthError {
            kind: OAuthErrorKind::InsufficientScope,
            http_status: Some(status),
            oauth_error_code: Some(safe_tag.into()),
            safe_summary: format!(
                "OAuth token lacks required authorization scopes for client '{client_key}'."
            ),
        },
        "invalid_client" | "unauthorized_client" => StructuredOAuthError {
            kind: OAuthErrorKind::ClientAuthMismatch,
            http_status: Some(status),
            oauth_error_code: Some(safe_tag.into()),
            safe_summary: format!(
                "OAuth client authentication or binding rejected (`{safe_tag}`) for client '{client_key}'."
            ),
        },
        _ if (status == 401 || status == 403) && response_indicates_insufficient_scope(resp) => {
            StructuredOAuthError {
                kind: OAuthErrorKind::InsufficientScope,
                http_status: Some(status),
                oauth_error_code: Some("insufficient_scope".into()),
                safe_summary: format!(
                    "OAuth endpoint rejected token due to insufficient scopes (HTTP {status}) for client '{client_key}'."
                ),
            }
        }
        _ if status == 401 => StructuredOAuthError {
            kind: OAuthErrorKind::ClientAuthMismatch,
            http_status: Some(status),
            oauth_error_code: opt_tag,
            safe_summary: format!(
                "OAuth client credentials rejected (HTTP 401) for client '{client_key}'."
            ),
        },
        _ => StructuredOAuthError {
            kind: OAuthErrorKind::ProtocolError,
            http_status: Some(status),
            oauth_error_code: opt_tag,
            safe_summary: format!(
                "OAuth token request rejected (HTTP {status}, error={safe_tag}) for client '{client_key}'."
            ),
        },
    }
}

fn classify_transport_failure(err: TransportError, client_key: &str) -> StructuredOAuthError {
    StructuredOAuthError {
        kind: OAuthErrorKind::ServerOrTransport,
        http_status: None,
        oauth_error_code: None,
        safe_summary: format!(
            "OAuth network transport error for client '{client_key}': {}",
            err.message
        ),
    }
}

/// Persist an account's disabled state under `L3`, propagating any storage I/O error.
pub fn persist_disable_or_report_io_error(
    repo: &StoreRepository,
    account_id: &str,
    code: DisableReasonCode,
    detail: String,
    now_unix: i64,
    auth_err: CliError,
) -> CliError {
    match repo
        .with_write_lock(|tx| tx.mark_account_disabled(account_id, code, Some(detail), now_unix))
    {
        Ok(_) => auth_err,
        Err(io_err) => CliError::new(
            io_err.exit_code,
            io_err.error_code,
            format!(
                "{} (while persisting {:?} state for '{}'; auth error: {})",
                io_err.message, code, account_id, auth_err.message
            ),
        ),
    }
}

async fn execute_token_form(
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    client: &OAuthClientConfig,
    form: Vec<(String, String)>,
) -> Result<RawTokenResponse, StructuredOAuthError> {
    let req = HttpRequest::post_form(endpoints.token_url.clone(), form, TimeoutClass::OAuthToken);
    match transport.execute(req).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            serde_json::from_slice::<RawTokenResponse>(&resp.body).map_err(|_| {
                StructuredOAuthError {
                    kind: OAuthErrorKind::ProtocolError,
                    http_status: Some(resp.status),
                    oauth_error_code: None,
                    safe_summary: format!(
                        "OAuth token endpoint returned malformed JSON for client '{}'.",
                        client.key
                    ),
                }
            })
        }
        Ok(resp) => Err(classify_oauth_http_failure(&resp, &client.key)),
        Err(terr) => Err(classify_transport_failure(terr, &client.key)),
    }
}

/// Strictly bound authorization code exchange using only `session.client` (+ PKCE `code_verifier`).
pub async fn exchange_authorization_code(
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    session: &PreparedAuthSession,
    code: &str,
    now_unix: i64,
) -> CliResult<TokenRecord> {
    let clock = AnchoredClock::new(now_unix);
    let form = vec![
        ("client_id".into(), session.client.client_id.clone()),
        ("client_secret".into(), session.client.client_secret.clone()),
        ("code".into(), code.to_string()),
        ("code_verifier".into(), session.code_verifier.clone()),
        ("redirect_uri".into(), session.redirect_uri.clone()),
        ("grant_type".into(), "authorization_code".into()),
    ];

    let raw = execute_token_form(transport, endpoints, &session.client, form)
        .await
        .map_err(StructuredOAuthError::into_cli_error)?;

    let post_now = clock.now_unix();
    let refresh_token = raw
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::auth(
                "missing_refresh_token",
                "Google OAuth response did not include a `refresh_token`. Revoke prior app consent in your Google Account and run `auth login` again.",
            )
        })?
        .to_string();

    let expires_in = raw.expires_in.max(60);
    let expiry_timestamp = post_now.saturating_add(expires_in).max(1);

    Ok(TokenRecord {
        access_token: raw.access_token.trim().to_string(),
        refresh_token,
        expires_in,
        expiry_timestamp,
        token_type: if raw.token_type.trim().is_empty() {
            "Bearer".into()
        } else {
            raw.token_type
        },
        id_token: raw.id_token.filter(|s| !s.trim().is_empty()),
        oauth_client_key: Some(session.client.key.clone()),
        granted_scopes: parse_scope_string(raw.scope.as_deref()),
        project_id: None,
        is_gcp_tos: true,
    })
}

pub async fn fetch_userinfo(
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    access_token: &str,
) -> CliResult<UserInfo> {
    // Send no custom `User-Agent` header on standard Google OAuth requests.
    let req = HttpRequest::get(endpoints.userinfo_url.clone(), TimeoutClass::StandardApi)
        .with_bearer_auth(access_token);

    let resp = transport.execute(req).await.map_err(|e| {
        CliError::io(
            "userinfo_network_error",
            format!("Userinfo request failed: {e}"),
        )
    })?;

    if !(200..300).contains(&resp.status) {
        if (resp.status == 401 || resp.status == 403)
            && response_indicates_insufficient_scope(&resp)
        {
            return Err(CliError::auth(
                "scope_reauth_required",
                format!(
                    "Userinfo endpoint rejected access token due to insufficient OAuth scopes (HTTP {}). Run `agy-switch-cli auth reauthorize <ID|EMAIL>`.",
                    resp.status
                ),
            ));
        }
        return Err(CliError::auth(
            "userinfo_rejected",
            format!(
                "Userinfo endpoint rejected access token (HTTP {}).",
                resp.status
            ),
        ));
    }

    let info: UserInfo = serde_json::from_slice(&resp.body)
        .map_err(|_| CliError::data("Userinfo endpoint returned invalid JSON."))?;
    if info.email.trim().is_empty() {
        return Err(CliError::data(
            "Userinfo response did not contain an email address.",
        ));
    }
    Ok(info)
}

fn resolve_refresh_client(
    registry: &OAuthClientRegistry,
    bound_key: Option<&str>,
    explicit_client_key: Option<&str>,
) -> CliResult<Option<OAuthClientConfig>> {
    if let Some(key) = bound_key {
        Ok(Some(registry.require_bound_client(key)?))
    } else if let Some(key) = explicit_client_key {
        Ok(Some(registry.select_for_login(Some(key))?))
    } else {
        Ok(None)
    }
}

async fn refresh_raw_with_client(
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    client: &OAuthClientConfig,
    refresh_token: &str,
) -> Result<RawTokenResponse, StructuredOAuthError> {
    // RFC 6749 §6: omit `scope` on refresh to inherit original granted scopes.
    let form = vec![
        ("client_id".into(), client.client_id.clone()),
        ("client_secret".into(), client.client_secret.clone()),
        ("refresh_token".into(), refresh_token.to_string()),
        ("grant_type".into(), "refresh_token".into()),
    ];
    execute_token_form(transport, endpoints, client, form).await
}

async fn execute_raw_refresh(
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    preselected: Option<OAuthClientConfig>,
    refresh_token: &str,
) -> Result<(RawTokenResponse, String), StructuredOAuthError> {
    if let Some(client) = preselected {
        return refresh_raw_with_client(transport, endpoints, &client, refresh_token)
            .await
            .map(|raw| (raw, client.key));
    }
    let candidates = registry.legacy_probe_candidates();
    let mut last_err: Option<StructuredOAuthError> = None;
    for (idx, client) in candidates.iter().enumerate() {
        let has_more = idx + 1 < candidates.len();
        match refresh_raw_with_client(transport, endpoints, client, refresh_token).await {
            Ok(raw) => return Ok((raw, client.key.clone())),
            Err(err) if has_more && err.kind == OAuthErrorKind::ClientAuthMismatch => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or(StructuredOAuthError {
        kind: OAuthErrorKind::ClientAuthMismatch,
        http_status: None,
        oauth_error_code: None,
        safe_summary: "No OAuth clients configured.".into(),
    }))
}

fn normalize_refreshed_token(
    raw: RawTokenResponse,
    prev_rt: &str,
    used_client_key: String,
    inherit: Option<&TokenRecord>,
    is_gcp_tos: bool,
    post_now: i64,
) -> (TokenRecord, bool) {
    let rotated_rt = raw
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| prev_rt.to_string());
    let was_rotated = rotated_rt != prev_rt;
    let expires_in = raw.expires_in.max(60);
    let token = TokenRecord {
        access_token: raw.access_token.trim().to_string(),
        refresh_token: rotated_rt,
        expires_in,
        expiry_timestamp: post_now.saturating_add(expires_in).max(1),
        token_type: if raw.token_type.trim().is_empty() {
            "Bearer".into()
        } else {
            raw.token_type
        },
        id_token: raw
            .id_token
            .filter(|s| !s.trim().is_empty())
            .or_else(|| inherit.and_then(|t| t.id_token.clone())),
        oauth_client_key: Some(used_client_key),
        granted_scopes: parse_scope_string(raw.scope.as_deref())
            .or_else(|| inherit.and_then(|t| t.granted_scopes.clone())),
        project_id: inherit.and_then(|t| t.project_id.clone()),
        is_gcp_tos,
    };
    (token, was_rotated)
}

fn handle_account_refresh_oauth_error(
    repo: &StoreRepository,
    account_id: &str,
    err: StructuredOAuthError,
    post_now: i64,
) -> CliError {
    let cli_err = err.clone().into_cli_error();
    match err.kind {
        OAuthErrorKind::InvalidGrant => persist_disable_or_report_io_error(
            repo,
            account_id,
            DisableReasonCode::RevokedOrExpiredGrant,
            "OAuth refresh returned invalid_grant.".into(),
            post_now,
            cli_err,
        ),
        OAuthErrorKind::InsufficientScope => persist_disable_or_report_io_error(
            repo,
            account_id,
            DisableReasonCode::ScopeReauthRequired,
            "OAuth refresh rejected due to insufficient scopes.".into(),
            post_now,
            cli_err,
        ),
        _ => cli_err,
    }
}

fn wrap_unpersisted_token_exchange_error(
    persist_err: CliError,
    refresh_token_rotated: bool,
) -> CliError {
    if persist_err.exit_code == crate::error::ExitCode::LockBusyOrConflict
        && persist_err.error_code == "stale_rotated_refresh_token"
    {
        return persist_err;
    }
    let rot_note = if refresh_token_rotated {
        "Google OAuth rotated the refresh token during exchange; re-authenticate via `agy-switch-cli auth login` after resolving local storage permissions or disk space."
    } else {
        "The refresh token was not rotated by the server; resolve local storage permissions or disk space and retry."
    };
    CliError::partial_commit(
        "issued_token_unpersisted",
        format!(
            "OAuth token exchange succeeded, but persisting local 0600 staging record failed ({}). {rot_note}",
            persist_err.error_code
        ),
    )
    .with_details(serde_json::json!({
        "state": "issued_token_unpersisted",
        "refresh_token_rotated": refresh_token_rotated,
        "storage_error_code": persist_err.error_code,
    }))
}

fn save_pending_or_unpersisted(
    repo: &StoreRepository,
    pending: &PendingAuthRecord,
    was_rotated: bool,
) -> CliResult<()> {
    repo.with_write_lock(|tx| tx.save_pending_auth(pending))
        .map_err(|e| wrap_unpersisted_token_exchange_error(e, was_rotated))
}

#[allow(clippy::too_many_arguments)]
fn bind_pending_account(
    repo: &StoreRepository,
    pending_id: &str,
    superseded_digests: &[String],
    token: TokenRecord,
    user_info: &UserInfo,
    custom_label: Option<&str>,
    missing_scopes: &[String],
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let mut record = AccountRecord::new(
        format!("acc-{}", Uuid::new_v4().simple()),
        user_info.email.clone(),
        token,
        now_unix,
    );
    for dig in superseded_digests {
        record.record_superseded_digest(dig);
    }
    record.name = user_info.display_name();
    record.custom_label = custom_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if !missing_scopes.is_empty() {
        record.disabled = true;
        record.disabled_code = Some(DisableReasonCode::ScopeReauthRequired);
        record.disabled_detail = Some(format!(
            "Authorization missing required scope(s): {}",
            missing_scopes.join(", ")
        ));
        record.disabled_at = Some(now_unix);
    }
    repo.with_write_lock(|tx| {
        let res = tx.upsert_account(record, true, now_unix)?;
        tx.remove_pending_auth(pending_id)?;
        Ok(res)
    })
}

#[allow(clippy::too_many_arguments)]
async fn refresh_existing_account_for_add(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    existing_acc: &AccountRecord,
    rt_trimmed: &str,
    explicit_client_key: Option<&str>,
    custom_label: Option<&str>,
    clock: &AnchoredClock,
) -> CliResult<(AccountRecord, bool)> {
    let existing_id = existing_acc.id.as_str();
    if let (Some(bound_key), Some(exp_key)) = (
        existing_acc.token.oauth_client_key.as_deref(),
        explicit_client_key,
    ) {
        let norm_exp = crate::oauth::registry::normalize_client_key(exp_key);
        if !norm_exp.is_empty() && norm_exp != bound_key {
            return Err(CliError::auth(
                "oauth_client_mismatch",
                format!(
                    "Account '{existing_id}' is already bound to OAuth client '{}' (cannot refresh under a different `--client` key).",
                    crate::oauth::registry::sanitize_key_for_log(bound_key)
                ),
            ));
        }
    }
    let preselected = resolve_refresh_client(
        registry,
        existing_acc.token.oauth_client_key.as_deref(),
        explicit_client_key,
    )?;
    let (raw, used_client_key) =
        match execute_raw_refresh(transport, endpoints, registry, preselected, rt_trimmed).await {
            Ok(pair) => pair,
            Err(err) => {
                return Err(handle_account_refresh_oauth_error(
                    repo,
                    existing_id,
                    err,
                    clock.now_unix(),
                ));
            }
        };

    let post_now = clock.now_unix();
    let (new_token, was_rotated) = normalize_refreshed_token(
        raw,
        rt_trimmed,
        used_client_key,
        Some(&existing_acc.token),
        existing_acc.token.is_gcp_tos,
        post_now,
    );

    // Immediately persist refreshed/rotated token under L3 before awaiting `fetch_userinfo`.
    let mut saved_acc = repo
        .with_write_lock(|tx| {
            let merged = tx.merge_refreshed_token(existing_id, new_token, None, post_now)?;
            if custom_label.is_some_and(|l| !l.trim().is_empty()) {
                tx.update_account_identity_metadata(existing_id, None, None, custom_label)
            } else {
                Ok(merged)
            }
        })
        .map_err(|e| wrap_unpersisted_token_exchange_error(e, was_rotated))?;

    let missing = registry.missing_required_scopes(&saved_acc.token);
    if !missing.is_empty() {
        let scope_err = CliError::auth(
            "scope_reauth_required",
            format!(
                "Account '{}' ({}) lacks required OAuth scope(s) ({}). Refreshing a token cannot upgrade scopes (RFC 6749 §6); run `agy-switch-cli auth reauthorize {}`.",
                saved_acc.id,
                saved_acc.email,
                missing.join(", "),
                saved_acc.id
            ),
        );
        return Err(persist_disable_or_report_io_error(
            repo,
            existing_id,
            DisableReasonCode::ScopeReauthRequired,
            format!(
                "Known granted_scopes missing required scope(s): {}",
                missing.join(", ")
            ),
            post_now,
            scope_err,
        ));
    }

    match fetch_userinfo(transport, endpoints, &saved_acc.token.access_token).await {
        Ok(u) => {
            saved_acc = repo.with_write_lock(|tx| {
                tx.update_account_identity_metadata(
                    existing_id,
                    Some(&u.email),
                    u.display_name().as_deref(),
                    custom_label,
                )
            })?;
        }
        Err(err) if err.error_code == "scope_reauth_required" => {
            return Err(persist_disable_or_report_io_error(
                repo,
                existing_id,
                DisableReasonCode::ScopeReauthRequired,
                "Userinfo endpoint rejected token due to insufficient scopes.".into(),
                clock.now_unix(),
                err,
            ));
        }
        Err(err) => return Err(err),
    }

    Ok((saved_acc, false))
}

/// Exchange and durably persist a `refresh_token` during `accounts add`.
/// Persists the newly exchanged token as a `0600` `PendingAuthRecord` (or direct account update)
/// under `L3` before awaiting `fetch_userinfo`.
#[allow(clippy::too_many_arguments)]
pub async fn bootstrap_and_persist_refresh_token(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    refresh_token: &str,
    explicit_client_key: Option<&str>,
    custom_label: Option<&str>,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let rt_trimmed = refresh_token.trim();
    if rt_trimmed.is_empty() {
        return Err(CliError::usage("Refresh token cannot be empty."));
    }
    let clock = AnchoredClock::new(now_unix);

    if let Some((existing_acc, matched_superseded)) =
        repo.find_account_match_by_refresh_token_readonly(rt_trimmed)?
    {
        if matched_superseded && existing_acc.token.refresh_token.trim() != rt_trimmed {
            return Err(CliError::conflict(
                "stale_rotated_refresh_token",
                format!(
                    "Refusing to add a previously superseded (rotated-away) refresh_token for account '{}'.",
                    existing_acc.id
                ),
            ));
        }
        return refresh_existing_account_for_add(
            repo,
            transport,
            endpoints,
            registry,
            &existing_acc,
            rt_trimmed,
            explicit_client_key,
            custom_label,
            &clock,
        )
        .await;
    }

    let input_digest = token_digest(rt_trimmed);
    let existing_pending = repo.list_valid_pending_auth_lossy().into_iter().rfind(|p| {
        (matches!(p.flow, PendingAuthFlow::AddToken) || p.email_mismatch)
            && (p.input_rt_digest.as_deref() == Some(input_digest.as_str())
                || p.token.refresh_token_fingerprint() == input_digest)
    });

    let mut superseded_digests = vec![input_digest.clone()];
    let (pending_id, token) = if let Some(prev_p) = existing_pending {
        if let Some(ref orig_inp) = prev_p.input_rt_digest {
            superseded_digests.push(orig_inp.clone());
        }
        superseded_digests.push(token_digest(&prev_p.token.refresh_token));
        if !prev_p
            .token
            .is_expiring_within(clock.now_unix(), TOKEN_REFRESH_SKEW_SECONDS)
        {
            (prev_p.id, prev_p.token)
        } else {
            let preselected = resolve_refresh_client(
                registry,
                prev_p.token.oauth_client_key.as_deref(),
                explicit_client_key,
            )?;
            let effective_rt = prev_p.token.refresh_token.clone();
            let (raw, used_client_key) =
                execute_raw_refresh(transport, endpoints, registry, preselected, &effective_rt)
                    .await
                    .map_err(StructuredOAuthError::into_cli_error)?;
            let post_now = clock.now_unix();
            let (next_tok, was_rotated) = normalize_refreshed_token(
                raw,
                &effective_rt,
                used_client_key,
                Some(&prev_p.token),
                true,
                post_now,
            );
            let updated = PendingAuthRecord {
                flow: PendingAuthFlow::AddToken,
                email_mismatch: false,
                token: next_tok.clone(),
                created_at: post_now,
                ..prev_p
            };
            save_pending_or_unpersisted(repo, &updated, was_rotated)?;
            (updated.id, next_tok)
        }
    } else {
        let preselected = resolve_refresh_client(registry, None, explicit_client_key)?;
        let (raw, used_client_key) =
            execute_raw_refresh(transport, endpoints, registry, preselected, rt_trimmed)
                .await
                .map_err(StructuredOAuthError::into_cli_error)?;
        let post_now = clock.now_unix();
        let (tok, was_rotated) =
            normalize_refreshed_token(raw, rt_trimmed, used_client_key, None, true, post_now);
        let pending = PendingAuthRecord {
            schema_version: STORE_SCHEMA_VERSION,
            id: format!("pend-{}", Uuid::new_v4().simple()),
            flow: PendingAuthFlow::AddToken,
            token: tok.clone(),
            email_mismatch: false,
            input_rt_digest: Some(input_digest),
            custom_label: custom_label
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            created_at: post_now,
        };
        save_pending_or_unpersisted(repo, &pending, was_rotated)?;
        (pending.id, tok)
    };

    let missing = registry.missing_required_scopes(&token);
    match fetch_userinfo(transport, endpoints, &token.access_token).await {
        Ok(user_info) => {
            let (saved, created) = bind_pending_account(
                repo,
                &pending_id,
                &superseded_digests,
                token,
                &user_info,
                custom_label,
                &missing,
                clock.now_unix(),
            )?;
            if !missing.is_empty() {
                return Err(CliError::auth(
                    "scope_reauth_required",
                    format!(
                        "Refresh token for '{}' ({}) lacks required OAuth scope(s) ({}). Token was safely saved in disabled state; run `agy-switch-cli auth reauthorize {}`.",
                        saved.id,
                        saved.email,
                        missing.join(", "),
                        saved.id
                    ),
                ));
            }
            Ok((saved, created))
        }
        Err(u_err) => {
            if !missing.is_empty() {
                return Err(CliError::auth(
                    "scope_reauth_required",
                    format!(
                        "Refresh token lacks required OAuth scope(s) ({}); rotated token was preserved in pending_auth. Run `agy-switch-cli auth login` instead.",
                        missing.join(", ")
                    ),
                ));
            }
            Err(u_err)
        }
    }
}

/// Complete `auth login` code exchange: exchange -> save `0600` pending -> userinfo -> L3 upsert -> remove pending.
#[allow(clippy::too_many_arguments)]
pub async fn complete_login_exchange_locked(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    session: &PreparedAuthSession,
    code: &str,
    custom_label: Option<&str>,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let clock = AnchoredClock::new(now_unix);
    let token = exchange_authorization_code(transport, endpoints, session, code, now_unix).await?;
    let post_now = clock.now_unix();
    let pending = PendingAuthRecord {
        schema_version: STORE_SCHEMA_VERSION,
        id: format!("pend-{}", Uuid::new_v4().simple()),
        flow: PendingAuthFlow::Login,
        token: token.clone(),
        email_mismatch: false,
        input_rt_digest: None,
        custom_label: custom_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        created_at: post_now,
    };
    save_pending_or_unpersisted(repo, &pending, true)?;

    let missing = registry.missing_required_scopes(&token);
    match fetch_userinfo(transport, endpoints, &token.access_token).await {
        Ok(user_info) => {
            let (saved, created) = bind_pending_account(
                repo,
                &pending.id,
                &[],
                token,
                &user_info,
                custom_label,
                &missing,
                clock.now_unix(),
            )?;
            if !missing.is_empty() {
                return Err(CliError::auth(
                    "scope_reauth_required",
                    format!(
                        "OAuth consent for '{}' ({}) did not grant required scope(s) ({}). Account was saved in disabled state; run `agy-switch-cli auth reauthorize {}` and approve all scopes.",
                        saved.id,
                        saved.email,
                        missing.join(", "),
                        saved.id
                    ),
                ));
            }
            Ok((saved, created))
        }
        Err(u_err) => {
            if !missing.is_empty() {
                return Err(CliError::auth(
                    "scope_reauth_required",
                    format!(
                        "OAuth consent did not grant required scope(s) ({}); issued token was preserved in pending_auth. Approve all requested scopes during `agy-switch-cli auth login`.",
                        missing.join(", ")
                    ),
                ));
            }
            Err(u_err)
        }
    }
}

/// Complete `auth reauthorize <ID|EMAIL>` code exchange:
/// exchange -> save `0600` pending -> userinfo email match -> L3 merge -> remove pending.
#[allow(clippy::too_many_arguments)]
pub async fn complete_reauthorize_exchange_locked(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    existing: &AccountRecord,
    session: &PreparedAuthSession,
    code: &str,
    now_unix: i64,
) -> CliResult<AccountRecord> {
    let clock = AnchoredClock::new(now_unix);
    let target_id = existing.id.as_str();
    let current_acc = repo.read_account_unchecked(target_id)?;
    let mut new_token =
        exchange_authorization_code(transport, endpoints, session, code, clock.now_unix()).await?;
    if new_token.project_id.is_none() {
        new_token.project_id = current_acc.token.project_id.clone();
    }

    let post_now = clock.now_unix();
    let mut pending = PendingAuthRecord {
        schema_version: STORE_SCHEMA_VERSION,
        id: format!("pend-{}", Uuid::new_v4().simple()),
        flow: PendingAuthFlow::Reauthorize {
            target_account_id: target_id.to_string(),
        },
        token: new_token.clone(),
        email_mismatch: false,
        input_rt_digest: None,
        custom_label: None,
        created_at: post_now,
    };
    save_pending_or_unpersisted(repo, &pending, true)?;

    let missing = registry.missing_required_scopes(&new_token);
    let user_info = match fetch_userinfo(transport, endpoints, &new_token.access_token).await {
        Ok(u) => u,
        Err(err) if err.error_code == "scope_reauth_required" => {
            return Err(persist_disable_or_report_io_error(
                repo,
                target_id,
                DisableReasonCode::ScopeReauthRequired,
                "Userinfo endpoint rejected reauthorized token due to insufficient scopes.".into(),
                clock.now_unix(),
                err,
            ));
        }
        Err(err) => return Err(err),
    };

    if !user_info.email.eq_ignore_ascii_case(&current_acc.email) {
        pending.email_mismatch = true;
        repo.with_write_lock(|tx| tx.save_pending_auth(&pending))?;
        return Err(CliError::auth(
            "reauthorize_email_mismatch",
            format!(
                "Reauthorization completed for '{}', which does not match target account '{}' ({}). Issued token was preserved in pending_auth; use `auth login` to add a new account.",
                crate::cli::dto::terminal_text(&user_info.email),
                current_acc.id,
                current_acc.email
            ),
        ));
    }

    let commit_now = clock.now_unix();
    let updated = repo.with_write_lock(|tx| {
        let merged = tx.merge_reauthorized_token(
            target_id,
            new_token,
            user_info.display_name(),
            &missing,
            commit_now,
        )?;
        tx.remove_pending_auth(&pending.id)?;
        Ok(merged)
    })?;

    if !missing.is_empty() {
        return Err(CliError::auth(
            "scope_reauth_required",
            format!(
                "Reauthorization for '{}' ({}) did not grant required OAuth scope(s) ({}). Approve all requested scopes during `agy-switch-cli auth reauthorize {}`.",
                updated.id,
                updated.email,
                missing.join(", "),
                updated.id
            ),
        ));
    }

    Ok(updated)
}

#[derive(Debug, Clone)]
pub struct PendingResumeReport {
    pub resumed_accounts: Vec<AccountRecord>,
    pub failures: Vec<(String, String)>,
    pub unpersisted_error: Option<CliError>,
}

async fn refresh_pending_record_token(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    rec: &mut PendingAuthRecord,
    clock: &AnchoredClock,
) -> CliResult<TokenRecord> {
    let bound_client =
        resolve_refresh_client(registry, rec.token.oauth_client_key.as_deref(), None)?;
    let (raw, used_key) = execute_raw_refresh(
        transport,
        endpoints,
        registry,
        bound_client,
        &rec.token.refresh_token,
    )
    .await
    .map_err(StructuredOAuthError::into_cli_error)?;
    let post_now = clock.now_unix();
    let (next_token, was_rotated) = normalize_refreshed_token(
        raw,
        &rec.token.refresh_token,
        used_key,
        Some(&rec.token),
        rec.token.is_gcp_tos,
        post_now,
    );
    rec.token = next_token.clone();
    rec.created_at = post_now;
    save_pending_or_unpersisted(repo, rec, was_rotated)?;
    Ok(next_token)
}

/// Complete `userinfo` lookup and bind interrupted `PendingAuthRecord`s stored in
/// `<data_dir>/state/pending_auth/*.json` (last-write-wins in `(created_at, id)` order).
pub async fn resume_pending_auth_records(
    repo: &StoreRepository,
    transport: &dyn HttpTransport,
    endpoints: &OAuthEndpoints,
    registry: &OAuthClientRegistry,
    now_unix: i64,
) -> CliResult<PendingResumeReport> {
    let clock = AnchoredClock::new(now_unix);
    let listed_records = repo.list_pending_auth_readonly()?;
    let mut report = PendingResumeReport {
        resumed_accounts: Vec::new(),
        failures: Vec::new(),
        unpersisted_error: None,
    };

    for mut rec in listed_records {
        let pid = rec.id.clone();
        let outcome: CliResult<AccountRecord> = async {
            let mut extra_superseded = Vec::new();
            if let Some(ref inp) = rec.input_rt_digest {
                extra_superseded.push(inp.clone());
            }
            if rec
                .token
                .is_expiring_within(clock.now_unix(), TOKEN_REFRESH_SKEW_SECONDS)
            {
                extra_superseded.push(token_digest(&rec.token.refresh_token));
                let _ = refresh_pending_record_token(
                    repo, transport, endpoints, registry, &mut rec, &clock,
                )
                .await?;
            }
            let active_token = rec.token.clone();
            let missing = registry.missing_required_scopes(&active_token);

            match &rec.flow {
                PendingAuthFlow::AddToken | PendingAuthFlow::Login => {
                    let user_info =
                        fetch_userinfo(transport, endpoints, &active_token.access_token).await?;
                    let (saved, _) = bind_pending_account(
                        repo,
                        &pid,
                        &extra_superseded,
                        active_token,
                        &user_info,
                        rec.custom_label.as_deref(),
                        &missing,
                        clock.now_unix(),
                    )?;
                    Ok(saved)
                }
                PendingAuthFlow::Reauthorize { target_account_id } => {
                    let tid = target_account_id.clone();
                    let user_info =
                        match fetch_userinfo(transport, endpoints, &active_token.access_token).await
                        {
                            Ok(u) => u,
                            Err(err) if err.error_code == "scope_reauth_required" => {
                                return Err(persist_disable_or_report_io_error(
                                    repo,
                                    &tid,
                                    DisableReasonCode::ScopeReauthRequired,
                                    "Userinfo endpoint rejected pending reauthorized token due to insufficient scopes."
                                        .into(),
                                    clock.now_unix(),
                                    err,
                                ));
                            }
                            Err(err) => return Err(err),
                        };
                    let current_acc = repo.read_account_unchecked(&tid)?;
                    if !user_info.email.eq_ignore_ascii_case(&current_acc.email) {
                        if !rec.email_mismatch {
                            rec.email_mismatch = true;
                            repo.with_write_lock(|tx| tx.save_pending_auth(&rec))?;
                        }
                        return Err(CliError::auth(
                            "reauthorize_email_mismatch",
                            format!(
                                "Pending reauthorization email '{}' does not match target account '{}' ({}).",
                                crate::cli::dto::terminal_text(&user_info.email),
                                current_acc.id,
                                current_acc.email
                            ),
                        ));
                    }
                    let bind_now = clock.now_unix();
                    repo.with_write_lock(|tx| {
                        let mut updated = tx.merge_reauthorized_token(
                            &tid,
                            active_token,
                            user_info.display_name(),
                            &missing,
                            bind_now,
                        )?;
                        if !extra_superseded.is_empty() {
                            for d in &extra_superseded {
                                updated.record_superseded_digest(d);
                            }
                            tx.save_account(&updated)?;
                        }
                        tx.remove_pending_auth(&pid)?;
                        Ok(updated)
                    })
                }
            }
        }
        .await;

        match outcome {
            Ok(saved) => report.resumed_accounts.push(saved),
            Err(e) => {
                let is_recovery_err =
                    e.exit_code == crate::error::ExitCode::PartialCommitOrRecovery;
                if is_recovery_err && report.unpersisted_error.is_none() {
                    report.unpersisted_error = Some(e.clone());
                }
                report.failures.push((pid, e.message));
                if is_recovery_err {
                    break;
                }
            }
        }
    }

    Ok(report)
}

pub fn purge_all_pending_auth_records(repo: &StoreRepository) -> CliResult<usize> {
    repo.with_write_lock(|tx| {
        let dir = tx.paths().pending_auth_dir();
        let entries = match std::fs::read_dir(&dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(map_io_error(
                    e,
                    &format!("Cannot inspect pending_auth directory '{}'", dir.display()),
                ))
            }
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".json"))
                && remove_file_durable(&p, "pending auth file").unwrap_or(false)
            {
                removed += 1;
            }
        }
        Ok(removed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::client::BoxFuture;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    struct QueueTransport {
        responses: Mutex<VecDeque<HttpResponse>>,
        recorded: Mutex<Vec<HttpRequest>>,
    }

    impl HttpTransport for QueueTransport {
        fn execute<'a>(
            &'a self,
            req: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
            Box::pin(async move {
                self.recorded.lock().unwrap().push(req);
                Ok(self.responses.lock().unwrap().pop_front().unwrap())
            })
        }
    }

    fn json_ok(value: serde_json::Value) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: serde_json::to_vec(&value).unwrap(),
        }
    }

    #[tokio::test]
    async fn oauth_requests_attach_zero_custom_user_agent_header() {
        let transport = QueueTransport {
            responses: Mutex::new(VecDeque::from([
                json_ok(serde_json::json!({
                    "access_token": "ya29.u1-at",
                    "refresh_token": "1//u1-rt",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "scope": "openid https://www.googleapis.com/auth/cloud-platform"
                })),
                json_ok(serde_json::json!({ "email": "alice@example.com", "name": "Alice" })),
            ])),
            recorded: Mutex::new(Vec::new()),
        };
        let endpoints = OAuthEndpoints {
            base_backoff: Duration::from_millis(1),
            ..OAuthEndpoints::default()
        };
        let client = OAuthClientConfig {
            key: "antigravity_enterprise".into(),
            label: "Test".into(),
            client_id: "cid".into(),
            client_secret: "csec".into(),
            is_builtin: true,
            request_scopes: crate::oauth::registry::default_request_scopes(),
            required_scopes: crate::oauth::registry::default_required_scopes(),
        };
        let session = crate::oauth::flow::build_authorization_session(
            client,
            54545,
            crate::oauth::flow::GOOGLE_AUTH_URL,
        )
        .unwrap();
        let tok =
            exchange_authorization_code(&transport, &endpoints, &session, "4/code", 1_900_000_000)
                .await
                .unwrap();
        let info = fetch_userinfo(&transport, &endpoints, &tok.access_token)
            .await
            .unwrap();
        assert_eq!(info.email, "alice@example.com");

        let reqs = transport.recorded.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        for req in reqs.iter() {
            assert!(!req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("user-agent")));
        }
    }
}
