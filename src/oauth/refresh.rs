use crate::domain::account::{
    AccountRecord, DisableReasonCode, PendingAuthFlow, PendingAuthRecord,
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
use uuid::Uuid;

pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
pub const TOKEN_REFRESH_SKEW_SECONDS: i64 = 900; // 15 minutes

#[derive(Debug, Clone)]
pub struct OAuthEndpoints {
    pub token_url: String,
    pub userinfo_url: String,
}

impl Default for OAuthEndpoints {
    fn default() -> Self {
        Self {
            token_url: GOOGLE_TOKEN_URL.to_string(),
            userinfo_url: GOOGLE_USERINFO_URL.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthErrorKind {
    InvalidGrant,
    InsufficientScope,
    ClientAuthMismatch,
    RateLimited,
    ServerOrTransport,
    ProtocolError,
}

#[derive(Debug, Clone)]
struct OAuthError(OAuthErrorKind, String);

impl OAuthError {
    fn new(kind: OAuthErrorKind, summary: impl Into<String>) -> Self {
        Self(kind, summary.into())
    }

    fn into_cli_error(self) -> CliError {
        let Self(kind, summary) = self;
        match kind {
            OAuthErrorKind::InvalidGrant => CliError::auth(
                "oauth_invalid_grant",
                format!(
                    "{summary} Run `agy-switch-cli auth reauthorize <ID|EMAIL>` to re-authenticate."
                ),
            ),
            OAuthErrorKind::InsufficientScope => CliError::auth(
                crate::error::codes::SCOPE_REAUTH_REQUIRED,
                format!(
                    "{summary} Token refresh cannot upgrade scopes (RFC 6749 §6); run `agy-switch-cli auth reauthorize <ID|EMAIL>`."
                ),
            ),
            OAuthErrorKind::ClientAuthMismatch => CliError::auth(
                "oauth_client_mismatch",
                format!("{summary} Check `ANTIGRAVITY_OAUTH_CLIENTS` configuration."),
            ),
            OAuthErrorKind::RateLimited => {
                CliError::io("oauth_rate_limited", format!("{summary} Retry later."))
            }
            OAuthErrorKind::ServerOrTransport => CliError::io("oauth_network_error", summary),
            OAuthErrorKind::ProtocolError => CliError::auth("oauth_protocol_error", summary),
        }
    }
}

fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn build_token_record(
    raw: RawTokenResponse,
    refresh_token: String,
    client_key: String,
    inherit: Option<&TokenRecord>,
    is_gcp_tos: bool,
    post_now: i64,
) -> TokenRecord {
    let expires_in = raw.expires_in.max(60);
    TokenRecord {
        access_token: raw.access_token.trim().to_string(),
        refresh_token,
        expires_in,
        expiry_timestamp: post_now.saturating_add(expires_in).max(1),
        token_type: trim_non_empty(Some(&raw.token_type)).unwrap_or_else(|| "Bearer".into()),
        id_token: raw
            .id_token
            .filter(|s| !s.trim().is_empty())
            .or_else(|| inherit.and_then(|t| t.id_token.clone())),
        oauth_client_key: Some(client_key),
        granted_scopes: parse_scope_string(raw.scope.as_deref())
            .or_else(|| inherit.and_then(|t| t.granted_scopes.clone())),
        project_id: inherit.and_then(|t| t.project_id.clone()),
        is_gcp_tos,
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

fn classify_oauth_http_failure(resp: &HttpResponse, client_key: &str) -> OAuthError {
    let status = resp.status;
    let raw_err = serde_json::from_slice::<RawOAuthErrorBody>(&resp.body)
        .ok()
        .and_then(|b| b.error);
    let safe_tag = canonical_oauth_error_tag(raw_err.as_deref());
    let (kind, msg) = match safe_tag {
        _ if status == 429 => (
            OAuthErrorKind::RateLimited,
            format!("OAuth endpoint rate-limited (HTTP 429) for client '{client_key}'."),
        ),
        _ if status >= 500 => (
            OAuthErrorKind::ServerOrTransport,
            format!("OAuth server returned transient HTTP {status} for client '{client_key}'."),
        ),
        "invalid_grant" if status == 400 => (
            OAuthErrorKind::InvalidGrant,
            format!("OAuth grant is expired or revoked (`invalid_grant`) for client '{client_key}'."),
        ),
        "invalid_scope" | "insufficient_scope" => (
            OAuthErrorKind::InsufficientScope,
            format!("OAuth token lacks required authorization scopes for client '{client_key}'."),
        ),
        "invalid_client" | "unauthorized_client" => (
            OAuthErrorKind::ClientAuthMismatch,
            format!(
                "OAuth client authentication or binding rejected (`{safe_tag}`) for client '{client_key}'."
            ),
        ),
        _ if (status == 401 || status == 403) && response_indicates_insufficient_scope(resp) => (
            OAuthErrorKind::InsufficientScope,
            format!(
                "OAuth endpoint rejected token due to insufficient scopes (HTTP {status}) for client '{client_key}'."
            ),
        ),
        _ if status == 401 => (
            OAuthErrorKind::ClientAuthMismatch,
            format!("OAuth client credentials rejected (HTTP 401) for client '{client_key}'."),
        ),
        _ => (
            OAuthErrorKind::ProtocolError,
            format!(
                "OAuth token request rejected (HTTP {status}, error={safe_tag}) for client '{client_key}'."
            ),
        ),
    };
    OAuthError::new(kind, msg)
}

fn classify_transport_failure(err: TransportError, client_key: &str) -> OAuthError {
    OAuthError::new(
        OAuthErrorKind::ServerOrTransport,
        format!(
            "OAuth network transport error for client '{client_key}': {}",
            err.message
        ),
    )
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
) -> Result<RawTokenResponse, OAuthError> {
    let req = HttpRequest::post_form(endpoints.token_url.clone(), form, TimeoutClass::OAuthToken);
    match transport.execute(req).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            serde_json::from_slice::<RawTokenResponse>(&resp.body).map_err(|_| {
                OAuthError::new(
                    OAuthErrorKind::ProtocolError,
                    format!(
                        "OAuth token endpoint returned malformed JSON for client '{}'.",
                        client.key
                    ),
                )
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
        .map_err(OAuthError::into_cli_error)?;

    let post_now = clock.now_unix();
    let refresh_token = trim_non_empty(raw.refresh_token.as_deref()).ok_or_else(|| {
        CliError::auth(
            "missing_refresh_token",
            "Google OAuth response did not include a `refresh_token`. Revoke prior app consent in your Google Account and run `auth login` again.",
        )
    })?;

    Ok(build_token_record(
        raw,
        refresh_token,
        session.client.key.clone(),
        None,
        true,
        post_now,
    ))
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
                crate::error::codes::SCOPE_REAUTH_REQUIRED,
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
) -> Result<RawTokenResponse, OAuthError> {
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
) -> Result<(RawTokenResponse, String), OAuthError> {
    if let Some(client) = preselected {
        return refresh_raw_with_client(transport, endpoints, &client, refresh_token)
            .await
            .map(|raw| (raw, client.key));
    }
    let candidates = registry.legacy_probe_candidates();
    let mut last_err: Option<OAuthError> = None;
    for (idx, client) in candidates.iter().enumerate() {
        let has_more = idx + 1 < candidates.len();
        match refresh_raw_with_client(transport, endpoints, client, refresh_token).await {
            Ok(raw) => return Ok((raw, client.key.clone())),
            Err(err) if has_more && err.0 == OAuthErrorKind::ClientAuthMismatch => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        OAuthError::new(
            OAuthErrorKind::ClientAuthMismatch,
            "No OAuth clients configured.",
        )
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
    let rotated_rt =
        trim_non_empty(raw.refresh_token.as_deref()).unwrap_or_else(|| prev_rt.to_string());
    let was_rotated = rotated_rt != prev_rt;
    let token = build_token_record(
        raw,
        rotated_rt,
        used_client_key,
        inherit,
        is_gcp_tos,
        post_now,
    );
    (token, was_rotated)
}

fn handle_account_refresh_oauth_error(
    repo: &StoreRepository,
    account_id: &str,
    err: OAuthError,
    post_now: i64,
) -> CliError {
    let kind = err.0;
    let cli_err = err.into_cli_error();
    match kind {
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
        && persist_err.is_code(crate::error::codes::STALE_ROTATED_REFRESH_TOKEN)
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

/// Shared borrowed dependencies for OAuth token exchange, refresh, and persistence workflows.
#[derive(Clone, Copy)]
pub struct OAuthRuntime<'a> {
    pub repo: &'a StoreRepository,
    pub transport: &'a dyn HttpTransport,
    pub endpoints: &'a OAuthEndpoints,
    pub registry: &'a OAuthClientRegistry,
}

impl<'a> OAuthRuntime<'a> {
    pub fn new(
        repo: &'a StoreRepository,
        transport: &'a dyn HttpTransport,
        endpoints: &'a OAuthEndpoints,
        registry: &'a OAuthClientRegistry,
    ) -> Self {
        Self {
            repo,
            transport,
            endpoints,
            registry,
        }
    }
}

struct PendingBindMeta<'a> {
    pending_id: &'a str,
    superseded_digests: &'a [String],
    custom_label: Option<&'a str>,
    missing_scopes: &'a [String],
}

struct ReauthBindMeta<'a> {
    missing: &'a [String],
    extra_superseded: &'a [String],
    from_resume: bool,
}

fn bind_pending_account(
    repo: &StoreRepository,
    meta: PendingBindMeta<'_>,
    token: TokenRecord,
    user_info: &UserInfo,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let mut record = AccountRecord::new(
        format!("acc-{}", Uuid::new_v4().simple()),
        user_info.email.clone(),
        token,
        now_unix,
    );
    for dig in meta.superseded_digests {
        record.record_superseded_digest(dig);
    }
    record.name = user_info.display_name();
    record.custom_label = trim_non_empty(meta.custom_label);
    if !meta.missing_scopes.is_empty() {
        record.disabled = true;
        record.disabled_code = Some(DisableReasonCode::ScopeReauthRequired);
        record.disabled_detail = Some(format!(
            "Authorization missing required scope(s): {}",
            meta.missing_scopes.join(", ")
        ));
        record.disabled_at = Some(now_unix);
    }
    repo.with_write_lock(|tx| {
        let res = tx.upsert_account(record, true, now_unix)?;
        tx.remove_pending_auth(meta.pending_id)?;
        Ok(res)
    })
}

async fn refresh_existing_account_for_add(
    rt: OAuthRuntime<'_>,
    existing_acc: &AccountRecord,
    rt_trimmed: &str,
    explicit_client_key: Option<&str>,
    custom_label: Option<&str>,
    clock: &AnchoredClock,
) -> CliResult<(AccountRecord, bool)> {
    let OAuthRuntime {
        repo,
        transport,
        endpoints,
        registry,
    } = rt;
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
            crate::error::codes::SCOPE_REAUTH_REQUIRED,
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

    let u = fetch_userinfo_or_disable_scope(
        rt,
        existing_id,
        &saved_acc.token.access_token,
        "Userinfo endpoint rejected token due to insufficient scopes.",
        clock,
    )
    .await?;
    saved_acc = repo.with_write_lock(|tx| {
        tx.update_account_identity_metadata(
            existing_id,
            Some(&u.email),
            u.display_name().as_deref(),
            custom_label,
        )
    })?;

    Ok((saved_acc, false))
}

async fn fetch_userinfo_or_disable_scope(
    rt: OAuthRuntime<'_>,
    account_id: &str,
    access_token: &str,
    reason: &str,
    clock: &AnchoredClock,
) -> CliResult<UserInfo> {
    match fetch_userinfo(rt.transport, rt.endpoints, access_token).await {
        Ok(u) => Ok(u),
        Err(err) if err.is_code(crate::error::codes::SCOPE_REAUTH_REQUIRED) => {
            Err(persist_disable_or_report_io_error(
                rt.repo,
                account_id,
                DisableReasonCode::ScopeReauthRequired,
                reason.into(),
                clock.now_unix(),
                err,
            ))
        }
        Err(err) => Err(err),
    }
}

async fn finalize_new_pending_account(
    rt: OAuthRuntime<'_>,
    pending_id: &str,
    superseded_digests: &[String],
    token: TokenRecord,
    custom_label: Option<&str>,
    is_login: bool,
    clock: &AnchoredClock,
) -> CliResult<(AccountRecord, bool)> {
    let missing = rt.registry.missing_required_scopes(&token);
    let joined = missing.join(", ");
    match fetch_userinfo(rt.transport, rt.endpoints, &token.access_token).await {
        Ok(user_info) => {
            let (saved, created) = bind_pending_account(
                rt.repo,
                PendingBindMeta {
                    pending_id,
                    superseded_digests,
                    custom_label,
                    missing_scopes: &missing,
                },
                token,
                &user_info,
                clock.now_unix(),
            )?;
            if !missing.is_empty() {
                let (head, tail) = if is_login {
                    (
                        "OAuth consent",
                        "Account was saved in disabled state; run `agy-switch-cli auth reauthorize",
                    )
                } else {
                    ("Refresh token", "Token was safely saved in disabled state; run `agy-switch-cli auth reauthorize")
                };
                let verb = if is_login { "did not grant" } else { "lacks" };
                let suffix = if is_login {
                    "` and approve all scopes."
                } else {
                    "`."
                };
                return Err(CliError::auth(
                    crate::error::codes::SCOPE_REAUTH_REQUIRED,
                    format!("{head} for '{}' ({}) {verb} required OAuth scope(s) ({joined}). {tail} {}{suffix}", saved.id, saved.email, saved.id),
                ));
            }
            Ok((saved, created))
        }
        Err(_) if !missing.is_empty() => Err(CliError::auth(
            crate::error::codes::SCOPE_REAUTH_REQUIRED,
            if is_login {
                format!("OAuth consent did not grant required scope(s) ({joined}); issued token was preserved in pending_auth. Approve all requested scopes during `agy-switch-cli auth login`.")
            } else {
                format!("Refresh token lacks required OAuth scope(s) ({joined}); rotated token was preserved in pending_auth. Run `agy-switch-cli auth login` instead.")
            },
        )),
        Err(u_err) => Err(u_err),
    }
}

async fn finalize_reauthorize_pending(
    rt: OAuthRuntime<'_>,
    pending: &mut PendingAuthRecord,
    target_id: &str,
    token: TokenRecord,
    meta: ReauthBindMeta<'_>,
    clock: &AnchoredClock,
) -> CliResult<AccountRecord> {
    let repo = rt.repo;
    let ReauthBindMeta {
        missing,
        extra_superseded,
        from_resume,
    } = meta;
    let reason = if from_resume {
        "Userinfo endpoint rejected pending reauthorized token due to insufficient scopes."
    } else {
        "Userinfo endpoint rejected reauthorized token due to insufficient scopes."
    };
    let user_info =
        fetch_userinfo_or_disable_scope(rt, target_id, &token.access_token, reason, clock).await?;
    let current_acc = repo.read_account_unchecked(target_id)?;
    if !user_info.email.eq_ignore_ascii_case(&current_acc.email) {
        if !pending.email_mismatch {
            pending.email_mismatch = true;
            repo.with_write_lock(|tx| tx.save_pending_auth(pending))?;
        }
        let safe_email = crate::terminal::terminal_text(&user_info.email);
        let msg = if from_resume {
            format!(
                "Pending reauthorization email '{safe_email}' does not match target account '{}' ({}).",
                current_acc.id, current_acc.email
            )
        } else {
            format!(
                "Reauthorization completed for '{safe_email}', which does not match target account '{}' ({}). Issued token was preserved in pending_auth; use `auth login` to add a new account.",
                current_acc.id, current_acc.email
            )
        };
        return Err(CliError::auth("reauthorize_email_mismatch", msg));
    }
    let commit_now = clock.now_unix();
    let pid = pending.id.as_str();
    let updated = repo.with_write_lock(|tx| {
        let mut merged = tx.merge_reauthorized_token(
            target_id,
            token,
            user_info.display_name(),
            missing,
            commit_now,
        )?;
        if !extra_superseded.is_empty() {
            for d in extra_superseded {
                merged.record_superseded_digest(d);
            }
            tx.save_account(&merged)?;
        }
        tx.remove_pending_auth(pid)?;
        Ok(merged)
    })?;
    if !from_resume && !missing.is_empty() {
        return Err(CliError::auth(
            crate::error::codes::SCOPE_REAUTH_REQUIRED,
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

/// Exchange and durably persist a `refresh_token` during `accounts add`.
/// Persists the newly exchanged token as a `0600` `PendingAuthRecord` (or direct account update)
/// under `L3` before awaiting `fetch_userinfo`.
pub async fn bootstrap_and_persist_refresh_token(
    rt: OAuthRuntime<'_>,
    refresh_token: &str,
    explicit_client_key: Option<&str>,
    custom_label: Option<&str>,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let OAuthRuntime {
        repo,
        transport,
        endpoints,
        registry,
    } = rt;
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
                crate::error::codes::STALE_ROTATED_REFRESH_TOKEN,
                format!(
                    "Refusing to add a previously superseded (rotated-away) refresh_token for account '{}'.",
                    existing_acc.id
                ),
            ));
        }
        return refresh_existing_account_for_add(
            rt,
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
    let (pending_id, token) = if let Some(mut prev_p) = existing_pending {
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
            prev_p.flow = PendingAuthFlow::AddToken;
            prev_p.email_mismatch = false;
            let next_tok =
                refresh_pending_record_token(rt, &mut prev_p, explicit_client_key, true, &clock)
                    .await?;
            (prev_p.id, next_tok)
        }
    } else {
        let preselected = resolve_refresh_client(registry, None, explicit_client_key)?;
        let (raw, used_client_key) =
            execute_raw_refresh(transport, endpoints, registry, preselected, rt_trimmed)
                .await
                .map_err(OAuthError::into_cli_error)?;
        let post_now = clock.now_unix();
        let (tok, was_rotated) =
            normalize_refreshed_token(raw, rt_trimmed, used_client_key, None, true, post_now);
        let pending = PendingAuthRecord::new(
            PendingAuthFlow::AddToken,
            tok.clone(),
            Some(input_digest),
            custom_label,
            post_now,
        );
        save_pending_or_unpersisted(repo, &pending, was_rotated)?;
        (pending.id, tok)
    };

    finalize_new_pending_account(
        rt,
        &pending_id,
        &superseded_digests,
        token,
        custom_label,
        false,
        &clock,
    )
    .await
}

/// Complete `auth login` code exchange: exchange -> save `0600` pending -> userinfo -> L3 upsert -> remove pending.
pub async fn complete_login_exchange_locked(
    rt: OAuthRuntime<'_>,
    session: &PreparedAuthSession,
    code: &str,
    custom_label: Option<&str>,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let clock = AnchoredClock::new(now_unix);
    let token =
        exchange_authorization_code(rt.transport, rt.endpoints, session, code, now_unix).await?;
    let pending = PendingAuthRecord::new(
        PendingAuthFlow::Login,
        token.clone(),
        None,
        custom_label,
        clock.now_unix(),
    );
    save_pending_or_unpersisted(rt.repo, &pending, true)?;

    finalize_new_pending_account(rt, &pending.id, &[], token, custom_label, true, &clock).await
}

/// Complete `auth reauthorize <ID|EMAIL>` code exchange:
/// exchange -> save `0600` pending -> userinfo email match -> L3 merge -> remove pending.
pub async fn complete_reauthorize_exchange_locked(
    rt: OAuthRuntime<'_>,
    existing: &AccountRecord,
    session: &PreparedAuthSession,
    code: &str,
    now_unix: i64,
) -> CliResult<AccountRecord> {
    let clock = AnchoredClock::new(now_unix);
    let target_id = existing.id.as_str();
    let current_acc = rt.repo.read_account_unchecked(target_id)?;
    let mut new_token =
        exchange_authorization_code(rt.transport, rt.endpoints, session, code, clock.now_unix())
            .await?;
    if new_token.project_id.is_none() {
        new_token.project_id = current_acc.token.project_id.clone();
    }
    let mut pending = PendingAuthRecord::new(
        PendingAuthFlow::Reauthorize {
            target_account_id: target_id.to_string(),
        },
        new_token.clone(),
        None,
        None,
        clock.now_unix(),
    );
    save_pending_or_unpersisted(rt.repo, &pending, true)?;
    let missing = rt.registry.missing_required_scopes(&new_token);
    finalize_reauthorize_pending(
        rt,
        &mut pending,
        target_id,
        new_token,
        ReauthBindMeta {
            missing: &missing,
            extra_superseded: &[],
            from_resume: false,
        },
        &clock,
    )
    .await
}

#[derive(Debug, Clone)]
pub struct PendingResumeReport {
    pub resumed_accounts: Vec<AccountRecord>,
    pub failures: Vec<(String, String)>,
    pub unpersisted_error: Option<CliError>,
}

async fn refresh_pending_record_token(
    rt: OAuthRuntime<'_>,
    rec: &mut PendingAuthRecord,
    explicit_client_key: Option<&str>,
    is_gcp_tos: bool,
    clock: &AnchoredClock,
) -> CliResult<TokenRecord> {
    let OAuthRuntime {
        repo,
        transport,
        endpoints,
        registry,
    } = rt;
    let bound_client = resolve_refresh_client(
        registry,
        rec.token.oauth_client_key.as_deref(),
        explicit_client_key,
    )?;
    let (raw, used_key) = execute_raw_refresh(
        transport,
        endpoints,
        registry,
        bound_client,
        &rec.token.refresh_token,
    )
    .await
    .map_err(OAuthError::into_cli_error)?;
    let post_now = clock.now_unix();
    let (next_token, was_rotated) = normalize_refreshed_token(
        raw,
        &rec.token.refresh_token,
        used_key,
        Some(&rec.token),
        is_gcp_tos,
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
    let rt = OAuthRuntime::new(repo, transport, endpoints, registry);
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
                let is_gcp_tos = rec.token.is_gcp_tos;
                let _ =
                    refresh_pending_record_token(rt, &mut rec, None, is_gcp_tos, &clock).await?;
            }
            let active_token = rec.token.clone();
            let missing = registry.missing_required_scopes(&active_token);

            match rec.flow.clone() {
                PendingAuthFlow::AddToken | PendingAuthFlow::Login => {
                    let user_info =
                        fetch_userinfo(transport, endpoints, &active_token.access_token).await?;
                    let (saved, _) = bind_pending_account(
                        repo,
                        PendingBindMeta {
                            pending_id: &pid,
                            superseded_digests: &extra_superseded,
                            custom_label: rec.custom_label.as_deref(),
                            missing_scopes: &missing,
                        },
                        active_token,
                        &user_info,
                        clock.now_unix(),
                    )?;
                    Ok(saved)
                }
                PendingAuthFlow::Reauthorize { target_account_id } => {
                    finalize_reauthorize_pending(
                        rt,
                        &mut rec,
                        &target_account_id,
                        active_token,
                        ReauthBindMeta {
                            missing: &missing,
                            extra_superseded: &extra_superseded,
                            from_resume: true,
                        },
                        &clock,
                    )
                    .await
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
