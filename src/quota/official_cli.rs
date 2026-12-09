use crate::domain::account::{AccountRecord, SessionIdentity};
use crate::domain::clock::{AnchoredClock, Clock};
use crate::domain::quota::{
    fraction_is_known, normalize_bucket_reset_time, QuotaBucket, QuotaGroup, QuotaObservation,
    QuotaSourceEnv,
};
use crate::error::{CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::session::backend::{CredentialBackend, SlotInspectState};
use crate::session::payload::resolve_session_identity;
use crate::store::repository::{read_headless_config_readonly, StoreRepository};
use crate::switching::executor::{
    slot_matches_selected_rotated_account, sync_back_active_slot_for_account,
};
use crate::transport::client::BoxFuture;
use crate::transport::proxy::SubprocessProxyOverride;
use crate::transport::user_agent::resolve_agy_executable;
use serde::Deserialize;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const OFFICIAL_CLI_USAGE_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_USAGE_OUTPUT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub enum OfficialCliUsageOutcome {
    Quota {
        groups: Vec<QuotaGroup>,
        description: Option<String>,
    },
    ValidationBlocked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfficialCliQuotaError {
    ExecutableNotFound,
    InvalidProxy(String),
    AuthRequired(String),
    RateLimited,
    Timeout(Duration),
    OutputTooLarge,
    CommandFailed(String),
    Protocol(String),
}

impl OfficialCliQuotaError {
    pub fn into_cli_error(self) -> CliError {
        match self {
            Self::ExecutableNotFound => CliError::env_not_ready(
                "agy_not_found",
                "Official `agy` executable not found in PATH. Install `agy` before refreshing quota.",
            ),
            Self::InvalidProxy(msg) => CliError::usage(msg),
            Self::AuthRequired(msg) => CliError::auth("official_cli_auth_required", msg),
            Self::RateLimited => CliError::io(
                "quota_rate_limited",
                "Official `agy` usage query was rate-limited. Retry later.",
            ),
            Self::Timeout(dur) => CliError::io(
                "official_cli_timeout",
                format!(
                    "Official `agy -p \"/usage\"` timed out after {}s and was terminated.",
                    dur.as_secs().max(1)
                ),
            ),
            Self::OutputTooLarge => CliError::data(format!(
                "Official `agy -p \"/usage\"` output exceeded the {} KiB safety limit.",
                MAX_USAGE_OUTPUT_BYTES / 1024
            )),
            Self::CommandFailed(msg) => CliError::io("official_cli_usage_failed", msg),
            Self::Protocol(msg) => CliError::data(msg),
        }
    }
}

pub trait OfficialCliQuotaRunner: Send + Sync {
    fn query_active_usage<'a>(
        &'a self,
        paths: &'a HeadlessPaths,
        explicit_file_backend: bool,
    ) -> BoxFuture<'a, Result<OfficialCliUsageOutcome, OfficialCliQuotaError>>;
}

/// Production official `agy -p "/usage" --output-format json < /dev/null` adapter.
#[derive(Debug, Clone)]
pub struct SystemOfficialCliRunner {
    pub timeout: Duration,
    pub proxy_override: Option<String>,
}

impl Default for SystemOfficialCliRunner {
    fn default() -> Self {
        Self {
            timeout: OFFICIAL_CLI_USAGE_TIMEOUT,
            proxy_override: None,
        }
    }
}

impl SystemOfficialCliRunner {
    pub fn with_proxy(proxy_override: Option<String>) -> Self {
        Self {
            timeout: OFFICIAL_CLI_USAGE_TIMEOUT,
            proxy_override,
        }
    }
}

impl OfficialCliQuotaRunner for SystemOfficialCliRunner {
    fn query_active_usage<'a>(
        &'a self,
        paths: &'a HeadlessPaths,
        explicit_file_backend: bool,
    ) -> BoxFuture<'a, Result<OfficialCliUsageOutcome, OfficialCliQuotaError>> {
        Box::pin(async move {
            run_official_cli_usage_subprocess(
                paths,
                explicit_file_backend,
                self.timeout,
                self.proxy_override.as_deref(),
            )
            .await
        })
    }
}

#[derive(Debug, Deserialize)]
struct RawAgyUsageOutput {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    response: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    command: Option<RawAgyCommand>,
}

#[derive(Debug, Deserialize)]
struct RawAgyCommand {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    data: Option<RawAgyUsageData>,
}

#[derive(Debug, Deserialize)]
struct RawAgyUsageData {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    groups: Vec<RawAgyUsageGroup>,
}

#[derive(Debug, Deserialize)]
struct RawAgyUsageGroup {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, alias = "displayName")]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    buckets: Vec<RawAgyUsageBucket>,
}

#[derive(Debug, Deserialize)]
struct RawAgyUsageBucket {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, alias = "bucketId")]
    bucket_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, alias = "displayName")]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    window: Option<String>,
    #[serde(default, alias = "remainingFraction")]
    remaining_fraction: Option<f64>,
    #[serde(default, alias = "resetTime")]
    reset_time: Option<String>,
}

fn text_indicates_validation_block(lower: &str) -> bool {
    lower.contains("validation_required")
        || lower.contains("validation required")
        || lower.contains("verify your account")
        || lower.contains("validation_url")
}

fn text_indicates_auth_required(lower: &str) -> bool {
    lower.contains("authentication required")
        || lower.contains("please visit the url to log in")
        || lower.contains("authentication failed")
        || lower.contains("not authenticated")
        || lower.contains("unauthenticated")
        || lower.contains("not logged in")
        || lower.contains("login required")
        || lower.contains("invalid_grant")
        || lower.contains("token expired")
        || lower.contains("invalid credentials")
        || lower.contains("401 unauthorized")
}

fn text_indicates_rate_limit(lower: &str) -> bool {
    lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("resource_exhausted")
        || lower.contains("too many requests")
        || lower.contains("429")
}

fn tail_shows_interactive_login_prompt(buf: &[u8]) -> bool {
    // Only scan a bounded trailing window so streaming reads stay O(N).
    const WINDOW: usize = 8192;
    let start = buf.len().saturating_sub(WINDOW);
    let lower = String::from_utf8_lossy(&buf[start..]).to_ascii_lowercase();
    lower.contains("please visit the url to log in")
        || (lower.contains("authentication required")
            && lower.contains("accounts.google.com/o/oauth2/auth"))
}

fn is_meaningful_agy_usage_json(parsed: &RawAgyUsageOutput) -> bool {
    parsed.status.is_some() || parsed.command.is_some() || parsed.error.is_some()
}

/// Extract `RawAgyUsageOutput` from stdout, tolerating leading/trailing non-JSON lines (`O(N)`).
fn extract_raw_agy_usage_json(stdout_bytes: &[u8]) -> Option<RawAgyUsageOutput> {
    if let Ok(direct) = serde_json::from_slice::<RawAgyUsageOutput>(stdout_bytes) {
        if is_meaningful_agy_usage_json(&direct) {
            return Some(direct);
        }
    }
    let text = std::str::from_utf8(stdout_bytes).ok()?;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with('{') {
            let start = offset + (line.len() - trimmed.len());
            let mut stream =
                serde_json::Deserializer::from_str(&text[start..]).into_iter::<RawAgyUsageOutput>();
            if let Some(Ok(candidate)) = stream.next() {
                if is_meaningful_agy_usage_json(&candidate) {
                    return Some(candidate);
                }
            }
        }
        offset += line.len();
    }
    None
}

/// Parse stdout/stderr from `agy -p "/usage" --output-format json`.
pub fn parse_official_cli_usage_output(
    exit_success: bool,
    exit_code: Option<i32>,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
) -> Result<OfficialCliUsageOutcome, OfficialCliQuotaError> {
    let parsed_json = extract_raw_agy_usage_json(stdout_bytes);
    if let Some(ref parsed) = parsed_json {
        let status_upper = parsed
            .status
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_uppercase();
        let response_lower = parsed
            .response
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let error_lower = parsed.error.as_deref().unwrap_or("").to_ascii_lowercase();

        if text_indicates_validation_block(&response_lower)
            || text_indicates_validation_block(&error_lower)
        {
            return Ok(OfficialCliUsageOutcome::ValidationBlocked {
                reason: "Official `agy` reported Google account verification is required."
                    .to_string(),
            });
        }

        if status_upper == "SUCCESS" && exit_success {
            let cmd = parsed.command.as_ref().ok_or_else(|| {
                OfficialCliQuotaError::Protocol(
                    "Official `agy -p \"/usage\"` response is missing the `command` object."
                        .to_string(),
                )
            })?;
            if let Some(ref cmd_name) = cmd.name {
                if !cmd_name.trim().is_empty() && !cmd_name.eq_ignore_ascii_case("usage") {
                    return Err(OfficialCliQuotaError::Protocol(
                        "Official `agy` returned unexpected command payload (expected `usage`)."
                            .to_string(),
                    ));
                }
            }
            let data = cmd.data.as_ref().ok_or_else(|| {
                OfficialCliQuotaError::Protocol(
                    "Official `agy -p \"/usage\"` response is missing `command.data`.".to_string(),
                )
            })?;

            let groups = data
                .groups
                .iter()
                .map(|g| QuotaGroup {
                    display_name: g
                        .name
                        .clone()
                        .or_else(|| g.display_name.clone())
                        .unwrap_or_default(),
                    description: g
                        .description
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    buckets: g
                        .buckets
                        .iter()
                        .map(|b| QuotaBucket {
                            bucket_id: b
                                .id
                                .clone()
                                .or_else(|| b.bucket_id.clone())
                                .unwrap_or_default(),
                            window: b.window.clone().unwrap_or_default(),
                            remaining_fraction: b.remaining_fraction.unwrap_or(0.0),
                            remaining_fraction_known: Some(fraction_is_known(b.remaining_fraction)),
                            reset_time: normalize_bucket_reset_time(
                                b.reset_time.as_deref().unwrap_or(""),
                                b.remaining_fraction,
                            ),
                            display_name: b.name.clone().or_else(|| b.display_name.clone()),
                            description: b.description.clone(),
                        })
                        .collect(),
                })
                .collect();

            return Ok(OfficialCliUsageOutcome::Quota {
                groups,
                description: data.description.clone(),
            });
        }
    }

    // Unified non-success / non-JSON error classification (never echoes raw stdout/stderr).
    let combined_lower = format!(
        "{}\n{}",
        std::str::from_utf8(stdout_bytes).unwrap_or(""),
        std::str::from_utf8(stderr_bytes).unwrap_or(""),
    )
    .to_ascii_lowercase();

    if text_indicates_validation_block(&combined_lower) {
        return Ok(OfficialCliUsageOutcome::ValidationBlocked {
            reason: "Official `agy` reported Google account verification is required.".to_string(),
        });
    }
    if text_indicates_auth_required(&combined_lower) {
        return Err(OfficialCliQuotaError::AuthRequired(
            "Official `agy` reported the active account is not authenticated or its credentials expired. Re-authenticate with `agy` or `agy-switch-cli auth reauthorize <ID|EMAIL>`."
                .to_string(),
        ));
    }
    if text_indicates_rate_limit(&combined_lower) {
        return Err(OfficialCliQuotaError::RateLimited);
    }
    if parsed_json.is_some() || !exit_success {
        return Err(OfficialCliQuotaError::CommandFailed(format!(
            "Official `agy -p \"/usage\"` failed (exit={exit_code:?})."
        )));
    }
    Err(OfficialCliQuotaError::Protocol(
        "Official `agy -p \"/usage\" --output-format json` did not return valid JSON.".to_string(),
    ))
}

async fn read_pipe_bounded<R: AsyncRead + Unpin>(
    pipe_opt: Option<R>,
    max_bytes: usize,
    stop_on_overflow: bool,
    auth_tx: &tokio::sync::watch::Sender<bool>,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let Some(mut pipe) = pipe_opt else {
        return (buf, false);
    };
    let mut chunk = [0u8; 4096];
    let mut signaled = false;
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => return (buf, false),
            Ok(n) => {
                if buf.len() + n > max_bytes {
                    let remain = max_bytes.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..remain]);
                    return (buf, stop_on_overflow);
                }
                buf.extend_from_slice(&chunk[..n]);
                if !signaled && tail_shows_interactive_login_prompt(&buf) {
                    signaled = true;
                    let _ = auth_tx.send(true);
                }
            }
        }
    }
}

async fn run_official_cli_usage_subprocess(
    paths: &HeadlessPaths,
    explicit_file_backend: bool,
    timeout: Duration,
    proxy_override: Option<&str>,
) -> Result<OfficialCliUsageOutcome, OfficialCliQuotaError> {
    let cfg_network = read_headless_config_readonly(paths)
        .ok()
        .map(|(cfg, _)| cfg.network);
    let proxy_directive = SubprocessProxyOverride::resolve(proxy_override, cfg_network.as_ref())
        .map_err(|e| OfficialCliQuotaError::InvalidProxy(e.message))?;

    let bin = resolve_agy_executable().ok_or(OfficialCliQuotaError::ExecutableNotFound)?;

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(["-p", "/usage", "--output-format", "json"])
        .kill_on_drop(true)
        .env("HOME", &paths.home_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    proxy_directive.apply_to_tokio_command(&mut cmd);
    if explicit_file_backend {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null");
    }

    let mut child = cmd.spawn().map_err(|e| {
        OfficialCliQuotaError::CommandFailed(format!(
            "Failed to spawn official `agy` binary '{}': {e}",
            bin.display()
        ))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (auth_tx, mut auth_rx) = tokio::sync::watch::channel(false);

    let run_fut = async {
        tokio::select! {
            res = async {
                tokio::join!(
                    child.wait(),
                    read_pipe_bounded(stdout_pipe, MAX_USAGE_OUTPUT_BYTES, true, &auth_tx),
                    read_pipe_bounded(stderr_pipe, MAX_USAGE_OUTPUT_BYTES, false, &auth_tx),
                )
            } => Ok(res),
            _ = async {
                while !*auth_rx.borrow() {
                    if auth_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => Err(OfficialCliQuotaError::AuthRequired(
                "Official `agy` prompted for interactive login (active account is unauthenticated or its grant expired). Re-authenticate with `agy` or `agy-switch-cli auth reauthorize <ID|EMAIL>`."
                    .to_string(),
            )),
        }
    };

    let outcome = match tokio::time::timeout(timeout, run_fut).await {
        Ok(Ok((Ok(status), (stdout_bytes, overflowed), (stderr_bytes, _)))) => {
            if overflowed {
                Err(OfficialCliQuotaError::OutputTooLarge)
            } else {
                parse_official_cli_usage_output(
                    status.success(),
                    status.code(),
                    &stdout_bytes,
                    &stderr_bytes,
                )
            }
        }
        Ok(Ok((Err(e), _, _))) => Err(OfficialCliQuotaError::CommandFailed(format!(
            "Failed waiting for official `agy -p \"/usage\"`: {e}"
        ))),
        Ok(Err(auth_err)) => Err(auth_err),
        Err(_) => Err(OfficialCliQuotaError::Timeout(timeout)),
    };

    if outcome.is_err() {
        let _ = child.kill().await;
    }
    outcome
}

#[derive(Debug, Clone)]
pub struct ActiveSlotQuotaRefreshOutcome {
    pub account: AccountRecord,
    pub validation_blocked: bool,
    pub token_synced_back: bool,
}

/// Resolve the currently active official slot account ID from `backend` + `StoreRepository`.
pub fn resolve_active_official_slot_account_id(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    expected_account_id: Option<&str>,
) -> CliResult<(String, u64, Option<String>)> {
    let paths = repo.paths();
    let snap = repo.read_snapshot()?;
    let slot_state = backend.inspect_slot(paths);
    let session_id = resolve_session_identity(&slot_state, &snap);

    let active_id = match session_id {
        SessionIdentity::Matched { account_id, .. }
        | SessionIdentity::DriftedKnown { account_id, .. } => account_id,
        SessionIdentity::DriftedExternal { .. } => {
            if let (SlotInspectState::Present(ref parsed), Some(sel_acc)) =
                (&slot_state, snap.selected_account())
            {
                if slot_matches_selected_rotated_account(repo, &snap, parsed, sel_acc) {
                    sel_acc.id.clone()
                } else {
                    return Err(CliError::not_found(
                        "Active official `agy` slot holds an account not saved in this store. Run `agy-switch-cli accounts add --from-local` or `agy-switch-cli switch <ID|EMAIL>` first.",
                    ));
                }
            } else {
                return Err(CliError::not_found(
                    "Active official `agy` slot holds an account not saved in this store. Run `agy-switch-cli accounts add --from-local` or `agy-switch-cli switch <ID|EMAIL>` first.",
                ));
            }
        }
        SessionIdentity::Uninitialized => {
            return Err(CliError::env_not_ready(
                "agy_uninitialized",
                format!(
                    "No active `agy` credential found at '{}'. Sign in with `agy` or switch to a saved account first.",
                    paths.active_slot_file.display()
                ),
            ));
        }
        SessionIdentity::Corrupt { detail } => {
            return Err(CliError::data(format!(
                "Active official `agy` credential slot is corrupt: {detail}"
            )));
        }
        SessionIdentity::Unverified { detail } => {
            return Err(CliError::env_not_ready(
                "slot_unverified",
                format!("Cannot verify active official `agy` credential slot: {detail}"),
            ));
        }
    };

    if let Some(exp) = expected_account_id {
        if exp != active_id {
            return Err(CliError::usage(format!(
                "Account '{exp}' is not currently active on the official `agy` slot (active: '{active_id}'). Only the currently active official slot can be refreshed via `agy -p \"/usage\"`; switch to '{exp}' first (`agy-switch-cli switch {exp}`)."
            )));
        }
    }

    Ok((
        active_id,
        snap.index.revision,
        snap.index.selected_account_id,
    ))
}

pub async fn refresh_active_slot_quota_via_official_cli_with_proxy(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    explicit_file_backend: bool,
    proxy_override: Option<String>,
    expected_account_id: Option<&str>,
    now_unix: i64,
) -> CliResult<ActiveSlotQuotaRefreshOutcome> {
    let runner = SystemOfficialCliRunner::with_proxy(proxy_override);
    refresh_active_slot_quota_with_runner(
        repo,
        backend,
        &runner,
        explicit_file_backend,
        expected_account_id,
        now_unix,
    )
    .await
}

pub async fn refresh_active_slot_quota_with_runner(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    runner: &dyn OfficialCliQuotaRunner,
    explicit_file_backend: bool,
    expected_account_id: Option<&str>,
    now_unix: i64,
) -> CliResult<ActiveSlotQuotaRefreshOutcome> {
    let clock = AnchoredClock::new(now_unix);
    let paths = repo.paths();
    if paths.slot_kind.is_app() {
        return Err(CliError::usage(
            "Live quota refresh delegates to official `agy -p \"/usage\"`, which reads the `cli` slot. Pass `--slot cli` to refresh quota via `agy`, or omit `--refresh` to view cached quotas.",
        ));
    }

    let (active_id, pre_index_rev, pre_selected_id) =
        resolve_active_official_slot_account_id(repo, backend, expected_account_id)?;
    let pre_active_email = repo.read_account_unchecked(&active_id)?.email;

    let probe_res = runner
        .query_active_usage(paths, explicit_file_backend)
        .await;

    let post_snap = repo.read_snapshot()?;
    let post_slot = backend.inspect_slot(paths);
    let post_identity = resolve_session_identity(&post_slot, &post_snap);
    let post_active_acc = post_snap.accounts.iter().find(|a| a.id == active_id);
    let post_identity_matches_active = match (&post_identity, &post_slot, post_active_acc) {
        (
            SessionIdentity::Matched { account_id, .. }
            | SessionIdentity::DriftedKnown { account_id, .. },
            _,
            Some(_),
        ) => account_id == &active_id,
        (
            SessionIdentity::DriftedExternal { .. },
            SlotInspectState::Present(parsed),
            Some(active_acc),
        ) => {
            parsed
                .email_hint
                .as_deref()
                .is_some_and(|hint| hint.eq_ignore_ascii_case(&pre_active_email))
                && slot_matches_selected_rotated_account(repo, &post_snap, parsed, active_acc)
        }
        _ => false,
    };
    if post_active_acc.is_none()
        || post_snap.index.revision != pre_index_rev
        || post_snap.index.selected_account_id != pre_selected_id
        || !post_identity_matches_active
    {
        return Err(CliError::conflict(
            "active_slot_changed_during_refresh",
            "Active account changed concurrently while official `agy -p \"/usage\"` was running; discarded stale quota result.",
        ));
    }

    let sync_outcome =
        sync_back_active_slot_for_account(repo, backend, &active_id, clock.now_unix())?;
    let usage_outcome = probe_res.map_err(OfficialCliQuotaError::into_cli_error)?;

    let mut obs = QuotaObservation::new(clock.now_unix(), QuotaSourceEnv::OfficialCli);
    obs.summary_source_env = Some(QuotaSourceEnv::OfficialCli);
    let (validation_block, allow_clear, is_validation_blocked) = match usage_outcome {
        OfficialCliUsageOutcome::Quota { groups, .. } => {
            obs.quota_groups = (!groups.is_empty()).then_some(groups);
            (None, true, false)
        }
        OfficialCliUsageOutcome::ValidationBlocked { reason } => {
            obs.is_forbidden = true;
            (Some((reason, None)), false, true)
        }
    };

    let updated = repo.with_write_lock(|tx| {
        tx.merge_quota_observation(&active_id, obs, None, validation_block, allow_clear)
    })?;

    Ok(ActiveSlotQuotaRefreshOutcome {
        account: updated,
        validation_blocked: is_validation_blocked,
        token_synced_back: sync_outcome.token_updated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_official_cli_usage_normalizes_epoch0_preamble_and_error_classes() {
        let raw = serde_json::json!({
            "status": "SUCCESS",
            "response": "ok",
            "command": {
                "name": "usage",
                "data": {
                    "description": "Account quota summary",
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "description": "Models within this group: Gemini 2.5 Pro",
                            "buckets": [
                                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.97, "reset_time": "2099-12-03T07:17:01Z"},
                                {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.95, "reset_time": "2099-11-27T11:18:26Z"}
                            ]
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {"id": "3p-weekly", "window": "weekly", "remaining_fraction": 1, "reset_time": "1970-01-01T00:00:00Z"}
                            ]
                        }
                    ]
                }
            }
        });
        let noisy = format!("Warning: preamble\n{raw}\nTrailing footer\n");
        let parsed = parse_official_cli_usage_output(
            true,
            Some(0),
            noisy.as_bytes(),
            b"debug: validation_url check passed",
        )
        .unwrap();
        let OfficialCliUsageOutcome::Quota { groups, .. } = parsed else {
            panic!("expected Quota");
        };
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1].buckets[0].reset_time, "");

        let auth_err = parse_official_cli_usage_output(
            false,
            Some(1),
            br#"{"status":"ERROR","error":"authentication failed"}"#,
            b"https://accounts.google.com/o/oauth2/auth?secret=TOP_SECRET_999",
        )
        .unwrap_err()
        .into_cli_error();
        assert_eq!(auth_err.exit_code.as_i32(), 6);
        assert_eq!(auth_err.error_code, "official_cli_auth_required");
        assert!(!auth_err.message.contains("TOP_SECRET_999"));

        let val_out = parse_official_cli_usage_output(
            false,
            Some(1),
            br#"{"status":"ERROR","error":"403 VALIDATION_REQUIRED: https://verify.example/secret-123"}"#,
            b"",
        )
        .unwrap();
        assert!(matches!(
            val_out,
            OfficialCliUsageOutcome::ValidationBlocked { ref reason } if !reason.contains("secret-123")
        ));

        let empty_ok = br#"{"status":"SUCCESS","response":"none","command":{"name":"usage","data":{"groups":[]}}}"#;
        assert!(matches!(
            parse_official_cli_usage_output(true, Some(0), empty_ok, b"validation_url ok").unwrap(),
            OfficialCliUsageOutcome::Quota { ref groups, .. } if groups.is_empty()
        ));
    }

    #[tokio::test]
    async fn official_cli_syncs_rotated_rt_and_rejects_concurrent_switch_or_wipe() {
        use crate::domain::token::TokenRecord;
        use crate::session::backend::FileSessionBackend;
        use crate::session::payload::serialize_session_payload;
        use std::sync::Arc;

        struct HookRunner(Arc<dyn Fn() + Send + Sync>);
        impl OfficialCliQuotaRunner for HookRunner {
            fn query_active_usage<'a>(
                &'a self,
                _: &'a HeadlessPaths,
                _: bool,
            ) -> BoxFuture<'a, Result<OfficialCliUsageOutcome, OfficialCliQuotaError>> {
                Box::pin(async move {
                    (self.0)();
                    Ok(OfficialCliUsageOutcome::Quota {
                        description: None,
                        groups: vec![QuotaGroup {
                            display_name: "Gemini Models".into(),
                            description: None,
                            buckets: vec![QuotaBucket {
                                bucket_id: "gemini-weekly".into(),
                                window: "weekly".into(),
                                remaining_fraction: 0.88,
                                remaining_fraction_known: Some(true),
                                reset_time: "2099-01-07T00:00:00Z".into(),
                                display_name: None,
                                description: None,
                            }],
                        }],
                    })
                })
            }
        }

        let write_slot_json = |p: &std::path::Path, at: &str, rt: &str| {
            std::fs::write(
                p,
                serde_json::to_vec(&serde_json::json!({
                    "token": {"access_token": at, "refresh_token": rt, "expiry": "2099-02-01T00:00:00Z"},
                    "id_token_email": "alice@example.com"
                }))
                .unwrap(),
            )
            .unwrap();
        };

        let tmp = tempfile::tempdir().unwrap();
        let paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        std::fs::create_dir_all(&paths.active_slot_dir).unwrap();
        let repo = StoreRepository::new(paths.clone());
        let now = 1_900_000_000i64;
        let mk_tok = |rt: &str| TokenRecord {
            access_token: "ya29.v1".into(),
            refresh_token: rt.into(),
            expires_in: 3600,
            expiry_timestamp: now + 3600,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        };
        let mut acc1 = AccountRecord::new(
            "acc-0001".into(),
            "alice@example.com".into(),
            mk_tok("1//RT_A1"),
            now,
        );
        acc1.record_superseded_digest(&crate::domain::token::token_digest("1//RT_A0"));
        let acc2 = AccountRecord::new(
            "acc-0002".into(),
            "bob@example.com".into(),
            mk_tok("1//RT_B1"),
            now,
        );
        repo.with_write_lock(|tx| {
            tx.upsert_account(acc1, true, now)?;
            tx.upsert_account(acc2, false, now)?;
            Ok(())
        })
        .unwrap();

        // Superseded RT rejected.
        write_slot_json(&paths.active_slot_file, "ya29.old", "1//RT_A0");
        assert_eq!(
            resolve_active_official_slot_account_id(&repo, &FileSessionBackend, None)
                .unwrap_err()
                .exit_code
                .as_i32(),
            3
        );

        // Fresh rotated RT synced back.
        write_slot_json(&paths.active_slot_file, "ya29.v2", "1//RT_A2");
        let out = refresh_active_slot_quota_with_runner(
            &repo,
            &FileSessionBackend,
            &HookRunner(Arc::new(|| {})),
            true,
            Some("acc-0001"),
            now + 5,
        )
        .await
        .unwrap();
        assert!(out.token_synced_back);
        assert_eq!(out.account.token.refresh_token, "1//RT_A2");

        // ABA switch during probe discarded.
        let repo_aba = repo.clone();
        let aba_err = refresh_active_slot_quota_with_runner(
            &repo,
            &FileSessionBackend,
            &HookRunner(Arc::new(move || {
                repo_aba
                    .with_write_lock(|tx| {
                        tx.commit_selected_account("acc-0002", now + 10)?;
                        tx.commit_selected_account("acc-0001", now + 11)?;
                        Ok(())
                    })
                    .unwrap();
            })),
            true,
            Some("acc-0001"),
            now + 12,
        )
        .await
        .unwrap_err();
        assert_eq!(aba_err.error_code, "active_slot_changed_during_refresh");

        // Slot wipe during probe discarded.
        let latest = repo.read_account_unchecked("acc-0001").unwrap();
        std::fs::write(
            &paths.active_slot_file,
            serialize_session_payload(&latest.token).unwrap(),
        )
        .unwrap();
        let slot_path = paths.active_slot_file.clone();
        let wipe_err = refresh_active_slot_quota_with_runner(
            &repo,
            &FileSessionBackend,
            &HookRunner(Arc::new(move || {
                let _ = std::fs::remove_file(&slot_path);
            })),
            true,
            Some("acc-0001"),
            now + 15,
        )
        .await
        .unwrap_err();
        assert_eq!(wipe_err.error_code, "active_slot_changed_during_refresh");

        // Inline superseded RT rollback during probe discarded.
        std::fs::write(
            &paths.active_slot_file,
            serialize_session_payload(&latest.token).unwrap(),
        )
        .unwrap();
        let slot_rb = paths.active_slot_file.clone();
        let rb_err = refresh_active_slot_quota_with_runner(
            &repo,
            &FileSessionBackend,
            &HookRunner(Arc::new(move || {
                write_slot_json(&slot_rb, "ya29.stale", "1//RT_A1");
            })),
            true,
            Some("acc-0001"),
            now + 20,
        )
        .await
        .unwrap_err();
        assert_eq!(rb_err.error_code, "active_slot_changed_during_refresh");
    }
}
