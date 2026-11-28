use crate::domain::account::{AccountRecord, SessionIdentity};
use crate::domain::token::{
    extract_email_hint_from_jwt, sanitize_email_hint, token_digest, TokenRecord,
};
use crate::error::{format_safe_json_error, CliError, CliResult};
use crate::paths::{hex_encode, SlotKind};
use crate::session::backend::SlotInspectState;
use crate::store::repository::StoreSnapshot;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;

const MAX_AUTH_METHOD_BYTES: usize = 64;
const MAX_EXPIRY_BYTES: usize = 64;

fn sanitize_bounded_meta_field(raw: &str, max_bytes: usize) -> Option<String> {
    if raw.len() > max_bytes || raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

fn validate_required_session_secret_field<'a>(
    raw: &'a str,
    field_name: &str,
    source_desc: &str,
) -> Result<&'a str, String> {
    if raw.len() > crate::cli::secret_input::MAX_SECRET_BYTES {
        return Err(format!(
            "{source_desc} `{field_name}` exceeds maximum allowed size ({} bytes).",
            crate::cli::secret_input::MAX_SECRET_BYTES
        ));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{source_desc} `{field_name}` contains invalid control characters."
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{source_desc} is missing a non-empty `{field_name}`."
        ));
    }
    Ok(trimmed)
}

fn validate_optional_session_secret_field<'a>(
    raw_opt: Option<&'a str>,
    field_name: &str,
    source_desc: &str,
) -> Result<Option<&'a str>, String> {
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    if raw.len() > crate::cli::secret_input::MAX_SECRET_BYTES {
        return Err(format!(
            "{source_desc} `{field_name}` exceeds maximum allowed size ({} bytes).",
            crate::cli::secret_input::MAX_SECRET_BYTES
        ));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{source_desc} `{field_name}` contains invalid control characters."
        ));
    }
    let trimmed = raw.trim();
    Ok((!trimmed.is_empty()).then_some(trimmed))
}

/// Strict serializer for `~/.gemini/antigravity-cli/antigravity-oauth-token` per Blueprint §3.2.
/// Rejects empty `refresh_token`, non-positive `expiry_timestamp`, overlong (>16,384 B) tokens,
/// and control characters. Permits empty `access_token` (e.g. accounts imported from refresh-only
/// transfer bundles) so offline `switch` can write the slot and let official `agy` refresh on launch.
pub fn serialize_session_payload(token: &TokenRecord) -> CliResult<String> {
    serialize_session_payload_with_meta(token, None, None)
}

/// Serialize the active official `agy` slot payload for a verified `AccountRecord`, preserving
/// compact `id_token_email` so offline `accounts add --from-local` round-trips cleanly after
/// `switch` or `run`.
pub fn serialize_session_payload_for_account(account: &AccountRecord) -> CliResult<String> {
    serialize_session_payload_with_meta(&account.token, None, Some(account.email.as_str()))
}

/// Generate a 43-character unpadded Base64URL `writer_id` from 32 cryptographically random bytes
/// matching Antigravity App 2.x `~/.gemini/jetski-standalone-oauth-token`.
pub fn generate_app_writer_id() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Serialize the active slot payload for the requested `SlotKind`:
/// - `SlotKind::Cli`: identical to `serialize_session_payload_for_account` (`antigravity-oauth-token`);
/// - `SlotKind::App`: Antigravity App 2.x standalone/WSL2 format (`jetski-standalone-oauth-token`)
///   with `token.expires_in`, `auth_method`, `id_token_email`, and a fresh 43-char random `writer_id`.
pub fn serialize_session_payload_for_slot(
    account: &AccountRecord,
    slot_kind: SlotKind,
    now_unix: i64,
) -> CliResult<String> {
    match slot_kind {
        SlotKind::Cli => serialize_session_payload_for_account(account),
        SlotKind::App => serialize_app_session_payload(
            &account.token,
            None,
            Some(account.email.as_str()),
            now_unix,
        ),
    }
}

/// Strict serializer for Antigravity App 2.x `~/.gemini/jetski-standalone-oauth-token`.
pub fn serialize_app_session_payload(
    token: &TokenRecord,
    auth_method: Option<&str>,
    id_token_email: Option<&str>,
    now_unix: i64,
) -> CliResult<String> {
    let access_token = validate_optional_session_secret_field(
        Some(token.access_token.as_str()),
        "access_token",
        "Session token payload",
    )
    .map_err(CliError::data)?
    .unwrap_or("");
    let refresh_token = validate_required_session_secret_field(
        &token.refresh_token,
        "refresh_token",
        "Session token payload",
    )
    .map_err(CliError::data)?;
    let _ = validate_optional_session_secret_field(
        token.id_token.as_deref(),
        "id_token",
        "Session token payload",
    )
    .map_err(CliError::data)?;
    if token.expiry_timestamp <= 0 {
        return Err(CliError::data(format!(
            "Invalid token expiry_timestamp ({}): must be positive Unix seconds.",
            token.expiry_timestamp
        )));
    }
    let expiry_rfc3339 = crate::domain::clock::format_unix_rfc3339_micros_utc(
        token.expiry_timestamp,
    )
    .ok_or_else(|| {
        CliError::data(format!(
            "Out-of-range token expiry_timestamp ({}).",
            token.expiry_timestamp
        ))
    })?;
    let expires_in = token.expiry_timestamp.saturating_sub(now_unix).max(0);

    #[derive(Serialize)]
    struct AppTokenDetails<'a> {
        access_token: &'a str,
        token_type: &'a str,
        refresh_token: &'a str,
        expiry: String,
        expires_in: i64,
    }

    #[derive(Serialize)]
    struct AppPayload<'a> {
        token: AppTokenDetails<'a>,
        auth_method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token_email: Option<&'a str>,
        writer_id: String,
    }

    let effective_auth_method = auth_method
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_AUTH_METHOD_BYTES))
        .unwrap_or_else(|| "consumer".to_string());
    let effective_email = id_token_email.and_then(sanitize_email_hint);

    serde_json::to_string(&AppPayload {
        token: AppTokenDetails {
            access_token,
            token_type: "Bearer",
            refresh_token,
            expiry: expiry_rfc3339,
            expires_in,
        },
        auth_method: &effective_auth_method,
        id_token_email: effective_email.as_deref(),
        writer_id: generate_app_writer_id(),
    })
    .map_err(|_| CliError::data("Failed to serialize session credential payload."))
}

/// Strict serializer for `antigravity-oauth-token` payloads with optional metadata (`auth_method`
/// and compact `id_token_email` used by official `agy 1.5+`).
pub fn serialize_session_payload_with_meta(
    token: &TokenRecord,
    auth_method: Option<&str>,
    id_token_email: Option<&str>,
) -> CliResult<String> {
    let access_token = validate_optional_session_secret_field(
        Some(token.access_token.as_str()),
        "access_token",
        "Session token payload",
    )
    .map_err(CliError::data)?
    .unwrap_or("");
    let refresh_token = validate_required_session_secret_field(
        &token.refresh_token,
        "refresh_token",
        "Session token payload",
    )
    .map_err(CliError::data)?;
    let id_token = validate_optional_session_secret_field(
        token.id_token.as_deref(),
        "id_token",
        "Session token payload",
    )
    .map_err(CliError::data)?;
    if token.expiry_timestamp <= 0 {
        return Err(CliError::data(format!(
            "Invalid token expiry_timestamp ({}): must be positive Unix seconds.",
            token.expiry_timestamp
        )));
    }
    let expiry_rfc3339 = crate::domain::clock::format_unix_rfc3339_micros_utc(
        token.expiry_timestamp,
    )
    .ok_or_else(|| {
        CliError::data(format!(
            "Out-of-range token expiry_timestamp ({}).",
            token.expiry_timestamp
        ))
    })?;

    #[derive(Serialize)]
    struct TokenDetails<'a> {
        access_token: &'a str,
        token_type: &'a str,
        refresh_token: &'a str,
        expiry: String,
    }

    #[derive(Serialize)]
    struct Payload<'a> {
        token: TokenDetails<'a>,
        auth_method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token_email: Option<&'a str>,
    }

    let effective_auth_method = auth_method
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_AUTH_METHOD_BYTES))
        .unwrap_or_else(|| "consumer".to_string());
    let effective_email = id_token_email.and_then(sanitize_email_hint);

    serde_json::to_string(&Payload {
        token: TokenDetails {
            access_token,
            token_type: "Bearer",
            refresh_token,
            expiry: expiry_rfc3339,
        },
        auth_method: &effective_auth_method,
        id_token,
        id_token_email: effective_email.as_deref(),
    })
    .map_err(|_| CliError::data("Failed to serialize session credential payload."))
}

fn extract_compact_id_token_email_from_session_json(json: &serde_json::Value) -> Option<String> {
    json.get("id_token_email")
        .and_then(|v| v.as_str())
        .and_then(sanitize_email_hint)
}

fn extract_email_hint_from_session_json(
    json: &serde_json::Value,
    compact_id_token_email: Option<&str>,
) -> Option<String> {
    json.get("id_token")
        .and_then(|v| v.as_str())
        .and_then(extract_email_hint_from_jwt)
        .or_else(|| compact_id_token_email.map(str::to_owned))
}

#[derive(Clone)]
pub struct ParsedSessionPayload {
    pub raw_digest: String,
    pub refresh_token_digest: String,
    pub expiry: Option<String>,
    pub auth_method: Option<String>,
    pub email_hint: Option<String>,
}

impl fmt::Debug for ParsedSessionPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedSessionPayload")
            .field("raw_digest", &self.raw_digest)
            .field("refresh_token_digest", &self.refresh_token_digest)
            .field("expiry", &self.expiry)
            .field("auth_method", &self.auth_method)
            .field("email_hint", &self.email_hint)
            .finish()
    }
}

pub fn bytes_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Extract the raw `refresh_token` from an official Antigravity session JSON payload
/// (supporting optional `go-keyring-base64:` prefix and both `token.refresh_token` and top-level `refresh_token`).
/// Caller MUST treat the returned string as a secret and never echo or log it.
pub fn extract_raw_refresh_token_from_session_bytes(
    bytes: &[u8],
    source_desc: &str,
) -> CliResult<String> {
    let raw_str = std::str::from_utf8(bytes)
        .map_err(|_| CliError::data(format!("{source_desc} is not valid UTF-8.")))?;
    let trimmed = raw_str.strip_prefix("go-keyring-base64:").and_then(|b64| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD
            .decode(b64.trim())
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
    });
    let effective_json_str = trimmed.as_deref().unwrap_or(raw_str);

    let json: serde_json::Value = serde_json::from_str(effective_json_str)
        .map_err(|e| CliError::data(format_safe_json_error(source_desc, &e)))?;

    let token_obj = json.get("token");
    let raw_refresh_token = token_obj
        .and_then(|t| t.get("refresh_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("refresh_token").and_then(|v| v.as_str()))
        .ok_or_else(|| {
            CliError::data(format!(
                "{source_desc} JSON is missing a non-empty `refresh_token`."
            ))
        })?;
    let refresh_token =
        validate_required_session_secret_field(raw_refresh_token, "refresh_token", source_desc)
            .map_err(CliError::data)?;

    let raw_access_token = token_obj
        .and_then(|t| t.get("access_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("access_token").and_then(|v| v.as_str()));
    let _ = validate_optional_session_secret_field(raw_access_token, "access_token", source_desc)
        .map_err(CliError::data)?;

    let raw_id_token = json.get("id_token").and_then(|v| v.as_str());
    let _ = validate_optional_session_secret_field(raw_id_token, "id_token", source_desc)
        .map_err(CliError::data)?;

    Ok(refresh_token.to_string())
}

/// Full parsed representation of an official `antigravity-oauth-token` / keyring payload used for
/// offline `--from-local` import and local pre-switch / post-`/usage` sync-back.
/// Sensitive fields are redacted in `Debug` output.
#[derive(Clone)]
pub struct ExtractedSessionToken {
    pub access_token: Option<String>,
    pub refresh_token: String,
    pub expiry: Option<String>,
    pub expiry_unix: Option<i64>,
    pub auth_method: Option<String>,
    pub id_token: Option<String>,
    /// Preserved compact `id_token_email` field from `agy 1.5+` (distinct from JWT-derived `email_hint`).
    pub id_token_email: Option<String>,
    /// Derived email hint (`id_token` JWT `email` claim, falling back to `id_token_email`).
    pub email_hint: Option<String>,
    pub raw_digest: String,
    pub refresh_token_digest: String,
}

impl fmt::Debug for ExtractedSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedSessionToken")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("refresh_token", &"[REDACTED]")
            .field("expiry", &self.expiry)
            .field("expiry_unix", &self.expiry_unix)
            .field("auth_method", &self.auth_method)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("id_token_email", &self.id_token_email)
            .field("email_hint", &self.email_hint)
            .field("raw_digest", &self.raw_digest)
            .field("refresh_token_digest", &self.refresh_token_digest)
            .finish()
    }
}

pub fn extract_session_token_from_bytes(
    bytes: &[u8],
    source_desc: &str,
) -> CliResult<ExtractedSessionToken> {
    let raw_str = std::str::from_utf8(bytes)
        .map_err(|_| CliError::data(format!("{source_desc} is not valid UTF-8.")))?;
    let trimmed = raw_str.strip_prefix("go-keyring-base64:").and_then(|b64| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD
            .decode(b64.trim())
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
    });
    let effective_json_str = trimmed.as_deref().unwrap_or(raw_str);

    let json: serde_json::Value = serde_json::from_str(effective_json_str)
        .map_err(|e| CliError::data(format_safe_json_error(source_desc, &e)))?;

    let token_obj = json.get("token");
    let raw_refresh_token = token_obj
        .and_then(|t| t.get("refresh_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("refresh_token").and_then(|v| v.as_str()))
        .ok_or_else(|| {
            CliError::data(format!(
                "{source_desc} JSON is missing a non-empty `refresh_token`."
            ))
        })?;
    let refresh_token =
        validate_required_session_secret_field(raw_refresh_token, "refresh_token", source_desc)
            .map_err(CliError::data)?;

    let raw_access_token = token_obj
        .and_then(|t| t.get("access_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("access_token").and_then(|v| v.as_str()));
    let access_token =
        validate_optional_session_secret_field(raw_access_token, "access_token", source_desc)
            .map_err(CliError::data)?
            .map(str::to_owned);
    let expiry = token_obj
        .and_then(|t| t.get("expiry"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("expiry").and_then(|v| v.as_str()))
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_EXPIRY_BYTES));
    let expiry_unix = expiry
        .as_deref()
        .and_then(crate::domain::clock::parse_rfc3339_unix_seconds);
    let auth_method = json
        .get("auth_method")
        .and_then(|v| v.as_str())
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_AUTH_METHOD_BYTES));
    let raw_id_token = json.get("id_token").and_then(|v| v.as_str());
    let id_token = validate_optional_session_secret_field(raw_id_token, "id_token", source_desc)
        .map_err(CliError::data)?
        .map(str::to_owned);
    let id_token_email = extract_compact_id_token_email_from_session_json(&json);
    let email_hint = extract_email_hint_from_session_json(&json, id_token_email.as_deref());

    Ok(ExtractedSessionToken {
        access_token,
        refresh_token: refresh_token.to_string(),
        expiry,
        expiry_unix,
        auth_method,
        id_token,
        id_token_email,
        email_hint,
        raw_digest: bytes_sha256_hex(bytes),
        refresh_token_digest: token_digest(refresh_token),
    })
}

pub fn parse_session_payload_bytes(bytes: &[u8]) -> Result<ParsedSessionPayload, String> {
    let raw_str = std::str::from_utf8(bytes)
        .map_err(|_| "Active session file is not valid UTF-8.".to_string())?;
    let trimmed = raw_str.strip_prefix("go-keyring-base64:").and_then(|b64| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD
            .decode(b64.trim())
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
    });
    let effective_json_str = trimmed.as_deref().unwrap_or(raw_str);

    let json: serde_json::Value = serde_json::from_str(effective_json_str)
        .map_err(|e| format_safe_json_error("Active session file", &e))?;

    let token_obj = json.get("token");
    let raw_refresh_token = token_obj
        .and_then(|t| t.get("refresh_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("refresh_token").and_then(|v| v.as_str()))
        .ok_or_else(|| "Active session JSON is missing a non-empty `refresh_token`.".to_string())?;
    let refresh_token = validate_required_session_secret_field(
        raw_refresh_token,
        "refresh_token",
        "Active session JSON",
    )?;
    let raw_access_token = token_obj
        .and_then(|t| t.get("access_token"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("access_token").and_then(|v| v.as_str()));
    let _ = validate_optional_session_secret_field(
        raw_access_token,
        "access_token",
        "Active session JSON",
    )?;
    let raw_id_token = json.get("id_token").and_then(|v| v.as_str());
    let _ =
        validate_optional_session_secret_field(raw_id_token, "id_token", "Active session JSON")?;

    let expiry = token_obj
        .and_then(|t| t.get("expiry"))
        .and_then(|v| v.as_str())
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_EXPIRY_BYTES));
    let auth_method = json
        .get("auth_method")
        .and_then(|v| v.as_str())
        .and_then(|s| sanitize_bounded_meta_field(s, MAX_AUTH_METHOD_BYTES));
    let compact_email = extract_compact_id_token_email_from_session_json(&json);
    let email_hint = extract_email_hint_from_session_json(&json, compact_email.as_deref());

    Ok(ParsedSessionPayload {
        raw_digest: bytes_sha256_hex(bytes),
        refresh_token_digest: token_digest(refresh_token),
        expiry,
        auth_method,
        email_hint,
    })
}

/// Compare real-time active slot state against local `StoreSnapshot` per Blueprint §2.2.
pub fn resolve_session_identity(
    slot_state: &SlotInspectState,
    snapshot: &StoreSnapshot,
) -> SessionIdentity {
    match slot_state {
        SlotInspectState::Uninitialized | SlotInspectState::AbsentInInitializedDir => {
            SessionIdentity::Uninitialized
        }
        SlotInspectState::Corrupt(detail) => SessionIdentity::Corrupt {
            detail: detail.clone(),
        },
        SlotInspectState::Unverified(detail) => SessionIdentity::Unverified {
            detail: detail.clone(),
        },
        SlotInspectState::Present(parsed) => {
            let selected_id = snapshot.index.selected_account_id.as_deref();
            // Check selected account first in case of identical refresh_token across imports
            if let Some(sel_id) = selected_id {
                if let Some(sel_acc) = snapshot.accounts.iter().find(|a| a.id == sel_id) {
                    if sel_acc.token.refresh_token_fingerprint() == parsed.refresh_token_digest {
                        return SessionIdentity::Matched {
                            account_id: sel_acc.id.clone(),
                            email: sel_acc.email.clone(),
                            expiry: parsed.expiry.clone().unwrap_or_default(),
                        };
                    }
                }
            }

            if let Some(other_acc) = snapshot
                .accounts
                .iter()
                .find(|a| a.token.refresh_token_fingerprint() == parsed.refresh_token_digest)
            {
                return SessionIdentity::DriftedKnown {
                    account_id: other_acc.id.clone(),
                    email: other_acc.email.clone(),
                    expiry: parsed.expiry.clone().unwrap_or_default(),
                };
            }

            SessionIdentity::DriftedExternal {
                email_hint: parsed.email_hint.clone(),
                expiry: parsed.expiry.clone(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_token(expiry_ts: i64) -> TokenRecord {
        TokenRecord {
            access_token: "fixture-access".into(),
            refresh_token: "fixture-refresh".into(),
            expires_in: 3600,
            expiry_timestamp: expiry_ts,
            token_type: "Bearer".into(),
            id_token: Some("fixture-id".into()),
            oauth_client_key: None,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        }
    }

    #[test]
    fn payload_rejects_non_positive_expiry_and_matches_official_contract() {
        assert!(serialize_session_payload(&sample_token(0)).is_err());
        assert!(serialize_session_payload(&sample_token(-50)).is_err());

        let encoded = serialize_session_payload(&sample_token(1_700_000_000)).unwrap();
        let val: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            val,
            serde_json::json!({
                "token": {
                    "access_token": "fixture-access",
                    "token_type": "Bearer",
                    "refresh_token": "fixture-refresh",
                    "expiry": "2023-11-14T22:13:20.000000Z"
                },
                "auth_method": "consumer",
                "id_token": "fixture-id"
            })
        );
        let parsed = parse_session_payload_bytes(encoded.as_bytes()).unwrap();
        assert_eq!(parsed.refresh_token_digest, token_digest("fixture-refresh"));

        // Official `agy 1.5+` compact `id_token_email` fallback when `id_token` JWT is absent
        // (optional legacy `user_tier` field on disk is silently ignored)
        let compact = br#"{"token":{"access_token":"ya29.c","token_type":"Bearer","refresh_token":"1//rt-c","expiry":"2099-01-01T00:00:00Z"},"auth_method":"consumer","id_token_email":"alice@example.com","user_tier":"PRO"}"#;
        let parsed_compact = parse_session_payload_bytes(compact).unwrap();
        assert_eq!(
            parsed_compact.email_hint.as_deref(),
            Some("alice@example.com")
        );
        let extracted_compact = extract_session_token_from_bytes(compact, "slot").unwrap();
        assert_eq!(
            extracted_compact.id_token_email.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            extracted_compact.email_hint.as_deref(),
            Some("alice@example.com")
        );

        // P2-04: JWT and compact `id_token_email` coexist with different values ->
        // display `email_hint` prefers JWT while `id_token_email` preserves original compact field.
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let mk_jwt = |email: &str| {
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
            let pay = URL_SAFE_NO_PAD.encode(serde_json::json!({"email": email}).to_string());
            format!("{hdr}.{pay}.sig")
        };
        let both_json = serde_json::json!({
            "token": {"access_token": "ya29.b", "token_type": "Bearer", "refresh_token": "1//rt-b", "expiry": "2099-01-01T00:00:00Z"},
            "auth_method": "consumer",
            "id_token": mk_jwt("jwt-user@example.com"),
            "id_token_email": "compact-user@example.com"
        });
        let both_bytes = serde_json::to_vec(&both_json).unwrap();
        let ex_both = extract_session_token_from_bytes(&both_bytes, "slot").unwrap();
        assert_eq!(ex_both.email_hint.as_deref(), Some("jwt-user@example.com"));
        assert_eq!(
            ex_both.id_token_email.as_deref(),
            Some("compact-user@example.com")
        );
        let rewritten = serialize_session_payload_with_meta(
            &sample_token(1_800_000_000),
            ex_both.auth_method.as_deref(),
            ex_both.id_token_email.as_deref(),
        )
        .unwrap();
        let rewritten_val: serde_json::Value = serde_json::from_str(&rewritten).unwrap();
        assert_eq!(rewritten_val["id_token_email"], "compact-user@example.com");
        assert!(rewritten_val.get("user_tier").is_none());

        // Offline switch for transfer-bundle imported accounts (`access_token == ""`, `expiry_timestamp == 1`)
        let mut empty_at_tok = sample_token(1);
        empty_at_tok.access_token = String::new();
        let encoded_empty_at = serialize_session_payload(&empty_at_tok).unwrap();
        let empty_at_val: serde_json::Value = serde_json::from_str(&encoded_empty_at).unwrap();
        assert_eq!(empty_at_val["token"]["access_token"], "");
        assert_eq!(
            empty_at_val["token"]["expiry"],
            "1970-01-01T00:00:01.000000Z"
        );

        // Bad JWT or JWT with internal OR trailing control characters (LF/CR/TAB) falls back cleanly to `id_token_email`.
        for bad_jwt in [
            "not-a-jwt".to_string(),
            mk_jwt("evil\x1b[31m@example.com"),
            mk_jwt("trailing-lf@example.com\n"),
            mk_jwt("trailing-tab@example.com\t"),
            mk_jwt(&format!("{}@example.com", "a".repeat(320))),
        ] {
            let payload_json = serde_json::json!({
                "token": {"access_token": "ya29.x", "token_type": "Bearer", "refresh_token": "1//rt-x", "expiry": "2099-01-01T00:00:00Z"},
                "id_token": bad_jwt,
                "id_token_email": "fallback@example.com"
            });
            let raw = serde_json::to_vec(&payload_json).unwrap();
            let parsed_fb = parse_session_payload_bytes(&raw).unwrap();
            assert_eq!(
                parsed_fb.email_hint.as_deref(),
                Some("fallback@example.com")
            );
            let ex_fb = extract_session_token_from_bytes(&raw, "slot").unwrap();
            assert_eq!(ex_fb.email_hint.as_deref(), Some("fallback@example.com"));
            assert_eq!(
                ex_fb.id_token_email.as_deref(),
                Some("fallback@example.com")
            );
        }

        // R2-03: Unified length & control-char bounds on raw credential fields across read, extract, and serialize (zero echo!)
        let huge_secret =
            "1//".to_string() + &"a".repeat(crate::cli::secret_input::MAX_SECRET_BYTES);
        for (label, raw_json) in [
            (
                "overlong_rt",
                serde_json::json!({"token": {"refresh_token": huge_secret}}),
            ),
            (
                "lf_rt",
                serde_json::json!({"token": {"refresh_token": "1//rt-bad-LF-SECRET\n"}}),
            ),
            (
                "ctrl_at",
                serde_json::json!({"token": {"refresh_token": "1//rt-ok", "access_token": "ya29.bad-AT-SECRET\n"}}),
            ),
            (
                "top_level_ctrl_at",
                serde_json::json!({"refresh_token": "1//rt-ok", "access_token": "ya29.bad-TOP-AT-SECRET\t"}),
            ),
            (
                "ctrl_id",
                serde_json::json!({"token": {"refresh_token": "1//rt-ok"}, "id_token": "eyJ.bad-ID-SECRET\n"}),
            ),
            (
                "c1_ctrl_id",
                serde_json::json!({"token": {"refresh_token": "1//rt-ok"}, "id_token": "eyJ.bad-C1-ID-SECRET\u{0085}"}),
            ),
            (
                "overlong_at",
                serde_json::json!({"token": {"refresh_token": "1//rt-ok", "access_token": huge_secret}}),
            ),
            (
                "overlong_id",
                serde_json::json!({"token": {"refresh_token": "1//rt-ok"}, "id_token": huge_secret}),
            ),
        ] {
            let raw_bytes = serde_json::to_vec(&raw_json).unwrap();
            let p_err = parse_session_payload_bytes(&raw_bytes)
                .expect_err(&format!("{label} should fail parse_session_payload_bytes"));
            assert!(
                !p_err.contains("SECRET"),
                "leaked secret in {label}: {p_err}"
            );
            let e_err = extract_session_token_from_bytes(&raw_bytes, "slot").expect_err(&format!(
                "{label} should fail extract_session_token_from_bytes"
            ));
            assert_eq!(e_err.exit_code.as_i32(), 1);
            assert_eq!(e_err.error_code, "data_error");
            assert!(
                !e_err.message.contains("SECRET"),
                "leaked secret in {label}: {}",
                e_err.message
            );
            let r_err = extract_raw_refresh_token_from_session_bytes(&raw_bytes, "slot")
                .expect_err(&format!(
                    "{label} should fail extract_raw_refresh_token_from_session_bytes"
                ));
            assert_eq!(r_err.exit_code.as_i32(), 1);
            assert_eq!(r_err.error_code, "data_error");
            assert!(
                !r_err.message.contains("SECRET"),
                "leaked secret in raw extractor {label}: {}",
                r_err.message
            );
        }

        // `go-keyring-base64:`-wrapped bad optional field is also rejected with zero echo.
        {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let b64_bad = format!(
                "go-keyring-base64:{}",
                STANDARD.encode(
                    serde_json::to_vec(&serde_json::json!({
                        "token": {"refresh_token": "1//rt-ok", "access_token": "ya29.B64_SECRET\r"}
                    }))
                    .unwrap()
                )
            );
            let err = extract_raw_refresh_token_from_session_bytes(b64_bad.as_bytes(), "keyring")
                .unwrap_err();
            assert_eq!(err.exit_code.as_i32(), 1);
            assert_eq!(err.error_code, "data_error");
            assert!(!err.message.contains("B64_SECRET"));
        }

        // Positive cases for `extract_raw_refresh_token_from_session_bytes`:
        // omitted optional fields (refresh-only), compact `agy 1.5+`, explicit null/blank optional fields,
        // and exact `MAX_SECRET_BYTES` boundary values MUST continue to succeed.
        let exact_max = "x".repeat(crate::cli::secret_input::MAX_SECRET_BYTES);
        for (label, raw_json, expected_rt) in [
            (
                "refresh_only_nested",
                serde_json::json!({"token": {"refresh_token": " 1//rt-only "}}),
                "1//rt-only",
            ),
            (
                "refresh_only_top",
                serde_json::json!({"refresh_token": "1//rt-top"}),
                "1//rt-top",
            ),
            (
                "compact_no_id_token",
                serde_json::json!({
                    "token": {"access_token": "ya29.c", "refresh_token": "1//rt-compact"},
                    "id_token_email": "alice@example.com",
                    "user_tier": "PRO"
                }),
                "1//rt-compact",
            ),
            (
                "null_and_blank_optionals",
                serde_json::json!({
                    "token": {"refresh_token": "1//rt-null", "access_token": null},
                    "id_token": "   "
                }),
                "1//rt-null",
            ),
            (
                "exact_max_boundary",
                serde_json::json!({
                    "token": {"refresh_token": exact_max, "access_token": exact_max},
                    "id_token": exact_max
                }),
                exact_max.as_str(),
            ),
        ] {
            let raw_bytes = serde_json::to_vec(&raw_json).unwrap();
            let got = extract_raw_refresh_token_from_session_bytes(&raw_bytes, "slot")
                .unwrap_or_else(|e| panic!("{label} should succeed: {}", e.message));
            assert_eq!(got, expected_rt, "label={label}");
            assert!(
                parse_session_payload_bytes(&raw_bytes).is_ok(),
                "{label} should parse"
            );
            assert!(
                extract_session_token_from_bytes(&raw_bytes, "slot").is_ok(),
                "{label} should extract"
            );
        }

        // Serializer enforces the exact same control-char and size bounds without echoing secrets.
        let mut bad_tok_at = sample_token(1_800_000_000);
        bad_tok_at.access_token = "ya29.SER_AT_SECRET\n".into();
        let ser_at_err = serialize_session_payload(&bad_tok_at).unwrap_err();
        assert!(!ser_at_err.message.contains("SER_AT_SECRET"));

        let mut bad_tok_rt = sample_token(1_800_000_000);
        bad_tok_rt.refresh_token = "1//SER_RT_SECRET\r".into();
        let ser_rt_err = serialize_session_payload(&bad_tok_rt).unwrap_err();
        assert!(!ser_rt_err.message.contains("SER_RT_SECRET"));

        let mut bad_tok_id = sample_token(1_800_000_000);
        bad_tok_id.id_token = Some("eyJ.SER_ID_SECRET\n".into());
        let ser_id_err = serialize_session_payload(&bad_tok_id).unwrap_err();
        assert!(!ser_id_err.message.contains("SER_ID_SECRET"));

        let mut huge_tok = sample_token(1_800_000_000);
        huge_tok.access_token =
            "ya29.".to_string() + &"z".repeat(crate::cli::secret_input::MAX_SECRET_BYTES);
        assert!(serialize_session_payload(&huge_tok).is_err());

        let overlong_meta_json = serde_json::to_vec(&serde_json::json!({
            "token": {"refresh_token": "1//rt-ok"},
            "id_token_email": format!("{}@example.com", "b".repeat(320))
        }))
        .unwrap();
        let parsed_over = parse_session_payload_bytes(&overlong_meta_json).unwrap();
        assert_eq!(parsed_over.email_hint, None);
    }

    #[test]
    fn app_slot_payload_serializes_expires_in_and_random_43char_writer_id_and_round_trips() {
        let now = 1_800_000_000i64;
        let acc = AccountRecord::new(
            "acc-0001".into(),
            "alice@example.com".into(),
            sample_token(now + 3599),
            now,
        );

        // Cli slot preserves exact v1.3.0 schema (no expires_in / writer_id)
        let cli_raw = serialize_session_payload_for_slot(&acc, SlotKind::Cli, now).unwrap();
        let cli_val: serde_json::Value = serde_json::from_str(&cli_raw).unwrap();
        assert!(cli_val["token"].get("expires_in").is_none());
        assert!(cli_val.get("writer_id").is_none());

        // App slot serializes exact jetski-standalone-oauth-token schema with random 43-char Base64URL writer_id
        let app_raw_1 = serialize_session_payload_for_slot(&acc, SlotKind::App, now).unwrap();
        let app_raw_2 = serialize_session_payload_for_slot(&acc, SlotKind::App, now).unwrap();
        let v1: serde_json::Value = serde_json::from_str(&app_raw_1).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&app_raw_2).unwrap();
        assert_eq!(v1["token"]["access_token"], "fixture-access");
        assert_eq!(v1["token"]["token_type"], "Bearer");
        assert_eq!(v1["token"]["refresh_token"], "fixture-refresh");
        assert_eq!(v1["token"]["expires_in"], 3599);
        assert_eq!(v1["auth_method"], "consumer");
        assert_eq!(v1["id_token_email"], "alice@example.com");
        assert!(v1.get("id_token").is_none());

        let w1 = v1["writer_id"].as_str().unwrap();
        let w2 = v2["writer_id"].as_str().unwrap();
        assert_eq!(w1.len(), 43);
        assert_eq!(w2.len(), 43);
        assert_ne!(w1, w2);
        assert!(w1
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')));

        // Round-trip parsing via existing extractors
        let parsed = parse_session_payload_bytes(app_raw_1.as_bytes()).unwrap();
        assert_eq!(parsed.email_hint.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.refresh_token_digest, token_digest("fixture-refresh"));
        let extracted = extract_session_token_from_bytes(app_raw_1.as_bytes(), "app slot").unwrap();
        assert_eq!(extracted.email_hint.as_deref(), Some("alice@example.com"));
        assert_eq!(extracted.expiry_unix, Some(now + 3599));

        // Expired / transfer-bundle epoch-1 token clamps `expires_in` to 0
        let mut exp_acc = acc;
        exp_acc.token.access_token = String::new();
        exp_acc.token.expiry_timestamp = 1;
        let exp_raw = serialize_session_payload_for_slot(&exp_acc, SlotKind::App, now).unwrap();
        let exp_val: serde_json::Value = serde_json::from_str(&exp_raw).unwrap();
        assert_eq!(exp_val["token"]["expires_in"], 0);
    }
}
