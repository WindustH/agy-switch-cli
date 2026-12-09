use crate::domain::account::{AccountRecord, SessionIdentity};
use crate::domain::token::{
    extract_email_hint_from_jwt, sanitize_email_hint, token_digest, TokenRecord,
};
use crate::error::{format_safe_json_error, CliError, CliResult};
use crate::paths::{hex_encode, SlotKind};
use crate::session::backend::SlotInspectState;
use crate::store::repository::StoreSnapshot;
use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;

const MAX_META_BYTES: usize = 64;

fn sanitize_meta(raw: &str) -> Option<String> {
    if raw.len() > MAX_META_BYTES || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn validate_secret<'a>(
    raw: &'a str,
    field: &str,
    source: &str,
    required: bool,
) -> Result<Option<&'a str>, String> {
    if raw.len() > crate::cli::secret_input::MAX_SECRET_BYTES {
        return Err(format!(
            "{source} `{field}` exceeds maximum allowed size ({} bytes).",
            crate::cli::secret_input::MAX_SECRET_BYTES
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!(
            "{source} `{field}` contains invalid control characters."
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(format!("{source} is missing a non-empty `{field}`."))
        } else {
            Ok(None)
        };
    }
    Ok(Some(trimmed))
}

struct SerializedFields<'a> {
    access_token: &'a str,
    refresh_token: &'a str,
    id_token: Option<&'a str>,
    expiry: String,
    method: String,
    email: Option<String>,
}

fn prepare_serialize_fields<'a>(
    token: &'a TokenRecord,
    auth_method: Option<&str>,
    id_token_email: Option<&str>,
) -> CliResult<SerializedFields<'a>> {
    let source = "Session token payload";
    let access_token = validate_secret(&token.access_token, "access_token", source, false)
        .map_err(CliError::data)?
        .unwrap_or("");
    let refresh_token = validate_secret(&token.refresh_token, "refresh_token", source, true)
        .map_err(CliError::data)?
        .unwrap_or_default();
    let id_token = match token.id_token.as_deref() {
        Some(raw) => validate_secret(raw, "id_token", source, false).map_err(CliError::data)?,
        None => None,
    };
    if token.expiry_timestamp <= 0 {
        return Err(CliError::data(format!(
            "Invalid token expiry_timestamp ({}): must be positive Unix seconds.",
            token.expiry_timestamp
        )));
    }
    let expiry = crate::domain::clock::format_unix_rfc3339_micros_utc(token.expiry_timestamp)
        .ok_or_else(|| {
            CliError::data(format!(
                "Out-of-range token expiry_timestamp ({}).",
                token.expiry_timestamp
            ))
        })?;
    let method = auth_method
        .and_then(sanitize_meta)
        .unwrap_or_else(|| "consumer".to_string());
    let email = id_token_email.and_then(sanitize_email_hint);
    Ok(SerializedFields {
        access_token,
        refresh_token,
        id_token,
        expiry,
        method,
        email,
    })
}

/// Serialize `~/.gemini/antigravity-cli/antigravity-oauth-token`. Permits empty `access_token`
/// (e.g. accounts imported from refresh-only bundles) so offline `switch` can hand off to `agy`.
pub fn serialize_session_payload(token: &TokenRecord) -> CliResult<String> {
    serialize_session_payload_with_meta(token, None, None)
}

/// Serialize the active official `agy` slot payload preserving compact `id_token_email` (`agy 1.5+`).
pub fn serialize_session_payload_for_account(account: &AccountRecord) -> CliResult<String> {
    serialize_session_payload_with_meta(&account.token, None, Some(account.email.as_str()))
}

/// Generate a 43-character unpadded Base64URL `writer_id` for Antigravity App 2.x slots.
pub fn generate_app_writer_id() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Serialize the active slot payload for `SlotKind::Cli` or `SlotKind::App`.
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

/// Serialize Antigravity App 2.x `~/.gemini/jetski-standalone-oauth-token`.
pub fn serialize_app_session_payload(
    token: &TokenRecord,
    auth_method: Option<&str>,
    id_token_email: Option<&str>,
    now_unix: i64,
) -> CliResult<String> {
    let f = prepare_serialize_fields(token, auth_method, id_token_email)?;

    #[derive(Serialize)]
    struct AppToken<'a> {
        access_token: &'a str,
        token_type: &'a str,
        refresh_token: &'a str,
        expiry: String,
        expires_in: i64,
    }
    #[derive(Serialize)]
    struct AppPayload<'a> {
        token: AppToken<'a>,
        auth_method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token_email: Option<&'a str>,
        writer_id: String,
    }

    serde_json::to_string(&AppPayload {
        token: AppToken {
            access_token: f.access_token,
            token_type: "Bearer",
            refresh_token: f.refresh_token,
            expiry: f.expiry,
            expires_in: token.expiry_timestamp.saturating_sub(now_unix).max(0),
        },
        auth_method: &f.method,
        id_token_email: f.email.as_deref(),
        writer_id: generate_app_writer_id(),
    })
    .map_err(|_| CliError::data("Failed to serialize session credential payload."))
}

/// Serialize `antigravity-oauth-token` with optional `auth_method` and compact `id_token_email`.
pub fn serialize_session_payload_with_meta(
    token: &TokenRecord,
    auth_method: Option<&str>,
    id_token_email: Option<&str>,
) -> CliResult<String> {
    let f = prepare_serialize_fields(token, auth_method, id_token_email)?;

    #[derive(Serialize)]
    struct CliToken<'a> {
        access_token: &'a str,
        token_type: &'a str,
        refresh_token: &'a str,
        expiry: String,
    }
    #[derive(Serialize)]
    struct CliPayload<'a> {
        token: CliToken<'a>,
        auth_method: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id_token_email: Option<&'a str>,
    }

    serde_json::to_string(&CliPayload {
        token: CliToken {
            access_token: f.access_token,
            token_type: "Bearer",
            refresh_token: f.refresh_token,
            expiry: f.expiry,
        },
        auth_method: &f.method,
        id_token: f.id_token,
        id_token_email: f.email.as_deref(),
    })
    .map_err(|_| CliError::data("Failed to serialize session credential payload."))
}

#[derive(Clone, Debug)]
pub struct ParsedSessionPayload {
    pub raw_digest: String,
    pub refresh_token_digest: String,
    pub expiry: Option<String>,
    pub auth_method: Option<String>,
    pub email_hint: Option<String>,
}

pub fn bytes_sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Parsed official session payload for `--from-local` import and local sync-back.
/// Sensitive fields are redacted in `Debug`.
#[derive(Clone)]
pub struct ExtractedSessionToken {
    pub access_token: Option<String>,
    pub refresh_token: String,
    pub expiry: Option<String>,
    pub expiry_unix: Option<i64>,
    pub auth_method: Option<String>,
    pub id_token: Option<String>,
    /// Derived email hint (`id_token` JWT `email` claim, falling back to `agy 1.5+` `id_token_email`).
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
    let decoded = raw_str.strip_prefix("go-keyring-base64:").and_then(|b64| {
        STANDARD
            .decode(b64.trim())
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
    });
    let json: serde_json::Value = serde_json::from_str(decoded.as_deref().unwrap_or(raw_str))
        .map_err(|e| CliError::data(format_safe_json_error(source_desc, &e)))?;

    let token_obj = json.get("token");
    let field_str = |name: &str| {
        token_obj
            .and_then(|t| t.get(name))
            .and_then(|v| v.as_str())
            .or_else(|| json.get(name).and_then(|v| v.as_str()))
    };

    let raw_rt = field_str("refresh_token").ok_or_else(|| {
        CliError::data(format!(
            "{source_desc} JSON is missing a non-empty `refresh_token`."
        ))
    })?;
    let refresh_token = validate_secret(raw_rt, "refresh_token", source_desc, true)
        .map_err(CliError::data)?
        .unwrap_or_default();
    let access_token = match field_str("access_token") {
        Some(raw) => validate_secret(raw, "access_token", source_desc, false)
            .map_err(CliError::data)?
            .map(str::to_owned),
        None => None,
    };
    let id_token = match json.get("id_token").and_then(|v| v.as_str()) {
        Some(raw) => validate_secret(raw, "id_token", source_desc, false)
            .map_err(CliError::data)?
            .map(str::to_owned),
        None => None,
    };
    let expiry = field_str("expiry").and_then(sanitize_meta);
    let expiry_unix = expiry
        .as_deref()
        .and_then(crate::domain::clock::parse_rfc3339_unix_seconds);
    let auth_method = json
        .get("auth_method")
        .and_then(|v| v.as_str())
        .and_then(sanitize_meta);
    let compact_email = json
        .get("id_token_email")
        .and_then(|v| v.as_str())
        .and_then(sanitize_email_hint);
    let email_hint = id_token
        .as_deref()
        .and_then(extract_email_hint_from_jwt)
        .or(compact_email);

    Ok(ExtractedSessionToken {
        access_token,
        refresh_token: refresh_token.to_string(),
        expiry,
        expiry_unix,
        auth_method,
        id_token,
        email_hint,
        raw_digest: bytes_sha256_hex(bytes),
        refresh_token_digest: token_digest(refresh_token),
    })
}

pub fn parse_session_payload_bytes(bytes: &[u8]) -> Result<ParsedSessionPayload, String> {
    let extracted =
        extract_session_token_from_bytes(bytes, "Active session file").map_err(|e| e.message)?;
    Ok(ParsedSessionPayload {
        raw_digest: extracted.raw_digest,
        refresh_token_digest: extracted.refresh_token_digest,
        expiry: extracted.expiry,
        auth_method: extracted.auth_method,
        email_hint: extracted.email_hint,
    })
}

/// Compare real-time active slot state against local `StoreSnapshot`.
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
            if let Some(sel_acc) = snapshot
                .selected_account()
                .filter(|a| a.token.refresh_token_fingerprint() == parsed.refresh_token_digest)
            {
                return SessionIdentity::Matched {
                    account_id: sel_acc.id.clone(),
                    email: sel_acc.email.clone(),
                    expiry: parsed.expiry.clone().unwrap_or_default(),
                };
            }
            if let Some(other) = snapshot
                .accounts
                .iter()
                .find(|a| a.token.refresh_token_fingerprint() == parsed.refresh_token_digest)
            {
                return SessionIdentity::DriftedKnown {
                    account_id: other.id.clone(),
                    email: other.email.clone(),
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
    fn payload_serializes_parses_compact_email_and_rejects_bad_fields_without_echo() {
        assert!(serialize_session_payload(&sample_token(0)).is_err());
        assert!(serialize_session_payload(&sample_token(-50)).is_err());

        let encoded = serialize_session_payload(&sample_token(1_700_000_000)).unwrap();
        let val: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(val["token"]["expiry"], "2023-11-14T22:13:20.000000Z");
        assert_eq!(val["auth_method"], "consumer");
        let parsed = parse_session_payload_bytes(encoded.as_bytes()).unwrap();
        assert_eq!(parsed.refresh_token_digest, token_digest("fixture-refresh"));

        // Compact `agy 1.5+` `id_token_email` fallback and JWT precedence
        let mk_jwt = |email: &str| {
            let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
            let pay = URL_SAFE_NO_PAD.encode(serde_json::json!({"email": email}).to_string());
            format!("{hdr}.{pay}.sig")
        };
        let compact = br#"{"token":{"access_token":"ya29.c","token_type":"Bearer","refresh_token":"1//rt-c","expiry":"2099-01-01T00:00:00Z"},"id_token_email":"alice@example.com","user_tier":"PRO"}"#;
        assert_eq!(
            parse_session_payload_bytes(compact)
                .unwrap()
                .email_hint
                .as_deref(),
            Some("alice@example.com")
        );
        let both = serde_json::to_vec(&serde_json::json!({
            "token": {"refresh_token": "1//rt-b"},
            "id_token": mk_jwt("jwt@example.com"),
            "id_token_email": "compact@example.com"
        }))
        .unwrap();
        assert_eq!(
            extract_session_token_from_bytes(&both, "slot")
                .unwrap()
                .email_hint
                .as_deref(),
            Some("jwt@example.com")
        );
        let bad_jwt = serde_json::to_vec(&serde_json::json!({
            "token": {"refresh_token": "1//rt-x"},
            "id_token": mk_jwt("evil\x1b[31m@example.com"),
            "id_token_email": "fallback@example.com"
        }))
        .unwrap();
        assert_eq!(
            parse_session_payload_bytes(&bad_jwt)
                .unwrap()
                .email_hint
                .as_deref(),
            Some("fallback@example.com")
        );

        // `go-keyring-base64:` decode + empty access_token round-trip
        let wrapped = format!(
            "go-keyring-base64:{}",
            STANDARD.encode(br#"{"refresh_token":" 1//rt-b64 "}"#)
        );
        assert_eq!(
            extract_session_token_from_bytes(wrapped.as_bytes(), "keyring")
                .unwrap()
                .refresh_token,
            "1//rt-b64"
        );
        let mut empty_at = sample_token(1);
        empty_at.access_token.clear();
        let empty_val: serde_json::Value =
            serde_json::from_str(&serialize_session_payload(&empty_at).unwrap()).unwrap();
        assert_eq!(empty_val["token"]["access_token"], "");

        // Control chars and oversized secrets rejected with zero echo
        let huge = "1//".to_string() + &"a".repeat(crate::cli::secret_input::MAX_SECRET_BYTES);
        for raw in [
            serde_json::json!({"token": {"refresh_token": huge}}),
            serde_json::json!({"token": {"refresh_token": "1//BAD_SECRET\n"}}),
            serde_json::json!({"token": {"refresh_token": "1//ok", "access_token": "ya29.BAD_SECRET\t"}}),
        ] {
            let err = parse_session_payload_bytes(&serde_json::to_vec(&raw).unwrap()).unwrap_err();
            assert!(!err.contains("BAD_SECRET"), "leaked: {err}");
        }
        let mut bad_tok = sample_token(1_800_000_000);
        bad_tok.refresh_token = "1//SER_SECRET\r".into();
        assert!(!serialize_session_payload(&bad_tok)
            .unwrap_err()
            .message
            .contains("SER_SECRET"));
    }

    #[test]
    fn app_slot_payload_serializes_expires_in_and_random_writer_id() {
        let now = 1_800_000_000i64;
        let acc = AccountRecord::new(
            "acc-0001".into(),
            "alice@example.com".into(),
            sample_token(now + 3599),
            now,
        );
        let cli_val: serde_json::Value = serde_json::from_str(
            &serialize_session_payload_for_slot(&acc, SlotKind::Cli, now).unwrap(),
        )
        .unwrap();
        assert!(cli_val["token"].get("expires_in").is_none());
        assert!(cli_val.get("writer_id").is_none());

        let r1 = serialize_session_payload_for_slot(&acc, SlotKind::App, now).unwrap();
        let r2 = serialize_session_payload_for_slot(&acc, SlotKind::App, now).unwrap();
        let v1: serde_json::Value = serde_json::from_str(&r1).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&r2).unwrap();
        assert_eq!(v1["token"]["expires_in"], 3599);
        assert_eq!(v1["id_token_email"], "alice@example.com");
        assert!(v1.get("id_token").is_none());
        let (w1, w2) = (
            v1["writer_id"].as_str().unwrap(),
            v2["writer_id"].as_str().unwrap(),
        );
        assert_eq!(w1.len(), 43);
        assert_ne!(w1, w2);
        assert_eq!(
            extract_session_token_from_bytes(r1.as_bytes(), "app")
                .unwrap()
                .expiry_unix,
            Some(now + 3599)
        );
    }
}
