use crate::domain::quota::QuotaObservation;
use crate::domain::token::{token_digest, TokenRecord};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const STORE_SCHEMA_VERSION: u32 = 1;
pub const TRANSFER_SCHEMA_VERSION: u32 = 2;
/// Inline superseded `refresh_token` SHA-256 digests kept as a bounded FIFO in `accounts/<id>.json`.
pub const MAX_PREVIOUS_RT_DIGESTS: usize = 512;

/// Validate `AccountId` strictly against path traversal and control chars (`[A-Za-z0-9_-]{1,128}`).
pub fn validate_account_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err("Account ID must be 1..=128 ASCII characters.".to_string());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Account ID may contain only ASCII letters, digits, '-' and '_'.".to_string());
    }
    Ok(())
}

/// 1. Account store index (`index.json`, schema_version: 1)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreIndex {
    pub schema_version: u32,
    pub revision: u64,
    pub selected_account_id: Option<String>,
    pub account_order: Vec<String>,
    pub updated_at: i64,
}

impl StoreIndex {
    pub fn new(now_unix: i64) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            revision: 0,
            selected_account_id: None,
            account_order: Vec::new(),
            updated_at: now_unix,
        }
    }
}

/// Structured disable reason code per Blueprint §2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisableReasonCode {
    Manual,
    RevokedOrExpiredGrant,
    ScopeReauthRequired,
    AccountSuspended,
}

/// 2. Individual account file (`accounts/<id>.json`, schema_version: 1)
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub schema_version: u32,
    pub id: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
    pub token: TokenRecord,
    #[serde(default)]
    pub token_version: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_refresh_token_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaObservation>,

    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_code: Option<DisableReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<i64>,

    #[serde(default)]
    pub validation_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_blocked_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_blocked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_url: Option<String>,

    pub created_at: i64,
    pub last_used: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_switched_in_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_switched_out_at: Option<i64>,
}

impl fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRecord")
            .field("schema_version", &self.schema_version)
            .field("id", &self.id)
            .field("email", &self.email)
            .field("name", &self.name)
            .field("custom_label", &self.custom_label)
            .field("token", &self.token)
            .field("token_version", &self.token_version)
            .field(
                "previous_rt_count",
                &self.previous_refresh_token_digests.len(),
            )
            .field("has_quota", &self.quota.is_some())
            .field("disabled", &self.disabled)
            .field("disabled_code", &self.disabled_code)
            .field(
                "disabled_detail",
                &self.disabled_detail.as_ref().map(|_| "[REDACTED]"),
            )
            .field("disabled_at", &self.disabled_at)
            .field("validation_blocked", &self.validation_blocked)
            .field(
                "validation_url",
                &self.validation_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at", &self.created_at)
            .field("last_used", &self.last_used)
            .field("last_switched_in_at", &self.last_switched_in_at)
            .field("last_switched_out_at", &self.last_switched_out_at)
            .finish()
    }
}

impl AccountRecord {
    pub fn new(id: String, email: String, token: TokenRecord, now_unix: i64) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            id,
            email,
            name: None,
            custom_label: None,
            token,
            token_version: 1,
            previous_refresh_token_digests: Vec::new(),
            quota: None,
            disabled: false,
            disabled_code: None,
            disabled_detail: None,
            disabled_at: None,
            validation_blocked: false,
            validation_blocked_until: None,
            validation_blocked_reason: None,
            validation_url: None,
            created_at: now_unix,
            last_used: 0,
            last_switched_in_at: None,
            last_switched_out_at: None,
        }
    }

    pub fn is_validation_blocked_at(&self, now_unix: i64) -> bool {
        self.validation_blocked
            && self
                .validation_blocked_until
                .is_none_or(|until| until > now_unix)
    }

    /// Record a token update/rotation, tracking up to `MAX_PREVIOUS_RT_DIGESTS` (`512`)
    /// superseded `refresh_token` SHA-256 digests inline as a bounded FIFO.
    pub fn record_token_transition(&mut self, new_token: TokenRecord) {
        let old_rt_trimmed = self.token.refresh_token.trim();
        let new_rt_trimmed = new_token.refresh_token.trim();
        if !old_rt_trimmed.is_empty() && old_rt_trimmed != new_rt_trimmed {
            push_superseded_digest(
                &mut self.previous_refresh_token_digests,
                &token_digest(old_rt_trimmed),
            );
        }
        self.token_version = self.token_version.saturating_add(1).max(1);
        self.token = new_token;
    }

    /// Record an already-computed SHA-256 `refresh_token` digest as superseded.
    pub fn record_superseded_digest(&mut self, digest: &str) {
        let trimmed = digest.trim();
        if trimmed.is_empty() || trimmed == self.token.refresh_token_fingerprint() {
            return;
        }
        push_superseded_digest(&mut self.previous_refresh_token_digests, trimmed);
    }

    /// Returns `true` if `candidate_rt` matches a previously superseded (rotated-away) `refresh_token`.
    pub fn has_superseded_refresh_token(&self, candidate_rt: &str) -> bool {
        let trimmed = candidate_rt.trim();
        !trimmed.is_empty() && self.has_superseded_refresh_token_digest(&token_digest(trimmed))
    }

    /// Returns `true` if `digest` matches an inline superseded `refresh_token` SHA-256 digest.
    pub fn has_superseded_refresh_token_digest(&self, digest: &str) -> bool {
        !digest.is_empty()
            && self
                .previous_refresh_token_digests
                .iter()
                .any(|d| d == digest)
    }

    pub fn update_quota(&mut self, quota: QuotaObservation) {
        self.quota = Some(quota);
    }
}

fn push_superseded_digest(digests: &mut Vec<String>, digest: &str) {
    digests.retain(|d| d != digest);
    digests.push(digest.to_string());
    if digests.len() > MAX_PREVIOUS_RT_DIGESTS {
        let excess = digests.len() - MAX_PREVIOUS_RT_DIGESTS;
        digests.drain(0..excess);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingAuthFlow {
    AddToken,
    Login,
    Reauthorize { target_account_id: String },
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Durable `0600` pre-userinfo token staging record (`<data_dir>/state/pending_auth/<id>.json`).
/// Ensures newly issued or rotated tokens from `/token` are persisted before `userinfo`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingAuthRecord {
    pub schema_version: u32,
    pub id: String,
    pub flow: PendingAuthFlow,
    pub token: TokenRecord,
    /// Set to `true` once `userinfo` proves a staged `Reauthorize` token belongs to a different Google email
    /// than `target_account_id`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub email_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_rt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for PendingAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAuthRecord")
            .field("schema_version", &self.schema_version)
            .field("id", &self.id)
            .field("flow", &self.flow)
            .field("email_mismatch", &self.email_mismatch)
            .field("token", &self.token)
            .field("input_rt_digest", &self.input_rt_digest)
            .field("custom_label", &self.custom_label)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// 4. Cross-machine transfer bundle (reads v0/v1/v2, writes v2)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferBundle {
    #[serde(default)]
    pub schema_version: u32,
    pub accounts: Vec<TransferAccountItem>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TransferAccountItem {
    #[serde(default)]
    pub email: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_key: Option<String>,
    #[serde(default)]
    pub is_gcp_tos: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
}

impl fmt::Debug for TransferAccountItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferAccountItem")
            .field("email", &self.email)
            .field("refresh_token", &"[REDACTED]")
            .field("name", &self.name)
            .field("oauth_client_key", &self.oauth_client_key)
            .field("is_gcp_tos", &self.is_gcp_tos)
            .field("project_id", &self.project_id)
            .field("custom_label", &self.custom_label)
            .finish()
    }
}

/// Dimension 2 of tri-state current identity (`session_identity`) per Blueprint §2.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionIdentity {
    Matched {
        account_id: String,
        email: String,
        expiry: String,
    },
    DriftedKnown {
        account_id: String,
        email: String,
        expiry: String,
    },
    DriftedExternal {
        #[serde(skip_serializing_if = "Option::is_none")]
        email_hint: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expiry: Option<String>,
    },
    Uninitialized,
    Corrupt {
        detail: String,
    },
    Unverified {
        detail: String,
    },
}

/// Dimension 3 of tri-state current identity (`runtime_state`) per Blueprint §2.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RuntimeState {
    Idle,
    ManagedRunning {
        count: usize,
        account_ids: Vec<String>,
        pids: Vec<u32>,
    },
    UnmanagedRunning {
        pids: Vec<u32>,
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        managed_account_ids: Vec<String>,
    },
    Unverified {
        detail: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_id_validation_blocks_traversal_and_special_chars() {
        assert!(validate_account_id("acc-123_ABC").is_ok());
        assert!(validate_account_id("").is_err());
        assert!(validate_account_id("../etc/passwd").is_err());
        assert!(validate_account_id("acc/1").is_err());
        assert!(validate_account_id("acc.json").is_err());
        assert!(validate_account_id("acc 1").is_err());
    }

    #[test]
    fn legacy_account_json_with_subscription_tier_deserializes_and_new_switch_fields_are_optional()
    {
        let raw = r#"{
            "schema_version": 1,
            "id": "acc-0001",
            "email": "alice@example.com",
            "token": {
                "access_token": "ya29.legacy",
                "refresh_token": "1//legacy-rt",
                "expires_in": 3600,
                "expiry_timestamp": 1900000000,
                "token_type": "Bearer"
            },
            "quota": {
                "models": [],
                "last_updated": 1800000000,
                "is_forbidden": false,
                "subscription_tier": "PRO",
                "tier_source_env": "official_cli",
                "source_env": "official_cli"
            },
            "created_at": 1700000000,
            "last_used": 1750000000
        }"#;
        let rec: AccountRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(rec.id, "acc-0001");
        assert_eq!(rec.last_used, 1_750_000_000);
        assert_eq!(rec.last_switched_in_at, None);
        assert_eq!(rec.last_switched_out_at, None);

        let reserialized = serde_json::to_string(&rec).unwrap();
        assert!(!reserialized.contains("subscription_tier"));
        assert!(!reserialized.contains("tier_source_env"));
        assert!(!reserialized.contains("last_switched_in_at"));
        assert!(!reserialized.contains("last_switched_out_at"));
    }
}
