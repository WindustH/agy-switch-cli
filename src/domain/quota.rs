use crate::domain::account::AccountRecord;
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUOTA_MAX_AGE_SECS: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPool {
    Gemini,
    ThirdParty,
    Argon,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSourceEnv {
    OfficialCli,
    Production,
    Daily,
    Sandbox,
    #[default]
    LegacyUnknown,
}

/// Canonical bucket IDs take precedence over translated or abbreviated labels.
/// Model-specific unknown `gemini-*` or `3p-*` buckets never fall back into shared pools.
pub fn quota_pool(bucket_id: &str, group_name: &str) -> Option<QuotaPool> {
    let id = bucket_id.trim().to_ascii_lowercase();
    match id.as_str() {
        "gemini-5h" | "gemini-weekly" => return Some(QuotaPool::Gemini),
        "3p-5h" | "3p-weekly" => return Some(QuotaPool::ThirdParty),
        "gemini-argon-wtu-weekly" => return Some(QuotaPool::Argon),
        _ => {}
    }
    if id.starts_with("gemini-argon-") {
        return Some(QuotaPool::Argon);
    }
    if id.starts_with("gemini-") || id.starts_with("3p-") {
        return None;
    }
    match group_name.trim().to_ascii_lowercase().as_str() {
        "gemini" | "gemini models" => Some(QuotaPool::Gemini),
        "claude"
        | "claude / gpt"
        | "claude/gpt"
        | "claude/gpt models"
        | "claude and gpt models" => Some(QuotaPool::ThirdParty),
        "gemini 4 argon" => Some(QuotaPool::Argon),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucket {
    pub bucket_id: String,
    pub window: String,
    pub remaining_fraction: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_fraction_known: Option<bool>,
    pub reset_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaGroup {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub buckets: Vec<QuotaBucket>,
}

/// Cached per-model display fields (omits `deny_unknown_fields` for legacy JSON compatibility).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelQuota {
    pub name: String,
    pub percentage: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentage_known: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bucket_id: Option<String>,
    pub reset_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaObservation {
    #[serde(default)]
    pub models: Vec<ModelQuota>,
    pub last_updated: i64,
    #[serde(default)]
    pub is_forbidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbidden_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_groups: Option<Vec<QuotaGroup>>,
    #[serde(default)]
    pub source_env: QuotaSourceEnv,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_source_env: Option<QuotaSourceEnv>,
}

impl QuotaObservation {
    pub fn new(now_unix: i64, source_env: QuotaSourceEnv) -> Self {
        Self {
            models: Vec::new(),
            last_updated: now_unix,
            is_forbidden: false,
            forbidden_reason: None,
            quota_groups: None,
            source_env,
            summary_source_env: None,
        }
    }
}

pub fn fraction_is_known(value: Option<f64>) -> bool {
    value.is_some_and(|v| v.is_finite() && (0.0..=1.0).contains(&v))
}

/// Returns `true` for a full unused quota bucket (`remaining_fraction >= 1.0`) whose reset timer
/// has not started yet (official `agy -p "/usage"` reports `"1970-01-01T00:00:00Z"`, normalized to `""`).
pub fn is_unused_full_bucket_reset_time(
    reset_time: &str,
    remaining_fraction: f64,
    remaining_fraction_known: Option<bool>,
) -> bool {
    if remaining_fraction_known == Some(false)
        || !remaining_fraction.is_finite()
        || remaining_fraction < 1.0
    {
        return false;
    }
    let trimmed = reset_time.trim();
    trimmed.is_empty()
        || crate::domain::clock::parse_rfc3339_unix_seconds(trimmed).is_some_and(|ts| ts <= 0)
}

/// Normalize `"1970-01-01T00:00:00Z"` (Unix `<= 0`) on full unused buckets (`remaining_fraction >= 1.0`)
/// to `""` so downstream evaluators and renderers never treat untouched pools as expired.
pub fn normalize_bucket_reset_time(raw: &str, remaining_fraction: Option<f64>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if fraction_is_known(remaining_fraction)
        && remaining_fraction.is_some_and(|f| f >= 1.0)
        && crate::domain::clock::parse_rfc3339_unix_seconds(trimmed).is_some_and(|ts| ts <= 0)
    {
        return String::new();
    }
    trimmed.to_string()
}

fn canonical_bucket_window(raw_window: &str, bucket_id_lower: &str) -> String {
    let trimmed = raw_window.trim().to_ascii_lowercase();
    if trimmed == "weekly" || bucket_id_lower.ends_with("weekly") {
        "weekly".to_string()
    } else if trimmed == "5h" || bucket_id_lower.ends_with("5h") {
        "5h".to_string()
    } else {
        trimmed
    }
}

/// Returns `true` when `QuotaObservation` is a legacy metadata-only placeholder (e.g. written by
/// `v1.2.7` offline `--from-local` before any `/usage` quota observation was recorded).
pub fn is_empty_quota_placeholder(q: &QuotaObservation) -> bool {
    q.last_updated <= 0 && q.models.is_empty() && q.quota_groups.is_none() && !q.is_forbidden
}

pub fn observed_quota_percentage(value: f64, known: Option<bool>) -> Option<i32> {
    (known != Some(false) && (known.is_some() || value != 0.0) && fraction_is_known(Some(value)))
        .then(|| (value * 100.0).round() as i32)
}

/// Four-state quota evaluation result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QuotaEval {
    Known { remaining_percentage: f64 },
    Unknown { reason: String },
    Stale { reason: String },
    Unavailable { reason: String },
}

pub fn evaluate_account_quota(
    account: &AccountRecord,
    monitored_model: &str,
    now_unix: i64,
    max_age_secs: i64,
) -> QuotaEval {
    if account.disabled {
        return QuotaEval::Unavailable {
            reason: "account_disabled".into(),
        };
    }
    if account.is_validation_blocked_at(now_unix) {
        return QuotaEval::Unavailable {
            reason: "validation_blocked".into(),
        };
    }
    let Some(ref q) = account.quota else {
        return QuotaEval::Unknown {
            reason: "no_quota".into(),
        };
    };
    evaluate_quota_observation(q, monitored_model, now_unix, max_age_secs)
}

pub fn evaluate_quota_observation(
    q: &QuotaObservation,
    monitored_model: &str,
    now_unix: i64,
    max_age_secs: i64,
) -> QuotaEval {
    if q.is_forbidden {
        return QuotaEval::Unavailable {
            reason: "quota_forbidden".into(),
        };
    }
    if is_empty_quota_placeholder(q) {
        return QuotaEval::Unknown {
            reason: "no_quota".into(),
        };
    }
    if q.last_updated > now_unix + 30 {
        return QuotaEval::Stale {
            reason: "future_timestamp".into(),
        };
    }
    if now_unix.saturating_sub(q.last_updated) > max_age_secs {
        return QuotaEval::Stale {
            reason: "stale_quota".into(),
        };
    }

    let Some(ref groups) = q.quota_groups else {
        return QuotaEval::Unknown {
            reason: "unknown_pool".into(),
        };
    };

    let trimmed = monitored_model.trim();
    let pools: Vec<QuotaPool> = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        present_pools_in_groups(groups)
    } else if trimmed.eq_ignore_ascii_case("gemini") {
        vec![QuotaPool::Gemini]
    } else if trimmed.eq_ignore_ascii_case("argon") {
        vec![QuotaPool::Argon]
    } else if trimmed.eq_ignore_ascii_case("claude")
        || trimmed.eq_ignore_ascii_case("3p")
        || trimmed.eq_ignore_ascii_case("non-gemini")
    {
        vec![QuotaPool::ThirdParty]
    } else {
        return QuotaEval::Unknown {
            reason: "unknown_pool".into(),
        };
    };

    if pools.is_empty() {
        return QuotaEval::Unknown {
            reason: "unknown_pool".into(),
        };
    }

    let mut min_val: Option<f64> = None;
    let mut saw_stale = false;
    let mut first_unknown: Option<&'static str> = None;
    for pool in pools {
        match evaluate_pool_from_groups(groups, pool, now_unix) {
            PoolGroupEval::Known(effective_pct) => {
                min_val = Some(min_val.map_or(effective_pct, |old| old.min(effective_pct)));
            }
            PoolGroupEval::Stale => saw_stale = true,
            PoolGroupEval::Unknown(reason) => {
                first_unknown.get_or_insert(reason);
            }
        }
    }
    if saw_stale {
        return QuotaEval::Stale {
            reason: "reset_deadline_passed".into(),
        };
    }
    if let Some(reason) = first_unknown {
        return QuotaEval::Unknown {
            reason: reason.into(),
        };
    }
    match min_val {
        Some(v) => QuotaEval::Known {
            remaining_percentage: v,
        },
        None => QuotaEval::Unknown {
            reason: "unknown_pool".into(),
        },
    }
}

fn present_pools_in_groups(groups: &[QuotaGroup]) -> Vec<QuotaPool> {
    [QuotaPool::Gemini, QuotaPool::ThirdParty, QuotaPool::Argon]
        .into_iter()
        .filter(|&candidate| {
            groups.iter().any(|g| {
                g.buckets
                    .iter()
                    .any(|b| quota_pool(&b.bucket_id, &g.display_name) == Some(candidate))
            })
        })
        .collect()
}

enum PoolGroupEval {
    Known(f64),
    Stale,
    Unknown(&'static str),
}

fn evaluate_pool_from_groups(
    groups: &[QuotaGroup],
    pool: QuotaPool,
    now_unix: i64,
) -> PoolGroupEval {
    let mut weekly: Option<f64> = None;
    let mut short_5h: Option<f64> = None;
    let mut matched = false;

    for group in groups {
        for bucket in &group.buckets {
            let id = bucket.bucket_id.to_ascii_lowercase();
            if quota_pool(&id, &group.display_name) != Some(pool) {
                continue;
            }
            matched = true;
            if bucket.remaining_fraction_known == Some(false)
                || (pool == QuotaPool::Argon && bucket.remaining_fraction_known != Some(true))
                || !fraction_is_known(Some(bucket.remaining_fraction))
            {
                return PoolGroupEval::Unknown("invalid_bucket");
            }

            let unused_full = is_unused_full_bucket_reset_time(
                &bucket.reset_time,
                bucket.remaining_fraction,
                bucket.remaining_fraction_known,
            );
            if !unused_full {
                let Some(reset_unix) =
                    crate::domain::clock::parse_rfc3339_unix_seconds(&bucket.reset_time)
                else {
                    return PoolGroupEval::Unknown("invalid_bucket");
                };
                if reset_unix <= now_unix {
                    return PoolGroupEval::Stale;
                }
            }

            let value = bucket.remaining_fraction * 100.0;
            match canonical_bucket_window(&bucket.window, &id).as_str() {
                "weekly" => weekly = Some(weekly.map_or(value, |old| old.min(value))),
                "5h" if pool != QuotaPool::Argon => {
                    short_5h = Some(short_5h.map_or(value, |old| old.min(value)));
                }
                _ => return PoolGroupEval::Unknown("invalid_bucket"),
            }
        }
    }

    if !matched {
        return PoolGroupEval::Unknown("unknown_pool");
    }
    let Some(weekly_pct) = weekly else {
        return PoolGroupEval::Unknown("missing_weekly_bucket");
    };
    PoolGroupEval::Known(match short_5h {
        Some(v) if pool != QuotaPool::Argon => weekly_pct.min(v),
        _ => weekly_pct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::token::TokenRecord;

    fn sample_account(now: i64) -> AccountRecord {
        AccountRecord::new(
            "acc-win-001".into(),
            "alice@example.com".into(),
            TokenRecord {
                access_token: "at".into(),
                refresh_token: "rt".into(),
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
        )
    }

    #[test]
    fn pool_identity_matches_shared_fixture() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/quota-pool-cases.json"))
                .unwrap();
        for case in cases {
            let actual = quota_pool(case["id"].as_str().unwrap(), case["name"].as_str().unwrap())
                .map(|pool| match pool {
                    QuotaPool::Gemini => "gemini",
                    QuotaPool::ThirdParty => "other",
                    QuotaPool::Argon => "argon",
                });
            assert_eq!(actual, case["pool"].as_str(), "{case}");
        }
    }

    #[test]
    fn official_cli_pure_groups_unused_epoch0_and_weekly_only_buckets() {
        let now = 1_800_000_000i64;
        assert_eq!(
            normalize_bucket_reset_time("1970-01-01T00:00:00Z", Some(1.0)),
            ""
        );
        assert_eq!(
            normalize_bucket_reset_time("1970-01-01T00:00:00Z", Some(0.5)),
            "1970-01-01T00:00:00Z"
        );

        let mut acc = sample_account(now);
        let mut obs = QuotaObservation::new(now - 60, QuotaSourceEnv::OfficialCli);
        obs.summary_source_env = Some(QuotaSourceEnv::OfficialCli);
        obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: Some("Models within this group: Gemini 2.5 Pro".into()),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.97,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-07T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.95,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-01T05:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: None,
                buckets: vec![QuotaBucket {
                    bucket_id: "3p-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 1.0,
                    remaining_fraction_known: Some(true),
                    reset_time: "1970-01-01T00:00:00Z".into(),
                    display_name: None,
                    description: None,
                }],
            },
        ]);
        acc.quota = Some(obs);

        assert_eq!(
            evaluate_account_quota(&acc, "all", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Known {
                remaining_percentage: 95.0
            }
        );
        assert_eq!(
            evaluate_account_quota(&acc, "claude", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Known {
                remaining_percentage: 100.0
            }
        );
        assert!(matches!(
            evaluate_account_quota(&acc, "argon", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Unknown { ref reason } if reason == "unknown_pool"
        ));

        // Epoch 0 on partially consumed bucket (< 1.0) stays Stale.
        let mut partial = acc.clone();
        partial
            .quota
            .as_mut()
            .unwrap()
            .quota_groups
            .as_mut()
            .unwrap()[1]
            .buckets[0]
            .remaining_fraction = 0.5;
        assert!(matches!(
            evaluate_account_quota(&partial, "claude", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Stale { ref reason } if reason == "reset_deadline_passed"
        ));

        // Legacy empty placeholder evaluates to `Unknown("no_quota")`.
        let mut placeholder = acc.clone();
        placeholder.quota = Some(QuotaObservation::new(0, QuotaSourceEnv::OfficialCli));
        assert_eq!(
            evaluate_account_quota(&placeholder, "all", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Unknown {
                reason: "no_quota".into()
            }
        );

        // Empty `bucket.window` canonicalizes by `bucket_id`.
        let mut empty_win = acc;
        for b in &mut empty_win
            .quota
            .as_mut()
            .unwrap()
            .quota_groups
            .as_mut()
            .unwrap()[0]
            .buckets
        {
            b.window.clear();
        }
        assert_eq!(
            evaluate_account_quota(&empty_win, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
            QuotaEval::Known {
                remaining_percentage: 95.0
            }
        );
    }
}
