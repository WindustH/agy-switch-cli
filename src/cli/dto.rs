use crate::domain::account::{
    AccountRecord, DisableReasonCode, RuntimeState, SessionIdentity, STORE_SCHEMA_VERSION,
};
use crate::domain::quota::{
    is_unused_full_bucket_reset_time, observed_quota_percentage, quota_pool, ModelQuota,
    QuotaBucket, QuotaEval, QuotaGroup, QuotaObservation, QuotaPool, QuotaSourceEnv,
};
use serde::Serialize;

/// Strip terminal control characters (including ANSI ESC `\x1b`) from dynamic human-readable strings.
pub fn terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

pub fn format_pct(value: Option<i32>) -> String {
    value
        .map(|v| format!("{v}%"))
        .unwrap_or_else(|| "—".to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonSuccessEnvelope<T: Serialize> {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(flatten)]
    pub payload: T,
}

impl<T: Serialize> JsonSuccessEnvelope<T> {
    pub fn new(payload: T) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            ok: true,
            payload,
        }
    }
}

/// Strictly allow-listed account DTO: physically excludes `access_token`, `refresh_token`,
/// `id_token`, `client_secret`, `validation_url`, `disabled_detail`, and `forbidden_reason`.
#[derive(Debug, Clone, Serialize)]
pub struct AccountViewDto {
    pub id: String,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
    pub is_selected: bool,
    pub disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_code: Option<DisableReasonCode>,
    pub validation_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth_client_key: Option<String>,
    pub scopes_known: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted_scopes: Option<Vec<String>>,
    pub last_used: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_switched_in_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_switched_out_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaViewDto>,
}

impl AccountViewDto {
    pub fn from_record(rec: &AccountRecord, is_selected: bool) -> Self {
        Self::from_record_at(
            rec,
            is_selected,
            crate::domain::clock::current_unix_seconds(),
        )
    }

    pub fn from_record_at(rec: &AccountRecord, is_selected: bool, now_unix: i64) -> Self {
        Self {
            id: rec.id.clone(),
            email: rec.email.clone(),
            name: rec.name.clone(),
            custom_label: rec.custom_label.clone(),
            is_selected,
            disabled: rec.disabled,
            disabled_code: rec.disabled_code,
            validation_blocked: rec.is_validation_blocked_at(now_unix),
            oauth_client_key: rec.token.oauth_client_key.clone(),
            scopes_known: rec.token.granted_scopes.is_some(),
            granted_scopes: rec.token.granted_scopes.clone(),
            last_used: rec.last_used,
            last_switched_in_at: rec.last_switched_in_at,
            last_switched_out_at: rec.last_switched_out_at,
            quota: rec.quota.as_ref().map(QuotaViewDto::from_observation),
        }
    }

    pub fn human_line(&self) -> String {
        let mark = if self.is_selected { "*" } else { " " };
        let label_part = self
            .custom_label
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|l| format!(" ({})", terminal_text(l)))
            .unwrap_or_default();
        let status_part = if self.disabled {
            match self.disabled_code {
                Some(DisableReasonCode::RevokedOrExpiredGrant) => " [disabled: reauth required]",
                Some(DisableReasonCode::ScopeReauthRequired) => " [disabled: scope update needed]",
                _ => " [disabled]",
            }
        } else if self.validation_blocked {
            " [verification required]"
        } else {
            ""
        };
        format!(
            "{mark} {}  {}{}{}",
            terminal_text(&self.id),
            terminal_text(&self.email),
            label_part,
            status_part
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct QuotaViewDto {
    pub last_updated: i64,
    pub source_env: QuotaSourceEnv,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_source_env: Option<QuotaSourceEnv>,
    pub is_forbidden: bool,
    pub models: Vec<ModelViewDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_groups: Option<Vec<GroupViewDto>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelViewDto {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub percentage: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percentage_known: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_bucket_id: Option<String>,
    pub reset_time: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupViewDto {
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub buckets: Vec<BucketViewDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BucketViewDto {
    pub bucket_id: String,
    pub window: String,
    pub remaining_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_fraction_known: Option<bool>,
    pub reset_time: String,
}

pub fn format_quota_eval_human(eval: &QuotaEval, monitored_model: &str) -> String {
    let safe_model = terminal_text(monitored_model);
    match eval {
        QuotaEval::Known {
            remaining_percentage,
        } => format!("known ({remaining_percentage:.1}% effective on {safe_model})"),
        QuotaEval::Unknown { reason } => {
            format!("unknown ({}, model={safe_model})", terminal_text(reason))
        }
        QuotaEval::Stale { reason } => {
            format!("stale ({}, model={safe_model})", terminal_text(reason))
        }
        QuotaEval::Unavailable { reason } => {
            format!(
                "unavailable ({}, model={safe_model})",
                terminal_text(reason)
            )
        }
    }
}

impl QuotaViewDto {
    pub fn from_observation(obs: &QuotaObservation) -> Self {
        Self {
            last_updated: obs.last_updated,
            source_env: obs.source_env,
            summary_source_env: obs.summary_source_env,
            is_forbidden: obs.is_forbidden,
            models: obs.models.iter().map(ModelViewDto::from_model).collect(),
            quota_groups: obs
                .quota_groups
                .as_ref()
                .map(|gs| gs.iter().map(GroupViewDto::from_group).collect()),
        }
    }

    pub fn human_multiline(&self, email: &str) -> String {
        self.human_multiline_at(email, None, crate::domain::clock::current_unix_seconds())
    }

    pub fn human_multiline_with_eval(
        &self,
        email: &str,
        eval: &QuotaEval,
        monitored_model: &str,
    ) -> String {
        self.human_multiline_at(
            email,
            Some((eval, monitored_model)),
            crate::domain::clock::current_unix_seconds(),
        )
    }

    pub fn human_multiline_at(
        &self,
        email: &str,
        eval_ctx: Option<(&QuotaEval, &str)>,
        now_unix: i64,
    ) -> String {
        let age_str = format_relative_age(self.last_updated, now_unix);

        let mut lines = vec![format!("Account : {}", terminal_text(email))];
        if let Some((eval, monitored_model)) = eval_ctx {
            let refresh_hint = if matches!(eval, QuotaEval::Stale { .. }) {
                " — add --refresh to refresh"
            } else {
                ""
            };
            lines.push(format!(
                "Status  : {} · updated {} (source: {:?}){}",
                format_quota_eval_human(eval, monitored_model),
                age_str,
                self.source_env,
                refresh_hint
            ));
        } else {
            lines.push(format!(
                "Updated : {} (source: {:?})",
                age_str, self.source_env
            ));
        }
        if self.is_forbidden {
            lines.push("Notice  : Quota access is forbidden (HTTP 403).".into());
        }

        struct PoolRow {
            pool_col: String,
            win_col: String,
            pct: Option<i32>,
            reset_dt: String,
            reset_paren: Option<String>,
        }

        let mut rows: Vec<PoolRow> = Vec::new();
        for group in self.quota_groups.iter().flatten() {
            let mut sorted_buckets: Vec<&BucketViewDto> = group.buckets.iter().collect();
            sorted_buckets.sort_by_key(|b| window_sort_rank(&b.window, &b.bucket_id));
            let mut prev_pool = String::new();
            for b in sorted_buckets {
                let pool_name = format_pool_display_name(&b.bucket_id, &group.display_name);
                let pool_col = if pool_name == prev_pool {
                    String::new()
                } else {
                    prev_pool = pool_name.clone();
                    pool_name
                };
                let win_col = format_window_label(&b.window, &b.bucket_id);
                let pct =
                    observed_quota_percentage(b.remaining_fraction, b.remaining_fraction_known);
                let (reset_dt, reset_paren) = if is_unused_full_bucket_reset_time(
                    &b.reset_time,
                    b.remaining_fraction,
                    b.remaining_fraction_known,
                ) {
                    ("—".into(), None)
                } else {
                    format_reset_parts(&b.reset_time, now_unix)
                };
                rows.push(PoolRow {
                    pool_col,
                    win_col,
                    pct,
                    reset_dt,
                    reset_paren,
                });
            }
        }

        if !rows.is_empty() {
            let max_paren_w = rows
                .iter()
                .filter_map(|r| r.reset_paren.as_deref())
                .map(terminal_display_width)
                .max()
                .unwrap_or(0);
            let bar_blocks = 10usize
                .saturating_sub(max_paren_w.saturating_sub(7))
                .clamp(6, 10);
            let formatted_resets: Vec<String> = rows
                .iter()
                .map(|r| match r.reset_paren.as_deref() {
                    Some(paren) => {
                        let pad = max_paren_w.saturating_sub(terminal_display_width(paren));
                        format!("{} {}{paren}", r.reset_dt, " ".repeat(pad))
                    }
                    None => r.reset_dt.clone(),
                })
                .collect();

            let pool_w = rows
                .iter()
                .map(|r| terminal_display_width(&r.pool_col))
                .max()
                .unwrap_or(4)
                .max("Pool".len());
            let win_w = rows
                .iter()
                .map(|r| terminal_display_width(&r.win_col))
                .max()
                .unwrap_or(6)
                .max("Window".len());
            let bar_w = bar_blocks + 7; // `[` + bar_blocks + `]` + ` ` + `100%`
            let reset_w = formatted_resets
                .iter()
                .map(|s| terminal_display_width(s))
                .max()
                .unwrap_or(16)
                .max("Resets (Local)".len());
            let divider_len = pool_w + 2 + win_w + 2 + bar_w + 2 + reset_w;

            lines.push(String::new());
            lines.push(format!(
                "  {}  {}  {}  Resets (Local)",
                pad_right_display_width("Pool", pool_w),
                pad_right_display_width("Window", win_w),
                pad_right_display_width("Remaining", bar_w),
            ));
            lines.push(format!("  {}", "─".repeat(divider_len)));
            for (r, reset_col) in rows.iter().zip(formatted_resets.iter()) {
                let bar_col = format_bar_and_pct_with_blocks(r.pct, bar_blocks);
                lines.push(format!(
                    "  {}  {}  {}  {}",
                    pad_right_display_width(&r.pool_col, pool_w),
                    pad_right_display_width(&r.win_col, win_w),
                    bar_col,
                    reset_col
                ));
            }
        } else if !self.is_forbidden {
            lines.push(
                "  No pool quota observations recorded (run `agy-switch-cli quota --refresh` to refresh)."
                    .into(),
            );
        }

        lines.join("\n")
    }
}

#[cfg(any(feature = "tui", feature = "stats"))]
pub(crate) fn terminal_display_width(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

#[cfg(not(any(feature = "tui", feature = "stats")))]
fn char_display_width_fallback(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_control()
        || matches!(
            cp,
            0x0300..=0x036F
                | 0x1AB0..=0x1AFF
                | 0x1DC0..=0x1DFF
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0x20D0..=0x20FF
                | 0x3099..=0x309A
                | 0xFE00..=0xFE0F
                | 0xFE20..=0xFE2F
                | 0xE0100..=0xE01EF
        )
    {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2329..=0x232A
            | 0x2E80..=0x303E
            | 0x3040..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xA960..=0xA97C
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

#[cfg(not(any(feature = "tui", feature = "stats")))]
pub(crate) fn terminal_display_width(s: &str) -> usize {
    s.chars().map(char_display_width_fallback).sum()
}

pub(crate) fn pad_right_display_width(s: &str, width: usize) -> String {
    let cur = terminal_display_width(s);
    if cur >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - cur))
    }
}

/// Detect the interactive stdout terminal width in columns (pure `TIOCGWINSZ` ioctl; returns `None`
/// when stdout is piped/redirected or width is unavailable).
pub fn detect_stdout_terminal_cols() -> Option<usize> {
    if unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {
        return None;
    }
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0
    {
        Some(ws.ws_col as usize)
    } else {
        None
    }
}

fn window_sort_rank(window: &str, bucket_id: &str) -> u8 {
    let w = window.trim().to_ascii_lowercase();
    let id = bucket_id.trim().to_ascii_lowercase();
    if w == "weekly" || id.ends_with("-weekly") {
        0
    } else if w == "5h" || id.ends_with("-5h") {
        1
    } else {
        2
    }
}

fn format_pool_display_name(bucket_id: &str, group_name: &str) -> String {
    match quota_pool(bucket_id, group_name) {
        Some(QuotaPool::Gemini) => "Gemini".into(),
        Some(QuotaPool::ThirdParty) => "Claude/GPT".into(),
        Some(QuotaPool::Argon) => "Gemini 4 Argon".into(),
        None => {
            let g = normalize_group_display_name(group_name);
            if g != "Group" {
                g
            } else {
                terminal_text(bucket_id.trim())
            }
        }
    }
}

pub(crate) fn format_window_label(window: &str, bucket_id: &str) -> String {
    let w = window.trim();
    let lower_w = w.to_ascii_lowercase();
    let lower_id = bucket_id.trim().to_ascii_lowercase();
    if lower_w == "weekly" || lower_id.ends_with("-weekly") {
        "Weekly".into()
    } else if lower_w == "5h" || lower_id.ends_with("-5h") {
        "5h".into()
    } else if !w.is_empty() {
        terminal_text(w)
    } else {
        "—".into()
    }
}

pub(crate) fn format_bar_and_pct_with_blocks(pct: Option<i32>, blocks: usize) -> String {
    let width = blocks.max(1);
    match pct {
        Some(p) => {
            let clamped = p.clamp(0, 100);
            let mut filled = (((clamped as usize) * width + 50) / 100).min(width);
            if clamped > 0 && filled == 0 {
                filled = 1;
            }
            let empty = width.saturating_sub(filled);
            format!(
                "[{}{}] {:>3}%",
                "█".repeat(filled),
                "░".repeat(empty),
                clamped
            )
        }
        None => format!("[{}]    —", "·".repeat(width)),
    }
}

#[cfg(feature = "tui")]
pub(crate) fn format_bar_and_pct(pct: Option<i32>) -> String {
    format_bar_and_pct_with_blocks(pct, 10)
}

pub(crate) fn format_compact_reset_duration(reset_unix: i64, now_unix: i64) -> String {
    let rem = reset_unix.saturating_sub(now_unix);
    if rem <= 0 {
        "expired".into()
    } else if rem >= 86_400 {
        format!("{}d{:02}h", rem / 86_400, (rem % 86_400) / 3600)
    } else if rem >= 3600 {
        format!("{}h{:02}m", rem / 3600, (rem % 3600) / 60)
    } else {
        format!("{}m", (rem / 60).max(1))
    }
}

pub(crate) fn format_relative_age(updated_unix: i64, now_unix: i64) -> String {
    if updated_unix <= 0 {
        return "unknown".into();
    }
    let diff = now_unix - updated_unix;
    if diff <= 2 {
        "just now".into()
    } else if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h {}m ago", diff / 3600, (diff % 3600) / 60)
    } else {
        format!("{}d {}h ago", diff / 86_400, (diff % 86_400) / 3600)
    }
}

pub fn format_rfc3339_local_minute(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "?".into();
    }
    match crate::domain::clock::parse_rfc3339_timestamp(trimmed) {
        Some(parsed) => crate::domain::clock::format_timestamp_local_minute(parsed),
        None => terminal_text(trimmed),
    }
}

pub fn format_unix_local_minute(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return "unknown".into();
    }
    match jiff::Timestamp::from_second(unix_secs) {
        Ok(ts) => crate::domain::clock::format_timestamp_local_minute(ts),
        Err(_) => "unknown".into(),
    }
}

/// Split a reset timestamp into `(local_yyyy_mm_dd_hh_mm, Some("(6d19h)"))` (or `(fallback, None)`).
pub(crate) fn format_reset_parts(reset_rfc3339: &str, now_unix: i64) -> (String, Option<String>) {
    let trimmed = reset_rfc3339.trim();
    if trimmed.is_empty() {
        return ("—".into(), None);
    }
    let Some(parsed) = crate::domain::clock::parse_rfc3339_timestamp(trimmed) else {
        return (terminal_text(trimmed), None);
    };
    let local_str = crate::domain::clock::format_timestamp_local_minute(parsed);
    let reset_unix = crate::domain::clock::timestamp_unix_seconds(parsed);
    let dur = format_compact_reset_duration(reset_unix, now_unix);
    (local_str, Some(format!("({dur})")))
}

#[allow(dead_code)]
pub(crate) fn format_reset_local(reset_rfc3339: &str, now_unix: i64) -> String {
    match format_reset_parts(reset_rfc3339, now_unix) {
        (dt, Some(paren)) => format!("{dt} {paren}"),
        (dt, None) => dt,
    }
}

impl ModelViewDto {
    fn from_model(m: &ModelQuota) -> Self {
        Self {
            name: m.name.clone(),
            display_name: m.display_name.clone(),
            percentage: m.percentage,
            percentage_known: m.percentage_known,
            quota_bucket_id: m.quota_bucket_id.clone(),
            reset_time: m.reset_time.clone(),
        }
    }
}

impl GroupViewDto {
    fn from_group(g: &QuotaGroup) -> Self {
        Self {
            display_name: g.display_name.clone(),
            description: g.description.clone(),
            buckets: g.buckets.iter().map(BucketViewDto::from_bucket).collect(),
        }
    }
}

impl BucketViewDto {
    fn from_bucket(b: &QuotaBucket) -> Self {
        Self {
            bucket_id: b.bucket_id.clone(),
            window: b.window.clone(),
            remaining_fraction: b.remaining_fraction,
            remaining_fraction_known: b.remaining_fraction_known,
            reset_time: b.reset_time.clone(),
        }
    }
}

/// Tri-state status view (`selected_account` + `session_identity` + `runtime_state`) per Blueprint §2.2.
#[derive(Debug, Clone, Serialize)]
pub struct StatusViewDto {
    pub selected_account: Option<SelectedAccountBriefDto>,
    pub session_identity: SessionIdentity,
    pub runtime_state: RuntimeState,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelectedAccountBriefDto {
    pub id: String,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
    pub disabled: bool,
    pub validation_blocked: bool,
}

impl SelectedAccountBriefDto {
    pub fn from_record_at(rec: &AccountRecord, now_unix: i64) -> Self {
        Self {
            id: rec.id.clone(),
            email: rec.email.clone(),
            name: rec.name.clone(),
            custom_label: rec.custom_label.clone(),
            disabled: rec.disabled,
            validation_blocked: rec.is_validation_blocked_at(now_unix),
        }
    }
}

/// Extract active (non-`-disabled`) supported model IDs from a cached `QuotaObservation`.
pub fn extract_supported_models(obs: &QuotaObservation) -> Vec<String> {
    let mut models: Vec<String> = obs
        .models
        .iter()
        .map(|m| m.name.trim())
        .filter(|name| !name.is_empty() && !name.to_ascii_lowercase().ends_with("-disabled"))
        .map(terminal_text)
        .collect();
    models.sort();
    models.dedup();
    models
}

const OFFICIAL_GROUP_DESC_PREFIX: &str = "models within this group:";

/// Normalize official quota group display names at presentation time only (never mutating disk
/// cache or `--json` payloads):
/// - `Gemini Models` -> `Gemini`
/// - `Claude and GPT models` (and similar variants) -> `Claude/GPT`
/// - Other names ending in redundant ` models` -> strip trailing ` models` when non-empty prefix remains.
pub fn normalize_group_display_name(raw: &str) -> String {
    let clean = terminal_text(raw.trim());
    if clean.is_empty() {
        return "Group".to_string();
    }
    let lower = clean.to_ascii_lowercase();
    if lower == "gemini models" || lower == "gemini" {
        return "Gemini".to_string();
    }
    if matches!(
        lower.as_str(),
        "claude and gpt models"
            | "claude & gpt models"
            | "claude/gpt models"
            | "claude / gpt models"
            | "claude/gpt"
            | "claude / gpt"
    ) {
        return "Claude/GPT".to_string();
    }
    const SUFFIX: &str = " models";
    if lower.ends_with(SUFFIX) && clean.len() > SUFFIX.len() {
        let cut = clean.len() - SUFFIX.len();
        if clean.is_char_boundary(cut) {
            let prefix = clean[..cut].trim_end();
            if !prefix.is_empty() {
                return prefix.to_string();
            }
        }
    }
    clean
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupDisplayContent {
    /// Structured model list parsed from `"Models within this group: ..."`.
    Models(Vec<String>),
    /// Non-prefix custom free-form text description kept verbatim after control-char sanitization.
    FreeText(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayQuotaGroup {
    pub label: String,
    pub content: GroupDisplayContent,
}

fn parse_group_display_content(raw: &str) -> Option<GroupDisplayContent> {
    let safe = terminal_text(raw);
    let trimmed = safe.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() >= OFFICIAL_GROUP_DESC_PREFIX.len()
        && trimmed.is_char_boundary(OFFICIAL_GROUP_DESC_PREFIX.len())
        && trimmed[..OFFICIAL_GROUP_DESC_PREFIX.len()]
            .eq_ignore_ascii_case(OFFICIAL_GROUP_DESC_PREFIX)
    {
        let items: Vec<String> = trimmed[OFFICIAL_GROUP_DESC_PREFIX.len()..]
            .split(',')
            .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| !s.is_empty())
            .collect();
        return (!items.is_empty()).then_some(GroupDisplayContent::Models(items));
    }
    Some(GroupDisplayContent::FreeText(trimmed.to_string()))
}

/// Extract structured `(normalized_label, Models | FreeText)` entries from `quota_groups` at
/// display time without mutating cached JSON on disk.
pub fn extract_display_quota_groups(obs: &QuotaObservation) -> Vec<DisplayQuotaGroup> {
    let mut out = Vec::new();
    for g in obs.quota_groups.iter().flatten() {
        if let Some(content) = g
            .description
            .as_deref()
            .and_then(parse_group_display_content)
        {
            out.push(DisplayQuotaGroup {
                label: normalize_group_display_name(&g.display_name),
                content,
            });
        }
    }
    out
}

/// Extract `(normalized_display_name, description)` pairs from `quota_groups` for `OfficialCli`
/// observations where per-model catalog entries (`models`) are absent. Strips the redundant
/// case-insensitive `"Models within this group:"` prefix at display time while keeping non-prefix
/// descriptions verbatim (after terminal control sanitization) without mutating cached JSON on disk.
pub fn extract_quota_group_descriptions(obs: &QuotaObservation) -> Vec<(String, String)> {
    extract_display_quota_groups(obs)
        .into_iter()
        .map(|g| {
            let desc = match g.content {
                GroupDisplayContent::Models(items) => items.join(", "),
                GroupDisplayContent::FreeText(text) => text,
            };
            (g.label, desc)
        })
        .collect()
}

fn wrap_free_text_with_hanging_indent(
    first_prefix: &str,
    cont_indent: &str,
    text: &str,
    body_budget: Option<usize>,
) -> Vec<String> {
    let Some(budget) = body_budget else {
        return vec![format!("{first_prefix}{text}")];
    };
    if terminal_display_width(text) <= budget {
        return vec![format!("{first_prefix}{text}")];
    }
    // Tokenize into `(preceding_whitespace, word)` spans so internal consecutive spaces (e.g.
    // double spaces in custom descriptions) are preserved verbatim when tokens stay on the same
    // line, while wrap-boundary whitespace is dropped cleanly at line breaks.
    let mut tokens: Vec<(&str, &str)> = Vec::new();
    let mut idx = 0usize;
    let bytes = text.as_bytes();
    while idx < bytes.len() {
        let ws_start = idx;
        while idx < bytes.len() {
            let ch = text[idx..].chars().next().unwrap();
            if !ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        let word_start = idx;
        while idx < bytes.len() {
            let ch = text[idx..].chars().next().unwrap();
            if ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        if word_start < idx {
            tokens.push((&text[ws_start..word_start], &text[word_start..idx]));
        }
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut first = true;
    let push_line = |out: &mut Vec<String>, first: &mut bool, line: String| {
        if *first {
            out.push(format!("{first_prefix}{line}"));
            *first = false;
        } else {
            out.push(format!("{cont_indent}{line}"));
        }
    };
    for (ws, word) in tokens {
        if cur.is_empty() {
            if first
                && !ws.is_empty()
                && terminal_display_width(ws) + terminal_display_width(word) <= budget
            {
                cur.push_str(ws);
            }
            cur.push_str(word);
        } else {
            let sep = if ws.is_empty() { " " } else { ws };
            if terminal_display_width(&cur)
                + terminal_display_width(sep)
                + terminal_display_width(word)
                <= budget
            {
                cur.push_str(sep);
                cur.push_str(word);
            } else {
                push_line(&mut out, &mut first, std::mem::take(&mut cur));
                cur.push_str(word);
            }
        }
    }
    if !cur.is_empty() {
        push_line(&mut out, &mut first, cur);
    }
    out
}

/// Unified Option 6B Method 1 formatter shared across all 4 model-list views (`current` `Model groups`
/// & `Supported models`, and TUI `i` detail card `Groups` & `Models`):
/// - Renders structured model lists in aligned 2-column bullet format (`· <left>  · <right>`) for
///   all accounts regardless of model count, vertically aligning the second bullet across groups when
///   width allows;
/// - Gracefully degrades to single-column `· <model>` (never splitting a model name) when `max_cols`
///   is too narrow for two columns, and moves the group label onto its own header line with compact
///   4-space indentation when a single-column model name exceeds the inline budget (Option 6-A);
/// - Keeps non-prefix `FreeText` custom descriptions verbatim with hanging-indent wrapping when needed.
pub fn format_model_groups_bullet_lines(
    groups: &[DisplayQuotaGroup],
    label_w: usize,
    max_cols: Option<usize>,
) -> Vec<String> {
    let shared_left_w = groups
        .iter()
        .filter_map(|g| match &g.content {
            GroupDisplayContent::Models(items) if items.len() >= 2 => items
                .iter()
                .step_by(2)
                .map(|s| terminal_display_width(s))
                .max(),
            _ => None,
        })
        .max()
        .unwrap_or(0);

    let mut out = Vec::new();
    for g in groups {
        let clean_label = terminal_text(&g.label);
        let inline_prefix = format!("  {} : ", pad_right_display_width(&clean_label, label_w));
        let inline_prefix_w = terminal_display_width(&inline_prefix);

        let (mut first_prefix, mut cont_indent, mut body_budget, mut used_standalone_header) =
            match max_cols {
                Some(budget) if budget < inline_prefix_w + 8 => {
                    out.push(format!("  {clean_label}:"));
                    let indent = if budget >= 6 { "    " } else { "" };
                    let indent_w = terminal_display_width(indent);
                    (
                        indent.to_string(),
                        indent.to_string(),
                        Some(budget.saturating_sub(indent_w).max(1)),
                        true,
                    )
                }
                Some(budget) => (
                    inline_prefix,
                    " ".repeat(inline_prefix_w),
                    Some(budget.saturating_sub(inline_prefix_w)),
                    false,
                ),
                None => (inline_prefix, " ".repeat(inline_prefix_w), None, false),
            };

        match &g.content {
            GroupDisplayContent::Models(items) => {
                if items.is_empty() {
                    continue;
                }
                let mut rows: Vec<String> = Vec::new();
                let mut two_col_used = false;
                if items.len() == 1 {
                    rows.push(format!("· {}", items[0]));
                } else {
                    let group_left_w = items
                        .iter()
                        .step_by(2)
                        .map(|s| terminal_display_width(s))
                        .max()
                        .unwrap_or(0);
                    let group_right_w = items
                        .iter()
                        .skip(1)
                        .step_by(2)
                        .map(|s| terminal_display_width(s))
                        .max()
                        .unwrap_or(0);

                    let two_col_left_w = if body_budget
                        .is_none_or(|b| shared_left_w + group_right_w + 6 <= b)
                    {
                        Some(shared_left_w.max(group_left_w))
                    } else if body_budget.is_none_or(|b| group_left_w + group_right_w + 6 <= b) {
                        Some(group_left_w)
                    } else {
                        None
                    };

                    if let Some(left_w) = two_col_left_w {
                        two_col_used = true;
                        let mut idx = 0usize;
                        while idx < items.len() {
                            if let Some(right) = items.get(idx + 1) {
                                rows.push(format!(
                                    "· {}  · {right}",
                                    pad_right_display_width(&items[idx], left_w)
                                ));
                            } else {
                                rows.push(format!("· {}", items[idx]));
                            }
                            idx += 2;
                        }
                    } else {
                        for item in items {
                            rows.push(format!("· {item}"));
                        }
                    }
                }
                // Option 6-A: when in single-column mode and any model item exceeds the inline
                // body budget, reclaim horizontal space by placing the group label on its own
                // header line with compact 4-space indentation (`    · <model>`).
                if !two_col_used && !used_standalone_header {
                    if let (Some(budget), Some(inline_b)) = (max_cols, body_budget) {
                        let compact_indent = if budget >= 6 { "    " } else { "" };
                        let compact_indent_w = terminal_display_width(compact_indent);
                        let any_overflows_inline =
                            rows.iter().any(|r| terminal_display_width(r) > inline_b);
                        if any_overflows_inline && compact_indent_w < inline_prefix_w {
                            out.push(format!("  {clean_label}:"));
                            first_prefix = compact_indent.to_string();
                            cont_indent = compact_indent.to_string();
                            body_budget = Some(budget.saturating_sub(compact_indent_w).max(1));
                            used_standalone_header = true;
                            let _ = (body_budget, used_standalone_header);
                        }
                    }
                }
                for (r_idx, row) in rows.into_iter().enumerate() {
                    if r_idx == 0 {
                        out.push(format!("{first_prefix}{row}"));
                    } else {
                        out.push(format!("{cont_indent}{row}"));
                    }
                }
            }
            GroupDisplayContent::FreeText(text) => {
                out.extend(wrap_free_text_with_hanging_indent(
                    &first_prefix,
                    &cont_indent,
                    text,
                    body_budget,
                ));
            }
        }
    }
    out
}

pub(crate) fn group_supported_models_by_family(models: &[String]) -> Vec<DisplayQuotaGroup> {
    let mut gemini = Vec::new();
    let mut third_party = Vec::new();
    let mut other = Vec::new();
    for m in models {
        let lower = m.to_ascii_lowercase();
        if lower.starts_with("gemini") {
            gemini.push(m.clone());
        } else if lower.starts_with("claude") || lower.starts_with("gpt") {
            third_party.push(m.clone());
        } else {
            other.push(m.clone());
        }
    }
    let mut out = Vec::new();
    for (label, items) in [
        ("Gemini", gemini),
        ("Claude/GPT", third_party),
        ("Other", other),
    ] {
        if !items.is_empty() {
            out.push(DisplayQuotaGroup {
                label: label.to_string(),
                content: GroupDisplayContent::Models(items),
            });
        }
    }
    out
}

/// Render cached supported models or structured `quota_groups` for `current` using unified Option 6B
/// Method 1 formatting, aligning sub-group colons with outer colons at column 18 (`max(14, max_w)`).
pub fn format_supported_models_or_display_groups_human(
    models: Option<&[String]>,
    display_groups: &[DisplayQuotaGroup],
    max_cols: Option<usize>,
) -> Vec<String> {
    if models.is_some_and(|list| !list.is_empty()) {
        return format_supported_models_human_with_width(models, max_cols);
    }
    if !display_groups.is_empty() {
        let max_name_w = display_groups
            .iter()
            .map(|g| terminal_display_width(&g.label))
            .max()
            .unwrap_or(0)
            .max(14);
        let mut out = vec![format!(
            "Model groups     : {} group(s) (from official agy /usage)",
            display_groups.len()
        )];
        out.extend(format_model_groups_bullet_lines(
            display_groups,
            max_name_w,
            max_cols,
        ));
        return out;
    }
    format_supported_models_human_with_width(models, max_cols)
}

/// Render cached supported models or official `quota_groups` descriptions for `current`,
/// aligning colons across group names by maximum terminal display column width (`>= 14`).
pub fn format_supported_models_or_groups_human(
    models: Option<&[String]>,
    group_descriptions: &[(String, String)],
) -> Vec<String> {
    if models.is_some_and(|list| !list.is_empty()) {
        return format_supported_models_human(models);
    }
    if !group_descriptions.is_empty() {
        let display_groups: Vec<DisplayQuotaGroup> = group_descriptions
            .iter()
            .map(|(name, desc)| DisplayQuotaGroup {
                label: normalize_group_display_name(name),
                content: GroupDisplayContent::FreeText(terminal_text(desc)),
            })
            .collect();
        return format_supported_models_or_display_groups_human(None, &display_groups, None);
    }
    format_supported_models_human(models)
}

/// Render cached supported models grouped by family (`Gemini`, `Claude/GPT`, `Other`) using
/// unified Option 6B Method 1 bullet alignment (`label_w = 14`, aligning colons at column 18).
pub fn format_supported_models_human_with_width(
    models: Option<&[String]>,
    max_cols: Option<usize>,
) -> Vec<String> {
    let Some(list) = models else {
        return vec![
            "Supported models : unknown (run `agy-switch-cli quota --refresh` to fetch catalog)"
                .into(),
        ];
    };
    if list.is_empty() {
        return vec!["Supported models : none reported".into()];
    }

    let family_groups = group_supported_models_by_family(list);
    let mut out = vec![format!(
        "Supported models : {} available (cached)",
        list.len()
    )];
    out.extend(format_model_groups_bullet_lines(
        &family_groups,
        14,
        max_cols,
    ));
    out
}

pub fn format_supported_models_human(models: Option<&[String]>) -> Vec<String> {
    format_supported_models_human_with_width(models, None)
}

pub fn format_session_identity_human(id: &SessionIdentity) -> String {
    match id {
        SessionIdentity::Matched { email, expiry, .. } => format!(
            "matched ({}, expires {})",
            terminal_text(email),
            format_rfc3339_local_minute(expiry)
        ),
        SessionIdentity::DriftedKnown { email, expiry, .. } => format!(
            "drifted_known ({}, expires {})",
            terminal_text(email),
            format_rfc3339_local_minute(expiry)
        ),
        SessionIdentity::DriftedExternal { email_hint, expiry } => {
            let hint = email_hint
                .as_deref()
                .map(terminal_text)
                .unwrap_or_else(|| "unknown-external".into());
            let exp = expiry
                .as_deref()
                .map(format_rfc3339_local_minute)
                .unwrap_or_else(|| "?".into());
            format!("drifted_external ({hint}, expires {exp})")
        }
        SessionIdentity::Uninitialized => "uninitialized".into(),
        SessionIdentity::Corrupt { detail } => format!("corrupt ({})", terminal_text(detail)),
        SessionIdentity::Unverified { detail } => format!("unverified ({})", terminal_text(detail)),
    }
}

pub fn format_runtime_state_human(rt: &RuntimeState) -> String {
    match rt {
        RuntimeState::Idle => "idle".into(),
        RuntimeState::ManagedRunning {
            count,
            account_ids,
            pids,
        } => {
            let safe_ids: Vec<String> = account_ids.iter().map(|s| terminal_text(s)).collect();
            format!("managed_running (count={count}, accounts={safe_ids:?}, pids={pids:?})")
        }
        RuntimeState::UnmanagedRunning {
            pids,
            managed_account_ids,
        } => {
            if managed_account_ids.is_empty() {
                format!("unmanaged_running (pids={pids:?})")
            } else {
                let safe_ids: Vec<String> = managed_account_ids
                    .iter()
                    .map(|s| terminal_text(s))
                    .collect();
                format!("unmanaged_running (pids={pids:?}, managed_accounts={safe_ids:?})")
            }
        }
        RuntimeState::Unverified { detail } => format!("unverified ({})", terminal_text(detail)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_table_hides_model_dump_by_default_and_shows_aligned_weekly_and_5h_bars() {
        let now = 1_794_829_000i64;
        let mut obs = QuotaObservation::new(now - 120, QuotaSourceEnv::Daily);
        obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: Some(
                    "Models within this group: Gemini 4 Hydrogen, Gemini 3.8 Flash".into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 1.0,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-16T16:34:28Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.72,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-23T11:34:28Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: Some(
                    "  models WITHIN this GROUP:  Claude Sonnet 4.6, Claude Opus 4.6, GPT-OSS 120B "
                        .into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "3p-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.37,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-21T13:22:36Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "3p-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 1.0,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-16T16:34:28Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
        ]);
        obs.models.push(ModelQuota {
            name: "gemini-3.8-flash-high".into(),
            percentage: 72,
            percentage_known: Some(true),
            observed_remaining_fraction: Some(0.72),
            primary_quota: None,
            quota_bucket_id: Some("gemini-weekly".into()),
            reset_time: "2026-11-23T11:34:28Z".into(),
            display_name: None,
            supports_images: None,
            supports_thinking: None,
            thinking_budget: None,
            recommended: None,
            max_tokens: None,
            max_output_tokens: None,
            supported_mime_types: None,
        });

        let dto = QuotaViewDto::from_observation(&obs);
        let eval = QuotaEval::Known {
            remaining_percentage: 37.0,
        };

        let compact = dto.human_multiline_at("user@example.invalid", Some((&eval, "all")), now);
        assert!(compact.contains("Account : user@example.invalid"));
        assert!(!compact.contains("[Unknown]"));
        assert!(!compact.contains("[Google AI Pro]"));
        assert!(compact.contains("updated 2m ago (source: Daily)"));
        assert!(compact.contains("Gemini"));
        assert!(compact.contains("Claude/GPT"));
        assert!(!compact.contains("Claude / GPT"));
        assert!(compact.contains("Weekly"));
        assert!(compact.contains("5h"));
        assert!(compact.contains("[███████░░░]  72%"));
        assert!(compact.contains("[████░░░░░░]  37%"));
        let expected_reset_year_minute = "2026-11-23T11:34:28Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::system())
            .strftime("%Y-%m-%d %H:%M")
            .to_string();
        assert!(compact.contains(&expected_reset_year_minute));
        assert!(!compact.contains("gemini-3.8-flash-high"));
        for line in compact.lines().skip(3) {
            assert!(
                terminal_display_width(line) <= 68,
                "compact quota table line exceeded 68 cols: {line}"
            );
        }

        let stale_eval = QuotaEval::Stale {
            reason: "stale_quota".into(),
        };
        let stale_out =
            dto.human_multiline_at("user@example.invalid", Some((&stale_eval, "all")), now);
        assert!(stale_out.contains("add --refresh to refresh"));
        assert!(!stale_out.contains("add -r"));

        // `extract_quota_group_descriptions` & `extract_display_quota_groups` normalize official
        // group names (`Gemini`, `Claude/GPT`), strip `"Models within this group:"`, align colons
        // at column 18 (`max(14, max_w)`), and apply Option 6B Method 1 2-col bullet alignment.
        let group_descs = extract_quota_group_descriptions(&obs);
        assert_eq!(
            group_descs,
            vec![
                (
                    "Gemini".into(),
                    "Gemini 4 Hydrogen, Gemini 3.8 Flash".into(),
                ),
                (
                    "Claude/GPT".into(),
                    "Claude Sonnet 4.6, Claude Opus 4.6, GPT-OSS 120B".into(),
                ),
            ]
        );
        let display_groups = extract_display_quota_groups(&obs);
        let aligned_lines =
            format_supported_models_or_display_groups_human(None, &display_groups, None);
        assert_eq!(
            aligned_lines,
            vec![
                "Model groups     : 2 group(s) (from official agy /usage)".to_string(),
                "  Gemini         : · Gemini 4 Hydrogen  · Gemini 3.8 Flash".to_string(),
                "  Claude/GPT     : · Claude Sonnet 4.6  · Claude Opus 4.6".to_string(),
                "                   · GPT-OSS 120B".to_string(),
            ]
        );
        for line in aligned_lines.iter().filter(|l| l.contains(" : ")) {
            assert_eq!(
                terminal_display_width(line.split(" : ").next().unwrap()),
                16,
                "expected colon at column 18 (width 16 before ` : `): {line}"
            );
        }

        let mut custom_obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        custom_obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Custom Pool".into(),
                description: Some("Shared  double   space  models without prefix".into()),
                buckets: Vec::new(),
            },
            QuotaGroup {
                display_name: "Empty After Prefix".into(),
                description: Some("Models within this group:   ".into()),
                buckets: Vec::new(),
            },
            QuotaGroup {
                display_name: "中文模型组".into(),
                description: Some("Models within this group:   Model-A,   Model-B".into()),
                buckets: Vec::new(),
            },
            QuotaGroup {
                display_name: "カ\u{3099}組".into(),
                description: Some("Decomposed  kana  preserved".into()),
                buckets: Vec::new(),
            },
        ]);
        let custom_descs = extract_quota_group_descriptions(&custom_obs);
        assert_eq!(
            custom_descs,
            vec![
                (
                    "Custom Pool".into(),
                    "Shared  double   space  models without prefix".into(),
                ),
                ("中文模型组".into(), "Model-A, Model-B".into()),
                ("カ\u{3099}組".into(), "Decomposed  kana  preserved".into()),
            ]
        );
        // CJK + decomposed kana (`U+3099`) + ASCII display-width alignment places `:` at col 18!
        assert_eq!(terminal_display_width("カ\u{3099}組"), 4);
        let mixed_lines = format_supported_models_or_groups_human(None, &custom_descs);
        let colon_cols: Vec<usize> = mixed_lines[1..]
            .iter()
            .map(|line| {
                let before_colon = line.split(" : ").next().unwrap();
                terminal_display_width(before_colon)
            })
            .collect();
        assert_eq!(colon_cols, vec![16, 16, 16]);

        let models = extract_supported_models(&obs);
        assert_eq!(models, vec!["gemini-3.8-flash-high".to_string()]);
        let status_lines = format_supported_models_human(Some(&models)).join("\n");
        assert!(status_lines.contains("Supported models : 1 available (cached)"));
        assert!(status_lines.contains("  Gemini         : · gemini-3.8-flash-high"));

        let expected_exp = format_rfc3339_local_minute("2026-11-17T02:26:45.000000Z");
        let matched = format_session_identity_human(&SessionIdentity::Matched {
            account_id: "acc-internal-0001".into(),
            email: "alice@example.com".into(),
            expiry: "2026-11-17T02:26:45.000000Z".into(),
        });
        assert_eq!(
            matched,
            format!("matched (alice@example.com, expires {expected_exp})")
        );
        assert!(!matched.contains("acc-internal-0001"));

        let drifted = format_session_identity_human(&SessionIdentity::DriftedKnown {
            account_id: "acc-internal-0002".into(),
            email: "bob@example.com".into(),
            expiry: "2026-11-17T02:26:45Z".into(),
        });
        assert_eq!(
            drifted,
            format!("drifted_known (bob@example.com, expires {expected_exp})")
        );
        assert!(!drifted.contains("acc-internal-0002"));

        let ext = format_session_identity_human(&SessionIdentity::DriftedExternal {
            email_hint: Some("charlie@example.com".into()),
            expiry: Some("2026-11-17T02:26:45Z".into()),
        });
        assert_eq!(
            ext,
            format!("drifted_external (charlie@example.com, expires {expected_exp})")
        );

        assert_eq!(format_unix_local_minute(0), "unknown");
        assert_eq!(
            format_unix_local_minute(1_794_882_405),
            jiff::Timestamp::from_second(1_794_882_405)
                .unwrap()
                .to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        );

        assert_eq!(format_runtime_state_human(&RuntimeState::Idle), "idle");
        let unm_single = RuntimeState::UnmanagedRunning {
            pids: vec![636233],
            managed_account_ids: Vec::new(),
        };
        assert_eq!(
            format_runtime_state_human(&unm_single),
            "unmanaged_running (pids=[636233])"
        );
        let unm_json = serde_json::to_value(&unm_single).unwrap();
        assert!(
            unm_json.get("identity").is_none(),
            "UnmanagedRunning JSON must omit redundant identity field"
        );
        assert_eq!(
            format_runtime_state_human(&RuntimeState::UnmanagedRunning {
                pids: vec![636233, 636240],
                managed_account_ids: vec!["acc-0001".into()],
            }),
            "unmanaged_running (pids=[636233, 636240], managed_accounts=[\"acc-0001\"])"
        );
    }

    #[test]
    fn v131_ui_option_6b_method_1_normalization_two_col_and_narrow_fallback() {
        assert_eq!(normalize_group_display_name("Gemini Models"), "Gemini");
        assert_eq!(
            normalize_group_display_name("Claude and GPT models"),
            "Claude/GPT"
        );
        assert_eq!(
            normalize_group_display_name("Custom Research Models"),
            "Custom Research"
        );
        assert_eq!(normalize_group_display_name("Models"), "Models");

        let now = 1_795_886_700i64;
        let mut ultra_obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        ultra_obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: Some(
                    "Models within this group: Gemini 4 Neon, Gemini 4 Carbon, Gemini 4 Argon, Gemini 4 Hydrogen, Orchestrator (Neon), Orchestrator (Carbon), Orchestrator (Argon), Gemini 3.8 Flash".into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.95,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-12-05T12:45:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.83,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-28T17:45:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: Some(
                    "Models within this group: Claude Opus 5.5, Claude Sonnet 5.5, GPT-OSS 120B"
                        .into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "claude-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 1.0,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-12-02T11:46:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "claude-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 1.0,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-28T19:21:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
        ]);

        // 1. Compact `quota` table fits within 65 cols with right-aligned compact `(dur)` parens
        let q_dto = QuotaViewDto::from_observation(&ultra_obs);
        let q_eval = QuotaEval::Known {
            remaining_percentage: 83.0,
        };
        let q_rendered = q_dto.human_multiline_at("alice@example.com", Some((&q_eval, "all")), now);
        let table_lines: Vec<&str> = q_rendered.lines().skip(3).collect();
        assert_eq!(table_lines.len(), 6);
        assert!(table_lines[0].contains("Pool"));
        let divider_w = terminal_display_width(table_lines[1]);
        assert_eq!(
            divider_w, 65,
            "expected exact 65-col quota table:\n{q_rendered}"
        );
        for row in &table_lines[2..] {
            assert_eq!(
                terminal_display_width(row),
                65,
                "every quota row should end with aligned `)` at col 65: {row}"
            );
            assert!(row.ends_with(')'), "expected right-aligned `)`: {row}");
        }

        // 2. Option 6B Method 1 on Ultra account: 2-col bullet alignment at wide / non-TTY
        let groups = extract_display_quota_groups(&ultra_obs);
        let wide = format_supported_models_or_display_groups_human(None, &groups, None);
        assert_eq!(
            wide,
            vec![
                "Model groups     : 2 group(s) (from official agy /usage)".to_string(),
                "  Gemini         : · Gemini 4 Neon         · Gemini 4 Carbon".to_string(),
                "                   · Gemini 4 Argon        · Gemini 4 Hydrogen".to_string(),
                "                   · Orchestrator (Neon)   · Orchestrator (Carbon)".to_string(),
                "                   · Orchestrator (Argon)  · Gemini 3.8 Flash".to_string(),
                "  Claude/GPT     : · Claude Opus 5.5       · Claude Sonnet 5.5".to_string(),
                "                   · GPT-OSS 120B".to_string(),
            ]
        );
        for line in &wide[1..] {
            assert!(
                terminal_display_width(line) <= 66,
                "expected wide current 6B line <= 66 cols: {line}"
            );
        }

        // 3. Narrow terminal (60 cols): Gemini degrades gracefully to single-column `· <model>`
        //    (never splitting model names) while shorter Claude/GPT stays 2-column!
        let narrow = format_supported_models_or_display_groups_human(None, &groups, Some(60));
        assert!(narrow.contains(&"  Gemini         : · Gemini 4 Neon".to_string()));
        assert!(narrow.contains(&"                   · Orchestrator (Carbon)".to_string()));
        assert!(narrow
            .contains(&"  Claude/GPT     : · Claude Opus 5.5  · Claude Sonnet 5.5".to_string()));
        for line in &narrow[1..] {
            assert!(
                terminal_display_width(line) <= 60,
                "narrow 6B line exceeded 60 cols: {line}"
            );
        }
    }

    #[test]
    fn synthetic_v131_r2_p2_02_03_06_free_text_double_space_expired_quota_65_cols_and_long_model() {
        // 1. P2-02: Wrapped custom FreeText preserves internal double spaces verbatim.
        let free_groups = vec![DisplayQuotaGroup {
            label: "Custom".into(),
            content: GroupDisplayContent::FreeText(
                "Alpha  Beta  Gamma  description  wrapping  cleanly  across  narrow  columns"
                    .into(),
            ),
        }];
        let wrapped = format_model_groups_bullet_lines(&free_groups, 14, Some(54));
        assert!(
            wrapped.len() >= 2,
            "expected multi-line FreeText wrap: {wrapped:?}"
        );
        let joined = wrapped.join("\n");
        assert!(
            joined.contains("Alpha  Beta") && joined.contains("across  narrow"),
            "double spaces inside wrapped lines MUST be preserved verbatim:\n{joined}"
        );

        // 2. P2-03: Pro quota table with unused full bucket (`—`) AND `(expired)` stays exact 65 cols!
        let now = 1_795_886_700i64;
        let mut pro_obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        pro_obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: None,
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.95,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-12-05T12:45:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 1.0,
                        remaining_fraction_known: Some(true),
                        reset_time: "1970-01-01T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: None,
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "claude-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.75,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-28T02:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "claude-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.83,
                        remaining_fraction_known: Some(true),
                        reset_time: "2026-11-28T17:45:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
        ]);
        let pro_dto = QuotaViewDto::from_observation(&pro_obs);
        let q_eval = QuotaEval::Known {
            remaining_percentage: 75.0,
        };
        let rendered = pro_dto.human_multiline_at("bob@example.com", Some((&q_eval, "all")), now);
        let table_lines: Vec<&str> = rendered.lines().skip(3).collect();
        assert_eq!(table_lines.len(), 6, "unexpected table:\n{rendered}");
        assert_eq!(
            terminal_display_width(table_lines[1]),
            65,
            "divider with (expired) must stay 65 cols:\n{rendered}"
        );
        assert!(rendered.contains("(expired)"), "must preserve (expired)");
        assert!(rendered.contains("100%  —"), "must preserve unused full —");
        for row in &table_lines[2..] {
            assert!(
                terminal_display_width(row) <= 65,
                "Pro quota row exceeded 65 cols: {row}"
            );
            if row.ends_with(')') {
                assert_eq!(
                    terminal_display_width(row),
                    65,
                    "timed rows must right-align `)` at col 65: {row}"
                );
            }
        }

        // 3. P2-06 Option 6-A: 90-column single model name under 100-col PTY moves group label onto
        //    its own header line with 4-space indent so the full name fits on one physical line (96 <= 100)!
        let long_90 = "M".repeat(90);
        let legacy_lines = format_supported_models_human_with_width(
            Some(std::slice::from_ref(&long_90)),
            Some(100),
        );
        assert!(legacy_lines.contains(&"  Other:".to_string()));
        let expected_item = format!("    · {long_90}");
        assert!(
            legacy_lines.contains(&expected_item),
            "expected compact-indented full 90-col model line: {legacy_lines:?}"
        );
        assert_eq!(terminal_display_width(&expected_item), 96);
        for l in &legacy_lines[1..] {
            assert!(
                terminal_display_width(l) <= 100,
                "Option 6-A line exceeded 100 cols: {l}"
            );
        }
    }
}
