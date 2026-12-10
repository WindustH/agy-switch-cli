use crate::domain::account::{
    AccountRecord, DisableReasonCode, RuntimeState, SessionIdentity, STORE_SCHEMA_VERSION,
};
use crate::domain::quota::{
    is_unused_full_bucket_reset_time, observed_quota_percentage, quota_pool, ModelQuota,
    QuotaBucket, QuotaEval, QuotaGroup, QuotaObservation, QuotaPool, QuotaSourceEnv,
};
use serde::Serialize;

pub use crate::terminal::{detect_stdout_terminal_cols, strip_ansi_codes, terminal_text, Style};
pub(crate) use crate::terminal::{pad_right_display_width, terminal_display_width};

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
/// `id_token`, `client_secret`, `validation_url`, and `disabled_detail`.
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
    format_quota_eval_human_styled(eval, monitored_model, Style::PLAIN)
}

pub fn format_quota_eval_human_styled(
    eval: &QuotaEval,
    monitored_model: &str,
    style: Style,
) -> String {
    let safe_model = terminal_text(monitored_model);
    match eval {
        QuotaEval::Known {
            remaining_percentage,
        } => format!(
            "{} ({remaining_percentage:.1}% effective on {safe_model})",
            style.bold_green("known")
        ),
        QuotaEval::Unknown { reason } => {
            format!(
                "{} ({}, model={safe_model})",
                style.bold_yellow("unknown"),
                terminal_text(reason)
            )
        }
        QuotaEval::Stale { reason } => {
            format!(
                "{} ({}, model={safe_model})",
                style.bold_yellow("stale"),
                terminal_text(reason)
            )
        }
        QuotaEval::Unavailable { reason } => {
            format!(
                "{} ({}, model={safe_model})",
                style.bold_red("unavailable"),
                terminal_text(reason)
            )
        }
    }
}

fn format_bar_and_pct_styled(pct: Option<i32>, blocks: usize, style: Style) -> String {
    let width = blocks.max(1);
    match pct {
        Some(p) => {
            let clamped = p.clamp(0, 100);
            let mut filled = (((clamped as usize) * width + 50) / 100).min(width);
            if clamped > 0 && filled == 0 {
                filled = 1;
            }
            let empty = width.saturating_sub(filled);
            let filled_str = "█".repeat(filled);
            let empty_str = "░".repeat(empty);
            let pct_str = format!("{clamped:>3}%");
            if !style.enabled() {
                return format!("[{filled_str}{empty_str}] {pct_str}");
            }
            let (styled_filled, styled_pct) = if clamped >= 50 {
                (style.green(&filled_str), style.bold_green(&pct_str))
            } else if clamped >= 20 {
                (style.yellow(&filled_str), style.bold_yellow(&pct_str))
            } else {
                (style.red(&filled_str), style.bold_red(&pct_str))
            };
            format!(
                "{}{styled_filled}{}{} {styled_pct}",
                style.dim("["),
                style.dim(&empty_str),
                style.dim("]")
            )
        }
        None => {
            let plain = format!("[{}]    —", "·".repeat(width));
            style.dim(&plain)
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

    pub fn human_multiline_at(
        &self,
        email: &str,
        eval_ctx: Option<(&QuotaEval, &str)>,
        now_unix: i64,
    ) -> String {
        self.human_multiline_styled_at(email, eval_ctx, now_unix, Style::PLAIN)
    }

    pub fn human_multiline_styled_at(
        &self,
        email: &str,
        eval_ctx: Option<(&QuotaEval, &str)>,
        now_unix: i64,
        style: Style,
    ) -> String {
        let age_str = format_relative_age(self.last_updated, now_unix);
        let safe_email = terminal_text(email);

        let mut lines = vec![format!(
            "{} {}",
            style.bold_blue("Account :"),
            style.bold_cyan(&safe_email)
        )];
        if let Some((eval, monitored_model)) = eval_ctx {
            let refresh_hint = if matches!(eval, QuotaEval::Stale { .. }) {
                format!(" {}", style.bold_yellow("— add --refresh to refresh"))
            } else {
                String::new()
            };
            let meta = format!("· updated {age_str} (source: {:?})", self.source_env);
            lines.push(format!(
                "{} {} {}{}",
                style.bold_blue("Status  :"),
                format_quota_eval_human_styled(eval, monitored_model, style),
                style.dim(&meta),
                refresh_hint
            ));
        } else {
            lines.push(format!(
                "{} {} {}",
                style.bold_blue("Updated :"),
                age_str,
                style.dim(&format!("(source: {:?})", self.source_env))
            ));
        }
        if self.is_forbidden {
            lines.push(format!(
                "{} {}",
                style.bold_red("Notice  :"),
                style.bold_red("Quota access is forbidden (HTTP 403).")
            ));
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
                let (reset_dt, reset_paren) = format_bucket_reset_parts(
                    &b.reset_time,
                    b.remaining_fraction,
                    b.remaining_fraction_known,
                    now_unix,
                );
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
            let formatted_resets_plain: Vec<String> = rows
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
            let reset_w = formatted_resets_plain
                .iter()
                .map(|s| terminal_display_width(s))
                .max()
                .unwrap_or(16)
                .max("Resets (Local)".len());
            let divider_len = pool_w + 2 + win_w + 2 + bar_w + 2 + reset_w;

            lines.push(String::new());
            lines.push(format!(
                "  {}  {}  {}  {}",
                style.bold_blue(&pad_right_display_width("Pool", pool_w)),
                style.bold_blue(&pad_right_display_width("Window", win_w)),
                style.bold_blue(&pad_right_display_width("Remaining", bar_w)),
                style.bold_blue("Resets (Local)"),
            ));
            lines.push(format!("  {}", style.dim(&"─".repeat(divider_len))));
            for r in &rows {
                let bar_col = format_bar_and_pct_styled(r.pct, bar_blocks, style);
                let pool_padded = pad_right_display_width(&r.pool_col, pool_w);
                let pool_styled = if r.pool_col.is_empty() {
                    pool_padded
                } else {
                    style.bold_cyan(&pool_padded)
                };
                let win_padded = pad_right_display_width(&r.win_col, win_w);
                let reset_styled = match r.reset_paren.as_deref() {
                    Some(paren) => {
                        let pad = max_paren_w.saturating_sub(terminal_display_width(paren));
                        let paren_styled = if paren == "(expired)" {
                            style.yellow(paren)
                        } else {
                            style.dim(paren)
                        };
                        format!("{} {}{paren_styled}", r.reset_dt, " ".repeat(pad))
                    }
                    None if r.reset_dt == "—" => style.dim(&r.reset_dt),
                    None => r.reset_dt.clone(),
                };
                lines.push(format!(
                    "  {pool_styled}  {}  {bar_col}  {reset_styled}",
                    style.dim(&win_padded),
                ));
            }
        } else if !self.is_forbidden {
            lines.push(style.dim(
        "  No pool quota observations recorded (run `agy-switch-cli quota --refresh` to refresh).",
      ));
        }

        lines.join("\n")
    }
}

pub(crate) fn format_bucket_reset_parts(
    reset_time: &str,
    remaining_fraction: f64,
    remaining_fraction_known: Option<bool>,
    now_unix: i64,
) -> (String, Option<String>) {
    if is_unused_full_bucket_reset_time(reset_time, remaining_fraction, remaining_fraction_known) {
        ("—".into(), None)
    } else {
        format_reset_parts(reset_time, now_unix)
    }
}

pub(crate) fn window_sort_rank(window: &str, bucket_id: &str) -> u8 {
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

#[cfg(feature = "tui")]
pub(crate) fn format_bar_and_pct_with_blocks(pct: Option<i32>, blocks: usize) -> String {
    format_bar_and_pct_styled(pct, blocks, Style::PLAIN)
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
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if terminal_display_width(&cur) + 1 + terminal_display_width(word) <= budget {
            cur.push(' ');
            cur.push_str(word);
        } else {
            let prefix = if out.is_empty() {
                first_prefix
            } else {
                cont_indent
            };
            out.push(format!("{prefix}{}", std::mem::take(&mut cur)));
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        let prefix = if out.is_empty() {
            first_prefix
        } else {
            cont_indent
        };
        out.push(format!("{prefix}{cur}"));
    }
    out
}

/// Format structured model lists in aligned 2-column bullet style (`· <left>  · <right>`),
/// degrading to single-column `· <model>` when `max_cols` is too narrow for two columns.
pub fn format_model_groups_bullet_lines(
    groups: &[DisplayQuotaGroup],
    label_w: usize,
    max_cols: Option<usize>,
) -> Vec<String> {
    format_model_groups_bullet_lines_styled(groups, label_w, max_cols, Style::PLAIN)
}

pub fn format_model_groups_bullet_lines_styled(
    groups: &[DisplayQuotaGroup],
    label_w: usize,
    max_cols: Option<usize>,
    style: Style,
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
        let padded_label = pad_right_display_width(&clean_label, label_w);
        let first_prefix_plain = format!("  {padded_label} : ");
        let first_prefix = format!("  {}{} ", style.bold_cyan(&padded_label), style.dim(" :"));
        let prefix_w = terminal_display_width(&first_prefix_plain);
        let cont_indent = " ".repeat(prefix_w);
        let body_budget = max_cols.map(|b| b.saturating_sub(prefix_w).max(1));

        match &g.content {
            GroupDisplayContent::Models(items) if !items.is_empty() => {
                let left_w = items
                    .iter()
                    .step_by(2)
                    .map(|s| terminal_display_width(s))
                    .max()
                    .unwrap_or(0);
                let right_w = items
                    .iter()
                    .skip(1)
                    .step_by(2)
                    .map(|s| terminal_display_width(s))
                    .max()
                    .unwrap_or(0);
                let two_col_w = if items.len() < 2 {
                    None
                } else if body_budget.is_none_or(|b| shared_left_w + right_w + 6 <= b) {
                    Some(shared_left_w.max(left_w))
                } else if body_budget.is_none_or(|b| left_w + right_w + 6 <= b) {
                    Some(left_w)
                } else {
                    None
                };

                let dot = style.dim("·");
                let rows: Vec<String> = if let Some(col_w) = two_col_w {
                    items
                        .chunks(2)
                        .map(|pair| match pair {
                            [l, r] => {
                                format!("{dot} {}  {dot} {r}", pad_right_display_width(l, col_w))
                            }
                            [l] => format!("{dot} {l}"),
                            _ => String::new(),
                        })
                        .collect()
                } else {
                    items.iter().map(|item| format!("{dot} {item}")).collect()
                };
                for (r_idx, row) in rows.into_iter().enumerate() {
                    let prefix = if r_idx == 0 {
                        &first_prefix
                    } else {
                        &cont_indent
                    };
                    out.push(format!("{prefix}{row}"));
                }
            }
            GroupDisplayContent::Models(_) => {}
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
    format_supported_models_or_display_groups_human_styled(
        models,
        display_groups,
        max_cols,
        Style::PLAIN,
    )
}

pub fn format_supported_models_or_display_groups_human_styled(
    models: Option<&[String]>,
    display_groups: &[DisplayQuotaGroup],
    max_cols: Option<usize>,
    style: Style,
) -> Vec<String> {
    if models.is_some_and(|list| !list.is_empty()) {
        return format_supported_models_human_with_width_styled(models, max_cols, style);
    }
    if !display_groups.is_empty() {
        let max_name_w = display_groups
            .iter()
            .map(|g| terminal_display_width(&g.label))
            .max()
            .unwrap_or(0)
            .max(14);
        let mut out = vec![format!(
            "{} {} group(s) {}",
            style.bold_blue("Model groups     :"),
            style.bold(&display_groups.len().to_string()),
            style.dim("(from official agy /usage)")
        )];
        out.extend(format_model_groups_bullet_lines_styled(
            display_groups,
            max_name_w,
            max_cols,
            style,
        ));
        return out;
    }
    format_supported_models_human_with_width_styled(models, max_cols, style)
}

/// Render cached supported models grouped by family (`Gemini`, `Claude/GPT`, `Other`) using
/// unified Option 6B Method 1 bullet alignment (`label_w = 14`, aligning colons at column 18).
pub fn format_supported_models_human_with_width(
    models: Option<&[String]>,
    max_cols: Option<usize>,
) -> Vec<String> {
    format_supported_models_human_with_width_styled(models, max_cols, Style::PLAIN)
}

pub fn format_supported_models_human_with_width_styled(
    models: Option<&[String]>,
    max_cols: Option<usize>,
    style: Style,
) -> Vec<String> {
    let Some(list) = models else {
        return vec![format!(
            "{} {}",
            style.bold_blue("Supported models :"),
            style.dim("unknown (run `agy-switch-cli quota --refresh` to fetch catalog)")
        )];
    };
    if list.is_empty() {
        return vec![format!(
            "{} {}",
            style.bold_blue("Supported models :"),
            style.dim("none reported")
        )];
    }

    let family_groups = group_supported_models_by_family(list);
    let mut out = vec![format!(
        "{} {} available {}",
        style.bold_blue("Supported models :"),
        style.bold(&list.len().to_string()),
        style.dim("(cached)")
    )];
    out.extend(format_model_groups_bullet_lines_styled(
        &family_groups,
        14,
        max_cols,
        style,
    ));
    out
}

pub fn format_session_identity_human(id: &SessionIdentity) -> String {
    format_session_identity_human_styled(id, Style::PLAIN)
}

pub fn format_session_identity_human_styled(id: &SessionIdentity, style: Style) -> String {
    match id {
        SessionIdentity::Matched { email, expiry, .. } => format!(
            "{} ({}, {})",
            style.bold_green("matched"),
            style.cyan(&terminal_text(email)),
            style.dim(&format!("expires {}", format_rfc3339_local_minute(expiry)))
        ),
        SessionIdentity::DriftedKnown { email, expiry, .. } => format!(
            "{} ({}, {})",
            style.bold_yellow("drifted_known"),
            style.cyan(&terminal_text(email)),
            style.dim(&format!("expires {}", format_rfc3339_local_minute(expiry)))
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
            format!(
                "{} ({}, {})",
                style.bold_yellow("drifted_external"),
                style.yellow(&hint),
                style.dim(&format!("expires {exp}"))
            )
        }
        SessionIdentity::Uninitialized => style.dim("uninitialized"),
        SessionIdentity::Corrupt { detail } => {
            format!("{} ({})", style.bold_red("corrupt"), terminal_text(detail))
        }
        SessionIdentity::Unverified { detail } => format!(
            "{} ({})",
            style.bold_yellow("unverified"),
            terminal_text(detail)
        ),
    }
}

pub fn format_runtime_state_human(rt: &RuntimeState) -> String {
    format_runtime_state_human_styled(rt, Style::PLAIN)
}

pub fn format_runtime_state_human_styled(rt: &RuntimeState, style: Style) -> String {
    match rt {
        RuntimeState::Idle => style.green("idle"),
        RuntimeState::ManagedRunning {
            count,
            account_ids,
            pids,
        } => {
            let safe_ids: Vec<String> = account_ids.iter().map(|s| terminal_text(s)).collect();
            format!(
                "{} {}",
                style.bold_cyan("managed_running"),
                style.dim(&format!(
                    "(count={count}, accounts={safe_ids:?}, pids={pids:?})"
                ))
            )
        }
        RuntimeState::UnmanagedRunning {
            pids,
            managed_account_ids,
        } => {
            if managed_account_ids.is_empty() {
                format!(
                    "{} {}",
                    style.bold_yellow("unmanaged_running"),
                    style.dim(&format!("(pids={pids:?})"))
                )
            } else {
                let safe_ids: Vec<String> = managed_account_ids
                    .iter()
                    .map(|s| terminal_text(s))
                    .collect();
                format!(
                    "{} {}",
                    style.bold_yellow("unmanaged_running"),
                    style.dim(&format!("(pids={pids:?}, managed_accounts={safe_ids:?})"))
                )
            }
        }
        RuntimeState::Unverified { detail } => format!(
            "{} ({})",
            style.bold_yellow("unverified"),
            terminal_text(detail)
        ),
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
        description: Some("Models within this group: Gemini 4 Hydrogen, Gemini 3.8 Flash".into()),
        buckets: vec![
          mk_bucket("gemini-5h", "5h", 1.0, "2026-11-16T16:34:28Z"),
          mk_bucket("gemini-weekly", "weekly", 0.72, "2026-11-23T11:34:28Z"),
        ],
      },
      QuotaGroup {
        display_name: "Claude and GPT models".into(),
        description: Some(
          "  models WITHIN this GROUP:  Claude Sonnet 4.6, Claude Opus 4.6, GPT-OSS 120B ".into(),
        ),
        buckets: vec![
          mk_bucket("3p-weekly", "weekly", 0.37, "2026-11-21T13:22:36Z"),
          mk_bucket("3p-5h", "5h", 1.0, "2026-11-16T16:34:28Z"),
        ],
      },
    ]);
        obs.models.push(ModelQuota {
            name: "gemini-3.8-flash-high".into(),
            percentage: 72,
            percentage_known: Some(true),
            quota_bucket_id: Some("gemini-weekly".into()),
            reset_time: "2026-11-23T11:34:28Z".into(),
            display_name: None,
        });

        let dto = QuotaViewDto::from_observation(&obs);
        let eval = QuotaEval::Known {
            remaining_percentage: 37.0,
        };
        let compact = dto.human_multiline_at("user@example.invalid", Some((&eval, "all")), now);
        for needle in [
            "Account : user@example.invalid",
            "updated 2m ago (source: Daily)",
            "Gemini",
            "Claude/GPT",
            "Weekly",
            "5h",
            "[███████░░░]  72%",
            "[████░░░░░░]  37%",
            &format_rfc3339_local_minute("2026-11-23T11:34:28Z"),
        ] {
            assert!(compact.contains(needle), "missing {needle} in:\n{compact}");
        }
        assert!(!compact.contains("gemini-3.8-flash-high"));
        assert!(compact
            .lines()
            .skip(3)
            .all(|l| terminal_display_width(l) <= 68));

        let stale = dto.human_multiline_at(
            "user@example.invalid",
            Some((
                &QuotaEval::Stale {
                    reason: "stale_quota".into(),
                },
                "all",
            )),
            now,
        );
        assert!(stale.contains("add --refresh to refresh"));

        let display_groups = extract_display_quota_groups(&obs);
        let aligned = format_supported_models_or_display_groups_human(None, &display_groups, None);
        assert_eq!(
            aligned,
            vec![
                "Model groups     : 2 group(s) (from official agy /usage)",
                "  Gemini         : · Gemini 4 Hydrogen  · Gemini 3.8 Flash",
                "  Claude/GPT     : · Claude Sonnet 4.6  · Claude Opus 4.6",
                "                   · GPT-OSS 120B",
            ]
        );
        let models = extract_supported_models(&obs);
        let status_lines = format_supported_models_human_with_width(Some(&models), None).join("\n");
        assert!(status_lines.contains("Supported models : 1 available (cached)"));
        assert!(status_lines.contains("  Gemini         : · gemini-3.8-flash-high"));

        let mut custom_obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        custom_obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Empty".into(),
                description: Some("Models within this group:   ".into()),
                buckets: Vec::new(),
            },
            QuotaGroup {
                display_name: "中文模型组".into(),
                description: Some("Models within this group:   Model-A,   Model-B".into()),
                buckets: Vec::new(),
            },
        ]);
        let custom_groups = extract_display_quota_groups(&custom_obs);
        assert_eq!(custom_groups.len(), 1);
        assert_eq!(custom_groups[0].label, "中文模型组");

        let exp = format_rfc3339_local_minute("2026-11-17T02:26:45.000000Z");
        for (ident, expected) in [
            (
                SessionIdentity::Matched {
                    account_id: "acc-internal-0001".into(),
                    email: "alice@example.com".into(),
                    expiry: "2026-11-17T02:26:45.000000Z".into(),
                },
                format!("matched (alice@example.com, expires {exp})"),
            ),
            (
                SessionIdentity::DriftedKnown {
                    account_id: "acc-internal-0002".into(),
                    email: "bob@example.com".into(),
                    expiry: "2026-11-17T02:26:45Z".into(),
                },
                format!("drifted_known (bob@example.com, expires {exp})"),
            ),
            (
                SessionIdentity::DriftedExternal {
                    email_hint: Some("charlie@example.com".into()),
                    expiry: Some("2026-11-17T02:26:45Z".into()),
                },
                format!("drifted_external (charlie@example.com, expires {exp})"),
            ),
        ] {
            assert_eq!(format_session_identity_human(&ident), expected);
        }

        assert_eq!(format_unix_local_minute(0), "unknown");
        assert_eq!(format_runtime_state_human(&RuntimeState::Idle), "idle");
        let unm = RuntimeState::UnmanagedRunning {
            pids: vec![636233],
            managed_account_ids: Vec::new(),
        };
        assert_eq!(
            format_runtime_state_human(&unm),
            "unmanaged_running (pids=[636233])"
        );
        assert!(serde_json::to_value(&unm)
            .unwrap()
            .get("identity")
            .is_none());
        assert_eq!(
            format_runtime_state_human(&RuntimeState::UnmanagedRunning {
                pids: vec![636233, 636240],
                managed_account_ids: vec!["acc-0001".into()],
            }),
            "unmanaged_running (pids=[636233, 636240], managed_accounts=[\"acc-0001\"])"
        );
    }

    fn mk_bucket(id: &str, window: &str, frac: f64, reset: &str) -> QuotaBucket {
        QuotaBucket {
            bucket_id: id.into(),
            window: window.into(),
            remaining_fraction: frac,
            remaining_fraction_known: Some(true),
            reset_time: reset.into(),
            display_name: None,
            description: None,
        }
    }

    #[test]
    fn quota_table_and_model_group_bullets_align_wide_and_narrow_widths() {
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
                    mk_bucket("gemini-weekly", "weekly", 0.95, "2026-12-05T12:45:00Z"),
                    mk_bucket("gemini-5h", "5h", 0.83, "2026-11-28T17:45:00Z"),
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: Some(
                    "Models within this group: Claude Opus 5.5, Claude Sonnet 5.5, GPT-OSS 120B"
                        .into(),
                ),
                buckets: vec![
                    mk_bucket("claude-weekly", "weekly", 1.0, "2026-12-02T11:46:00Z"),
                    mk_bucket("claude-5h", "5h", 1.0, "2026-11-28T19:21:00Z"),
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
    fn quota_free_text_wraps_and_expired_table_stays_aligned() {
        let free_groups = vec![DisplayQuotaGroup {
            label: "Custom".into(),
            content: GroupDisplayContent::FreeText(
                "Alpha Beta Gamma description wrapping cleanly across narrow columns".into(),
            ),
        }];
        let wrapped = format_model_groups_bullet_lines(&free_groups, 14, Some(54));
        assert!(wrapped.len() >= 2, "expected multi-line wrap: {wrapped:?}");

        let now = 1_795_886_700i64;
        let mut pro_obs = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        pro_obs.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: None,
                buckets: vec![
                    mk_bucket("gemini-weekly", "weekly", 0.95, "2026-12-05T12:45:00Z"),
                    mk_bucket("gemini-5h", "5h", 1.0, "1970-01-01T00:00:00Z"),
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: None,
                buckets: vec![
                    mk_bucket("claude-weekly", "weekly", 0.75, "2026-11-28T02:00:00Z"),
                    mk_bucket("claude-5h", "5h", 0.83, "2026-11-28T17:45:00Z"),
                ],
            },
        ]);
        let rendered = QuotaViewDto::from_observation(&pro_obs).human_multiline_at(
            "bob@example.com",
            Some((
                &QuotaEval::Known {
                    remaining_percentage: 75.0,
                },
                "all",
            )),
            now,
        );
        let table_lines: Vec<&str> = rendered.lines().skip(3).collect();
        assert_eq!(table_lines.len(), 6);
        assert_eq!(terminal_display_width(table_lines[1]), 65);
        assert!(rendered.contains("(expired)"));
        assert!(rendered.contains("100%  —"));

        let styled = QuotaViewDto::from_observation(&pro_obs).human_multiline_styled_at(
            "bob@example.com",
            Some((
                &QuotaEval::Known {
                    remaining_percentage: 75.0,
                },
                "all",
            )),
            now,
            Style::COLOR,
        );
        assert!(styled.contains('\x1b'));
        assert_eq!(strip_ansi_codes(&styled), rendered);
    }
}
