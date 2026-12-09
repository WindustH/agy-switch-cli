use super::*;

pub(super) fn format_token_expiry_countdown(expiry_unix: i64, now_unix: i64) -> String {
    if expiry_unix <= 0 {
        return "unknown".into();
    }
    let local_str = format_unix_local_minute(expiry_unix);
    let rem = expiry_unix - now_unix;
    if rem <= 0 {
        format!("{local_str} (expired)")
    } else if rem >= 3600 {
        format!("{local_str} (in {}h {:02}m)", rem / 3600, (rem % 3600) / 60)
    } else {
        format!("{local_str} (in {}m)", (rem / 60).max(1))
    }
}

pub(super) fn format_detail_model_groups_lines(
    groups: &[DisplayQuotaGroup],
    label_w: usize,
    max_cols: usize,
) -> Vec<String> {
    if max_cols == 0 || groups.is_empty() {
        return Vec::new();
    }
    format_model_groups_bullet_lines(groups, label_w, Some(max_cols))
        .into_iter()
        .map(|line| truncate_to_cols(&line, max_cols))
        .collect()
}

pub(super) fn account_state_label(disabled: bool, validation_blocked: bool) -> &'static str {
    if disabled {
        "disabled"
    } else if validation_blocked {
        "verify-blocked"
    } else {
        "ok"
    }
}

pub(super) fn build_account_detail_lines(
    acc: &crate::domain::account::AccountRecord,
    is_selected: bool,
    is_marked: bool,
    now_unix: i64,
    inner_width: usize,
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::with_capacity(24);
    let mut badges = Vec::new();
    if is_selected {
        badges.push("[active]");
    }
    if is_marked {
        badges.push("[marked]");
    }
    let badge_suffix = if badges.is_empty() {
        String::new()
    } else {
        format!("  {}", badges.join(" "))
    };
    lines.push(format!(
        "Account : {}{badge_suffix}",
        format_account_email_with_label(acc)
    ));
    lines.push(format!("ID      : {}", terminal_text(&acc.id)));

    let state_str = account_state_label(acc.disabled, acc.is_validation_blocked_at(now_unix));
    let last_used_str = format_last_used_cell(acc, is_selected, now_unix);
    lines.push(format!(
        "State   : {state_str} · Last used: {last_used_str}"
    ));

    if acc.disabled {
        let reason_line = match acc.disabled_code {
            Some(DisableReasonCode::RevokedOrExpiredGrant) => {
                "RevokedOrExpiredGrant (run `auth reauthorize`)"
            }
            Some(DisableReasonCode::ScopeReauthRequired) => {
                "ScopeReauthRequired (run `auth reauthorize`)"
            }
            Some(DisableReasonCode::AccountSuspended) => "AccountSuspended",
            Some(DisableReasonCode::Manual) | None => "Manual (disabled by user)",
        };
        lines.push(format!("Reason  : {reason_line}"));
    } else if acc.is_validation_blocked_at(now_unix) {
        lines.push(
            "Reason  : Google 403 VALIDATION_REQUIRED — switch in, open agy to verify, press r."
                .into(),
        );
    }

    let oauth_client = acc
        .token
        .oauth_client_key
        .as_deref()
        .map(terminal_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "antigravity_enterprise".into());
    lines.push(format!(
        "OAuth   : {oauth_client} · Token expires: {}",
        format_token_expiry_countdown(acc.token.expiry_timestamp, now_unix)
    ));

    if let Some(q) = acc
        .quota
        .as_ref()
        .filter(|q| !is_empty_quota_placeholder(q))
    {
        let eval_tag =
            match evaluate_account_quota(acc, "all", now_unix, DEFAULT_QUOTA_MAX_AGE_SECS) {
                QuotaEval::Known {
                    remaining_percentage,
                } => format!("known ({remaining_percentage:.0}% on all)"),
                QuotaEval::Stale { reason } => format!("stale ({})", terminal_text(&reason)),
                QuotaEval::Unknown { reason } => format!("unknown ({})", terminal_text(&reason)),
                QuotaEval::Unavailable { reason } => {
                    format!("unavailable ({})", terminal_text(&reason))
                }
            };
        let used_after_suffix = if !is_selected && q.last_updated > 0 {
            acc.last_switched_out_at
                .filter(|&out_at| {
                    out_at > 0
                        && out_at > q.last_updated.saturating_add(60)
                        && acc.last_switched_in_at.is_none_or(|in_at| out_at >= in_at)
                })
                .map(|out_at| {
                    format!(
                        " (used after snapshot · out {})",
                        format_last_used_age(out_at, now_unix)
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        lines.push(format!(
            "Updated : {} ({} · source: {:?} · {eval_tag}){used_after_suffix}",
            format_unix_local_minute(q.last_updated),
            format_relative_age(q.last_updated, now_unix),
            q.source_env,
        ));
    } else if is_selected {
        lines.push("Updated : never refreshed (press r to fetch)".into());
    } else {
        lines.push("Updated : never refreshed (switch with s, then press r)".into());
    }

    lines.push(String::new());
    lines.push("Quotas  :".into());
    struct DetailQuotaRow {
        pool_label: &'static str,
        first_in_pool: bool,
        win: String,
        pct: Option<i32>,
        reset_dt: String,
        reset_paren: Option<String>,
    }
    struct PoolBucketRow {
        sort_key: u8,
        win: String,
        pct: Option<i32>,
        reset_dt: String,
        reset_paren: Option<String>,
    }
    let mut detail_quota_rows: Vec<DetailQuotaRow> = Vec::new();
    if let Some(ref q) = acc.quota {
        if let Some(ref groups) = q.quota_groups {
            for (target_pool, pool_label) in [
                (QuotaPool::Gemini, "Gemini"),
                (QuotaPool::ThirdParty, "Claude/GPT"),
                (QuotaPool::Argon, "Argon"),
            ] {
                let mut rows_for_pool: Vec<PoolBucketRow> = Vec::new();
                for g in groups {
                    for b in &g.buckets {
                        if quota_pool(&b.bucket_id, &g.display_name) != Some(target_pool) {
                            continue;
                        }
                        let win = format_window_label(&b.window, &b.bucket_id);
                        let sort_key = window_sort_rank(&b.window, &b.bucket_id);
                        let pct = observed_quota_percentage(
                            b.remaining_fraction,
                            b.remaining_fraction_known,
                        );
                        let (reset_dt, reset_paren) = format_bucket_reset_parts(
                            &b.reset_time,
                            b.remaining_fraction,
                            b.remaining_fraction_known,
                            now_unix,
                        );
                        rows_for_pool.push(PoolBucketRow {
                            sort_key,
                            win,
                            pct,
                            reset_dt,
                            reset_paren,
                        });
                    }
                }
                rows_for_pool.sort_by_key(|r| r.sort_key);
                for (i, row) in rows_for_pool.into_iter().enumerate() {
                    detail_quota_rows.push(DetailQuotaRow {
                        pool_label,
                        first_in_pool: i == 0,
                        win: row.win,
                        pct: row.pct,
                        reset_dt: row.reset_dt,
                        reset_paren: row.reset_paren,
                    });
                }
            }
        }
    }
    let rendered_any_bucket = !detail_quota_rows.is_empty();
    if rendered_any_bucket {
        let max_paren_w = detail_quota_rows
            .iter()
            .filter_map(|r| r.reset_paren.as_deref())
            .map(display_width)
            .max()
            .unwrap_or(0);
        for row in &detail_quota_rows {
            let prefix = if row.first_in_pool {
                format!("  {:<10}", row.pool_label)
            } else {
                "            ".to_string()
            };
            let meter = format_bar_and_pct_with_blocks(row.pct, 10);
            let reset_col = match row.reset_paren.as_deref() {
                Some(p) => format!(
                    "{}  {}{p}",
                    row.reset_dt,
                    " ".repeat(max_paren_w.saturating_sub(display_width(p)))
                ),
                None => row.reset_dt.clone(),
            };
            lines.push(format!("{prefix}  {:<6} {meter}  {reset_col}", row.win));
        }
    }
    if !rendered_any_bucket {
        if is_selected {
            lines.push("  (no cached quota buckets — press r to refresh)".into());
        } else {
            lines.push("  (no cached quota buckets — press s to switch, then r to refresh)".into());
        }
    }

    lines.push(String::new());
    match acc
        .quota
        .as_ref()
        .filter(|q| !is_empty_quota_placeholder(q))
    {
        None => {
            if is_selected {
                lines.push("Models  : unknown (press r to refresh)".into());
            } else {
                lines.push("Models  : unknown (switch with s, then press r)".into());
            }
        }
        Some(q) => {
            let models = extract_supported_models(q);
            if !models.is_empty() {
                lines.push(format!("Models ({} available):", models.len()));
                let family_groups = group_supported_models_by_family(&models);
                lines.extend(format_detail_model_groups_lines(
                    &family_groups,
                    10,
                    inner_width,
                ));
            } else {
                let display_groups = extract_display_quota_groups(q);
                if !display_groups.is_empty() {
                    lines.push("Groups  :".into());
                    let group_label_w = display_groups
                        .iter()
                        .map(|g| display_width(&g.label))
                        .max()
                        .unwrap_or(10)
                        .clamp(10, 26);
                    lines.extend(format_detail_model_groups_lines(
                        &display_groups,
                        group_label_w,
                        inner_width,
                    ));
                } else {
                    lines.push("Models  : none reported".into());
                }
            }
        }
    }

    lines
}

pub(super) struct DetailViewportSlice<'a> {
    pub(super) visible: &'a [String],
    pub(super) above: usize,
    pub(super) below: usize,
}

pub(super) fn slice_detail_lines_with_scroll<'a>(
    logical_lines: &'a [String],
    detail_scroll: &mut usize,
    inner_rows: usize,
) -> DetailViewportSlice<'a> {
    if inner_rows == 0 || logical_lines.is_empty() {
        *detail_scroll = 0;
        return DetailViewportSlice {
            visible: &[],
            above: 0,
            below: 0,
        };
    }
    let total = logical_lines.len();
    let max_scroll = total.saturating_sub(inner_rows);
    *detail_scroll = (*detail_scroll).min(max_scroll);
    let scroll = *detail_scroll;
    let end = (scroll + inner_rows).min(total);
    DetailViewportSlice {
        visible: &logical_lines[scroll..end],
        above: scroll,
        below: total.saturating_sub(end),
    }
}

pub(super) fn format_detail_card_border(
    left: char,
    right: char,
    label: Option<&str>,
    cols: usize,
) -> String {
    let inner_cols = cols.saturating_sub(2);
    let Some(raw_label) = label else {
        return format!("{left}{}{right}", "─".repeat(inner_cols));
    };
    // Embed `─ <label> ─...─` into the border while guaranteeing total display width == `cols`.
    let decorated_budget = inner_cols.saturating_sub(4);
    if decorated_budget == 0 {
        return format!("{left}{}{right}", "─".repeat(inner_cols));
    }
    let clipped = truncate_to_cols(raw_label, decorated_budget);
    let clipped_w = display_width(&clipped);
    let trailing_dashes = inner_cols.saturating_sub(2 + clipped_w + 1);
    format!("{left}─ {clipped} {}{right}", "─".repeat(trailing_dashes))
}

pub(super) fn render_detail_card_lines(
    acc: &crate::domain::account::AccountRecord,
    is_selected: bool,
    is_marked: bool,
    detail_scroll: &mut usize,
    now_unix: i64,
    cols: usize,
    avail_rows: usize,
) -> Vec<String> {
    let inner_w = cols - 4;
    let inner_rows = avail_rows - 2;
    let logical = build_account_detail_lines(acc, is_selected, is_marked, now_unix, inner_w);
    let slice = slice_detail_lines_with_scroll(&logical, detail_scroll, inner_rows);
    let top_label = (slice.above > 0).then(|| format!("↑ {} more line(s) above", slice.above));
    let bot_label = (slice.below > 0).then(|| format!("↓ {} more line(s) below", slice.below));
    let mut out = Vec::with_capacity(slice.visible.len() + 2);
    out.push(format_detail_card_border(
        '┌',
        '┐',
        top_label.as_deref(),
        cols,
    ));
    for line in slice.visible {
        let clipped = truncate_to_cols(line, inner_w);
        let pad = inner_w.saturating_sub(display_width(&clipped));
        out.push(format!("│ {clipped}{} │", " ".repeat(pad)));
    }
    out.push(format_detail_card_border(
        '└',
        '┘',
        bot_label.as_deref(),
        cols,
    ));
    out
}

pub(super) fn detail_keys_help_for_width(cols: usize, is_active: bool) -> String {
    let (full, compact) = if is_active {
        (
            TUI_DETAIL_KEYS_LINE_ACTIVE,
            "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l lbl · r ref · s sw · i/Esc back",
        )
    } else {
        (
            TUI_DETAIL_KEYS_LINE_DORMANT,
            "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l lbl · s sw · i/Esc back",
        )
    };
    pick_wide_or_compact(cols, full, compact)
}
