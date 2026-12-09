use super::detail::{account_state_label, detail_keys_help_for_width, render_detail_card_lines};
use super::*;

pub(super) fn format_pct_padded(value: Option<i32>) -> String {
    match value {
        Some(v) => format!("{:>3}%", v.clamp(0, 100)),
        None => "   —".to_string(),
    }
}

pub(super) fn format_age_units(diff: i64, now_label: &str, suffix: &str) -> String {
    if diff <= 2 {
        now_label.into()
    } else if diff < 60 {
        format!("{diff}s{suffix}")
    } else if diff < 3600 {
        format!("{}m{suffix}", diff / 60)
    } else if diff < 86_400 {
        format!("{}h{suffix}", diff / 3600)
    } else {
        format!("{}d{suffix}", diff / 86_400)
    }
}

pub(super) fn format_compact_age(updated_unix: i64, now_unix: i64) -> String {
    if updated_unix <= 0 {
        return "unknown".into();
    }
    let diff = now_unix.saturating_sub(updated_unix);
    if diff < -30 {
        "future".into()
    } else {
        format_age_units(diff, "just now", " ago")
    }
}

pub(super) const MAX_DORMANT_DUR_AGE_SECS: i64 = 24 * 3600;
pub(super) const MAX_DORMANT_SESSION_DUR_SECS: i64 = 12 * 3600;

pub(super) fn format_compact_duration(secs: i64) -> String {
    if secs < 60 {
        "<1m".into()
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        let (h, m) = (secs / 3600, (secs % 3600) / 60);
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h{m}m")
        }
    } else {
        let (d, h) = (secs / 86_400, (secs % 86_400) / 3600);
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d{h}h")
        }
    }
}

pub(super) fn format_last_used_age(ts_unix: i64, now_unix: i64) -> String {
    if ts_unix <= 0 {
        "never".into()
    } else {
        format_age_units(now_unix.saturating_sub(ts_unix), "just now", " ago")
    }
}

pub(super) fn format_last_used_cell(
    acc: &crate::domain::account::AccountRecord,
    is_active: bool,
    now_unix: i64,
) -> String {
    if is_active {
        return match acc.last_switched_in_at {
            Some(in_at) if in_at > 0 && now_unix >= in_at => {
                format!("active ({})", format_compact_duration(now_unix - in_at))
            }
            _ => "active".into(),
        };
    }

    if let Some(out_at) = acc.last_switched_out_at.filter(|&ts| ts > 0) {
        if let Some(in_at) = acc.last_switched_in_at.filter(|&ts| ts > out_at) {
            return format_last_used_age(acc.last_used.max(in_at), now_unix);
        }
        let age = now_unix.saturating_sub(out_at);
        let age_str = format_last_used_age(out_at, now_unix);
        if (0..=MAX_DORMANT_DUR_AGE_SECS).contains(&age) {
            if let Some(in_at) = acc.last_switched_in_at.filter(|&ts| ts > 0 && out_at >= ts) {
                let dur = out_at.saturating_sub(in_at);
                if dur <= MAX_DORMANT_SESSION_DUR_SECS {
                    return format!("{age_str} ({})", format_compact_duration(dur));
                }
            }
        }
        return age_str;
    }

    if let Some(in_at) = acc.last_switched_in_at.filter(|&ts| ts > 0) {
        return format_last_used_age(acc.last_used.max(in_at), now_unix);
    }

    if acc.last_used > 0 {
        return format_last_used_age(acc.last_used, now_unix);
    }

    "never".into()
}

pub(super) struct PoolHeaderBuckets {
    pub(super) name: &'static str,
    pub(super) short_5h: Option<(i32, String)>,
    pub(super) weekly: Option<(i32, String)>,
}

pub(super) struct ActiveQuotaHeader {
    pub(super) label: String,
    pub(super) expanded_lines: Vec<String>,
    pub(super) pools: Vec<PoolHeaderBuckets>,
}

pub(super) fn pool_reset_col_widths(pools: &[PoolHeaderBuckets]) -> (usize, usize) {
    let max_w = |pick: fn(&PoolHeaderBuckets) -> Option<&(i32, String)>| {
        pools
            .iter()
            .filter_map(|p| pick(p).map(|(_, rst)| display_width(rst) + 2))
            .max()
            .unwrap_or(0)
    };
    (max_w(|p| p.short_5h.as_ref()), max_w(|p| p.weekly.as_ref()))
}

pub(super) fn format_padded_bucket(
    win_label: &str,
    pct: i32,
    rst: &str,
    max_rst_w: usize,
) -> String {
    let tag = format!("({rst})");
    let pad = max_rst_w.saturating_sub(display_width(&tag));
    format!(
        "{win_label} {} {}{tag}",
        format_pct_padded(Some(pct)),
        " ".repeat(pad)
    )
}

pub(super) struct PoolLineStyle<'a> {
    pub(super) pool_w: usize,
    pub(super) lead_gap: &'a str,
    pub(super) mid_sep: &'a str,
    pub(super) wk_label: &'a str,
    pub(super) max_5h_w: usize,
    pub(super) max_wk_w: usize,
}

pub(super) fn format_pool_bucket_line(p: &PoolHeaderBuckets, style: &PoolLineStyle<'_>) -> String {
    let body = match (&p.short_5h, &p.weekly) {
        (Some((p5, r5)), Some((pw, rw))) => format!(
            "{}{}{}",
            format_padded_bucket("5h", *p5, r5, style.max_5h_w),
            style.mid_sep,
            format_padded_bucket(style.wk_label, *pw, rw, style.max_wk_w),
        ),
        (None, Some((pw, rw))) => format_padded_bucket(style.wk_label, *pw, rw, style.max_wk_w),
        (Some((p5, r5)), None) => format_padded_bucket("5h", *p5, r5, style.max_5h_w),
        (None, None) => return String::new(),
    };
    format!(
        "{:<width$}{}{body}",
        p.name,
        style.lead_gap,
        width = style.pool_w
    )
}

pub(super) fn prefix_first_line(
    first_prefix: &str,
    lines: impl Iterator<Item = String>,
) -> Vec<String> {
    let indent = " ".repeat(display_width(first_prefix));
    lines
        .enumerate()
        .map(|(idx, body)| {
            if idx == 0 {
                format!("{first_prefix}{body}")
            } else {
                format!("{indent}{body}")
            }
        })
        .collect()
}

pub(super) fn fits_width(lines: &[String], max_cols: usize) -> bool {
    lines.iter().all(|l| display_width(l) <= max_cols)
}

impl ActiveQuotaHeader {
    pub(super) fn placeholder(label: String, line: &str) -> Self {
        Self {
            label,
            expanded_lines: vec![line.into()],
            pools: Vec::new(),
        }
    }

    /// Expanded quota header for supported terminals (`>= 80x24`): wide inline, compact inline,
    /// or standalone header line when pool lines exceed 80 columns.
    pub(super) fn render_expanded_lines(&self, label_w: usize, cols: usize) -> Vec<String> {
        let wide_pfx = format!("{:<label_w$} : ", self.label);
        let tier1 = prefix_first_line(&wide_pfx, self.expanded_lines.iter().cloned());
        if self.pools.is_empty() || fits_width(&tier1, cols) {
            return tier1
                .into_iter()
                .map(|l| truncate_to_cols(&l, cols))
                .collect();
        }
        let (max_5h_w, max_wk_w) = pool_reset_col_widths(&self.pools);
        let compact_style = PoolLineStyle {
            pool_w: 10,
            lead_gap: " ",
            mid_sep: " · ",
            wk_label: "Wk",
            max_5h_w,
            max_wk_w,
        };
        let compact_line = |p: &PoolHeaderBuckets| format_pool_bucket_line(p, &compact_style);
        let tier2 = prefix_first_line(&wide_pfx, self.pools.iter().map(compact_line));
        if fits_width(&tier2, cols) {
            return tier2;
        }
        let mut out = Vec::with_capacity(self.pools.len() + 1);
        out.push(truncate_to_cols(&format!("{}:", self.label), cols));
        for p in &self.pools {
            out.push(truncate_to_cols(&format!("  {}", compact_line(p)), cols));
        }
        out
    }
}

pub(super) type LoadedTuiState = (
    crate::store::repository::StoreSnapshot,
    crate::domain::account::SessionIdentity,
    Option<String>,
    crate::domain::account::RuntimeState,
);

pub(super) fn build_active_quota_header(
    active_acc: Option<&crate::domain::account::AccountRecord>,
    now_unix: i64,
) -> ActiveQuotaHeader {
    let Some(acc) = active_acc else {
        return ActiveQuotaHeader::placeholder("Quota".into(), "— (no active account)");
    };
    let Some(q) = acc
        .quota
        .as_ref()
        .filter(|q| !is_empty_quota_placeholder(q))
    else {
        return ActiveQuotaHeader::placeholder("Quota".into(), "— (press 'r' on * to refresh)");
    };
    let label = format!("Quota ({})", format_compact_age(q.last_updated, now_unix));
    if q.is_forbidden {
        return ActiveQuotaHeader::placeholder(label, "forbidden (HTTP 403)");
    }

    let extract_bucket_reset = |b: &crate::domain::quota::QuotaBucket| -> String {
        if is_unused_full_bucket_reset_time(
            &b.reset_time,
            b.remaining_fraction,
            b.remaining_fraction_known,
        ) {
            return "—".into();
        }
        match crate::domain::clock::parse_rfc3339_unix_seconds(&b.reset_time) {
            Some(ts) => format_compact_reset_duration(ts, now_unix),
            None => "—".into(),
        }
    };

    let mut pools: Vec<PoolHeaderBuckets> = Vec::new();
    if let Some(ref groups) = q.quota_groups {
        for (target_pool, name) in [
            (QuotaPool::Gemini, "Gemini"),
            (QuotaPool::ThirdParty, "Claude/GPT"),
            (QuotaPool::Argon, "Argon"),
        ] {
            let mut short_5h: Option<(i32, String)> = None;
            let mut weekly: Option<(i32, String)> = None;
            let mut has_any = false;
            for g in groups {
                for b in &g.buckets {
                    if quota_pool(&b.bucket_id, &g.display_name) != Some(target_pool) {
                        continue;
                    }
                    has_any = true;
                    let Some(pct) =
                        observed_quota_percentage(b.remaining_fraction, b.remaining_fraction_known)
                    else {
                        continue;
                    };
                    let reset_tag = extract_bucket_reset(b);
                    let w_low = b.window.trim().to_ascii_lowercase();
                    let id_low = b.bucket_id.trim().to_ascii_lowercase();
                    if w_low == "weekly" || id_low.ends_with("-weekly") {
                        if weekly.as_ref().is_none_or(|(old_p, _)| pct < *old_p) {
                            weekly = Some((pct, reset_tag));
                        }
                    } else if (w_low == "5h" || id_low.ends_with("-5h"))
                        && short_5h.as_ref().is_none_or(|(old_p, _)| pct < *old_p)
                    {
                        short_5h = Some((pct, reset_tag));
                    }
                }
            }
            if has_any && (short_5h.is_some() || weekly.is_some()) {
                pools.push(PoolHeaderBuckets {
                    name,
                    short_5h,
                    weekly,
                });
            }
        }
    }

    if pools.is_empty() {
        return ActiveQuotaHeader::placeholder(label, "— (no quota buckets cached)");
    }

    let (max_5h_w, max_wk_w) = pool_reset_col_widths(&pools);
    let wide_style = PoolLineStyle {
        pool_w: 10,
        lead_gap: "  ",
        mid_sep: "  · ",
        wk_label: "Weekly",
        max_5h_w,
        max_wk_w,
    };
    let expanded_lines = pools
        .iter()
        .map(|p| format_pool_bucket_line(p, &wide_style))
        .filter(|l| !l.is_empty())
        .collect();

    ActiveQuotaHeader {
        label,
        expanded_lines,
        pools,
    }
}

pub(super) fn format_account_email_with_label(
    acc: &crate::domain::account::AccountRecord,
) -> String {
    let email = terminal_text(&acc.email);
    if let Some(ref lbl) = acc.custom_label {
        let clean = terminal_text(lbl)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !clean.is_empty() {
            return format!("{email} ({clean})");
        }
    }
    email
}

pub(super) fn format_marked_footer_summary(
    accounts: &[crate::domain::account::AccountRecord],
    marked_ids: &HashSet<String>,
    max_cols: usize,
) -> Option<String> {
    let marked_emails: Vec<String> = accounts
        .iter()
        .filter(|a| marked_ids.contains(&a.id))
        .map(|a| terminal_text(&a.email))
        .collect();
    let total = marked_emails.len();
    if total == 0 || max_cols == 0 {
        return None;
    }

    let prefix = format!("Marked ({total}): ");
    let suffix = "  [Esc to clear]";
    let overhead = display_width(&prefix) + display_width(suffix);
    if overhead >= max_cols {
        return Some(truncate_to_cols(
            &format!("Marked ({total}) [Esc clears]"),
            max_cols,
        ));
    }

    let budget = max_cols - overhead;
    let mut shown = String::new();
    let mut shown_count = 0usize;
    for (idx, email) in marked_emails.iter().enumerate() {
        let rem_after = total - idx - 1;
        let more_tag = if rem_after > 0 {
            format!(" +{rem_after} more")
        } else {
            String::new()
        };
        let sep = if shown.is_empty() { "" } else { ", " };
        let cand_width = display_width(&shown) + display_width(sep) + display_width(email);
        if cand_width + display_width(&more_tag) <= budget {
            shown.push_str(sep);
            shown.push_str(email);
            shown_count += 1;
        } else {
            break;
        }
    }

    if shown_count == 0 {
        let fallback_more = format!("+{total} account(s)");
        let combined = format!("{prefix}{fallback_more}{suffix}");
        if display_width(&combined) <= max_cols {
            return Some(combined);
        }
        return Some(truncate_to_cols(
            &format!("Marked ({total}) [Esc clears]"),
            max_cols,
        ));
    }

    let remaining = total - shown_count;
    let body = if remaining > 0 {
        format!("{prefix}{shown} +{remaining} more{suffix}")
    } else {
        format!("{prefix}{shown}{suffix}")
    };
    Some(truncate_to_cols(&body, max_cols))
}

pub(super) fn format_row_marker(is_cur: bool, is_sel: bool, is_marked: bool) -> &'static str {
    match (is_marked, is_cur, is_sel) {
        (true, true, true) => ">*+",
        (true, true, false) => "> +",
        (true, false, true) => " *+",
        (true, false, false) => "  +",
        (false, true, true) => ">* ",
        (false, true, false) => ">  ",
        (false, false, true) => " * ",
        (false, false, false) => "   ",
    }
}

pub(super) fn format_dashboard_title(
    start: usize,
    end: usize,
    total: usize,
    marked_title_part: &str,
) -> String {
    if start == 0 && end == total {
        format!("agy-switch-cli Headless SSH Dashboard  [{total} account(s){marked_title_part}]")
    } else {
        format!(
            "agy-switch-cli Headless SSH Dashboard  [Showing {}-{} of {total}{marked_title_part} — ↑/↓ scroll]",
            start + 1,
            end
        )
    }
}

pub(super) fn pick_wide_or_compact(
    cols: usize,
    full: &'static str,
    compact: &'static str,
) -> String {
    let candidate = if cols >= display_width(full) {
        full
    } else {
        compact
    };
    truncate_to_cols(candidate, cols)
}

pub(super) fn build_dashboard_frame_full(
    view: &mut TuiFrameView<'_>,
    term_cols: u16,
    term_rows: u16,
) -> String {
    let accounts = view.accounts;
    let session_id = view.session_id;
    let rotated_active_id = view.rotated_active_id;
    let runtime_st = view.runtime_st;
    let backend_tag = view.backend_tag;
    let marked_ids = view.marked_ids;
    let detail_view = view.detail_view;
    let cursor_idx = view.cursor_idx;
    let transient_notice = view.transient_notice;
    let now_unix = view.now_unix;

    let cols = term_cols as usize;
    let rows = term_rows as usize;
    let cur = if accounts.is_empty() {
        0
    } else {
        cursor_idx.min(accounts.len() - 1)
    };
    if cols == 0 || rows == 0 {
        *view.scroll_offset = cur;
        return String::new();
    }
    if cols < MIN_TUI_COLS || rows < MIN_TUI_ROWS {
        *view.scroll_offset = cur;
        return truncate_to_cols(TUI_TOO_SMALL_LINE, cols);
    }

    let clean_backend_tag = match backend_tag.trim() {
        "dual" => "dual",
        "keyring" => "keyring",
        "app" => "app",
        _ => "file",
    };

    let active_slot_id = resolve_active_slot_account_id(session_id, rotated_active_id);
    let active_acc = resolve_active_account(accounts, session_id, rotated_active_id);
    let quota_hdr = build_active_quota_header(active_acc, now_unix);
    let last_used_cells: Vec<String> = accounts
        .iter()
        .map(|acc| format_last_used_cell(acc, active_slot_id == Some(acc.id.as_str()), now_unix))
        .collect();
    let show_id_col = cols >= 152;

    let sess_label = format!("Session [{clean_backend_tag}]");
    let label_w = if detail_view {
        sess_label.len()
    } else {
        sess_label
            .len()
            .max(quota_hdr.label.len())
            .max("Runtime".len())
    };
    let mut status_header_lines = vec![
        truncate_to_cols(
            &format!(
                "{sess_label:<label_w$} : {}",
                format_session_identity_human(session_id)
            ),
            cols,
        ),
        truncate_to_cols(
            &format!(
                "{:<label_w$} : {}",
                "Runtime",
                format_runtime_state_human(runtime_st)
            ),
            cols,
        ),
    ];
    if !detail_view {
        status_header_lines.extend(quota_hdr.render_expanded_lines(label_w, cols));
    }

    let detail_is_active =
        !accounts.is_empty() && active_slot_id == Some(accounts[cur].id.as_str());
    let footer_help_lines: Vec<String> = if detail_view && !accounts.is_empty() {
        vec![detail_keys_help_for_width(cols, detail_is_active)]
    } else {
        keys_help_two_lines_for_width(cols).to_vec()
    };
    let status_line = match transient_notice {
        Some(msg) if !msg.is_empty() => {
            truncate_to_cols(&format!("Status: {}", terminal_text(msg)), cols)
        }
        _ => format_marked_footer_summary(
            accounts,
            marked_ids,
            cols.saturating_sub("Status: ".len()),
        )
        .map(|s| truncate_to_cols(&format!("Status: {s}"), cols))
        .unwrap_or_default(),
    };

    let marked_count = accounts
        .iter()
        .filter(|a| marked_ids.contains(&a.id))
        .count();
    let marked_title_part = if marked_count > 0 {
        format!(" · {marked_count} marked")
    } else {
        String::new()
    };

    if detail_view && !accounts.is_empty() {
        let acc = &accounts[cur];
        let is_sel = active_slot_id == Some(acc.id.as_str());
        let is_marked = marked_ids.contains(&acc.id);
        let title = format!(
            "agy-switch-cli Headless SSH Dashboard  [Account Detail {}/{}{marked_title_part} — ←/→ account · ↑/↓ scroll · i/Esc back]",
            cur + 1,
            accounts.len()
        );
        let fixed_chrome = 1
            + status_header_lines.len()
            + footer_help_lines.len()
            + usize::from(!status_line.is_empty());
        let avail_rows = rows.saturating_sub(fixed_chrome).max(3);
        let mut frame_lines = Vec::with_capacity(rows);
        frame_lines.push(truncate_to_cols(&title, cols));
        frame_lines.extend(status_header_lines);
        frame_lines.extend(render_detail_card_lines(
            acc,
            is_sel,
            is_marked,
            view.detail_scroll,
            now_unix,
            cols,
            avail_rows,
        ));
        frame_lines.extend(footer_help_lines);
        if !status_line.is_empty() {
            frame_lines.push(status_line);
        }
        frame_lines.truncate(rows);
        return frame_lines.join("\r\n");
    }

    // Pre-compute global single-line column budgets across ALL accounts so bordered table rows NEVER
    // wrap onto multiple physical lines when long emails scroll into the viewport,
    // guaranteeing 100% constant frame height across every cursor position!
    let layout =
        AccountTableLayout::compute(accounts, &last_used_cells, show_id_col, cols, now_unix);

    let fixed_chrome_lines = 1 + status_header_lines.len() + 1 + footer_help_lines.len() + 1;
    let max_table_lines = rows.saturating_sub(fixed_chrome_lines);
    let (title, start, end, show_top, show_bottom) = if accounts.is_empty() {
        *view.scroll_offset = 0;
        (
            "agy-switch-cli Headless SSH Dashboard  [0 accounts]".to_string(),
            0,
            0,
            false,
            false,
        )
    } else {
        let max_rows_upper = max_table_lines.saturating_sub(4).max(1);
        let (s, e, st, sb) = compute_viewport_with_indicators(
            accounts.len(),
            cur,
            *view.scroll_offset,
            max_rows_upper,
        );
        *view.scroll_offset = s;
        (
            format_dashboard_title(s, e, accounts.len(), &marked_title_part),
            s,
            e,
            st,
            sb,
        )
    };
    let mut frame_lines: Vec<String> = Vec::with_capacity(rows);
    frame_lines.push(truncate_to_cols(&title, cols));
    frame_lines.extend(status_header_lines);
    frame_lines.push(String::new());
    for line in layout.render_slice(
        view,
        &last_used_cells,
        active_slot_id,
        cur,
        (start, end, show_top, show_bottom),
    ) {
        frame_lines.push(truncate_to_cols(&line, cols));
    }
    frame_lines.extend(footer_help_lines);
    if !status_line.is_empty() {
        frame_lines.push(status_line);
    }

    frame_lines.truncate(rows);
    frame_lines.join("\r\n")
}

struct AccountTableLayout {
    show_id_col: bool,
    idx_col_w: usize,
    sel_col_w: usize,
    id_col_w: usize,
    email_col_budget: usize,
    last_used_col_w: usize,
    state_col_w: usize,
}

impl AccountTableLayout {
    const LAST_USED_HDR: &'static str = "Last Used (dur)";

    fn compute(
        accounts: &[crate::domain::account::AccountRecord],
        last_used_cells: &[String],
        show_id_col: bool,
        cols: usize,
        now_unix: i64,
    ) -> Self {
        let num_table_cols = 5 + usize::from(show_id_col);
        let table_border_overhead = 3 * num_table_cols + 1;
        let idx_col_w = accounts.len().to_string().len().max(3);
        let sel_col_w = 3usize;
        let id_col_w = if show_id_col {
            accounts
                .iter()
                .map(|a| display_width(&terminal_text(&a.id)))
                .max()
                .unwrap_or(2)
                .clamp(2, 36)
        } else {
            0
        };
        let hdr_w = display_width(Self::LAST_USED_HDR);
        let last_used_col_w = last_used_cells
            .iter()
            .map(|s| display_width(s))
            .max()
            .unwrap_or(hdr_w)
            .clamp(hdr_w, 22);
        let state_col_w = accounts
            .iter()
            .map(|a| {
                display_width(account_state_label(
                    a.disabled,
                    a.is_validation_blocked_at(now_unix),
                ))
            })
            .max()
            .unwrap_or(5)
            .clamp(5, 14);
        let non_email_total = table_border_overhead
            + idx_col_w
            + sel_col_w
            + id_col_w
            + last_used_col_w
            + state_col_w;
        Self {
            show_id_col,
            idx_col_w,
            sel_col_w,
            id_col_w,
            email_col_budget: cols.saturating_sub(non_email_total).max(5),
            last_used_col_w,
            state_col_w,
        }
    }

    fn make_dots_row(&self, label: String) -> Vec<String> {
        let mut r = vec!["...".into(), String::new()];
        if self.show_id_col {
            r.push(String::new());
        }
        r.extend([
            truncate_to_cols(&label, self.email_col_budget),
            String::new(),
            String::new(),
        ]);
        r
    }

    fn render_slice(
        &self,
        view: &TuiFrameView<'_>,
        last_used_cells: &[String],
        active_slot_id: Option<&str>,
        cur: usize,
        window: (usize, usize, bool, bool),
    ) -> Vec<String> {
        let (start, end, show_top_dots, show_bottom_dots) = window;
        let mut widths = vec![self.idx_col_w, self.sel_col_w];
        let mut headers = vec!["#".to_string(), "Sel".to_string()];
        if self.show_id_col {
            widths.push(self.id_col_w);
            headers.push("ID".to_string());
        }
        widths.extend([
            self.email_col_budget,
            self.last_used_col_w,
            self.state_col_w,
        ]);
        headers.extend(["Email".into(), Self::LAST_USED_HDR.into(), "State".into()]);

        let mut data_rows: Vec<Vec<String>> = Vec::new();
        if show_top_dots && start > 0 {
            data_rows.push(self.make_dots_row(format!("... ({start} more above)")));
        }
        for (idx, acc) in view.accounts.iter().enumerate().take(end).skip(start) {
            let is_active = active_slot_id == Some(acc.id.as_str());
            let pointer =
                format_row_marker(idx == cur, is_active, view.marked_ids.contains(&acc.id));
            let state =
                account_state_label(acc.disabled, acc.is_validation_blocked_at(view.now_unix));
            let mut r = vec![(idx + 1).to_string(), pointer.to_string()];
            if self.show_id_col {
                r.push(truncate_to_cols(&terminal_text(&acc.id), self.id_col_w));
            }
            r.extend([
                truncate_to_cols(&format_account_email_with_label(acc), self.email_col_budget),
                truncate_to_cols(&last_used_cells[idx], self.last_used_col_w),
                truncate_to_cols(state, self.state_col_w),
            ]);
            data_rows.push(r);
        }
        if show_bottom_dots && end < view.accounts.len() {
            data_rows.push(
                self.make_dots_row(format!("... ({} more below)", view.accounts.len() - end)),
            );
        }
        for (c_idx, w) in widths.iter_mut().enumerate() {
            *w = std::iter::once(&headers[c_idx])
                .chain(data_rows.iter().map(|r| &r[c_idx]))
                .map(|s| display_width(s))
                .max()
                .unwrap_or(0);
        }
        let rule = |l: char, m: char, r: char, ch: &str| {
            let segs: Vec<String> = widths.iter().map(|w| ch.repeat(w + 2)).collect();
            format!("{l}{}{r}", segs.join(&m.to_string()))
        };
        let fmt_row = |cells: &[String]| {
            let body: Vec<String> = cells
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let pad = widths[i].saturating_sub(display_width(s));
                    if i == 0 {
                        format!(" {}{s} ", " ".repeat(pad))
                    } else {
                        format!(" {} ", pad_right_display_width(s, widths[i]))
                    }
                })
                .collect();
            format!("│{}│", body.join("│"))
        };
        let mut out = Vec::with_capacity(data_rows.len() + 4);
        out.push(rule('┌', '┬', '┐', "─"));
        out.push(fmt_row(&headers));
        out.push(rule('╞', '╪', '╡', "═"));
        for row in &data_rows {
            out.push(fmt_row(row));
        }
        out.push(rule('└', '┴', '┘', "─"));
        out
    }
}

pub(super) fn compute_viewport_with_indicators(
    total: usize,
    cur: usize,
    prev_offset: usize,
    row_budget: usize,
) -> (usize, usize, bool, bool) {
    if total == 0 || row_budget == 0 {
        return (0, 0, false, false);
    }
    let cur = cur.min(total - 1);
    if total <= row_budget {
        return (0, total, false, false);
    }
    if row_budget == 1 {
        return (cur, cur + 1, false, false);
    }
    if row_budget == 2 {
        return if cur == 0 {
            (0, 1, false, true)
        } else if cur + 1 == total {
            (cur, total, true, false)
        } else {
            (cur, cur + 1, false, true)
        };
    }

    // `row_budget >= 3 && total > row_budget`:
    // Top state (`start == 0`): 0 top dots + `(row_budget - 1)` accounts + 1 bottom dots = `row_budget` rows.
    // Middle state (`0 < start < bot_start`): 1 top dots + `(row_budget - 2)` accounts + 1 bottom dots = `row_budget` rows.
    // Bottom state (`end == total`): 1 top dots + `(row_budget - 1)` accounts + 0 bottom dots = `row_budget` rows.
    let edge_cap = row_budget - 1;
    let bot_start = total - edge_cap;
    let mid_cap = row_budget - 2;

    if cur == 0 || (prev_offset == 0 && cur < edge_cap) {
        (0, edge_cap, false, true)
    } else if cur + 1 == total || (prev_offset >= bot_start && cur >= bot_start) {
        (bot_start, total, true, false)
    } else {
        let max_mid_start = total - 1 - mid_cap;
        let mut start = prev_offset.clamp(1, max_mid_start);
        if cur < start {
            start = cur;
        }
        if cur >= start + mid_cap {
            start = cur + 1 - mid_cap;
        }
        start = start.clamp(1, max_mid_start);
        (start, start + mid_cap, true, true)
    }
}

pub(super) fn keys_help_two_lines_for_width(cols: usize) -> [String; 2] {
    [
        pick_wide_or_compact(
            cols,
            TUI_KEYS_LINE_1,
            "Keys   : ↑/↓ select · g/G top/end · [/] reorder · Space · s sw · i info · q quit",
        ),
        pick_wide_or_compact(
            cols,
            TUI_KEYS_LINE_2,
            "Manage : r ref (*) · e/E en · d/D dis · l lbl · o/O exp · x del",
        ),
    ]
}

pub(super) fn truncate_to_cols(s: &str, max_cols: usize) -> String {
    truncate_display_width(s, max_cols).0
}
