use super::*;

pub(super) fn format_source_header_line(
    source: StatsSource,
    db_count_str: &str,
    latest_str: &str,
    max_cols: Option<usize>,
    style: Style,
) -> String {
    let suffix = format!(" · {db_count_str} db(s) · latest {latest_str}");
    let full_plain = format!("Source : {}{suffix}", source.human_header_label());
    let label = if max_cols.is_some_and(|cols| UnicodeWidthStr::width(full_plain.as_str()) > cols) {
        source.as_str()
    } else {
        source.human_header_label()
    };
    format!(
        "{} {}{}",
        style.bold_blue("Source :"),
        style.bold_cyan(label),
        style.dim(&suffix)
    )
}

pub(super) fn format_local_ts(sec: i64, tz: &jiff::tz::TimeZone, fmt: &str) -> String {
    jiff::Timestamp::from_second(sec)
        .ok()
        .map(|ts| ts.to_zoned(tz.clone()).strftime(fmt).to_string())
        .unwrap_or_else(|| "—".to_string())
}

pub(super) fn pad_left_display_width(s: &str, width: usize) -> String {
    let cur = UnicodeWidthStr::width(s);
    if cur >= width {
        s.to_string()
    } else {
        format!("{}{s}", " ".repeat(width - cur))
    }
}

pub(super) fn max_col_width<T>(rows: &[T], min_w: usize, f: impl Fn(&T) -> &str) -> usize {
    rows.iter()
        .map(|r| UnicodeWidthStr::width(f(r)))
        .max()
        .unwrap_or(0)
        .max(min_w)
}

pub(super) struct StatsHeader<'a> {
    pub(super) source: StatsSource,
    pub(super) databases_scanned: u64,
    pub(super) last_activity: Option<i64>,
    pub(super) range_human: &'a str,
    pub(super) tz: &'a jiff::tz::TimeZone,
}

pub(super) fn start_stats_human_lines(
    header: &StatsHeader<'_>,
    max_cols: Option<usize>,
    heading: String,
    style: Style,
) -> Vec<String> {
    let latest_str = header
        .last_activity
        .map(|sec| format_local_ts(sec, header.tz, "%Y-%m-%d %H:%M"))
        .unwrap_or_else(|| "—".to_string());
    let db_count_str = format_u64_commas(header.databases_scanned);
    vec![
        format_source_header_line(header.source, &db_count_str, &latest_str, max_cols, style),
        format!("{} {}", style.bold_blue("Range  :"), header.range_human),
        String::new(),
        style.bold(&heading),
    ]
}

pub(super) fn finish_stats_human_lines(
    mut lines: Vec<String>,
    max_cols: Option<usize>,
    style: Style,
) -> String {
    if let Some(cols) = max_cols {
        for line in &mut lines {
            if style.enabled() {
                *line = truncate_ansi_display_width(line, cols);
            } else if UnicodeWidthStr::width(line.as_str()) > cols {
                *line = truncate_display_width(line, cols).0;
            }
        }
    }
    lines.join("\n")
}

fn style_hit_cell(padded: &str, hit_tenths: Option<u16>, style: Style) -> String {
    match hit_tenths {
        Some(t) if t >= 700 => style.green(padded),
        Some(t) if t >= 400 => style.yellow(padded),
        None => style.dim(padded),
        _ => padded.to_string(),
    }
}

fn style_status_cell(st: &str, style: Style) -> String {
    match st {
        "ok" => style.green(st),
        "err" => style.bold_red(st),
        _ => style.yellow(st),
    }
}

impl StatsViewDto {
    pub fn render_human(&self) -> String {
        self.render_human_styled(detect_stdout_terminal_cols(), Style::stdout())
    }

    pub fn render_human_for_width(&self, max_cols: Option<usize>) -> String {
        self.render_human_styled(max_cols, Style::PLAIN)
    }

    pub fn render_human_styled(&self, max_cols: Option<usize>, style: Style) -> String {
        let mut lines = start_stats_human_lines(
            &StatsHeader {
                source: self.source,
                databases_scanned: self.databases_scanned,
                last_activity: self.last_activity,
                range_human: &self.range_human,
                tz: &self.tz,
            },
            max_cols,
            "Summary".to_string(),
            style,
        );
        let left_total_in = format_compact_tokens(self.summary.total_input_tokens);
        let right_total_out = format_compact_tokens(self.summary.total_output_tokens);
        let left_cached_in = format_compact_tokens(self.summary.cached_input_tokens);
        let right_uncached_in = format_compact_tokens(self.summary.uncached_input_tokens);
        let overall_hit_tenths = compute_capped_hit_tenths(
            self.summary.uncached_input_tokens,
            self.summary.cached_input_tokens,
        );
        let left_cache_hit = format_hit_tenths(overall_hit_tenths);
        let right_requests = format_u64_commas(self.summary.request_count);
        let (left_ttft, right_tps) = self.performance.as_ref().map_or_else(
            || ("—".to_string(), "—".to_string()),
            |p| {
                (
                    format!(
                        "{:.1} / {:.1} / {:.1} s",
                        p.ttft_seconds.p10, p.ttft_seconds.p50, p.ttft_seconds.p90
                    ),
                    format!(
                        "{:.1} / {:.1} / {:.1} t/s",
                        p.output_tps.p10, p.output_tps.p50, p.output_tps.p90
                    ),
                )
            },
        );
        let left_col_w = max_col_width(
            &[&left_total_in, &left_cached_in, &left_cache_hit, &left_ttft],
            20,
            |s| s.as_str(),
        ) + 3;
        let summary_pairs = [
            (
                "Total input",
                left_total_in,
                "Total output",
                right_total_out,
                false,
            ),
            (
                "Input (cached)",
                left_cached_in,
                "Input (uncached)",
                right_uncached_in,
                false,
            ),
            (
                "Cache hit",
                left_cache_hit,
                "Requests",
                right_requests,
                true,
            ),
            (
                "TTFT (P10/P50/P90)",
                left_ttft,
                "TPS (P10/P50/P90)",
                right_tps,
                false,
            ),
        ];
        let dual_plain: Vec<String> = summary_pairs
            .iter()
            .map(|(ll, lv, rl, rv, _)| {
                format!(
                    "  {ll:<18} : {}{rl:<17} : {rv}",
                    pad_right_display_width(lv, left_col_w)
                )
            })
            .collect();
        let single = max_cols.is_some_and(|cols| {
            cols < WIDE_TERM_MIN_COLS
                || dual_plain
                    .iter()
                    .any(|l| UnicodeWidthStr::width(l.as_str()) > cols)
        });
        let colon = style.dim(":");
        if single {
            for (ll, lv, rl, rv, is_hit) in summary_pairs {
                let lv_styled = if is_hit {
                    style_hit_cell(&lv, overall_hit_tenths, style)
                } else {
                    style.bold(&lv)
                };
                lines.push(format!(
                    "  {} {colon} {lv_styled}",
                    style.dim(&format!("{ll:<18}"))
                ));
                lines.push(format!(
                    "  {} {colon} {}",
                    style.dim(&format!("{rl:<18}")),
                    style.bold(&rv)
                ));
            }
        } else {
            for (ll, lv, rl, rv, is_hit) in summary_pairs {
                let lv_pad = pad_right_display_width(&lv, left_col_w);
                let lv_styled = if is_hit {
                    style_hit_cell(&lv_pad, overall_hit_tenths, style)
                } else {
                    style.bold(&lv_pad)
                };
                lines.push(format!(
                    "  {} {colon} {lv_styled}{} {colon} {}",
                    style.dim(&format!("{ll:<18}")),
                    style.dim(&format!("{rl:<17}")),
                    style.bold(&rv)
                ));
            }
        }

        lines.push(String::new());
        lines.push(style.bold("Models (sorted by total tokens)"));
        if self.models.is_empty() {
            lines.push(style.dim("  (no token usage recorded in selected range)"));
        } else {
            let build_num_rows = |short: bool| -> Vec<[String; 6]> {
                let fmt_tok = if short {
                    format_short_tokens
                } else {
                    format_u64_commas
                };
                self.models
                    .iter()
                    .map(|m| {
                        [
                            format_u64_commas(m.request_count),
                            fmt_tok(m.total_input_tokens),
                            fmt_tok(m.cached_input_tokens),
                            format_hit_tenths(m.hit_tenths),
                            fmt_tok(m.output_tokens),
                            fmt_tok(m.total_tokens),
                        ]
                    })
                    .collect()
            };
            let measure_nums = |rows: &[[String; 6]], mins: [usize; 6]| -> [usize; 6] {
                std::array::from_fn(|i| max_col_width(rows, mins[i], |r| &r[i]))
            };
            let comma_mins = match max_cols {
                Some(c) if c < 106 => [4, 8, 8, "Hit%".len(), 8, 8],
                _ => [6, 11, 11, 6, 11, 11],
            };
            let comma_rows = build_num_rows(false);
            let comma_w = measure_nums(&comma_rows, comma_mins);
            let (num_rows, w, max_model_cap, min_model_floor) = match max_cols {
                None => (
                    comma_rows,
                    comma_w,
                    MAX_HUMAN_MODEL_COL_WIDTH,
                    MIN_HUMAN_MODEL_COL_WIDTH,
                ),
                Some(cols) => {
                    let comma_fixed: usize = 14 + comma_w.iter().sum::<usize>();
                    if cols >= WIDE_TERM_MIN_COLS && cols >= comma_fixed + 20 {
                        let cap = (cols - comma_fixed).min(MAX_HUMAN_MODEL_COL_WIDTH);
                        (comma_rows, comma_w, cap, MIN_HUMAN_MODEL_COL_WIDTH.min(cap))
                    } else {
                        let short_rows = build_num_rows(true);
                        let short_w = measure_nums(&short_rows, [4, 7, 7, "Hit%".len(), 7, 7]);
                        let short_fixed: usize = 14 + short_w.iter().sum::<usize>();
                        let cap = cols
                            .saturating_sub(short_fixed)
                            .clamp(8, MAX_HUMAN_MODEL_COL_WIDTH);
                        (short_rows, short_w, cap, 16usize.min(cap))
                    }
                }
            };
            let names: Vec<(String, usize)> = self
                .models
                .iter()
                .map(|m| truncate_display_width(&terminal_text(&m.model), max_model_cap))
                .collect();
            let model_w = names
                .iter()
                .map(|(_, nw)| *nw)
                .max()
                .unwrap_or(0)
                .max(min_model_floor);
            let header_line = {
                let mut line = format!(
                    "  {}",
                    style.bold_blue(&pad_right_display_width("Model", model_w))
                );
                for (i, cell) in ["Reqs", "Input", "Cached", "Hit%", "Output", "Total"]
                    .into_iter()
                    .enumerate()
                {
                    let _ = write!(
                        line,
                        "  {}",
                        style.bold_blue(&pad_left_display_width(cell, w[i]))
                    );
                }
                line
            };
            lines.push(header_line);
            lines.push(format!(
                "  {}",
                style.dim(&"─".repeat(model_w + 12 + w.iter().sum::<usize>()))
            ));
            for (((name, _), nums), model_row) in
                names.iter().zip(num_rows.iter()).zip(self.models.iter())
            {
                let mut line = format!("  {}", style.cyan(&pad_right_display_width(name, model_w)));
                for (i, cell) in nums.iter().enumerate() {
                    let padded = pad_left_display_width(cell, w[i]);
                    let styled_cell = match i {
                        3 => style_hit_cell(&padded, model_row.hit_tenths, style),
                        5 => style.bold(&padded),
                        _ => padded,
                    };
                    let _ = write!(line, "  {styled_cell}");
                }
                lines.push(line);
            }
        }
        finish_stats_human_lines(lines, max_cols, style)
    }
}

pub(super) fn format_list_duration_cell(secs_opt: Option<f64>) -> String {
    match secs_opt {
        None => "—".to_string(),
        Some(sec) if sec < 1000.0 => format!("{sec:.1}s"),
        Some(sec) if sec < 10_000.0 => format!("{sec:.0}s"),
        Some(sec) => format!("{:.1}h", sec / 3600.0),
    }
}

impl StatsListViewDto {
    pub fn render_human(&self) -> String {
        self.render_human_styled(detect_stdout_terminal_cols(), Style::stdout())
    }

    pub fn render_human_for_width(&self, max_cols: Option<usize>) -> String {
        self.render_human_styled(max_cols, Style::PLAIN)
    }

    pub fn render_human_styled(&self, max_cols: Option<usize>, style: Style) -> String {
        let heading = if self.truncated {
            format!(
                "Requests (newest first, showing {} of {} — capped at {}; narrow with --date/--from or --recent)",
                self.shown_count,
                format_u64_commas(self.total_matching),
                MAX_STATS_RECENT_LIMIT
            )
        } else {
            format!("Requests (newest first, showing {})", self.shown_count)
        };
        let mut lines = start_stats_human_lines(
            &StatsHeader {
                source: self.source,
                databases_scanned: self.databases_scanned,
                last_activity: self.last_activity,
                range_human: &self.range_human,
                tz: &self.tz,
            },
            max_cols,
            heading,
            style,
        );
        if self.items.is_empty() {
            lines.push(style.dim("  (no token usage recorded in selected range)"));
        } else {
            let year_of = |sec: i64| {
                jiff::Timestamp::from_second(sec)
                    .ok()
                    .map(|ts| ts.to_zoned(self.tz.clone()).year())
            };
            let now_year = year_of(self.generated_at);
            let cross_year = self
                .items
                .iter()
                .any(|it| year_of(it.timestamp) != now_year);
            let is_wide = max_cols.is_none_or(|cols| cols >= WIDE_LIST_MIN_COLS);
            let time_fmt = match (is_wide, cross_year) {
                (true, true) => "%Y-%m-%d %H:%M:%S",
                (true, false) => "%m-%d %H:%M:%S",
                (false, _) => "%m-%d %H:%M",
            };
            // Non-model columns: [Time, In, Cache, Hit%, Out, TTFT, Dur, TPS, St]
            let rows: Vec<[String; 9]> = self
                .items
                .iter()
                .map(|it| {
                    [
                        format_local_ts(it.timestamp, &self.tz, time_fmt),
                        format_short_tokens(it.total_input_tokens),
                        format_short_tokens(it.cached_input_tokens),
                        format_hit_tenths(it.hit_tenths),
                        format_short_tokens(it.output_tokens),
                        format_list_duration_cell(it.ttft_seconds),
                        format_list_duration_cell(it.duration_seconds),
                        it.output_tps
                            .map_or_else(|| "—".to_string(), |t| (t.round() as u64).to_string()),
                        it.status.short_label().to_string(),
                    ]
                })
                .collect();
            let mins = if is_wide {
                [4, 6, 6, 4, 5, 5, 5, 3, 2]
            } else {
                [4, 2, 5, 4, 3, 4, 3, 3, 2]
            };
            let w: [usize; 9] = std::array::from_fn(|i| max_col_width(&rows, mins[i], |r| &r[i]));
            let non_model: usize = w.iter().sum();
            let (gap, max_model_cap, min_model_floor) = match max_cols {
                None => ("  ", 40usize, 25usize),
                Some(cols) => {
                    let (max_cap, min_2sp, wide_floor) =
                        if is_wide { (44, 5, 25) } else { (36, 10, 5) };
                    let fixed_2sp = 20 + non_model;
                    if cols >= fixed_2sp + min_2sp {
                        let cap = (cols - fixed_2sp).clamp(5, max_cap);
                        ("  ", cap, wide_floor.min(cap))
                    } else {
                        let cap = cols.saturating_sub(11 + non_model).clamp(5, max_cap);
                        (" ", cap, 5usize.min(cap))
                    }
                }
            };
            let models: Vec<(String, usize)> = self
                .items
                .iter()
                .map(|it| truncate_display_width(&terminal_text(&it.model), max_model_cap))
                .collect();
            let model_w = models
                .iter()
                .map(|(_, mw)| *mw)
                .max()
                .unwrap_or(0)
                .max(min_model_floor);
            let h = [
                "Time", "In", "Cache", "Hit%", "Out", "TTFT", "Dur", "TPS", "St",
            ];
            lines.push(format!(
                "  {}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}",
                style.bold_blue(&pad_right_display_width(h[0], w[0])),
                style.bold_blue(&pad_right_display_width("Model", model_w)),
                style.bold_blue(&pad_left_display_width(h[1], w[1])),
                style.bold_blue(&pad_left_display_width(h[2], w[2])),
                style.bold_blue(&pad_left_display_width(h[3], w[3])),
                style.bold_blue(&pad_left_display_width(h[4], w[4])),
                style.bold_blue(&pad_left_display_width(h[5], w[5])),
                style.bold_blue(&pad_left_display_width(h[6], w[6])),
                style.bold_blue(&pad_left_display_width(h[7], w[7])),
                style.bold_blue(h[8]),
            ));
            lines.push(format!(
                "  {}",
                style.dim(&"─".repeat(non_model + model_w + 9 * gap.len()))
            ));
            for (((m_name, _), r), it) in models.iter().zip(rows.iter()).zip(self.items.iter()) {
                lines.push(format!(
                    "  {}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}",
                    style.dim(&pad_right_display_width(&r[0], w[0])),
                    style.cyan(&pad_right_display_width(m_name, model_w)),
                    pad_left_display_width(&r[1], w[1]),
                    pad_left_display_width(&r[2], w[2]),
                    style_hit_cell(&pad_left_display_width(&r[3], w[3]), it.hit_tenths, style),
                    pad_left_display_width(&r[4], w[4]),
                    pad_left_display_width(&r[5], w[5]),
                    pad_left_display_width(&r[6], w[6]),
                    pad_left_display_width(&r[7], w[7]),
                    style_status_cell(&r[8], style),
                ));
            }
        }
        finish_stats_human_lines(lines, max_cols, style)
    }
}

pub fn format_u64_commas(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (digits.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn format_compact_tokens(value: u64) -> String {
    let exact = format_u64_commas(value);
    if value >= 1_000 {
        format!("{} ({exact})", format_short_tokens(value))
    } else {
        exact
    }
}

pub(super) fn format_short_tokens(value: u64) -> String {
    if value >= 999_950_000 {
        format!("{:.1}B", value as f64 / 1_000_000_000.0)
    } else if value >= 999_950 {
        format!("{:.1}M", value as f64 / 1_000_000.0)
    } else if value >= 1_000 {
        format!("{:.1}K", value as f64 / 1_000.0)
    } else {
        value.to_string()
    }
}
