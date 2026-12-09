pub mod watch;

use crate::cli::args::{
    CliStatsRange, CliStatsSource, StatsArgs, DEFAULT_STATS_LIST_RECENT, MAX_STATS_RECENT_LIMIT,
};
use crate::cli::dto::{detect_stdout_terminal_cols, terminal_text};
use crate::domain::clock::parse_strict_ymd_date;
use crate::error::{CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::store::fs_atomic::map_io_error;
use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const GEMINI_DIR: &str = ".gemini";
const CLI_DIR_NAME: &str = "antigravity-cli";
const APP_DIR_NAME: &str = "antigravity";
const CONVERSATIONS_DIR: &str = "conversations";
const TOKEN_ARCHIVE_FILE: &str = "token_usage_archive.db";
const MAX_GENERATION_BLOB_BYTES: i64 = 64 * 1024 * 1024;
const GENERATION_STEP_TYPE: i64 = 15;
const MAX_MODEL_NAME_BYTES: usize = 128;
const MIN_HUMAN_MODEL_COL_WIDTH: usize = 32;
const MAX_HUMAN_MODEL_COL_WIDTH: usize = 48;
const WIDE_TERM_MIN_COLS: usize = 90;
const WIDE_LIST_MIN_COLS: usize = 95;
const MIN_PERF_STREAMING_SECONDS: f64 = 1.0;
const SNAPSHOT_RETRY_LIMIT: usize = 4;
const SNAPSHOT_RETRY_BACKOFF_MS: [u64; 3] = [5, 15, 35];
/// Explicit row-count budget when loading `archived_generations` into memory.
const MAX_ARCHIVE_ROWS: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatsSource {
    Cli,
    App,
    All,
}

impl From<CliStatsSource> for StatsSource {
    fn from(value: CliStatsSource) -> Self {
        match value {
            CliStatsSource::Cli => Self::Cli,
            CliStatsSource::App => Self::App,
            CliStatsSource::All => Self::All,
        }
    }
}

impl StatsSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::App => "app",
            Self::All => "all",
        }
    }

    pub fn human_header_label(self) -> &'static str {
        match self {
            Self::Cli => "cli (~/.gemini/antigravity-cli)",
            Self::App => "app (~/.gemini/antigravity)",
            Self::All => "all (~/.gemini/antigravity-cli + ~/.gemini/antigravity)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsPresetRange {
    Today,
    Yesterday,
    All,
    Days(u32),
}

impl Serialize for StatsPresetRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.label())
    }
}

impl From<CliStatsRange> for StatsPresetRange {
    fn from(value: CliStatsRange) -> Self {
        match value {
            CliStatsRange::Today => Self::Today,
            CliStatsRange::Yesterday => Self::Yesterday,
            CliStatsRange::All => Self::All,
            CliStatsRange::Days(n) => Self::Days(n),
        }
    }
}

impl StatsPresetRange {
    pub fn label(self) -> Cow<'static, str> {
        match self {
            Self::Today => Cow::Borrowed("today"),
            Self::Yesterday => Cow::Borrowed("yesterday"),
            Self::All => Cow::Borrowed("all"),
            Self::Days(n) => Cow::Owned(format!("{n}d")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatsRangeSpec {
    AllTime,
    Recent {
        limit: usize,
    },
    Preset {
        preset: StatsPresetRange,
        from: jiff::civil::Date,
        to: jiff::civil::Date,
    },
    SingleDate {
        date: jiff::civil::Date,
    },
    CustomInterval {
        from: jiff::civil::Date,
        to: jiff::civil::Date,
    },
}

impl StatsRangeSpec {
    pub fn start_date(&self) -> Option<jiff::civil::Date> {
        match self {
            Self::AllTime | Self::Recent { .. } => None,
            Self::Preset { from, .. } | Self::CustomInterval { from, .. } => Some(*from),
            Self::SingleDate { date } => Some(*date),
        }
    }

    pub fn end_date(&self) -> Option<jiff::civil::Date> {
        match self {
            Self::AllTime | Self::Recent { .. } => None,
            Self::Preset { to, .. } | Self::CustomInterval { to, .. } => Some(*to),
            Self::SingleDate { date } => Some(*date),
        }
    }

    pub fn contains_date(&self, date: jiff::civil::Date) -> bool {
        match self {
            Self::AllTime | Self::Recent { .. } => true,
            Self::Preset { from, to, .. } | Self::CustomInterval { from, to } => {
                date >= *from && date <= *to
            }
            Self::SingleDate { date: target } => date == *target,
        }
    }

    pub fn human_label(&self) -> String {
        self.human_label_with_observed(None)
    }

    pub fn human_label_with_observed(
        &self,
        observed_bounds: Option<(jiff::civil::Date, jiff::civil::Date)>,
    ) -> String {
        match self {
            Self::AllTime => match observed_bounds {
                None => "all".to_string(),
                Some((from, to)) if from == to => format!("all ({from})"),
                Some((from, to)) => format!("all ({from} .. {to})"),
            },
            Self::Recent { limit } => match observed_bounds {
                None => format!("recent {limit}"),
                Some((from, to)) if from == to => format!("recent {limit} ({from})"),
                Some((from, to)) => format!("recent {limit} ({from} .. {to})"),
            },
            Self::Preset { preset, from, to } => {
                if from == to {
                    format!("{} ({from})", preset.label())
                } else {
                    format!("{} ({from} .. {to})", preset.label())
                }
            }
            Self::SingleDate { date } => date.to_string(),
            Self::CustomInterval { from, to } => format!("{from} .. {to}"),
        }
    }

    pub fn human_label_with_observed_activity(
        &self,
        observed_bounds: Option<(jiff::civil::Date, jiff::civil::Date)>,
        observed_timestamps: Option<(i64, i64)>,
        tz: &jiff::tz::TimeZone,
    ) -> String {
        if let Self::Recent { limit } = self {
            if let Some((first_sec, last_sec)) = observed_timestamps {
                if let (Ok(t1), Ok(t2)) = (
                    jiff::Timestamp::from_second(first_sec),
                    jiff::Timestamp::from_second(last_sec),
                ) {
                    let s1 = t1
                        .to_zoned(tz.clone())
                        .strftime("%Y-%m-%d %H:%M")
                        .to_string();
                    let s2 = t2
                        .to_zoned(tz.clone())
                        .strftime("%Y-%m-%d %H:%M")
                        .to_string();
                    return if s1 == s2 {
                        format!("recent {limit} ({s1})")
                    } else {
                        format!("recent {limit} ({s1} .. {s2})")
                    };
                }
            }
            return format!("recent {limit}");
        }
        self.human_label_with_observed(observed_bounds)
    }

    pub fn to_dto(&self) -> StatsRangeDto {
        self.to_dto_with_observed(None)
    }

    pub fn to_dto_with_observed(
        &self,
        observed_bounds: Option<(jiff::civil::Date, jiff::civil::Date)>,
    ) -> StatsRangeDto {
        match self {
            Self::AllTime => StatsRangeDto {
                kind: "preset",
                preset: Some(StatsPresetRange::All),
                recent: None,
                from: observed_bounds.map(|(f, _)| f.to_string()),
                to: observed_bounds.map(|(_, t)| t.to_string()),
            },
            Self::Recent { limit } => StatsRangeDto {
                kind: "recent",
                preset: None,
                recent: Some(*limit),
                from: observed_bounds.map(|(f, _)| f.to_string()),
                to: observed_bounds.map(|(_, t)| t.to_string()),
            },
            Self::Preset { preset, from, to } => StatsRangeDto {
                kind: "preset",
                preset: Some(*preset),
                recent: None,
                from: Some(from.to_string()),
                to: Some(to.to_string()),
            },
            Self::SingleDate { date } => StatsRangeDto {
                kind: "date",
                preset: None,
                recent: None,
                from: Some(date.to_string()),
                to: Some(date.to_string()),
            },
            Self::CustomInterval { from, to } => StatsRangeDto {
                kind: "custom",
                preset: None,
                recent: None,
                from: Some(from.to_string()),
                to: Some(date_str(*to)),
            },
        }
    }
}

fn date_str(d: jiff::civil::Date) -> String {
    d.to_string()
}

pub fn resolve_stats_range_spec(
    args: &StatsArgs,
    today: jiff::civil::Date,
) -> CliResult<StatsRangeSpec> {
    if let Some(n) = args.recent {
        if !(1..=MAX_STATS_RECENT_LIMIT).contains(&n) {
            return Err(CliError::usage(format!(
                "Invalid value for `--recent`: expected integer 1..={MAX_STATS_RECENT_LIMIT}."
            )));
        }
        return Ok(StatsRangeSpec::Recent { limit: n as usize });
    }

    if let Some(ref raw_date) = args.date {
        let date = parse_strict_ymd_date(raw_date).ok_or_else(|| {
            CliError::usage(
                "Invalid value for `--date`: expected strict `YYYY-MM-DD` calendar date.",
            )
        })?;
        return Ok(StatsRangeSpec::SingleDate { date });
    }

    if let Some(ref raw_from) = args.from {
        let from = parse_strict_ymd_date(raw_from).ok_or_else(|| {
            CliError::usage(
                "Invalid value for `--from`: expected strict `YYYY-MM-DD` calendar date.",
            )
        })?;
        let to = match args.to {
            Some(ref raw_to) => parse_strict_ymd_date(raw_to).ok_or_else(|| {
                CliError::usage(
                    "Invalid value for `--to`: expected strict `YYYY-MM-DD` calendar date.",
                )
            })?,
            None => today,
        };
        if from > to {
            return Err(CliError::usage(format!(
                "Invalid date range: `--from` ({from}) must not be after `--to` ({to})."
            )));
        }
        return Ok(StatsRangeSpec::CustomInterval { from, to });
    }

    let preset = args
        .range
        .map(StatsPresetRange::from)
        .unwrap_or(StatsPresetRange::Today);
    if preset == StatsPresetRange::All {
        return Ok(StatsRangeSpec::AllTime);
    }
    let sub_days = |d: jiff::civil::Date, days: i64| -> CliResult<jiff::civil::Date> {
        d.checked_sub(jiff::Span::new().days(days))
            .map_err(|_| CliError::usage("Resolved date range underflowed calendar bounds."))
    };
    let (from, to) = match preset {
        StatsPresetRange::Today => (today, today),
        StatsPresetRange::Yesterday => {
            let y = sub_days(today, 1)?;
            (y, y)
        }
        StatsPresetRange::All => unreachable!(),
        StatsPresetRange::Days(n) => {
            if !(1..=crate::cli::args::MAX_STATS_RANGE_DAYS).contains(&n) {
                return Err(CliError::usage(format!(
                    "Invalid value for `--range`: expected `today`, `yesterday`, `all`, or `<N>d` (1 <= N <= {}).",
                    crate::cli::args::MAX_STATS_RANGE_DAYS
                )));
            }
            let span_back = i64::from(n - 1);
            (sub_days(today, span_back)?, today)
        }
    };
    Ok(StatsRangeSpec::Preset { preset, from, to })
}

pub fn resolve_stats_list_range_spec(
    args: &StatsArgs,
    today: jiff::civil::Date,
) -> CliResult<StatsRangeSpec> {
    if args.recent.is_none()
        && args.range.is_none()
        && args.date.is_none()
        && args.from.is_none()
        && args.to.is_none()
    {
        return Ok(StatsRangeSpec::Recent {
            limit: DEFAULT_STATS_LIST_RECENT,
        });
    }
    resolve_stats_range_spec(args, today)
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsRangeDto {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<StatsPresetRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent: Option<usize>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StatsSummaryDto {
    pub total_input_tokens: u64,
    pub uncached_input_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_ratio: Option<f64>,
    pub request_count: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct StatsQuantilesDto {
    pub p10: f64,
    pub p50: f64,
    pub p90: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsPerformanceDto {
    pub sample_count: u64,
    pub model_count: u64,
    pub source_count: u64,
    pub ttft_seconds: StatsQuantilesDto,
    pub output_tps: StatsQuantilesDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsModelDto {
    pub model: String,
    pub request_count: u64,
    pub total_input_tokens: u64,
    pub uncached_input_tokens: u64,
    pub cached_input_tokens: u64,
    pub cache_hit_ratio: Option<f64>,
    pub cache_hit_percent: Option<f64>,
    pub output_tokens: u64,
    pub total_tokens: u64,
    #[serde(skip)]
    hit_tenths: Option<u16>,
}

fn format_source_header_line(
    source: StatsSource,
    db_count_str: &str,
    latest_str: &str,
    max_cols: Option<usize>,
) -> String {
    let suffix = format!(" · {db_count_str} db(s) · latest {latest_str}");
    let full_line = format!("Source : {}{suffix}", source.human_header_label());
    if max_cols.is_some_and(|cols| UnicodeWidthStr::width(full_line.as_str()) > cols) {
        format!("Source : {}{suffix}", source.as_str())
    } else {
        full_line
    }
}

/// Structurally allow-listed DTO for `agy-switch-cli stats [--json]`.
/// Excludes local filesystem paths, account emails, and conversation message payloads.
/// `models[].model` is additionally validated and normalized (falling back to `"Unknown"` if a
/// database record contains untrusted text).
#[derive(Debug, Clone, Serialize)]
pub struct StatsViewDto {
    pub source: StatsSource,
    pub range: StatsRangeDto,
    pub databases_scanned: u64,
    pub generations_scanned: u64,
    pub skipped_large_records: u64,
    pub unreadable_databases: u64,
    pub last_activity: Option<i64>,
    pub range_last_activity: Option<i64>,
    pub generated_at: i64,
    pub summary: StatsSummaryDto,
    pub performance: Option<StatsPerformanceDto>,
    pub models: Vec<StatsModelDto>,
    #[serde(skip)]
    range_human: String,
    #[serde(skip)]
    tz: jiff::tz::TimeZone,
}

impl StatsViewDto {
    pub fn render_human(&self) -> String {
        self.render_human_for_width(detect_stdout_terminal_cols())
    }

    pub fn render_human_for_width(&self, max_cols: Option<usize>) -> String {
        let latest_str = self
            .last_activity
            .and_then(|sec| jiff::Timestamp::from_second(sec).ok())
            .map(|ts| {
                ts.to_zoned(self.tz.clone())
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "—".to_string());

        let db_count_str = format_u64_commas(self.databases_scanned);
        let source_line =
            format_source_header_line(self.source, &db_count_str, &latest_str, max_cols);

        let mut lines = Vec::new();
        lines.push(source_line);
        lines.push(format!("Range  : {}", self.range_human));
        lines.push(String::new());
        lines.push("Summary".to_string());

        let left_total_in = format_compact_tokens(self.summary.total_input_tokens);
        let right_total_out = format_compact_tokens(self.summary.total_output_tokens);
        let left_cached_in = format_compact_tokens(self.summary.cached_input_tokens);
        let right_uncached_in = format_compact_tokens(self.summary.uncached_input_tokens);
        let left_cache_hit = format_hit_tenths(compute_capped_hit_tenths(
            self.summary.uncached_input_tokens,
            self.summary.cached_input_tokens,
        ));
        let right_requests = format_u64_commas(self.summary.request_count);
        let (left_ttft, right_tps) = match self.performance.as_ref() {
            Some(perf) => (
                format!(
                    "{:.1} / {:.1} / {:.1} s",
                    perf.ttft_seconds.p10, perf.ttft_seconds.p50, perf.ttft_seconds.p90
                ),
                format!(
                    "{:.1} / {:.1} / {:.1} t/s",
                    perf.output_tps.p10, perf.output_tps.p50, perf.output_tps.p90
                ),
            ),
            None => ("—".to_string(), "—".to_string()),
        };

        let max_left_val = [&left_total_in, &left_cached_in, &left_cache_hit, &left_ttft]
            .iter()
            .map(|s| UnicodeWidthStr::width(s.as_str()))
            .max()
            .unwrap_or(0)
            .max(20);
        let left_col_w = max_left_val + 3;

        let summary_pairs = [
            (
                "Total input",
                left_total_in,
                "Total output",
                right_total_out,
            ),
            (
                "Input (cached)",
                left_cached_in,
                "Input (uncached)",
                right_uncached_in,
            ),
            ("Cache hit", left_cache_hit, "Requests", right_requests),
            (
                "TTFT (P10/P50/P90)",
                left_ttft,
                "TPS (P10/P50/P90)",
                right_tps,
            ),
        ];

        let dual_summary_lines: Vec<String> = summary_pairs
            .iter()
            .map(|(ll, lv, rl, rv)| {
                let pad =
                    " ".repeat(left_col_w.saturating_sub(UnicodeWidthStr::width(lv.as_str())));
                format!("  {ll:<18} : {lv}{pad}{rl:<17} : {rv}")
            })
            .collect();

        let use_single_col_summary = match max_cols {
            None => false,
            Some(cols) => {
                cols < WIDE_TERM_MIN_COLS
                    || dual_summary_lines
                        .iter()
                        .any(|line| UnicodeWidthStr::width(line.as_str()) > cols)
            }
        };

        if use_single_col_summary {
            for (ll, lv, rl, rv) in summary_pairs {
                lines.push(format!("  {ll:<18} : {lv}"));
                lines.push(format!("  {rl:<18} : {rv}"));
            }
        } else {
            lines.extend(dual_summary_lines);
        }

        lines.push(String::new());
        lines.push("Models (sorted by total tokens)".to_string());

        if self.models.is_empty() {
            lines.push("  (no token usage recorded in selected range)".to_string());
        } else {
            struct RawModelRow {
                clean_name: String,
                reqs_comma: String,
                in_comma: String,
                cached_comma: String,
                hit_s: String,
                out_comma: String,
                tot_comma: String,
                in_short: String,
                cached_short: String,
                out_short: String,
                tot_short: String,
            }

            let raw_rows: Vec<RawModelRow> = self
                .models
                .iter()
                .map(|m| RawModelRow {
                    clean_name: terminal_text(&m.model),
                    reqs_comma: format_u64_commas(m.request_count),
                    in_comma: format_u64_commas(m.total_input_tokens),
                    cached_comma: format_u64_commas(m.cached_input_tokens),
                    hit_s: format_hit_tenths(m.hit_tenths),
                    out_comma: format_u64_commas(m.output_tokens),
                    tot_comma: format_u64_commas(m.total_tokens),
                    in_short: format_short_tokens(m.total_input_tokens),
                    cached_short: format_short_tokens(m.cached_input_tokens),
                    out_short: format_short_tokens(m.output_tokens),
                    tot_short: format_short_tokens(m.total_tokens),
                })
                .collect();

            let (use_short_nums, max_model_cap, min_model_floor, min_reqs_w, min_tok_w, min_hit_w) =
                match max_cols {
                    None => (
                        false,
                        MAX_HUMAN_MODEL_COL_WIDTH,
                        MIN_HUMAN_MODEL_COL_WIDTH,
                        6usize,
                        11usize,
                        6usize,
                    ),
                    Some(cols) => {
                        let reqs_min = if cols >= 106 { 6 } else { 4 };
                        let tok_min = if cols >= 106 { 11 } else { 8 };
                        let hit_min = if cols >= 106 { 6 } else { "Hit%".len() };
                        let reqs_c = raw_rows
                            .iter()
                            .map(|r| r.reqs_comma.len())
                            .max()
                            .unwrap_or(0)
                            .max(reqs_min);
                        let in_c = raw_rows
                            .iter()
                            .map(|r| r.in_comma.len())
                            .max()
                            .unwrap_or(0)
                            .max(tok_min);
                        let cached_c = raw_rows
                            .iter()
                            .map(|r| r.cached_comma.len())
                            .max()
                            .unwrap_or(0)
                            .max(tok_min);
                        let hit_c = raw_rows
                            .iter()
                            .map(|r| UnicodeWidthStr::width(r.hit_s.as_str()))
                            .max()
                            .unwrap_or(0)
                            .max(hit_min);
                        let out_c = raw_rows
                            .iter()
                            .map(|r| r.out_comma.len())
                            .max()
                            .unwrap_or(0)
                            .max(tok_min);
                        let tot_c = raw_rows
                            .iter()
                            .map(|r| r.tot_comma.len())
                            .max()
                            .unwrap_or(0)
                            .max(tok_min);
                        let comma_fixed = 14 + reqs_c + in_c + cached_c + hit_c + out_c + tot_c;

                        if cols >= WIDE_TERM_MIN_COLS && cols >= comma_fixed + 20 {
                            let cap = (cols - comma_fixed).min(MAX_HUMAN_MODEL_COL_WIDTH);
                            let floor = MIN_HUMAN_MODEL_COL_WIDTH.min(cap);
                            (false, cap, floor, reqs_min, tok_min, hit_min)
                        } else {
                            let reqs_s = raw_rows
                                .iter()
                                .map(|r| r.reqs_comma.len())
                                .max()
                                .unwrap_or(0)
                                .max(4);
                            let in_s = raw_rows
                                .iter()
                                .map(|r| r.in_short.len())
                                .max()
                                .unwrap_or(0)
                                .max(7);
                            let cached_s = raw_rows
                                .iter()
                                .map(|r| r.cached_short.len())
                                .max()
                                .unwrap_or(0)
                                .max(7);
                            let hit_s = raw_rows
                                .iter()
                                .map(|r| UnicodeWidthStr::width(r.hit_s.as_str()))
                                .max()
                                .unwrap_or(0)
                                .max("Hit%".len());
                            let out_s = raw_rows
                                .iter()
                                .map(|r| r.out_short.len())
                                .max()
                                .unwrap_or(0)
                                .max(7);
                            let tot_s = raw_rows
                                .iter()
                                .map(|r| r.tot_short.len())
                                .max()
                                .unwrap_or(0)
                                .max(7);
                            let short_fixed = 14 + reqs_s + in_s + cached_s + hit_s + out_s + tot_s;
                            let cap = cols
                                .saturating_sub(short_fixed)
                                .clamp(8, MAX_HUMAN_MODEL_COL_WIDTH);
                            let floor = 16usize.min(cap);
                            (true, cap, floor, 4usize, 7usize, "Hit%".len())
                        }
                    }
                };

            struct RenderedModelRow {
                name: String,
                name_width: usize,
                reqs: String,
                input: String,
                cached: String,
                hit: String,
                output: String,
                total: String,
            }

            let rows: Vec<RenderedModelRow> = raw_rows
                .into_iter()
                .map(|r| {
                    let (bounded_name, name_width) =
                        truncate_display_width(&r.clean_name, max_model_cap);
                    if use_short_nums {
                        RenderedModelRow {
                            name: bounded_name,
                            name_width,
                            reqs: r.reqs_comma,
                            input: r.in_short,
                            cached: r.cached_short,
                            hit: r.hit_s,
                            output: r.out_short,
                            total: r.tot_short,
                        }
                    } else {
                        RenderedModelRow {
                            name: bounded_name,
                            name_width,
                            reqs: r.reqs_comma,
                            input: r.in_comma,
                            cached: r.cached_comma,
                            hit: r.hit_s,
                            output: r.out_comma,
                            total: r.tot_comma,
                        }
                    }
                })
                .collect();

            let model_w = rows
                .iter()
                .map(|r| r.name_width)
                .max()
                .unwrap_or(0)
                .max(min_model_floor);
            let reqs_w = rows
                .iter()
                .map(|r| r.reqs.len())
                .max()
                .unwrap_or(0)
                .max(min_reqs_w);
            let in_w = rows
                .iter()
                .map(|r| r.input.len())
                .max()
                .unwrap_or(0)
                .max(min_tok_w);
            let cached_w = rows
                .iter()
                .map(|r| r.cached.len())
                .max()
                .unwrap_or(0)
                .max(min_tok_w);
            let hit_w = rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.hit.as_str()))
                .max()
                .unwrap_or(0)
                .max(min_hit_w);
            let out_w = rows
                .iter()
                .map(|r| r.output.len())
                .max()
                .unwrap_or(0)
                .max(min_tok_w);
            let tot_w = rows
                .iter()
                .map(|r| r.total.len())
                .max()
                .unwrap_or(0)
                .max(min_tok_w);

            let pad_left_w = |s: &str, w: usize| -> String {
                let sw = UnicodeWidthStr::width(s);
                if sw >= w {
                    s.to_string()
                } else {
                    format!("{}{s}", " ".repeat(w - sw))
                }
            };

            let header_model_pad = " ".repeat(model_w.saturating_sub("Model".len()));
            lines.push(format!(
                "  Model{header_model_pad}  {:>reqs_w$}  {:>in_w$}  {:>cached_w$}  {}  {:>out_w$}  {:>tot_w$}",
                "Reqs",
                "Input",
                "Cached",
                pad_left_w("Hit%", hit_w),
                "Output",
                "Total",
                reqs_w = reqs_w,
                in_w = in_w,
                cached_w = cached_w,
                out_w = out_w,
                tot_w = tot_w,
            ));
            let rule_len =
                model_w + 2 + reqs_w + 2 + in_w + 2 + cached_w + 2 + hit_w + 2 + out_w + 2 + tot_w;
            lines.push(format!("  {}", "─".repeat(rule_len)));

            for r in &rows {
                let model_pad = " ".repeat(model_w.saturating_sub(r.name_width));
                lines.push(format!(
                    "  {}{model_pad}  {:>reqs_w$}  {:>in_w$}  {:>cached_w$}  {}  {:>out_w$}  {:>tot_w$}",
                    r.name,
                    r.reqs,
                    r.input,
                    r.cached,
                    pad_left_w(&r.hit, hit_w),
                    r.output,
                    r.total,
                    reqs_w = reqs_w,
                    in_w = in_w,
                    cached_w = cached_w,
                    out_w = out_w,
                    tot_w = tot_w,
                ));
            }
        }

        if let Some(cols) = max_cols {
            for line in &mut lines {
                if UnicodeWidthStr::width(line.as_str()) > cols {
                    let (clipped, _) = truncate_display_width(line, cols);
                    *line = clipped;
                }
            }
        }

        lines.join("\n")
    }
}

#[derive(Debug)]
pub(super) enum TrustedDir {
    Ready(PathBuf),
    Absent,
    Unsafe,
    IoError,
}

fn is_strict_normalized_abs_path(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn is_notdir_or_loop(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
}

fn verify_stats_root_dir_no_path_echo(dir: &Path, category: &str) -> CliResult<()> {
    let invalid_dir = || {
        CliError::data(format!(
            "{category} path must resolve to an accessible real directory."
        ))
    };
    let inspect_err = |e: io::Error| {
        CliError::io(
            map_io_error(e, "").error_code,
            format!("Cannot inspect {category} directory hierarchy for local statistics."),
        )
    };
    if !is_strict_normalized_abs_path(dir) {
        return Err(CliError::data(format!(
            "{category} path must be a normalized absolute directory."
        )));
    }
    match fs::canonicalize(dir) {
        Ok(canon) => match fs::metadata(&canon) {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(invalid_dir()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) if is_notdir_or_loop(&e) => Err(invalid_dir()),
            Err(e) => Err(inspect_err(e)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::symlink_metadata(dir) {
            Ok(_) => Err(invalid_dir()),
            Err(me) if me.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(me) => Err(inspect_err(me)),
        },
        Err(e) if is_notdir_or_loop(&e) => Err(invalid_dir()),
        Err(e) => Err(inspect_err(e)),
    }
}

pub(super) fn resolve_trusted_stats_gemini_dir(home_dir: &Path) -> TrustedDir {
    if !is_strict_normalized_abs_path(home_dir) {
        return TrustedDir::Unsafe;
    }
    let canon = match fs::canonicalize(home_dir.join(GEMINI_DIR)) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return TrustedDir::Absent,
        Err(e) if is_notdir_or_loop(&e) => return TrustedDir::Unsafe,
        Err(_) => return TrustedDir::IoError,
    };
    match fs::metadata(&canon) {
        Ok(m) if m.is_dir() => TrustedDir::Ready(canon),
        Ok(_) => TrustedDir::Unsafe,
        Err(e) if e.kind() == io::ErrorKind::NotFound => TrustedDir::Absent,
        Err(e) if is_notdir_or_loop(&e) => TrustedDir::Unsafe,
        Err(_) => TrustedDir::IoError,
    }
}

pub(super) fn resolve_child_dir_no_symlink(parent: &Path, child_name: &str) -> TrustedDir {
    let path = parent.join(child_name);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_dir() => TrustedDir::Ready(path),
        Ok(_) => TrustedDir::Unsafe,
        Err(e) if e.kind() == io::ErrorKind::NotFound => TrustedDir::Absent,
        Err(e) if is_notdir_or_loop(&e) => TrustedDir::Unsafe,
        Err(_) => TrustedDir::IoError,
    }
}

pub(crate) fn collect_token_stats_with_now(
    paths: &HeadlessPaths,
    args: &StatsArgs,
    now: &jiff::Zoned,
) -> CliResult<StatsViewDto> {
    verify_stats_root_dir_no_path_echo(&paths.home_dir, "Home")?;
    let range_spec = resolve_stats_range_spec(args, now.date())?;
    let source = StatsSource::from(args.effective_source());
    Ok(collect_token_stats_at(
        &paths.home_dir,
        source,
        &range_spec,
        now,
    ))
}

pub fn collect_token_stats(paths: &HeadlessPaths, args: &StatsArgs) -> CliResult<StatsViewDto> {
    let now = jiff::Zoned::now();
    collect_token_stats_with_now(paths, args, &now)
}

pub(crate) fn collect_token_stats_list_with_now(
    paths: &HeadlessPaths,
    args: &StatsArgs,
    now: &jiff::Zoned,
) -> CliResult<StatsListViewDto> {
    verify_stats_root_dir_no_path_echo(&paths.home_dir, "Home")?;
    let range_spec = resolve_stats_list_range_spec(args, now.date())?;
    let source = StatsSource::from(args.effective_source());
    Ok(collect_token_stats_list_at(
        &paths.home_dir,
        source,
        &range_spec,
        now,
    ))
}

pub fn collect_token_stats_list(
    paths: &HeadlessPaths,
    args: &StatsArgs,
) -> CliResult<StatsListViewDto> {
    let now = jiff::Zoned::now();
    collect_token_stats_list_with_now(paths, args, &now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatsCallStatus {
    Ok,
    Cleared,
    Error,
    Canceled,
    Interrupted,
    Running,
    Archived,
    Unknown,
}

impl StatsCallStatus {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Cleared => "clr",
            Self::Error => "err",
            Self::Canceled => "canc",
            Self::Interrupted => "intr",
            Self::Running => "run",
            Self::Archived => "arch",
            Self::Unknown => "unk",
        }
    }
}

pub fn compute_capped_hit_tenths(uncached_in: u64, cached_in: u64) -> Option<u16> {
    let total_in = uncached_in.saturating_add(cached_in);
    if total_in == 0 {
        None
    } else if cached_in == 0 {
        Some(0)
    } else if uncached_in == 0 {
        Some(1000)
    } else {
        let tenths = ((cached_in as f64 / total_in as f64) * 1000.0).round() as u64;
        Some(tenths.min(999) as u16)
    }
}

pub fn format_hit_tenths(tenths: Option<u16>) -> String {
    match tenths {
        Some(t) => format!("{}.{}%", t / 10, t % 10),
        None => "—".to_string(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsCallRecordDto {
    pub timestamp: i64,
    pub local_time: String,
    pub model: String,
    pub uncached_input_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_input_tokens: u64,
    pub cache_hit_ratio: Option<f64>,
    pub cache_hit_percent: Option<f64>,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub ttft_seconds: Option<f64>,
    pub duration_seconds: Option<f64>,
    pub output_tps: Option<f64>,
    pub status: StatsCallStatus,
    #[serde(skip)]
    hit_tenths: Option<u16>,
}

/// Structurally allow-listed DTO for `agy-switch-cli stats list [--json]`.
/// Excludes local filesystem paths (`source_key`), account emails, and message payloads.
/// `items[].model` is normalized via `classify_model_name` (`"Unknown"` fallback).
#[derive(Debug, Clone, Serialize)]
pub struct StatsListViewDto {
    pub source: StatsSource,
    pub range: StatsRangeDto,
    pub databases_scanned: u64,
    pub generations_scanned: u64,
    pub skipped_large_records: u64,
    pub unreadable_databases: u64,
    pub last_activity: Option<i64>,
    pub range_last_activity: Option<i64>,
    pub generated_at: i64,
    pub total_matching: u64,
    pub shown_count: usize,
    pub truncated: bool,
    pub items: Vec<StatsCallRecordDto>,
    #[serde(skip)]
    range_human: String,
    #[serde(skip)]
    tz: jiff::tz::TimeZone,
}

fn format_list_duration_cell(secs_opt: Option<f64>) -> String {
    match secs_opt {
        None => "—".to_string(),
        Some(sec) if sec < 1000.0 => format!("{sec:.1}s"),
        Some(sec) if sec < 10_000.0 => format!("{sec:.0}s"),
        Some(sec) => format!("{:.1}h", sec / 3600.0),
    }
}

impl StatsListViewDto {
    pub fn render_human(&self) -> String {
        self.render_human_for_width(detect_stdout_terminal_cols())
    }

    pub fn render_human_for_width(&self, max_cols: Option<usize>) -> String {
        let latest_str = self
            .last_activity
            .and_then(|sec| jiff::Timestamp::from_second(sec).ok())
            .map(|ts| {
                ts.to_zoned(self.tz.clone())
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "—".to_string());

        let db_count_str = format_u64_commas(self.databases_scanned);
        let source_line =
            format_source_header_line(self.source, &db_count_str, &latest_str, max_cols);

        let mut lines = Vec::new();
        lines.push(source_line);
        lines.push(format!("Range  : {}", self.range_human));
        lines.push(String::new());
        if self.truncated {
            lines.push(format!(
                "Requests (newest first, showing {} of {} — capped at {}; narrow with --date/--from or --recent)",
                self.shown_count,
                format_u64_commas(self.total_matching),
                MAX_STATS_RECENT_LIMIT
            ));
        } else {
            lines.push(format!(
                "Requests (newest first, showing {})",
                self.shown_count
            ));
        }

        if self.items.is_empty() {
            lines.push("  (no token usage recorded in selected range)".to_string());
        } else {
            let now_year = jiff::Timestamp::from_second(self.generated_at)
                .ok()
                .map(|ts| ts.to_zoned(self.tz.clone()).year());
            let cross_year = self.items.iter().any(|it| {
                jiff::Timestamp::from_second(it.timestamp)
                    .ok()
                    .map(|ts| ts.to_zoned(self.tz.clone()).year())
                    != now_year
            });
            let is_wide = max_cols.is_none_or(|cols| cols >= WIDE_LIST_MIN_COLS);
            let time_fmt = if is_wide {
                if cross_year {
                    "%Y-%m-%d %H:%M:%S"
                } else {
                    "%m-%d %H:%M:%S"
                }
            } else {
                "%m-%d %H:%M"
            };

            struct RawCallRow {
                time_s: String,
                clean_model: String,
                in_s: String,
                cache_s: String,
                hit_s: String,
                out_s: String,
                ttft_s: String,
                dur_s: String,
                tps_s: String,
                st_s: &'static str,
            }

            let raw_rows: Vec<RawCallRow> = self
                .items
                .iter()
                .map(|it| {
                    let time_s = jiff::Timestamp::from_second(it.timestamp)
                        .ok()
                        .map(|ts| ts.to_zoned(self.tz.clone()).strftime(time_fmt).to_string())
                        .unwrap_or_else(|| "—".to_string());
                    let hit_s = format_hit_tenths(it.hit_tenths);
                    let tps_s = match it.output_tps {
                        Some(tps) => (tps.round() as u64).to_string(),
                        None => "—".to_string(),
                    };
                    RawCallRow {
                        time_s,
                        clean_model: terminal_text(&it.model),
                        in_s: format_short_tokens(it.total_input_tokens),
                        cache_s: format_short_tokens(it.cached_input_tokens),
                        hit_s,
                        out_s: format_short_tokens(it.output_tokens),
                        ttft_s: format_list_duration_cell(it.ttft_seconds),
                        dur_s: format_list_duration_cell(it.duration_seconds),
                        tps_s,
                        st_s: it.status.short_label(),
                    }
                })
                .collect();

            let time_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.time_s.as_str()))
                .max()
                .unwrap_or(0)
                .max("Time".len());
            let in_min = if is_wide { 6 } else { "In".len() };
            let cache_min = if is_wide { 6 } else { "Cache".len() };
            let hit_min = "Hit%".len();
            let out_min = if is_wide { 5 } else { "Out".len() };
            let ttft_min = if is_wide { 5 } else { "TTFT".len() };
            let dur_min = if is_wide { 5 } else { "Dur".len() };
            let tps_min = "TPS".len();
            let st_min = "St".len();

            let in_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.in_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(in_min);
            let cache_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.cache_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(cache_min);
            let hit_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.hit_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(hit_min);
            let out_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.out_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(out_min);
            let ttft_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.ttft_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(ttft_min);
            let dur_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.dur_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(dur_min);
            let tps_w = raw_rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.tps_s.as_str()))
                .max()
                .unwrap_or(0)
                .max(tps_min);
            let st_w = raw_rows
                .iter()
                .map(|r| r.st_s.len())
                .max()
                .unwrap_or(0)
                .max(st_min);

            let non_model_cells =
                time_w + in_w + cache_w + hit_w + out_w + ttft_w + dur_w + tps_w + st_w;
            let (gap, max_model_cap, min_model_floor) = match max_cols {
                None => ("  ", 40usize, 25usize),
                Some(cols) if is_wide => {
                    let fixed = 2 + 18 + non_model_cells;
                    if cols >= fixed + "Model".len() {
                        let cap = (cols - fixed).clamp(5, 44);
                        ("  ", cap, 25usize.min(cap))
                    } else {
                        let fixed_1sp = 2 + 9 + non_model_cells;
                        let cap = cols.saturating_sub(fixed_1sp).clamp(5, 44);
                        (" ", cap, "Model".len().min(cap))
                    }
                }
                Some(cols) => {
                    let fixed_2sp = 2 + 18 + non_model_cells;
                    if cols >= fixed_2sp + 10 {
                        let cap = (cols - fixed_2sp).min(36);
                        ("  ", cap, "Model".len().min(cap))
                    } else {
                        let fixed_1sp = 2 + 9 + non_model_cells;
                        let cap = cols.saturating_sub(fixed_1sp).clamp(5, 36);
                        (" ", cap, "Model".len().min(cap))
                    }
                }
            };

            let truncated_models: Vec<(String, usize)> = raw_rows
                .iter()
                .map(|r| truncate_display_width(&r.clean_model, max_model_cap))
                .collect();
            let model_w = truncated_models
                .iter()
                .map(|(_, w)| *w)
                .max()
                .unwrap_or(0)
                .max(min_model_floor);

            let pad_left_w = |s: &str, w: usize| -> String {
                let sw = UnicodeWidthStr::width(s);
                if sw >= w {
                    s.to_string()
                } else {
                    format!("{}{s}", " ".repeat(w - sw))
                }
            };
            let pad_right_w = |s: &str, w: usize| -> String {
                let sw = UnicodeWidthStr::width(s);
                if sw >= w {
                    s.to_string()
                } else {
                    format!("{s}{}", " ".repeat(w - sw))
                }
            };

            let header_line = format!(
                "  {}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}",
                pad_right_w("Time", time_w),
                pad_right_w("Model", model_w),
                pad_left_w("In", in_w),
                pad_left_w("Cache", cache_w),
                pad_left_w("Hit%", hit_w),
                pad_left_w("Out", out_w),
                pad_left_w("TTFT", ttft_w),
                pad_left_w("Dur", dur_w),
                pad_left_w("TPS", tps_w),
                "St",
            );
            let rule_len = non_model_cells + model_w + 9 * gap.len();
            lines.push(header_line);
            lines.push(format!("  {}", "─".repeat(rule_len)));

            for (r, (m_name, m_w)) in raw_rows.iter().zip(truncated_models.iter()) {
                let m_pad = " ".repeat(model_w.saturating_sub(*m_w));
                lines.push(format!(
                    "  {}{gap}{}{m_pad}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}{gap}{}",
                    pad_right_w(&r.time_s, time_w),
                    m_name,
                    pad_left_w(&r.in_s, in_w),
                    pad_left_w(&r.cache_s, cache_w),
                    pad_left_w(&r.hit_s, hit_w),
                    pad_left_w(&r.out_s, out_w),
                    pad_left_w(&r.ttft_s, ttft_w),
                    pad_left_w(&r.dur_s, dur_w),
                    pad_left_w(&r.tps_s, tps_w),
                    r.st_s,
                ));
            }
        }

        if let Some(cols) = max_cols {
            for line in &mut lines {
                if UnicodeWidthStr::width(line.as_str()) > cols {
                    let (clipped, _) = truncate_display_width(line, cols);
                    *line = clipped;
                }
            }
        }

        lines.join("\n")
    }
}

#[derive(Debug, Clone)]
struct InternalCallRecord {
    source_key: String,
    generation_idx: i64,
    timestamp_seconds: i64,
    model: String,
    uncached_input_tokens: u64,
    cached_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    ttft_seconds: Option<f64>,
    duration_seconds: Option<f64>,
    output_tps: Option<f64>,
    status: StatsCallStatus,
}

fn cmp_newest_first(a: &InternalCallRecord, b: &InternalCallRecord) -> Ordering {
    b.timestamp_seconds
        .cmp(&a.timestamp_seconds)
        .then_with(|| b.generation_idx.cmp(&a.generation_idx))
        .then_with(|| a.source_key.cmp(&b.source_key))
}

#[derive(Debug, Clone)]
struct OldestAtTop(InternalCallRecord);

impl PartialEq for OldestAtTop {
    fn eq(&self, other: &Self) -> bool {
        cmp_newest_first(&self.0, &other.0) == Ordering::Equal
    }
}
impl Eq for OldestAtTop {}
impl PartialOrd for OldestAtTop {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OldestAtTop {
    fn cmp(&self, other: &Self) -> Ordering {
        // Larger `cmp_newest_first` means OLDER, so `BinaryHeap` max-heap puts the OLDEST item at `.peek()`!
        cmp_newest_first(&self.0, &other.0)
    }
}

#[derive(Debug, Clone)]
struct BoundedRecordSink {
    cap: usize,
    total_matching: u64,
    range_first_activity: Option<i64>,
    range_last_activity: Option<i64>,
    heap: BinaryHeap<OldestAtTop>,
}

impl BoundedRecordSink {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            total_matching: 0,
            range_first_activity: None,
            range_last_activity: None,
            heap: BinaryHeap::with_capacity(cap.min(512) + 1),
        }
    }

    fn push_matching(&mut self, rec: InternalCallRecord) {
        self.total_matching = self.total_matching.saturating_add(1);
        let ts = rec.timestamp_seconds;
        self.range_first_activity = Some(self.range_first_activity.map_or(ts, |c| c.min(ts)));
        self.range_last_activity = Some(self.range_last_activity.map_or(ts, |c| c.max(ts)));
        if self.heap.len() < self.cap {
            self.heap.push(OldestAtTop(rec));
        } else if let Some(oldest) = self.heap.peek() {
            if cmp_newest_first(&rec, &oldest.0) == Ordering::Less {
                self.heap.pop();
                self.heap.push(OldestAtTop(rec));
            }
        }
    }

    fn merge_from(&mut self, other: BoundedRecordSink) {
        self.total_matching = self.total_matching.saturating_add(other.total_matching);
        if let Some(f) = other.range_first_activity {
            self.range_first_activity = Some(self.range_first_activity.map_or(f, |c| c.min(f)));
        }
        if let Some(l) = other.range_last_activity {
            self.range_last_activity = Some(self.range_last_activity.map_or(l, |c| c.max(l)));
        }
        for OldestAtTop(rec) in other.heap {
            if self.heap.len() < self.cap {
                self.heap.push(OldestAtTop(rec));
            } else if let Some(oldest) = self.heap.peek() {
                if cmp_newest_first(&rec, &oldest.0) == Ordering::Less {
                    self.heap.pop();
                    self.heap.push(OldestAtTop(rec));
                }
            }
        }
    }

    fn into_newest_first_vec(self) -> Vec<InternalCallRecord> {
        let mut out: Vec<InternalCallRecord> = self.heap.into_iter().map(|w| w.0).collect();
        out.sort_by(cmp_newest_first);
        out
    }
}

#[derive(Default)]
struct ModelAccum {
    request_count: u64,
    uncached_input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
}

#[derive(Default)]
struct StatsAggregator {
    uncached_input: u64,
    cached_input: u64,
    total_output: u64,
    request_count: u64,
    last_activity: Option<i64>,
    range_first_activity: Option<i64>,
    range_last_activity: Option<i64>,
    by_model: BTreeMap<String, ModelAccum>,
    perf_ttft_samples: Vec<f64>,
    perf_tps_samples: Vec<f64>,
    perf_models: HashSet<String>,
    perf_sources: HashSet<String>,
    record_sink: Option<BoundedRecordSink>,
}

impl StatsAggregator {
    fn with_sink_cap(cap: Option<usize>) -> Self {
        Self {
            record_sink: cap.map(BoundedRecordSink::new),
            ..Self::default()
        }
    }

    fn spawn_local(&self) -> Self {
        Self {
            record_sink: self
                .record_sink
                .as_ref()
                .map(|s| BoundedRecordSink::new(s.cap)),
            ..Self::default()
        }
    }
    fn observe_timestamp(&mut self, timestamp_seconds: i64) {
        self.last_activity = Some(
            self.last_activity
                .map_or(timestamp_seconds, |cur| cur.max(timestamp_seconds)),
        );
    }

    fn observe_range_timestamp(&mut self, timestamp_seconds: i64) {
        self.range_first_activity = Some(
            self.range_first_activity
                .map_or(timestamp_seconds, |cur| cur.min(timestamp_seconds)),
        );
        self.range_last_activity = Some(
            self.range_last_activity
                .map_or(timestamp_seconds, |cur| cur.max(timestamp_seconds)),
        );
    }

    fn record_in_range_event(&mut self, ev: GenerationEvent) {
        self.uncached_input = self.uncached_input.saturating_add(ev.uncached_input_tokens);
        self.cached_input = self.cached_input.saturating_add(ev.cached_tokens);
        self.total_output = self.total_output.saturating_add(ev.output_tokens);
        self.request_count = self.request_count.saturating_add(1);
        self.observe_range_timestamp(ev.timestamp_seconds);

        let entry = self.by_model.entry(ev.model).or_default();
        entry.request_count = entry.request_count.saturating_add(1);
        entry.uncached_input_tokens = entry
            .uncached_input_tokens
            .saturating_add(ev.uncached_input_tokens);
        entry.cached_input_tokens = entry.cached_input_tokens.saturating_add(ev.cached_tokens);
        entry.output_tokens = entry.output_tokens.saturating_add(ev.output_tokens);
        entry.total_tokens = entry.total_tokens.saturating_add(ev.total_tokens);
    }

    fn record_perf_sample(&mut self, sample: PerfSample, source_key: &str) {
        self.observe_range_timestamp(sample.timestamp_seconds);
        self.perf_ttft_samples.push(sample.ttft_seconds);
        self.perf_tps_samples.push(sample.output_tps);
        self.perf_models.insert(sample.model);
        if !self.perf_sources.contains(source_key) {
            self.perf_sources.insert(source_key.to_string());
        }
    }

    fn record_in_range_record(&mut self, rec: InternalCallRecord) {
        if let Some(ref mut sink) = self.record_sink {
            sink.push_matching(rec);
            return;
        }
        if let (Some(ttft), Some(tps)) = (rec.ttft_seconds, rec.output_tps) {
            self.record_perf_sample(
                PerfSample {
                    model: rec.model.clone(),
                    timestamp_seconds: rec.timestamp_seconds,
                    ttft_seconds: ttft,
                    output_tps: tps,
                },
                &rec.source_key,
            );
        }
        self.record_in_range_event(GenerationEvent {
            model: rec.model,
            uncached_input_tokens: rec.uncached_input_tokens,
            output_tokens: rec.output_tokens,
            cached_tokens: rec.cached_tokens,
            total_tokens: rec.total_tokens,
            timestamp_seconds: rec.timestamp_seconds,
        });
    }
}

fn local_date_in_range(
    timestamp_seconds: i64,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
) -> bool {
    jiff::Timestamp::from_second(timestamp_seconds)
        .ok()
        .is_some_and(|ts| range_spec.contains_date(ts.to_zoned(tz.clone()).date()))
}

fn archived_call_record(
    source_key: &str,
    generation_idx: i64,
    ev: GenerationEvent,
) -> InternalCallRecord {
    InternalCallRecord {
        source_key: source_key.to_string(),
        generation_idx,
        timestamp_seconds: ev.timestamp_seconds,
        model: ev.model,
        uncached_input_tokens: ev.uncached_input_tokens,
        cached_tokens: ev.cached_tokens,
        output_tokens: ev.output_tokens,
        total_tokens: ev.total_tokens,
        ttft_seconds: None,
        duration_seconds: None,
        output_tps: None,
        status: StatsCallStatus::Archived,
    }
}

fn compute_cache_hit_ratio(total_in: u64, cached_in: u64) -> Option<f64> {
    (total_in > 0).then_some(cached_in as f64 / total_in as f64)
}

fn observed_date_bounds(
    timestamps: Option<(i64, i64)>,
    tz: &jiff::tz::TimeZone,
) -> Option<(jiff::civil::Date, jiff::civil::Date)> {
    let (first_sec, last_sec) = timestamps?;
    let t1 = jiff::Timestamp::from_second(first_sec).ok()?;
    let t2 = jiff::Timestamp::from_second(last_sec).ok()?;
    let d1 = t1.to_zoned(tz.clone()).date();
    let d2 = t2.to_zoned(tz.clone()).date();
    Some((d1.min(d2), d1.max(d2)))
}

struct CandidateDb {
    source_key: String,
    path: PathBuf,
}

struct RawScanResult {
    scanned_sources: HashSet<String>,
    generations_scanned: u64,
    skipped_large_records: u64,
    unreadable_databases: u64,
    agg: StatsAggregator,
}

enum RawScanEarly {
    Empty { unreadable_databases: u64 },
    Scanned(Box<RawScanResult>),
}

fn flush_unmatched_archive_entries(
    source_key: &str,
    entries: HashMap<i64, ArchiveEntry>,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
    agg: &mut StatsAggregator,
    generations_scanned: &mut u64,
    skipped_large_records: &mut u64,
) {
    for (gen_idx, entry) in entries {
        *generations_scanned = generations_scanned.saturating_add(1);
        match entry {
            ArchiveEntry::Valid(ev) => {
                agg.observe_timestamp(ev.timestamp_seconds);
                if local_date_in_range(ev.timestamp_seconds, range_spec, tz) {
                    agg.record_in_range_record(archived_call_record(source_key, gen_idx, ev));
                }
            }
            ArchiveEntry::Invalid { oversized: true } => {
                *skipped_large_records = skipped_large_records.saturating_add(1);
            }
            ArchiveEntry::Invalid { oversized: false } => {}
        }
    }
}

fn execute_stats_scan_core(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
    sink_cap: Option<usize>,
    archive_row_budget: usize,
) -> RawScanEarly {
    let mut candidate_dbs = Vec::new();
    let mut unreadable_databases = 0_u64;
    let mut app_dir_opt = None;

    let gemini_dir = match resolve_trusted_stats_gemini_dir(home_dir) {
        TrustedDir::Ready(p) => p,
        TrustedDir::Absent | TrustedDir::Unsafe => {
            return RawScanEarly::Empty {
                unreadable_databases: 0,
            };
        }
        TrustedDir::IoError => {
            return RawScanEarly::Empty {
                unreadable_databases: 1,
            };
        }
    };

    if matches!(source, StatsSource::Cli | StatsSource::All) {
        if let Some(cli_dir) =
            resolve_client_dir(&gemini_dir, CLI_DIR_NAME, &mut unreadable_databases)
        {
            discover_client_db_candidates(
                &cli_dir,
                CLI_DIR_NAME,
                &mut candidate_dbs,
                &mut unreadable_databases,
            );
        }
    }
    if matches!(source, StatsSource::App | StatsSource::All) {
        if let Some(app_dir) =
            resolve_client_dir(&gemini_dir, APP_DIR_NAME, &mut unreadable_databases)
        {
            discover_client_db_candidates(
                &app_dir,
                APP_DIR_NAME,
                &mut candidate_dbs,
                &mut unreadable_databases,
            );
            app_dir_opt = Some(app_dir);
        }
    }

    let mut archived = ArchivedData::default();
    if let Some(ref app_dir) = app_dir_opt {
        let archive_path = app_dir.join(TOKEN_ARCHIVE_FILE);
        match scan_sqlite_with_retry(&archive_path, |conn| {
            load_archive_db(conn, source, archive_row_budget)
        }) {
            RetryScanOutcome::Absent | RetryScanOutcome::SkippedUnsafe => {}
            RetryScanOutcome::Unreadable => {
                unreadable_databases = unreadable_databases.saturating_add(1);
            }
            RetryScanOutcome::Scanned(data) => archived = data,
        }
    }

    let mut scanned_sources = archived.source_keys;
    let mut generations_scanned = 0_u64;
    let mut skipped_large_records = 0_u64;
    let mut agg = StatsAggregator::with_sink_cap(sink_cap);

    for candidate in &candidate_dbs {
        let mut src_archive = archived
            .by_source
            .remove(&candidate.source_key)
            .unwrap_or_default();
        match scan_sqlite_with_retry(&candidate.path, |conn| {
            scan_live_database(
                conn,
                &candidate.source_key,
                range_spec,
                tz,
                &src_archive,
                agg.spawn_local(),
            )
        }) {
            RetryScanOutcome::Absent | RetryScanOutcome::SkippedUnsafe => {}
            RetryScanOutcome::Unreadable => {
                unreadable_databases = unreadable_databases.saturating_add(1);
            }
            RetryScanOutcome::Scanned(res) => {
                scanned_sources.insert(candidate.source_key.clone());
                generations_scanned = generations_scanned.saturating_add(res.generations_scanned);
                skipped_large_records =
                    skipped_large_records.saturating_add(res.skipped_large_records);
                for gid in res.matched_archive_ids {
                    src_archive.remove(&gid);
                }
                merge_aggregator_into(&mut agg, res.local_agg);
            }
        }
        flush_unmatched_archive_entries(
            &candidate.source_key,
            src_archive,
            range_spec,
            tz,
            &mut agg,
            &mut generations_scanned,
            &mut skipped_large_records,
        );
    }

    for (src_key, leftover) in archived.by_source {
        flush_unmatched_archive_entries(
            &src_key,
            leftover,
            range_spec,
            tz,
            &mut agg,
            &mut generations_scanned,
            &mut skipped_large_records,
        );
    }

    RawScanEarly::Scanned(Box::new(RawScanResult {
        scanned_sources,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        agg,
    }))
}

pub fn collect_token_stats_at(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    now: &jiff::Zoned,
) -> StatsViewDto {
    collect_token_stats_at_with_budget(home_dir, source, range_spec, now, MAX_ARCHIVE_ROWS)
}

fn collect_token_stats_at_with_budget(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    now: &jiff::Zoned,
    archive_row_budget: usize,
) -> StatsViewDto {
    let tz = now.time_zone().clone();
    let generated_at = now.timestamp().as_second();
    let sink_cap = match range_spec {
        StatsRangeSpec::Recent { limit } => Some(*limit),
        _ => None,
    };

    let RawScanResult {
        scanned_sources,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        mut agg,
    } = match execute_stats_scan_core(
        home_dir,
        source,
        range_spec,
        &tz,
        sink_cap,
        archive_row_budget,
    ) {
        RawScanEarly::Empty {
            unreadable_databases,
        } => {
            return empty_stats_view(source, range_spec, generated_at, unreadable_databases, tz);
        }
        RawScanEarly::Scanned(res) => *res,
    };

    if let Some(sink) = agg.record_sink.take() {
        for rec in sink.into_newest_first_vec() {
            agg.record_in_range_record(rec);
        }
    }

    let total_input = agg.uncached_input.saturating_add(agg.cached_input);
    let total_tokens = total_input.saturating_add(agg.total_output);
    let cache_hit_ratio = compute_cache_hit_ratio(total_input, agg.cached_input);

    let mut models: Vec<StatsModelDto> = agg
        .by_model
        .into_iter()
        .map(|(model, acc)| {
            let model_total_in = acc
                .uncached_input_tokens
                .saturating_add(acc.cached_input_tokens);
            let model_hit_ratio = compute_cache_hit_ratio(model_total_in, acc.cached_input_tokens);
            let hit_tenths =
                compute_capped_hit_tenths(acc.uncached_input_tokens, acc.cached_input_tokens);
            let cache_hit_percent = hit_tenths.map(|t| f64::from(t) / 10.0);
            StatsModelDto {
                model,
                request_count: acc.request_count,
                total_input_tokens: model_total_in,
                uncached_input_tokens: acc.uncached_input_tokens,
                cached_input_tokens: acc.cached_input_tokens,
                cache_hit_ratio: model_hit_ratio,
                cache_hit_percent,
                output_tokens: acc.output_tokens,
                total_tokens: acc.total_tokens,
                hit_tenths,
            }
        })
        .collect();
    models.sort_by(|left, right| {
        right
            .total_tokens
            .cmp(&left.total_tokens)
            .then_with(|| left.model.cmp(&right.model))
    });

    let performance = build_performance_dto(
        agg.perf_ttft_samples,
        agg.perf_tps_samples,
        agg.perf_models.len(),
        agg.perf_sources.len(),
    );

    let observed_timestamps = agg.range_first_activity.zip(agg.range_last_activity);
    let observed_bounds = observed_date_bounds(observed_timestamps, &tz);

    StatsViewDto {
        source,
        range: range_spec.to_dto_with_observed(observed_bounds),
        databases_scanned: scanned_sources.len() as u64,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        last_activity: agg.last_activity,
        range_last_activity: agg.range_last_activity,
        generated_at,
        summary: StatsSummaryDto {
            total_input_tokens: total_input,
            uncached_input_tokens: agg.uncached_input,
            cached_input_tokens: agg.cached_input,
            total_output_tokens: agg.total_output,
            total_tokens,
            cache_hit_ratio,
            request_count: agg.request_count,
        },
        performance,
        models,
        range_human: range_spec.human_label_with_observed_activity(
            observed_bounds,
            observed_timestamps,
            &tz,
        ),
        tz,
    }
}

pub fn collect_token_stats_list_at(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    now: &jiff::Zoned,
) -> StatsListViewDto {
    let tz = now.time_zone().clone();
    let generated_at = now.timestamp().as_second();
    let cap = match range_spec {
        StatsRangeSpec::Recent { limit } => *limit,
        _ => MAX_STATS_RECENT_LIMIT as usize,
    };

    let RawScanResult {
        scanned_sources,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        mut agg,
    } = match execute_stats_scan_core(
        home_dir,
        source,
        range_spec,
        &tz,
        Some(cap),
        MAX_ARCHIVE_ROWS,
    ) {
        RawScanEarly::Empty {
            unreadable_databases,
        } => {
            return StatsListViewDto {
                source,
                range: range_spec.to_dto(),
                databases_scanned: 0,
                generations_scanned: 0,
                skipped_large_records: 0,
                unreadable_databases,
                last_activity: None,
                range_last_activity: None,
                generated_at,
                total_matching: 0,
                shown_count: 0,
                truncated: false,
                items: Vec::new(),
                range_human: range_spec.human_label(),
                tz,
            };
        }
        RawScanEarly::Scanned(res) => *res,
    };

    let sink = agg
        .record_sink
        .take()
        .unwrap_or_else(|| BoundedRecordSink::new(cap));
    let raw_total_matching = sink.total_matching;
    let full_range_first = sink.range_first_activity;
    let full_range_last = sink.range_last_activity;
    let records = sink.into_newest_first_vec();

    let is_recent_spec = matches!(range_spec, StatsRangeSpec::Recent { .. });
    let (total_matching, truncated, obs_first, obs_last) = if is_recent_spec {
        let f = records.last().map(|r| r.timestamp_seconds);
        let l = records.first().map(|r| r.timestamp_seconds);
        (records.len() as u64, false, f, l)
    } else {
        let trunc = raw_total_matching > records.len() as u64;
        (raw_total_matching, trunc, full_range_first, full_range_last)
    };

    let observed_timestamps = obs_first.zip(obs_last);
    let observed_bounds = observed_date_bounds(observed_timestamps, &tz);

    let items: Vec<StatsCallRecordDto> = records
        .into_iter()
        .map(|r| {
            let total_in = r.uncached_input_tokens.saturating_add(r.cached_tokens);
            let cache_hit_ratio = compute_cache_hit_ratio(total_in, r.cached_tokens);
            let hit_tenths = compute_capped_hit_tenths(r.uncached_input_tokens, r.cached_tokens);
            let cache_hit_percent = hit_tenths.map(|t| f64::from(t) / 10.0);
            let local_time = jiff::Timestamp::from_second(r.timestamp_seconds)
                .ok()
                .map(|ts| {
                    ts.to_zoned(tz.clone())
                        .strftime("%Y-%m-%d %H:%M:%S")
                        .to_string()
                })
                .unwrap_or_else(|| "unknown".to_string());
            StatsCallRecordDto {
                timestamp: r.timestamp_seconds,
                local_time,
                model: r.model,
                uncached_input_tokens: r.uncached_input_tokens,
                cached_input_tokens: r.cached_tokens,
                total_input_tokens: total_in,
                cache_hit_ratio,
                cache_hit_percent,
                output_tokens: r.output_tokens,
                total_tokens: r.total_tokens,
                ttft_seconds: r.ttft_seconds,
                duration_seconds: r.duration_seconds,
                output_tps: r.output_tps,
                status: r.status,
                hit_tenths,
            }
        })
        .collect();
    let shown_count = items.len();

    StatsListViewDto {
        source,
        range: range_spec.to_dto_with_observed(observed_bounds),
        databases_scanned: scanned_sources.len() as u64,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        last_activity: agg.last_activity,
        range_last_activity: obs_last,
        generated_at,
        total_matching,
        shown_count,
        truncated,
        items,
        range_human: range_spec.human_label_with_observed_activity(
            observed_bounds,
            observed_timestamps,
            &tz,
        ),
        tz,
    }
}

fn empty_stats_view(
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    generated_at: i64,
    unreadable_databases: u64,
    tz: jiff::tz::TimeZone,
) -> StatsViewDto {
    StatsViewDto {
        source,
        range: range_spec.to_dto(),
        databases_scanned: 0,
        generations_scanned: 0,
        skipped_large_records: 0,
        unreadable_databases,
        last_activity: None,
        range_last_activity: None,
        generated_at,
        summary: StatsSummaryDto::default(),
        performance: None,
        models: Vec::new(),
        range_human: range_spec.human_label(),
        tz,
    }
}

enum RetryScanOutcome<T> {
    Absent,
    SkippedUnsafe,
    Unreadable,
    Scanned(T),
}

struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn create() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("agy-stats-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CohortFileState {
    Absent,
    Regular(FileFingerprint),
    Unsafe,
    IoError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CohortFingerprint {
    main: FileFingerprint,
    wal: Option<FileFingerprint>,
    shm: Option<FileFingerprint>,
    journal: Option<FileFingerprint>,
}

enum CohortProbe {
    Absent,
    SkippedUnsafe,
    Unreadable,
    Ready(CohortFingerprint),
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn stat_cohort_file(path: &Path) -> CohortFileState {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => CohortFileState::Regular(FileFingerprint {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        }),
        Ok(_) => CohortFileState::Unsafe,
        Err(e) if e.kind() == io::ErrorKind::NotFound => CohortFileState::Absent,
        Err(_) => CohortFileState::IoError,
    }
}

fn capture_cohort_fingerprint(db_path: &Path) -> CohortProbe {
    let main = match stat_cohort_file(db_path) {
        CohortFileState::Regular(fp) => fp,
        CohortFileState::Absent => return CohortProbe::Absent,
        CohortFileState::Unsafe => return CohortProbe::SkippedUnsafe,
        CohortFileState::IoError => return CohortProbe::Unreadable,
    };
    let mut sidecars = [None; 3];
    for (slot, suffix) in sidecars.iter_mut().zip(["-wal", "-shm", "-journal"]) {
        match stat_cohort_file(&append_suffix(db_path, suffix)) {
            CohortFileState::Absent => {}
            CohortFileState::Regular(fp) => *slot = Some(fp),
            CohortFileState::Unsafe => return CohortProbe::SkippedUnsafe,
            CohortFileState::IoError => return CohortProbe::Unreadable,
        }
    }
    CohortProbe::Ready(CohortFingerprint {
        main,
        wal: sidecars[0],
        shm: sidecars[1],
        journal: sidecars[2],
    })
}

fn cohort_matches(db_path: &Path, expected: &CohortFingerprint) -> bool {
    matches!(capture_cohort_fingerprint(db_path), CohortProbe::Ready(curr) if curr == *expected)
}

fn encode_sqlite_immutable_uri(path: &Path) -> String {
    let raw = path.as_os_str().as_bytes();
    let mut uri = String::with_capacity(raw.len() + 32);
    uri.push_str("file://");
    for &b in raw {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(char::from(b));
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    uri
}

fn copy_regular_file_0600(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = fs::File::open(src)?;
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}

fn configure_readonly_conn(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.pragma_update(None, "query_only", true)?;
    conn.pragma_update(None, "temp_store", 2_i32)?;
    Ok(())
}

fn is_transient_sqlite_err(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(
                f.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

fn snapshot_retry_sleep(attempt: usize) {
    let idx = attempt.min(SNAPSHOT_RETRY_BACKOFF_MS.len() - 1);
    std::thread::sleep(Duration::from_millis(SNAPSHOT_RETRY_BACKOFF_MS[idx]));
}

/// Hybrid zero-write read-only SQLite opener (Option C):
/// - Closed databases without `-wal`/`-shm`/`-journal` sidecars open zero-copy via `mode=ro&immutable=1`.
/// - Live databases with any sidecar copy the main DB plus `-wal`/`-journal` (never source `-shm`)
///   into a private `0700` temp dir (`Drop`-cleaned) so SQLite WAL/journal recovery never touches the source dir.
/// - Source cohort fingerprints are compared before and after with short bounded backoff retries.
fn scan_sqlite_with_retry<T, F>(db_path: &Path, mut scan_fn: F) -> RetryScanOutcome<T>
where
    F: FnMut(&Connection) -> Result<T, rusqlite::Error>,
{
    for attempt in 0..SNAPSHOT_RETRY_LIMIT {
        let can_retry = attempt + 1 < SNAPSHOT_RETRY_LIMIT;
        let before_fp = match capture_cohort_fingerprint(db_path) {
            CohortProbe::Absent => return RetryScanOutcome::Absent,
            CohortProbe::SkippedUnsafe => return RetryScanOutcome::SkippedUnsafe,
            CohortProbe::Unreadable => return RetryScanOutcome::Unreadable,
            CohortProbe::Ready(fp) => fp,
        };
        let has_sidecars =
            before_fp.wal.is_some() || before_fp.shm.is_some() || before_fp.journal.is_some();

        let (_temp_dir, conn_res) = if !has_sidecars {
            let uri = encode_sqlite_immutable_uri(db_path);
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            (None, Connection::open_with_flags(&uri, flags))
        } else {
            let Ok(temp_dir) = PrivateTempDir::create() else {
                return RetryScanOutcome::Unreadable;
            };
            let dst_main = temp_dir.path().join("db.sqlite");
            let copy_res = (|| -> io::Result<()> {
                copy_regular_file_0600(db_path, &dst_main)?;
                if before_fp.wal.is_some() {
                    copy_regular_file_0600(
                        &append_suffix(db_path, "-wal"),
                        &temp_dir.path().join("db.sqlite-wal"),
                    )?;
                }
                if before_fp.journal.is_some() {
                    copy_regular_file_0600(
                        &append_suffix(db_path, "-journal"),
                        &temp_dir.path().join("db.sqlite-journal"),
                    )?;
                }
                Ok(())
            })();
            if let Err(err) = copy_res {
                drop(temp_dir);
                if can_retry
                    && (err.kind() == io::ErrorKind::NotFound
                        || !cohort_matches(db_path, &before_fp))
                {
                    snapshot_retry_sleep(attempt);
                    continue;
                }
                return RetryScanOutcome::Unreadable;
            }
            if !cohort_matches(db_path, &before_fp) {
                drop(temp_dir);
                if can_retry {
                    snapshot_retry_sleep(attempt);
                    continue;
                }
                return RetryScanOutcome::Unreadable;
            }
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let opened = Connection::open_with_flags(&dst_main, flags);
            (Some(temp_dir), opened)
        };

        let scan_res = conn_res.and_then(|conn| {
            configure_readonly_conn(&conn)?;
            scan_fn(&conn)
        });
        drop(_temp_dir);

        let unchanged = cohort_matches(db_path, &before_fp);
        match scan_res {
            Ok(val) if unchanged => return RetryScanOutcome::Scanned(val),
            Ok(_) if can_retry => snapshot_retry_sleep(attempt),
            Err(err) if can_retry && (!unchanged || is_transient_sqlite_err(&err)) => {
                snapshot_retry_sleep(attempt);
            }
            _ => return RetryScanOutcome::Unreadable,
        }
    }
    RetryScanOutcome::Unreadable
}

fn resolve_client_dir(
    gemini_dir: &Path,
    client_dir_name: &str,
    unreadable_databases: &mut u64,
) -> Option<PathBuf> {
    match resolve_child_dir_no_symlink(gemini_dir, client_dir_name) {
        TrustedDir::Ready(p) => Some(p),
        TrustedDir::Absent | TrustedDir::Unsafe => None,
        TrustedDir::IoError => {
            *unreadable_databases = unreadable_databases.saturating_add(1);
            None
        }
    }
}

fn discover_client_db_candidates(
    client_dir: &Path,
    client_dir_name: &'static str,
    out: &mut Vec<CandidateDb>,
    unreadable_databases: &mut u64,
) {
    let conv_dir = match resolve_child_dir_no_symlink(client_dir, CONVERSATIONS_DIR) {
        TrustedDir::Ready(p) => p,
        TrustedDir::Absent | TrustedDir::Unsafe => return,
        TrustedDir::IoError => {
            *unreadable_databases = unreadable_databases.saturating_add(1);
            return;
        }
    };

    let rd = match fs::read_dir(&conv_dir) {
        Ok(rd) => rd,
        Err(_) => {
            *unreadable_databases = unreadable_databases.saturating_add(1);
            return;
        }
    };

    let mut had_err = false;
    let mut entries = Vec::new();
    for item in rd {
        let Ok(entry) = item else {
            had_err = true;
            continue;
        };
        let fname = entry.file_name();
        let raw_name = fname.as_bytes();
        if !(raw_name.ends_with(b".db") && raw_name.len() > 3) {
            continue;
        }
        match entry.file_type() {
            Ok(ft) if ft.is_file() => {
                let display_name = String::from_utf8_lossy(raw_name).into_owned();
                entries.push((display_name, entry.path()));
            }
            Ok(_) => {}
            Err(_) => had_err = true,
        }
    }
    if had_err {
        *unreadable_databases = unreadable_databases.saturating_add(1);
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (display_name, path) in entries {
        out.push(CandidateDb {
            source_key: format!("{client_dir_name}/{CONVERSATIONS_DIR}/{display_name}"),
            path,
        });
    }
}

fn archive_key_matches_source(source_key: &str, source: StatsSource) -> bool {
    match source {
        StatsSource::Cli => false,
        StatsSource::App => source_key.starts_with("antigravity/"),
        StatsSource::All => {
            source_key.starts_with("antigravity/") || source_key.starts_with("antigravity-cli/")
        }
    }
}

#[derive(Debug, Clone)]
struct GenerationEvent {
    model: String,
    uncached_input_tokens: u64,
    output_tokens: u64,
    cached_tokens: u64,
    total_tokens: u64,
    timestamp_seconds: i64,
}

enum ArchiveEntry {
    Valid(GenerationEvent),
    Invalid { oversized: bool },
}

#[derive(Default)]
struct ArchivedData {
    source_keys: HashSet<String>,
    by_source: HashMap<String, HashMap<i64, ArchiveEntry>>,
}

struct LiveDbScanResult {
    generations_scanned: u64,
    skipped_large_records: u64,
    matched_archive_ids: HashSet<i64>,
    local_agg: StatsAggregator,
}

fn row_opt_utf8_string(
    row: &rusqlite::Row<'_>,
    idx: usize,
    max_bytes: usize,
) -> Result<Option<String>, rusqlite::Error> {
    match row.get_ref(idx)? {
        ValueRef::Text(bytes) if bytes.len() <= max_bytes => {
            Ok(std::str::from_utf8(bytes).ok().map(str::to_owned))
        }
        _ => Ok(None),
    }
}

fn row_opt_u64(row: &rusqlite::Row<'_>, idx: usize) -> Result<Option<u64>, rusqlite::Error> {
    match row.get_ref(idx)? {
        ValueRef::Integer(v) => Ok(u64::try_from(v).ok()),
        ValueRef::Text(bytes) if bytes.len() <= 32 => Ok(std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())),
        _ => Ok(None),
    }
}

fn row_i64_or_zero(row: &rusqlite::Row<'_>, idx: usize) -> Result<i64, rusqlite::Error> {
    match row.get_ref(idx)? {
        ValueRef::Integer(v) => Ok(v),
        _ => Ok(0),
    }
}

fn budget_exceeded_sqlite_err() -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::TooBig,
            extended_code: rusqlite::ffi::SQLITE_TOOBIG,
        },
        None,
    )
}

fn decode_archive_row_fields(
    row: &rusqlite::Row<'_>,
) -> Result<(Option<GenerationEvent>, bool), rusqlite::Error> {
    let valid = row_i64_or_zero(row, 7)?;
    let oversized = row_i64_or_zero(row, 8)? == 1;
    if valid != 1 {
        return Ok((None, oversized));
    }
    let model_raw = row_opt_utf8_string(row, 2, 4096)?;
    let input_tokens = row_opt_u64(row, 3)?;
    let output_tokens = row_opt_u64(row, 4)?;
    let cached_tokens = row_opt_u64(row, 5)?;
    let ts_opt = match row.get_ref(6)? {
        ValueRef::Integer(s) if s > 0 => Some(s),
        _ => None,
    };

    let decoded = match (
        model_raw.as_deref().map(classify_model_name),
        input_tokens,
        output_tokens,
        cached_tokens,
        ts_opt,
    ) {
        (Some(model_cls), Some(uncached), Some(output), Some(cached), Some(ts_secs))
            if !matches!(model_cls, ModelNameClass::Absent) =>
        {
            let model = match model_cls {
                ModelNameClass::Valid(s) => s,
                ModelNameClass::RejectedUntrusted => "Unknown".to_string(),
                ModelNameClass::Absent => unreachable!(),
            };
            uncached
                .checked_add(cached)
                .and_then(|sum| sum.checked_add(output))
                .and_then(|total_tokens| {
                    jiff::Timestamp::from_second(ts_secs)
                        .ok()
                        .map(|_| GenerationEvent {
                            model,
                            uncached_input_tokens: uncached,
                            output_tokens: output,
                            cached_tokens: cached,
                            total_tokens,
                            timestamp_seconds: ts_secs,
                        })
                })
        }
        _ => None,
    };
    Ok((decoded, oversized))
}

fn load_archive_db(
    conn: &Connection,
    source_filter: StatsSource,
    row_budget: usize,
) -> Result<ArchivedData, rusqlite::Error> {
    let tx = conn.unchecked_transaction()?;
    let tables = list_sqlite_tables(&tx)?;
    if !tables.contains("archived_generations") {
        return Ok(ArchivedData::default());
    }

    let mut data = ArchivedData::default();
    if tables.contains("archived_sources") {
        let mut stmt = tx.prepare("SELECT source_key FROM archived_sources")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if let Some(key) = row_opt_utf8_string(row, 0, 1024)? {
                if archive_key_matches_source(&key, source_filter) {
                    data.source_keys.insert(key);
                }
            }
        }
    }

    let mut stmt = tx.prepare(
        "SELECT source_key, generation_idx, model, input_tokens, output_tokens,
                cached_tokens, timestamp_seconds, valid, oversized
         FROM archived_generations
         WHERE typeof(source_key) = 'text' AND typeof(generation_idx) = 'integer'",
    )?;
    let mut rows = stmt.query([])?;
    let mut rows_inspected = 0usize;

    while let Some(row) = rows.next()? {
        rows_inspected = rows_inspected.saturating_add(1);
        if rows_inspected > row_budget {
            return Err(budget_exceeded_sqlite_err());
        }
        let Some(source_key) = row_opt_utf8_string(row, 0, 1024)? else {
            continue;
        };
        if !archive_key_matches_source(&source_key, source_filter) {
            continue;
        }
        let ValueRef::Integer(gen_idx) = row.get_ref(1)? else {
            continue;
        };
        data.source_keys.insert(source_key.clone());

        let (decoded, was_oversized) = decode_archive_row_fields(row)?;
        let src_map = data.by_source.entry(source_key).or_default();
        match src_map.get_mut(&gen_idx) {
            Some(ArchiveEntry::Valid(_)) => {}
            Some(slot @ ArchiveEntry::Invalid { .. }) => {
                if let Some(ev) = decoded {
                    *slot = ArchiveEntry::Valid(ev);
                } else if let ArchiveEntry::Invalid { oversized } = slot {
                    *oversized = *oversized || was_oversized;
                }
            }
            None => {
                src_map.insert(
                    gen_idx,
                    match decoded {
                        Some(ev) => ArchiveEntry::Valid(ev),
                        None => ArchiveEntry::Invalid {
                            oversized: was_oversized,
                        },
                    },
                );
            }
        }
    }

    Ok(data)
}

fn merge_aggregator_into(dst: &mut StatsAggregator, src: StatsAggregator) {
    if let Some(la) = src.last_activity {
        dst.observe_timestamp(la);
    }
    if let Some(rfa) = src.range_first_activity {
        dst.range_first_activity = Some(dst.range_first_activity.map_or(rfa, |c| c.min(rfa)));
    }
    if let Some(rla) = src.range_last_activity {
        dst.range_last_activity = Some(dst.range_last_activity.map_or(rla, |c| c.max(rla)));
    }
    dst.uncached_input = dst.uncached_input.saturating_add(src.uncached_input);
    dst.cached_input = dst.cached_input.saturating_add(src.cached_input);
    dst.total_output = dst.total_output.saturating_add(src.total_output);
    dst.request_count = dst.request_count.saturating_add(src.request_count);
    for (model, m) in src.by_model {
        let e = dst.by_model.entry(model).or_default();
        e.request_count = e.request_count.saturating_add(m.request_count);
        e.uncached_input_tokens = e
            .uncached_input_tokens
            .saturating_add(m.uncached_input_tokens);
        e.cached_input_tokens = e.cached_input_tokens.saturating_add(m.cached_input_tokens);
        e.output_tokens = e.output_tokens.saturating_add(m.output_tokens);
        e.total_tokens = e.total_tokens.saturating_add(m.total_tokens);
    }
    dst.perf_ttft_samples.extend(src.perf_ttft_samples);
    dst.perf_tps_samples.extend(src.perf_tps_samples);
    dst.perf_models.extend(src.perf_models);
    dst.perf_sources.extend(src.perf_sources);
    if let (Some(dst_sink), Some(src_sink)) = (&mut dst.record_sink, src.record_sink) {
        dst_sink.merge_from(src_sink);
    }
}

fn list_sqlite_tables(connection: &Connection) -> Result<HashSet<String>, rusqlite::Error> {
    let mut stmt = connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = stmt.query([])?;
    let mut out = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Some(n) = row_opt_utf8_string(row, 0, 256)? {
            out.insert(n);
        }
    }
    Ok(out)
}

fn build_step_select_exprs(step_columns: &HashSet<String>) -> Option<String> {
    if !step_columns.contains("idx") || !step_columns.contains("step_type") {
        return None;
    }
    let has_meta = step_columns.contains("metadata");
    let has_status = step_columns.contains("status");
    if !has_meta && !has_status {
        return None;
    }
    let meta_expr = if has_meta {
        "CASE WHEN typeof(metadata) = 'blob' AND octet_length(metadata) <= 65536 THEN metadata ELSE NULL END"
    } else {
        "NULL"
    };
    let status_expr = if has_status { "status" } else { "NULL" };
    Some(format!("{meta_expr}, {status_expr}"))
}

fn decode_step_row(row: &rusqlite::Row<'_>) -> Result<StepGenInfo, rusqlite::Error> {
    let timestamp = match row.get_ref(0)? {
        ValueRef::Blob(bytes) => step_timestamp(bytes),
        _ => None,
    };
    let status = match row.get_ref(1)? {
        ValueRef::Null => StepStatusValue::Absent,
        ValueRef::Integer(v) => StepStatusValue::Known(v),
        _ => StepStatusValue::InvalidType,
    };
    Ok(StepGenInfo { timestamp, status })
}

fn scan_live_database(
    conn: &Connection,
    source_key: &str,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
    src_archive: &HashMap<i64, ArchiveEntry>,
    mut local_agg: StatsAggregator,
) -> Result<LiveDbScanResult, rusqlite::Error> {
    let tx = conn.unchecked_transaction()?;
    let tables = list_sqlite_tables(&tx)?;
    if !tables.contains("gen_metadata") {
        return Ok(LiveDbScanResult {
            generations_scanned: 0,
            skipped_large_records: 0,
            matched_archive_ids: HashSet::new(),
            local_agg,
        });
    }

    let step_select_opt = if tables.contains("steps") {
        let mut cols_stmt = tx.prepare("SELECT name FROM pragma_table_info('steps')")?;
        let mut col_rows = cols_stmt.query([])?;
        let mut cols = HashSet::new();
        while let Some(crow) = col_rows.next()? {
            if let Some(name) = row_opt_utf8_string(crow, 0, 256)? {
                cols.insert(name);
            }
        }
        build_step_select_exprs(&cols)
    } else {
        None
    };

    let mut step_stmt = match step_select_opt {
        Some(exprs) => Some(tx.prepare(&format!(
            "SELECT {exprs} FROM steps WHERE step_type = ?1 AND typeof(idx) = 'integer' ORDER BY idx"
        ))?),
        None => None,
    };
    let mut step_rows = match step_stmt.as_mut() {
        Some(st) => Some(st.query([GENERATION_STEP_TYPE])?),
        None => None,
    };

    let mut gen_stmt = tx.prepare(
        "SELECT idx,
                CASE
                    WHEN typeof(data) = 'blob' AND octet_length(data) <= ?1
                    THEN data
                    ELSE NULL
                END,
                octet_length(data)
         FROM gen_metadata
         WHERE typeof(idx) = 'integer'
         ORDER BY idx",
    )?;
    let mut gen_rows = gen_stmt.query([MAX_GENERATION_BLOB_BYTES])?;

    let mut generations_scanned = 0_u64;
    let mut skipped_large_records = 0_u64;
    let mut matched_archive_ids = HashSet::new();
    let mut seen_valid_arch_ids = HashSet::new();

    while let Some(row) = gen_rows.next()? {
        let step_info = match step_rows.as_mut() {
            Some(rows) => match rows.next()? {
                Some(sr) => decode_step_row(sr)?,
                None => StepGenInfo::default(),
            },
            None => StepGenInfo::default(),
        };
        let ValueRef::Integer(generation_idx) = row.get_ref(0)? else {
            continue;
        };
        let Some(blob_size): Option<i64> = row.get(2)? else {
            // Preserve ordinal alignment with `steps`, skip NULL payload.
            continue;
        };
        let blob_ref = if blob_size <= MAX_GENERATION_BLOB_BYTES {
            match row.get_ref(1)? {
                ValueRef::Blob(b) => Some(b),
                _ => None,
            }
        } else {
            None
        };

        let rec_opt = match src_archive.get(&generation_idx) {
            Some(ArchiveEntry::Valid(arch_ev)) => {
                if !seen_valid_arch_ids.insert(generation_idx) {
                    continue;
                }
                matched_archive_ids.insert(generation_idx);
                generations_scanned = generations_scanned.saturating_add(1);
                local_agg.observe_timestamp(arch_ev.timestamp_seconds);
                decode_live_record(
                    source_key,
                    generation_idx,
                    blob_ref,
                    step_info,
                    Some(arch_ev),
                )
            }
            other => {
                if other.is_some() {
                    matched_archive_ids.insert(generation_idx);
                }
                generations_scanned = generations_scanned.saturating_add(1);
                if blob_size > MAX_GENERATION_BLOB_BYTES {
                    skipped_large_records = skipped_large_records.saturating_add(1);
                    continue;
                }
                let Some(blob) = blob_ref else {
                    continue;
                };
                let Some(rec) =
                    decode_live_record(source_key, generation_idx, Some(blob), step_info, None)
                else {
                    continue;
                };
                local_agg.observe_timestamp(rec.timestamp_seconds);
                Some(rec)
            }
        };

        if let Some(rec) = rec_opt {
            if local_date_in_range(rec.timestamp_seconds, range_spec, tz) {
                local_agg.record_in_range_record(rec);
            }
        }
    }

    Ok(LiveDbScanResult {
        generations_scanned,
        skipped_large_records,
        matched_archive_ids,
        local_agg,
    })
}

#[derive(Debug, Clone, Copy)]
enum WireValue<'a> {
    Varint(u64),
    Fixed,
    Bytes(&'a [u8]),
}

#[derive(Debug, Clone, Copy)]
struct WireError;

fn decode_varint(bytes: &[u8], offset: usize) -> Result<(u64, usize), WireError> {
    if offset >= bytes.len() {
        return Err(WireError);
    }
    let mut value = 0_u64;
    for byte_index in 0..10 {
        let pos = offset.checked_add(byte_index).ok_or(WireError)?;
        let byte = *bytes.get(pos).ok_or(WireError)?;
        let payload = u64::from(byte & 0x7f);
        if byte_index == 9 && payload > 1 {
            return Err(WireError);
        }
        value |= payload << (byte_index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, pos + 1));
        }
    }
    Err(WireError)
}

fn visit_wire_fields<'a, F>(bytes: &'a [u8], mut on_field: F) -> Result<(), WireError>
where
    F: FnMut(u32, WireValue<'a>) -> Result<(), WireError>,
{
    let mut offset = 0;
    while offset < bytes.len() {
        let (tag, tag_end) = decode_varint(bytes, offset)?;
        let raw_number = tag >> 3;
        if raw_number == 0 {
            return Err(WireError);
        }
        let number = u32::try_from(raw_number).map_err(|_| WireError)?;
        match tag & 0x7 {
            0 => {
                let (value, value_end) = decode_varint(bytes, tag_end)?;
                on_field(number, WireValue::Varint(value))?;
                offset = value_end;
            }
            1 | 5 => {
                let width = if tag & 0x7 == 1 { 8 } else { 4 };
                let end = tag_end.checked_add(width).ok_or(WireError)?;
                if end > bytes.len() {
                    return Err(WireError);
                }
                on_field(number, WireValue::Fixed)?;
                offset = end;
            }
            2 => {
                let (length, length_end) = decode_varint(bytes, tag_end)?;
                let length = usize::try_from(length).map_err(|_| WireError)?;
                let end = length_end.checked_add(length).ok_or(WireError)?;
                if end > bytes.len() {
                    return Err(WireError);
                }
                on_field(number, WireValue::Bytes(&bytes[length_end..end]))?;
                offset = end;
            }
            _ => return Err(WireError),
        }
    }
    Ok(())
}

#[derive(Default)]
struct ParsedDuration {
    present: bool,
    seconds: u64,
    nanos: u64,
}

impl ParsedDuration {
    fn parse_into(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        self.present = true;
        visit_wire_fields(bytes, |num, val| match (num, val) {
            (1, WireValue::Varint(v)) => {
                self.seconds = v;
                Ok(())
            }
            (2, WireValue::Varint(v)) => {
                self.nanos = v;
                Ok(())
            }
            (1 | 2, _) => Err(WireError),
            _ => Ok(()),
        })
    }

    fn as_positive_seconds(&self) -> Option<f64> {
        if !self.present || self.seconds > i64::MAX as u64 || self.nanos >= 1_000_000_000 {
            return None;
        }
        let value = self.seconds as f64 + self.nanos as f64 / 1_000_000_000.0;
        (value > 0.0 && value.is_finite()).then_some(value)
    }
}

#[derive(Default)]
struct ParsedWrapped<'a> {
    present: bool,
    has_usage: bool,
    sys_in: u64,
    raw_in: u64,
    out_tok: u64,
    cached_tok: u64,
    embedded_ts: Option<u64>,
    ttft: ParsedDuration,
    streaming: ParsedDuration,
    retries: Option<u64>,
    model_id: Option<&'a str>,
    label: Option<&'a str>,
}

fn parse_timestamp_into(bytes: &[u8], out: &mut Option<u64>) -> Result<(), WireError> {
    visit_wire_fields(bytes, |num, val| match (num, val) {
        (1, WireValue::Varint(v)) => {
            *out = Some(v);
            Ok(())
        }
        (1, _) => Err(WireError),
        _ => Ok(()),
    })
}

fn parse_wrapped_into<'a>(bytes: &'a [u8], out: &mut ParsedWrapped<'a>) -> Result<(), WireError> {
    out.present = true;
    visit_wire_fields(bytes, |num, val| match (num, val) {
        (4, WireValue::Bytes(slice)) => {
            out.has_usage = true;
            visit_wire_fields(slice, |u_num, u_val| match (u_num, u_val) {
                (1, WireValue::Varint(v)) => {
                    out.sys_in = v;
                    Ok(())
                }
                (2, WireValue::Varint(v)) => {
                    out.raw_in = v;
                    Ok(())
                }
                (3, WireValue::Varint(v)) => {
                    out.out_tok = v;
                    Ok(())
                }
                (5, WireValue::Varint(v)) => {
                    out.cached_tok = v;
                    Ok(())
                }
                (1 | 2 | 3 | 5, _) => Err(WireError),
                _ => Ok(()),
            })
        }
        (9, WireValue::Bytes(timing)) => {
            visit_wire_fields(timing, |t_num, t_val| match (t_num, t_val) {
                (4, WireValue::Bytes(ts_msg)) => parse_timestamp_into(ts_msg, &mut out.embedded_ts),
                (4, _) => Err(WireError),
                _ => Ok(()),
            })
        }
        (11, WireValue::Bytes(slice)) => out.ttft.parse_into(slice),
        (12, WireValue::Bytes(slice)) => out.streaming.parse_into(slice),
        (14, WireValue::Varint(v)) => {
            out.retries = Some(v);
            Ok(())
        }
        (19, WireValue::Bytes(raw)) => {
            out.model_id = Some(std::str::from_utf8(raw).map_err(|_| WireError)?);
            Ok(())
        }
        (21, WireValue::Bytes(raw)) => {
            out.label = Some(std::str::from_utf8(raw).map_err(|_| WireError)?);
            Ok(())
        }
        (4 | 9 | 11 | 12 | 14 | 19 | 21, _) => Err(WireError),
        _ => Ok(()),
    })
}

struct ParsedOuterBlob<'a> {
    has_error: bool,
    wrapped_valid: bool,
    wrapped: ParsedWrapped<'a>,
}

fn parse_outer_blob(blob: &[u8]) -> Result<ParsedOuterBlob<'_>, WireError> {
    let mut out = ParsedOuterBlob {
        has_error: false,
        wrapped_valid: true,
        wrapped: ParsedWrapped::default(),
    };
    visit_wire_fields(blob, |num, val| match (num, val) {
        (1, WireValue::Bytes(slice)) => {
            if out.wrapped_valid && parse_wrapped_into(slice, &mut out.wrapped).is_err() {
                out.wrapped_valid = false;
            }
            Ok(())
        }
        (1, _) => {
            out.wrapped_valid = false;
            Ok(())
        }
        (5, WireValue::Bytes(raw)) => {
            let s = std::str::from_utf8(raw).map_err(|_| WireError)?;
            out.has_error = !s.trim().is_empty();
            Ok(())
        }
        (5, _) => Err(WireError),
        _ => Ok(()),
    })?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelNameClass {
    Absent,
    Valid(String),
    RejectedUntrusted,
}

/// Filter out control characters, non-ASCII text, paths, emails, URLs, and credential prefixes
/// without maintaining a hardcoded public model-family dictionary (`M-8`).
fn is_safe_model_name(cleaned: &str) -> bool {
    if cleaned.is_empty()
        || cleaned.len() > MAX_MODEL_NAME_BYTES
        || !cleaned.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return false;
    }
    let lower = cleaned.to_ascii_lowercase();
    !cleaned.contains(['/', '\\', '@'])
        && !lower.contains("://")
        && !cleaned.contains("1//")
        && !cleaned.contains("ya29.")
        && !cleaned.contains("GOCSPX-")
        && !lower.contains("go-keyring-base64:")
        && !lower.starts_with("file:")
        && !lower.starts_with("unix:")
}

fn classify_model_name(raw: &str) -> ModelNameClass {
    if raw.trim().is_empty() {
        return ModelNameClass::Absent;
    }
    if raw.len() > MAX_MODEL_NAME_BYTES * 2 {
        return ModelNameClass::RejectedUntrusted;
    }
    let cleaned = terminal_text(raw);
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return ModelNameClass::Absent;
    }
    if !is_safe_model_name(&collapsed) {
        return ModelNameClass::RejectedUntrusted;
    }
    ModelNameClass::Valid(collapsed)
}

fn truncate_display_width(value: &str, max_cols: usize) -> (String, usize) {
    let full_w = UnicodeWidthStr::width(value);
    if full_w <= max_cols {
        return (value.to_string(), full_w);
    }
    if max_cols == 0 {
        return (String::new(), 0);
    }
    let budget = max_cols.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for g in UnicodeSegmentation::graphemes(value, true) {
        let gw = UnicodeWidthStr::width(g);
        if used.saturating_add(gw) > budget {
            break;
        }
        out.push_str(g);
        used += gw;
    }
    out.push('…');
    (out, used + 1)
}

fn step_timestamp(step_metadata: &[u8]) -> Option<i64> {
    let mut secs = None;
    visit_wire_fields(step_metadata, |num, val| match (num, val) {
        (1, WireValue::Bytes(inner)) => parse_timestamp_into(inner, &mut secs),
        (1, _) => Err(WireError),
        _ => Ok(()),
    })
    .ok()?;
    let secs = i64::try_from(secs?).ok()?;
    (secs > 0).then_some(secs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum StepStatusValue {
    #[default]
    Absent,
    Known(i64),
    InvalidType,
}

#[derive(Clone, Copy, Default)]
struct StepGenInfo {
    timestamp: Option<i64>,
    status: StepStatusValue,
}

fn is_tps_eligible_status(status: StatsCallStatus) -> bool {
    matches!(status, StatsCallStatus::Ok | StatsCallStatus::Cleared)
}

fn classify_step_status_from_flag(
    step_status: StepStatusValue,
    has_error: bool,
) -> StatsCallStatus {
    if has_error {
        return StatsCallStatus::Error;
    }
    match step_status {
        StepStatusValue::Known(3) => StatsCallStatus::Ok,
        StepStatusValue::Known(5) => StatsCallStatus::Cleared,
        StepStatusValue::Known(4 | 7) => StatsCallStatus::Error,
        StepStatusValue::Known(6) => StatsCallStatus::Canceled,
        StepStatusValue::Known(12) => StatsCallStatus::Interrupted,
        StepStatusValue::Known(1 | 2 | 8 | 9 | 11) => StatsCallStatus::Running,
        StepStatusValue::Absent | StepStatusValue::InvalidType | StepStatusValue::Known(_) => {
            StatsCallStatus::Unknown
        }
    }
}

fn decode_wrapped_timings(
    w: &ParsedWrapped<'_>,
    step_ok: bool,
) -> (Option<f64>, Option<f64>, Option<f64>) {
    if !w.present {
        return (None, None, None);
    }
    let ttft_seconds = w.ttft.as_positive_seconds();
    let streaming_seconds = w.streaming.as_positive_seconds();
    let duration_seconds = match (ttft_seconds, streaming_seconds) {
        (Some(t), Some(s)) if (t + s).is_finite() => Some(t + s),
        (Some(t), None) => Some(t),
        _ => None,
    };
    let output_tps = if step_ok && ttft_seconds.is_some() && matches!(w.retries, None | Some(0)) {
        match (w.has_usage && w.out_tok > 0, streaming_seconds) {
            (true, Some(ss)) if ss >= MIN_PERF_STREAMING_SECONDS => {
                let tps = w.out_tok as f64 / ss;
                (tps.is_finite() && tps > 0.0).then_some(tps)
            }
            _ => None,
        }
    } else {
        None
    };
    (ttft_seconds, duration_seconds, output_tps)
}

#[derive(Debug, Clone)]
struct PerfSample {
    model: String,
    timestamp_seconds: i64,
    ttft_seconds: f64,
    output_tps: f64,
}

fn build_generation_event(w: &ParsedWrapped<'_>, step_ts: Option<i64>) -> Option<GenerationEvent> {
    if !w.present || !w.has_usage {
        return None;
    }
    let model_id_cls = w
        .model_id
        .map(classify_model_name)
        .unwrap_or(ModelNameClass::Absent);
    let label_cls = w
        .label
        .map(classify_model_name)
        .unwrap_or(ModelNameClass::Absent);
    let uncached_input_tokens = w.sys_in.checked_add(w.raw_in)?;
    let generated = w.raw_in != 0 || w.out_tok != 0 || w.cached_tok != 0;
    let has_model = !matches!(model_id_cls, ModelNameClass::Absent)
        || !matches!(label_cls, ModelNameClass::Absent);
    if !generated && (!has_model || uncached_input_tokens == 0) {
        return None;
    }
    let embedded_ts = match w.embedded_ts {
        Some(raw) => {
            let s = i64::try_from(raw).ok()?;
            (s > 0).then_some(s)
        }
        None => None,
    };
    let timestamp_seconds = embedded_ts.or(step_ts)?;
    let total_tokens = uncached_input_tokens
        .checked_add(w.cached_tok)?
        .checked_add(w.out_tok)?;
    let model = match (label_cls, model_id_cls) {
        (ModelNameClass::Valid(lbl), _) => lbl,
        (_, ModelNameClass::Valid(mid)) => mid,
        _ => "Unknown".to_string(),
    };
    Some(GenerationEvent {
        model,
        uncached_input_tokens,
        output_tokens: w.out_tok,
        cached_tokens: w.cached_tok,
        total_tokens,
        timestamp_seconds,
    })
}

fn decode_live_record(
    source_key: &str,
    generation_idx: i64,
    blob: Option<&[u8]>,
    step_info: StepGenInfo,
    archived_override: Option<&GenerationEvent>,
) -> Option<InternalCallRecord> {
    let parsed_opt = blob.map(parse_outer_blob);
    let base_ev = match archived_override {
        Some(arch) => arch.clone(),
        None => {
            let parsed = parsed_opt.as_ref()?.as_ref().ok()?;
            if !parsed.wrapped_valid {
                return None;
            }
            build_generation_event(&parsed.wrapped, step_info.timestamp)?
        }
    };
    if jiff::Timestamp::from_second(base_ev.timestamp_seconds).is_err() {
        return None;
    }
    let (ttft_seconds, duration_seconds, output_tps, status) = match parsed_opt {
        Some(Ok(parsed)) => {
            let st = classify_step_status_from_flag(step_info.status, parsed.has_error);
            let (t, dur, tps) = if parsed.wrapped_valid {
                decode_wrapped_timings(&parsed.wrapped, is_tps_eligible_status(st))
            } else {
                (None, None, None)
            };
            (t, dur, tps, st)
        }
        Some(Err(_)) => (None, None, None, StatsCallStatus::Error),
        None => (None, None, None, StatsCallStatus::Archived),
    };
    Some(InternalCallRecord {
        source_key: source_key.to_string(),
        generation_idx,
        timestamp_seconds: base_ev.timestamp_seconds,
        model: base_ev.model,
        uncached_input_tokens: base_ev.uncached_input_tokens,
        cached_tokens: base_ev.cached_tokens,
        output_tokens: base_ev.output_tokens,
        total_tokens: base_ev.total_tokens,
        ttft_seconds,
        duration_seconds,
        output_tps,
        status,
    })
}

fn quantile_sorted(sorted: &[f64], q: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let pos = q * (n - 1) as f64;
    let lower = pos.floor() as usize;
    let upper = pos.ceil() as usize;
    if lower >= upper {
        sorted[lower]
    } else {
        let weight = pos - lower as f64;
        sorted[lower] + (sorted[upper] - sorted[lower]) * weight
    }
}

fn compute_quantiles(sorted: &[f64]) -> StatsQuantilesDto {
    let p10 = quantile_sorted(sorted, 0.10);
    let p50 = quantile_sorted(sorted, 0.50).max(p10);
    let p90 = quantile_sorted(sorted, 0.90).max(p50);
    StatsQuantilesDto { p10, p50, p90 }
}

fn build_performance_dto(
    mut ttft_samples: Vec<f64>,
    mut tps_samples: Vec<f64>,
    model_count: usize,
    source_count: usize,
) -> Option<StatsPerformanceDto> {
    if ttft_samples.is_empty() || ttft_samples.len() != tps_samples.len() {
        return None;
    }
    ttft_samples.sort_by(f64::total_cmp);
    tps_samples.sort_by(f64::total_cmp);
    Some(StatsPerformanceDto {
        sample_count: ttft_samples.len() as u64,
        model_count: model_count as u64,
        source_count: source_count as u64,
        ttft_seconds: compute_quantiles(&ttft_samples),
        output_tps: compute_quantiles(&tps_samples),
    })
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
    if value >= 999_950_000 {
        format!("{:.1}B ({exact})", value as f64 / 1_000_000_000.0)
    } else if value >= 999_950 {
        format!("{:.1}M ({exact})", value as f64 / 1_000_000.0)
    } else if value >= 1_000 {
        format!("{:.1}K ({exact})", value as f64 / 1_000.0)
    } else {
        exact
    }
}

fn format_short_tokens(value: u64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn classify_live_step_status(step_status: StepStatusValue, blob: &[u8]) -> StatsCallStatus {
        let has_error = !matches!(parse_outer_blob(blob), Ok(ref p) if !p.has_error);
        classify_step_status_from_flag(step_status, has_error)
    }

    fn decode_generation_event(blob: &[u8], step_ts: Option<i64>) -> Option<GenerationEvent> {
        let parsed = parse_outer_blob(blob).ok()?;
        if !parsed.wrapped_valid {
            return None;
        }
        build_generation_event(&parsed.wrapped, step_ts)
    }

    fn vi(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let next = (value & 0x7f) as u8;
            value >>= 7;
            bytes.push(if value == 0 { next } else { next | 0x80 });
            if value == 0 {
                return bytes;
            }
        }
    }

    fn pb_varint(number: u32, value: u64) -> Vec<u8> {
        [vi(u64::from(number) << 3), vi(value)].concat()
    }

    fn pb_bytes(number: u32, value: &[u8]) -> Vec<u8> {
        [
            vi((u64::from(number) << 3) | 2),
            vi(value.len() as u64),
            value.to_vec(),
        ]
        .concat()
    }

    fn make_gen_blob(
        sys_in: u64,
        user_in: u64,
        out_tok: u64,
        cached_tok: u64,
        embedded_ts: Option<u64>,
        model_id: &str,
        label: Option<&str>,
    ) -> Vec<u8> {
        let mut usage = Vec::new();
        usage.extend(pb_varint(1, sys_in));
        usage.extend(pb_varint(2, user_in));
        usage.extend(pb_varint(3, out_tok));
        usage.extend(pb_varint(5, cached_tok));

        let mut wrapped = pb_bytes(4, &usage);
        if let Some(ts) = embedded_ts {
            let ts_msg = pb_varint(1, ts);
            let timing = pb_bytes(4, &ts_msg);
            wrapped.extend(pb_bytes(9, &timing));
        }
        if !model_id.is_empty() {
            wrapped.extend(pb_bytes(19, model_id.as_bytes()));
        }
        if let Some(lbl) = label {
            wrapped.extend(pb_bytes(21, lbl.as_bytes()));
        }
        pb_bytes(1, &wrapped)
    }

    fn open_archive_db(app_dir: &Path, with_pk: bool) -> Connection {
        let conn = Connection::open(app_dir.join("token_usage_archive.db")).unwrap();
        let pk = if with_pk {
            ", PRIMARY KEY (source_key, generation_idx, ordinal)"
        } else {
            ""
        };
        conn.execute_batch(&format!(
            "CREATE TABLE archived_generations (
                source_key TEXT, generation_idx INTEGER, ordinal INTEGER,
                model TEXT, input_tokens TEXT, output_tokens TEXT, cached_tokens TEXT,
                total_tokens TEXT, timestamp_seconds INTEGER, valid INTEGER, oversized INTEGER{pk}
             );"
        ))
        .unwrap();
        conn
    }

    #[test]
    fn compact_token_formatting_handles_rounding_boundaries_and_commas() {
        assert_eq!(format_compact_tokens(0), "0");
        assert_eq!(format_compact_tokens(999), "999");
        assert_eq!(format_compact_tokens(1_000), "1.0K (1,000)");
        assert_eq!(format_compact_tokens(999_949), "999.9K (999,949)");
        assert_eq!(format_compact_tokens(999_950), "1.0M (999,950)");
        assert_eq!(format_compact_tokens(241_693_282), "241.7M (241,693,282)");
        assert_eq!(format_compact_tokens(999_950_000), "1.0B (999,950,000)");
    }

    #[test]
    fn date_range_resolution_validates_strict_ymd_and_rejects_inverted_bounds_without_echo() {
        let today: jiff::civil::Date = "2026-11-17".parse().unwrap();

        let bad_date = StatsArgs {
            source: Some(CliStatsSource::Cli),
            range: None,
            date: Some("1//0gSUPER_SECRET_DATE_TOKEN".into()),
            from: None,
            to: None,
            recent: None,
            watch: None,
        };
        let err = resolve_stats_range_spec(&bad_date, today).unwrap_err();
        assert_eq!(err.exit_code.as_i32(), 2);
        assert!(!err.message.contains("SUPER_SECRET_DATE_TOKEN"));

        // Reject non-zero-padded or compact dates
        for invalid in ["2026-1-7", "20261117", "2026-02-29"] {
            let args = StatsArgs {
                source: Some(CliStatsSource::Cli),
                range: None,
                date: Some(invalid.into()),
                from: None,
                to: None,
                recent: None,
                watch: None,
            };
            assert!(resolve_stats_range_spec(&args, today).is_err());
        }

        // Inverted `--from > --to` returns exit code 2
        let inverted = StatsArgs {
            source: Some(CliStatsSource::Cli),
            range: None,
            date: None,
            from: Some("2026-11-18".into()),
            to: Some("2026-11-17".into()),
            recent: None,
            watch: None,
        };
        let inv_err = resolve_stats_range_spec(&inverted, today).unwrap_err();
        assert_eq!(inv_err.exit_code.as_i32(), 2);

        // Omitting `--to` defaults to `today`
        let open_to = StatsArgs {
            source: Some(CliStatsSource::Cli),
            range: None,
            date: None,
            from: Some("2026-10-01".into()),
            to: None,
            recent: None,
            watch: None,
        };
        let resolved = resolve_stats_range_spec(&open_to, today).unwrap();
        assert_eq!(resolved.start_date().unwrap().to_string(), "2026-10-01");
        assert_eq!(resolved.end_date().unwrap().to_string(), "2026-11-17");

        // `--range all`: unbounded `AllTime` preset (`start_date`/`end_date` = `None`, dynamic observed span)
        let parsed_all = crate::cli::args::parse_cli_stats_range("all").unwrap();
        let all_spec = resolve_stats_range_spec(
            &StatsArgs {
                source: Some(CliStatsSource::All),
                range: Some(parsed_all),
                date: None,
                from: None,
                to: None,
                recent: None,
                watch: None,
            },
            today,
        )
        .unwrap();
        assert_eq!(all_spec, StatsRangeSpec::AllTime);
        assert!(all_spec.start_date().is_none());
        assert!(all_spec.end_date().is_none());
        assert_eq!(all_spec.human_label(), "all");
        let empty_all_dto = serde_json::to_value(all_spec.to_dto()).unwrap();
        assert_eq!(empty_all_dto["kind"], "preset");
        assert_eq!(empty_all_dto["preset"], "all");
        assert!(empty_all_dto["from"].is_null());
        assert!(empty_all_dto["to"].is_null());
        let span_d1: jiff::civil::Date = "2026-09-03".parse().unwrap();
        assert_eq!(
            all_spec.human_label_with_observed(Some((span_d1, today))),
            "all (2026-09-03 .. 2026-11-17)"
        );
        assert_eq!(
            all_spec.human_label_with_observed(Some((today, today))),
            "all (2026-11-17)"
        );

        // Scheme A `<N>d` natural-day resolution (`1 <= N <= 36500`, inclusive of `today`):
        // - `1d` == `today` (`2026-11-17`)
        // - `2d` == `2026-11-16 .. 2026-11-17`
        // - `3d` == `2026-11-15 .. 2026-11-17`
        // - `14d` == `2026-11-04 .. 2026-11-17`
        for (raw, exp_from, exp_to, exp_human, exp_preset) in [
            (
                "today",
                "2026-11-17",
                "2026-11-17",
                "today (2026-11-17)",
                "today",
            ),
            (
                "yesterday",
                "2026-11-16",
                "2026-11-16",
                "yesterday (2026-11-16)",
                "yesterday",
            ),
            ("1d", "2026-11-17", "2026-11-17", "1d (2026-11-17)", "1d"),
            (
                "2d",
                "2026-11-16",
                "2026-11-17",
                "2d (2026-11-16 .. 2026-11-17)",
                "2d",
            ),
            (
                "3d",
                "2026-11-15",
                "2026-11-17",
                "3d (2026-11-15 .. 2026-11-17)",
                "3d",
            ),
            (
                "14d",
                "2026-11-04",
                "2026-11-17",
                "14d (2026-11-04 .. 2026-11-17)",
                "14d",
            ),
            (
                "365d",
                "2025-11-18",
                "2026-11-17",
                "365d (2025-11-18 .. 2026-11-17)",
                "365d",
            ),
        ] {
            let parsed = crate::cli::args::parse_cli_stats_range(raw).unwrap();
            let spec = resolve_stats_range_spec(
                &StatsArgs {
                    source: Some(CliStatsSource::Cli),
                    range: Some(parsed),
                    date: None,
                    from: None,
                    to: None,
                    recent: None,
                    watch: None,
                },
                today,
            )
            .unwrap();
            assert_eq!(spec.start_date().unwrap().to_string(), exp_from);
            assert_eq!(spec.end_date().unwrap().to_string(), exp_to);
            assert_eq!(spec.human_label(), exp_human);
            let dto_val = serde_json::to_value(spec.to_dto()).unwrap();
            assert_eq!(dto_val["preset"], exp_preset);
        }

        for bad_range in ["", "0d", "03d", "-3d", "+3d", "36501d", "7w", "nope"] {
            assert!(
                crate::cli::args::parse_cli_stats_range(bad_range).is_err(),
                "expected {bad_range:?} to be rejected"
            );
        }
    }

    #[test]
    fn synthetic_sqlite_stats_aggregates_tokens_dedupes_archive_and_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        let app_conv = home.join(".gemini/antigravity/conversations");
        fs::create_dir_all(&cli_conv).unwrap();
        fs::create_dir_all(&app_conv).unwrap();

        let tz = jiff::tz::TimeZone::UTC;
        let now = "2026-11-17T18:34:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(tz.clone());
        let ts_today = "2026-11-17T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;
        let ts_yesterday = "2026-11-16T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;

        // 1. Populate CLI conversation DB with 12 generations using embedded timestamp,
        // 1 generation relying on `steps.metadata` fallback timestamp, and 1 yesterday generation.
        let cli_db_path = cli_conv.join("conv1.db");
        let cli_conn = Connection::open(&cli_db_path).unwrap();
        cli_conn
            .execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();

        for i in 1..=12_u64 {
            let out_tok = if i <= 6 { 200 * i } else { 400 * i };
            let step_meta = pb_bytes(1, &pb_varint(1, ts_today + i));
            cli_conn
                .execute(
                    "INSERT INTO steps VALUES (?1, 15, ?2)",
                    rusqlite::params![i as i64, step_meta],
                )
                .unwrap();
            let blob = make_gen_blob(
                100,
                900,
                out_tok,
                4000,
                Some(ts_today + i),
                "gemini-4-carbon-high",
                Some("Gemini 4 Carbon (High)"),
            );
            cli_conn
                .execute(
                    "INSERT INTO gen_metadata VALUES (?1, ?2)",
                    rusqlite::params![i as i64, blob],
                )
                .unwrap();
        }

        // Generation without embedded timing field: falls back cleanly to `steps.metadata` timestamp!
        let step_meta_fallback = pb_bytes(1, &pb_varint(1, ts_today + 50));
        cli_conn
            .execute(
                "INSERT INTO steps VALUES (100, 15, ?1)",
                rusqlite::params![step_meta_fallback],
            )
            .unwrap();
        let fallback_blob = make_gen_blob(
            50,
            150,
            500,
            800,
            None,
            "claude-sonnet-4-6",
            Some("Claude Sonnet 4.6"),
        );
        cli_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (100, ?1)",
                rusqlite::params![fallback_blob],
            )
            .unwrap();

        // Yesterday generation: excluded from `today`, included in `3d`
        let step_meta_yest = pb_bytes(1, &pb_varint(1, ts_yesterday));
        cli_conn
            .execute(
                "INSERT INTO steps VALUES (200, 15, ?1)",
                rusqlite::params![step_meta_yest],
            )
            .unwrap();
        let yest_blob = make_gen_blob(
            10,
            90,
            300,
            500,
            Some(ts_yesterday),
            "gemini-4-carbon-high",
            Some("Gemini 4 Carbon (High)"),
        );
        cli_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (200, ?1)",
                rusqlite::params![yest_blob],
            )
            .unwrap();
        drop(cli_conn);

        // Place a symlink `.db` in CLI conversations pointing to an external DB — MUST be skipped!
        let ext_db = tmp.path().join("external.db");
        let ext_conn = Connection::open(&ext_db).unwrap();
        ext_conn
            .execute_batch("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);")
            .unwrap();
        ext_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (1, ?1)",
                rusqlite::params![make_gen_blob(
                    999_999,
                    999_999,
                    999_999,
                    0,
                    Some(ts_today),
                    "evil-symlink-model",
                    None
                )],
            )
            .unwrap();
        drop(ext_conn);
        std::os::unix::fs::symlink(&ext_db, cli_conv.join("symlinked.db")).unwrap();

        // 2. Populate App live DB + `token_usage_archive.db` with overlapping `(source_key, generation_idx = 7)`
        let app_db_path = app_conv.join("app1.db");
        let app_conn = Connection::open(&app_db_path).unwrap();
        app_conn
            .execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
        let app_blob = make_gen_blob(
            200,
            300,
            40,
            500,
            Some(ts_today + 100),
            "gemini-app-model",
            Some("Gemini App Model"),
        );
        app_conn
            .execute("INSERT INTO steps VALUES (1, 15, NULL)", [])
            .unwrap();
        app_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (7, ?1)",
                rusqlite::params![app_blob],
            )
            .unwrap();
        drop(app_conn);

        let archive_path = home.join(".gemini/antigravity/token_usage_archive.db");
        let arch_conn = Connection::open(&archive_path).unwrap();
        arch_conn
            .execute_batch(
                "CREATE TABLE archived_sources (source_key TEXT PRIMARY KEY, archived_at INTEGER NOT NULL, generation_count INTEGER NOT NULL);
                 CREATE TABLE archived_generations (
                    source_key TEXT NOT NULL,
                    generation_idx INTEGER NOT NULL,
                    ordinal INTEGER NOT NULL,
                    model TEXT,
                    input_tokens TEXT,
                    output_tokens TEXT,
                    cached_tokens TEXT,
                    total_tokens TEXT,
                    timestamp_seconds INTEGER,
                    valid INTEGER NOT NULL,
                    oversized INTEGER NOT NULL,
                    PRIMARY KEY (source_key, generation_idx)
                 );",
            )
            .unwrap();
        arch_conn
            .execute(
                "INSERT INTO archived_sources VALUES ('antigravity/conversations/app1.db', 1, 1)",
                [],
            )
            .unwrap();
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity/conversations/app1.db', 7, 0, 'Gemini App Model', '500', '40', '500', '1040', ?1, 1, 0)",
                rusqlite::params![(ts_today + 100) as i64],
            )
            .unwrap();
        // Also insert an archived CLI entry into archive.db to verify `--source app` ignores `antigravity-cli/*`!
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity-cli/conversations/conv1.db', 1, 0, 'Gemini 4 Carbon (High)', '1000', '200', '4000', '5200', ?1, 1, 0)",
                rusqlite::params![(ts_today + 1) as i64],
            )
            .unwrap();
        drop(arch_conn);

        let today_spec = StatsRangeSpec::Preset {
            preset: StatsPresetRange::Today,
            from: now.date(),
            to: now.date(),
        };

        // Verify `--source cli`
        let cli_stats = collect_token_stats_at(&home, StatsSource::Cli, &today_spec, &now);
        assert_eq!(cli_stats.databases_scanned, 1);
        assert_eq!(cli_stats.summary.request_count, 13); // 12 embedded-ts + 1 step-ts fallback today (yesterday & symlink excluded!)
        assert_eq!(cli_stats.models.len(), 2);
        assert_eq!(cli_stats.models[0].model, "Gemini 4 Carbon (High)");
        assert_eq!(cli_stats.models[1].model, "Claude Sonnet 4.6");

        let human = cli_stats.render_human_for_width(None);
        assert!(human.contains("Source : cli (~/.gemini/antigravity-cli) · 1 db(s)"));
        assert!(human.contains("Range  : today (2026-11-17)"));
        assert!(human.contains("Total input        :"));
        assert!(human.contains("Cache hit          :"));
        assert!(human.contains("TTFT (P10/P50/P90) : —"));
        assert!(human.contains("TPS (P10/P50/P90) : —"));
        assert!(!human.contains("evil-symlink-model"));

        // Verify `--source app` deduplicates `(antigravity/conversations/app1.db, 7)` AND excludes `antigravity-cli/*` from archive
        let app_stats = collect_token_stats_at(&home, StatsSource::App, &today_spec, &now);
        assert_eq!(app_stats.databases_scanned, 1);
        assert_eq!(app_stats.summary.request_count, 1);
        assert_eq!(app_stats.summary.uncached_input_tokens, 500);
        assert_eq!(app_stats.summary.cached_input_tokens, 500);
        assert_eq!(app_stats.summary.total_output_tokens, 40);

        // Verify `--source all` combines both and deduplicates archive vs live for both cli and app!
        let all_stats = collect_token_stats_at(&home, StatsSource::All, &today_spec, &now);
        assert_eq!(all_stats.databases_scanned, 2);
        assert_eq!(all_stats.summary.request_count, 14); // 13 cli + 1 app (zero duplicate counting!)
    }

    #[test]
    fn synthetic_protobuf_merge_last_one_wins_model_dedup_and_wide_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        let app_dir = home.join(".gemini/antigravity");
        fs::create_dir_all(&cli_conv).unwrap();
        fs::create_dir_all(&app_dir).unwrap();

        let tz = jiff::tz::TimeZone::UTC;
        let now = "2026-11-17T18:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(tz);
        let ts = "2026-11-17T10:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;

        // 1. Corrupt trailing wire tag after valid fields MUST be rejected
        let mut corrupt_blob = make_gen_blob(10, 20, 30, 0, Some(ts), "m1", Some("Model One"));
        corrupt_blob.push(0x80); // unterminated varint
        assert!(decode_generation_event(&corrupt_blob, None).is_none());

        // 2. Concatenated `usage` (first fragment `out=0`, second fragment `out=500`) + `"Model\nOne"` vs `"Model One"`
        let db_path = cli_conv.join("merge.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();

        let timing = pb_bytes(4, &pb_varint(1, ts));
        let wrapped_concat = [
            pb_bytes(4, &[pb_varint(2, 100), pb_varint(3, 0)].concat()),
            pb_bytes(4, &pb_varint(3, 500)),
            pb_bytes(9, &timing),
            pb_bytes(21, b"Gemini\n2.5\tPro"),
        ]
        .concat();
        conn.execute(
            "INSERT INTO steps VALUES (1, 15, ?1)",
            rusqlite::params![pb_bytes(1, &pb_varint(1, ts))],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO gen_metadata VALUES (1, ?1)",
            rusqlite::params![pb_bytes(1, &wrapped_concat)],
        )
        .unwrap();

        let second_blob = make_gen_blob(
            0,
            100,
            300,
            0,
            Some(ts + 1),
            "gemini-2.5-pro",
            Some("Gemini 2.5 Pro"),
        );
        conn.execute(
            "INSERT INTO steps VALUES (2, 15, ?1)",
            rusqlite::params![pb_bytes(1, &pb_varint(1, ts + 1))],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO gen_metadata VALUES (2, ?1)",
            rusqlite::params![second_blob],
        )
        .unwrap();

        // Long valid public model name (> 48 cols) exercises column width truncation (`…`)
        let long_model_name =
            "Gemini 4 Experimental Preview Ultra Thinking Carbon (XHigh, Extended)";
        let wide_blob = make_gen_blob(
            0,
            50,
            25,
            0,
            Some(ts + 2),
            "gemini-4-experimental-preview-ultra",
            Some(long_model_name),
        );
        conn.execute("INSERT INTO steps VALUES (3, 15, NULL)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO gen_metadata VALUES (3, ?1)",
            rusqlite::params![wide_blob],
        )
        .unwrap();
        drop(conn);

        // Archive row with mismatched `total_tokens` column & unrelated `antigravity-insiders/*` row
        let arch_conn = Connection::open(app_dir.join("token_usage_archive.db")).unwrap();
        arch_conn
            .execute_batch(
                "CREATE TABLE archived_generations (
                    source_key TEXT NOT NULL,
                    generation_idx INTEGER NOT NULL,
                    ordinal INTEGER NOT NULL,
                    model TEXT,
                    input_tokens TEXT,
                    output_tokens TEXT,
                    cached_tokens TEXT,
                    total_tokens TEXT,
                    timestamp_seconds INTEGER,
                    valid INTEGER NOT NULL,
                    oversized INTEGER NOT NULL,
                    PRIMARY KEY (source_key, generation_idx)
                 );",
            )
            .unwrap();
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity/conversations/old.db', 1, 0, 'Gemini\t2.5 Pro', '200', '50', '100', '999999', ?1, 1, 0)",
                rusqlite::params![ts as i64],
            )
            .unwrap();
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity-insiders/conversations/ignore.db', 1, 0, 'Gemini 4', '999', '999', '999', '2997', ?1, 1, 0)",
                rusqlite::params![ts as i64],
            )
            .unwrap();
        drop(arch_conn);

        let spec = StatsRangeSpec::SingleDate { date: now.date() };
        let stats = collect_token_stats_at(&home, StatsSource::All, &spec, &now);
        assert_eq!(stats.databases_scanned, 2); // `merge.db` + `antigravity/conversations/old.db` (`insiders` excluded!)
        assert_eq!(stats.summary.total_output_tokens, 500 + 300 + 25 + 50);
        // `"Gemini\n2.5\tPro"`, `"Gemini 2.5 Pro"`, and `"Gemini\t2.5 Pro"` MUST all merge into a single `"Gemini 2.5 Pro"` row!
        let model_one_rows: Vec<_> = stats
            .models
            .iter()
            .filter(|m| m.model == "Gemini 2.5 Pro")
            .collect();
        assert_eq!(model_one_rows.len(), 1);
        assert_eq!(model_one_rows[0].request_count, 3);
        assert_eq!(
            model_one_rows[0].total_tokens,
            model_one_rows[0].uncached_input_tokens
                + model_one_rows[0].cached_input_tokens
                + model_one_rows[0].output_tokens
        );

        let rendered = stats.render_human();
        assert!(rendered.contains("…"));
        for line in rendered.lines().skip(7) {
            assert!(
                UnicodeWidthStr::width(line) <= 120,
                "Human table line exceeded expected width: {line}"
            );
        }
    }

    #[test]
    fn synthetic_dst_natural_day_boundaries_transition_cleanly_at_local_midnight() {
        let Ok(ny_tz) = jiff::tz::TimeZone::get("America/New_York") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&cli_conv).unwrap();

        // 2026-11-01 is Fall-Back DST day in America/New_York (25-hour local day: 04:00:00Z ..= 2026-11-02T04:59:59Z)
        let conn = Connection::open(cli_conv.join("dst.db")).unwrap();
        conn.execute_batch("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);")
            .unwrap();
        let instants = [
            ("2026-11-01T03:59:59Z", 10_u64), // 2026-10-31 23:59:59 EDT -> excluded
            ("2026-11-01T04:00:00Z", 20_u64), // 2026-11-01 00:00:00 EDT -> included
            ("2026-11-01T05:30:00Z", 30_u64), // 2026-11-01 01:30:00 EDT -> included
            ("2026-11-01T06:30:00Z", 40_u64), // 2026-11-01 01:30:00 EST -> included
            ("2026-11-02T04:59:59Z", 50_u64), // 2026-11-01 23:59:59 EST -> included
            ("2026-11-02T05:00:00Z", 60_u64), // 2026-11-02 00:00:00 EST -> excluded
        ];
        for (idx, (iso, out_tok)) in instants.iter().enumerate() {
            let secs = iso.parse::<jiff::Timestamp>().unwrap().as_second() as u64;
            let blob = make_gen_blob(0, 100, *out_tok, 0, Some(secs), "m-dst", None);
            conn.execute(
                "INSERT INTO gen_metadata VALUES (?1, ?2)",
                rusqlite::params![(idx + 1) as i64, blob],
            )
            .unwrap();
        }
        drop(conn);

        let now = "2026-11-01T15:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(ny_tz);
        let spec = StatsRangeSpec::SingleDate {
            date: "2026-11-01".parse().unwrap(),
        };
        let stats = collect_token_stats_at(&home, StatsSource::Cli, &spec, &now);
        assert_eq!(stats.summary.request_count, 4);
        assert_eq!(stats.summary.total_output_tokens, 20 + 30 + 40 + 50);
    }

    #[test]
    fn closed_wal_db_and_live_wal_db_produce_zero_companion_writes_or_mutations() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&cli_conv).unwrap();

        let ts = "2026-11-17T10:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;
        let now = "2026-11-17T18:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC);
        let spec = StatsRangeSpec::SingleDate { date: now.date() };

        // 1. Create a WAL-mode database and cleanly close the writer so ONLY `closed_wal.db` remains in `conversations/`
        let closed_wal_db = cli_conv.join("closed_wal.db");
        let wconn = Connection::open(&closed_wal_db).unwrap();
        wconn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
        wconn
            .execute(
                "INSERT INTO gen_metadata VALUES (1, ?1)",
                rusqlite::params![make_gen_blob(
                    10,
                    90,
                    25,
                    0,
                    Some(ts),
                    "m-wal",
                    Some("WAL Model")
                )],
            )
            .unwrap();
        drop(wconn);

        assert!(!cli_conv.join("closed_wal.db-wal").exists());
        assert!(!cli_conv.join("closed_wal.db-shm").exists());
        let before_bytes = fs::read(&closed_wal_db).unwrap();

        let stats = collect_token_stats_at(&home, StatsSource::Cli, &spec, &now);
        assert_eq!(stats.databases_scanned, 1);
        assert_eq!(stats.unreadable_databases, 0);
        assert_eq!(stats.summary.request_count, 1);
        assert_eq!(stats.summary.total_output_tokens, 25);

        // Zero `-wal` or `-shm` companion files created, and main `.db` bytes untouched!
        assert!(
            !cli_conv.join("closed_wal.db-wal").exists(),
            "stats must NEVER create -wal companion file on closed WAL database"
        );
        assert!(
            !cli_conv.join("closed_wal.db-shm").exists(),
            "stats must NEVER create -shm companion file on closed WAL database"
        );
        assert_eq!(fs::read(&closed_wal_db).unwrap(), before_bytes);

        // 2. Also test orphaned `-wal` WITHOUT `-shm` (simulated crashed writer): reads WAL frames with zero `-shm` creation!
        let orphan_db = cli_conv.join("orphan_wal.db");
        let oconn = Connection::open(&orphan_db).unwrap();
        oconn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
        oconn
            .execute(
                "INSERT INTO gen_metadata VALUES (1, ?1)",
                rusqlite::params![make_gen_blob(5, 45, 75, 0, Some(ts), "m-orphan", None)],
            )
            .unwrap();
        // Copy `.db` and `-wal` without `-shm` into a second clean directory to simulate post-crash state
        let crash_home = tmp.path().join("crash_home");
        let crash_conv = crash_home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&crash_conv).unwrap();
        fs::copy(&orphan_db, crash_conv.join("crashed.db")).unwrap();
        fs::copy(
            cli_conv.join("orphan_wal.db-wal"),
            crash_conv.join("crashed.db-wal"),
        )
        .unwrap();
        drop(oconn);

        assert!(!crash_conv.join("crashed.db-shm").exists());
        let crash_stats = collect_token_stats_at(&crash_home, StatsSource::Cli, &spec, &now);
        assert_eq!(crash_stats.databases_scanned, 1);
        assert_eq!(crash_stats.summary.request_count, 1);
        assert_eq!(crash_stats.summary.total_output_tokens, 75);
        assert!(
            !crash_conv.join("crashed.db-shm").exists(),
            "stats must NEVER create -shm when reading orphaned -wal"
        );
    }

    #[test]
    fn invalid_archive_falls_back_to_live_and_null_total_tokens_still_recomputes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let app_conv = home.join(".gemini/antigravity/conversations");
        fs::create_dir_all(&app_conv).unwrap();

        let ts = "2026-11-17T11:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;
        let now = "2026-11-17T18:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC);
        let spec = StatsRangeSpec::SingleDate { date: now.date() };

        // Live `app_live.db` has valid generation `idx = 1` (output = 120)
        let live_conn = Connection::open(app_conv.join("app_live.db")).unwrap();
        live_conn
            .execute_batch("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);")
            .unwrap();
        live_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (1, ?1)",
                rusqlite::params![make_gen_blob(
                    10,
                    90,
                    120,
                    200,
                    Some(ts),
                    "m-live",
                    Some("Live Fallback Model")
                )],
            )
            .unwrap();
        drop(live_conn);

        // Archive has:
        // (a) INVALID row (`valid = 0`) for `('antigravity/conversations/app_live.db', 1)` -> MUST NOT shadow valid live row!
        // (b) VALID row for `('antigravity/conversations/archived_only.db', 2)` with `total_tokens = NULL` -> MUST still recompute!
        let arch_conn = open_archive_db(&home.join(".gemini/antigravity"), true);
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity/conversations/app_live.db', 1, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0)",
                [],
            )
            .unwrap();
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity/conversations/archived_only.db', 2, 0, 'Archived Model', '300', '80', '100', NULL, ?1, 1, 0)",
                rusqlite::params![ts as i64],
            )
            .unwrap();
        drop(arch_conn);

        let stats = collect_token_stats_at(&home, StatsSource::App, &spec, &now);
        assert_eq!(stats.databases_scanned, 2);
        assert_eq!(stats.generations_scanned, 2); // Unique count: 1 from live + 1 from archive
        assert_eq!(stats.summary.request_count, 2);
        assert_eq!(stats.summary.total_output_tokens, 120 + 80);
        assert_eq!(stats.summary.uncached_input_tokens, 100 + 300);
        assert_eq!(stats.summary.cached_input_tokens, 200 + 100);
    }

    #[test]
    fn model_name_filter_allows_new_models_and_redacts_secrets_and_symlink_home_errors() {
        let ts = "2026-11-17T10:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;

        // Corrupt UTF-8 in label fails the record cleanly.
        let timing = pb_bytes(4, &pb_varint(1, ts));
        let bad_utf8_label = [
            pb_bytes(4, &pb_varint(2, 50)),
            pb_bytes(9, &timing),
            pb_bytes(19, b"valid-fallback-id"),
            pb_bytes(21, &[0xff, 0xfe]),
        ]
        .concat();
        assert!(decode_generation_event(&pb_bytes(1, &bad_utf8_label), None).is_none());

        // Safe public & future upstream model names pass through without a hardcoded dictionary.
        for valid in [
            "Gemini 4 Carbon (High)",
            "Gemini 5 Quantum (Ultra)",
            "gpt-oss-120b-medium",
            "MODEL_PLACEHOLDER_M18",
            "Nova-7-Pro",
        ] {
            let blob = make_gen_blob(10, 20, 30, 0, Some(ts), valid, Some(valid));
            assert_eq!(decode_generation_event(&blob, None).unwrap().model, valid);
        }

        // Paths, emails, URLs, non-ASCII, and credential prefixes map to `"Unknown"`.
        for sensitive in [
            "alice@example.com",
            "/home/alice/.gemini/secret.db",
            "fixtures/private.db",
            "C:\\Users\\alice\\token",
            "https://example.com/oauth?code=4/abc",
            "1//0gSuperSecretRefreshTokenValue",
            "ya29.a0AfH6SMBxSecretAccessToken",
            "GOCSPX-SuperSecretClientValue",
            "go-keyring-base64:eyJ0b2tlbiI6MTIzfQ",
            "file:/tmp/secret-path.db",
            "unix:/run/user/1000/bus",
            "本地模型说明",
        ] {
            let blob = make_gen_blob(10, 20, 30, 0, Some(ts), sensitive, Some(sensitive));
            assert_eq!(
                decode_generation_event(&blob, None).unwrap().model,
                "Unknown",
                "leaked untrusted model string: {sensitive}"
            );
        }

        // Symlinked `home_dir` succeeds with identical stats; dangling `home_dir` never echoes paths.
        let tmp = tempfile::tempdir().unwrap();
        let real_home = tmp.path().join("real_secret_home_dir_name");
        let real_conv = real_home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&real_conv).unwrap();
        let db_conn = Connection::open(real_conv.join("session.db")).unwrap();
        db_conn
            .execute_batch("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);")
            .unwrap();
        db_conn
            .execute(
                "INSERT INTO gen_metadata (idx, data) VALUES (1, ?1)",
                rusqlite::params![make_gen_blob(
                    10,
                    20,
                    30,
                    0,
                    Some(ts),
                    "gemini-2.5-pro",
                    None
                )],
            )
            .unwrap();
        drop(db_conn);

        let sym_home = tmp.path().join("sym_home_secret_name");
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();
        let stats_args = StatsArgs {
            source: Some(CliStatsSource::Cli),
            range: Some(CliStatsRange::All),
            date: None,
            from: None,
            to: None,
            recent: None,
            watch: None,
        };
        let real_stats = collect_token_stats(
            &HeadlessPaths::with_explicit(real_home, tmp.path().join("d"), tmp.path().join("c")),
            &stats_args,
        )
        .unwrap();
        let sym_stats = collect_token_stats(
            &HeadlessPaths::with_explicit(sym_home, tmp.path().join("d"), tmp.path().join("c")),
            &stats_args,
        )
        .unwrap();
        assert_eq!(sym_stats.databases_scanned, 1);
        assert_eq!(
            serde_json::to_value(&sym_stats.summary).unwrap(),
            serde_json::to_value(&real_stats.summary).unwrap()
        );

        let dangling_home = tmp.path().join("dangling_home_secret_name");
        std::os::unix::fs::symlink(tmp.path().join("missing_secret_target"), &dangling_home)
            .unwrap();
        let err = collect_token_stats(
            &HeadlessPaths::with_explicit(
                dangling_home,
                tmp.path().join("d"),
                tmp.path().join("c"),
            ),
            &stats_args,
        )
        .unwrap_err();
        assert!(!err.message.contains("dangling_home_secret_name"));
        assert!(!err.message.contains("missing_secret_target"));
    }

    #[test]
    fn snapshot_retry_reopens_on_source_change_and_fails_immediately_on_static_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("changing.db");
        {
            let wconn = Connection::open(&db_path).unwrap();
            wconn
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER);
                     INSERT INTO items VALUES (1, 88);",
                )
                .unwrap();
        }

        // Source mutation mid-scan triggers bounded retry and reads updated snapshot.
        let mut calls = 0usize;
        let outcome = scan_sqlite_with_retry(&db_path, |conn| {
            calls += 1;
            let sum: i64 = conn.query_row("SELECT SUM(val) FROM items", [], |r| r.get(0))?;
            if calls == 1 {
                let live_w = Connection::open(&db_path).unwrap();
                live_w
                    .execute("INSERT INTO items VALUES (2, 12)", [])
                    .unwrap();
            }
            Ok(sum)
        });
        assert!(matches!(outcome, RetryScanOutcome::Scanned(100)));
        assert_eq!(calls, 2);

        // Static unchanged DB returning `SQLITE_CORRUPT` fails on attempt 0 without retry spin.
        let mut static_calls = 0usize;
        let static_res: RetryScanOutcome<()> = scan_sqlite_with_retry(&db_path, |_| {
            static_calls += 1;
            Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code: rusqlite::ErrorCode::DatabaseCorrupt,
                    extended_code: rusqlite::ffi::SQLITE_CORRUPT,
                },
                None,
            ))
        });
        assert!(matches!(static_res, RetryScanOutcome::Unreadable));
        assert_eq!(static_calls, 1);

        // Percent-encoding handles spaces, `#`, `?`, and `%` in closed DB paths.
        let special_db = tmp.path().join("conv #1?a%20b.db");
        {
            let c = Connection::open(&special_db).unwrap();
            c.execute_batch("CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (7);")
                .unwrap();
        }
        let sp = scan_sqlite_with_retry(&special_db, |c| {
            c.query_row("SELECT v FROM t", [], |r| r.get::<_, i64>(0))
        });
        assert!(matches!(sp, RetryScanOutcome::Scanned(7)));
    }

    #[test]
    fn performance_quantiles_filter_retries_short_streams_and_archived_live_timings() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        let app_conv = home.join(".gemini/antigravity/conversations");
        fs::create_dir_all(&cli_conv).unwrap();
        fs::create_dir_all(&app_conv).unwrap();

        let tz = jiff::tz::TimeZone::UTC;
        let now = "2026-11-18T16:45:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(tz);
        let ts_today = "2026-11-18T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;
        let ts_old = "2026-11-01T12:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second() as u64;

        let make_perf_blob = |out_tok: u64,
                              ttft_ms: u64,
                              stream_ms: u64,
                              retries: Option<u64>,
                              ts: u64,
                              label: &str|
         -> Vec<u8> {
            let usage = [
                pb_varint(1, 500),
                pb_varint(2, 1_500),
                pb_varint(3, out_tok),
                pb_varint(5, 8_000),
            ]
            .concat();
            let ttft_dur = [
                pb_varint(1, ttft_ms / 1000),
                pb_varint(2, (ttft_ms % 1000) * 1_000_000),
            ]
            .concat();
            let stream_dur = [
                pb_varint(1, stream_ms / 1000),
                pb_varint(2, (stream_ms % 1000) * 1_000_000),
            ]
            .concat();
            let timing = pb_bytes(4, &pb_varint(1, ts));
            let mut wrapped = [
                pb_bytes(4, &usage),
                pb_bytes(9, &timing),
                pb_bytes(11, &ttft_dur),
                pb_bytes(12, &stream_dur),
                pb_bytes(19, b"gemini-4-carbon"),
                pb_bytes(21, label.as_bytes()),
            ]
            .concat();
            if let Some(r) = retries {
                wrapped.extend(pb_varint(14, r));
            }
            pb_bytes(1, &wrapped)
        };

        let sample_ok = make_perf_blob(100, 1_000, 1_000, None, ts_today, "Gemini 4");
        let mut sample_err = sample_ok.clone();
        sample_err.extend(pb_bytes(5, b"synthetic upstream error"));
        assert_eq!(
            classify_live_step_status(StepStatusValue::Known(5), &sample_ok),
            StatsCallStatus::Cleared
        );
        assert_eq!(
            classify_live_step_status(StepStatusValue::Known(5), &sample_err),
            StatsCallStatus::Error
        );
        assert!(is_tps_eligible_status(StatsCallStatus::Ok));
        assert!(is_tps_eligible_status(StatsCallStatus::Cleared));
        assert!(!is_tps_eligible_status(StatsCallStatus::Error));
        assert!(!is_tps_eligible_status(StatsCallStatus::Canceled));
        assert!(!is_tps_eligible_status(StatsCallStatus::Interrupted));

        let cli_conn = Connection::open(cli_conv.join("perf_cli.db")).unwrap();
        cli_conn
            .execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, status INTEGER, step_payload BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
        let large_payload = vec![0x5Au8; 1_200_000];
        for i in 1..=9_u64 {
            // Verify large (>1 MiB) `step_payload` does not suppress valid TPS.
            let payload_opt = (i == 2).then_some(large_payload.as_slice());
            cli_conn
                .execute(
                    "INSERT INTO steps VALUES (?1, 15, ?2, 3, ?3)",
                    rusqlite::params![
                        i as i64,
                        pb_bytes(1, &pb_varint(1, ts_today + i)),
                        payload_opt
                    ],
                )
                .unwrap();
            let (out_tok, stream_ms) = if i == 1 {
                (10, 1_000)
            } else {
                (200 * i, 20_000)
            };
            cli_conn
                .execute(
                    "INSERT INTO gen_metadata VALUES (?1, ?2)",
                    rusqlite::params![
                        i as i64,
                        make_perf_blob(
                            out_tok,
                            i * 1000,
                            stream_ms,
                            Some(0),
                            ts_today + i,
                            "Gemini 4 Carbon (High)"
                        )
                    ],
                )
                .unwrap();
        }
        // Excluded rows: retries=2, status=7, stream<1.0s, out-of-range date
        for (idx, status, ttft_ms, stream_ms, retries, ts) in [
            (
                20_i64,
                3_i64,
                999_000_u64,
                5_000_u64,
                Some(2_u64),
                ts_today + 20,
            ),
            (21, 7, 888_000, 5_000, None, ts_today + 21),
            (23, 3, 666_000, 800, None, ts_today + 23),
            (24, 3, 555_000, 5_000, None, ts_old),
        ] {
            cli_conn
                .execute(
                    "INSERT INTO steps VALUES (?1, 15, NULL, ?2, NULL)",
                    rusqlite::params![idx, status],
                )
                .unwrap();
            cli_conn
                .execute(
                    "INSERT INTO gen_metadata VALUES (?1, ?2)",
                    rusqlite::params![
                        idx,
                        make_perf_blob(
                            500,
                            ttft_ms,
                            stream_ms,
                            retries,
                            ts,
                            "Gemini 4 Carbon (High)"
                        )
                    ],
                )
                .unwrap();
        }
        drop(cli_conn);

        // Archived App row enriched with live DB timing (10th sample: TTFT=10s, TPS=100) without double-counting tokens
        let app_conn = Connection::open(app_conv.join("perf_app.db")).unwrap();
        app_conn
            .execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, status INTEGER);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
        app_conn
            .execute("INSERT INTO steps VALUES (1, 15, NULL, 3)", [])
            .unwrap();
        app_conn
            .execute(
                "INSERT INTO gen_metadata VALUES (7, ?1)",
                rusqlite::params![make_perf_blob(
                    2_000,
                    10_000,
                    20_000,
                    None,
                    ts_today + 30,
                    "Gemini 4 Hydrogen (XHigh)"
                )],
            )
            .unwrap();
        drop(app_conn);
        let arch_conn = open_archive_db(&home.join(".gemini/antigravity"), true);
        arch_conn
            .execute(
                "INSERT INTO archived_generations VALUES ('antigravity/conversations/perf_app.db', 7, 0, 'Gemini 4 Hydrogen (XHigh)', '2000', '2300', '8000', '12300', ?1, 1, 0)",
                rusqlite::params![(ts_today + 30) as i64],
            )
            .unwrap();
        drop(arch_conn);

        let range_7d = StatsRangeSpec::Preset {
            preset: StatsPresetRange::Days(7),
            from: "2026-11-12".parse().unwrap(),
            to: "2026-11-18".parse().unwrap(),
        };
        let all_view = collect_token_stats_at(&home, StatsSource::All, &range_7d, &now);
        assert_eq!(all_view.databases_scanned, 2);
        assert_eq!(all_view.summary.request_count, 13);
        let perf = all_view.performance.as_ref().unwrap();
        assert_eq!(perf.sample_count, 10);
        assert_eq!(perf.model_count, 2);
        assert_eq!(perf.source_count, 2);
        assert!((perf.ttft_seconds.p10 - 1.9).abs() < 1e-9);
        assert!((perf.ttft_seconds.p50 - 5.5).abs() < 1e-9);
        assert!((perf.ttft_seconds.p90 - 9.1).abs() < 1e-9);
        assert!((perf.output_tps.p10 - 19.0).abs() < 1e-9);
        assert!((perf.output_tps.p50 - 55.0).abs() < 1e-9);
        assert!((perf.output_tps.p90 - 91.0).abs() < 1e-9);

        for cols in [120usize, 90, 80, 48] {
            let out = all_view.render_human_for_width(Some(cols));
            for line in out.lines() {
                assert!(
                    UnicodeWidthStr::width(line) <= cols,
                    "overflow {cols}: {line}"
                );
            }
        }
    }

    #[test]
    fn stats_list_recent_cap_archive_budget_and_null_ordinal_pairing() {
        assert_eq!(compute_capped_hit_tenths(0, 0), None);
        assert_eq!(compute_capped_hit_tenths(10_000, 0), Some(0));
        assert_eq!(compute_capped_hit_tenths(0, 50_000), Some(1000));
        assert_eq!(compute_capped_hit_tenths(3_000, 584_100), Some(995));
        assert_eq!(compute_capped_hit_tenths(1, 1_000_000), Some(999));

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        let app_dir = home.join(".gemini/antigravity");
        let app_conv = app_dir.join("conversations");
        fs::create_dir_all(&cli_conv).unwrap();
        fs::create_dir_all(&app_conv).unwrap();

        let tz = jiff::tz::TimeZone::UTC;
        let now = "2026-11-19T09:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .to_zoned(tz);
        let utc_u64 = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_second() as u64;
        let (t1, t2, t3) = (
            utc_u64("2026-11-18T23:59:50Z"),
            utc_u64("2026-11-19T00:00:10Z"),
            utc_u64("2026-11-19T08:25:28Z"),
        );

        let make_timed = |out_tok: u64, ttft_s: u64, stream_s: u64, ts: u64, err: Option<&[u8]>| {
            let usage = [
                pb_varint(1, 200),
                pb_varint(2, 100),
                pb_varint(3, out_tok),
                pb_varint(5, 700),
            ]
            .concat();
            let wrapped = [
                pb_bytes(4, &usage),
                pb_bytes(9, &pb_bytes(4, &pb_varint(1, ts))),
                pb_bytes(11, &pb_varint(1, ttft_s)),
                pb_bytes(12, &pb_varint(1, stream_s)),
                pb_bytes(19, b"gemini-3.1-pro"),
                pb_bytes(21, b"Gemini 3.1 Pro (High)"),
            ]
            .concat();
            let mut outer = pb_bytes(1, &wrapped);
            if let Some(e) = err {
                outer.extend(pb_bytes(5, e));
            }
            outer
        };

        // Status split (intr, canc, err(field5), clr, ok) + NULL ordinal guard (`idx=0` has NULL data with completed step)
        let conn = Connection::open(cli_conv.join("list.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, status INTEGER);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        conn.execute("INSERT INTO steps VALUES (0, 15, NULL, 3)", [])
            .unwrap();
        conn.execute("INSERT INTO gen_metadata VALUES (0, NULL)", [])
            .unwrap();
        for (idx, status, out_tok, ts, err) in [
            (1_i64, 12_i64, 400_u64, t3 + 1, None),
            (2, 6, 300, t3 + 2, None),
            (3, 5, 600, t3 + 3, Some(b"err".as_slice())),
            (4, 5, 400, t3 + 4, None),
            (5, 3, 200, t3 + 5, None),
        ] {
            conn.execute(
                "INSERT INTO steps VALUES (?1, 15, NULL, ?2)",
                rusqlite::params![idx, status],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO gen_metadata VALUES (?1, ?2)",
                rusqlite::params![idx, make_timed(out_tok, 2, 4, ts, err)],
            )
            .unwrap();
        }
        drop(conn);

        // Cross-midnight archive override + duplicate unindexed live idx + bad UTF-8 archive row fallback + missing `steps.idx`
        let aconn = Connection::open(app_conv.join("cross.db")).unwrap();
        aconn
            .execute_batch(
                "CREATE TABLE steps (step_type INTEGER, metadata BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER, data BLOB);",
            )
            .unwrap();
        for _ in 0..2 {
            aconn
                .execute(
                    "INSERT INTO gen_metadata VALUES (1, ?1)",
                    rusqlite::params![make_timed(100, 2, 4, t2, None)],
                )
                .unwrap();
        }
        aconn
            .execute(
                "INSERT INTO gen_metadata VALUES (2, ?1)",
                rusqlite::params![make_timed(50, 2, 4, t2 + 1, None)],
            )
            .unwrap();
        drop(aconn);

        let arch = open_archive_db(&app_dir, false);
        arch.execute(
            "INSERT INTO archived_generations VALUES ('antigravity/conversations/cross.db', 1, 0, 'Gemini 4 Carbon (High)', '100', '100', '0', '200', ?1, 1, 0)",
            rusqlite::params![t1 as i64],
        )
        .unwrap();
        arch.execute(
            "INSERT INTO archived_generations VALUES ('antigravity/conversations/cross.db', 2, 0, CAST(X'FFFE' AS TEXT), '50', '50', '0', NULL, ?1, 1, 0)",
            rusqlite::params![t2 as i64],
        )
        .unwrap();
        drop(arch);

        let list_all =
            collect_token_stats_list_at(&home, StatsSource::Cli, &StatsRangeSpec::AllTime, &now);
        assert_eq!(list_all.items.len(), 5);
        assert_eq!(list_all.items[0].status, StatsCallStatus::Ok);
        assert_eq!(list_all.items[0].output_tps, Some(50.0));
        assert_eq!(list_all.items[1].status, StatsCallStatus::Cleared);
        assert_eq!(list_all.items[1].output_tps, Some(100.0));
        assert_eq!(list_all.items[2].status, StatsCallStatus::Error);
        assert_eq!(list_all.items[2].output_tps, None);
        assert_eq!(list_all.items[3].status, StatsCallStatus::Canceled);
        assert_eq!(list_all.items[4].status, StatsCallStatus::Interrupted);

        for cols in [120usize, 95, 80, 48] {
            let rendered = list_all.render_human_for_width(Some(cols));
            for line in rendered.lines() {
                assert!(
                    UnicodeWidthStr::width(line) <= cols,
                    "overflow {cols}: {line}"
                );
            }
        }

        let app_day1 = collect_token_stats_at(
            &home,
            StatsSource::App,
            &StatsRangeSpec::SingleDate {
                date: "2026-11-18".parse().unwrap(),
            },
            &now,
        );
        assert_eq!(app_day1.unreadable_databases, 0);
        assert_eq!(app_day1.summary.request_count, 1);

        let app_day2 = collect_token_stats_at(
            &home,
            StatsSource::App,
            &StatsRangeSpec::SingleDate {
                date: "2026-11-19".parse().unwrap(),
            },
            &now,
        );
        assert_eq!(app_day2.summary.request_count, 1); // rescued from bad-UTF-8 archive row

        // Archive row budget enforcement degrades cleanly to `unreadable_databases += 1`
        let over_arch = collect_token_stats_at_with_budget(
            &home,
            StatsSource::App,
            &StatsRangeSpec::AllTime,
            &now,
            1,
        );
        assert_eq!(over_arch.unreadable_databases, 1);

        // 505 rows cap at 500 with `truncated: true`
        let cap_home = tmp.path().join("cap_home");
        let cap_conv = cap_home.join(".gemini/antigravity-cli/conversations");
        fs::create_dir_all(&cap_conv).unwrap();
        let cap_conn = Connection::open(cap_conv.join("many.db")).unwrap();
        cap_conn
            .execute_batch("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB); BEGIN;")
            .unwrap();
        for idx in 1..=505_i64 {
            cap_conn
                .execute(
                    "INSERT INTO gen_metadata VALUES (?1, ?2)",
                    rusqlite::params![
                        idx,
                        make_gen_blob(
                            1,
                            9,
                            5,
                            0,
                            Some(t3 + idx as u64),
                            "m-cap",
                            Some("Cap Model")
                        )
                    ],
                )
                .unwrap();
        }
        cap_conn.execute_batch("COMMIT;").unwrap();
        drop(cap_conn);
        let capped = collect_token_stats_list_at(
            &cap_home,
            StatsSource::Cli,
            &StatsRangeSpec::AllTime,
            &now,
        );
        assert_eq!(capped.total_matching, 505);
        assert_eq!(capped.shown_count, 500);
        assert!(capped.truncated);
    }
}
