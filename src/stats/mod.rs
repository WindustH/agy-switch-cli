mod aggregate;
mod render;
mod sqlite;
#[cfg(test)]
mod tests;
pub mod watch;
mod wire;

use crate::cli::args::{
    CliStatsRange, CliStatsSource, StatsArgs, DEFAULT_STATS_LIST_RECENT, MAX_STATS_RECENT_LIMIT,
};
use crate::domain::clock::parse_strict_ymd_date;
use crate::error::{CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::store::fs_atomic::map_io_error;
use crate::terminal::{
    detect_stdout_terminal_cols, pad_right_display_width, terminal_text,
    truncate_ansi_display_width, truncate_display_width, Style,
};
pub use aggregate::{collect_token_stats_at, collect_token_stats_list_at};
pub use render::{format_compact_tokens, format_u64_commas};
use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sqlite::{
    resolve_child_dir_no_symlink, resolve_trusted_stats_gemini_dir, source_client_specs,
    verify_stats_root_dir_no_path_echo, FileFingerprint, Probe,
};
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
use unicode_width::UnicodeWidthStr;

pub(super) const GEMINI_DIR: &str = ".gemini";
pub(super) const CLI_DIR_NAME: &str = "antigravity-cli";
pub(super) const APP_DIR_NAME: &str = "antigravity";
pub(super) const CONVERSATIONS_DIR: &str = "conversations";
pub(super) const TOKEN_ARCHIVE_FILE: &str = "token_usage_archive.db";
pub(super) const MAX_GENERATION_BLOB_BYTES: i64 = 64 * 1024 * 1024;
pub(super) const GENERATION_STEP_TYPE: i64 = 15;
pub(super) const MAX_MODEL_NAME_BYTES: usize = 128;
pub(super) const MIN_HUMAN_MODEL_COL_WIDTH: usize = 32;
pub(super) const MAX_HUMAN_MODEL_COL_WIDTH: usize = 48;
pub(super) const WIDE_TERM_MIN_COLS: usize = 90;
pub(super) const WIDE_LIST_MIN_COLS: usize = 95;
pub(super) const MIN_PERF_STREAMING_SECONDS: f64 = 1.0;
pub(super) const SNAPSHOT_RETRY_LIMIT: usize = 4;
pub(super) const SNAPSHOT_RETRY_BACKOFF_MS: [u64; 3] = [5, 15, 35];
/// Explicit row-count budget when loading `archived_generations` into memory.
pub(super) const MAX_ARCHIVE_ROWS: usize = 200_000;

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

pub(super) fn date_str(d: jiff::civil::Date) -> String {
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
