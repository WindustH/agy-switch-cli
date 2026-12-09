use super::sqlite::{
    discover_client_db_candidates, load_archive_db, merge_aggregator_into, resolve_client_dir,
    scan_live_database, scan_sqlite_with_retry, ArchiveEntry, ArchivedData, GenerationEvent,
};
use super::wire::{build_performance_dto, PerfSample};
use super::*;

#[derive(Debug, Clone)]
pub(super) struct InternalCallRecord {
    pub(super) source_key: String,
    pub(super) generation_idx: i64,
    pub(super) timestamp_seconds: i64,
    pub(super) model: String,
    pub(super) uncached_input_tokens: u64,
    pub(super) cached_tokens: u64,
    pub(super) output_tokens: u64,
    pub(super) total_tokens: u64,
    pub(super) ttft_seconds: Option<f64>,
    pub(super) duration_seconds: Option<f64>,
    pub(super) output_tps: Option<f64>,
    pub(super) status: StatsCallStatus,
}

pub(super) fn cmp_newest_first(a: &InternalCallRecord, b: &InternalCallRecord) -> Ordering {
    b.timestamp_seconds
        .cmp(&a.timestamp_seconds)
        .then_with(|| b.generation_idx.cmp(&a.generation_idx))
        .then_with(|| a.source_key.cmp(&b.source_key))
}

#[derive(Debug, Clone)]
pub(super) struct OldestAtTop(InternalCallRecord);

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
pub(super) struct BoundedRecordSink {
    pub(super) cap: usize,
    pub(super) total_matching: u64,
    pub(super) range_first_activity: Option<i64>,
    pub(super) range_last_activity: Option<i64>,
    pub(super) heap: BinaryHeap<OldestAtTop>,
}

impl BoundedRecordSink {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            total_matching: 0,
            range_first_activity: None,
            range_last_activity: None,
            heap: BinaryHeap::with_capacity(cap.min(512) + 1),
        }
    }

    pub(super) fn push_matching(&mut self, rec: InternalCallRecord) {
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

    pub(super) fn merge_from(&mut self, other: BoundedRecordSink) {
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

    pub(super) fn into_newest_first_vec(self) -> Vec<InternalCallRecord> {
        let mut out: Vec<InternalCallRecord> = self.heap.into_iter().map(|w| w.0).collect();
        out.sort_by(cmp_newest_first);
        out
    }
}

#[derive(Default)]
pub(super) struct ModelAccum {
    pub(super) request_count: u64,
    pub(super) uncached_input_tokens: u64,
    pub(super) cached_input_tokens: u64,
    pub(super) output_tokens: u64,
    pub(super) total_tokens: u64,
}

#[derive(Default)]
pub(super) struct StatsAggregator {
    pub(super) uncached_input: u64,
    pub(super) cached_input: u64,
    pub(super) total_output: u64,
    pub(super) request_count: u64,
    pub(super) last_activity: Option<i64>,
    pub(super) range_first_activity: Option<i64>,
    pub(super) range_last_activity: Option<i64>,
    pub(super) by_model: BTreeMap<String, ModelAccum>,
    pub(super) perf_ttft_samples: Vec<f64>,
    pub(super) perf_tps_samples: Vec<f64>,
    pub(super) perf_models: HashSet<String>,
    pub(super) perf_sources: HashSet<String>,
    pub(super) record_sink: Option<BoundedRecordSink>,
}

impl StatsAggregator {
    pub(super) fn with_sink_cap(cap: Option<usize>) -> Self {
        Self {
            record_sink: cap.map(BoundedRecordSink::new),
            ..Self::default()
        }
    }

    pub(super) fn spawn_local(&self) -> Self {
        Self {
            record_sink: self
                .record_sink
                .as_ref()
                .map(|s| BoundedRecordSink::new(s.cap)),
            ..Self::default()
        }
    }
    pub(super) fn observe_timestamp(&mut self, timestamp_seconds: i64) {
        self.last_activity = Some(
            self.last_activity
                .map_or(timestamp_seconds, |cur| cur.max(timestamp_seconds)),
        );
    }

    pub(super) fn observe_range_timestamp(&mut self, timestamp_seconds: i64) {
        self.range_first_activity = Some(
            self.range_first_activity
                .map_or(timestamp_seconds, |cur| cur.min(timestamp_seconds)),
        );
        self.range_last_activity = Some(
            self.range_last_activity
                .map_or(timestamp_seconds, |cur| cur.max(timestamp_seconds)),
        );
    }

    pub(super) fn record_in_range_event(&mut self, ev: GenerationEvent) {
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

    pub(super) fn record_perf_sample(&mut self, sample: PerfSample, source_key: &str) {
        self.observe_range_timestamp(sample.timestamp_seconds);
        self.perf_ttft_samples.push(sample.ttft_seconds);
        self.perf_tps_samples.push(sample.output_tps);
        self.perf_models.insert(sample.model);
        if !self.perf_sources.contains(source_key) {
            self.perf_sources.insert(source_key.to_string());
        }
    }

    pub(super) fn record_in_range_record(&mut self, rec: InternalCallRecord) {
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

pub(super) fn local_date_in_range(
    timestamp_seconds: i64,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
) -> bool {
    jiff::Timestamp::from_second(timestamp_seconds)
        .ok()
        .is_some_and(|ts| range_spec.contains_date(ts.to_zoned(tz.clone()).date()))
}

pub(super) fn archived_call_record(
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

pub(super) fn compute_cache_hit_ratio(total_in: u64, cached_in: u64) -> Option<f64> {
    (total_in > 0).then_some(cached_in as f64 / total_in as f64)
}

pub(super) fn observed_date_bounds(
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

pub(super) struct CandidateDb {
    pub(super) source_key: String,
    pub(super) path: PathBuf,
}

pub(super) struct RawScanResult {
    pub(super) scanned_sources: HashSet<String>,
    pub(super) generations_scanned: u64,
    pub(super) skipped_large_records: u64,
    pub(super) unreadable_databases: u64,
    pub(super) agg: StatsAggregator,
}

pub(super) fn flush_unmatched_archive_entries(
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

pub(super) fn execute_stats_scan_core(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    tz: &jiff::tz::TimeZone,
    sink_cap: Option<usize>,
    archive_row_budget: usize,
) -> RawScanResult {
    let mut candidate_dbs = Vec::new();
    let mut unreadable_databases = 0_u64;
    let mut app_dir_opt = None;
    let empty = |unreadable: u64| RawScanResult {
        scanned_sources: HashSet::new(),
        generations_scanned: 0,
        skipped_large_records: 0,
        unreadable_databases: unreadable,
        agg: StatsAggregator::with_sink_cap(sink_cap),
    };

    let gemini_dir = match resolve_trusted_stats_gemini_dir(home_dir) {
        Probe::Ready(p) => p,
        Probe::Skip => return empty(0),
        Probe::Unreadable => return empty(1),
    };

    for &(dir_name, is_app) in source_client_specs(source) {
        if let Some(dir) = resolve_client_dir(&gemini_dir, dir_name, &mut unreadable_databases) {
            discover_client_db_candidates(
                &dir,
                dir_name,
                &mut candidate_dbs,
                &mut unreadable_databases,
            );
            if is_app {
                app_dir_opt = Some(dir);
            }
        }
    }

    let mut archived = ArchivedData::default();
    if let Some(ref app_dir) = app_dir_opt {
        let archive_path = app_dir.join(TOKEN_ARCHIVE_FILE);
        match scan_sqlite_with_retry(&archive_path, |conn| {
            load_archive_db(conn, source, archive_row_budget)
        }) {
            Probe::Skip => {}
            Probe::Unreadable => {
                unreadable_databases = unreadable_databases.saturating_add(1);
            }
            Probe::Ready(data) => archived = data,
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
            Probe::Skip => {}
            Probe::Unreadable => {
                unreadable_databases = unreadable_databases.saturating_add(1);
            }
            Probe::Ready(res) => {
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

    RawScanResult {
        scanned_sources,
        generations_scanned,
        skipped_large_records,
        unreadable_databases,
        agg,
    }
}

pub fn collect_token_stats_at(
    home_dir: &Path,
    source: StatsSource,
    range_spec: &StatsRangeSpec,
    now: &jiff::Zoned,
) -> StatsViewDto {
    collect_token_stats_at_with_budget(home_dir, source, range_spec, now, MAX_ARCHIVE_ROWS)
}

pub(super) fn collect_token_stats_at_with_budget(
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
    } = execute_stats_scan_core(
        home_dir,
        source,
        range_spec,
        &tz,
        sink_cap,
        archive_row_budget,
    );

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
    } = execute_stats_scan_core(
        home_dir,
        source,
        range_spec,
        &tz,
        Some(cap),
        MAX_ARCHIVE_ROWS,
    );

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
