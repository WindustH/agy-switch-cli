use super::aggregate::{local_date_in_range, CandidateDb, StatsAggregator};
use super::wire::{
    classify_model_name, decode_live_record, step_timestamp, ModelNameClass, StepGenInfo,
};
use super::*;

#[derive(Debug)]
pub(super) enum Probe<T> {
    Ready(T),
    Skip,
    Unreadable,
}

pub(super) fn is_strict_normalized_abs_path(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

pub(super) fn is_notdir_or_loop(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
}

pub(super) fn verify_stats_root_dir_no_path_echo(dir: &Path, category: &str) -> CliResult<()> {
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

pub(super) fn resolve_trusted_stats_gemini_dir(home_dir: &Path) -> Probe<PathBuf> {
    if !is_strict_normalized_abs_path(home_dir) {
        return Probe::Skip;
    }
    let canon = match fs::canonicalize(home_dir.join(GEMINI_DIR)) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_notdir_or_loop(&e) => {
            return Probe::Skip
        }
        Err(_) => return Probe::Unreadable,
    };
    match fs::metadata(&canon) {
        Ok(m) if m.is_dir() => Probe::Ready(canon),
        Ok(_) => Probe::Skip,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Probe::Skip,
        Err(_) => Probe::Unreadable,
    }
}

pub(super) fn resolve_child_dir_no_symlink(parent: &Path, child_name: &str) -> Probe<PathBuf> {
    let path = parent.join(child_name);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_dir() => Probe::Ready(path),
        Ok(_) => Probe::Skip,
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_notdir_or_loop(&e) => Probe::Skip,
        Err(_) => Probe::Unreadable,
    }
}

pub(super) fn source_client_specs(source: StatsSource) -> &'static [(&'static str, bool)] {
    match source {
        StatsSource::Cli => &[(CLI_DIR_NAME, false)],
        StatsSource::App => &[(APP_DIR_NAME, true)],
        StatsSource::All => &[(CLI_DIR_NAME, false), (APP_DIR_NAME, true)],
    }
}

pub(super) struct PrivateTempDir {
    pub(super) path: PathBuf,
}

impl PrivateTempDir {
    pub(super) fn create() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!("agy-stats-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct FileFingerprint {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) mtime_sec: i64,
    pub(super) mtime_nsec: i64,
}

impl FileFingerprint {
    pub(super) fn from_metadata(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CohortFingerprint {
    pub(super) main: FileFingerprint,
    pub(super) wal: Option<FileFingerprint>,
    pub(super) shm: Option<FileFingerprint>,
    pub(super) journal: Option<FileFingerprint>,
}

pub(super) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

pub(super) fn stat_cohort_file(path: &Path) -> Probe<Option<FileFingerprint>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Probe::Ready(Some(FileFingerprint::from_metadata(&m))),
        Ok(_) => Probe::Skip,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Probe::Ready(None),
        Err(_) => Probe::Unreadable,
    }
}

pub(super) fn capture_cohort_fingerprint(db_path: &Path) -> Probe<CohortFingerprint> {
    let main = match stat_cohort_file(db_path) {
        Probe::Ready(Some(fp)) => fp,
        Probe::Ready(None) | Probe::Skip => return Probe::Skip,
        Probe::Unreadable => return Probe::Unreadable,
    };
    let mut sidecars = [None; 3];
    for (slot, suffix) in sidecars.iter_mut().zip(["-wal", "-shm", "-journal"]) {
        match stat_cohort_file(&append_suffix(db_path, suffix)) {
            Probe::Ready(fp) => *slot = fp,
            Probe::Skip => return Probe::Skip,
            Probe::Unreadable => return Probe::Unreadable,
        }
    }
    Probe::Ready(CohortFingerprint {
        main,
        wal: sidecars[0],
        shm: sidecars[1],
        journal: sidecars[2],
    })
}

pub(super) fn cohort_matches(db_path: &Path, expected: &CohortFingerprint) -> bool {
    matches!(capture_cohort_fingerprint(db_path), Probe::Ready(curr) if curr == *expected)
}

pub(super) fn encode_sqlite_immutable_uri(path: &Path) -> String {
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

pub(super) fn copy_regular_file_0600(src: &Path, dst: &Path) -> io::Result<()> {
    let mut reader = fs::File::open(src)?;
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}

pub(super) fn configure_readonly_conn(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.pragma_update(None, "query_only", true)?;
    conn.pragma_update(None, "temp_store", 2_i32)?;
    Ok(())
}

pub(super) fn snapshot_retry_sleep(attempt: usize) {
    let idx = attempt.min(SNAPSHOT_RETRY_BACKOFF_MS.len() - 1);
    std::thread::sleep(Duration::from_millis(SNAPSHOT_RETRY_BACKOFF_MS[idx]));
}

/// Hybrid zero-write read-only SQLite opener (Option C):
/// - Closed databases without `-wal`/`-shm`/`-journal` sidecars open zero-copy via `mode=ro&immutable=1`.
/// - Live databases with any sidecar copy the main DB plus `-wal`/`-journal` (never source `-shm`)
///   into a private `0700` temp dir (`Drop`-cleaned) so SQLite WAL/journal recovery never touches the source dir.
/// - Source cohort fingerprints are compared before and after with short bounded backoff retries.
pub(super) fn scan_sqlite_with_retry<T, F>(db_path: &Path, mut scan_fn: F) -> Probe<T>
where
    F: FnMut(&Connection) -> Result<T, rusqlite::Error>,
{
    for attempt in 0..SNAPSHOT_RETRY_LIMIT {
        let can_retry = attempt + 1 < SNAPSHOT_RETRY_LIMIT;
        let before_fp = match capture_cohort_fingerprint(db_path) {
            Probe::Skip => return Probe::Skip,
            Probe::Unreadable => return Probe::Unreadable,
            Probe::Ready(fp) => fp,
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
                return Probe::Unreadable;
            };
            let dst_main = temp_dir.path().join("db.sqlite");
            let copy_res = (|| -> io::Result<()> {
                copy_regular_file_0600(db_path, &dst_main)?;
                for (present, suffix) in [
                    (before_fp.wal.is_some(), "-wal"),
                    (before_fp.journal.is_some(), "-journal"),
                ] {
                    if present {
                        copy_regular_file_0600(
                            &append_suffix(db_path, suffix),
                            &temp_dir.path().join(format!("db.sqlite{suffix}")),
                        )?;
                    }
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
                return Probe::Unreadable;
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
            Ok(val) if unchanged => return Probe::Ready(val),
            _ if can_retry && !unchanged => snapshot_retry_sleep(attempt),
            _ => return Probe::Unreadable,
        }
    }
    Probe::Unreadable
}

pub(super) fn resolve_client_dir(
    gemini_dir: &Path,
    client_dir_name: &str,
    unreadable_databases: &mut u64,
) -> Option<PathBuf> {
    match resolve_child_dir_no_symlink(gemini_dir, client_dir_name) {
        Probe::Ready(p) => Some(p),
        Probe::Skip => None,
        Probe::Unreadable => {
            *unreadable_databases = unreadable_databases.saturating_add(1);
            None
        }
    }
}

pub(super) fn discover_client_db_candidates(
    client_dir: &Path,
    client_dir_name: &'static str,
    out: &mut Vec<CandidateDb>,
    unreadable_databases: &mut u64,
) {
    let Some(conv_dir) = resolve_client_dir(client_dir, CONVERSATIONS_DIR, unreadable_databases)
    else {
        return;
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

pub(super) fn archive_key_matches_source(source_key: &str, source: StatsSource) -> bool {
    match source {
        StatsSource::Cli => false,
        StatsSource::App => source_key.starts_with("antigravity/"),
        StatsSource::All => {
            source_key.starts_with("antigravity/") || source_key.starts_with("antigravity-cli/")
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct GenerationEvent {
    pub(super) model: String,
    pub(super) uncached_input_tokens: u64,
    pub(super) output_tokens: u64,
    pub(super) cached_tokens: u64,
    pub(super) total_tokens: u64,
    pub(super) timestamp_seconds: i64,
}

pub(super) enum ArchiveEntry {
    Valid(GenerationEvent),
    Invalid { oversized: bool },
}

#[derive(Default)]
pub(super) struct ArchivedData {
    pub(super) source_keys: HashSet<String>,
    pub(super) by_source: HashMap<String, HashMap<i64, ArchiveEntry>>,
}

pub(super) struct LiveDbScanResult {
    pub(super) generations_scanned: u64,
    pub(super) skipped_large_records: u64,
    pub(super) matched_archive_ids: HashSet<i64>,
    pub(super) local_agg: StatsAggregator,
}

pub(super) fn row_opt_utf8_string(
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

pub(super) fn row_opt_u64(
    row: &rusqlite::Row<'_>,
    idx: usize,
) -> Result<Option<u64>, rusqlite::Error> {
    match row.get_ref(idx)? {
        ValueRef::Integer(v) => Ok(u64::try_from(v).ok()),
        ValueRef::Text(bytes) if bytes.len() <= 32 => Ok(std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())),
        _ => Ok(None),
    }
}

pub(super) fn row_i64_or_zero(row: &rusqlite::Row<'_>, idx: usize) -> Result<i64, rusqlite::Error> {
    match row.get_ref(idx)? {
        ValueRef::Integer(v) => Ok(v),
        _ => Ok(0),
    }
}

pub(super) fn budget_exceeded_sqlite_err() -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::TooBig,
            extended_code: rusqlite::ffi::SQLITE_TOOBIG,
        },
        None,
    )
}

pub(super) fn decode_archive_row_fields(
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

pub(super) fn load_archive_db(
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
        let gen_idx: i64 = row.get(1)?;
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

pub(super) fn merge_aggregator_into(dst: &mut StatsAggregator, src: StatsAggregator) {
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

pub(super) fn list_sqlite_tables(
    connection: &Connection,
) -> Result<HashSet<String>, rusqlite::Error> {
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

pub(super) fn build_step_select_exprs(step_columns: &HashSet<String>) -> Option<String> {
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

pub(super) fn decode_step_row(row: &rusqlite::Row<'_>) -> Result<StepGenInfo, rusqlite::Error> {
    let timestamp = match row.get_ref(0)? {
        ValueRef::Blob(bytes) => step_timestamp(bytes),
        _ => None,
    };
    let status = row.get_ref(1)?.as_i64().ok();
    Ok(StepGenInfo { timestamp, status })
}

pub(super) fn scan_live_database(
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
        let generation_idx: i64 = row.get(0)?;
        let Some(blob_size): Option<i64> = row.get(2)? else {
            // Preserve ordinal alignment with `steps`, skip NULL payload.
            continue;
        };
        let blob_ref = match row.get_ref(1)? {
            ValueRef::Blob(b) => Some(b),
            _ => None,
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
