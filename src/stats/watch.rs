use crate::cli::args::{StatsWindowArgs, MAX_STATS_WATCH_INTERVAL_SECS};
use crate::cli::dto::{query_stdout_winsize, terminal_text};
use crate::cli::secret_input::{
    ensure_interactive_tty, recv_opt_signal, ExitSignals, TermiosSignalGuard,
    LEAVE_ALT_AND_SHOW_CURSOR,
};
use crate::error::{CliError, CliResult};
use crate::paths::HeadlessPaths;
use crate::stats::{
    collect_token_stats_list_with_now, collect_token_stats_with_now, resolve_child_dir_no_symlink,
    resolve_stats_range_spec, resolve_trusted_stats_gemini_dir, truncate_display_width,
    StatsListViewDto, StatsSource, StatsViewDto, TrustedDir, APP_DIR_NAME, CLI_DIR_NAME,
    CONVERSATIONS_DIR, GEMINI_DIR, TOKEN_ARCHIVE_FILE,
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const ENTER_ALT_AND_HIDE_CURSOR: &[u8] = b"\x1b[?1049h\x1b[?25l";
const MIN_WATCH_COLS: usize = 80;
const MIN_WATCH_ROWS: usize = 24;
const TOO_SMALL_PROMPT: &str = "Terminal too small (need >= 80x24; q to quit)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsWatchView {
    Summary,
    List,
}

impl StatsWatchView {
    pub fn toggle(self) -> Self {
        match self {
            Self::Summary => Self::List,
            Self::List => Self::Summary,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::List => "list",
        }
    }

    pub fn other_label(self) -> &'static str {
        match self {
            Self::Summary => "list",
            Self::List => "summary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchKey {
    Quit,
    ToggleView,
    Refresh,
}

#[derive(Debug, Clone)]
enum CachedStatsSnapshot {
    Summary(Box<StatsViewDto>),
    List(Box<StatsListViewDto>),
}

impl CachedStatsSnapshot {
    fn render_for_width(&self, cols: usize) -> String {
        match self {
            Self::Summary(v) => v.render_human_for_width(Some(cols)),
            Self::List(v) => v.render_human_for_width(Some(cols)),
        }
    }
}

struct WatchTerminalGuard {
    _sig_guard: Option<TermiosSignalGuard>,
}

impl WatchTerminalGuard {
    fn enter() -> CliResult<Self> {
        let sig_guard = TermiosSignalGuard::try_install_sigquit_alt(libc::STDIN_FILENO);
        if let Some(ref g) = sig_guard {
            g.apply_modified(|raw| {
                raw.c_lflag &= !(libc::ICANON | libc::ECHO);
                raw.c_cc[libc::VMIN] = 1;
                raw.c_cc[libc::VTIME] = 0;
            })
            .map_err(|err| {
                CliError::io(
                    "watch_termios_failed",
                    format!("Cannot configure terminal mode for `stats --watch`: {err}"),
                )
            })?;
        }
        let mut out = io::stdout();
        out.write_all(ENTER_ALT_AND_HIDE_CURSOR)
            .and_then(|_| out.flush())
            .map_err(|err| {
                CliError::io(
                    "watch_alt_screen_failed",
                    format!("Cannot initialize alternate terminal screen: {err}"),
                )
            })?;
        Ok(Self {
            _sig_guard: sig_guard,
        })
    }
}

impl Drop for WatchTerminalGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        let _ = out.write_all(LEAVE_ALT_AND_SHOW_CURSOR);
        let _ = out.flush();
    }
}

fn current_terminal_size() -> (usize, usize) {
    query_stdout_winsize().map_or((120, 24), |(c, r)| (usize::from(c), usize::from(r)))
}

fn map_crossterm_event(ev: Event) -> Option<WatchKey> {
    let Event::Key(key) = ev else {
        return None;
    };
    if key.kind == KeyEventKind::Release {
        return None;
    }
    let plain_or_shift = key.modifiers.is_empty() || key.modifiers == KeyModifiers::SHIFT;
    match key.code {
        KeyCode::Char('q' | 'Q') if plain_or_shift => Some(WatchKey::Quit),
        KeyCode::Char('c' | 'C') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            Some(WatchKey::Quit)
        }
        KeyCode::Esc if key.modifiers.is_empty() => Some(WatchKey::Quit),
        KeyCode::Tab => Some(WatchKey::ToggleView),
        KeyCode::Char('r' | 'R') if plain_or_shift => Some(WatchKey::Refresh),
        _ => None,
    }
}

fn spawn_stdin_key_listener(
    stop: Arc<AtomicBool>,
) -> (
    mpsc::UnboundedReceiver<WatchKey>,
    Option<std::thread::JoinHandle<()>>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = std::thread::Builder::new()
        .name("agy-stats-watch-keys".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(50)) {
                    Ok(true) => match event::read() {
                        Ok(ev) => {
                            if let Some(key) = map_crossterm_event(ev) {
                                let is_quit = key == WatchKey::Quit;
                                let _ = tx.send(key);
                                if is_quit {
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            let _ = tx.send(WatchKey::Quit);
                            break;
                        }
                    },
                    Ok(false) => {}
                    Err(_) => {
                        let _ = tx.send(WatchKey::Quit);
                        break;
                    }
                }
            }
        })
        .ok();
    (rx, handle)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WatchMeta {
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatsWatchFingerprint {
    entries: Vec<(String, WatchMeta)>,
}

fn dir_identity(path: &Path) -> Result<WatchMeta, ()> {
    let meta = fs::metadata(path).map_err(|_| ())?;
    Ok(WatchMeta {
        ino: meta.ino(),
        size: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
    })
}

fn file_meta_nofollow(path: &Path) -> Result<Option<WatchMeta>, ()> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(WatchMeta {
            ino: m.ino(),
            size: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Ok(None),
        Err(_) => Err(()),
    }
}

fn is_watched_sqlite_filename(raw_name: &[u8]) -> bool {
    (raw_name.ends_with(b".db") && raw_name.len() > 3)
        || (raw_name.ends_with(b".db-wal") && raw_name.len() > 7)
        || (raw_name.ends_with(b".db-shm") && raw_name.len() > 7)
        || (raw_name.ends_with(b".db-journal") && raw_name.len() > 11)
}

fn scan_client_dir_fingerprint(
    gemini_dir: &Path,
    client_dir_name: &str,
    include_archive: bool,
    entries: &mut Vec<(String, WatchMeta)>,
) -> Result<(), ()> {
    let client_dir = match resolve_child_dir_no_symlink(gemini_dir, client_dir_name) {
        TrustedDir::Ready(p) => p,
        TrustedDir::Absent | TrustedDir::Unsafe => return Ok(()),
        TrustedDir::IoError => return Err(()),
    };
    entries.push((format!("dir:{client_dir_name}"), dir_identity(&client_dir)?));

    if include_archive {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let fname = format!("{TOKEN_ARCHIVE_FILE}{suffix}");
            if let Some(meta) = file_meta_nofollow(&client_dir.join(&fname))? {
                entries.push((format!("file:{client_dir_name}/{fname}"), meta));
            }
        }
    }

    let conv_dir = match resolve_child_dir_no_symlink(&client_dir, CONVERSATIONS_DIR) {
        TrustedDir::Ready(p) => p,
        TrustedDir::Absent | TrustedDir::Unsafe => return Ok(()),
        TrustedDir::IoError => return Err(()),
    };
    entries.push((
        format!("dir:{client_dir_name}/{CONVERSATIONS_DIR}"),
        dir_identity(&conv_dir)?,
    ));

    let rd = fs::read_dir(&conv_dir).map_err(|_| ())?;
    for item in rd {
        let entry = item.map_err(|_| ())?;
        let fname = entry.file_name();
        let raw_name = fname.as_bytes();
        if !is_watched_sqlite_filename(raw_name) {
            continue;
        }
        if let Some(meta) = file_meta_nofollow(&entry.path())? {
            entries.push((
                format!(
                    "file:{client_dir_name}/{CONVERSATIONS_DIR}/{}",
                    String::from_utf8_lossy(raw_name)
                ),
                meta,
            ));
        }
    }
    Ok(())
}

/// Pure read-only metadata fingerprint of watched SQLite sources below the trusted `.gemini` root.
/// Returns `None` on transient I/O errors so callers conservatively force a full scan.
pub(crate) fn compute_stats_watch_fingerprint(
    home_dir: &Path,
    source: StatsSource,
) -> Option<StatsWatchFingerprint> {
    let gemini_dir = match resolve_trusted_stats_gemini_dir(home_dir) {
        TrustedDir::Ready(p) => p,
        TrustedDir::Absent | TrustedDir::Unsafe => {
            return Some(StatsWatchFingerprint {
                entries: Vec::new(),
            })
        }
        TrustedDir::IoError => return None,
    };

    let mut entries = vec![(format!("dir:{GEMINI_DIR}"), dir_identity(&gemini_dir).ok()?)];
    if matches!(source, StatsSource::Cli | StatsSource::All) {
        scan_client_dir_fingerprint(&gemini_dir, CLI_DIR_NAME, false, &mut entries).ok()?;
    }
    if matches!(source, StatsSource::App | StatsSource::All) {
        scan_client_dir_fingerprint(&gemini_dir, APP_DIR_NAME, true, &mut entries).ok()?;
    }
    entries.sort();
    Some(StatsWatchFingerprint { entries })
}

/// Compose a height- and width-bounded frame. Below `80x24`, emit a single-line safe prompt.
pub(crate) fn build_watch_frame(
    rendered_body: &str,
    view: StatsWatchView,
    interval_secs: u64,
    updated_hms: &str,
    transient_warning: Option<&str>,
    cols: usize,
    rows: usize,
) -> String {
    if cols == 0 || rows == 0 {
        return String::new();
    }
    if cols < MIN_WATCH_COLS || rows < MIN_WATCH_ROWS {
        return truncate_display_width(TOO_SMALL_PROMPT, cols).0;
    }

    let footer_raw = format!(
        "Live [{}]: every {}s · updated {} · Tab {} · r refresh · q/Esc quit",
        view.label(),
        interval_secs,
        updated_hms,
        view.other_label()
    );
    let footer = truncate_display_width(&footer_raw, cols).0;

    let mut footer_lines = Vec::with_capacity(2);
    if let Some(warn) = transient_warning.filter(|w| !w.trim().is_empty()) {
        let clean = terminal_text(warn)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let warn_line = format!("Warning: {clean} (retrying)");
        footer_lines.push(truncate_display_width(&warn_line, cols).0);
    }
    footer_lines.push(footer);

    let body_budget = rows.saturating_sub(footer_lines.len());
    let raw_body_lines: Vec<&str> = rendered_body.lines().collect();
    let mut out_lines = Vec::with_capacity(rows);

    if raw_body_lines.len() <= body_budget {
        for line in &raw_body_lines {
            out_lines.push(truncate_display_width(line, cols).0);
        }
        if !raw_body_lines.is_empty() && raw_body_lines.len() < body_budget {
            out_lines.push(String::new());
        }
    } else {
        let kept = body_budget.saturating_sub(1);
        let omitted = raw_body_lines.len() - kept;
        for line in raw_body_lines.iter().take(kept) {
            out_lines.push(truncate_display_width(line, cols).0);
        }
        let trunc_note = format!("... ({omitted} more line(s) — resize terminal to view)");
        out_lines.push(truncate_display_width(&trunc_note, cols).0);
    }

    out_lines.extend(footer_lines);
    out_lines.truncate(rows);
    out_lines.join("\n")
}

fn write_ansi_watch_frame(frame: &str) -> CliResult<()> {
    let mut buf = String::with_capacity(frame.len() + 128);
    buf.push_str("\x1b[H");
    for (idx, line) in frame.split('\n').enumerate() {
        if idx > 0 {
            buf.push_str("\r\n");
        }
        buf.push_str(line);
        buf.push_str("\x1b[K");
    }
    buf.push_str("\x1b[J");

    let mut out = io::stdout();
    out.write_all(buf.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|e| {
            CliError::io(
                "watch_draw_failed",
                format!("Failed to draw watch frame: {e}"),
            )
        })
}

fn collect_snapshot_sync(
    paths: &HeadlessPaths,
    args: &StatsWindowArgs,
    view: StatsWatchView,
    now: &jiff::Zoned,
) -> CliResult<CachedStatsSnapshot> {
    match view {
        StatsWatchView::Summary => collect_token_stats_with_now(paths, args, now)
            .map(Box::new)
            .map(CachedStatsSnapshot::Summary),
        StatsWatchView::List => collect_token_stats_list_with_now(paths, args, now)
            .map(Box::new)
            .map(CachedStatsSnapshot::List),
    }
}

fn now_local_hms_and_date() -> (String, jiff::civil::Date) {
    let now = jiff::Zoned::now();
    (now.strftime("%H:%M:%S").to_string(), now.date())
}

/// Interactive read-only live monitor for `stats summary --watch` and `stats list --watch`.
pub async fn run_stats_watch(
    paths: &HeadlessPaths,
    args: &StatsWindowArgs,
    initial_view: StatsWatchView,
    interval_secs: u64,
) -> CliResult<()> {
    if !(1..=MAX_STATS_WATCH_INTERVAL_SECS).contains(&interval_secs) {
        return Err(CliError::usage(format!(
            "`--watch` interval must be between 1 and {MAX_STATS_WATCH_INTERVAL_SECS} seconds."
        )));
    }
    let _ = resolve_stats_range_spec(args, jiff::Zoned::now().date())?;
    ensure_interactive_tty("stats --watch")?;

    let mut exit_sigs = ExitSignals::install();
    let mut sigwinch =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();
    let _term_guard = WatchTerminalGuard::enter()?;

    let stop_keys = Arc::new(AtomicBool::new(false));
    let (mut key_rx, key_thread) = spawn_stdin_key_listener(Arc::clone(&stop_keys));

    let source: StatsSource = args.effective_source().into();
    let mut active_view = initial_view;
    let mut cached_snapshot: Option<CachedStatsSnapshot> = None;
    let mut last_fingerprint: Option<StatsWatchFingerprint> = None;
    let mut last_date: Option<jiff::civil::Date> = None;
    let mut transient_warning: Option<String> = None;
    let mut last_updated_hms = now_local_hms_and_date().0;

    let period = Duration::from_secs(interval_secs);
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut need_scan = true;
    let mut need_redraw = true;

    loop {
        if need_scan {
            let paths_c = paths.clone();
            let args_c = args.clone();
            let view_c = active_view;
            let home_c = paths.home_dir.clone();

            let mut scan_handle = tokio::task::spawn_blocking(move || {
                let scan_now = jiff::Zoned::now();
                let scan_date = scan_now.date();
                let fp = compute_stats_watch_fingerprint(&home_c, source);
                let res = collect_snapshot_sync(&paths_c, &args_c, view_c, &scan_now);
                (scan_date, fp, res)
            });

            let mut aborted_early = false;
            let mut follow_up_scan = false;
            let scan_outcome = loop {
                tokio::select! {
                    res = &mut scan_handle => break Some(res),
                    _ = exit_sigs.recv() => {
                        aborted_early = true;
                        break None;
                    }
                    maybe_key = key_rx.recv() => match maybe_key {
                        None | Some(WatchKey::Quit) => {
                            aborted_early = true;
                            break None;
                        }
                        Some(WatchKey::ToggleView) => {
                            active_view = active_view.toggle();
                            follow_up_scan = true;
                        }
                        Some(WatchKey::Refresh) => {
                            follow_up_scan = true;
                        }
                    },
                }
            };
            if aborted_early {
                break;
            }
            if let Some(join_res) = scan_outcome {
                last_updated_hms = now_local_hms_and_date().0;
                match join_res {
                    Ok((scan_date, fp, Ok(snap))) => {
                        cached_snapshot = Some(snap);
                        last_fingerprint = fp;
                        last_date = Some(scan_date);
                        transient_warning = None;
                    }
                    Ok((_, _, Err(err))) => {
                        transient_warning = Some(err.message);
                    }
                    Err(join_err) => {
                        transient_warning = Some(format!("Stats refresh task failed: {join_err}"));
                    }
                }
            }
            need_scan = follow_up_scan;
            need_redraw = true;
            if follow_up_scan {
                ticker.reset();
                continue;
            }
        }

        if need_redraw {
            let (cols, rows) = current_terminal_size();
            let body = if cols >= MIN_WATCH_COLS && rows >= MIN_WATCH_ROWS {
                cached_snapshot
                    .as_ref()
                    .map(|s| s.render_for_width(cols))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let frame = build_watch_frame(
                &body,
                active_view,
                interval_secs,
                &last_updated_hms,
                transient_warning.as_deref(),
                cols,
                rows,
            );
            if write_ansi_watch_frame(&frame).is_err() {
                break;
            }
            need_redraw = false;
        }

        tokio::select! {
            _ = ticker.tick() => {
                let (hms, today) = now_local_hms_and_date();
                let home_c = paths.home_dir.clone();
                let fp_opt = tokio::task::spawn_blocking(move || {
                    compute_stats_watch_fingerprint(&home_c, source)
                })
                .await
                .ok()
                .flatten();

                let date_changed = last_date != Some(today);
                let fp_changed = match (&last_fingerprint, &fp_opt) {
                    (Some(prev), Some(curr)) => prev != curr,
                    _ => true,
                };
                if date_changed || fp_changed || transient_warning.is_some() || cached_snapshot.is_none() {
                    need_scan = true;
                } else {
                    last_updated_hms = hms;
                    need_redraw = true;
                }
            }
            _ = recv_opt_signal(&mut sigwinch) => need_redraw = true,
            _ = exit_sigs.recv() => break,
            maybe_key = key_rx.recv() => match maybe_key {
                None | Some(WatchKey::Quit) => break,
                Some(WatchKey::ToggleView) => {
                    active_view = active_view.toggle();
                    ticker.reset();
                    need_scan = true;
                }
                Some(WatchKey::Refresh) => {
                    ticker.reset();
                    need_scan = true;
                }
            },
        }
    }

    stop_keys.store(true, Ordering::Relaxed);
    if let Some(handle) = key_thread {
        let _ = handle.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use std::os::unix::fs::symlink;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn build_watch_frame_renders_supported_sizes_and_single_line_prompt_when_small() {
        let body =
            "Source : all\nRange  : today\n\nSummary\n  line 1\n  line 2\n  line 3\n  line 4";

        let full = build_watch_frame(
            body,
            StatsWatchView::Summary,
            3,
            "10:52:14",
            Some("SQLite busy\x1b[31m"),
            100,
            24,
        );
        let lines: Vec<&str> = full.lines().collect();
        assert!(lines.len() <= 24);
        assert!(full.contains("Warning: SQLite busy") && full.contains("(retrying)"));
        assert!(!full.contains('\x1b'));
        assert!(lines.last().unwrap().contains(
            "Live [summary]: every 3s · updated 10:52:14 · Tab list · r refresh · q/Esc quit"
        ));

        let tall_body = (0..40)
            .map(|i| format!("row {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let clipped = build_watch_frame(
            &tall_body,
            StatsWatchView::List,
            3,
            "10:52:14",
            None,
            80,
            24,
        );
        let clipped_lines: Vec<&str> = clipped.lines().collect();
        assert_eq!(clipped_lines.len(), 24);
        assert!(clipped_lines[22].contains("more line(s)"));
        assert!(clipped_lines[23].contains("Live [list]:"));

        let small = build_watch_frame(body, StatsWatchView::Summary, 3, "10:52:14", None, 79, 24);
        assert_eq!(small, TOO_SMALL_PROMPT);
        let short = build_watch_frame(body, StatsWatchView::Summary, 3, "10:52:14", None, 80, 23);
        assert_eq!(short, TOO_SMALL_PROMPT);
        let tiny = build_watch_frame(body, StatsWatchView::Summary, 3, "10:52:14", None, 20, 5);
        assert!(UnicodeWidthStr::width(tiny.as_str()) <= 20);
        assert_eq!(
            build_watch_frame(body, StatsWatchView::Summary, 3, "10:52:14", None, 0, 24),
            ""
        );
    }

    #[test]
    fn watch_fingerprint_detects_sqlite_and_sidecar_changes_and_handles_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let cli_conv = home.join(".gemini/antigravity-cli/conversations");
        let app_dir = home.join(".gemini/antigravity");
        fs::create_dir_all(&cli_conv).unwrap();
        fs::create_dir_all(app_dir.join("conversations")).unwrap();

        let fp0_cli = compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap();
        fs::write(cli_conv.join("notes.txt"), b"hello").unwrap();
        assert_eq!(
            compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap(),
            fp0_cli
        );

        fs::write(cli_conv.join("conv1.db"), b"sqlite-stub").unwrap();
        let fp1_cli = compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap();
        assert_ne!(fp1_cli, fp0_cli);

        fs::write(cli_conv.join("conv1.db-wal"), b"wal-frame-1").unwrap();
        let fp2_cli = compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap();
        assert_ne!(fp2_cli, fp1_cli);

        fs::write(cli_conv.join("conv1.db-journal"), b"jrn").unwrap();
        let fp3_cli = compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap();
        assert_ne!(fp3_cli, fp2_cli);

        fs::write(app_dir.join("token_usage_archive.db"), b"arch-v1").unwrap();
        assert_eq!(
            compute_stats_watch_fingerprint(home, StatsSource::Cli).unwrap(),
            fp3_cli
        );
        let fp1_app = compute_stats_watch_fingerprint(home, StatsSource::App).unwrap();
        fs::write(app_dir.join("token_usage_archive.db"), b"arch-v2-longer").unwrap();
        assert_ne!(
            compute_stats_watch_fingerprint(home, StatsSource::App).unwrap(),
            fp1_app
        );

        let sym_tmp = tempfile::tempdir().unwrap();
        symlink(home.join(".gemini"), sym_tmp.path().join(".gemini")).unwrap();
        assert_eq!(
            compute_stats_watch_fingerprint(sym_tmp.path(), StatsSource::All).unwrap(),
            compute_stats_watch_fingerprint(home, StatsSource::All).unwrap()
        );

        let child_sym_tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(child_sym_tmp.path().join(".gemini")).unwrap();
        symlink(
            home.join(".gemini/antigravity-cli"),
            child_sym_tmp.path().join(".gemini/antigravity-cli"),
        )
        .unwrap();
        let child_sym_fp =
            compute_stats_watch_fingerprint(child_sym_tmp.path(), StatsSource::Cli).unwrap();
        assert_eq!(child_sym_fp.entries.len(), 1);
        assert_eq!(child_sym_fp.entries[0].0, "dir:.gemini");
    }

    #[test]
    fn map_crossterm_event_dispatches_watch_keys_and_ignores_arrows_and_alt() {
        let k = |code, mods| Event::Key(KeyEvent::new(code, mods));
        assert_eq!(
            map_crossterm_event(k(KeyCode::Char('q'), KeyModifiers::NONE)),
            Some(WatchKey::Quit)
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Some(WatchKey::Quit)
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Esc, KeyModifiers::NONE)),
            Some(WatchKey::Quit)
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Tab, KeyModifiers::NONE)),
            Some(WatchKey::ToggleView)
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Char('R'), KeyModifiers::SHIFT)),
            Some(WatchKey::Refresh)
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Up, KeyModifiers::NONE)),
            None
        );
        assert_eq!(
            map_crossterm_event(k(KeyCode::Char('q'), KeyModifiers::ALT)),
            None
        );
    }
}
