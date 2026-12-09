use crate::cli::dto::{
    extract_display_quota_groups, extract_supported_models, format_bar_and_pct,
    format_bar_and_pct_with_blocks, format_compact_reset_duration,
    format_model_groups_bullet_lines, format_relative_age, format_reset_parts,
    format_runtime_state_human, format_session_identity_human, format_unix_local_minute,
    format_window_label, group_supported_models_by_family, query_stdout_winsize, terminal_text,
    AccountViewDto, DisplayQuotaGroup,
};
use crate::cli::secret_input::{ensure_interactive_tty, ExitSignals, TermiosSignalGuard};
use crate::domain::account::DisableReasonCode;
use crate::domain::quota::{
    evaluate_account_quota, is_empty_quota_placeholder, is_unused_full_bucket_reset_time,
    observed_quota_percentage, quota_pool, QuotaEval, QuotaPool, DEFAULT_QUOTA_MAX_AGE_SECS,
};
use crate::error::{CliError, CliResult};
use crate::oauth::registry::OAuthClientRegistry;
use crate::quota::official_cli::refresh_active_slot_quota_via_official_cli_with_proxy;
use crate::session::backend::{CredentialBackend, SlotInspectState};
use crate::session::journal::reconcile_pending_journal_before_write;
use crate::session::payload::resolve_session_identity;
use crate::session::process::observe_runtime_state;
use crate::store::repository::StoreRepository;
use crate::store::transfer::export_transfer_bundle_file;
use crate::switching::executor::{
    execute_account_delete, execute_switch, slot_matches_selected_rotated_account, SwitchOptions,
};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, CellAlignment, ContentArrangement, Table};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{self, Clear, ClearType},
};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

struct RawModeGuard {
    _sig_guard: Option<TermiosSignalGuard>,
}

impl RawModeGuard {
    fn enter() -> CliResult<Self> {
        ensure_interactive_tty("tui")?;
        let sig_guard = TermiosSignalGuard::try_install_sigquit_alt(libc::STDIN_FILENO);
        terminal::enable_raw_mode().map_err(|e| {
            CliError::io(
                "tui_raw_mode_failed",
                format!("Cannot enable terminal raw mode: {e}"),
            )
        })?;
        let _ = execute!(io::stdout(), terminal::EnterAlternateScreen, cursor::Hide);
        Ok(Self {
            _sig_guard: sig_guard,
        })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), cursor::Show, terminal::LeaveAlternateScreen);
        let _ = io::stdout().flush();
        let _ = terminal::disable_raw_mode();
    }
}

pub const TUI_KEYS_LINE_1: &str =
    "Keys   : ↑/↓ select · g/G top/end · [/] reorder · Space mark · Enter/s switch · i info · q/Esc quit";
pub const TUI_KEYS_LINE_2: &str =
    "Manage : r refresh (on *) · e/E enable · d/D disable · l label · o/O export · x delete";
const TUI_DETAIL_KEYS_LINE_ACTIVE: &str =
    "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l label · r refresh · Enter/s switch · i/Esc back · q quit";
const TUI_DETAIL_KEYS_LINE_DORMANT: &str =
    "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l label · Enter/s switch · i/Esc back · q quit";
const TUI_DORMANT_REFRESH_HINT: &str =
    "Switch to this account first (press 's'), then press 'r' to refresh active quota.";
const MIN_TUI_COLS: usize = 80;
const MIN_TUI_ROWS: usize = 24;
const TUI_TOO_SMALL_LINE: &str = "Terminal too small (need >= 80x24; q to quit)";
const TRANSIENT_INFO_TTL: Duration = Duration::from_secs(3);
const TRANSIENT_ERROR_TTL: Duration = Duration::from_secs(5);
const MAX_TUI_LABEL_CHARS: usize = 64;
const MAX_TUI_EXPORT_PATH_CHARS: usize = 512;

#[derive(Debug, Clone)]
enum PendingTuiConfirm {
    DeleteAccount {
        account_id: String,
        email: String,
        clear_active_slot: bool,
    },
    DeleteMarked {
        account_ids: Vec<String>,
        includes_active: bool,
    },
    DisableAll {
        enabled_count: usize,
    },
    DisableMarked {
        account_ids: Vec<String>,
    },
    ExportBundle {
        account_ids: Vec<String>,
        output_path: PathBuf,
    },
}

fn is_active_or_selected(
    snap: &crate::store::repository::StoreSnapshot,
    session_id: &crate::domain::account::SessionIdentity,
    id: &str,
) -> bool {
    snap.index.selected_account_id.as_deref() == Some(id)
        || matches!(
            session_id,
            crate::domain::account::SessionIdentity::Matched { account_id, .. }
                | crate::domain::account::SessionIdentity::DriftedKnown { account_id, .. }
                if account_id == id
        )
}

fn export_confirm_warning_fits(cols: usize, rows: usize) -> bool {
    cols >= MIN_TUI_COLS && rows >= MIN_TUI_ROWS
}

fn export_path_looks_like_secret(raw: &str, home_dir: &Path) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if crate::error::path_looks_like_accidental_secret(Path::new(trimmed)) {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let rest_clean = rest.trim_start_matches('/');
        if !rest_clean.is_empty()
            && crate::error::path_looks_like_accidental_secret(Path::new(rest_clean))
        {
            return true;
        }
    }
    if let Ok(expanded) = expand_tui_export_path(trimmed, home_dir) {
        if crate::error::path_looks_like_accidental_secret(&expanded) {
            return true;
        }
    }
    false
}

impl PendingTuiConfirm {
    fn prompt_message(&self) -> String {
        const HINT: &str = "Press 'y' to confirm (any other key cancels).";
        match self {
            Self::DeleteAccount {
                email,
                clear_active_slot: true,
                ..
            } => format!(
                "Delete active account {} and clear active agy slot? {HINT}",
                terminal_text(email)
            ),
            Self::DeleteAccount { email, .. } => {
                format!("Delete account {}? {HINT}", terminal_text(email))
            }
            Self::DeleteMarked {
                account_ids,
                includes_active: true,
            } => format!(
                "Delete {} marked account(s) (including active agy slot)? {HINT}",
                account_ids.len()
            ),
            Self::DeleteMarked { account_ids, .. } => {
                format!("Delete {} marked account(s)? {HINT}", account_ids.len())
            }
            Self::DisableAll { enabled_count } => {
                format!("Disable all {enabled_count} account(s)? {HINT}")
            }
            Self::DisableMarked { account_ids } => {
                format!("Disable {} marked account(s)? {HINT}", account_ids.len())
            }
            Self::ExportBundle {
                account_ids,
                output_path,
            } => {
                let safe_path = if crate::error::path_looks_like_accidental_secret(output_path) {
                    "[REDACTED]".to_string()
                } else {
                    terminal_text(&output_path.to_string_lossy())
                };
                format!(
                    "PLAINTEXT tokens [y/N]: export {} to {} (0600)",
                    account_ids.len(),
                    safe_path
                )
            }
        }
    }
}

#[derive(Debug, Clone)]
enum PendingTuiInput {
    ExportPath {
        account_ids: Vec<String>,
        scope_label: String,
        buffer: String,
    },
    EditLabel {
        account_id: String,
        email: String,
        buffer: String,
    },
}

impl PendingTuiInput {
    fn prompt_message(&self, home_dir: &Path) -> String {
        match self {
            Self::ExportPath {
                scope_label,
                buffer,
                ..
            } => {
                if export_path_looks_like_secret(buffer, home_dir) {
                    format!(
                        "Export {} path: [REDACTED]_  (Ctrl+U clear / Esc)",
                        terminal_text(scope_label)
                    )
                } else {
                    format!(
                        "Export {} path: {}_  (Enter/Esc)",
                        terminal_text(scope_label),
                        terminal_text(buffer)
                    )
                }
            }
            Self::EditLabel { email, buffer, .. } => format!(
                "Label for {} (empty clears): {}_  (Enter/Esc)",
                terminal_text(email),
                terminal_text(buffer)
            ),
        }
    }

    fn max_chars(&self) -> usize {
        match self {
            Self::ExportPath { .. } => MAX_TUI_EXPORT_PATH_CHARS,
            Self::EditLabel { .. } => MAX_TUI_LABEL_CHARS,
        }
    }

    fn buffer_mut(&mut self) -> &mut String {
        match self {
            Self::ExportPath { buffer, .. } | Self::EditLabel { buffer, .. } => buffer,
        }
    }

    fn push_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        let cap = self.max_chars();
        let buf = self.buffer_mut();
        if buf.chars().count() < cap {
            buf.push(ch);
        }
    }

    fn pop_grapheme(&mut self) {
        let buf = self.buffer_mut();
        if let Some((idx, _)) =
            UnicodeSegmentation::grapheme_indices(buf.as_str(), true).next_back()
        {
            buf.truncate(idx);
        }
    }

    fn clear(&mut self) {
        self.buffer_mut().clear();
    }
}

fn default_tui_export_path(cwd: &Path, now_unix: i64) -> String {
    let stamp = jiff::Timestamp::from_second(now_unix)
        .ok()
        .map(|ts| {
            ts.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y%m%d-%H%M%S")
                .to_string()
        })
        .unwrap_or_else(|| now_unix.to_string());
    let base = format!("agy-export-{stamp}");
    let first_name = format!("{base}.json");
    if std::fs::symlink_metadata(cwd.join(&first_name)).is_err() {
        return format!("./{first_name}");
    }
    for n in 2..=999 {
        let cand = format!("{base}-{n}.json");
        if std::fs::symlink_metadata(cwd.join(&cand)).is_err() {
            return format!("./{cand}");
        }
    }
    format!("./{base}-new.json")
}

fn expand_tui_export_path(raw: &str, home_dir: &Path) -> CliResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("Export path cannot be empty."));
    }
    if trimmed == "~" {
        return Err(CliError::usage(
            "Export path must point to a file, not a directory.",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return Err(CliError::usage(
                "Export path must point to a file, not a directory.",
            ));
        }
        return Ok(home_dir.join(rest));
    }
    Ok(PathBuf::from(trimmed))
}

#[derive(Debug, Clone, Default)]
struct TransientStatus {
    message: Option<(String, Instant)>,
}

impl TransientStatus {
    fn set_info(&mut self, msg: String, now: Instant) {
        self.message = Some((msg, now + TRANSIENT_INFO_TTL));
    }

    fn set_error(&mut self, msg: String, now: Instant) {
        self.message = Some((msg, now + TRANSIENT_ERROR_TTL));
    }

    /// Clears the transient notice once its deadline has elapsed; returns `true` when state changed.
    fn expire_if_due(&mut self, now: Instant) -> bool {
        if let Some((_, deadline)) = &self.message {
            if now >= *deadline {
                self.message = None;
                return true;
            }
        }
        false
    }

    fn active_text(&self) -> Option<&str> {
        self.message.as_ref().map(|(msg, _)| msg.as_str())
    }
}

fn resolve_tui_targets<'a>(
    accounts: &'a [crate::domain::account::AccountRecord],
    cursor_idx: usize,
    marked_ids: &HashSet<String>,
) -> (Vec<&'a crate::domain::account::AccountRecord>, bool) {
    if !marked_ids.is_empty() {
        let marked: Vec<&crate::domain::account::AccountRecord> = accounts
            .iter()
            .filter(|a| marked_ids.contains(&a.id))
            .collect();
        if !marked.is_empty() {
            return (marked, true);
        }
    }
    match accounts.get(cursor_idx) {
        Some(acc) => (vec![acc], false),
        None => (Vec::new(), false),
    }
}

enum InputKeyOutcome {
    Continue(PendingTuiInput),
    Finished,
}

fn apply_pending_input_key(
    mut inp: PendingTuiInput,
    key: crossterm::event::KeyEvent,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    pending_confirm: &mut Option<PendingTuiConfirm>,
    export_confirm_warning_rendered: &mut bool,
    transient_status: &mut TransientStatus,
) -> InputKeyOutcome {
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('u' | 'U'))
    {
        inp.clear();
        return InputKeyOutcome::Continue(inp);
    }
    match key.code {
        KeyCode::Esc => {
            let msg = match inp {
                PendingTuiInput::ExportPath { .. } => "Canceled export.",
                PendingTuiInput::EditLabel { .. } => "Canceled label edit.",
            };
            transient_status.set_info(msg.into(), Instant::now());
            InputKeyOutcome::Finished
        }
        KeyCode::Backspace => {
            inp.pop_grapheme();
            InputKeyOutcome::Continue(inp)
        }
        KeyCode::Enter => {
            match inp {
                PendingTuiInput::ExportPath {
                    account_ids,
                    buffer,
                    ..
                } => {
                    if export_path_looks_like_secret(&buffer, &repo.paths().home_dir) {
                        transient_status.set_error(
                            "Export error: Export path expects a filesystem file path, not a literal credential value (redacted)."
                                .into(),
                            Instant::now(),
                        );
                    } else {
                        match expand_tui_export_path(&buffer, &repo.paths().home_dir) {
                            Ok(output_path) => {
                                let (cols, rows) = current_terminal_size();
                                if !export_confirm_warning_fits(cols as usize, rows as usize) {
                                    transient_status.set_error(
                                        "Export canceled: terminal too small to display PLAINTEXT export warning."
                                            .into(),
                                        Instant::now(),
                                    );
                                } else {
                                    *pending_confirm = Some(PendingTuiConfirm::ExportBundle {
                                        account_ids,
                                        output_path,
                                    });
                                    *export_confirm_warning_rendered = false;
                                }
                            }
                            Err(e) => {
                                transient_status.set_error(
                                    format!("Export error: {}", terminal_text(&e.message)),
                                    Instant::now(),
                                );
                            }
                        }
                    }
                }
                PendingTuiInput::EditLabel {
                    account_id,
                    email,
                    buffer,
                } => {
                    update_label_in_tui(
                        repo,
                        backend,
                        &account_id,
                        &email,
                        &buffer,
                        transient_status,
                    );
                }
            }
            InputKeyOutcome::Finished
        }
        KeyCode::Char(ch)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            inp.push_char(ch);
            InputKeyOutcome::Continue(inp)
        }
        _ => InputKeyOutcome::Continue(inp),
    }
}

/// Optional interactive SSH dashboard (`#[cfg(feature = "tui")]`).
/// Strictly delegates ALL mutations to the application service layer (`execute_switch`,
/// `refresh_active_slot_quota_via_official_cli`, `repo.with_write_lock`,
/// `export_transfer_bundle_file`) and integrates OS signal streams
/// (`SIGTERM`, `SIGINT`, `SIGHUP`, `SIGQUIT`) so terminal `ECHO` and alternate screen are reliably
/// restored even on external signal termination!
pub async fn run_interactive_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    explicit_file_backend: bool,
    proxy_override: Option<String>,
) -> CliResult<()> {
    let mut exit_sigs = ExitSignals::install();

    let _guard = RawModeGuard::enter()?;
    let mut cursor_idx: usize = 0;
    let mut scroll_offset: usize = 0;
    let mut detail_view = false;
    let mut detail_scroll: usize = 0;
    let mut marked_ids: HashSet<String> = HashSet::new();
    let mut transient_status = TransientStatus::default();
    let mut pending_confirm: Option<PendingTuiConfirm> = None;
    let mut export_confirm_warning_rendered = false;
    let mut pending_input: Option<PendingTuiInput> = None;
    let mut last_redraw = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut force_redraw = true;

    loop {
        if pending_input.is_none()
            && pending_confirm.is_none()
            && transient_status.expire_if_due(Instant::now())
        {
            force_redraw = true;
        }

        if force_redraw || last_redraw.elapsed() >= Duration::from_millis(250) {
            let snap = repo.read_snapshot()?;
            let slot_state = backend.inspect_slot(repo.paths());
            let session_id = resolve_session_identity(&slot_state, &snap);
            let rotated_active_id =
                resolve_rotated_selected_active_id(repo, &snap, &slot_state, &session_id);
            let runtime_st = observe_runtime_state(repo.paths());
            let now_unix = crate::domain::clock::current_unix_seconds();

            marked_ids.retain(|id| snap.accounts.iter().any(|a| &a.id == id));

            if snap.accounts.is_empty() {
                cursor_idx = 0;
                detail_view = false;
                detail_scroll = 0;
                pending_confirm = None;
                pending_input = None;
            } else {
                if cursor_idx >= snap.accounts.len() {
                    cursor_idx = snap.accounts.len() - 1;
                    detail_scroll = 0;
                }
                match &mut pending_input {
                    Some(PendingTuiInput::EditLabel { account_id, .. }) => {
                        if !snap.accounts.iter().any(|a| &a.id == account_id) {
                            pending_input = None;
                        }
                    }
                    Some(PendingTuiInput::ExportPath { account_ids, .. }) => {
                        account_ids.retain(|id| snap.accounts.iter().any(|a| &a.id == id));
                        if account_ids.is_empty() {
                            pending_input = None;
                        }
                    }
                    None => {}
                }
                match &mut pending_confirm {
                    Some(PendingTuiConfirm::DeleteAccount { account_id, .. }) => {
                        if !snap.accounts.iter().any(|a| &a.id == account_id) {
                            pending_confirm = None;
                        }
                    }
                    Some(PendingTuiConfirm::DeleteMarked { account_ids, .. })
                    | Some(PendingTuiConfirm::DisableMarked { account_ids })
                    | Some(PendingTuiConfirm::ExportBundle { account_ids, .. }) => {
                        account_ids.retain(|id| snap.accounts.iter().any(|a| &a.id == id));
                        if account_ids.is_empty() {
                            pending_confirm = None;
                        }
                    }
                    Some(PendingTuiConfirm::DisableAll { enabled_count }) => {
                        let live_enabled = snap.accounts.iter().filter(|a| !a.disabled).count();
                        if live_enabled == 0 {
                            pending_confirm = None;
                        } else {
                            *enabled_count = live_enabled;
                        }
                    }
                    None => {}
                }
            }

            let (term_cols, term_rows) = current_terminal_size();
            let input_msg = pending_input
                .as_ref()
                .map(|inp| inp.prompt_message(&repo.paths().home_dir));
            let confirm_msg = pending_confirm
                .as_ref()
                .map(PendingTuiConfirm::prompt_message);
            let transient_with_marks = transient_status.active_text().map(|msg| {
                if !marked_ids.is_empty() && !msg.contains("marked") {
                    format!("{msg} ({} marked)", marked_ids.len())
                } else {
                    msg.to_string()
                }
            });
            let notice = input_msg
                .as_deref()
                .or(confirm_msg.as_deref())
                .or(transient_with_marks.as_deref());

            let _ = render_dashboard_full_with_size(
                &mut TuiFrameView {
                    accounts: &snap.accounts,
                    session_id: &session_id,
                    rotated_active_id: rotated_active_id.as_deref(),
                    runtime_st: &runtime_st,
                    backend_tag: tui_session_backend_tag(repo, backend),
                    marked_ids: &marked_ids,
                    detail_view,
                    detail_scroll: &mut detail_scroll,
                    cursor_idx,
                    scroll_offset: &mut scroll_offset,
                    transient_notice: notice,
                    now_unix,
                },
                term_cols,
                term_rows,
            )?;
            export_confirm_warning_rendered =
                matches!(
                    pending_confirm,
                    Some(PendingTuiConfirm::ExportBundle { .. })
                ) && export_confirm_warning_fits(term_cols as usize, term_rows as usize);
            last_redraw = Instant::now();
            force_redraw = false;
        }

        if !event::poll(Duration::ZERO)
            .map_err(|e| CliError::io("tui_poll_error", format!("TUI event poll error: {e}")))?
        {
            tokio::select! {
                _ = exit_sigs.recv() => break,
                _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
            }
        }

        let ev = event::read()
            .map_err(|e| CliError::io("tui_read_error", format!("TUI event read error: {e}")))?;
        let key = match ev {
            Event::Resize(_, _) => {
                export_confirm_warning_rendered = false;
                force_redraw = true;
                continue;
            }
            Event::Key(k) if k.kind == KeyEventKind::Press => k,
            _ => continue,
        };

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            break;
        }

        if let Some(mut inp) = pending_input.take() {
            force_redraw = true;
            let mut current_key = key;
            let mut drained = 0usize;
            let mut quit_tui = false;
            while let InputKeyOutcome::Continue(next_inp) = apply_pending_input_key(
                inp,
                current_key,
                repo,
                backend,
                &mut pending_confirm,
                &mut export_confirm_warning_rendered,
                &mut transient_status,
            ) {
                inp = next_inp;
                if drained >= 1024 || !event::poll(Duration::ZERO).unwrap_or(false) {
                    pending_input = Some(inp);
                    break;
                }
                match event::read() {
                    Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                        if k.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(k.code, KeyCode::Char('c' | 'C'))
                        {
                            quit_tui = true;
                            break;
                        }
                        current_key = k;
                        drained += 1;
                    }
                    Ok(Event::Resize(_, _)) => {
                        export_confirm_warning_rendered = false;
                        pending_input = Some(inp);
                        break;
                    }
                    Ok(_) => {
                        pending_input = Some(inp);
                        break;
                    }
                    Err(e) => {
                        return Err(CliError::io(
                            "tui_read_error",
                            format!("TUI event read error: {e}"),
                        ));
                    }
                }
            }
            if quit_tui {
                break;
            }
            continue;
        }

        if let Some(pending) = pending_confirm.take() {
            force_redraw = true;
            let warning_was_visible = export_confirm_warning_rendered;
            export_confirm_warning_rendered = false;
            let confirmed = matches!(key.code, KeyCode::Char('y' | 'Y'))
                && !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
            match pending {
                PendingTuiConfirm::DeleteAccount {
                    account_id,
                    email,
                    clear_active_slot,
                } => {
                    if confirmed {
                        let deleted_ok = delete_account_in_tui(
                            repo,
                            backend,
                            &account_id,
                            &email,
                            clear_active_slot,
                            &mut cursor_idx,
                            &mut transient_status,
                        );
                        if deleted_ok {
                            marked_ids.remove(&account_id);
                        }
                    } else {
                        transient_status
                            .set_info("Canceled account deletion.".into(), Instant::now());
                    }
                }
                PendingTuiConfirm::DeleteMarked { account_ids, .. } => {
                    if confirmed {
                        let deleted_ids = delete_marked_accounts_in_tui(
                            repo,
                            backend,
                            &account_ids,
                            &mut cursor_idx,
                            &mut transient_status,
                        );
                        for id in deleted_ids {
                            marked_ids.remove(&id);
                        }
                    } else {
                        transient_status
                            .set_info("Canceled deleting marked accounts.".into(), Instant::now());
                    }
                }
                PendingTuiConfirm::DisableAll { .. } => {
                    if confirmed {
                        set_accounts_disabled_in_tui(
                            repo,
                            backend,
                            None,
                            true,
                            &mut transient_status,
                        );
                    } else {
                        transient_status
                            .set_info("Canceled disabling all accounts.".into(), Instant::now());
                    }
                }
                PendingTuiConfirm::DisableMarked { account_ids } => {
                    if confirmed {
                        set_accounts_disabled_in_tui(
                            repo,
                            backend,
                            Some(&account_ids),
                            true,
                            &mut transient_status,
                        );
                    } else {
                        transient_status
                            .set_info("Canceled disabling marked accounts.".into(), Instant::now());
                    }
                }
                PendingTuiConfirm::ExportBundle {
                    account_ids,
                    output_path,
                } => {
                    let (live_cols, live_rows) = current_terminal_size();
                    if confirmed {
                        if !warning_was_visible
                            || !export_confirm_warning_fits(live_cols as usize, live_rows as usize)
                        {
                            transient_status.set_error(
                                "Export canceled: terminal too small to display PLAINTEXT export warning."
                                    .into(),
                                Instant::now(),
                            );
                        } else {
                            export_accounts_in_tui(
                                repo,
                                &output_path,
                                &account_ids,
                                &mut transient_status,
                            );
                        }
                    } else {
                        transient_status.set_info("Canceled export.".into(), Instant::now());
                    }
                }
            }
            continue;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('d' | 'D'))
        {
            break;
        }

        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            continue;
        }

        let snap = repo.read_snapshot()?;
        let slot_state = backend.inspect_slot(repo.paths());
        let session_id = resolve_session_identity(&slot_state, &snap);
        let rotated_active_id =
            resolve_rotated_selected_active_id(repo, &snap, &slot_state, &session_id);
        let runtime_st = observe_runtime_state(repo.paths());
        marked_ids.retain(|id| snap.accounts.iter().any(|a| &a.id == id));
        if snap.accounts.is_empty() {
            cursor_idx = 0;
            detail_view = false;
            detail_scroll = 0;
        } else if cursor_idx >= snap.accounts.len() {
            cursor_idx = snap.accounts.len() - 1;
        }
        force_redraw = true;

        match key.code {
            KeyCode::Char('q') => break,
            KeyCode::Char(' ') => {
                if let Some(target) = snap.accounts.get(cursor_idx) {
                    if !marked_ids.remove(&target.id) {
                        marked_ids.insert(target.id.clone());
                    }
                }
                continue;
            }
            KeyCode::Char('l') => {
                if let Some(target) = snap.accounts.get(cursor_idx) {
                    let initial = target
                        .custom_label
                        .as_deref()
                        .map(|s| terminal_text(s).trim().to_string())
                        .unwrap_or_default();
                    pending_input = Some(PendingTuiInput::EditLabel {
                        account_id: target.id.clone(),
                        email: target.email.clone(),
                        buffer: initial,
                    });
                } else if !detail_view {
                    transient_status.set_info("No account to label.".into(), Instant::now());
                }
                continue;
            }
            KeyCode::Enter | KeyCode::Char('s') => {
                if let Some(target) = snap.accounts.get(cursor_idx) {
                    let frame = TuiLiveFrame {
                        repo,
                        backend,
                        accounts: &snap.accounts,
                        session_id: &session_id,
                        rotated_active_id: rotated_active_id.as_deref(),
                        runtime_st: &runtime_st,
                        marked_ids: &marked_ids,
                        detail_view,
                        cursor_idx,
                    };
                    run_single_switch_in_tui(
                        &frame,
                        &mut detail_scroll,
                        &mut scroll_offset,
                        target,
                        &mut transient_status,
                    );
                }
                continue;
            }
            KeyCode::Char('r') => {
                let interrupted = match resolve_r_refresh_target(
                    &snap.accounts,
                    &session_id,
                    rotated_active_id.as_deref(),
                    cursor_idx,
                ) {
                    Ok(target) => {
                        let frame = TuiLiveFrame {
                            repo,
                            backend,
                            accounts: &snap.accounts,
                            session_id: &session_id,
                            rotated_active_id: rotated_active_id.as_deref(),
                            runtime_st: &runtime_st,
                            marked_ids: &marked_ids,
                            detail_view,
                            cursor_idx,
                        };
                        run_single_refresh_in_tui(
                            &frame,
                            explicit_file_backend,
                            proxy_override.as_deref(),
                            &mut detail_scroll,
                            &mut scroll_offset,
                            target,
                            &mut transient_status,
                            &mut exit_sigs,
                        )
                        .await
                    }
                    Err(hint) => {
                        transient_status.set_info(hint.to_string(), Instant::now());
                        false
                    }
                };
                if interrupted {
                    break;
                }
                continue;
            }
            _ => {}
        }

        if detail_view {
            match key.code {
                KeyCode::Char('i') | KeyCode::Esc => {
                    detail_view = false;
                    detail_scroll = 0;
                }
                KeyCode::Left if cursor_idx > 0 => {
                    cursor_idx -= 1;
                    detail_scroll = 0;
                }
                KeyCode::Right if cursor_idx + 1 < snap.accounts.len() => {
                    cursor_idx += 1;
                    detail_scroll = 0;
                }
                KeyCode::Up => detail_scroll = detail_scroll.saturating_sub(1),
                KeyCode::Down => detail_scroll = detail_scroll.saturating_add(1),
                KeyCode::PageUp => detail_scroll = detail_scroll.saturating_sub(5),
                KeyCode::PageDown => detail_scroll = detail_scroll.saturating_add(5),
                KeyCode::Home | KeyCode::Char('g') => detail_scroll = 0,
                KeyCode::End | KeyCode::Char('G') => detail_scroll = usize::MAX,
                _ => force_redraw = false,
            }
            continue;
        }

        match key.code {
            KeyCode::Esc => {
                if !marked_ids.is_empty() {
                    marked_ids.clear();
                } else {
                    break;
                }
            }
            KeyCode::Char('i') => {
                if snap.accounts.is_empty() {
                    transient_status.set_info("No account to inspect.".into(), Instant::now());
                } else {
                    detail_view = true;
                    detail_scroll = 0;
                }
            }
            KeyCode::Char(ch @ ('o' | 'O')) => {
                let (targets, from_marked) = if ch == 'O' {
                    (snap.accounts.iter().collect::<Vec<_>>(), false)
                } else {
                    resolve_tui_targets(&snap.accounts, cursor_idx, &marked_ids)
                };
                if targets.is_empty() {
                    transient_status.set_info("No accounts to export.".into(), Instant::now());
                } else {
                    let cwd =
                        std::env::current_dir().unwrap_or_else(|_| repo.paths().home_dir.clone());
                    let default_path =
                        default_tui_export_path(&cwd, crate::domain::clock::current_unix_seconds());
                    let scope_label = if ch == 'O' {
                        format!("all {} account(s)", targets.len())
                    } else if from_marked {
                        format!("{} marked account(s)", targets.len())
                    } else {
                        terminal_text(&targets[0].email)
                    };
                    pending_input = Some(PendingTuiInput::ExportPath {
                        account_ids: targets.iter().map(|a| a.id.clone()).collect(),
                        scope_label,
                        buffer: default_path,
                    });
                }
            }
            KeyCode::Home | KeyCode::Char('g') => cursor_idx = 0,
            KeyCode::End | KeyCode::Char('G') if !snap.accounts.is_empty() => {
                cursor_idx = snap.accounts.len() - 1;
            }
            KeyCode::PageUp => cursor_idx = cursor_idx.saturating_sub(5),
            KeyCode::PageDown if !snap.accounts.is_empty() => {
                cursor_idx = (cursor_idx + 5).min(snap.accounts.len() - 1);
            }
            KeyCode::Char(ch @ ('[' | ']')) => reorder_selected_in_tui(
                repo,
                backend,
                &snap.accounts,
                &mut cursor_idx,
                ch == '[',
                &mut transient_status,
            ),
            KeyCode::Up => cursor_idx = cursor_idx.saturating_sub(1),
            KeyCode::Down if cursor_idx + 1 < snap.accounts.len() => cursor_idx += 1,
            KeyCode::Char(ch @ ('e' | 'd')) => {
                let disable = ch == 'd';
                let (targets, from_marked) =
                    resolve_tui_targets(&snap.accounts, cursor_idx, &marked_ids);
                if from_marked && targets.len() >= 2 {
                    let ids: Vec<String> = targets.iter().map(|a| a.id.clone()).collect();
                    if disable {
                        pending_confirm =
                            Some(PendingTuiConfirm::DisableMarked { account_ids: ids });
                    } else {
                        set_accounts_disabled_in_tui(
                            repo,
                            backend,
                            Some(&ids),
                            false,
                            &mut transient_status,
                        );
                    }
                } else if let Some(target) = targets.first().copied() {
                    let now_unix = crate::domain::clock::current_unix_seconds();
                    let res = reconcile_pending_journal_before_write(repo, backend, now_unix)
                        .and_then(|_| {
                            repo.with_write_lock(|tx| {
                                if disable {
                                    tx.mark_account_disabled(
                                        &target.id,
                                        DisableReasonCode::Manual,
                                        Some("Disabled in TUI".into()),
                                        now_unix,
                                    )
                                } else {
                                    tx.mark_account_enabled(&target.id)
                                }
                            })
                        });
                    let done_at = Instant::now();
                    let verb = if disable { "Disabled" } else { "Enabled" };
                    match res {
                        Ok(_) => transient_status
                            .set_info(format!("{verb} {}.", terminal_text(&target.email)), done_at),
                        Err(e) => transient_status
                            .set_error(format!("Error: {}", terminal_text(&e.message)), done_at),
                    }
                }
            }
            KeyCode::Char('E') => {
                if snap.accounts.is_empty() {
                    transient_status.set_info("No accounts to enable.".into(), Instant::now());
                } else {
                    set_accounts_disabled_in_tui(repo, backend, None, false, &mut transient_status);
                }
            }
            KeyCode::Char('D') => {
                if snap.accounts.is_empty() {
                    transient_status.set_info("No accounts to disable.".into(), Instant::now());
                } else {
                    let enabled_count = snap.accounts.iter().filter(|a| !a.disabled).count();
                    if enabled_count == 0 {
                        transient_status
                            .set_info("All accounts are already disabled.".into(), Instant::now());
                    } else {
                        pending_confirm = Some(PendingTuiConfirm::DisableAll { enabled_count });
                    }
                }
            }
            KeyCode::Char('x') | KeyCode::Delete => {
                let (targets, from_marked) =
                    resolve_tui_targets(&snap.accounts, cursor_idx, &marked_ids);
                if targets.is_empty() {
                    transient_status.set_info("No accounts to delete.".into(), Instant::now());
                } else if from_marked && targets.len() >= 2 {
                    pending_confirm = Some(PendingTuiConfirm::DeleteMarked {
                        includes_active: targets
                            .iter()
                            .any(|t| is_active_or_selected(&snap, &session_id, &t.id)),
                        account_ids: targets.iter().map(|a| a.id.clone()).collect(),
                    });
                } else if let Some(target) = targets.first().copied() {
                    pending_confirm = Some(PendingTuiConfirm::DeleteAccount {
                        account_id: target.id.clone(),
                        email: target.email.clone(),
                        clear_active_slot: is_active_or_selected(&snap, &session_id, &target.id),
                    });
                }
            }
            _ => {
                force_redraw = false;
            }
        }
    }

    Ok(())
}

struct TuiLiveFrame<'a> {
    repo: &'a StoreRepository,
    backend: &'a dyn CredentialBackend,
    accounts: &'a [crate::domain::account::AccountRecord],
    session_id: &'a crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&'a str>,
    runtime_st: &'a crate::domain::account::RuntimeState,
    marked_ids: &'a HashSet<String>,
    detail_view: bool,
    cursor_idx: usize,
}

impl TuiLiveFrame<'_> {
    fn redraw(&self, detail_scroll: &mut usize, scroll_offset: &mut usize, notice: Option<&str>) {
        let _ = render_dashboard_full(&mut TuiFrameView {
            accounts: self.accounts,
            session_id: self.session_id,
            rotated_active_id: self.rotated_active_id,
            runtime_st: self.runtime_st,
            backend_tag: tui_session_backend_tag(self.repo, self.backend),
            marked_ids: self.marked_ids,
            detail_view: self.detail_view,
            detail_scroll,
            cursor_idx: self.cursor_idx,
            scroll_offset,
            transient_notice: notice,
            now_unix: crate::domain::clock::current_unix_seconds(),
        });
    }
}

fn run_single_switch_in_tui(
    frame: &TuiLiveFrame<'_>,
    detail_scroll: &mut usize,
    scroll_offset: &mut usize,
    target: &crate::domain::account::AccountRecord,
    transient_status: &mut TransientStatus,
) {
    let switching_msg = format!("Switching to {}...", terminal_text(&target.email));
    frame.redraw(detail_scroll, scroll_offset, Some(&switching_msg));
    let res = OAuthClientRegistry::load(frame.repo.paths()).and_then(|registry| {
        execute_switch(
            frame.repo,
            frame.backend,
            &registry,
            &target.id,
            &SwitchOptions {
                dry_run: false,
                allow_running: false,
            },
            crate::domain::clock::current_unix_seconds(),
        )
    });
    let done_at = Instant::now();
    match res {
        Ok(out) => transient_status.set_info(format_tui_switch_status_notice(&out), done_at),
        Err(e) => transient_status.set_error(
            format!("Switch error: {}", terminal_text(&e.message)),
            done_at,
        ),
    }
}

fn tui_session_backend_tag(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
) -> &'static str {
    if repo.paths().slot_kind.is_app() {
        "app"
    } else {
        backend.name()
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_refresh_in_tui(
    frame: &TuiLiveFrame<'_>,
    explicit_file_backend: bool,
    proxy_override: Option<&str>,
    detail_scroll: &mut usize,
    scroll_offset: &mut usize,
    target: &crate::domain::account::AccountRecord,
    transient_status: &mut TransientStatus,
    exit_sigs: &mut ExitSignals,
) -> bool {
    if frame.repo.paths().slot_kind.is_app() {
        transient_status.set_info(
            "Quota refresh requires --slot cli (official agy /usage reads cli slot).".into(),
            Instant::now(),
        );
        return false;
    }
    let refreshing_msg = format!(
        "Refreshing active quota for {} via official agy...",
        terminal_text(&target.email)
    );
    frame.redraw(detail_scroll, scroll_offset, Some(&refreshing_msg));
    let now_unix = crate::domain::clock::current_unix_seconds();
    let proxy_owned = proxy_override.map(str::to_owned);
    let mut refresh_fut = std::pin::pin!(async {
        reconcile_pending_journal_before_write(frame.repo, frame.backend, now_unix)?;
        refresh_active_slot_quota_via_official_cli_with_proxy(
            frame.repo,
            frame.backend,
            explicit_file_backend,
            proxy_owned,
            Some(&target.id),
            crate::domain::clock::current_unix_seconds(),
        )
        .await
    });
    let mut interrupted_r = false;
    let refresh_res = loop {
        tokio::select! {
            _ = exit_sigs.recv() => {
                interrupted_r = true;
                break None;
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {
                let (should_exit, saw_resize) = poll_raw_tty_interrupt_or_resize();
                if should_exit {
                    interrupted_r = true;
                    break None;
                }
                if saw_resize {
                    frame.redraw(detail_scroll, scroll_offset, Some(&refreshing_msg));
                }
            }
            res = &mut refresh_fut => break Some(res),
        }
    };
    if interrupted_r {
        return true;
    }
    if let Some(res) = refresh_res {
        let done_at = Instant::now();
        match res {
            Ok(outcome) => {
                let msg = format_tui_refresh_status_notice(&outcome);
                if outcome.validation_blocked {
                    transient_status.set_error(msg, done_at);
                } else {
                    transient_status.set_info(msg, done_at);
                }
            }
            Err(e) => transient_status.set_error(
                format!("Refresh error: {}", terminal_text(&e.message)),
                done_at,
            ),
        }
    }
    false
}

fn update_label_in_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    account_id: &str,
    email: &str,
    raw_label: &str,
    transient_status: &mut TransientStatus,
) {
    let now_unix = crate::domain::clock::current_unix_seconds();
    let res = reconcile_pending_journal_before_write(repo, backend, now_unix).and_then(|_| {
        repo.with_write_lock(|tx| tx.set_account_custom_label(account_id, Some(raw_label)))
    });
    let done_at = Instant::now();
    match res {
        Ok(updated) => {
            if let Some(ref lbl) = updated.custom_label {
                transient_status.set_info(
                    format!(
                        "Updated label for {} to \"{}\".",
                        terminal_text(email),
                        terminal_text(lbl)
                    ),
                    done_at,
                );
            } else {
                transient_status.set_info(
                    format!("Cleared label for {}.", terminal_text(email)),
                    done_at,
                );
            }
        }
        Err(e) => transient_status.set_error(
            format!("Label error: {}", terminal_text(&e.message)),
            done_at,
        ),
    }
}

fn export_accounts_in_tui(
    repo: &StoreRepository,
    output_path: &Path,
    account_ids: &[String],
    transient_status: &mut TransientStatus,
) {
    let res = export_transfer_bundle_file(repo, output_path, true, false, account_ids);
    let done_at = Instant::now();
    match res {
        Ok(count) => transient_status.set_info(
            format!(
                "Exported {count} account(s) to {} (0600).",
                terminal_text(&output_path.to_string_lossy())
            ),
            done_at,
        ),
        Err(e) => transient_status.set_error(
            format!("Export error: {}", terminal_text(&e.message)),
            done_at,
        ),
    }
}

fn set_accounts_disabled_in_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    marked_ids: Option<&[String]>,
    disable: bool,
    transient_status: &mut TransientStatus,
) {
    let now_unix = crate::domain::clock::current_unix_seconds();
    let reason = if marked_ids.is_some() {
        "Disabled marked in TUI"
    } else {
        "Disabled all in TUI"
    };
    let res: CliResult<(usize, usize)> = (|| {
        reconcile_pending_journal_before_write(repo, backend, now_unix)?;
        let owned_all: Vec<String>;
        let ids: &[String] = match marked_ids {
            Some(ids) => ids,
            None => {
                owned_all = repo
                    .read_snapshot()?
                    .accounts
                    .into_iter()
                    .map(|a| a.id)
                    .collect();
                &owned_all
            }
        };
        repo.with_write_lock(|tx| {
            let (mut changed, mut found) = (0usize, 0usize);
            for id in ids {
                if let Some(acc) = tx.load_account_opt(id)? {
                    found += 1;
                    if acc.disabled != disable {
                        if disable {
                            tx.mark_account_disabled(
                                id,
                                DisableReasonCode::Manual,
                                Some(reason.into()),
                                now_unix,
                            )?;
                        } else {
                            tx.mark_account_enabled(id)?;
                        }
                        changed += 1;
                    }
                }
            }
            Ok((changed, found))
        })
    })();
    let (past, lower) = if disable {
        ("Disabled", "disabled")
    } else {
        ("Enabled", "enabled")
    };
    let done_at = Instant::now();
    match (res, marked_ids.is_some()) {
        (Ok((0, total)), true) => transient_status.set_info(
            format!("All {total} marked account(s) are already {lower}."),
            done_at,
        ),
        (Ok((changed, total)), true) => transient_status.set_info(
            format!("{past} {changed} of {total} marked account(s)."),
            done_at,
        ),
        (Ok((0, _)), false) => {
            transient_status.set_info(format!("All accounts are already {lower}."), done_at)
        }
        (Ok((n, _)), false) if !disable => {
            transient_status.set_info(format!("Enabled all {n} disabled account(s)."), done_at)
        }
        (Ok((n, _)), false) => {
            transient_status.set_info(format!("Disabled all {n} account(s)."), done_at)
        }
        (Err(e), _) => {
            transient_status.set_error(format!("Error: {}", terminal_text(&e.message)), done_at)
        }
    }
}

fn delete_marked_accounts_in_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    account_ids: &[String],
    cursor_idx: &mut usize,
    transient_status: &mut TransientStatus,
) -> Vec<String> {
    let mut deleted_ids = Vec::new();
    let mut cleared_any_slot = false;
    let mut first_error: Option<String> = None;

    for id in account_ids {
        let now_unix = crate::domain::clock::current_unix_seconds();
        let is_active = repo.read_snapshot().ok().is_some_and(|snap| {
            let sess = resolve_session_identity(&backend.inspect_slot(repo.paths()), &snap);
            is_active_or_selected(&snap, &sess, id)
        });
        match execute_account_delete(repo, backend, id, is_active, is_active, now_unix) {
            Ok((_deleted, cleared_slot)) => {
                deleted_ids.push(id.clone());
                if cleared_slot {
                    cleared_any_slot = true;
                }
            }
            Err(e) => {
                first_error = Some(e.message);
                break;
            }
        }
    }

    let remaining = repo.read_snapshot().map(|s| s.accounts.len()).unwrap_or(0);
    *cursor_idx = if remaining == 0 {
        0
    } else {
        (*cursor_idx).min(remaining - 1)
    };
    let done_at = Instant::now();
    if let Some(err_msg) = first_error {
        transient_status.set_error(
            format!(
                "Deleted {}/{} marked account(s); stopped on error: {}",
                deleted_ids.len(),
                account_ids.len(),
                terminal_text(&err_msg)
            ),
            done_at,
        );
    } else {
        transient_status.set_info(
            format!(
                "Deleted {} marked account(s){}.",
                deleted_ids.len(),
                if cleared_any_slot {
                    " and cleared active slot"
                } else {
                    ""
                }
            ),
            done_at,
        );
    }
    deleted_ids
}

fn delete_account_in_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    account_id: &str,
    _email: &str,
    clear_active_slot: bool,
    cursor_idx: &mut usize,
    transient_status: &mut TransientStatus,
) -> bool {
    let now_unix = crate::domain::clock::current_unix_seconds();
    let res = execute_account_delete(
        repo,
        backend,
        account_id,
        clear_active_slot,
        clear_active_slot,
        now_unix,
    );
    let done_at = Instant::now();
    match res {
        Ok((deleted, cleared_slot)) => {
            let remaining = repo.read_snapshot().map(|s| s.accounts.len()).unwrap_or(0);
            *cursor_idx = if remaining == 0 {
                0
            } else {
                (*cursor_idx).min(remaining - 1)
            };
            transient_status.set_info(
                format!(
                    "Deleted {}{}.",
                    terminal_text(&deleted.email),
                    if cleared_slot {
                        " and cleared active slot"
                    } else {
                        ""
                    }
                ),
                done_at,
            );
            true
        }
        Err(e) => {
            transient_status.set_error(
                format!("Delete error: {}", terminal_text(&e.message)),
                done_at,
            );
            false
        }
    }
}

fn reorder_selected_in_tui(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    accounts: &[crate::domain::account::AccountRecord],
    cursor_idx: &mut usize,
    move_up: bool,
    transient_status: &mut TransientStatus,
) {
    if accounts.len() < 2 || *cursor_idx >= accounts.len() {
        return;
    }
    let next_idx = if move_up {
        cursor_idx.saturating_sub(1)
    } else {
        (*cursor_idx + 1).min(accounts.len() - 1)
    };
    if next_idx == *cursor_idx {
        return;
    }
    let email = accounts[*cursor_idx].email.clone();
    let mut ids: Vec<String> = accounts.iter().map(|a| a.id.clone()).collect();
    ids.swap(*cursor_idx, next_idx);

    let now_unix = crate::domain::clock::current_unix_seconds();
    let res = reconcile_pending_journal_before_write(repo, backend, now_unix)
        .and_then(|_| repo.with_write_lock(|tx| tx.reorder_accounts(ids, now_unix)));
    let done_at = Instant::now();
    match res {
        Ok(_) => {
            *cursor_idx = next_idx;
            transient_status.set_info(
                format!("Moved {} to #{}.", terminal_text(&email), next_idx + 1),
                done_at,
            );
        }
        Err(e) => {
            transient_status.set_error(
                format!("Reorder error: {}", terminal_text(&e.message)),
                done_at,
            );
        }
    }
}

fn format_pct_padded(value: Option<i32>) -> String {
    match value {
        Some(v) => format!("{:>3}%", v.clamp(0, 100)),
        None => "   —".to_string(),
    }
}

fn format_age_units(diff: i64, now_label: &str, suffix: &str) -> String {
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

fn format_compact_age(updated_unix: i64, now_unix: i64) -> String {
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

const MAX_DORMANT_DUR_AGE_SECS: i64 = 24 * 3600;
const MAX_DORMANT_SESSION_DUR_SECS: i64 = 12 * 3600;

fn format_compact_duration(secs: i64) -> String {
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

fn format_last_used_age(ts_unix: i64, now_unix: i64) -> String {
    if ts_unix <= 0 {
        "never".into()
    } else {
        format_age_units(now_unix.saturating_sub(ts_unix), "just now", " ago")
    }
}

fn format_last_used_cell(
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

struct PoolHeaderBuckets {
    name: &'static str,
    short_5h: Option<(i32, String)>,
    weekly: Option<(i32, String)>,
}

struct ActiveQuotaHeader {
    label: String,
    expanded_lines: Vec<String>,
    pools: Vec<PoolHeaderBuckets>,
}

fn pool_reset_col_widths(pools: &[PoolHeaderBuckets]) -> (usize, usize) {
    let max_w = |pick: fn(&PoolHeaderBuckets) -> Option<&(i32, String)>| {
        pools
            .iter()
            .filter_map(|p| pick(p).map(|(_, rst)| display_width(rst) + 2))
            .max()
            .unwrap_or(0)
    };
    (max_w(|p| p.short_5h.as_ref()), max_w(|p| p.weekly.as_ref()))
}

fn format_padded_bucket(win_label: &str, pct: i32, rst: &str, max_rst_w: usize) -> String {
    let tag = format!("({rst})");
    let pad = max_rst_w.saturating_sub(display_width(&tag));
    format!(
        "{win_label} {} {}{tag}",
        format_pct_padded(Some(pct)),
        " ".repeat(pad)
    )
}

#[allow(clippy::too_many_arguments)]
fn format_pool_bucket_line(
    pool_label: &str,
    pool_w: usize,
    lead_gap: &str,
    mid_sep: &str,
    wk_label: &str,
    p: &PoolHeaderBuckets,
    max_5h_w: usize,
    max_wk_w: usize,
) -> String {
    let body = match (&p.short_5h, &p.weekly) {
        (Some((p5, r5)), Some((pw, rw))) => format!(
            "{}{mid_sep}{}",
            format_padded_bucket("5h", *p5, r5, max_5h_w),
            format_padded_bucket(wk_label, *pw, rw, max_wk_w),
        ),
        (None, Some((pw, rw))) => format_padded_bucket(wk_label, *pw, rw, max_wk_w),
        (Some((p5, r5)), None) => format_padded_bucket("5h", *p5, r5, max_5h_w),
        (None, None) => return String::new(),
    };
    format!("{pool_label:<pool_w$}{lead_gap}{body}")
}

fn prefix_first_line(first_prefix: &str, lines: impl Iterator<Item = String>) -> Vec<String> {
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

fn fits_width(lines: &[String], max_cols: usize) -> bool {
    lines.iter().all(|l| display_width(l) <= max_cols)
}

impl ActiveQuotaHeader {
    fn placeholder(label: String, line: &str) -> Self {
        Self {
            label,
            expanded_lines: vec![line.into()],
            pools: Vec::new(),
        }
    }

    /// Expanded quota header for supported terminals (`>= 80x24`): wide inline, compact inline,
    /// or standalone header line when pool lines exceed 80 columns.
    fn render_expanded_lines(&self, label_w: usize, cols: usize) -> Vec<String> {
        let wide_pfx = format!("{:<label_w$} : ", self.label);
        let tier1 = prefix_first_line(&wide_pfx, self.expanded_lines.iter().cloned());
        if self.pools.is_empty() || fits_width(&tier1, cols) {
            return tier1
                .into_iter()
                .map(|l| truncate_to_cols(&l, cols))
                .collect();
        }
        let (max_5h_w, max_wk_w) = pool_reset_col_widths(&self.pools);
        let compact_line = |p: &PoolHeaderBuckets| {
            format_pool_bucket_line(p.name, 10, " ", " · ", "Wk", p, max_5h_w, max_wk_w)
        };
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

fn resolve_rotated_selected_active_id(
    repo: &StoreRepository,
    snap: &crate::store::repository::StoreSnapshot,
    slot_state: &SlotInspectState,
    session_id: &crate::domain::account::SessionIdentity,
) -> Option<String> {
    if !matches!(
        session_id,
        crate::domain::account::SessionIdentity::DriftedExternal { .. }
    ) {
        return None;
    }
    if let (SlotInspectState::Present(parsed), Some(sel_acc)) =
        (slot_state, snap.selected_account())
    {
        if slot_matches_selected_rotated_account(repo, snap, parsed, sel_acc) {
            return Some(sel_acc.id.clone());
        }
    }
    None
}

fn resolve_active_slot_account_id<'a>(
    session_id: &'a crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&'a str>,
) -> Option<&'a str> {
    match session_id {
        crate::domain::account::SessionIdentity::Matched { account_id, .. }
        | crate::domain::account::SessionIdentity::DriftedKnown { account_id, .. } => {
            Some(account_id.as_str())
        }
        crate::domain::account::SessionIdentity::DriftedExternal { .. } => rotated_active_id,
        _ => None,
    }
}

fn resolve_active_account<'a>(
    accounts: &'a [crate::domain::account::AccountRecord],
    session_id: &crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&str>,
) -> Option<&'a crate::domain::account::AccountRecord> {
    resolve_active_slot_account_id(session_id, rotated_active_id)
        .and_then(|id| accounts.iter().find(|a| a.id == id))
}

fn build_active_quota_header(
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
    let expanded_lines = pools
        .iter()
        .map(|p| format_pool_bucket_line(p.name, 10, "  ", "  · ", "Weekly", p, max_5h_w, max_wk_w))
        .filter(|l| !l.is_empty())
        .collect();

    ActiveQuotaHeader {
        label,
        expanded_lines,
        pools,
    }
}

/// Poll non-blocking raw-mode terminal events while an async refresh (`r`) is in flight.
/// Because `enable_raw_mode()` clears `ISIG`, pressing `Ctrl+C` on the keyboard delivers `0x03`
/// on `stdin` rather than an OS `SIGINT` signal. Returns `(should_exit_tui, saw_resize)`.
fn poll_raw_tty_interrupt_or_resize() -> (bool, bool) {
    let mut saw_resize = false;
    while event::poll(Duration::ZERO).unwrap_or(false) {
        match event::read() {
            Ok(Event::Resize(_, _)) => {
                saw_resize = true;
            }
            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                if (k.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(k.code, KeyCode::Char('c' | 'C' | 'd' | 'D')))
                    || (!k
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && k.code == KeyCode::Char('q'))
                    || k.code == KeyCode::Esc
                {
                    return (true, saw_resize);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    (false, saw_resize)
}

/// Interaction T2: `r` is completely decoupled from `Space` multi-select and ONLY refreshes when
/// the cursor is on the currently active (`*`) official-slot account; pressing `r` on a dormant
/// account makes zero requests and shows a gentle status hint to switch with `s` first.
fn resolve_r_refresh_target<'a>(
    accounts: &'a [crate::domain::account::AccountRecord],
    session_id: &crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&str>,
    cursor_idx: usize,
) -> Result<&'a crate::domain::account::AccountRecord, &'static str> {
    let Some(target) = accounts.get(cursor_idx) else {
        return Err("No account selected.");
    };
    if resolve_active_slot_account_id(session_id, rotated_active_id) == Some(target.id.as_str()) {
        Ok(target)
    } else {
        Err(TUI_DORMANT_REFRESH_HINT)
    }
}

fn current_terminal_size() -> (u16, u16) {
    query_stdout_winsize()
        .filter(|&(cols, rows)| cols > 0 && rows > 0)
        .unwrap_or_else(|| terminal::size().unwrap_or((120, 24)))
}

struct TuiFrameView<'a> {
    accounts: &'a [crate::domain::account::AccountRecord],
    session_id: &'a crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&'a str>,
    runtime_st: &'a crate::domain::account::RuntimeState,
    backend_tag: &'a str,
    marked_ids: &'a HashSet<String>,
    detail_view: bool,
    detail_scroll: &'a mut usize,
    cursor_idx: usize,
    scroll_offset: &'a mut usize,
    transient_notice: Option<&'a str>,
    now_unix: i64,
}

fn render_dashboard_full(view: &mut TuiFrameView<'_>) -> CliResult<String> {
    let (term_cols, term_rows) = current_terminal_size();
    render_dashboard_full_with_size(view, term_cols, term_rows)
}

fn render_dashboard_full_with_size(
    view: &mut TuiFrameView<'_>,
    term_cols: u16,
    term_rows: u16,
) -> CliResult<String> {
    let rendered = build_dashboard_frame_full(view, term_cols, term_rows);

    let mut out = io::stdout();
    execute!(out, cursor::MoveTo(0, 0), Clear(ClearType::All))
        .map_err(|e| CliError::io("tui_draw_error", format!("TUI draw error: {e}")))?;
    out.write_all(rendered.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|e| CliError::io("tui_write_error", format!("TUI write error: {e}")))?;
    Ok(rendered)
}

fn format_tui_switch_status_notice(out: &crate::switching::executor::SwitchOutcome) -> String {
    let id = terminal_text(&out.target_account_id);
    let email = terminal_text(&out.target_email);
    if out.validation_blocked && out.runtime_warning.is_some() {
        format!("Switched (verify-blocked): open new agy to verify, press r — {email} ({id})")
    } else if out.validation_blocked {
        format!("Switched (verify-blocked): open agy to verify, press r — {email} ({id})")
    } else if out.runtime_warning.is_some() {
        format!(
            "Switched active slot to {id} ({email}) — running `agy` keeps startup login; new `agy` uses this account."
        )
    } else {
        format!("Switched active slot to {id} ({email}).")
    }
}

fn format_tui_refresh_status_notice(
    outcome: &crate::quota::official_cli::ActiveSlotQuotaRefreshOutcome,
) -> String {
    let id = terminal_text(&outcome.account.id);
    let email = terminal_text(&outcome.account.email);
    if outcome.validation_blocked {
        format!("Refresh blocked (verify-blocked): open agy to verify, press r — {email} ({id})")
    } else {
        format!("Refreshed quota for {email}.")
    }
}

fn format_account_email_with_label(acc: &crate::domain::account::AccountRecord) -> String {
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

fn format_marked_footer_summary(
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

fn format_token_expiry_countdown(expiry_unix: i64, now_unix: i64) -> String {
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

fn format_detail_model_groups_lines(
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

fn account_state_label(disabled: bool, validation_blocked: bool) -> &'static str {
    if disabled {
        "disabled"
    } else if validation_blocked {
        "verify-blocked"
    } else {
        "ok"
    }
}

fn format_row_marker(is_cur: bool, is_sel: bool, is_marked: bool) -> &'static str {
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

fn format_dashboard_title(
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

fn pick_wide_or_compact(cols: usize, full: &'static str, compact: &'static str) -> String {
    let candidate = if cols >= display_width(full) {
        full
    } else {
        compact
    };
    truncate_to_cols(candidate, cols)
}

fn build_account_detail_lines(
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
                        let sort_key = if win == "Weekly" {
                            0
                        } else if win == "5h" {
                            1
                        } else {
                            2
                        };
                        let pct = observed_quota_percentage(
                            b.remaining_fraction,
                            b.remaining_fraction_known,
                        );
                        let (reset_dt, reset_paren) = if is_unused_full_bucket_reset_time(
                            &b.reset_time,
                            b.remaining_fraction,
                            b.remaining_fraction_known,
                        ) {
                            ("—".into(), None)
                        } else {
                            format_reset_parts(&b.reset_time, now_unix)
                        };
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
        let format_reset_aligned = |dt: &str, paren: Option<&str>, gap: &str| -> String {
            match paren {
                Some(p) => {
                    let pad = max_paren_w.saturating_sub(display_width(p));
                    format!("{dt}{gap}{}{p}", " ".repeat(pad))
                }
                None => dt.to_string(),
            }
        };
        fn dt_no_year(dt: &str) -> &str {
            if dt.len() >= 16 && dt.as_bytes()[4] == b'-' && dt.is_char_boundary(5) {
                &dt[5..]
            } else {
                dt
            }
        }
        let render_tier = |blocks: usize, gap: &str, drop_year: bool| -> Vec<String> {
            detail_quota_rows
                .iter()
                .map(|row| {
                    let prefix = if row.first_in_pool {
                        format!("  {:<10}", row.pool_label)
                    } else {
                        "            ".to_string()
                    };
                    let meter = if blocks == 10 && !drop_year {
                        format_bar_and_pct(row.pct)
                    } else {
                        format_bar_and_pct_with_blocks(row.pct, blocks)
                    };
                    let dt = if drop_year {
                        dt_no_year(&row.reset_dt)
                    } else {
                        row.reset_dt.as_str()
                    };
                    let reset_col = format_reset_aligned(dt, row.reset_paren.as_deref(), gap);
                    format!("{prefix}  {:<6} {meter}{gap}{reset_col}", row.win)
                })
                .collect()
        };
        let final_rows = [
            (10, "  ", false),
            (10, " ", false),
            (10, " ", true),
            (8, " ", true),
        ]
        .into_iter()
        .find_map(|(blocks, gap, drop_year)| {
            let cand = render_tier(blocks, gap, drop_year);
            fits_width(&cand, inner_width).then_some(cand)
        })
        .unwrap_or_else(|| render_tier(8, " ", true));
        lines.extend(final_rows);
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

struct DetailViewportSlice<'a> {
    visible: &'a [String],
    above: usize,
    below: usize,
}

fn slice_detail_lines_with_scroll<'a>(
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

fn format_detail_card_border(left: char, right: char, label: Option<&str>, cols: usize) -> String {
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

#[allow(clippy::too_many_arguments)]
fn render_detail_card_lines(
    acc: &crate::domain::account::AccountRecord,
    is_selected: bool,
    is_marked: bool,
    detail_scroll: &mut usize,
    now_unix: i64,
    cols: usize,
    avail_rows: usize,
) -> Vec<String> {
    if avail_rows < 3 || cols < 6 {
        return Vec::new();
    }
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

fn detail_keys_help_for_width(cols: usize, is_active: bool) -> String {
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

fn build_dashboard_frame_full(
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

    let clean_backend_tag = match backend_tag.trim().to_ascii_lowercase().as_str() {
        "dual" | "secret_service_dual" => "dual",
        "keyring" | "secret_service_keyring" => "keyring",
        "app" | "app/file" => "app",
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
    let last_used_hdr = "Last Used (dur)";
    let num_table_cols = 5 + usize::from(show_id_col);
    let table_border_overhead = 3 * num_table_cols + 1;

    let idx_col_w = accounts.len().to_string().len().max(3); // fits `"..."` and `"12"`
    let sel_col_w = 3usize; // `"Sel"` / `">*+"`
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
    let last_used_col_w = last_used_cells
        .iter()
        .map(|s| display_width(s))
        .max()
        .unwrap_or(display_width(last_used_hdr))
        .clamp(display_width(last_used_hdr), 22);
    let state_col_w = accounts
        .iter()
        .map(|a| {
            let dto =
                AccountViewDto::from_record_at(a, active_slot_id == Some(a.id.as_str()), now_unix);
            display_width(account_state_label(dto.disabled, dto.validation_blocked))
        })
        .max()
        .unwrap_or(5)
        .clamp(5, 14);

    let non_email_total =
        table_border_overhead + idx_col_w + sel_col_w + id_col_w + last_used_col_w + state_col_w;
    let email_col_budget = cols.saturating_sub(non_email_total);

    let render_slice =
        |start: usize, end: usize, show_top_dots: bool, show_bottom_dots: bool| -> String {
            let mut headers = vec![
                Cell::new("#").set_alignment(CellAlignment::Right),
                Cell::new("Sel"),
            ];
            if show_id_col {
                headers.push(Cell::new("ID"));
            }
            headers.push(Cell::new("Email"));
            headers.push(Cell::new(last_used_hdr));
            headers.push(Cell::new("State"));

            let mut table = Table::new();
            table
                .load_preset(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Disabled)
                .set_header(headers);

            let effective_email_cap = email_col_budget.max(5);
            let make_dots_row = |label: String| -> Vec<Cell> {
                let mut cells = vec![
                    Cell::new("...").set_alignment(CellAlignment::Right),
                    Cell::new(""),
                ];
                if show_id_col {
                    cells.push(Cell::new(""));
                }
                cells.push(Cell::new(truncate_to_cols(&label, effective_email_cap)));
                cells.push(Cell::new(""));
                cells.push(Cell::new(""));
                cells
            };

            if show_top_dots && start > 0 {
                table.add_row(make_dots_row(format!("... ({start} more above)")));
            }

            for idx in start..end {
                let acc = &accounts[idx];
                let dto = AccountViewDto::from_record_at(
                    acc,
                    active_slot_id == Some(acc.id.as_str()),
                    now_unix,
                );
                let is_marked = marked_ids.contains(&acc.id);
                let row_no = format!("{}", idx + 1);
                let pointer = format_row_marker(idx == cur, dto.is_selected, is_marked);
                let last_used_str = truncate_to_cols(&last_used_cells[idx], last_used_col_w);
                let state_str = truncate_to_cols(
                    account_state_label(dto.disabled, dto.validation_blocked),
                    state_col_w,
                );
                let mut cells = vec![
                    Cell::new(row_no).set_alignment(CellAlignment::Right),
                    Cell::new(pointer),
                ];
                if show_id_col {
                    cells.push(Cell::new(truncate_to_cols(
                        &terminal_text(&dto.id),
                        id_col_w,
                    )));
                }
                cells.push(Cell::new(truncate_to_cols(
                    &format_account_email_with_label(acc),
                    effective_email_cap,
                )));
                cells.push(Cell::new(last_used_str));
                cells.push(Cell::new(state_str));
                table.add_row(cells);
            }

            if show_bottom_dots && end < accounts.len() {
                let below = accounts.len() - end;
                table.add_row(make_dots_row(format!("... ({below} more below)")));
            }

            table.to_string()
        };

    let fixed_chrome_lines = 1 + status_header_lines.len() + 1 + footer_help_lines.len() + 1;
    let max_table_lines = rows.saturating_sub(fixed_chrome_lines);
    let mut frame_lines: Vec<String> = Vec::with_capacity(rows);

    if accounts.is_empty() {
        *view.scroll_offset = 0;
        frame_lines.push(truncate_to_cols(
            "agy-switch-cli Headless SSH Dashboard  [0 accounts]",
            cols,
        ));
        frame_lines.extend(status_header_lines);
        frame_lines.push(String::new());
        for line in render_slice(0, 0, false, false).lines() {
            frame_lines.push(truncate_to_cols(line, cols));
        }
    } else {
        let max_rows_upper = max_table_lines.saturating_sub(4).max(1);
        let (start, end, show_top, show_bottom) = compute_viewport_with_indicators(
            accounts.len(),
            cur,
            *view.scroll_offset,
            max_rows_upper,
        );
        *view.scroll_offset = start;
        let title = format_dashboard_title(start, end, accounts.len(), &marked_title_part);
        frame_lines.push(truncate_to_cols(&title, cols));
        frame_lines.extend(status_header_lines);
        frame_lines.push(String::new());
        for line in render_slice(start, end, show_top, show_bottom).lines() {
            frame_lines.push(truncate_to_cols(line, cols));
        }
    }
    frame_lines.extend(footer_help_lines);
    if !status_line.is_empty() {
        frame_lines.push(status_line);
    }

    frame_lines.truncate(rows);
    frame_lines.join("\r\n")
}

fn compute_viewport_with_indicators(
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

fn keys_help_two_lines_for_width(cols: usize) -> [String; 2] {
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

fn display_width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

fn truncate_to_cols(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if display_width(s) <= max_cols {
        return s.to_string();
    }
    if max_cols == 1 {
        return "…".into();
    }
    let max_cluster_chars = max_cols.saturating_mul(16).max(64);
    let mut buf = String::new();
    let mut best_len = 0usize;
    for g in UnicodeSegmentation::graphemes(s, true) {
        if g.chars().take(max_cluster_chars + 1).count() > max_cluster_chars {
            break;
        }
        buf.push_str(g);
        if display_width(&buf) > max_cols {
            break;
        }
        buf.push('…');
        let with_ellipsis_w = display_width(&buf);
        buf.pop();
        if with_ellipsis_w <= max_cols {
            best_len = buf.len();
        }
    }
    buf.truncate(best_len);
    buf.push('…');
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::account::{AccountRecord, RuntimeState, SessionIdentity};
    use crate::domain::quota::{QuotaBucket, QuotaGroup, QuotaObservation, QuotaSourceEnv};
    use crate::domain::token::TokenRecord;

    fn mk_bucket(id: &str, window: &str, frac: f64, reset_time: &str) -> QuotaBucket {
        QuotaBucket {
            bucket_id: id.into(),
            display_name: Some(id.into()),
            description: None,
            window: window.into(),
            remaining_fraction: frac,
            remaining_fraction_known: Some(true),
            reset_time: reset_time.into(),
        }
    }

    fn mk_account(idx: usize) -> AccountRecord {
        let now = 1_800_000_000i64;
        let mut acc = AccountRecord::new(
            format!("00000000-0000-4000-8000-{idx:012}"),
            format!("user{idx}@example.com"),
            TokenRecord {
                access_token: format!("ya29.tok-{idx}"),
                refresh_token: format!("1//rt-{idx}"),
                expires_in: 3600,
                expiry_timestamp: now + 3600,
                token_type: "Bearer".into(),
                id_token: None,
                oauth_client_key: None,
                granted_scopes: None,
                project_id: None,
                is_gcp_tos: true,
            },
            now - 7200,
        );
        acc.last_used = now - (idx as i64) * 300;
        acc
    }

    #[allow(clippy::too_many_arguments)]
    fn render_at(
        accounts: &[AccountRecord],
        session_id: &SessionIdentity,
        backend_tag: &str,
        marked: &HashSet<String>,
        detail_view: bool,
        cursor_idx: usize,
        scroll_offset: &mut usize,
        detail_scroll: &mut usize,
        notice: Option<&str>,
        now_unix: i64,
        cols: u16,
        rows: u16,
    ) -> String {
        build_dashboard_frame_full(
            &mut TuiFrameView {
                accounts,
                session_id,
                rotated_active_id: None,
                runtime_st: &RuntimeState::Idle,
                backend_tag,
                marked_ids: marked,
                detail_view,
                detail_scroll,
                cursor_idx,
                scroll_offset,
                transient_notice: notice,
                now_unix,
            },
            cols,
            rows,
        )
    }

    fn assert_bounds(frame: &str, cols: u16, rows: u16) -> Vec<&str> {
        let lines: Vec<&str> = if frame.is_empty() {
            Vec::new()
        } else {
            frame.split("\r\n").collect()
        };
        assert!(
            lines.len() <= rows as usize,
            "height {} > {rows}",
            lines.len()
        );
        for line in &lines {
            assert!(
                display_width(line) <= cols as usize,
                "width {} > {cols}: {line:?}",
                display_width(line)
            );
        }
        lines
    }

    #[test]
    fn below_80x24_shows_single_line_prompt_and_disables_export_confirm() {
        let accounts = vec![mk_account(1)];
        let sess = SessionIdentity::Matched {
            account_id: accounts[0].id.clone(),
            email: accounts[0].email.clone(),
            expiry: "2099-01-01T00:00:00Z".into(),
        };
        let empty = HashSet::new();
        let now = 1_800_000_000i64;
        for (cols, rows) in [(0u16, 0u16), (0, 24), (80, 0)] {
            let (mut s, mut d) = (0, 0);
            assert!(render_at(
                &accounts, &sess, "file", &empty, false, 0, &mut s, &mut d, None, now, cols, rows
            )
            .is_empty());
        }
        for (cols, rows) in [(79u16, 24u16), (80, 23), (50, 12), (20, 4), (1, 1)] {
            assert!(!export_confirm_warning_fits(cols as usize, rows as usize));
            for detail in [false, true] {
                let (mut s, mut d) = (0, 0);
                let frame = render_at(
                    &accounts,
                    &sess,
                    "file",
                    &empty,
                    detail,
                    0,
                    &mut s,
                    &mut d,
                    Some("PLAINTEXT [y/N]"),
                    now,
                    cols,
                    rows,
                );
                let lines = assert_bounds(&frame, cols, rows);
                assert_eq!(lines.len(), 1);
                if cols >= 46 {
                    assert_eq!(lines[0], TUI_TOO_SMALL_LINE);
                }
                assert!(!frame.contains("PLAINTEXT"));
            }
        }
        assert!(export_confirm_warning_fits(80, 24));
    }

    #[test]
    fn supported_viewport_bounds_scrolling_height_and_unicode_truncation() {
        let mut accounts: Vec<AccountRecord> = (1..=18).map(mk_account).collect();
        accounts[0].email =
            "very.long.unicode.email.⌚🎉👩‍💻.example.address@subdomain.example.com".into();
        accounts[0].custom_label = Some("主号 🚀".into());
        let sess = SessionIdentity::Matched {
            account_id: accounts[0].id.clone(),
            email: accounts[0].email.clone(),
            expiry: "2099-01-01T00:00:00Z".into(),
        };
        let empty = HashSet::new();
        let now = 1_800_000_000i64;

        for (cols, rows) in [(80u16, 24u16), (120, 24), (152, 28)] {
            let (mut s, mut d) = (0, 0);
            let mut heights = HashSet::new();
            for cur in [0, 3, 9, 17] {
                let frame = render_at(
                    &accounts, &sess, "dual", &empty, false, cur, &mut s, &mut d, None, now, cols,
                    rows,
                );
                let lines = assert_bounds(&frame, cols, rows);
                heights.insert(lines.len());
                assert!(frame.contains("Session [dual]"));
                if cols >= 152 {
                    assert!(frame.contains("00000000-0000-4000-8000"));
                } else {
                    assert!(!frame.contains("00000000-0000-4000-8000"));
                }
            }
            assert_eq!(
                heights.len(),
                1,
                "frame height must stay constant at {cols}x{rows}"
            );
        }

        let wide = truncate_to_cols("⌚🎉👩‍💻abcdef", 6);
        assert!(display_width(&wide) <= 6);
        assert_eq!(truncate_to_cols("abcdef", 1), "…");
        assert_eq!(truncate_to_cols("abcdef", 0), "");

        // Empty list renders cleanly at 80x24
        let (mut s, mut d) = (0, 0);
        let empty_frame = render_at(
            &[],
            &SessionIdentity::Uninitialized,
            "app",
            &empty,
            false,
            0,
            &mut s,
            &mut d,
            None,
            now,
            80,
            24,
        );
        assert_bounds(&empty_frame, 80, 24);
        assert!(empty_frame.contains("Session [app]"));
    }

    #[test]
    fn detail_card_quota_header_last_used_and_verify_blocked_notice_fit_80_cols() {
        let now = 1_800_000_000i64;
        let mut a1 = mk_account(1);
        a1.last_switched_in_at = Some(now - 3900);
        a1.quota = Some(QuotaObservation {
            last_updated: now - 600,
            source_env: QuotaSourceEnv::OfficialCli,
            summary_source_env: None,
            is_forbidden: false,
            forbidden_reason: None,
            models: Vec::new(),
            quota_groups: Some(vec![
                QuotaGroup {
                    display_name: "Gemini 3.1".into(),
                    description: Some("Gemini 3.1 Pro, Gemini 3 Flash".into()),
                    buckets: vec![
                        mk_bucket("gemini-5h", "5h", 0.75, "2027-01-15T12:00:00Z"),
                        mk_bucket("gemini-weekly", "Weekly", 0.50, "2027-01-20T08:00:00Z"),
                    ],
                },
                QuotaGroup {
                    display_name: "Claude / GPT".into(),
                    description: None,
                    buckets: vec![mk_bucket(
                        "3p-weekly",
                        "Weekly",
                        1.0,
                        "2027-01-20T08:00:00Z",
                    )],
                },
            ]),
        });
        let mut a2 = mk_account(2);
        a2.last_switched_in_at = Some(now - 7200);
        a2.last_switched_out_at = Some(now - 1800);
        a2.validation_blocked = true;

        assert_eq!(format_last_used_cell(&a1, true, now), "active (1h5m)");
        assert!(format_last_used_cell(&a2, false, now).contains("(1h30m)"));

        let accounts = vec![a1.clone(), a2.clone()];
        let sess = SessionIdentity::Matched {
            account_id: a1.id.clone(),
            email: a1.email.clone(),
            expiry: "2099-01-01T00:00:00Z".into(),
        };
        let mut marked = HashSet::new();
        marked.insert(a2.id.clone());

        let (mut s, mut d) = (0, 0);
        let list_frame = render_at(
            &accounts, &sess, "file", &marked, false, 0, &mut s, &mut d, None, now, 80, 24,
        );
        assert_bounds(&list_frame, 80, 24);
        assert!(list_frame.contains("Marked (1):"));

        let detail_frame = render_at(
            &accounts, &sess, "file", &marked, true, 0, &mut s, &mut d, None, now, 80, 24,
        );
        let dlines = assert_bounds(&detail_frame, 80, 24);
        assert!(dlines
            .iter()
            .any(|l| l.starts_with('┌') && l.ends_with('┐')));
        assert!(detail_frame.contains("Gemini"));
        assert!(detail_frame.contains("Claude/GPT"));

        // Transient status TTL expiry & r-refresh dormant guard
        let mut ts = TransientStatus::default();
        let t0 = Instant::now();
        ts.set_info("ok".into(), t0);
        assert!(!ts.expire_if_due(t0 + Duration::from_secs(1)));
        assert!(ts.expire_if_due(t0 + TRANSIENT_INFO_TTL));
        assert!(resolve_r_refresh_target(&accounts, &sess, None, 0).is_ok());
        assert_eq!(
            resolve_r_refresh_target(&accounts, &sess, None, 1).unwrap_err(),
            TUI_DORMANT_REFRESH_HINT
        );

        // Verify-blocked switch status notice fits 80 columns
        let out = crate::switching::executor::SwitchOutcome {
            dry_run: false,
            previous_selected_id: Some(a1.id),
            target_account_id: "acc-2".into(),
            target_email: "bob@example.com".into(),
            token_refreshed: false,
            refresh_token_rotated: false,
            runtime_warning: None,
            validation_blocked: true,
            validation_warning: None,
        };
        let notice = format_tui_switch_status_notice(&out);
        let status_80 = truncate_to_cols(&format!("Status: {notice}"), 80);
        assert!(status_80.contains("verify-blocked") && status_80.contains("press r"));
        assert!(display_width(&status_80) <= 80);

        // Secret-looking export path is redacted in prompt
        let inp = PendingTuiInput::ExportPath {
            account_ids: vec!["acc-1".into()],
            scope_label: "1 account".into(),
            buffer: "1//0gSUPER_SECRET_REFRESH_TOKEN_VALUE_1234567890".into(),
        };
        let prompt = inp.prompt_message(Path::new("/tmp"));
        assert!(prompt.contains("[REDACTED]") && !prompt.contains("SUPER_SECRET"));
    }

    #[test]
    fn tui_delete_active_account_preserves_journal_on_partial_commit() {
        use crate::paths::HeadlessPaths;
        use crate::session::backend::{
            BackendPreWriteSnapshot, BackendReplicaInspection, FileSessionBackend,
        };
        use crate::session::payload::serialize_session_payload_for_account;

        struct DualClearFailBackend;
        impl CredentialBackend for DualClearFailBackend {
            fn name(&self) -> &'static str {
                "dual"
            }
            fn uses_keyring(&self) -> bool {
                true
            }
            fn inspect_slot(&self, paths: &HeadlessPaths) -> SlotInspectState {
                FileSessionBackend.inspect_slot(paths)
            }
            fn inspect_replicas(&self, paths: &HeadlessPaths) -> BackendReplicaInspection {
                let f = self.inspect_slot(paths);
                BackendReplicaInspection {
                    backend_name: "dual",
                    uses_keyring: true,
                    uses_file: true,
                    keyring: Some(f.clone()),
                    keyring_all_collections_uniform: true,
                    file: f,
                }
            }
            fn snapshot_before_write(&self, paths: &HeadlessPaths) -> CliResult<Option<Vec<u8>>> {
                FileSessionBackend.snapshot_before_write(paths)
            }
            fn snapshot_replicas_before_write(
                &self,
                paths: &HeadlessPaths,
            ) -> CliResult<BackendPreWriteSnapshot> {
                let fb = self.snapshot_before_write(paths)?;
                Ok(BackendPreWriteSnapshot {
                    backend_name: "dual",
                    uses_keyring: true,
                    uses_file: true,
                    keyring_bytes: fb.clone(),
                    keyring_uniform: true,
                    file_bytes: fb,
                })
            }
            fn write_slot(&self, paths: &HeadlessPaths, payload: &str) -> CliResult<()> {
                FileSessionBackend.write_slot(paths, payload)
            }
            fn remove_slot(&self, _paths: &HeadlessPaths) -> CliResult<()> {
                Err(CliError::partial_commit(
                    "recovery_incomplete",
                    "simulated NoReply",
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        std::fs::create_dir_all(&paths.active_slot_dir).unwrap();
        let repo = StoreRepository::new(paths.clone());
        let a1 = mk_account(1);
        repo.with_write_lock(|tx| tx.upsert_account(a1.clone(), true, 100))
            .unwrap();
        FileSessionBackend
            .write_slot(&paths, &serialize_session_payload_for_account(&a1).unwrap())
            .unwrap();

        let mut cursor = 0usize;
        let mut status = TransientStatus::default();
        let ok = delete_account_in_tui(
            &repo,
            &DualClearFailBackend,
            &a1.id,
            &a1.email,
            true,
            &mut cursor,
            &mut status,
        );
        assert!(!ok);
        assert!(status.active_text().unwrap_or("").contains("Delete error:"));
        assert!(paths.switch_journal_file().exists());
        assert!(repo.read_account_unchecked(&a1.id).is_ok());
    }
}
