mod actions;
mod detail;
mod render;
mod state;
#[cfg(test)]
mod tests;

use crate::cli::dto::{
    extract_display_quota_groups, extract_supported_models, format_bar_and_pct_with_blocks,
    format_bucket_reset_parts, format_compact_reset_duration, format_model_groups_bullet_lines,
    format_relative_age, format_runtime_state_human, format_session_identity_human,
    format_unix_local_minute, format_window_label, group_supported_models_by_family,
    window_sort_rank, DisplayQuotaGroup,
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
use crate::terminal::{
    pad_right_display_width, query_stdout_winsize, terminal_display_width as display_width,
    terminal_text, truncate_display_width,
};
use actions::*;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{self, Clear, ClearType},
};
use render::*;
use state::*;
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;

pub(super) struct RawModeGuard {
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
pub(super) const TUI_DETAIL_KEYS_LINE_ACTIVE: &str =
    "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l label · r refresh · Enter/s switch · i/Esc back · q quit";
pub(super) const TUI_DETAIL_KEYS_LINE_DORMANT: &str =
    "Keys   : ←/→ account · ↑/↓ scroll · Space mark · l label · Enter/s switch · i/Esc back · q quit";
pub(super) const TUI_DORMANT_REFRESH_HINT: &str =
    "Switch to this account first (press 's'), then press 'r' to refresh active quota.";
pub(super) const MIN_TUI_COLS: usize = 80;
pub(super) const MIN_TUI_ROWS: usize = 24;
pub(super) const TUI_TOO_SMALL_LINE: &str = "Terminal too small (need >= 80x24; q to quit)";
pub(super) const TRANSIENT_INFO_TTL: Duration = Duration::from_secs(3);
pub(super) const TRANSIENT_ERROR_TTL: Duration = Duration::from_secs(5);
pub(super) const MAX_TUI_LABEL_CHARS: usize = 64;
pub(super) const MAX_TUI_EXPORT_PATH_CHARS: usize = 512;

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
            let mut ui = TuiUiRefs {
                cursor_idx: &mut cursor_idx,
                scroll_offset: &mut scroll_offset,
                detail_view: &mut detail_view,
                detail_scroll: &mut detail_scroll,
                marked_ids: &mut marked_ids,
                transient_status: &mut transient_status,
                pending_confirm: &mut pending_confirm,
                export_confirm_warning_rendered: &mut export_confirm_warning_rendered,
                pending_input: &mut pending_input,
            };
            redraw_tui_frame(repo, backend, &mut ui)?;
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

        if let Some(inp) = pending_input.take() {
            force_redraw = true;
            let mut ui = TuiUiRefs {
                cursor_idx: &mut cursor_idx,
                scroll_offset: &mut scroll_offset,
                detail_view: &mut detail_view,
                detail_scroll: &mut detail_scroll,
                marked_ids: &mut marked_ids,
                transient_status: &mut transient_status,
                pending_confirm: &mut pending_confirm,
                export_confirm_warning_rendered: &mut export_confirm_warning_rendered,
                pending_input: &mut pending_input,
            };
            if drain_pending_input(inp, key, repo, backend, &mut ui)? {
                break;
            }
            continue;
        }

        if let Some(pending) = pending_confirm.take() {
            force_redraw = true;
            let mut ui = TuiUiRefs {
                cursor_idx: &mut cursor_idx,
                scroll_offset: &mut scroll_offset,
                detail_view: &mut detail_view,
                detail_scroll: &mut detail_scroll,
                marked_ids: &mut marked_ids,
                transient_status: &mut transient_status,
                pending_confirm: &mut pending_confirm,
                export_confirm_warning_rendered: &mut export_confirm_warning_rendered,
                pending_input: &mut pending_input,
            };
            handle_pending_confirm(pending, key, repo, backend, &mut ui);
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

        let (snap, session_id, rotated_active_id, runtime_st) = load_tui_state(
            repo,
            backend,
            &mut marked_ids,
            &mut cursor_idx,
            &mut detail_view,
            &mut detail_scroll,
        )?;
        force_redraw = true;
        let make_frame = || TuiLiveFrame {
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
                    run_single_switch_in_tui(
                        &make_frame(),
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
                        run_single_refresh_in_tui(
                            &make_frame(),
                            TuiRefreshOpts {
                                explicit_file_backend,
                                proxy_override: proxy_override.as_deref(),
                            },
                            TuiViewStateMut {
                                detail_scroll: &mut detail_scroll,
                                scroll_offset: &mut scroll_offset,
                                transient_status: &mut transient_status,
                            },
                            target,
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

struct TuiUiRefs<'a> {
    cursor_idx: &'a mut usize,
    scroll_offset: &'a mut usize,
    detail_view: &'a mut bool,
    detail_scroll: &'a mut usize,
    marked_ids: &'a mut HashSet<String>,
    transient_status: &'a mut TransientStatus,
    pending_confirm: &'a mut Option<PendingTuiConfirm>,
    export_confirm_warning_rendered: &'a mut bool,
    pending_input: &'a mut Option<PendingTuiInput>,
}

fn prune_pending_prompts(
    accounts: &[crate::domain::account::AccountRecord],
    pending_input: &mut Option<PendingTuiInput>,
    pending_confirm: &mut Option<PendingTuiConfirm>,
) {
    if accounts.is_empty() {
        *pending_confirm = None;
        *pending_input = None;
        return;
    }
    match pending_input {
        Some(PendingTuiInput::EditLabel { account_id, .. }) => {
            if !accounts.iter().any(|a| &a.id == account_id) {
                *pending_input = None;
            }
        }
        Some(PendingTuiInput::ExportPath { account_ids, .. }) => {
            account_ids.retain(|id| accounts.iter().any(|a| &a.id == id));
            if account_ids.is_empty() {
                *pending_input = None;
            }
        }
        None => {}
    }
    match pending_confirm {
        Some(PendingTuiConfirm::DeleteAccount { account_id, .. }) => {
            if !accounts.iter().any(|a| &a.id == account_id) {
                *pending_confirm = None;
            }
        }
        Some(PendingTuiConfirm::DeleteMarked { account_ids, .. })
        | Some(PendingTuiConfirm::DisableMarked { account_ids })
        | Some(PendingTuiConfirm::ExportBundle { account_ids, .. }) => {
            account_ids.retain(|id| accounts.iter().any(|a| &a.id == id));
            if account_ids.is_empty() {
                *pending_confirm = None;
            }
        }
        Some(PendingTuiConfirm::DisableAll { enabled_count }) => {
            let live_enabled = accounts.iter().filter(|a| !a.disabled).count();
            if live_enabled == 0 {
                *pending_confirm = None;
            } else {
                *enabled_count = live_enabled;
            }
        }
        None => {}
    }
}

fn redraw_tui_frame(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    ui: &mut TuiUiRefs<'_>,
) -> CliResult<()> {
    let (snap, session_id, rotated_active_id, runtime_st) = load_tui_state(
        repo,
        backend,
        ui.marked_ids,
        ui.cursor_idx,
        ui.detail_view,
        ui.detail_scroll,
    )?;
    let now_unix = crate::domain::clock::current_unix_seconds();
    prune_pending_prompts(&snap.accounts, ui.pending_input, ui.pending_confirm);
    let (term_cols, term_rows) = current_terminal_size();
    let input_msg = ui
        .pending_input
        .as_ref()
        .map(|inp| inp.prompt_message(&repo.paths().home_dir));
    let confirm_msg = ui
        .pending_confirm
        .as_ref()
        .map(PendingTuiConfirm::prompt_message);
    let transient_with_marks = ui.transient_status.active_text().map(|msg| {
        if !ui.marked_ids.is_empty() && !msg.contains("marked") {
            format!("{msg} ({} marked)", ui.marked_ids.len())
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
            marked_ids: ui.marked_ids,
            detail_view: *ui.detail_view,
            detail_scroll: ui.detail_scroll,
            cursor_idx: *ui.cursor_idx,
            scroll_offset: ui.scroll_offset,
            transient_notice: notice,
            now_unix,
        },
        term_cols,
        term_rows,
    )?;
    *ui.export_confirm_warning_rendered =
        matches!(
            ui.pending_confirm,
            Some(PendingTuiConfirm::ExportBundle { .. })
        ) && export_confirm_warning_fits(term_cols as usize, term_rows as usize);
    Ok(())
}

fn drain_pending_input(
    mut inp: PendingTuiInput,
    first_key: event::KeyEvent,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    ui: &mut TuiUiRefs<'_>,
) -> CliResult<bool> {
    let mut current_key = first_key;
    let mut drained = 0usize;
    while let InputKeyOutcome::Continue(next_inp) = apply_pending_input_key(
        inp,
        current_key,
        repo,
        backend,
        ui.pending_confirm,
        ui.export_confirm_warning_rendered,
        ui.transient_status,
    ) {
        inp = next_inp;
        if drained >= 1024 || !event::poll(Duration::ZERO).unwrap_or(false) {
            *ui.pending_input = Some(inp);
            break;
        }
        match event::read() {
            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                if k.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(k.code, KeyCode::Char('c' | 'C'))
                {
                    return Ok(true);
                }
                current_key = k;
                drained += 1;
            }
            Ok(Event::Resize(_, _)) => {
                *ui.export_confirm_warning_rendered = false;
                *ui.pending_input = Some(inp);
                break;
            }
            Ok(_) => {
                *ui.pending_input = Some(inp);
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
    Ok(false)
}

fn handle_pending_confirm(
    pending: PendingTuiConfirm,
    key: event::KeyEvent,
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    ui: &mut TuiUiRefs<'_>,
) {
    let warning_was_visible = *ui.export_confirm_warning_rendered;
    *ui.export_confirm_warning_rendered = false;
    let confirmed = matches!(key.code, KeyCode::Char('y' | 'Y'))
        && !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
    if !confirmed {
        let msg = match pending {
            PendingTuiConfirm::DeleteAccount { .. } => "Canceled account deletion.",
            PendingTuiConfirm::DeleteMarked { .. } => "Canceled deleting marked accounts.",
            PendingTuiConfirm::DisableAll { .. } => "Canceled disabling all accounts.",
            PendingTuiConfirm::DisableMarked { .. } => "Canceled disabling marked accounts.",
            PendingTuiConfirm::ExportBundle { .. } => "Canceled export.",
        };
        ui.transient_status.set_info(msg.into(), Instant::now());
        return;
    }
    match pending {
        PendingTuiConfirm::DeleteAccount {
            account_id,
            clear_active_slot,
            ..
        } => {
            if delete_account_in_tui(
                repo,
                backend,
                &account_id,
                clear_active_slot,
                ui.cursor_idx,
                ui.transient_status,
            ) {
                ui.marked_ids.remove(&account_id);
            }
        }
        PendingTuiConfirm::DeleteMarked { account_ids, .. } => {
            for id in delete_marked_accounts_in_tui(
                repo,
                backend,
                &account_ids,
                ui.cursor_idx,
                ui.transient_status,
            ) {
                ui.marked_ids.remove(&id);
            }
        }
        PendingTuiConfirm::DisableAll { .. } => {
            set_accounts_disabled_in_tui(repo, backend, None, true, ui.transient_status);
        }
        PendingTuiConfirm::DisableMarked { account_ids } => {
            set_accounts_disabled_in_tui(
                repo,
                backend,
                Some(&account_ids),
                true,
                ui.transient_status,
            );
        }
        PendingTuiConfirm::ExportBundle {
            account_ids,
            output_path,
        } => {
            let (live_cols, live_rows) = current_terminal_size();
            if !warning_was_visible
                || !export_confirm_warning_fits(live_cols as usize, live_rows as usize)
            {
                ui.transient_status.set_error(
                    "Export canceled: terminal too small to display PLAINTEXT export warning."
                        .into(),
                    Instant::now(),
                );
            } else {
                export_accounts_in_tui(repo, &output_path, &account_ids, ui.transient_status);
            }
        }
    }
}

pub(super) fn load_tui_state(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    marked_ids: &mut HashSet<String>,
    cursor_idx: &mut usize,
    detail_view: &mut bool,
    detail_scroll: &mut usize,
) -> CliResult<LoadedTuiState> {
    let snap = repo.read_snapshot()?;
    let slot_state = backend.inspect_slot(repo.paths());
    let session_id = resolve_session_identity(&slot_state, &snap);
    let rotated_active_id = resolve_rotated_selected_active_id(&snap, &slot_state, &session_id);
    let runtime_st = observe_runtime_state(repo.paths());
    marked_ids.retain(|id| snap.accounts.iter().any(|a| &a.id == id));
    if snap.accounts.is_empty() {
        *cursor_idx = 0;
        *detail_view = false;
        *detail_scroll = 0;
    } else if *cursor_idx >= snap.accounts.len() {
        *cursor_idx = snap.accounts.len() - 1;
        *detail_scroll = 0;
    }
    Ok((snap, session_id, rotated_active_id, runtime_st))
}

pub(super) fn resolve_rotated_selected_active_id(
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
        if slot_matches_selected_rotated_account(snap, parsed, sel_acc) {
            return Some(sel_acc.id.clone());
        }
    }
    None
}

pub(super) fn resolve_active_slot_account_id<'a>(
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

pub(super) fn resolve_active_account<'a>(
    accounts: &'a [crate::domain::account::AccountRecord],
    session_id: &crate::domain::account::SessionIdentity,
    rotated_active_id: Option<&str>,
) -> Option<&'a crate::domain::account::AccountRecord> {
    resolve_active_slot_account_id(session_id, rotated_active_id)
        .and_then(|id| accounts.iter().find(|a| a.id == id))
}

/// Poll non-blocking raw-mode terminal events while an async refresh (`r`) is in flight.
/// Because `enable_raw_mode()` clears `ISIG`, pressing `Ctrl+C` on the keyboard delivers `0x03`
/// on `stdin` rather than an OS `SIGINT` signal. Returns `(should_exit_tui, saw_resize)`.
pub(super) fn poll_raw_tty_interrupt_or_resize() -> (bool, bool) {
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
pub(super) fn resolve_r_refresh_target<'a>(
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

pub(super) fn current_terminal_size() -> (u16, u16) {
    query_stdout_winsize()
        .filter(|&(cols, rows)| cols > 0 && rows > 0)
        .unwrap_or_else(|| terminal::size().unwrap_or((120, 24)))
}

pub(super) struct TuiFrameView<'a> {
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

pub(super) fn render_dashboard_full(view: &mut TuiFrameView<'_>) -> CliResult<String> {
    let (term_cols, term_rows) = current_terminal_size();
    render_dashboard_full_with_size(view, term_cols, term_rows)
}

pub(super) fn render_dashboard_full_with_size(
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
