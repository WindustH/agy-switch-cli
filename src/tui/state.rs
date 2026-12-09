use super::*;

#[derive(Debug, Clone)]
pub(super) enum PendingTuiConfirm {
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

pub(super) fn is_active_or_selected(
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

pub(super) fn export_confirm_warning_fits(cols: usize, rows: usize) -> bool {
    cols >= MIN_TUI_COLS && rows >= MIN_TUI_ROWS
}

pub(super) fn export_path_looks_like_secret(raw: &str, home_dir: &Path) -> bool {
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
    pub(super) fn prompt_message(&self) -> String {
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
pub(super) enum PendingTuiInput {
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
    pub(super) fn prompt_message(&self, home_dir: &Path) -> String {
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

    pub(super) fn max_chars(&self) -> usize {
        match self {
            Self::ExportPath { .. } => MAX_TUI_EXPORT_PATH_CHARS,
            Self::EditLabel { .. } => MAX_TUI_LABEL_CHARS,
        }
    }

    pub(super) fn buffer_mut(&mut self) -> &mut String {
        match self {
            Self::ExportPath { buffer, .. } | Self::EditLabel { buffer, .. } => buffer,
        }
    }

    pub(super) fn push_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        let cap = self.max_chars();
        let buf = self.buffer_mut();
        if buf.chars().count() < cap {
            buf.push(ch);
        }
    }

    pub(super) fn pop_grapheme(&mut self) {
        let buf = self.buffer_mut();
        if let Some((idx, _)) =
            UnicodeSegmentation::grapheme_indices(buf.as_str(), true).next_back()
        {
            buf.truncate(idx);
        }
    }

    pub(super) fn clear(&mut self) {
        self.buffer_mut().clear();
    }
}

pub(super) fn default_tui_export_path(cwd: &Path, now_unix: i64) -> String {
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

pub(super) fn expand_tui_export_path(raw: &str, home_dir: &Path) -> CliResult<PathBuf> {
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
pub(super) struct TransientStatus {
    pub(super) message: Option<(String, Instant)>,
}

impl TransientStatus {
    pub(super) fn set_info(&mut self, msg: String, now: Instant) {
        self.message = Some((msg, now + TRANSIENT_INFO_TTL));
    }

    pub(super) fn set_error(&mut self, msg: String, now: Instant) {
        self.message = Some((msg, now + TRANSIENT_ERROR_TTL));
    }

    /// Clears the transient notice once its deadline has elapsed; returns `true` when state changed.
    pub(super) fn expire_if_due(&mut self, now: Instant) -> bool {
        if let Some((_, deadline)) = &self.message {
            if now >= *deadline {
                self.message = None;
                return true;
            }
        }
        false
    }

    pub(super) fn active_text(&self) -> Option<&str> {
        self.message.as_ref().map(|(msg, _)| msg.as_str())
    }
}

pub(super) fn resolve_tui_targets<'a>(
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

pub(super) enum InputKeyOutcome {
    Continue(PendingTuiInput),
    Finished,
}

pub(super) fn apply_pending_input_key(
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
