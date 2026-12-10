use std::io::{self, IsTerminal};

/// Terminal ANSI highlighting helper.
///
/// By default, pipes and redirections stay plain so scripts and copy-paste keep working.
/// `NO_COLOR` (non-empty) and `TERM=dumb` disable color; `CLICOLOR_FORCE` (non-`"0"`)
/// enables color even when not attached to a TTY (e.g. for `less -R` or tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    enabled: bool,
}

fn clicolor_forced() -> bool {
    std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0")
}

impl Style {
    /// Never emits ANSI escape sequences.
    pub const PLAIN: Self = Self { enabled: false };

    /// Always emits ANSI escape sequences (for unit tests and forced color).
    pub const COLOR: Self = Self { enabled: true };

    pub fn stdout() -> Self {
        Self::for_terminal(io::stdout().is_terminal())
    }

    pub fn stderr() -> Self {
        Self::for_terminal(io::stderr().is_terminal())
    }

    fn for_terminal(is_terminal: bool) -> Self {
        let dumb = std::env::var_os("TERM").is_some_and(|term| term == "dumb");
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Self {
            enabled: !no_color && !dumb && (clicolor_forced() || is_terminal),
        }
    }

    pub fn enabled(self) -> bool {
        self.enabled
    }

    fn wrap(self, codes: &str, text: &str) -> String {
        if !self.enabled || text.is_empty() {
            text.to_owned()
        } else {
            format!("\x1b[{codes}m{text}\x1b[0m")
        }
    }

    pub fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    pub fn green(self, text: &str) -> String {
        self.wrap("32", text)
    }

    pub fn yellow(self, text: &str) -> String {
        self.wrap("33", text)
    }

    pub fn red(self, text: &str) -> String {
        self.wrap("31", text)
    }

    pub fn cyan(self, text: &str) -> String {
        self.wrap("36", text)
    }

    pub fn blue(self, text: &str) -> String {
        self.wrap("34", text)
    }

    pub fn magenta(self, text: &str) -> String {
        self.wrap("35", text)
    }

    pub fn bold_green(self, text: &str) -> String {
        self.wrap("1;32", text)
    }

    pub fn bold_yellow(self, text: &str) -> String {
        self.wrap("1;33", text)
    }

    pub fn bold_red(self, text: &str) -> String {
        self.wrap("1;31", text)
    }

    pub fn bold_cyan(self, text: &str) -> String {
        self.wrap("1;36", text)
    }

    pub fn bold_blue(self, text: &str) -> String {
        self.wrap("1;34", text)
    }

    pub fn bold_magenta(self, text: &str) -> String {
        self.wrap("1;35", text)
    }
}

/// Strip ANSI CSI SGR escape sequences (`\x1b[...m`) for width checks and plain-text comparisons.
pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strip terminal control characters (including ANSI ESC `\x1b`) from dynamic human-readable strings.
pub fn terminal_text(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

#[cfg(any(feature = "tui", feature = "stats"))]
pub(crate) fn terminal_display_width(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

#[cfg(not(any(feature = "tui", feature = "stats")))]
pub(crate) fn terminal_display_width(s: &str) -> usize {
    s.chars().count()
}

pub(crate) fn pad_right_display_width(s: &str, width: usize) -> String {
    let cur = terminal_display_width(s);
    if cur >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - cur))
    }
}

/// Truncate a string that may contain ANSI SGR escape codes to `max_cols` visible columns,
/// appending `…` and resetting active SGR state when truncated.
#[cfg(feature = "stats")]
pub(crate) fn truncate_ansi_display_width(value: &str, max_cols: usize) -> String {
    let plain = strip_ansi_codes(value);
    if terminal_display_width(&plain) <= max_cols {
        return value.to_string();
    }
    if max_cols == 0 {
        return String::new();
    }
    let budget = max_cols.saturating_sub(1);
    let mut out = String::with_capacity(value.len());
    let mut used = 0usize;
    let mut saw_ansi = false;
    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < bytes.len() {
                let b = bytes[i];
                i += 1;
                if (0x40..=0x7e).contains(&b) {
                    break;
                }
            }
            out.push_str(&value[start..i]);
            saw_ansi = true;
            continue;
        }
        let rest = &value[i..];
        let next_esc = rest.find('\x1b').unwrap_or(rest.len());
        let segment = &rest[..next_esc];
        for g in unicode_segmentation::UnicodeSegmentation::graphemes(segment, true) {
            let gw = terminal_display_width(g);
            if used.saturating_add(gw) > budget {
                if saw_ansi {
                    out.push_str("\x1b[0m");
                }
                out.push('…');
                return out;
            }
            out.push_str(g);
            used += gw;
        }
        i += next_esc;
    }
    out
}

#[cfg(any(feature = "tui", feature = "stats"))]
pub(crate) fn truncate_display_width(value: &str, max_cols: usize) -> (String, usize) {
    let full_w = terminal_display_width(value);
    if full_w <= max_cols {
        return (value.to_string(), full_w);
    }
    if max_cols == 0 {
        return (String::new(), 0);
    }
    let budget = max_cols.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for g in unicode_segmentation::UnicodeSegmentation::graphemes(value, true) {
        let gw = terminal_display_width(g);
        if used.saturating_add(gw) > budget {
            break;
        }
        out.push_str(g);
        used += gw;
    }
    out.push('…');
    (out, used + 1)
}

/// Word-wrap plain text to `max_cols` visible columns, breaking long tokens cleanly if needed.
pub(crate) fn wrap_plain_text(text: &str, max_cols: usize) -> Vec<String> {
    let limit = max_cols.max(1);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for word in text.split_whitespace() {
        let word_w = terminal_display_width(word);
        if cur.is_empty() {
            if word_w <= limit {
                cur.push_str(word);
                cur_w = word_w;
            } else {
                for ch in word.chars() {
                    let cw = terminal_display_width(&ch.to_string());
                    if cur_w > 0 && cur_w + cw > limit {
                        lines.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            }
        } else if cur_w + 1 + word_w <= limit {
            cur.push(' ');
            cur.push_str(word);
            cur_w += 1 + word_w;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur_w = 0;
            if word_w <= limit {
                cur.push_str(word);
                cur_w = word_w;
            } else {
                for ch in word.chars() {
                    let cw = terminal_display_width(&ch.to_string());
                    if cur_w > 0 && cur_w + cw > limit {
                        lines.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            }
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn query_fd_winsize(fd: libc::c_int) -> Option<(u16, u16)> {
    // Query the target stream FD directly rather than `/dev/tty`, which can report the wrong
    // dimensions in non-`setsid` PTY wrappers.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        (libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0).then_some((ws.ws_col, ws.ws_row))
    }
}

pub(crate) fn query_stdout_winsize() -> Option<(u16, u16)> {
    query_fd_winsize(libc::STDOUT_FILENO)
}

/// Detect the interactive stdout terminal width in columns (pure `TIOCGWINSZ` ioctl; returns `None`
/// when stdout is piped/redirected or width is unavailable).
pub fn detect_stdout_terminal_cols() -> Option<usize> {
    if !io::stdout().is_terminal() {
        return None;
    }
    query_stdout_winsize()
        .filter(|&(cols, _)| cols > 0)
        .map(|(cols, _)| usize::from(cols))
}

pub(crate) fn columns_from_env_or_terminal(
    env_columns: Option<&std::ffi::OsStr>,
    terminal: Option<usize>,
) -> Option<usize> {
    terminal.or_else(|| {
        env_columns
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&cols| cols >= 10)
    })
}

/// Detect stderr terminal width for REPL layout/help, falling back to `COLUMNS` when valid.
pub fn detect_stderr_terminal_cols() -> Option<usize> {
    let live = io::stderr()
        .is_terminal()
        .then(|| query_fd_winsize(libc::STDERR_FILENO))
        .flatten()
        .filter(|&(cols, _)| cols > 0)
        .map(|(cols, _)| usize::from(cols));
    columns_from_env_or_terminal(std::env::var_os("COLUMNS").as_deref(), live)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_plain_and_color_behave_deterministically() {
        assert!(!Style::PLAIN.enabled());
        assert_eq!(Style::PLAIN.bold("hello"), "hello");
        assert_eq!(Style::PLAIN.bold_red("err"), "err");

        assert!(Style::COLOR.enabled());
        assert_eq!(Style::COLOR.bold("hello"), "\x1b[1mhello\x1b[0m");
        assert_eq!(Style::COLOR.bold_cyan("sw"), "\x1b[1;36msw\x1b[0m");
        assert_eq!(Style::COLOR.dim(""), "");
        assert_eq!(
            strip_ansi_codes(&format!(
                "{} {}",
                Style::COLOR.bold_green("OK"),
                Style::COLOR.dim("(acc-1)")
            )),
            "OK (acc-1)"
        );
    }

    #[test]
    fn columns_fallback_prefers_live_terminal_then_columns_env() {
        assert_eq!(
            columns_from_env_or_terminal(Some(std::ffi::OsStr::new("120")), Some(90)),
            Some(90)
        );
        assert_eq!(
            columns_from_env_or_terminal(Some(std::ffi::OsStr::new("120")), None),
            Some(120)
        );
        assert_eq!(
            columns_from_env_or_terminal(Some(std::ffi::OsStr::new("9")), None),
            None
        );
        assert_eq!(columns_from_env_or_terminal(None, None), None);
    }
}
