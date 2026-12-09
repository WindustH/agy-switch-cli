use std::io::{self, IsTerminal};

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

pub(crate) fn query_stdout_winsize() -> Option<(u16, u16)> {
    // Query `STDOUT_FILENO` directly rather than `crossterm::terminal::size()`, which prefers
    // `/dev/tty` and reads the wrong dimensions in non-`setsid` PTY wrappers.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0)
            .then_some((ws.ws_col, ws.ws_row))
    }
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
