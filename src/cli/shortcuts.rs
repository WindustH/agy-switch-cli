//! Shared short-command vocabulary for both the shell CLI and the interactive REPL.
use crate::terminal::{pad_right_display_width, terminal_display_width};

pub struct Shortcut {
    pub name: &'static str,
    pub path: &'static [&'static str],
    pub args: &'static str,
    pub description: &'static str,
}

const fn entry(
    name: &'static str,
    path: &'static [&'static str],
    args: &'static str,
    description: &'static str,
) -> Shortcut {
    Shortcut {
        name,
        path,
        args,
        description,
    }
}

pub const GROUPS: &[(&str, &[Shortcut])] = &[
    (
        "Accounts",
        &[
            entry(
                "ls",
                &["accounts", "list"],
                "[--move <A> --to <N>]",
                "List saved accounts (or reorder)",
            ),
            entry(
                "sw",
                &["switch"],
                "<A> [--dry-run]",
                "Switch active credential slot offline",
            ),
            entry(
                "cur",
                &["current"],
                "",
                "Show selected account, active slot & models",
            ),
            entry(
                "label",
                &["accounts", "label"],
                "<A> <TEXT|--clear>",
                "Set or clear a custom account label",
            ),
            entry(
                "add",
                &["accounts", "add"],
                "[--from-local|--from-file]",
                "Add account from local slot, prompt, or file",
            ),
            entry(
                "en",
                &["accounts", "enable"],
                "<A>",
                "Enable a disabled account",
            ),
            entry(
                "dis",
                &["accounts", "disable"],
                "<A>",
                "Manually disable an account",
            ),
            entry(
                "rm",
                &["accounts", "delete"],
                "<A> [--force]",
                "Delete an account from local store",
            ),
            entry(
                "mv",
                &["accounts", "list", "--move"],
                "<A> --to <N>",
                "Move an account to 1-based position N",
            ),
            entry(
                "imp",
                &["accounts", "import"],
                "--from-file <F> | --from-legacy",
                "Import accounts from bundle or legacy dir",
            ),
            entry(
                "exp",
                &["accounts", "export"],
                "--output <F> --include-secrets",
                "Export accounts to a 0600 private file",
            ),
        ],
    ),
    (
        "Quota & Stats",
        &[
            entry(
                "qt",
                &["quota"],
                "[A] [--all|--refresh]",
                "View quota table for current or specified account",
            ),
            entry(
                "qa",
                &["quota", "--all"],
                "",
                "View cached quotas for all saved accounts",
            ),
            entry(
                "qr",
                &["quota", "--refresh"],
                "",
                "Refresh active slot quota via official agy",
            ),
            entry(
                "rf",
                &["refresh"],
                "[A]",
                "Refresh active slot quota and sync token",
            ),
            entry(
                "ss",
                &["stats", "summary"],
                "[--range 7d|--source cli]",
                "Local SQLite token usage summary",
            ),
            entry(
                "sl",
                &["stats", "list"],
                "[--recent 10|--source cli]",
                "Recent model call records",
            ),
        ],
    ),
    (
        "Auth & System",
        &[
            entry(
                "login",
                &["auth", "login"],
                "[--ssh] [--label TEXT]",
                "Authorize and add a new account via OAuth",
            ),
            entry(
                "reauth",
                &["auth", "reauthorize"],
                "<A> [--ssh]",
                "Re-authorize an existing account",
            ),
            entry(
                "pending",
                &["auth", "pending"],
                "[--resume|--purge]",
                "Inspect, resume, or purge pending_auth",
            ),
            entry(
                "clients",
                &["auth", "clients"],
                "",
                "List registered OAuth clients",
            ),
            entry(
                "st",
                &["status"],
                "",
                "Read-only environment, store, slot & agy status",
            ),
            entry("tui", &["tui"], "", "Open interactive terminal dashboard"),
        ],
    ),
];

pub fn entries() -> impl Iterator<Item = &'static Shortcut> {
    GROUPS.iter().flat_map(|(_, entries)| entries.iter())
}

/// Expand a top-level shortcut alias in `argv` (preserving `argv[0]` and leading global flags).
/// Only expands at the command position (or after `help`); option values and positional args
/// stay untouched.
pub fn expand_shortcut_args(raw_args: &[String]) -> Vec<String> {
    let mut expanded = raw_args.to_vec();
    if expanded.len() <= 1 {
        return expanded;
    }

    let mut i = 1usize;
    while let Some(word) = expanded.get(i).map(String::as_str) {
        match word {
            "--json" => i += 1,
            "--data-dir" | "--proxy" | "--backend" | "--slot" => i += 2,
            s if s.starts_with("--data-dir=")
                || s.starts_with("--proxy=")
                || s.starts_with("--backend=")
                || s.starts_with("--slot=") =>
            {
                i += 1
            }
            _ => break,
        }
    }

    if expanded.get(i).is_some_and(|w| w == "help") {
        i += 1;
    }

    if let Some(entry) = expanded
        .get(i)
        .and_then(|word| entries().find(|e| e.name == word))
    {
        expanded.splice(i..=i, entry.path.iter().map(|s| (*s).to_string()));
    }
    expanded
}

/// Concise short-command summary appended to `agy-switch-cli --help`.
pub fn cli_help() -> String {
    let group_w = GROUPS
        .iter()
        .map(|(g, _)| terminal_display_width(g))
        .max()
        .unwrap_or(10)
        + 2;
    let mut lines = vec!["Short commands:".to_string()];
    for (group, entries) in GROUPS {
        let names = entries
            .iter()
            .map(|e| e.name)
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(format!(
            "  {}{names}",
            pad_right_display_width(group, group_w)
        ));
    }
    lines.push(String::new());
    lines.push("Examples:".to_string());
    lines.push("  agy-switch-cli repl".to_string());
    lines.push("  agy-switch-cli ls".to_string());
    lines.push("  agy-switch-cli label alice@example.com work".to_string());
    lines.push("  agy-switch-cli sw alice@example.com".to_string());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(args: &[&str]) -> Vec<String> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        expand_shortcut_args(&owned)
    }

    #[test]
    fn expands_shortcuts_after_global_flags_and_help() {
        assert_eq!(
            expand(&["agy-switch-cli", "ls"]),
            vec!["agy-switch-cli", "accounts", "list"]
        );
        assert_eq!(
            expand(&["agy-switch-cli", "--json", "--slot", "cli", "qa"]),
            vec![
                "agy-switch-cli",
                "--json",
                "--slot",
                "cli",
                "quota",
                "--all"
            ]
        );
        assert_eq!(
            expand(&["agy-switch-cli", "--proxy=direct", "label", "a1", "work"]),
            vec![
                "agy-switch-cli",
                "--proxy=direct",
                "accounts",
                "label",
                "a1",
                "work"
            ]
        );
        assert_eq!(
            expand(&["agy-switch-cli", "help", "sw"]),
            vec!["agy-switch-cli", "help", "switch"]
        );
        // Never touches argument values that happen to share a shortcut name.
        assert_eq!(
            expand(&[
                "agy-switch-cli",
                "accounts",
                "label",
                "alice@example.com",
                "ls"
            ]),
            vec![
                "agy-switch-cli",
                "accounts",
                "label",
                "alice@example.com",
                "ls"
            ]
        );
    }
}
