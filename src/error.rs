use serde::Serialize;
use std::collections::HashSet;

/// Stable CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    GeneralOrDataError = 1,
    InvalidUsageOrAmbiguous = 2,
    AccountNotFound = 3,
    QuotaUnavailableOrStale = 4,
    LockBusyOrConflict = 5,
    AuthOrClientError = 6,
    PartialCommitOrRecovery = 7,
    EnvironmentNotReady = 8,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as u8 as i32
    }
}

/// Machine-readable error codes inspected by internal control-flow branches.
pub mod codes {
    pub const DATA_ERROR: &str = "data_error";
    pub const TARGET_ALREADY_EXISTS: &str = "target_already_exists";
    pub const AGY_UNINITIALIZED: &str = "agy_uninitialized";
    pub const STALE_ROTATED_REFRESH_TOKEN: &str = "stale_rotated_refresh_token";
    pub const SCOPE_REAUTH_REQUIRED: &str = "scope_reauth_required";
    pub const OAUTH_STATE_MISMATCH: &str = "oauth_state_mismatch";
    pub const MISSING_OR_DUPLICATE_STATE: &str = "missing_or_duplicate_state";
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    pub exit_code: ExitCode,
    pub error_code: String,
    pub message: String,
    /// Optional structured safe details (boxed to keep `Result<T, CliError>` compact at 64 bytes)
    pub details: Option<Box<serde_json::Value>>,
}

impl CliError {
    pub fn new(
        exit_code: ExitCode,
        error_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            exit_code,
            error_code: error_code.into(),
            message: sanitize_error_message(&message.into()),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    pub fn is_code(&self, code: &str) -> bool {
        self.error_code == code
    }

    pub fn data(message: impl Into<String>) -> Self {
        Self::new(ExitCode::GeneralOrDataError, codes::DATA_ERROR, message)
    }

    pub fn io(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::GeneralOrDataError, error_code, message)
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ExitCode::InvalidUsageOrAmbiguous, "invalid_usage", message)
    }

    pub fn ambiguous(message: impl Into<String>) -> Self {
        Self::new(
            ExitCode::InvalidUsageOrAmbiguous,
            "ambiguous_selector",
            message,
        )
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ExitCode::AccountNotFound, "account_not_found", message)
    }

    pub fn quota_unavailable(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::QuotaUnavailableOrStale, error_code, message)
    }

    pub fn lock_busy(message: impl Into<String>) -> Self {
        Self::new(ExitCode::LockBusyOrConflict, "lock_busy", message)
    }

    pub fn conflict(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::LockBusyOrConflict, error_code, message)
    }

    pub fn auth(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::AuthOrClientError, error_code, message)
    }

    pub fn partial_commit(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::PartialCommitOrRecovery, error_code, message)
    }

    pub fn env_not_ready(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ExitCode::EnvironmentNotReady, error_code, message)
    }

    pub fn to_json_line(&self) -> String {
        #[derive(Serialize)]
        struct ErrorEnvelope<'a> {
            schema_version: u32,
            ok: bool,
            error_code: &'a str,
            exit_code: i32,
            message: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            details: Option<&'a serde_json::Value>,
        }
        serde_json::to_string(&ErrorEnvelope {
            schema_version: 1,
            ok: false,
            error_code: &self.error_code,
            exit_code: self.exit_code.as_i32(),
            message: &self.message,
            details: self.details.as_deref(),
        })
        .unwrap_or_else(|_| {
            format!(
                r#"{{"schema_version":1,"ok":false,"error_code":"internal_serialize_error","exit_code":{},"message":"error serialization failed"}}"#,
                self.exit_code.as_i32()
            )
        })
    }
}

pub type CliResult<T> = Result<T, CliError>;

/// Strip terminal control characters (including ESC / ANSI sequences) from dynamic error strings.
pub fn sanitize_error_message(input: &str) -> String {
    input
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Format `serde_json::Error` safely by reporting only category + line + column without echoing
/// raw string literals from corrupted JSON.
pub fn format_safe_json_error(context: &str, err: &serde_json::Error) -> String {
    let category = match err.classify() {
        serde_json::error::Category::Io => "I/O error",
        serde_json::error::Category::Syntax => "syntax error",
        serde_json::error::Category::Data => "data/type mismatch",
        serde_json::error::Category::Eof => "unexpected EOF",
    };
    format!(
        "{context} is invalid JSON ({category} at line {}, column {}).",
        err.line(),
        err.column()
    )
}

fn collect_known_flags(cmd: &clap::Command, out: &mut HashSet<String>) {
    for arg in cmd.get_arguments() {
        if let Some(long) = arg.get_long() {
            out.insert(format!("--{long}"));
        }
        if let Some(short) = arg.get_short() {
            out.insert(format!("-{short}"));
        }
    }
    for sub in cmd.get_subcommands() {
        collect_known_flags(sub, out);
    }
}

fn safe_flag_label(flags: &HashSet<String>, raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((lhs, _)) = trimmed.split_once('=') {
        if flags.contains(lhs) {
            return format!("'{lhs}=[REDACTED]'");
        }
        return "'[REDACTED]'".into();
    }
    let head = trimmed.split_whitespace().next().unwrap_or("");
    if flags.contains(head) {
        return format!("'{head}'");
    }
    "'[REDACTED]'".into()
}

/// Sanitize `clap` parse errors so accidental secret arguments (`accounts add <TOKEN>`, callback
/// URLs, `--flag=<SECRET>`) are never echoed to stderr or JSON error envelopes.
pub fn format_safe_clap_error(
    cmd: &clap::Command,
    raw_args: &[String],
    clap_err: &clap::Error,
) -> String {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    let pre: Vec<&str> = raw_args
        .iter()
        .skip(1)
        .map(String::as_str)
        .take_while(|a| *a != "--")
        .collect();
    let is_accounts_add = matches!(
        (
            pre.iter().position(|a| *a == "accounts"),
            pre.iter().position(|a| *a == "add"),
        ),
        (Some(i), Some(j)) if i < j
    );
    if is_accounts_add
        && matches!(
            clap_err.kind(),
            ErrorKind::UnknownArgument | ErrorKind::TooManyValues | ErrorKind::InvalidValue
        )
    {
        return "Plaintext token positional arguments are forbidden on `accounts add` to prevent process-table and log exposure. Use the hidden-echo TTY prompt, `--from-local`, `--from-stdin`, or `--from-file <PATH>`.".to_string();
    }

    let mut flags: HashSet<String> = ["--", "-h", "--help", "-V", "--version"]
        .into_iter()
        .map(str::to_string)
        .collect();
    collect_known_flags(cmd, &mut flags);

    let ctx_flag = |kind: ContextKind| -> Option<String> {
        match clap_err.get(kind)? {
            ContextValue::String(s) => Some(safe_flag_label(&flags, s)),
            ContextValue::Strings(list) if !list.is_empty() => Some(
                list.iter()
                    .map(|s| safe_flag_label(&flags, s))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            _ => None,
        }
    };

    let arg_or =
        |fallback: &str| ctx_flag(ContextKind::InvalidArg).unwrap_or_else(|| fallback.into());
    let headline = match clap_err.kind() {
        ErrorKind::UnknownArgument => {
            format!("unexpected argument {} found", arg_or("'[REDACTED]'"))
        }
        ErrorKind::InvalidSubcommand => "unrecognized subcommand '[REDACTED]'".to_string(),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            let arg = arg_or("option");
            let hint = if arg == "'--range'" {
                format!(
                    " (expected: today, yesterday, all, or <N>d with 1 <= N <= {})",
                    crate::cli::args::MAX_STATS_RANGE_DAYS
                )
            } else if arg == "'--recent'" {
                format!(
                    " (expected integer 1..={})",
                    crate::cli::args::MAX_STATS_RECENT_LIMIT
                )
            } else {
                String::new()
            };
            format!("invalid value '[REDACTED]' for {arg}{hint}")
        }
        ErrorKind::TooManyValues => {
            format!("unexpected extra value supplied for {}", arg_or("option"))
        }
        ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            format!("insufficient values supplied for {}", arg_or("option"))
        }
        ErrorKind::MissingRequiredArgument => {
            format!(
                "the following required arguments were not provided: {}",
                arg_or("required arguments")
            )
        }
        ErrorKind::MissingSubcommand => {
            "a subcommand is required but one was not provided".to_string()
        }
        ErrorKind::ArgumentConflict => match ctx_flag(ContextKind::PriorArg) {
            Some(prior) => format!(
                "the argument {} cannot be used with {prior}",
                arg_or("argument")
            ),
            None => format!("conflicting command-line argument {}", arg_or("argument")),
        },
        ErrorKind::NoEquals => {
            format!(
                "equal sign is needed when assigning values to {}",
                arg_or("option")
            )
        }
        ErrorKind::InvalidUtf8 => "invalid UTF-8 was detected in one or more arguments".to_string(),
        _ => "invalid command-line arguments".to_string(),
    };

    let usage_tail = match clap_err.get(ContextKind::Usage) {
        Some(ContextValue::StyledStr(u)) => {
            format!(
                "\n\n{}\n\nFor more information, try '--help'.",
                u.to_string().trim()
            )
        }
        _ => " (try '--help' for usage)".to_string(),
    };

    format!("{headline}{usage_tail}")
}

pub(crate) fn has_explicit_secret_marker(val: &str) -> bool {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed.starts_with("1//")
        || lower.starts_with("1%2f%2f")
        || trimmed.starts_with("4/")
        || lower.starts_with("4%2f")
        || lower.starts_with("ya29.")
        || lower.starts_with("gocspx-")
        || trimmed.starts_with("eyJ")
        || lower.starts_with("bearer ")
        || lower.contains("code=")
        || lower.contains("refresh_token=")
        || lower.contains("access_token=")
        || lower.contains("client_secret=")
        || lower.contains("id_token=")
        || (trimmed.contains("://") && trimmed.contains('@'))
}

pub(crate) fn looks_like_secret_value(val: &str) -> bool {
    let trimmed = val.trim();
    if has_explicit_secret_marker(trimmed) {
        return true;
    }
    let is_fs_path =
        trimmed.starts_with('/') || trimmed.starts_with("./") || trimmed.starts_with("../");
    trimmed.len() >= 28 && !trimmed.starts_with('-') && !is_fs_path && !trimmed.contains('@')
}

/// Detect accidental Google OAuth credential values or URLs passed to filesystem path options.
pub(crate) fn path_looks_like_accidental_secret(path: &std::path::Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    !trimmed.is_empty() && (has_explicit_secret_marker(trimmed) || trimmed.contains("://"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::Cli;
    use clap::{CommandFactory, Parser};

    #[test]
    fn clap_errors_redact_values_and_reject_accounts_add_positional_tokens() {
        let cmd = Cli::command();
        let cases: &[(&[&str], &str)] = &[
            (
                &[
                    "agy-switch-cli",
                    "accounts",
                    "--json",
                    "add",
                    "1//0gSecretTok",
                ],
                "1//0gSecretTok",
            ),
            (
                &[
                    "agy-switch-cli",
                    "--proxy=http://u:PASS_SECRET@1.2.3.4:80",
                    "status",
                    "--bogus=MY_SECRET",
                ],
                "MY_SECRET",
            ),
            (
                &[
                    "agy-switch-cli",
                    "stats",
                    "summary",
                    "--range",
                    "1//secret'quote",
                ],
                "secret'quote",
            ),
            (&["agy-switch-cli", "1//0gSubcmdSecret"], "0gSubcmdSecret"),
        ];
        for (argv, needle) in cases {
            let owned: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
            let err = Cli::try_parse_from(&owned).unwrap_err();
            let msg = format_safe_clap_error(&cmd, &owned, &err);
            assert!(!msg.contains(needle), "secret leaked in {msg:?}");
        }

        let add_args: Vec<String> = ["agy-switch-cli", "accounts", "add", "1//0gTok"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let add_err = Cli::try_parse_from(&add_args).unwrap_err();
        assert!(format_safe_clap_error(&cmd, &add_args, &add_err)
            .contains("Plaintext token positional arguments are forbidden"));

        let range_args: Vec<String> = ["agy-switch-cli", "stats", "summary", "--range", "bad"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let range_err = Cli::try_parse_from(&range_args).unwrap_err();
        let range_msg = format_safe_clap_error(&cmd, &range_args, &range_err);
        assert!(range_msg.contains("'--range'"));
        assert!(range_msg.contains("'[REDACTED]'"));
        assert!(!range_msg.contains("bad"));
    }

    #[test]
    fn path_secret_heuristic_flags_oauth_tokens_and_urls_without_rejecting_paths() {
        assert!(path_looks_like_accidental_secret(std::path::Path::new(
            "1//0gTok"
        )));
        assert!(path_looks_like_accidental_secret(std::path::Path::new(
            "http://127.0.0.1:54545/oauth-callback?code=4/abc&state=x"
        )));
        assert!(!path_looks_like_accidental_secret(std::path::Path::new(
            "backups/2026-11-19/my-private-refresh-tokens-batch.txt"
        )));
    }
}
