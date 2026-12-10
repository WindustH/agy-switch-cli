//! Interactive REPL frontend: short commands expand into ordinary CLI invocations.
//! Zero shell execution, zero on-disk history, and full secret-safe error redaction.
use crate::cli::args::{AccountsCommand, AuthCommand, Cli, Commands};
use crate::cli::commands::dispatch_with_repl_codes;
use crate::cli::shortcuts;
use crate::error::{
    format_safe_clap_error, looks_like_secret_value, CliError, CliResult, ExitCode,
};
use crate::paths::HeadlessPaths;
use crate::store::repository::StoreRepository;
use crate::terminal::{
    detect_stderr_terminal_cols, pad_right_display_width, terminal_display_width, wrap_plain_text,
    Style,
};
use clap::{error::ErrorKind, CommandFactory, FromArgMatches};
use rustyline::{
    completion::Completer,
    error::ReadlineError,
    highlight::{CmdKind, Highlighter},
    hint::Hinter,
    history::DefaultHistory,
    validate::Validator,
    Editor,
};
use std::borrow::Cow;
use std::io::{self, IsTerminal};
use std::sync::{Arc, Mutex};

/// Account IDs in the display order of the latest `ls` / `qa` output in a REPL session.
#[derive(Debug, Default)]
pub struct AccountCodes {
    accounts: Vec<String>,
    fresh: bool,
}

impl AccountCodes {
    pub fn set(&mut self, ids: Vec<String>) {
        self.fresh = !ids.is_empty();
        self.accounts = ids;
    }

    pub fn clear(&mut self) {
        self.accounts.clear();
        self.fresh = false;
    }

    pub fn take_fresh(&mut self) -> bool {
        std::mem::take(&mut self.fresh)
    }

    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    pub fn contains_exact_id(&self, id: &str) -> bool {
        self.accounts.iter().any(|existing| existing == id)
    }

    pub fn get_one_based(&self, index: usize) -> Option<&str> {
        index
            .checked_sub(1)
            .and_then(|i| self.accounts.get(i))
            .map(String::as_str)
    }
}

pub type SharedAccountCodes = Arc<Mutex<AccountCodes>>;

pub fn lock_codes(codes: &SharedAccountCodes) -> std::sync::MutexGuard<'_, AccountCodes> {
    codes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn is_account_code_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 2 && matches!(bytes[0], b'a' | b'A') && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn resolve_one_selector(
    raw: &str,
    codes: &SharedAccountCodes,
    data_dir: Option<&std::path::Path>,
) -> CliResult<String> {
    let trimmed = raw.trim();
    if is_account_code_token(trimmed) {
        let guard = lock_codes(codes);
        if guard.contains_exact_id(trimmed) {
            return Ok(trimmed.to_string());
        }
        let num = trimmed[1..]
            .parse::<usize>()
            .map_err(|_| CliError::usage(format!("Account code '{trimmed}' is out of range.")))?;
        if num == 0 {
            return Err(CliError::usage(
                "Account codes are 1-based (a1, a2, ...). Run `ls` to view codes.",
            ));
        }
        if guard.is_empty() {
            return Err(CliError::usage(format!(
                "Account code '{trimmed}' has no displayed list yet; run `ls` or `qa` first."
            )));
        }
        let resolved = guard.get_one_based(num).ok_or_else(|| {
            CliError::not_found(format!(
                "Account code '{trimmed}' is out of range (latest list has {} account(s)); run `ls` to refresh.",
                guard.len()
            ))
        })?;
        return Ok(resolved.to_string());
    }

    if let Some(label_query) = trimmed.strip_prefix('@') {
        let query = label_query.trim();
        if query.is_empty() {
            return Err(CliError::usage(
                "Label selector `@<label>` cannot be empty. Run `ls` to inspect labels.",
            ));
        }
        let paths = HeadlessPaths::resolve(data_dir)?;
        let snap = StoreRepository::new(paths).read_snapshot()?;
        let mut matches = snap.accounts.iter().filter(|acc| {
            acc.custom_label
                .as_deref()
                .is_some_and(|lbl| lbl.eq_ignore_ascii_case(query))
        });
        let Some(first) = matches.next() else {
            return Err(CliError::not_found(
                "No account matches that `@label` selector. Run `ls` to inspect saved labels.",
            ));
        };
        if matches.next().is_some() {
            return Err(CliError::ambiguous(
                "Multiple accounts share that label. Use an account code (`a1`), email, or account ID instead.",
            ));
        }
        return Ok(first.id.clone());
    }

    Ok(raw.to_string())
}

fn resolve_repl_selectors(cli: &mut Cli, codes: &SharedAccountCodes) -> CliResult<()> {
    let data_dir = cli.data_dir.as_deref();
    match &mut cli.command {
        Commands::Switch(args) => {
            args.selector = resolve_one_selector(&args.selector, codes, data_dir)?;
        }
        Commands::Quota(args) => {
            if let Some(ref mut sel) = args.selector {
                *sel = resolve_one_selector(sel, codes, data_dir)?;
            }
        }
        Commands::Refresh(args) => {
            if let Some(ref mut sel) = args.selector {
                *sel = resolve_one_selector(sel, codes, data_dir)?;
            }
        }
        Commands::Run(args) => {
            if let Some(ref mut acc) = args.account {
                *acc = resolve_one_selector(acc, codes, data_dir)?;
            }
        }
        Commands::Auth(AuthCommand::Reauthorize(args)) => {
            args.selector = resolve_one_selector(&args.selector, codes, data_dir)?;
        }
        Commands::Accounts(sub) => match sub {
            AccountsCommand::Label(args) => {
                args.selector = resolve_one_selector(&args.selector, codes, data_dir)?;
            }
            AccountsCommand::Enable { selector } | AccountsCommand::Disable { selector } => {
                *selector = resolve_one_selector(selector, codes, data_dir)?;
            }
            AccountsCommand::Delete(args) => {
                args.selector = resolve_one_selector(&args.selector, codes, data_dir)?;
            }
            AccountsCommand::List(args) => {
                if let Some(ref mut target) = args.move_target {
                    *target = resolve_one_selector(target, codes, data_dir)?;
                }
                if let Some(ref mut order) = args.order {
                    for sel in order.iter_mut() {
                        *sel = resolve_one_selector(sel, codes, data_dir)?;
                    }
                }
            }
            AccountsCommand::Export(args) => {
                for sel in args.accounts.iter_mut() {
                    *sel = resolve_one_selector(sel, codes, data_dir)?;
                }
            }
            AccountsCommand::Add(_) | AccountsCommand::Import(_) => {}
        },
        Commands::Status
        | Commands::Current
        | Commands::Auth(_)
        | Commands::Stats(_)
        | Commands::Tui
        | Commands::Repl => {}
    }
    Ok(())
}

enum Input {
    Empty,
    Help,
    Exit,
    Message(String),
    Command(Box<Cli>),
}

fn has_flag(words: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    words
        .iter()
        .take_while(|w| *w != "--")
        .any(|w| w == flag || w.starts_with(&prefix))
}

fn parse_line(line: &str, parent: &Cli, style: Style, width: Option<usize>) -> CliResult<Input> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(Input::Empty);
    }

    let mut words = shell_words::split(trimmed).map_err(|_| {
        CliError::usage(
            "Unclosed quote in input; wrap labels or paths containing spaces in matching quotes.",
        )
    })?;
    if words.first().is_some_and(|w| w == "agy-switch-cli") {
        words.remove(0);
    }
    let Some(first) = words.first() else {
        return Ok(Input::Empty);
    };

    if matches!(first.as_str(), "q" | "quit" | "exit" | ":q") {
        if words.len() != 1 {
            return Err(CliError::usage("Quit command does not accept arguments."));
        }
        return Ok(Input::Exit);
    }

    if matches!(first.as_str(), "h" | "help" | "?") {
        if words.len() == 1 {
            return Ok(Input::Help);
        }
        words.remove(0);
        words.push("--help".to_string());
    }

    let explicit_data_dir = has_flag(&words, "--data-dir");
    let explicit_proxy = has_flag(&words, "--proxy");
    let explicit_backend = has_flag(&words, "--backend");
    let explicit_slot = has_flag(&words, "--slot");

    let mut raw_args = Vec::with_capacity(words.len() + 1);
    raw_args.push("agy-switch-cli".to_string());
    raw_args.extend(words);
    let expanded = shortcuts::expand_shortcut_args(&raw_args);

    let mut cmd = Cli::command();
    if let Some(cols) = width {
        cmd = cmd.term_width(cols.saturating_sub(1).max(1));
    }

    let mut cli = match cmd.try_get_matches_from_mut(&expanded) {
        Ok(matches) => match Cli::from_arg_matches(&matches) {
            Ok(parsed) => parsed,
            Err(clap_err) => {
                let safe_msg = format_safe_clap_error(&cmd, &expanded, &clap_err);
                return Err(CliError::usage(safe_msg));
            }
        },
        Err(clap_err) => match clap_err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let rendered = if style.enabled() {
                    clap_err.render().ansi().to_string()
                } else {
                    clap_err.to_string()
                };
                return Ok(Input::Message(rendered));
            }
            _ => {
                let safe_msg = format_safe_clap_error(&cmd, &expanded, &clap_err);
                return Err(CliError::usage(safe_msg));
            }
        },
    };

    if matches!(cli.command, Commands::Repl) {
        return Err(CliError::usage(
            "Already inside REPL; type `h` for help or `q` to quit.",
        ));
    }
    if matches!(
        cli.command,
        Commands::Accounts(AccountsCommand::Add(ref args)) if args.from_stdin
    ) {
        return Err(CliError::usage(
            "`accounts add --from-stdin` would consume subsequent REPL commands and is blocked inside REPL; use `add` (hidden TTY prompt), `add --from-local`, or `add --from-file <PATH>`.",
        ));
    }

    if !explicit_data_dir {
        cli.data_dir = parent.data_dir.clone();
    }
    if !explicit_proxy {
        cli.proxy = parent.proxy.clone();
    }
    if !explicit_backend {
        cli.backend = parent.backend.clone();
    }
    if !explicit_slot {
        cli.slot = parent.slot.clone();
    }
    cli.json |= parent.json;

    Ok(Input::Command(Box::new(cli)))
}

fn should_record_history(line: &str, cli: &Cli) -> bool {
    if matches!(
        cli.command,
        Commands::Auth(AuthCommand::Login(_) | AuthCommand::Reauthorize(_))
    ) {
        return false;
    }
    if matches!(
        cli.command,
        Commands::Accounts(AccountsCommand::Add(ref args)) if !args.from_local
    ) {
        return false;
    }
    !line.split_whitespace().any(looks_like_secret_value)
}

struct PromptStyle(Style);

impl Highlighter for PromptStyle {
    fn highlight<'l>(&self, line: &'l str, _pos: usize) -> Cow<'l, str> {
        if !self.0.enabled() {
            return Cow::Borrowed(line);
        }
        let mut out = String::with_capacity(line.len());
        let mut chars = line.char_indices().peekable();
        let mut command_position = true;
        let mut flag_takes_value = false;
        let mut options = true;

        while let Some((start, ch)) = chars.next() {
            if ch.is_whitespace() {
                out.push(ch);
                continue;
            }
            // Keep quotes, escapes, and unfinished input intact while editing.
            let mut quote = None;
            let mut current = ch;
            loop {
                match current {
                    '\\' if quote != Some('\'') => {
                        chars.next();
                    }
                    '"' | '\'' if quote == Some(current) => quote = None,
                    '"' | '\'' if quote.is_none() => quote = Some(current),
                    _ => {}
                }
                if chars
                    .peek()
                    .is_none_or(|(_, next)| next.is_whitespace() && quote.is_none())
                {
                    break;
                }
                current = chars.next().unwrap().1;
            }
            let end = chars.peek().map_or(line.len(), |(index, _)| *index);
            let token = &line[start..end];

            if flag_takes_value {
                out.push_str(token);
                flag_takes_value = false;
            } else if options && token.starts_with('-') {
                flag_takes_value = matches!(
                    token,
                    "--data-dir"
                        | "--proxy"
                        | "--backend"
                        | "--slot"
                        | "--to"
                        | "--label"
                        | "--output"
                        | "--from-file"
                        | "--client"
                        | "--port"
                        | "--account"
                        | "--source"
                        | "--range"
                        | "--date"
                        | "--from"
                        | "--recent"
                );
                options = token != "--";
                out.push_str(&self.0.bold_blue(token));
            } else if command_position {
                out.push_str(&self.0.bold_cyan(token));
                command_position = matches!(
                    token,
                    "agy-switch-cli" | "h" | "?" | "help" | "accounts" | "auth" | "stats"
                );
            } else if is_account_code_token(token) || (token.starts_with('@') && token.len() > 1) {
                out.push_str(&self.0.yellow(token));
            } else {
                out.push_str(token);
            }
        }
        Cow::Owned(out)
    }

    fn highlight_char(&self, _: &str, _: usize, _: CmdKind) -> bool {
        self.0.enabled()
    }

    fn highlight_prompt<'b, 's: 'b, 'p: 'b>(
        &'s self,
        prompt: &'p str,
        _default: bool,
    ) -> Cow<'b, str> {
        let (name, rest) = prompt.split_once('>').unwrap_or((prompt, ""));
        Cow::Owned(format!(
            "{}{}",
            self.0.bold_cyan(name),
            self.0.dim(&format!(">{rest}"))
        ))
    }
}

impl rustyline::Helper for PromptStyle {}
impl Completer for PromptStyle {
    type Candidate = String;
}
impl Hinter for PromptStyle {
    type Hint = String;
}
impl Validator for PromptStyle {}

/// Responsive start-up banner: title and quick-key summary share one line when wide enough,
/// otherwise keys pack cleanly onto subsequent lines without mid-item wrapping.
fn banner(style: Style, width: Option<usize>) -> String {
    const KEYS: [(&str, &str, &str); 6] = [
        ("ls", " accounts", "ls accounts"),
        ("sw", " switch", "sw switch"),
        ("qt", " quota", "qt quota"),
        ("cur", " current", "cur current"),
        ("h", " help", "h help"),
        ("q", " quit", "q quit"),
    ];
    let title = "agy-switch-cli REPL";
    let colored = |key: &str, rest: &str| format!("{}{}", style.bold_cyan(key), style.dim(rest));
    let sep = style.dim(" · ");
    let room = width.map_or(usize::MAX, |cols| cols.saturating_sub(1).max(1));
    let all_plain = KEYS
        .iter()
        .map(|(_, _, plain)| *plain)
        .collect::<Vec<_>>()
        .join(" · ");

    if terminal_display_width(title) + 3 + terminal_display_width(&all_plain) <= room {
        let keys = KEYS
            .iter()
            .map(|(k, r, _)| colored(k, r))
            .collect::<Vec<_>>()
            .join(&sep);
        return format!("{}{sep}{keys}", style.bold(title));
    }

    let mut lines: Vec<String> = Vec::new();
    let mut used = 0usize;
    for &(key, rest, plain) in &KEYS {
        let wide = terminal_display_width(plain);
        match lines.last_mut() {
            Some(line) if used + 3 + wide <= room => {
                line.push_str(&sep);
                line.push_str(&colored(key, rest));
                used += 3 + wide;
            }
            _ => {
                lines.push(colored(key, rest));
                used = wide;
            }
        }
    }

    std::iter::once(style.bold(title))
        .chain(lines)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Grouped, terminal-width-aware REPL shortcut cheat sheet.
fn help(style: Style, width: Option<usize>) -> String {
    let room = width.unwrap_or(100).saturating_sub(1).max(12);
    let name_w = shortcuts::entries()
        .map(|e| terminal_display_width(e.name))
        .max()
        .unwrap_or(0);
    let args_w = shortcuts::entries()
        .map(|e| terminal_display_width(e.args))
        .max()
        .unwrap_or(0);
    let arg_col = 2 + name_w + 2;
    let desc_col = arg_col + args_w + 2;
    let wide = room >= desc_col + 20;

    let mut lines = vec![style.bold("Short commands")];
    for (group, entries) in shortcuts::GROUPS {
        lines.push(String::new());
        lines.push(style.bold_blue(group));
        for entry in *entries {
            let name = style.bold_cyan(entry.name);
            let pad = " ".repeat(name_w - terminal_display_width(entry.name) + 2);
            if wide {
                let mut desc = wrap_plain_text(entry.description, room - desc_col).into_iter();
                let args_pad = " ".repeat(args_w - terminal_display_width(entry.args) + 2);
                lines.push(format!(
                    "  {name}{pad}{}{args_pad}{}",
                    style.dim(entry.args),
                    desc.next().unwrap_or_default(),
                ));
                lines.extend(desc.map(|line| format!("{}{line}", " ".repeat(desc_col))));
            } else {
                let mut args =
                    wrap_plain_text(entry.args, room.saturating_sub(arg_col).max(4)).into_iter();
                let first = args.next().unwrap_or_default();
                if first.is_empty() {
                    lines.push(format!("  {name}"));
                } else {
                    lines.push(format!("  {name}{pad}{}", style.dim(&first)));
                    lines.extend(args.map(|s| format!("{}{}", " ".repeat(arg_col), style.dim(&s))));
                }
                lines.extend(
                    wrap_plain_text(entry.description, room.saturating_sub(4).max(4))
                        .into_iter()
                        .map(|s| format!("    {s}")),
                );
            }
        }
    }

    lines.push(String::new());
    lines.push(style.bold_blue("Session"));
    for (keys, action) in [
        (
            "h / help / ?",
            "Show this help; `h sw` shows subcommand options",
        ),
        ("q / quit / exit", "Exit REPL (Ctrl-D also exits)"),
    ] {
        if room >= 44 {
            let mut desc = wrap_plain_text(action, room - 20).into_iter();
            let padded_keys = pad_right_display_width(keys, 18);
            lines.push(format!(
                "  {}{}",
                style.bold_cyan(&padded_keys),
                desc.next().unwrap_or_default()
            ));
            lines.extend(desc.map(|line| format!("{}{line}", " ".repeat(20))));
        } else {
            lines.push(format!("  {}", style.bold_cyan(keys)));
            lines.extend(
                wrap_plain_text(action, room.saturating_sub(4).max(4))
                    .into_iter()
                    .map(|line| format!("    {line}")),
            );
        }
    }

    lines.push(String::new());
    for hint in [
        "Selectors <A>: a1, a2… from latest `ls`/`qa`, @label by custom label, email, or account ID.",
        "Up/Down: in-memory history (never saved to disk). Quote labels/paths with spaces. Add --json for JSON.",
    ] {
        lines.extend(
            wrap_plain_text(hint, room)
                .into_iter()
                .map(|line| style.dim(&line)),
        );
    }
    lines.join("\n")
}

pub async fn run_repl(parent: &Cli) -> CliResult<i32> {
    let interactive = io::stdin().is_terminal();
    let style = Style::stderr();

    let mut editor = if interactive {
        let config = rustyline::Config::builder()
            .behavior(rustyline::Behavior::PreferTerm)
            .max_history_size(100)
            .map_err(|e| CliError::io("repl_init_error", format!("REPL init error: {e}")))?
            .history_ignore_space(true)
            .build();
        let mut ed = Editor::<PromptStyle, DefaultHistory>::with_config(config)
            .map_err(|e| CliError::io("repl_init_error", format!("REPL init error: {e}")))?;
        ed.set_helper(Some(PromptStyle(style)));
        Some(ed)
    } else {
        None
    };

    if interactive {
        eprintln!("{}", banner(style, detect_stderr_terminal_cols()));
    }

    let codes: SharedAccountCodes = Default::default();
    let mut explained_codes = false;
    let mut had_errors = false;

    loop {
        let line = if let Some(ed) = editor.as_mut() {
            match ed.readline("agy> ") {
                Ok(line) => line,
                Err(ReadlineError::Interrupted) => continue,
                Err(ReadlineError::Eof) => break,
                Err(err) => {
                    return Err(CliError::io(
                        "repl_read_error",
                        format!("REPL input error: {err}"),
                    ));
                }
            }
        } else {
            let mut buf = String::new();
            let read = io::stdin()
                .read_line(&mut buf)
                .map_err(|e| CliError::io("repl_read_error", format!("REPL stdin error: {e}")))?;
            if read == 0 {
                break;
            }
            buf
        };

        let width = detect_stderr_terminal_cols();
        match parse_line(&line, parent, style, width) {
            Ok(Input::Empty) => {}
            Ok(Input::Help) => eprintln!("{}", help(style, width)),
            Ok(Input::Exit) => break,
            Ok(Input::Message(msg)) => eprint!("{msg}"),
            Ok(Input::Command(mut cli)) => {
                if should_record_history(&line, &cli) {
                    if let Some(ed) = editor.as_mut() {
                        let _ = ed.add_history_entry(line.as_str());
                    }
                }
                if let Err(err) = resolve_repl_selectors(&mut cli, &codes) {
                    if cli.json {
                        eprintln!("{}", err.to_json_line());
                    } else {
                        eprintln!("{} {}", style.bold_red("error:"), err.message);
                    }
                    had_errors = true;
                    continue;
                }
                let use_json = cli.json;
                match dispatch_with_repl_codes(*cli, Some(&codes)).await {
                    Ok(exit_code) => {
                        if exit_code != ExitCode::Ok.as_i32() {
                            had_errors = true;
                        }
                        if interactive
                            && !use_json
                            && !explained_codes
                            && lock_codes(&codes).take_fresh()
                        {
                            explained_codes = true;
                            eprintln!(
                "{}",
                style.dim("Tip: use a1, a2… (or @label) in sw / label / qt / rf / en / dis / rm.")
              );
                        }
                    }
                    Err(err) => {
                        if use_json {
                            eprintln!("{}", err.to_json_line());
                        } else {
                            eprintln!("{} {}", style.bold_red("error:"), err.message);
                        }
                        had_errors = true;
                    }
                }
            }
            Err(err) => {
                if parent.json {
                    eprintln!("{}", err.to_json_line());
                } else {
                    eprintln!("{} {}", style.bold_red("error:"), err.message);
                }
                had_errors = true;
            }
        }
    }

    if !interactive && had_errors {
        return Ok(ExitCode::GeneralOrDataError.as_i32());
    }
    Ok(ExitCode::Ok.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::{AccountsCommand, Commands};
    use crate::terminal::strip_ansi_codes;
    use std::path::PathBuf;

    fn parent() -> Cli {
        Cli {
            data_dir: Some(PathBuf::from("/tmp/parent-data")),
            proxy: Some("direct".to_string()),
            backend: Some("file".to_string()),
            slot: Some("cli".to_string()),
            json: false,
            command: Commands::Repl,
        }
    }

    fn parse_cmd(line: &str) -> Cli {
        match parse_line(line, &parent(), Style::PLAIN, Some(100)).unwrap() {
            Input::Command(cli) => *cli,
            _ => panic!("expected executable command for {line:?}"),
        }
    }

    #[test]
    fn short_commands_cover_core_operations() {
        assert!(matches!(
            parse_cmd("ls").command,
            Commands::Accounts(AccountsCommand::List(_))
        ));
        assert!(matches!(parse_cmd("sw a1").command, Commands::Switch(_)));
        assert!(matches!(parse_cmd("cur").command, Commands::Current));
        assert!(matches!(parse_cmd("st").command, Commands::Status));
        assert!(matches!(parse_cmd("qt").command, Commands::Quota(_)));
        assert!(matches!(
            parse_cmd("qa").command,
            Commands::Quota(ref a) if a.all
        ));
        assert!(matches!(
            parse_cmd("qr").command,
            Commands::Quota(ref a) if a.refresh
        ));
        assert!(matches!(parse_cmd("rf").command, Commands::Refresh(_)));
        assert!(matches!(
            parse_cmd("label a1 work").command,
            Commands::Accounts(AccountsCommand::Label(ref a)) if a.selector == "a1" && a.label.as_deref() == Some("work")
        ));
        assert!(matches!(
            parse_cmd("label a1 --clear").command,
            Commands::Accounts(AccountsCommand::Label(ref a)) if a.selector == "a1" && a.clear
        ));
        assert!(matches!(
            parse_cmd("en a1").command,
            Commands::Accounts(AccountsCommand::Enable { .. })
        ));
        assert!(matches!(
            parse_cmd("dis a1").command,
            Commands::Accounts(AccountsCommand::Disable { .. })
        ));
        assert!(matches!(
            parse_cmd("rm a1 --force").command,
            Commands::Accounts(AccountsCommand::Delete(ref a)) if a.force
        ));
        assert!(matches!(
            parse_cmd("mv a2 --to 1").command,
            Commands::Accounts(AccountsCommand::List(ref a)) if a.move_target.as_deref() == Some("a2") && a.to == Some(1)
        ));
    }

    #[test]
    fn quoted_labels_global_inheritance_and_literal_shell_expressions() {
        let cli = parse_cmd(r#"label a1 "主号 $(echo hi)" --json"#);
        assert!(cli.json);
        assert_eq!(cli.data_dir, parent().data_dir);
        assert_eq!(cli.slot.as_deref(), Some("cli"));
        match cli.command {
            Commands::Accounts(AccountsCommand::Label(args)) => {
                assert_eq!(args.selector, "a1");
                assert_eq!(args.label.as_deref(), Some("主号 $(echo hi)"));
            }
            _ => panic!("expected Accounts::Label"),
        }

        let overridden = parse_cmd("--slot app --data-dir /tmp/other cur");
        assert_eq!(overridden.slot.as_deref(), Some("app"));
        assert_eq!(overridden.data_dir, Some(PathBuf::from("/tmp/other")));

        let prefixed = parse_cmd("agy-switch-cli ls");
        assert!(matches!(
            prefixed.command,
            Commands::Accounts(AccountsCommand::List(_))
        ));
    }

    #[test]
    fn meta_commands_and_guardrails_work() {
        for line in ["", "   ", "# comment"] {
            assert!(matches!(
                parse_line(line, &parent(), Style::PLAIN, Some(80)).unwrap(),
                Input::Empty
            ));
        }
        for line in ["h", "help", "?"] {
            assert!(matches!(
                parse_line(line, &parent(), Style::PLAIN, Some(80)).unwrap(),
                Input::Help
            ));
        }
        for line in ["q", "quit", "exit", ":q"] {
            assert!(matches!(
                parse_line(line, &parent(), Style::PLAIN, Some(80)).unwrap(),
                Input::Exit
            ));
        }
        for line in ["h sw", "help label", "sw --help", "--version"] {
            assert!(matches!(
                parse_line(line, &parent(), Style::PLAIN, Some(80)).unwrap(),
                Input::Message(_)
            ));
        }
        for line in [
            "repl",
            "add --from-stdin",
            "accounts add --from-stdin",
            "label a1 'unclosed",
            "q extra",
            "unknown-cmd",
        ] {
            assert!(
                parse_line(line, &parent(), Style::PLAIN, Some(80)).is_err(),
                "expected error for {line:?}"
            );
        }

        // Secret redaction holds inside REPL parse errors too.
        let secret_err = parse_line(
            "add 1//0gReplSecretToken",
            &parent(),
            Style::PLAIN,
            Some(80),
        )
        .err()
        .unwrap();
        assert!(!secret_err.message.contains("0gReplSecretToken"));
        assert!(secret_err
            .message
            .contains("Plaintext token positional arguments are forbidden"));
    }

    #[test]
    fn account_code_resolution_enforces_one_based_bounds_and_preserves_non_selectors() {
        let codes: SharedAccountCodes = Default::default();
        let mut sw = parse_cmd("sw a1");
        assert!(resolve_repl_selectors(&mut sw, &codes).is_err());

        lock_codes(&codes).set(vec!["acc-100".into(), "acc-200".into()]);
        let mut lbl = parse_cmd("label a2 a1");
        resolve_repl_selectors(&mut lbl, &codes).unwrap();
        match lbl.command {
            Commands::Accounts(AccountsCommand::Label(args)) => {
                assert_eq!(args.selector, "acc-200");
                // Label text itself is never rewritten even if it looks like an account code!
                assert_eq!(args.label.as_deref(), Some("a1"));
            }
            _ => panic!("expected label"),
        }

        let mut zero = parse_cmd("sw a0");
        assert!(resolve_repl_selectors(&mut zero, &codes).is_err());
        let mut oob = parse_cmd("sw a3");
        assert!(resolve_repl_selectors(&mut oob, &codes).is_err());
    }

    #[test]
    fn banner_help_and_prompt_highlighting_respect_widths_and_preserve_text() {
        for width in [120, 80, 44, 24] {
            let b = banner(Style::PLAIN, Some(width));
            assert!(
                b.lines().all(|l| terminal_display_width(l) < width),
                "banner exceeded {width} cols:\n{b}"
            );
            let h = help(Style::PLAIN, Some(width));
            assert!(
                h.lines().all(|l| terminal_display_width(l) < width),
                "help exceeded {width} cols:\n{h}"
            );
        }

        let prompt = PromptStyle(Style::COLOR).highlight_prompt("agy> ", true);
        assert_eq!(prompt, "\x1b[1;36magy\x1b[0m\x1b[2m> \x1b[0m");
        assert_eq!(
            PromptStyle(Style::PLAIN).highlight_prompt("agy> ", true),
            "agy> "
        );

        let input = r#"label a1 "keep --flag" --json"#;
        let highlighted = PromptStyle(Style::COLOR).highlight(input, input.len());
        assert_eq!(strip_ansi_codes(&highlighted), input);
        assert!(highlighted.contains("\x1b[1;36mlabel\x1b[0m"));
        assert!(highlighted.contains("\x1b[33ma1\x1b[0m"));
        assert!(highlighted.contains("\x1b[1;34m--json\x1b[0m"));
        assert!(highlighted.contains(r#""keep --flag""#));
    }
}
