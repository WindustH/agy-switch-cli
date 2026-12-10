mod accounts;
mod auth;
mod diagnostics;
mod ops;
#[cfg(test)]
mod tests;

use crate::cli::args::*;
use crate::cli::dto::*;
use crate::cli::secret_input::{
    read_bounded_line, read_secret_from_tty_with_mode, read_secrets_from_private_file,
    read_secrets_from_stdin, write_interactive_prompt, MAX_SECRET_BYTES,
};
use crate::domain::account::{AccountRecord, DisableReasonCode};
use crate::domain::clock::{Clock, SystemClock};
use crate::domain::quota::{
    evaluate_account_quota, is_empty_quota_placeholder, QuotaEval, DEFAULT_QUOTA_MAX_AGE_SECS,
};
use crate::domain::token::TokenRecord;
use crate::error::{CliError, CliResult, ExitCode};
use crate::oauth::flow::{
    bind_loopback_listener, build_authorization_session, validate_callback_url_with_port,
    wait_for_loopback_callback, GOOGLE_AUTH_URL, OAUTH_FLOW_TIMEOUT,
};
use crate::oauth::refresh::{
    bootstrap_and_persist_refresh_token, complete_login_exchange_locked,
    complete_reauthorize_exchange_locked, purge_all_pending_auth_records,
    resume_pending_auth_records, OAuthEndpoints, OAuthRuntime,
};
use crate::oauth::registry::OAuthClientRegistry;
use crate::paths::{
    resolve_slot_kind_for_home, validate_slot_choice_syntax, HeadlessPaths, SlotChoice, SlotKind,
};
use crate::quota::official_cli::refresh_active_slot_quota_via_official_cli_with_proxy;
use crate::session::backend::{
    detect_dbus_session_socket_warning, read_local_active_session_token,
    resolve_credential_backend_for_slot, validate_backend_choice, BackendChoice, CredentialBackend,
    FileSessionBackend, SlotInspectState,
};
use crate::session::journal::{
    diagnose_journal, read_journal_readonly, reconcile_pending_journal_before_write,
    JournalDiagnosis,
};
use crate::session::payload::{resolve_session_identity, ExtractedSessionToken};
use crate::session::process::observe_runtime_state;
use crate::store::repository::StoreRepository;
use crate::store::transfer::{
    export_transfer_bundle_file, import_from_legacy_dir, import_transfer_bundle_file,
};
use crate::switching::executor::{
    execute_account_delete, execute_switch_with_idle_policy, format_validation_blocked_warning,
    preview_switch_dry_run, SwitchOptions,
};
use crate::switching::runner::run_managed_agy;
use crate::transport::client::{HttpTransport, ReqwestTransport};
use crate::transport::proxy::ProxyMode;
#[cfg(feature = "tui")]
use crate::transport::proxy::SubprocessProxyOverride;
use crate::transport::user_agent::{
    is_wsl_environment, probe_local_agy_for_status, probe_local_antigravity_app_for_status,
    resolve_agy_executable, LocalAgyProbeOutcome, LocalAntigravityAppProbeOutcome, CLI_PKG_VERSION,
};
use serde::Serialize;
use std::fs;
use std::io;
use std::path::PathBuf;
use uuid::Uuid;

pub(super) struct CommandCtx<'a> {
    pub(super) cli: &'a Cli,
    pub(super) paths: &'a HeadlessPaths,
    pub(super) repo: &'a StoreRepository,
    pub(super) backend: &'a dyn CredentialBackend,
    pub(super) explicit_file_backend: bool,
    pub(super) now_unix: i64,
    pub(super) repl_codes: Option<&'a crate::cli::repl::SharedAccountCodes>,
}

fn command_uses_backend(cmd: &Commands) -> bool {
    match cmd {
        Commands::Auth(AuthCommand::Clients) => false,
        Commands::Auth(AuthCommand::Pending(args)) => args.purge || args.resume,
        Commands::Accounts(AccountsCommand::List(args)) => {
            args.move_target.is_some() || args.order.is_some()
        }
        Commands::Accounts(AccountsCommand::Export(_)) => false,
        Commands::Quota(args) => args.refresh,
        Commands::Stats(_) | Commands::Repl => false,
        _ => true,
    }
}

fn command_directly_uses_slot(cmd: &Commands) -> bool {
    match cmd {
        Commands::Status
        | Commands::Current
        | Commands::Switch(_)
        | Commands::Run(_)
        | Commands::Refresh(_)
        | Commands::Tui => true,
        Commands::Quota(args) => args.refresh,
        Commands::Accounts(AccountsCommand::Add(args)) => args.from_local,
        Commands::Accounts(AccountsCommand::Delete(args)) => args.clear_active_slot,
        _ => false,
    }
}

pub async fn dispatch(cli: Cli) -> CliResult<i32> {
    dispatch_with_repl_codes(cli, None).await
}

pub(crate) fn dispatch_with_repl_codes<'a>(
    cli: Cli,
    repl_codes: Option<&'a crate::cli::repl::SharedAccountCodes>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = CliResult<i32>> + 'a>> {
    Box::pin(async move {
        if cli.backend.is_some() || std::env::var_os("AGY_SWITCH_CLI_BACKEND").is_some() {
            validate_backend_choice(cli.backend.as_deref(), None)?;
        }
        if cli.slot.is_some() || std::env::var_os("AGY_SWITCH_CLI_SLOT").is_some() {
            validate_slot_choice_syntax(cli.slot.as_deref(), None)?;
        }
        if matches!(cli.command, Commands::Repl) {
            return crate::cli::repl::run_repl(&cli).await;
        }
        let base_paths = HeadlessPaths::resolve(cli.data_dir.as_deref())?;
        let base_repo = StoreRepository::new(base_paths.clone());

        let (cfg_backend, cfg_slot) = if matches!(cli.command, Commands::Status) {
            let cfg = base_repo.read_config().ok();
            (
                cfg.as_ref().and_then(|c| c.backend.clone()),
                cfg.as_ref().and_then(|c| c.slot.clone()),
            )
        } else if matches!(cli.command, Commands::Stats(_)) {
            match base_repo.read_config() {
                Ok(cfg) => (cfg.backend, cfg.slot),
                Err(e) if e.message.contains("Unsupported `backend` setting") => {
                    return Err(CliError::data(
                    "Unsupported `backend` setting in `config.json`. Supported values: `auto`, `dual`, `file`, `keyring`.",
                ));
                }
                Err(e) if e.message.contains("Unsupported `slot` setting") => {
                    return Err(CliError::data(
            "Unsupported `slot` setting in `config.json`. Supported values: `auto`, `cli`, `app`.",
          ));
                }
                Err(_) => (None, None),
            }
        } else {
            let cfg = base_repo.read_config()?;
            (cfg.backend, cfg.slot)
        };

        let slot_choice = validate_slot_choice_syntax(cli.slot.as_deref(), cfg_slot.as_deref())?;
        let slot_kind = match slot_choice {
            SlotChoice::Cli => SlotKind::Cli,
            SlotChoice::App => SlotKind::App,
            SlotChoice::Auto => {
                if command_directly_uses_slot(&cli.command)
                    || (command_uses_backend(&cli.command)
                        && (fs::symlink_metadata(
                            base_paths.switch_journal_file_for(SlotKind::Cli),
                        )
                        .is_ok()
                            || fs::symlink_metadata(
                                base_paths.switch_journal_file_for(SlotKind::App),
                            )
                            .is_ok()))
                {
                    resolve_slot_kind_for_home(
                        &base_paths.home_dir,
                        SlotChoice::Auto,
                        resolve_agy_executable().is_some(),
                    )?
                } else {
                    SlotKind::Cli
                }
            }
        };
        let paths = base_paths.with_slot_kind(slot_kind);
        let repo = StoreRepository::new(paths.clone());

        let backend_choice =
            validate_backend_choice(cli.backend.as_deref(), cfg_backend.as_deref())?;
        let explicit_file_backend =
            command_uses_backend(&cli.command) && backend_choice == BackendChoice::File;
        let backend_box: Box<dyn CredentialBackend> = if matches!(cli.command, Commands::Status)
            || command_uses_backend(&cli.command)
        {
            resolve_credential_backend_for_slot(
                cli.backend.as_deref(),
                cfg_backend.as_deref(),
                paths.slot_kind,
            )?
        } else {
            if paths.slot_kind.is_app()
                && matches!(backend_choice, BackendChoice::Dual | BackendChoice::Keyring)
            {
                return Err(CliError::usage(
                    "Credential slot `app` (`~/.gemini/jetski-standalone-oauth-token`) is file-backed and does not use Linux Secret Service keyring. Pass `--backend auto` or `--backend file`.",
                ));
            }
            Box::new(FileSessionBackend)
        };
        let backend: &dyn CredentialBackend = backend_box.as_ref();
        let now_unix = crate::domain::clock::current_unix_seconds();

        let ctx = CommandCtx {
            cli: &cli,
            paths: &paths,
            repo: &repo,
            backend,
            explicit_file_backend,
            now_unix,
            repl_codes,
        };
        match &cli.command {
            Commands::Status => {
                diagnostics::handle_status(&repo, backend, cli.json).await?;
                Ok(ExitCode::Ok.as_i32())
            }
            Commands::Auth(sub) => auth::dispatch_auth(&ctx, sub).await,
            Commands::Accounts(sub) => accounts::dispatch_accounts(&ctx, sub).await,
            Commands::Current => {
                diagnostics::handle_current(&repo, backend, cli.json, now_unix)?;
                Ok(ExitCode::Ok.as_i32())
            }
            cmd => ops::dispatch_ops(&ctx, cmd).await,
        }
    })
}

pub(super) fn build_network_transport(
    repo: &StoreRepository,
    cli_proxy: Option<&str>,
    json_mode: bool,
) -> CliResult<ReqwestTransport> {
    let cfg = repo.read_config()?;
    let (proxy_mode, warnings) =
        ProxyMode::resolve_with_config_and_warnings(cli_proxy, Some(&cfg.network))?;
    if !json_mode {
        let err_style = Style::stderr();
        for w in &warnings {
            eprintln!("{} {}", err_style.bold_yellow("warning:"), terminal_text(w));
        }
    }
    ReqwestTransport::build(proxy_mode)
}

pub fn print_json<T: Serialize>(payload: &T) -> CliResult<()> {
    let envelope = JsonSuccessEnvelope::new(payload);
    let rendered = serde_json::to_string_pretty(&envelope)
        .map_err(|e| CliError::data(format!("JSON serialization error: {e}")))?;
    println!("{rendered}");
    Ok(())
}

pub(super) fn account_view_from_repo(
    repo: &StoreRepository,
    acc: &crate::domain::account::AccountRecord,
) -> CliResult<AccountViewDto> {
    let is_sel =
        repo.read_snapshot()?.index.selected_account_id.as_deref() == Some(acc.id.as_str());
    Ok(AccountViewDto::from_record(acc, is_sel))
}
