use crate::cli::dto::terminal_text;
use crate::domain::account::{AccountRecord, RuntimeState};
use crate::domain::clock::{AnchoredClock, Clock};
use crate::error::{CliError, CliResult};
use crate::oauth::registry::OAuthClientRegistry;
use crate::session::backend::{
    should_isolate_child_dbus_for_explicit_file_backend, BackendReplicaInspection,
    CredentialBackend, SlotInspectState,
};
use crate::session::journal::reconcile_pending_journal_for_slot_consumer;
use crate::session::payload::{bytes_sha256_hex, serialize_session_payload_for_account};
use crate::session::process::{observe_runtime_state, remove_process_lease, write_process_lease};
use crate::store::repository::{StoreRepository, StoreSnapshot};
use crate::switching::executor::{
    enforce_required_scopes, execute_switch, validate_target_usable, SwitchOptions,
};
use crate::transport::user_agent::resolve_agy_executable;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Optional offline credential wrapper (`agy-switch-cli [--backend file] run [--account <SEL>] -- agy [<ARGS>...]`).
pub async fn run_managed_agy(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    explicit_account: Option<&str>,
    explicit_file_backend: bool,
    command_args: &[String],
    now_unix: i64,
) -> CliResult<i32> {
    let paths = repo.paths();
    if paths.slot_kind.is_app() {
        return Err(CliError::usage(
            "`run` wraps the official `agy` CLI executable and only supports the `cli` slot (`--slot cli`).",
        ));
    }
    let Some(program) = command_args.first() else {
        return Err(CliError::usage(
            "Missing command after `--`. Expected: `agy-switch-cli run -- agy [<ARGS>...]`.",
        ));
    };
    if Path::new(program).file_name().and_then(|s| s.to_str()) != Some("agy") {
        return Err(CliError::usage(
            "`run` only wraps the official `agy` executable. Expected: `agy-switch-cli run -- agy ...`.",
        ));
    }

    let resolved_bin = if program.contains('/') {
        let p = PathBuf::from(program);
        if !p.is_file() {
            return Err(CliError::env_not_ready(
                "agy_not_found",
                "Specified `agy` executable path does not exist.",
            ));
        }
        p
    } else {
        resolve_agy_executable().ok_or_else(|| {
            CliError::env_not_ready(
                "agy_not_found",
                "Official `agy` executable not found in PATH.",
            )
        })?
    };

    let clock = AnchoredClock::new(now_unix);
    reconcile_pending_journal_for_slot_consumer(repo, backend, clock.now_unix())?;

    let runtime = observe_runtime_state(paths);
    match &runtime {
        RuntimeState::UnmanagedRunning { pids, .. } => {
            return Err(CliError::env_not_ready(
                "unmanaged_agy_running",
                format!(
                    "Unmanaged `agy` process(es) {pids:?} are currently running. Wait for them to finish or isolate parallel sessions in separate `HOME` directories."
                ),
            ));
        }
        RuntimeState::Unverified { detail } => {
            return Err(CliError::env_not_ready(
                "runtime_state_unverified",
                format!(
                    "Cannot verify whether `agy` is currently running ({detail}). Refusing to modify credentials or launch managed session while process state is unverified."
                ),
            ));
        }
        RuntimeState::Idle | RuntimeState::ManagedRunning { .. } => {}
    }

    let (active_account_id, target_validation_blocked) =
        prepare_account_before_spawn(repo, backend, registry, explicit_account, &runtime, &clock)?;

    if target_validation_blocked {
        let safe_id = terminal_text(&active_account_id);
        eprintln!(
            "Note: account `{safe_id}` is currently marked verification-required (`verify-blocked`). Complete Google verification in `agy`, then run `agy-switch-cli refresh` (or `agy-switch-cli quota --refresh`) to clear this status."
        );
    }

    let mut cmd = tokio::process::Command::new(&resolved_bin);
    cmd.args(&command_args[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if explicit_file_backend && should_isolate_child_dbus_for_explicit_file_backend() {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null");
    }
    let mut child = cmd.spawn().map_err(|e| {
        CliError::io(
            "agy_spawn_failed",
            format!("Failed to spawn '{}': {e}", resolved_bin.display()),
        )
    })?;

    let Some(pid) = child.id() else {
        let status = child
            .wait()
            .await
            .map_err(|e| CliError::io("agy_wait_failed", format!("Wait failed: {e}")))?;
        return Ok(exit_status_to_code(status));
    };

    let _ = write_process_lease(paths, pid, &active_account_id, clock.now_unix());

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let status = loop {
        tokio::select! {
            res = child.wait() => {
                break res.map_err(|e| CliError::io("agy_wait_failed", format!("Failed waiting for child `agy`: {e}")));
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                unsafe { let _ = libc::kill(pid as i32, libc::SIGTERM); }
            }
        }
    };

    remove_process_lease(paths, pid);
    Ok(exit_status_to_code(status?))
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map(|sig| 128 + sig).unwrap_or(1)
    }
}

fn prepare_account_before_spawn(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    registry: &OAuthClientRegistry,
    explicit_account: Option<&str>,
    runtime: &RuntimeState,
    clock: &dyn Clock,
) -> CliResult<(String, bool)> {
    let paths = repo.paths();
    let snapshot = repo.read_snapshot()?;
    let target = match explicit_account {
        Some(sel) => snapshot.select(sel)?,
        None => snapshot.selected_account().ok_or_else(|| {
            CliError::not_found(
                "No selected account in store. Import/login and `switch` to an account first, or pass `--account <ID|EMAIL>`.",
            )
        })?,
    };
    let target_id = target.id.clone();
    let ts = clock.now_unix();
    validate_target_usable(target, ts, true)?;
    enforce_required_scopes(repo, target, registry, ts)?;
    if let RuntimeState::ManagedRunning {
        account_ids, pids, ..
    } = runtime
    {
        if account_ids.iter().any(|id| id != &target_id) {
            return Err(CliError::env_not_ready(
                "parallel_managed_account_conflict",
                format!(
                    "Managed `agy` process(es) {pids:?} are currently running under different account(s) {account_ids:?}. Use isolated `HOME` directories for parallel multi-account execution."
                ),
            ));
        }
    }

    let replicas = backend.inspect_replicas(paths);
    let validation_blocked = if !is_slot_synced(&replicas, &snapshot, target) {
        execute_switch(
            repo,
            backend,
            registry,
            &target_id,
            &SwitchOptions {
                dry_run: false,
                allow_running: true,
            },
            clock.now_unix(),
        )?
        .validation_blocked
    } else {
        target.is_validation_blocked_at(ts)
    };
    Ok((target_id, validation_blocked))
}

fn is_slot_synced(
    replicas: &BackendReplicaInspection,
    snapshot: &StoreSnapshot,
    target: &AccountRecord,
) -> bool {
    if snapshot.index.selected_account_id.as_deref() != Some(target.id.as_str()) {
        return false;
    }
    let Ok(expected) = serialize_session_payload_for_account(target) else {
        return false;
    };
    let digest = bytes_sha256_hex(expected.as_bytes());
    let file_ok = !replicas.uses_file || replicas.file.raw_digest() == Some(digest.as_str());
    let kr_ok = !replicas.uses_keyring
        || (replicas.keyring_all_collections_uniform
            && replicas
                .keyring
                .as_ref()
                .and_then(SlotInspectState::raw_digest)
                == Some(digest.as_str()));
    file_ok && kr_ok
}
