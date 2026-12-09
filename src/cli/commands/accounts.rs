use super::*;

pub(super) async fn dispatch_accounts(
    ctx: &CommandCtx<'_>,
    sub: &AccountsCommand,
) -> CliResult<i32> {
    match sub {
        AccountsCommand::List(args) => handle_accounts_list(ctx, args),
        AccountsCommand::Add(args) => handle_accounts_add(ctx, args).await,
        AccountsCommand::Import(args) => handle_accounts_import(ctx, args),
        AccountsCommand::Export(args) => handle_accounts_export(ctx, args),
        AccountsCommand::Enable { .. } | AccountsCommand::Disable { .. } => {
            handle_accounts_toggle_disable(ctx, sub)
        }
        AccountsCommand::Delete(args) => handle_accounts_delete(ctx, args),
    }
}

fn handle_accounts_list(ctx: &CommandCtx<'_>, args: &AccountsListArgs) -> CliResult<i32> {
    let (cli, repo, backend, now_unix) = (ctx.cli, ctx.repo, ctx.backend, ctx.now_unix);
    if args.move_target.is_none() && args.order.is_none() {
        print_accounts_list(&repo.read_snapshot()?, None, cli.json, now_unix)?;
        return Ok(ExitCode::Ok.as_i32());
    }

    reconcile_pending_journal_before_write(repo, backend, now_unix)?;
    let snap = repo.read_snapshot()?;
    let resolved_ids = if let Some(ref move_sel) = args.move_target {
        let total = snap.accounts.len();
        if total == 0 {
            return Err(CliError::not_found("No accounts saved to reorder."));
        }
        let pos = args.to.unwrap_or(0);
        if pos == 0 || pos > total {
            return Err(CliError::usage(format!(
                "`--to` position must be between 1 and {total} (got {pos})."
            )));
        }
        let target_id = snap.select(move_sel)?.id.clone();
        let mut ids: Vec<String> = snap.accounts.iter().map(|a| a.id.clone()).collect();
        let cur_idx = ids
            .iter()
            .position(|id| id == &target_id)
            .ok_or_else(|| CliError::not_found("Target account not found in order."))?;
        let moved = ids.remove(cur_idx);
        ids.insert(pos - 1, moved);
        ids
    } else if let Some(ref raw_order) = args.order {
        let mut ids = Vec::with_capacity(raw_order.len());
        for sel in raw_order {
            ids.push(snap.select(sel)?.id.clone());
        }
        ids
    } else {
        unreachable!()
    };

    let updated = repo.with_write_lock(|tx| tx.reorder_accounts(resolved_ids, now_unix))?;
    print_accounts_list(&repo.read_snapshot()?, Some(updated), cli.json, now_unix)?;
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_accounts_add(ctx: &CommandCtx<'_>, args: &AccountsAddArgs) -> CliResult<i32> {
    let (cli, paths, repo, backend) = (ctx.cli, ctx.paths, ctx.repo, ctx.backend);
    reconcile_pending_journal_before_write(repo, backend, SystemClock.now_unix())?;

    // Option 1B: `accounts add --from-local` is strictly offline (zero network calls!)
    if args.from_local {
        let (extracted, local_source_tag) = read_local_active_session_token(paths, backend)?;
        let (saved, created) = import_local_session_offline(
            repo,
            extracted,
            args.client.as_deref(),
            args.label.as_deref(),
            SystemClock.now_unix(),
        )?;
        let dto = account_view_from_repo(repo, &saved)?;
        if cli.json {
            print_json(&serde_json::json!({
                "created": created,
                "account": dto,
                "local_source": local_source_tag,
            }))?;
        } else {
            println!(
                "{} account {} ({}) from local credential ({local_source_tag})",
                if created { "Added" } else { "Updated" },
                terminal_text(&dto.id),
                terminal_text(&dto.email)
            );
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let token_entries: Vec<(String, Option<String>)> = if args.from_stdin {
        read_secrets_from_stdin()?
    } else if let Some(ref file_path) = args.from_file {
        read_secrets_from_private_file(file_path)?
    } else {
        let single = read_secret_from_tty_with_mode(
            "Enter Google OAuth refresh_token (echo hidden): ",
            cli.json,
        )?;
        vec![(single, None)]
    };

    let transport = build_network_transport(repo, cli.proxy.as_deref(), cli.json)?;
    let registry = OAuthClientRegistry::load(paths)?;
    let endpoints = OAuthEndpoints::default();

    if token_entries.len() == 1 {
        let (secret, inline_label) = &token_entries[0];
        let effective_label = inline_label.as_deref().or(args.label.as_deref());
        let (saved, created) = bootstrap_and_persist_refresh_token(
            OAuthRuntime::new(repo, &transport, &endpoints, &registry),
            secret,
            args.client.as_deref(),
            effective_label,
            SystemClock.now_unix(),
        )
        .await?;

        let dto = account_view_from_repo(repo, &saved)?;

        if cli.json {
            print_json(&serde_json::json!({
                "created": created,
                "account": dto,
            }))?;
        } else {
            println!(
                "{} account {} ({})",
                if created { "Added" } else { "Updated" },
                terminal_text(&dto.id),
                terminal_text(&dto.email)
            );
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let total = token_entries.len();
    let mut added_count = 0usize;
    let mut updated_count = 0usize;
    let mut saved_ids_and_flags: Vec<(String, bool)> = Vec::new();
    let mut failures: Vec<(usize, String)> = Vec::new();

    for (idx, (secret, inline_label)) in token_entries.iter().enumerate() {
        let effective_label = inline_label.as_deref().or(args.label.as_deref());
        match bootstrap_and_persist_refresh_token(
            OAuthRuntime::new(repo, &transport, &endpoints, &registry),
            secret,
            args.client.as_deref(),
            effective_label,
            SystemClock.now_unix(),
        )
        .await
        {
            Ok((saved, created)) => {
                if created {
                    added_count += 1;
                } else {
                    updated_count += 1;
                }
                if !cli.json {
                    println!(
                        "[{}/{}] {} {} ({})",
                        idx + 1,
                        total,
                        if created { "Added" } else { "Updated" },
                        terminal_text(&saved.id),
                        terminal_text(&saved.email)
                    );
                }
                saved_ids_and_flags.push((saved.id, created));
            }
            Err(err) => {
                if err.exit_code == ExitCode::PartialCommitOrRecovery {
                    return Err(err);
                }
                if !cli.json {
                    eprintln!(
                        "[{}/{}] Failed: {}",
                        idx + 1,
                        total,
                        terminal_text(&err.message)
                    );
                }
                failures.push((idx + 1, err.message));
            }
        }
    }

    let snap = repo.read_snapshot()?;
    let selected_id = snap.index.selected_account_id.as_deref();
    let accounts_out: Vec<AccountViewDto> = saved_ids_and_flags
        .iter()
        .filter_map(|(sid, _)| {
            snap.accounts
                .iter()
                .find(|a| &a.id == sid)
                .map(|a| AccountViewDto::from_record(a, selected_id == Some(a.id.as_str())))
        })
        .collect();

    if cli.json {
        let fail_json: Vec<serde_json::Value> = failures
            .iter()
            .map(|(line_no, msg)| serde_json::json!({"item": line_no, "reason": msg}))
            .collect();
        print_json(&serde_json::json!({
            "total": total,
            "added_count": added_count,
            "updated_count": updated_count,
            "failed_count": failures.len(),
            "accounts": accounts_out,
            "failures": fail_json,
        }))?;
    } else {
        println!(
            "Batch add complete: {added_count} added, {updated_count} updated, {} failed.",
            failures.len()
        );
    }

    if !failures.is_empty() {
        return Ok(ExitCode::GeneralOrDataError.as_i32());
    }
    Ok(ExitCode::Ok.as_i32())
}

fn handle_accounts_import(ctx: &CommandCtx<'_>, args: &AccountsImportArgs) -> CliResult<i32> {
    let (cli, paths, repo, backend) = (ctx.cli, ctx.paths, ctx.repo, ctx.backend);
    if args.from_legacy.is_none() && args.from_file.is_none() {
        return Err(CliError::usage(
            "Specify either `--from-file <FILE>` or `--from-legacy [<LEGACY_DIR>]`.",
        ));
    }
    let import_now = SystemClock.now_unix();
    reconcile_pending_journal_before_write(repo, backend, import_now)?;
    let report = if let Some(ref legacy_arg) = args.from_legacy {
        let legacy_dir = if legacy_arg.trim().is_empty() {
            paths.default_legacy_dir()
        } else {
            PathBuf::from(legacy_arg)
        };
        import_from_legacy_dir(repo, &legacy_dir, args.overwrite, import_now)?
    } else if let Some(ref bundle_file) = args.from_file {
        import_transfer_bundle_file(repo, bundle_file, args.overwrite, import_now)?
    } else {
        unreachable!()
    };

    if cli.json {
        print_json(&serde_json::json!({ "report": report }))?;
    } else {
        println!(
            "Import complete from {}: {} imported, {} updated, {} skipped, {} failed.",
            terminal_text(&report.source),
            report.imported_count,
            report.updated_count,
            report.skipped_count,
            report.failed_count
        );
        for f in &report.failures {
            eprintln!(
                "  item #{} ({}): {}",
                f.index,
                f.identifier.as_deref().unwrap_or("?"),
                terminal_text(&f.reason)
            );
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

fn handle_accounts_export(ctx: &CommandCtx<'_>, args: &AccountsExportArgs) -> CliResult<i32> {
    let (cli, repo) = (ctx.cli, ctx.repo);
    let Some(ref out_file) = args.output else {
        return Err(CliError::usage(
            "`accounts export` requires `--output <FILE>` and `--include-secrets` (secrets are never printed to stdout).",
        ));
    };
    let exported_count = export_transfer_bundle_file(
        repo,
        out_file,
        args.include_secrets,
        args.overwrite,
        &args.accounts,
    )?;
    if cli.json {
        print_json(&serde_json::json!({
            "exported_count": exported_count,
            "output_file": out_file,
        }))?;
    } else {
        println!(
            "Exported {exported_count} account(s) privately (0600) to {}",
            terminal_text(&out_file.to_string_lossy())
        );
    }
    Ok(ExitCode::Ok.as_i32())
}

fn handle_accounts_toggle_disable(ctx: &CommandCtx<'_>, sub: &AccountsCommand) -> CliResult<i32> {
    let (cli, repo, backend, now_unix) = (ctx.cli, ctx.repo, ctx.backend, ctx.now_unix);
    let (selector, disable) = match sub {
        AccountsCommand::Enable { selector } => (selector, false),
        AccountsCommand::Disable { selector } => (selector, true),
        _ => unreachable!(),
    };
    reconcile_pending_journal_before_write(repo, backend, now_unix)?;
    let snap = repo.read_snapshot()?;
    let target = snap.select(selector)?;
    let updated = repo.with_write_lock(|tx| {
        if disable {
            tx.mark_account_disabled(&target.id, DisableReasonCode::Manual, None, now_unix)
        } else {
            tx.mark_account_enabled(&target.id)
        }
    })?;
    let is_sel = snap.index.selected_account_id.as_deref() == Some(updated.id.as_str());
    let dto = AccountViewDto::from_record(&updated, is_sel);
    if cli.json {
        print_json(&serde_json::json!({ "account": dto }))?;
    } else {
        let verb = if disable { "Disabled" } else { "Enabled" };
        println!(
            "{verb} account {} ({}).",
            terminal_text(&dto.id),
            terminal_text(&dto.email)
        );
    }
    Ok(ExitCode::Ok.as_i32())
}

fn handle_accounts_delete(ctx: &CommandCtx<'_>, args: &AccountsDeleteArgs) -> CliResult<i32> {
    let (cli, repo, backend, now_unix) = (ctx.cli, ctx.repo, ctx.backend, ctx.now_unix);
    let (target, cleared_slot) = execute_account_delete(
        repo,
        backend,
        &args.selector,
        args.force,
        args.clear_active_slot,
        now_unix,
    )?;

    if cli.json {
        print_json(&serde_json::json!({
            "deleted_account_id": target.id,
            "cleared_active_slot": cleared_slot,
        }))?;
    } else {
        println!(
            "Deleted account {} ({}){}.",
            terminal_text(&target.id),
            terminal_text(&target.email),
            if cleared_slot {
                " and cleared active slot"
            } else {
                ""
            }
        );
    }
    Ok(ExitCode::Ok.as_i32())
}

fn print_numbered_accounts_human(snap: &crate::store::repository::StoreSnapshot, now_unix: i64) {
    if snap.accounts.is_empty() {
        println!("No accounts saved.");
        return;
    }
    let selected_id = snap.index.selected_account_id.as_deref();
    let email_w = snap
        .accounts
        .iter()
        .map(|a| terminal_text(&a.email).chars().count())
        .max()
        .unwrap_or(10);
    for (idx, acc) in snap.accounts.iter().enumerate() {
        let mark = if selected_id == Some(acc.id.as_str()) {
            "*"
        } else {
            " "
        };
        let label = acc
            .custom_label
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|l| format!("  ({})", terminal_text(l)))
            .unwrap_or_default();
        let status_flag = if acc.disabled {
            match acc.disabled_code {
                Some(DisableReasonCode::RevokedOrExpiredGrant) => "  [disabled: reauth required]",
                Some(DisableReasonCode::ScopeReauthRequired) => "  [disabled: scope update needed]",
                _ => "  [disabled]",
            }
        } else if acc.is_validation_blocked_at(now_unix) {
            "  [verification required]"
        } else {
            ""
        };
        let email_clean = terminal_text(&acc.email);
        let pad = " ".repeat(email_w.saturating_sub(email_clean.chars().count()));
        println!(
            "{:>2}. {mark} {email_clean}{pad}{label}{status_flag}  ({})",
            idx + 1,
            terminal_text(&acc.id)
        );
    }
}

fn print_accounts_list(
    snap: &crate::store::repository::StoreSnapshot,
    updated: Option<crate::domain::account::StoreIndex>,
    json: bool,
    now_unix: i64,
) -> CliResult<()> {
    if json {
        let selected_id = snap.index.selected_account_id.as_deref();
        let views: Vec<AccountViewDto> = snap
            .accounts
            .iter()
            .map(|a| {
                AccountViewDto::from_record_at(a, selected_id == Some(a.id.as_str()), now_unix)
            })
            .collect();
        let mut obj = serde_json::json!({
            "selected_account_id": snap.index.selected_account_id,
            "account_order": updated.as_ref().map_or(&snap.index.account_order, |u| &u.account_order),
            "accounts": views,
        });
        if let Some(u) = updated {
            obj["revision"] = serde_json::json!(u.revision);
        }
        print_json(&obj)
    } else {
        if let Some(u) = updated {
            println!(
                "Updated account order ({} accounts):",
                u.account_order.len()
            );
        }
        print_numbered_accounts_human(snap, now_unix);
        Ok(())
    }
}

/// Purely offline local credential import (`accounts add --from-local`, Option 1B).
/// Reads full local credential payload (`id_token` JWT email or `agy 1.5+` compact `id_token_email`),
/// refuses to roll back superseded historical refresh tokens, records `last_switched_in_at` for
/// the active slot, and preserves any existing cached quota.
pub(super) fn import_local_session_offline(
    repo: &StoreRepository,
    extracted: ExtractedSessionToken,
    explicit_client_key: Option<&str>,
    custom_label: Option<&str>,
    now_unix: i64,
) -> CliResult<(AccountRecord, bool)> {
    let email = extracted.email_hint.clone().ok_or_else(|| {
        CliError::data(
            "Local agy credential does not contain an email address (`id_token` JWT email claim or `id_token_email`). Launch `agy` once to refresh its local session metadata, or add the account via `agy-switch-cli auth login`.",
        )
    })?;
    let explicit_bound_key = explicit_client_key
        .map(|key| {
            Ok::<_, CliError>(
                OAuthClientRegistry::load(repo.paths())?
                    .select_for_login(Some(key))?
                    .key,
            )
        })
        .transpose()?;
    let clean_label = custom_label.and_then(crate::store::repository::normalize_custom_label);
    let expiry_timestamp = extracted.expiry_unix.filter(|&ts| ts > 0).unwrap_or(1);
    let expires_in = if expiry_timestamp > now_unix {
        expiry_timestamp.saturating_sub(now_unix).max(60)
    } else {
        0
    };

    repo.with_write_lock(|tx| {
        let index = tx.load_index_or_init(now_unix)?;
        if let Some(existing) = tx.find_existing_in_index(
            &index,
            None,
            &extracted.refresh_token,
            &email,
            explicit_bound_key.as_deref(),
        )? {
            let mut merged_token = crate::switching::executor::build_synced_token_record(
                &extracted,
                &existing.token,
                now_unix,
            );
            merged_token.oauth_client_key = explicit_bound_key.or(merged_token.oauth_client_key);
            merged_token.is_gcp_tos = true;
            let mut latest =
                tx.merge_refreshed_token(&existing.id, merged_token, None, now_unix)?;
            if let Some(l) = clean_label {
                latest.custom_label = Some(l);
            }
            let selected_matches_or_unset = index
                .selected_account_id
                .as_deref()
                .is_none_or(|sel| sel == existing.id);
            let already_active = selected_matches_or_unset
                && latest.last_switched_in_at.is_some_and(|in_at| {
                    in_at > 0
                        && latest
                            .last_switched_out_at
                            .is_none_or(|out_at| in_at > out_at)
                });
            if !already_active {
                latest.last_switched_in_at = Some(now_unix);
            }
            latest.last_switched_out_at = None;
            latest.last_used = latest.last_used.max(now_unix);
            tx.save_account(&latest)?;
            return Ok((latest, false));
        }
        let token = TokenRecord {
            access_token: extracted.access_token.unwrap_or_default(),
            refresh_token: extracted.refresh_token,
            expires_in,
            expiry_timestamp,
            token_type: "Bearer".into(),
            id_token: extracted.id_token,
            oauth_client_key: explicit_bound_key,
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        };
        let mut rec = AccountRecord::new(
            format!("acc-{}", Uuid::new_v4().simple()),
            email,
            token,
            now_unix,
        );
        rec.custom_label = clean_label;
        rec.last_switched_in_at = Some(now_unix);
        rec.last_used = now_unix;
        tx.upsert_account(rec, true, now_unix)
    })
}
