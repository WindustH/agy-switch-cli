use super::*;

pub(super) async fn dispatch_ops(ctx: &CommandCtx<'_>, cmd: &Commands) -> CliResult<i32> {
    match cmd {
        Commands::Switch(args) => handle_switch(ctx, args),
        Commands::Run(args) => handle_run(ctx, args).await,
        Commands::Quota(args) => handle_quota(ctx, args).await,
        Commands::Refresh(args) => handle_refresh(ctx, args).await,
        Commands::Stats(sub) => handle_stats(ctx, sub).await,
        Commands::Tui => handle_tui(ctx).await,
        Commands::Status
        | Commands::Auth(_)
        | Commands::Accounts(_)
        | Commands::Current
        | Commands::Repl => {
            unreachable!("handled by top-level dispatcher")
        }
    }
}

fn handle_switch(ctx: &CommandCtx<'_>, args: &SwitchArgs) -> CliResult<i32> {
    let (cli, paths, repo, backend, now_unix) =
        (ctx.cli, ctx.paths, ctx.repo, ctx.backend, ctx.now_unix);
    let registry = OAuthClientRegistry::load(paths)?;
    let outcome = if args.dry_run {
        preview_switch_dry_run(
            repo,
            backend,
            &registry,
            &args.selector,
            args.allow_running,
            args.require_idle,
            now_unix,
        )?
    } else {
        execute_switch_with_idle_policy(
            repo,
            backend,
            &registry,
            &args.selector,
            &SwitchOptions {
                dry_run: false,
                allow_running: args.allow_running,
            },
            args.require_idle,
            now_unix,
        )?
    };
    if cli.json {
        print_json(&serde_json::json!({ "switch": outcome }))?;
    } else {
        let style = Style::stdout();
        let err_style = Style::stderr();
        for warn in outcome
            .runtime_warning
            .iter()
            .chain(outcome.validation_warning.iter())
        {
            eprintln!("{}", err_style.yellow(&terminal_text(warn)));
        }
        let tid = style.dim(&terminal_text(&outcome.target_account_id));
        let temail = style.bold_cyan(&terminal_text(&outcome.target_email));
        let msg = if args.dry_run {
            format!(
                "{} Ready to switch active slot to {tid} ({temail}).",
                style.bold_cyan("[dry-run]")
            )
        } else if paths.slot_kind.is_app() {
            format!(
        "{} active Antigravity App credential slot to {tid} ({temail}). {}",
        style.bold_green("Switched"),
        style
          .dim("Reopen Antigravity App (after closing any running session) to use this account.")
      )
        } else {
            format!(
                "{} active agy credential slot to {tid} ({temail}). {}",
                style.bold_green("Switched"),
                style.dim("New `agy` invocations will use this account.")
            )
        };
        println!("{msg}");
    }
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_run(ctx: &CommandCtx<'_>, args: &RunArgs) -> CliResult<i32> {
    let (paths, repo, backend, explicit_file_backend, now_unix) = (
        ctx.paths,
        ctx.repo,
        ctx.backend,
        ctx.explicit_file_backend,
        ctx.now_unix,
    );
    let registry = OAuthClientRegistry::load(paths)?;
    let code = run_managed_agy(
        repo,
        backend,
        &registry,
        args.account.as_deref(),
        explicit_file_backend,
        &args.command,
        now_unix,
    )
    .await?;
    Ok(code)
}

async fn handle_quota(ctx: &CommandCtx<'_>, args: &QuotaArgs) -> CliResult<i32> {
    let CommandCtx {
        cli,
        paths,
        repo,
        backend,
        explicit_file_backend,
        now_unix,
        repl_codes,
    } = *ctx;
    let mut effective_now = now_unix;
    let mut refreshed_active_id: Option<String> = None;
    let mut refreshed_validation_blocked = false;
    if args.refresh {
        if paths.slot_kind.is_app() {
            return Err(CliError::usage(
                "Live quota refresh delegates to official `agy -p \"/usage\"`, which reads the `cli` slot. Pass `--slot cli` to refresh quota via `agy`, or omit `--refresh` to view cached quotas.",
            ));
        }
        reconcile_pending_journal_before_write(repo, backend, now_unix)?;
        let outcome = refresh_active_slot_quota_via_official_cli_with_proxy(
            repo,
            backend,
            explicit_file_backend,
            cli.proxy.clone(),
            None,
            now_unix,
        )
        .await?;
        refreshed_active_id = Some(outcome.account.id);
        refreshed_validation_blocked = outcome.validation_blocked;
        effective_now = SystemClock.now_unix();
    }

    // Read snapshot (strictly zero network & zero disk writes when `args.refresh == false`)
    let snap = repo.read_snapshot()?;
    let monitored_model = "all";
    if args.all {
        if let Some(codes) = repl_codes {
            crate::cli::repl::lock_codes(codes)
                .set(snap.accounts.iter().map(|a| a.id.clone()).collect());
        }
        let items: Vec<serde_json::Value> = snap
            .accounts
            .iter()
            .map(|acc| {
                let eval = evaluate_account_quota(
                    acc,
                    monitored_model,
                    effective_now,
                    DEFAULT_QUOTA_MAX_AGE_SECS,
                );
                serde_json::json!({
                    "id": acc.id,
                    "email": acc.email,
                    "monitored_model": monitored_model,
                    "evaluation": eval,
                    "quota": acc.quota.as_ref().filter(|q| !is_empty_quota_placeholder(q)).map(QuotaViewDto::from_observation),
                })
            })
            .collect();
        if cli.json {
            print_json(&serde_json::json!({
                "monitored_model": monitored_model,
                "accounts": items,
            }))?;
        } else if snap.accounts.is_empty() {
            println!("{}", Style::stdout().dim("No accounts saved."));
        } else {
            let style = Style::stdout();
            for (idx, acc) in snap.accounts.iter().enumerate() {
                if idx > 0 {
                    println!();
                }
                let eval = evaluate_account_quota(
                    acc,
                    monitored_model,
                    effective_now,
                    DEFAULT_QUOTA_MAX_AGE_SECS,
                );
                match acc
                    .quota
                    .as_ref()
                    .filter(|q| !is_empty_quota_placeholder(q))
                {
                    Some(q) => println!(
                        "{}",
                        QuotaViewDto::from_observation(q).human_multiline_styled_at(
                            &acc.email,
                            Some((&eval, monitored_model)),
                            effective_now,
                            style,
                        )
                    ),
                    None => println!(
                        "{}: {} {} {}",
                        style.bold_cyan(&terminal_text(&acc.email)),
                        style.bold_blue("Status:"),
                        format_quota_eval_human_styled(&eval, monitored_model, style),
                        style.dim("— no cached quota.")
                    ),
                }
            }
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    let target = if let Some(ref active_id) = refreshed_active_id {
        snap.select(active_id)?
    } else {
        match args.selector.as_deref() {
            Some(sel) => snap.select(sel)?,
            None => snap.selected_account().ok_or_else(|| {
                CliError::not_found("No selected account recorded. Pass `<ID|EMAIL>` or `--all`.")
            })?,
        }
    };

    let eval = evaluate_account_quota(
        target,
        monitored_model,
        effective_now,
        DEFAULT_QUOTA_MAX_AGE_SECS,
    );
    let Some(q_obs) = target
        .quota
        .as_ref()
        .filter(|q| !is_empty_quota_placeholder(q))
    else {
        return Err(CliError::quota_unavailable(
            "no_cached_quota",
            format!(
                "Account '{}' ({}) has no cached quota. Switch to it and run `agy-switch-cli quota --refresh` first.",
                target.id, target.email
            ),
        ));
    };
    let q_dto = QuotaViewDto::from_observation(q_obs);

    // In `--json` mode (or when quota is `Unknown` / `Unavailable`), enforce strict exit code 4.
    // In interactive human mode, if cached quota is merely `Stale` (> 1 hour old), still render
    // the cached quota table cleanly with an inline `--refresh` hint instead of hiding it behind an error!
    let is_human_stale_viewable = !cli.json && matches!(eval, QuotaEval::Stale { .. });
    if !matches!(eval, QuotaEval::Known { .. }) && !is_human_stale_viewable {
        let eval_is_validation_blocked = matches!(
            eval,
            QuotaEval::Unavailable { ref reason } if reason == "validation_blocked"
        );
        let message = if eval_is_validation_blocked {
            format!(
                "Quota unavailable for '{}' ({}): {}",
                target.id,
                target.email,
                format_validation_blocked_warning(&target.id)
            )
        } else if args.refresh && refreshed_validation_blocked {
            format!(
                "Refreshed quota for '{}' ({}) on model '{}' is {:?}. {}",
                target.id,
                target.email,
                monitored_model,
                eval,
                format_validation_blocked_warning(&target.id)
            )
        } else if args.refresh {
            format!(
                "Refreshed quota for '{}' ({}) on model '{}' is {:?}.",
                target.id, target.email, monitored_model, eval
            )
        } else {
            format!(
                "Cached quota for '{}' ({}) on model '{}' is {:?}. Switch to it and run `agy-switch-cli quota --refresh` for fresh observation.",
                target.id, target.email, monitored_model, eval
            )
        };
        return Err(
            CliError::quota_unavailable("quota_stale_or_unknown", message).with_details(
                serde_json::json!({
                    "account_id": target.id,
                    "email": target.email,
                    "monitored_model": monitored_model,
                    "evaluation": eval,
                    "quota": q_dto,
                }),
            ),
        );
    }

    if cli.json {
        print_json(&serde_json::json!({
            "account_id": target.id,
            "email": target.email,
            "monitored_model": monitored_model,
            "evaluation": eval,
            "quota": q_dto,
        }))?;
    } else {
        println!(
            "{}",
            q_dto.human_multiline_styled_at(
                &target.email,
                Some((&eval, monitored_model)),
                effective_now,
                Style::stdout(),
            )
        );
    }
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_refresh(ctx: &CommandCtx<'_>, args: &RefreshArgs) -> CliResult<i32> {
    let CommandCtx {
        cli,
        paths,
        repo,
        backend,
        explicit_file_backend,
        now_unix,
        ..
    } = *ctx;
    if paths.slot_kind.is_app() {
        return Err(CliError::usage(
            "Live quota refresh delegates to official `agy -p \"/usage\"`, which reads the `cli` slot. Pass `--slot cli` to refresh quota via `agy`.",
        ));
    }
    reconcile_pending_journal_before_write(repo, backend, now_unix)?;
    let expected_id = match args.selector {
        Some(ref sel) => Some(repo.read_snapshot()?.select(sel)?.id.clone()),
        None => None,
    };
    let outcome = refresh_active_slot_quota_via_official_cli_with_proxy(
        repo,
        backend,
        explicit_file_backend,
        cli.proxy.clone(),
        expected_id.as_deref(),
        now_unix,
    )
    .await?;
    let dto = account_view_from_repo(repo, &outcome.account)?;

    if cli.json {
        print_json(&serde_json::json!({
            "refreshed": [dto],
            "failures": [],
        }))?;
    } else {
        let style = Style::stdout();
        let err_style = Style::stderr();
        println!(
            "{} {} ({})",
            style.bold_green("Refreshed"),
            style.dim(&terminal_text(&dto.id)),
            style.bold_cyan(&terminal_text(&dto.email))
        );
        if outcome.validation_blocked {
            eprintln!(
                "{}",
                err_style.yellow(&terminal_text(&format_validation_blocked_warning(&dto.id)))
            );
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_stats(ctx: &CommandCtx<'_>, sub: &StatsCommand) -> CliResult<i32> {
    #[cfg(not(feature = "stats"))]
    let _ = (ctx, sub);
    #[cfg(feature = "stats")]
    let (cli, paths) = (ctx.cli, ctx.paths);
    #[cfg(feature = "stats")]
    {
        let (args, view_kind) = match sub {
            StatsCommand::Summary(a) => (a, crate::stats::watch::StatsWatchView::Summary),
            StatsCommand::List(a) => (a, crate::stats::watch::StatsWatchView::List),
        };
        if let Some(interval_secs) = args.watch {
            if cli.json {
                return Err(CliError::usage(
          "`stats --watch` is an interactive terminal view and cannot be combined with `--json`.",
        ));
            }
            crate::stats::watch::run_stats_watch(paths, args, view_kind, interval_secs).await?;
        } else if view_kind == crate::stats::watch::StatsWatchView::Summary {
            let view = crate::stats::collect_token_stats(paths, args)?;
            if cli.json {
                print_json(&view)?;
            } else {
                println!("{}", view.render_human());
            }
        } else {
            let view = crate::stats::collect_token_stats_list(paths, args)?;
            if cli.json {
                print_json(&view)?;
            } else {
                println!("{}", view.render_human());
            }
        }
        Ok(ExitCode::Ok.as_i32())
    }
    #[cfg(not(feature = "stats"))]
    {
        let _ = sub;
        Err(CliError::usage(
            "This `agy-switch-cli` binary was compiled with `--no-default-features` (without `stats`). Rebuild with `--features stats` to inspect local SQLite token usage.",
        ))
    }
}

async fn handle_tui(ctx: &CommandCtx<'_>) -> CliResult<i32> {
    let cli = ctx.cli;
    #[cfg(feature = "tui")]
    let (repo, backend, explicit_file_backend) = (ctx.repo, ctx.backend, ctx.explicit_file_backend);
    if cli.json {
        return Err(CliError::usage(
            "`tui` is an interactive terminal dashboard and cannot be combined with `--json`.",
        ));
    }
    #[cfg(feature = "tui")]
    {
        let cfg = repo.read_config()?;
        let _ = SubprocessProxyOverride::resolve(cli.proxy.as_deref(), Some(&cfg.network))?;
        crate::tui::run_interactive_tui(repo, backend, explicit_file_backend, cli.proxy.clone())
            .await?;
        Ok(ExitCode::Ok.as_i32())
    }
    #[cfg(not(feature = "tui"))]
    {
        Err(CliError::usage(
            "This `agy-switch-cli` binary was compiled with `--no-default-features` (without `tui`). Rebuild with `--features tui` or use subcommands directly.",
        ))
    }
}
