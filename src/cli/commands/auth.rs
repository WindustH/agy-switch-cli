use super::*;

pub(super) async fn dispatch_auth(ctx: &CommandCtx<'_>, sub: &AuthCommand) -> CliResult<i32> {
    match sub {
        AuthCommand::Clients => handle_auth_clients(ctx),
        AuthCommand::Login(args) => {
            reconcile_pending_journal_before_write(ctx.repo, ctx.backend, ctx.now_unix)?;
            let transport =
                build_network_transport(ctx.repo, ctx.cli.proxy.as_deref(), ctx.cli.json)?;
            handle_auth_login(ctx.repo, ctx.backend, &transport, args, ctx.cli.json).await?;
            if let Some(codes) = ctx.repl_codes {
                crate::cli::repl::lock_codes(codes).clear();
            }
            Ok(ExitCode::Ok.as_i32())
        }
        AuthCommand::Reauthorize(args) => {
            reconcile_pending_journal_before_write(ctx.repo, ctx.backend, ctx.now_unix)?;
            let transport =
                build_network_transport(ctx.repo, ctx.cli.proxy.as_deref(), ctx.cli.json)?;
            handle_auth_reauthorize(ctx.repo, ctx.backend, &transport, args, ctx.cli.json).await?;
            Ok(ExitCode::Ok.as_i32())
        }
        AuthCommand::Pending(args) => handle_auth_pending(ctx, args).await,
    }
}

fn handle_auth_clients(ctx: &CommandCtx<'_>) -> CliResult<i32> {
    let (cli, paths) = (ctx.cli, ctx.paths);
    // Strictly read-only: zero network, zero file creation
    let reg = OAuthClientRegistry::load(paths)?;
    let clients = reg.descriptors();
    if cli.json {
        print_json(&serde_json::json!({
            "clients": clients,
            "warnings": reg.warnings(),
        }))?;
    } else {
        let style = Style::stdout();
        let err_style = Style::stderr();
        for c in &clients {
            let active = if c.is_active {
                style.bold_green("*")
            } else {
                " ".to_string()
            };
            let kind = if c.is_builtin { "builtin" } else { "custom" };
            println!(
                "{active} {}  {} {}",
                style.bold_cyan(&terminal_text(&c.key)),
                terminal_text(&c.label),
                style.dim(&format!("({kind})"))
            );
        }
        for w in reg.warnings() {
            eprintln!("{} {}", err_style.bold_yellow("warning:"), terminal_text(w));
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_auth_pending(ctx: &CommandCtx<'_>, args: &AuthPendingArgs) -> CliResult<i32> {
    let (cli, paths, repo, backend, now_unix) =
        (ctx.cli, ctx.paths, ctx.repo, ctx.backend, ctx.now_unix);
    if args.purge {
        reconcile_pending_journal_before_write(repo, backend, now_unix)?;
        let removed = purge_all_pending_auth_records(repo)?;
        if cli.json {
            print_json(&serde_json::json!({ "purged_count": removed }))?;
        } else {
            let style = Style::stdout();
            println!(
                "{} {removed} staged pending_auth record(s).",
                style.bold_green("Purged")
            );
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    if args.resume {
        let resume_now = SystemClock.now_unix();
        reconcile_pending_journal_before_write(repo, backend, resume_now)?;
        let transport = build_network_transport(repo, cli.proxy.as_deref(), cli.json)?;
        let registry = OAuthClientRegistry::load(paths)?;
        let report = resume_pending_auth_records(
            repo,
            &transport,
            &OAuthEndpoints::default(),
            &registry,
            SystemClock.now_unix(),
        )
        .await?;
        if let Some(unpersisted_err) = report.unpersisted_error {
            return Err(unpersisted_err);
        }
        let selected_id = repo.read_snapshot()?.index.selected_account_id;
        let views: Vec<AccountViewDto> = report
            .resumed_accounts
            .iter()
            .map(|a| AccountViewDto::from_record(a, selected_id.as_deref() == Some(&a.id)))
            .collect();
        let fail_json: Vec<serde_json::Value> = report
            .failures
            .iter()
            .map(|(pid, msg)| serde_json::json!({"pending_id": pid, "reason": msg}))
            .collect();
        if cli.json {
            print_json(&serde_json::json!({
                "resumed_count": views.len(),
                "accounts": views,
                "failures": fail_json,
            }))?;
        } else {
            let style = Style::stdout();
            let err_style = Style::stderr();
            let failed_str = if report.failures.is_empty() {
                "0 failed".to_string()
            } else {
                style.bold_red(&format!("{} failed", report.failures.len()))
            };
            println!(
                "{} {} pending auth record(s) ({failed_str}).",
                style.bold_green("Resumed"),
                views.len()
            );
            for (pid, msg) in &report.failures {
                eprintln!(
                    "  {}: {}",
                    err_style.bold_red(&terminal_text(pid)),
                    terminal_text(msg)
                );
            }
        }
        if !report.failures.is_empty() {
            return Ok(ExitCode::GeneralOrDataError.as_i32());
        }
        return Ok(ExitCode::Ok.as_i32());
    }

    // Pure read-only inspection (zero tokens or secrets!)
    let records = repo.list_pending_auth_readonly()?;
    let items: Vec<serde_json::Value> = records
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "flow": r.flow,
                "auth_seq": 0,
                "email_mismatch": r.email_mismatch,
                "oauth_client_key": r.token.oauth_client_key,
                "scopes_known": r.token.granted_scopes.is_some(),
                "created_at": r.created_at,
            })
        })
        .collect();
    if cli.json {
        print_json(&serde_json::json!({
            "pending_count": items.len(),
            "pending_auth": items,
        }))?;
    } else if items.is_empty() {
        println!("{}", Style::stdout().dim("No pending_auth records."));
    } else {
        let style = Style::stdout();
        for r in &records {
            println!(
                "{}  {}  {}",
                style.bold_cyan(&terminal_text(&r.id)),
                style.yellow(&format!("flow={:?}", r.flow)),
                style.dim(&format!(
                    "created_at={}",
                    format_unix_local_minute(r.created_at)
                ))
            );
        }
    }
    Ok(ExitCode::Ok.as_i32())
}

async fn handle_auth_login(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    transport: &dyn HttpTransport,
    args: &AuthLoginArgs,
    json_mode: bool,
) -> CliResult<()> {
    let registry = OAuthClientRegistry::load(repo.paths())?;
    let client = registry.select_for_login(args.client.as_deref())?;
    let (session, code) = execute_interactive_oauth_code_flow(
        client,
        args.port,
        !args.ssh,
        args.open_browser,
        json_mode,
    )
    .await?;
    let exchange_now = SystemClock.now_unix();
    reconcile_pending_journal_before_write(repo, backend, exchange_now)?;
    let endpoints = OAuthEndpoints::default();
    let (saved, created) = complete_login_exchange_locked(
        OAuthRuntime::new(repo, transport, &endpoints, &registry),
        &session,
        &code,
        args.label.as_deref(),
        exchange_now,
    )
    .await?;
    let dto = account_view_from_repo(repo, &saved)?;
    if json_mode {
        print_json(&serde_json::json!({ "created": created, "account": dto }))?;
    } else {
        let style = Style::stdout();
        println!(
            "{} account {} ({}) via client '{}'.",
            style.bold_green("Authorized"),
            style.dim(&terminal_text(&dto.id)),
            style.bold_cyan(&terminal_text(&dto.email)),
            style.cyan(&terminal_text(
                dto.oauth_client_key.as_deref().unwrap_or("default")
            ))
        );
    }
    Ok(())
}

async fn handle_auth_reauthorize(
    repo: &StoreRepository,
    backend: &dyn CredentialBackend,
    transport: &dyn HttpTransport,
    args: &AuthReauthorizeArgs,
    json_mode: bool,
) -> CliResult<()> {
    let existing = repo.read_snapshot()?.select(&args.selector)?.clone();
    let registry = OAuthClientRegistry::load(repo.paths())?;
    let preferred = args
        .client
        .as_deref()
        .or(existing.token.oauth_client_key.as_deref());
    let client = registry.select_for_login(preferred)?;
    let (session, code) = execute_interactive_oauth_code_flow(
        client,
        args.port,
        !args.ssh,
        args.open_browser,
        json_mode,
    )
    .await?;
    let exchange_now = SystemClock.now_unix();
    reconcile_pending_journal_before_write(repo, backend, exchange_now)?;
    let endpoints = OAuthEndpoints::default();
    let updated = complete_reauthorize_exchange_locked(
        OAuthRuntime::new(repo, transport, &endpoints, &registry),
        &existing,
        &session,
        &code,
        exchange_now,
    )
    .await?;
    let dto = account_view_from_repo(repo, &updated)?;
    if json_mode {
        print_json(&serde_json::json!({ "account": dto }))?;
    } else {
        let style = Style::stdout();
        println!(
            "{} account {} ({}).",
            style.bold_green("Reauthorized"),
            style.dim(&terminal_text(&dto.id)),
            style.bold_cyan(&terminal_text(&dto.email))
        );
    }
    Ok(())
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let found = crate::transport::user_agent::path_candidates(&path_var, binary_name, false).next();
    found
}

pub(crate) fn plan_browser_open_commands(
    auth_url: &str,
    is_wsl: bool,
    wslview_bin: Option<PathBuf>,
    rundll32_bin: Option<PathBuf>,
) -> Vec<(PathBuf, Vec<String>)> {
    let mut cmds = Vec::new();
    if is_wsl {
        if let Some(wv) = wslview_bin {
            cmds.push((wv, vec![auth_url.to_string()]));
        }
        if let Some(rd) = rundll32_bin {
            cmds.push((
                rd,
                vec![
                    "url.dll,FileProtocolHandler".to_string(),
                    auth_url.to_string(),
                ],
            ));
        }
    }
    cmds.push((PathBuf::from("xdg-open"), vec![auth_url.to_string()]));
    cmds
}

fn open_oauth_url_in_browser(auth_url: &str) {
    let is_wsl = is_wsl_environment();
    let wslview_bin = if is_wsl {
        find_in_path("wslview")
    } else {
        None
    };
    let rundll32_bin = if is_wsl {
        find_in_path("rundll32.exe").or_else(|| {
            let sys32 = PathBuf::from("/mnt/c/Windows/System32/rundll32.exe");
            sys32.is_file().then_some(sys32)
        })
    } else {
        None
    };
    for (prog, args) in plan_browser_open_commands(auth_url, is_wsl, wslview_bin, rundll32_bin) {
        if std::process::Command::new(&prog)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
        {
            return;
        }
    }
}

async fn execute_interactive_oauth_code_flow(
    client: crate::oauth::registry::OAuthClientConfig,
    requested_port: Option<u16>,
    manual: bool,
    open_browser: bool,
    json_mode: bool,
) -> CliResult<(crate::oauth::flow::PreparedAuthSession, String)> {
    if manual {
        let port = requested_port.unwrap_or(54545);
        let session = build_authorization_session(client, port, GOOGLE_AUTH_URL)?;
        write_interactive_prompt(
            json_mode,
            &format!(
                "Open the following URL in your local browser to authenticate:\n\n  {}\n\n",
                session.auth_url
            ),
        );
        if open_browser {
            open_oauth_url_in_browser(&session.auth_url);
        }
        write_interactive_prompt(
            json_mode,
            &format!(
                "After approving consent, your browser will redirect to `http://127.0.0.1:{port}/oauth-callback?code=...&state=...`.\nPaste the FULL callback URL from the browser address bar: "
            ),
        );

        let pasted = read_bounded_line(io::stdin().lock(), MAX_SECRET_BYTES, "Callback URL")?;
        let code = validate_callback_url_with_port(&pasted, &session.state, Some(port))?;
        return Ok((session, code));
    }

    let (listener, port) = bind_loopback_listener(requested_port).await?;
    let session = build_authorization_session(client, port, GOOGLE_AUTH_URL)?;

    write_interactive_prompt(
        json_mode,
        &format!(
            "Listening for OAuth callback on 127.0.0.1:{port} (timeout: 5m)...\nIf connected over SSH, forward the callback port from your local workstation:\n  ssh -L {port}:127.0.0.1:{port} <user>@<server>\n\nThen open this authorization URL in your browser:\n  {}\n\n",
            session.auth_url
        ),
    );

    if open_browser {
        open_oauth_url_in_browser(&session.auth_url);
    }

    let code = wait_for_loopback_callback(listener, &session.state, OAUTH_FLOW_TIMEOUT).await?;
    Ok((session, code))
}
