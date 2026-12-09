mod common;

use agy_switch_cli::domain::account::{AccountRecord, DisableReasonCode};
use agy_switch_cli::domain::quota::{
    evaluate_quota_observation, ModelQuota, QuotaBucket, QuotaEval, QuotaGroup, QuotaObservation,
    QuotaSourceEnv, DEFAULT_QUOTA_MAX_AGE_SECS,
};
use agy_switch_cli::domain::token::TokenRecord;
use agy_switch_cli::oauth::registry::OAuthClientRegistry;
use agy_switch_cli::quota::official_cli::refresh_active_slot_quota_with_runner;
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend};
use agy_switch_cli::session::payload::serialize_session_payload;
use agy_switch_cli::session::process::ProcessLease;
use agy_switch_cli::store::fs_atomic::ensure_private_dir;
use agy_switch_cli::store::locks::ActiveSlotLock;
use agy_switch_cli::switching::executor::{
    execute_switch, execute_switch_with_slot_lock, preview_switch_dry_run, SwitchOptions,
};
use common::{
    make_synthetic_account, run_isolated_subtest, write_fake_agy_script, IsolatedEnv,
    SlotQuotaRunner,
};
use std::fs;

fn build_quota(
    now: i64,
    _primary_frac: f64,
    weekly_frac: f64,
    short_5h_frac: Option<f64>,
    reset_rfc3339: &str,
) -> QuotaObservation {
    let mut q = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
    q.models.push(ModelQuota {
        name: "gemini-3.8-flash".into(),
        percentage: (weekly_frac * 100.0).round() as i32,
        percentage_known: Some(true),
        quota_bucket_id: Some("gemini-weekly".into()),
        reset_time: reset_rfc3339.into(),
        display_name: Some("Gemini 3.8 Flash".into()),
    });
    let mut buckets = vec![QuotaBucket {
        bucket_id: "gemini-weekly".into(),
        window: "weekly".into(),
        remaining_fraction: weekly_frac,
        remaining_fraction_known: Some(true),
        reset_time: reset_rfc3339.into(),
        display_name: None,
        description: None,
    }];
    if let Some(s5) = short_5h_frac {
        buckets.push(QuotaBucket {
            bucket_id: "gemini-5h".into(),
            window: "5h".into(),
            remaining_fraction: s5,
            remaining_fraction_known: Some(true),
            reset_time: reset_rfc3339.into(),
            display_name: None,
            description: None,
        });
    }
    q.quota_groups = Some(vec![QuotaGroup {
        display_name: "Gemini Models".into(),
        description: Some("Models within this group: Gemini 3.8 Flash, Gemini 4 Hydrogen".into()),
        buckets,
    }]);
    q
}

#[test]
fn quota_eval_enforces_min_window_direct_weekly_only_argon_and_reset_staleness() {
    let now = 1_800_000_000i64;
    let future_reset = "2099-01-01T00:00:00Z";
    let past_reset = "2020-01-01T00:00:00Z";

    // 1. min(weekly=60%, 5h=40%) == 40%
    let q_pair = build_quota(now, 0.90, 0.60, Some(0.40), future_reset);
    assert_eq!(
        evaluate_quota_observation(&q_pair, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Known {
            remaining_percentage: 40.0
        }
    );

    // 2. Weekly-only bucket (no 5h bucket) evaluates directly.
    let q_weekly_only = build_quota(now, 0.90, 0.45, None, future_reset);
    assert_eq!(
        evaluate_quota_observation(&q_weekly_only, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Known {
            remaining_percentage: 45.0
        }
    );

    // 3. `reset_time <= now` evaluates to `Stale`.
    let q_expired_reset = build_quota(now, 0.90, 0.90, Some(0.90), past_reset);
    assert!(matches!(
        evaluate_quota_observation(&q_expired_reset, "all", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Stale { .. }
    ));

    // 4. Independent Argon weekly pool does not bleed into Gemini.
    let mut q_argon = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
    q_argon.quota_groups = Some(vec![QuotaGroup {
        display_name: "Gemini 4 Argon".into(),
        description: None,
        buckets: vec![QuotaBucket {
            bucket_id: "gemini-argon-wtu-weekly".into(),
            window: "weekly".into(),
            remaining_fraction: 0.33,
            remaining_fraction_known: Some(true),
            reset_time: future_reset.into(),
            display_name: None,
            description: None,
        }],
    }]);
    assert_eq!(
        evaluate_quota_observation(&q_argon, "argon", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Known {
            remaining_percentage: 33.0
        }
    );
    assert!(matches!(
        evaluate_quota_observation(&q_argon, "gemini", now, DEFAULT_QUOTA_MAX_AGE_SECS),
        QuotaEval::Unknown { .. }
    ));
}

#[tokio::test]
async fn managed_run_keeps_selected_supports_explicit_account_and_forwards_exit_code() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let bin_dir = env.tmp_path().join("bin");
    let trace_dir = env.tmp_path().join("trace");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&trace_dir).unwrap();

    let fake_agy = write_fake_agy_script(
        &bin_dir,
        "agy",
        &format!(
            "#!/bin/sh\n\
             for _i in 1 2 3 4 5 6 7 8 9 10; do\n\
               if [ -f \"{data}/state/leases/$$.json\" ]; then\n\
                 cp \"{data}/state/leases/$$.json\" \"{trace}/seen_lease.json\"\n\
                 break\n\
               fi\n\
               sleep 0.02\n\
             done\n\
             cp \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token\" \"{trace}/seen_slot.json\"\n\
             exit 42\n",
            data = env.data_dir.display(),
            trace = trace_dir.display()
        ),
    );

    let now = jiff::Timestamp::now().as_second();
    let paths = env.paths();
    let repo = env.repo();

    let mut acc_low = make_synthetic_account(
        "acc-low",
        "low@example.invalid",
        "1//RT_LOW",
        now + 7200,
        now,
    );
    acc_low.quota = Some(build_quota(
        now,
        0.02,
        0.02,
        Some(0.02),
        "2099-01-01T00:00:00Z",
    ));
    let mut acc_high = make_synthetic_account(
        "acc-high",
        "high@example.invalid",
        "1//RT_HIGH",
        now + 7200,
        now,
    );
    acc_high.quota = Some(build_quota(
        now,
        0.85,
        0.85,
        Some(0.85),
        "2099-01-01T00:00:00Z",
    ));

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_low.clone(), true, now)?;
        tx.upsert_account(acc_high.clone(), false, now)?;
        Ok(())
    })
    .unwrap();
    // Seed a legacy v1.2.x policy.json on disk to confirm it is silently ignored
    fs::write(
        env.data_dir.join("policy.json"),
        r#"{"schema_version":1,"enabled":true,"candidate_account_ids":["acc-high"]}"#,
    )
    .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload(&acc_low.token).unwrap())
        .unwrap();

    // 1. Bare `run -- agy`: purely launches with selected `acc-low`, binds two-factor lease, forwards exit 42
    let out_bare = env
        .cli_cmd()
        .env_remove("AGY_SWITCH_CLI_PROC_ROOT")
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .env("AGY_SWITCH_CLI_AGY_BIN", &fake_agy)
        .args(["run", "--", "agy", "-p", "hello"])
        .output()
        .unwrap();
    assert_eq!(
        out_bare.status.code(),
        Some(42),
        "stderr={}",
        String::from_utf8_lossy(&out_bare.stderr)
    );
    let seen_slot_bare = fs::read_to_string(trace_dir.join("seen_slot.json")).unwrap();
    assert!(seen_slot_bare.contains("1//RT_LOW"));
    let lease_bare: ProcessLease =
        serde_json::from_slice(&fs::read(trace_dir.join("seen_lease.json")).unwrap()).unwrap();
    assert!(lease_bare.pid > 0);
    assert!(lease_bare.proc_starttime_ticks > 0);
    assert_eq!(lease_bare.account_id, "acc-low");
    assert_eq!(fs::read_dir(paths.leases_dir()).unwrap().count(), 0);

    // 2. Explicit `run --account acc-high -- agy`: switches slot to `acc-high`, updates switch timestamps, forwards 42
    let _ = fs::remove_file(trace_dir.join("seen_slot.json"));
    let _ = fs::remove_file(trace_dir.join("seen_lease.json"));
    let out = env
        .cli_cmd()
        .env_remove("AGY_SWITCH_CLI_PROC_ROOT")
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .env("AGY_SWITCH_CLI_AGY_BIN", &fake_agy)
        .args(["run", "--account", "acc-high", "--", "agy", "-p", "hello"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(42),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seen_slot = fs::read_to_string(trace_dir.join("seen_slot.json")).unwrap();
    assert!(seen_slot.contains("1//RT_HIGH"));
    let lease: ProcessLease =
        serde_json::from_slice(&fs::read(trace_dir.join("seen_lease.json")).unwrap()).unwrap();
    assert!(lease.pid > 0);
    assert!(lease.proc_starttime_ticks > 0);
    assert_eq!(lease.account_id, "acc-high");
    assert_eq!(fs::read_dir(paths.leases_dir()).unwrap().count(), 0);

    // Verify atomic switch timestamp updates (`last_switched_out_at` on acc-low, `last_switched_in_at` on acc-high)
    let low_after = repo.read_account_unchecked("acc-low").unwrap();
    let high_after = repo.read_account_unchecked("acc-high").unwrap();
    assert!(low_after.last_switched_out_at.is_some());
    assert!(high_after.last_switched_in_at.is_some());
}

#[tokio::test]
async fn managed_run_keeps_expired_slot_offline_and_isolates_dbus_on_explicit_file() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let bin_dir = env.tmp_path().join("bin");
    let trace_dir = env.tmp_path().join("trace");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&trace_dir).unwrap();

    let fake_agy = write_fake_agy_script(
        &bin_dir,
        "agy",
        &format!(
            "#!/bin/sh\n\
             printf '%s' \"$DBUS_SESSION_BUS_ADDRESS\" > \"{trace}/dbus_env.txt\"\n\
             cp \"{slot}\" \"{trace}/slot_seen.json\"\n\
             exit 0\n",
            trace = trace_dir.display(),
            slot = env.paths().active_slot_file.display(),
        ),
    );

    let now = 1_800_000_000i64;
    let paths = env.paths();
    let repo = env.repo();

    let acc = AccountRecord::new(
        "acc-same-rt".into(),
        "same@example.invalid".into(),
        TokenRecord {
            access_token: "ya29.EXPIRED_SLOT_TOKEN".into(),
            refresh_token: "1//UNCHANGED_REFRESH_TOKEN".into(),
            expires_in: 3600,
            expiry_timestamp: now - 100,
            token_type: "Bearer".into(),
            id_token: None,
            oauth_client_key: Some("antigravity_enterprise".into()),
            granted_scopes: None,
            project_id: None,
            is_gcp_tos: true,
        },
        now,
    );
    repo.with_write_lock(|tx| tx.upsert_account(acc.clone(), true, now))
        .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload(&acc.token).unwrap())
        .unwrap();

    let out = env
        .cli_cmd()
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}/mock-bus", env.tmp_path().display()),
        )
        .args(["--backend", "file", "run", "--", fake_agy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let slot_seen = fs::read_to_string(trace_dir.join("slot_seen.json")).unwrap();
    assert!(slot_seen.contains("1//UNCHANGED_REFRESH_TOKEN"));
    let dbus_seen = fs::read_to_string(trace_dir.join("dbus_env.txt")).unwrap();
    assert_eq!(dbus_seen, "unix:path=/dev/null");
}

#[tokio::test]
async fn quota_and_quota_all_evaluate_all_pools_without_policy_and_render_four_state_eval() {
    let env = IsolatedEnv::new();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();

    let mut acc_gem = make_synthetic_account(
        "acc-gem",
        "gem@example.invalid",
        "1//RT_GEM",
        now + 7200,
        now,
    );
    acc_gem.quota = Some(build_quota(
        now,
        0.80,
        0.80,
        Some(0.80),
        "2099-01-01T00:00:00Z",
    ));

    let mut acc_stale = make_synthetic_account(
        "acc-stale",
        "stale@example.invalid",
        "1//RT_STALE",
        now + 7200,
        now,
    );
    acc_stale.quota = Some(build_quota(
        now - DEFAULT_QUOTA_MAX_AGE_SECS - 120,
        0.50,
        0.50,
        Some(0.50),
        "2099-01-01T00:00:00Z",
    ));

    let acc_unfetched = make_synthetic_account(
        "acc-none",
        "none@example.invalid",
        "1//RT_NONE",
        now + 7200,
        now,
    );

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_gem, true, now)?;
        tx.upsert_account(acc_stale, false, now)?;
        tx.upsert_account(acc_unfetched, false, now)?;
        Ok(())
    })
    .unwrap();

    // Seed legacy `policy.json` mentioning `"argon"` — v1.3.0 MUST ignore it and evaluate `"all"` directly!
    fs::write(
        env.data_dir.join("policy.json"),
        r#"{"schema_version":1,"monitored_model":"argon","enabled":true}"#,
    )
    .unwrap();

    // 1. `quota` evaluates `"all"` directly -> Known (80.0% effective on all), no Plan line, no per-model dump
    let out_gem = env.cli_cmd().arg("quota").output().unwrap();
    assert_eq!(out_gem.status.code(), Some(0));
    let txt_gem = String::from_utf8_lossy(&out_gem.stdout);
    assert!(
        txt_gem.contains("Status  : known (80.0% effective on all)"),
        "Unexpected quota output: {txt_gem}"
    );
    assert!(!txt_gem.contains("Plan"));
    assert!(!txt_gem.contains("gemini-3.8-flash"));

    // 2. `quota --all` renders known + stale + unknown without Plan
    let out_all = env.cli_cmd().args(["quota", "--all"]).output().unwrap();
    assert_eq!(out_all.status.code(), Some(0));
    let txt_all = String::from_utf8_lossy(&out_all.stdout);
    assert!(txt_all.contains("Status  : known (80.0% effective on all)"));
    assert!(txt_all.contains("Status  : stale (stale_quota, model=all)"));
    assert!(txt_all.contains("Status: unknown (no_quota, model=all) — no cached quota."));
    assert!(!txt_all.contains("Plan"));

    // 3. Stale cached quota in human mode displays cached table (exit 0 + --refresh hint),
    //    while `--json` preserves strict exit code 4 and omits `subscription_tier`!
    let out_stale_human = env
        .cli_cmd()
        .args(["quota", "stale@example.invalid"])
        .output()
        .unwrap();
    assert_eq!(out_stale_human.status.code(), Some(0));
    let txt_stale_human = String::from_utf8_lossy(&out_stale_human.stdout);
    assert!(txt_stale_human.contains("Account : stale@example.invalid"));
    assert!(txt_stale_human.contains("add --refresh to refresh"));

    let out_stale_json = env
        .cli_cmd()
        .args(["--json", "quota", "stale@example.invalid"])
        .output()
        .unwrap();
    assert_eq!(out_stale_json.status.code(), Some(4));

    let out_gem_json = env.cli_cmd().args(["--json", "quota"]).output().unwrap();
    assert_eq!(out_gem_json.status.code(), Some(0));
    let qj: serde_json::Value = serde_json::from_slice(&out_gem_json.stdout).unwrap();
    assert!(qj["quota"].get("subscription_tier").is_none());

    // 4. `current` displays supported models (no Plan), `accounts list --move` reorders cleanly,
    //    and official `/usage` `quota_groups` strips `"Models within this group:"` prefix with aligned colons!
    let out_current = env.cli_cmd().arg("current").output().unwrap();
    assert_eq!(out_current.status.code(), Some(0));
    let txt_current = String::from_utf8_lossy(&out_current.stdout);
    assert!(!txt_current.contains("Plan"));
    assert!(txt_current.contains("Supported models : 1 available (cached)"));
    assert!(txt_current.contains("gemini-3.8-flash"));

    // Seed official `/usage` quota_groups (empty `models`, 2 groups with redundant prefix) on `acc-gem`
    repo.with_write_lock(|tx| {
        let mut a = tx.load_account_opt("acc-gem")?.unwrap();
        let mut oq = QuotaObservation::new(now, QuotaSourceEnv::OfficialCli);
        oq.quota_groups = Some(vec![
            QuotaGroup {
                display_name: "Gemini Models".into(),
                description: Some(
                    "Models within this group: Gemini 4 Hydrogen, Gemini 3.8 Flash".into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.80,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-01T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.85,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-07T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
            QuotaGroup {
                display_name: "Claude and GPT models".into(),
                description: Some(
                    "MODELS WITHIN THIS GROUP: Claude Sonnet 4.6, GPT-OSS 120B".into(),
                ),
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "claude-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.70,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-01T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "claude-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.75,
                        remaining_fraction_known: Some(true),
                        reset_time: "2099-01-07T00:00:00Z".into(),
                        display_name: None,
                        description: None,
                    },
                ],
            },
        ]);
        a.quota = Some(oq);
        tx.save_account(&a)?;
        Ok(())
    })
    .unwrap();
    let out_current_groups = env.cli_cmd().arg("current").output().unwrap();
    assert_eq!(out_current_groups.status.code(), Some(0));
    let txt_groups = String::from_utf8_lossy(&out_current_groups.stdout);
    assert!(
        txt_groups.contains("Model groups     : 2 group(s) (from official agy /usage)"),
        "Expected Model groups header: {txt_groups}"
    );
    assert!(
        txt_groups.contains("  Gemini         : · Gemini 4 Hydrogen  · Gemini 3.8 Flash"),
        "Expected aligned Gemini 6B line: {txt_groups}"
    );
    assert!(
        txt_groups.contains("  Claude/GPT     : · Claude Sonnet 4.6  · GPT-OSS 120B"),
        "Expected aligned Claude/GPT 6B line: {txt_groups}"
    );
    assert!(!txt_groups.contains("Models within this group:"));
    assert!(!txt_groups.contains("MODELS WITHIN THIS GROUP:"));

    let out_move = env
        .cli_cmd()
        .args([
            "accounts",
            "list",
            "--move",
            "stale@example.invalid",
            "--to",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_move.status.code(), Some(0));
    let out_list = env.cli_cmd().args(["accounts", "list"]).output().unwrap();
    let txt_list = String::from_utf8_lossy(&out_list.stdout);
    assert!(txt_list
        .lines()
        .next()
        .unwrap()
        .contains("stale@example.invalid"));
    assert!(!txt_list.contains("Plan"));

    // 5. CLI account selectors strictly require `<ID|EMAIL>` (rejecting positional indices with exit 3)
    assert_eq!(
        env.cli_cmd()
            .args(["quota", "gem@example.invalid"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        env.cli_cmd()
            .args(["quota", "2"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );
    env.init_agy_slot_dir();
    assert_eq!(
        env.cli_cmd()
            .args(["switch", "1", "--dry-run"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );
    let out_sw_live = env
        .cli_cmd()
        .args(["switch", "stale@example.invalid"])
        .output()
        .unwrap();
    assert_eq!(out_sw_live.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_sw_live.stdout).contains("stale@example.invalid"));
    let out_sw_dry = env
        .cli_cmd()
        .args(["switch", "acc-gem", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(out_sw_dry.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_sw_dry.stdout).contains("gem@example.invalid"));
}

#[tokio::test]
async fn managed_run_rejects_disabled_or_unscoped_synced_slot() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let bin_dir = env.tmp_path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let spawned_marker = env.tmp_path().join("should_never_exist");
    let fake_agy = write_fake_agy_script(
        &bin_dir,
        "agy",
        &format!(
            "#!/bin/sh\ntouch \"{}\"\nexit 0\n",
            spawned_marker.display()
        ),
    );

    let now = jiff::Timestamp::now().as_second();
    let paths = env.paths();
    let repo = env.repo();

    let acc_slot = make_synthetic_account(
        "acc-slot",
        "slot@example.invalid",
        "1//RT_SLOT_OK",
        now + 7200,
        now,
    );
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_slot.clone(), true, now)?;
        tx.mark_account_disabled("acc-slot", DisableReasonCode::Manual, None, now)?;
        Ok(())
    })
    .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload(&acc_slot.token).unwrap())
        .unwrap();

    for run_args in [
        vec!["run", "--account", "acc-slot", "--", "agy"],
        vec!["run", "--", "agy"],
    ] {
        let out = env
            .cli_cmd()
            .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
            .env("AGY_SWITCH_CLI_AGY_BIN", &fake_agy)
            .args(&run_args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(!spawned_marker.exists());
    }

    // Re-enable, strip `cloud-platform` scope while slot stays synced -> exit 6 + marks ScopeReauthRequired
    repo.with_write_lock(|tx| {
        let mut enabled = tx.mark_account_enabled("acc-slot")?;
        enabled.token.granted_scopes = Some(vec!["openid".into()]);
        tx.save_account(&enabled)
    })
    .unwrap();
    let out_scope = env
        .cli_cmd()
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .env("AGY_SWITCH_CLI_AGY_BIN", &fake_agy)
        .args(["run", "--", "agy"])
        .output()
        .unwrap();
    assert_eq!(out_scope.status.code(), Some(6));
    assert!(!spawned_marker.exists());
    assert_eq!(
        repo.read_account_unchecked("acc-slot")
            .unwrap()
            .disabled_code,
        Some(DisableReasonCode::ScopeReauthRequired)
    );
}

#[tokio::test]
async fn validation_blocked_manual_switch_run_dry_run_and_refresh_unlock() {
    if std::env::var_os("AGY_SUBTEST_V122_PROC").is_none() {
        let tmp_proc = tempfile::tempdir().unwrap();
        run_isolated_subtest(
            "validation_blocked_manual_switch_run_dry_run_and_refresh_unlock",
            "AGY_SUBTEST_V122_PROC",
            &[("AGY_SWITCH_CLI_PROC_ROOT", tmp_proc.path().as_os_str())],
        );
        return;
    }
    let env = IsolatedEnv::new();
    let paths = env.paths();
    ensure_private_dir(&paths.active_slot_dir).unwrap();
    let repo = env.repo();
    let now = jiff::Timestamp::now().as_second();

    let mut acc_a = make_synthetic_account(
        "acc-v122-a",
        "alice@example.com",
        "1//RT_acc-v122-a",
        now + 7200,
        now,
    );
    acc_a.quota = Some(build_quota(
        now,
        0.02,
        0.02,
        Some(0.02),
        "2099-01-01T00:00:00Z",
    ));
    let mut acc_b = make_synthetic_account(
        "acc-v122-b",
        "bob@example.com",
        "1//RT_acc-v122-b",
        now + 7200,
        now,
    );
    acc_b.quota = Some(build_quota(
        now,
        0.90,
        0.90,
        Some(0.90),
        "2099-01-01T00:00:00Z",
    ));
    acc_b.validation_blocked = true;
    acc_b.validation_blocked_reason =
        Some("Google CloudCode returned HTTP 403 VALIDATION_REQUIRED.".into());
    let mut acc_c = make_synthetic_account(
        "acc-v122-c",
        "charlie@example.com",
        "1//RT_acc-v122-c",
        now + 7200,
        now,
    );
    acc_c.disabled = true;

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_a.clone(), true, now)?;
        tx.upsert_account(acc_b.clone(), false, now)?;
        tx.upsert_account(acc_c.clone(), false, now)?;
        Ok(())
    })
    .unwrap();
    FileSessionBackend
        .write_slot(&paths, &serialize_session_payload(&acc_a.token).unwrap())
        .unwrap();

    let reg = OAuthClientRegistry::load(&paths).unwrap();

    // 1. Low-level L1 `execute_switch_with_slot_lock` strictly rejects `validation_blocked`
    {
        let slot_lock = ActiveSlotLock::try_acquire(&paths, false).unwrap();
        let locked_err = execute_switch_with_slot_lock(
            &slot_lock,
            &repo,
            &FileSessionBackend,
            &reg,
            "acc-v122-b",
            true,
            now,
        )
        .unwrap_err();
        assert_eq!(locked_err.error_code, "account_validation_blocked");
    }

    // 2. `preview_switch_dry_run` allows `validation_blocked` with warning, rejects `disabled`
    let dry_blocked = preview_switch_dry_run(
        &repo,
        &FileSessionBackend,
        &reg,
        "acc-v122-b",
        true,
        false,
        now,
    )
    .unwrap();
    assert!(dry_blocked.dry_run);
    assert!(dry_blocked.validation_blocked);
    assert!(dry_blocked
        .validation_warning
        .as_deref()
        .is_some_and(|w| w.contains("verify-blocked") && w.contains("agy-switch-cli refresh")));

    let dry_disabled_err = preview_switch_dry_run(
        &repo,
        &FileSessionBackend,
        &reg,
        "acc-v122-c",
        true,
        false,
        now,
    )
    .unwrap_err();
    assert_eq!(
        dry_disabled_err.exit_code,
        agy_switch_cli::error::ExitCode::InvalidUsageOrAmbiguous
    );

    // 3. Manual `execute_switch` switches into `acc-v122-b` while PRESERVING `validation_blocked = true`
    let manual_out = execute_switch(
        &repo,
        &FileSessionBackend,
        &reg,
        "acc-v122-b",
        &SwitchOptions {
            dry_run: false,
            allow_running: true,
        },
        now,
    )
    .unwrap();
    assert!(manual_out.validation_blocked);
    assert!(manual_out.validation_warning.is_some());
    assert!(
        repo.read_account_unchecked("acc-v122-b")
            .unwrap()
            .validation_blocked
    );
    assert!(fs::read_to_string(&paths.active_slot_file)
        .unwrap()
        .contains("1//RT_acc-v122-b"));

    // 4. CLI `switch --dry-run --json` and `run` emit stderr notice & keep `validation_blocked = true`
    let bin_dir = env.tmp_path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_agy =
        write_fake_agy_script(&bin_dir, "agy", "#!/bin/sh\necho FAKE_AGY_STDOUT\nexit 0\n");

    let dry_cli = env
        .cli_cmd()
        .args([
            "--backend",
            "file",
            "--json",
            "switch",
            "acc-v122-b",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dry_cli.status.code(), Some(0));
    let dry_j: serde_json::Value = serde_json::from_slice(&dry_cli.stdout).unwrap();
    assert_eq!(dry_j["switch"]["validation_blocked"], true);
    assert!(dry_j["switch"]["validation_warning"]
        .as_str()
        .unwrap()
        .contains("verify-blocked"));

    let run_selected = env
        .cli_cmd()
        .args(["--backend", "file", "run", "--", fake_agy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(run_selected.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&run_selected.stdout).trim(),
        "FAKE_AGY_STDOUT"
    );
    assert!(String::from_utf8_lossy(&run_selected.stderr).contains("verify-blocked"));

    let sw_back = env
        .cli_cmd()
        .args(["--backend", "file", "switch", "acc-v122-a"])
        .output()
        .unwrap();
    assert_eq!(sw_back.status.code(), Some(0));
    assert!(sw_back.stderr.is_empty());

    let run_explicit = env
        .cli_cmd()
        .args([
            "--backend",
            "file",
            "run",
            "--account",
            "acc-v122-b",
            "--",
            fake_agy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(run_explicit.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&run_explicit.stdout).trim(),
        "FAKE_AGY_STDOUT"
    );
    assert!(String::from_utf8_lossy(&run_explicit.stderr).contains("agy-switch-cli refresh"));
    assert!(
        repo.read_account_unchecked("acc-v122-b")
            .unwrap()
            .validation_blocked
    );

    // 5. Clean official CLI `/usage` refresh auto-clears `validation_blocked`
    let ok_runner = SlotQuotaRunner::constant_pct(0.90);
    let unlocked = refresh_active_slot_quota_with_runner(
        &repo,
        &FileSessionBackend,
        &ok_runner,
        true,
        Some("acc-v122-b"),
        now + 5,
    )
    .await
    .unwrap()
    .account;
    assert!(!unlocked.validation_blocked);
}
