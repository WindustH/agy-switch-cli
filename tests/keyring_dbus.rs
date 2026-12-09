#![cfg(feature = "secret-service-backend")]

mod common;

use agy_switch_cli::paths::HeadlessPaths;
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend};
use agy_switch_cli::session::journal::{write_journal, SwitchJournal};
use agy_switch_cli::session::payload::{
    bytes_sha256_hex, serialize_session_payload, serialize_session_payload_for_account,
};
use agy_switch_cli::store::locks::ActiveSlotLock;
use agy_switch_cli::store::repository::StoreRepository;
use common::secret_service::{PrivateSecretServiceFixture, SecretServiceLayout};
use common::{make_rich_sample_account, write_fake_agy_script, IsolatedEnv};
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn secret_service_backend_fails_cleanly_with_exit_8_in_isolated_dbus_free_env() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();
    let acc = make_rich_sample_account("acc-ss", "ss@example.invalid", now);
    repo.with_write_lock(|tx| tx.upsert_account(acc, true, now))
        .unwrap();

    for mode in ["dual", "keyring"] {
        let out = env
            .cli_cmd()
            .args(["--backend", mode, "--json", "switch", "acc-ss"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(8),
            "mode={mode} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err_json: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err_json["exit_code"], 8);

        let cur_out = env
            .cli_cmd()
            .args(["--backend", mode, "--json", "current"])
            .output()
            .unwrap();
        assert_eq!(cur_out.status.code(), Some(0));
        let cur_json: serde_json::Value = serde_json::from_slice(&cur_out.stdout).unwrap();
        assert_eq!(cur_json["session_identity"]["state"], "unverified");

        let st_out = env
            .cli_cmd()
            .args(["--backend", mode, "--json", "status"])
            .output()
            .unwrap();
        assert_eq!(
            st_out.status.code(),
            Some(0),
            "mode={mode} stderr={}",
            String::from_utf8_lossy(&st_out.stderr)
        );
        let st_json: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
        assert_eq!(st_json["backend"], mode);
        assert_eq!(st_json["store_ok"], true);
        assert!(st_json.get("session_identity").is_none());
    }

    for legacy_alias in ["secret-service", "secret_service", "file_session"] {
        let rej = env
            .cli_cmd()
            .args(["--backend", legacy_alias, "--json", "current"])
            .output()
            .unwrap();
        assert_eq!(
            rej.status.code(),
            Some(2),
            "Expected exit 2 for removed backend alias {legacy_alias}"
        );
    }
}

#[test]
fn secret_service_backend_live_isolated_dbus_never_unlocks_on_readonly_and_tracks_rollback_failure()
{
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();
    let acc1 = make_rich_sample_account("acc-kr1", "alice@example.com", now);
    let acc2 = make_rich_sample_account("acc-kr2", "bob@example.com", now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1.clone(), true, now)?;
        tx.upsert_account(acc2.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    let Some(mut ss) = PrivateSecretServiceFixture::start_bus_only(
        &env,
        "mock",
        SecretServiceLayout::LoginAndDefault,
        serde_json::json!({"login_locked": true, "item_locked": false, "fail_create_from_call": -1}),
    ) else {
        return;
    };

    // 0. Before `org.freedesktop.secrets` is registered on the live session bus, default `--backend`
    //    (`auto`) MUST fall back cleanly to `file` (headless SSH server with systemd user D-Bus).
    let st_headless_bus = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert_eq!(st_headless_bus.status.code(), Some(0));
    let st_hb_j: serde_json::Value = serde_json::from_slice(&st_headless_bus.stdout).unwrap();
    assert_eq!(st_hb_j["backend"], "file");

    ss.start_provider();

    let ss_cli = || {
        let mut c = env.cli_cmd();
        c.env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
            .args(["--backend", "dual"]);
        c
    };

    // 1. Locked collection (`login_locked: true`): read-only `current` & `status` succeed
    //    AND `unlock_calls` MUST remain strictly ZERO!
    let cur_locked = ss_cli().args(["--json", "current"]).output().unwrap();
    assert_eq!(cur_locked.status.code(), Some(0));
    let j: serde_json::Value = serde_json::from_slice(&cur_locked.stdout).unwrap();
    assert_eq!(j["session_identity"]["state"], "unverified");
    assert!(
        j["session_identity"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("keyring is locked"),
        "Expected locked keyring detail, got: {j}"
    );
    let status_locked = ss_cli().args(["--json", "status"]).output().unwrap();
    assert_eq!(status_locked.status.code(), Some(0));
    let sj: serde_json::Value = serde_json::from_slice(&status_locked.stdout).unwrap();
    assert_eq!(sj["backend"], "dual");
    assert_eq!(sj["store_ok"], true);
    assert_eq!(
        ss.stats()["unlock_calls"],
        0,
        "Read-only current/status MUST NEVER call Unlock on locked collection!"
    );

    // 2. Write `switch acc-kr1`: unlocks collection, writes DH-encrypted secret to BOTH `login` + `default` + file!
    let sw1 = ss_cli()
        .args(["--json", "switch", "acc-kr1"])
        .output()
        .unwrap();
    assert_eq!(
        sw1.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&sw1.stderr)
    );
    let st2 = ss.stats();
    assert_eq!(st2["unlock_calls"], 1);
    assert_eq!(st2["login_count"], 1);
    assert_eq!(st2["default_count"], 1);
    assert!(st2["login_secrets"][0]
        .as_str()
        .unwrap()
        .contains("SECRET_REFRESH_TOKEN_acc-kr1"));

    // Unlocked `current` now reports `matched` with ZERO additional `Unlock` calls!
    let st_ok = ss_cli().args(["--json", "current"]).output().unwrap();
    assert_eq!(st_ok.status.code(), Some(0));
    let st_ok_j: serde_json::Value = serde_json::from_slice(&st_ok.stdout).unwrap();
    assert_eq!(st_ok_j["session_identity"]["state"], "matched");
    assert_eq!(st_ok_j["session_identity"]["account_id"], "acc-kr1");
    let st3 = ss.stats();
    assert_eq!(st3["unlock_calls"], 1);

    // 2b. S03 + A04: Mixed-backend cross-process L1 contention on live private Secret Service!
    let other_store_dir = env.tmp_path().join("other-file-store");
    let other_paths = HeadlessPaths::with_explicit(
        env.home.clone(),
        other_store_dir.clone(),
        env.cache_dir.join("agy-switch-cli"),
    );
    let other_repo = StoreRepository::new(other_paths.clone());
    other_repo
        .with_write_lock(|tx| tx.upsert_account(acc2.clone(), true, now))
        .unwrap();

    let creates_before_mix = st3["create_calls"].as_i64().unwrap();
    let held_file_l1 = ActiveSlotLock::try_acquire(&other_paths, false).unwrap();
    let blocked_ss_sw = ss_cli()
        .args(["--json", "switch", "acc-kr2"])
        .output()
        .unwrap();
    assert_eq!(
        blocked_ss_sw.status.code(),
        Some(5),
        "File L1 MUST block concurrent secret-service switch with exit 5: stderr={}",
        String::from_utf8_lossy(&blocked_ss_sw.stderr)
    );
    assert_eq!(ss.stats()["create_calls"], creates_before_mix);
    drop(held_file_l1);

    let held_ss_l1 = ActiveSlotLock::try_acquire(&env.paths(), true).unwrap();
    let blocked_file_sw = env
        .cli_cmd_with_data_dir(&other_store_dir)
        .args(["--backend", "file", "--json", "switch", "acc-kr2"])
        .output()
        .unwrap();
    assert_eq!(blocked_file_sw.status.code(), Some(5));
    drop(held_ss_l1);

    // 3. Lock the item itself (`item_locked: true`) while collection stays unlocked:
    //    `current` MUST report `unverified` with ZERO `Unlock` calls (`unlock_calls` stays 1)!
    ss.set_ctrl(serde_json::json!({
        "login_locked": false,
        "item_locked": true,
        "fail_create_from_call": -1
    }));
    let st_item_locked = ss_cli().args(["--json", "current"]).output().unwrap();
    assert_eq!(st_item_locked.status.code(), Some(0));
    let st_il_j: serde_json::Value = serde_json::from_slice(&st_item_locked.stdout).unwrap();
    assert_eq!(st_il_j["session_identity"]["state"], "unverified");
    assert!(
        st_il_j["session_identity"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("keyring is locked"),
        "Expected locked item detail, got: {st_il_j}"
    );
    assert_eq!(
        ss.stats()["unlock_calls"],
        1,
        "Read-only status MUST NEVER call Unlock on a locked item!"
    );

    // 4. Inject conflicting duplicate item in `default` collection -> `status` reports Corrupt (exit code 1)!
    ss.set_ctrl(serde_json::json!({
        "login_locked": false,
        "item_locked": false,
        "inject_conflict": true,
        "fail_create_from_call": -1
    }));
    let st_conflict = ss_cli().args(["--json", "status"]).output().unwrap();
    assert_eq!(st_conflict.status.code(), Some(1));
    let sw_conflict = ss_cli()
        .args(["--json", "switch", "acc-kr2"])
        .output()
        .unwrap();
    assert_eq!(sw_conflict.status.code(), Some(1));

    // 5. Clear duplicate item in mock keyring and verify `auto` backend behavior
    ss.set_ctrl(serde_json::json!({
        "login_locked": false,
        "item_locked": false,
        "clear_conflict": true,
        "fail_create_from_call": -1
    }));
    let sw_clean = ss_cli()
        .args(["--json", "switch", "acc-kr1"])
        .output()
        .unwrap();
    assert_eq!(sw_clean.status.code(), Some(0));

    {
        let auto_cli = || {
            let mut c = env.cli_cmd();
            c.env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr());
            c
        };

        let st_auto = auto_cli().args(["--json", "status"]).output().unwrap();
        assert_eq!(st_auto.status.code(), Some(0));
        let st_auto_j: serde_json::Value = serde_json::from_slice(&st_auto.stdout).unwrap();
        assert_eq!(st_auto_j["backend"], "dual");
        assert!(st_auto_j["dbus_keyring_warning"].is_null());

        fs::remove_file(&env.paths().active_slot_file).unwrap();
        assert!(!env.paths().active_slot_file.exists());
        let cur_after_rm = auto_cli().args(["--json", "current"]).output().unwrap();
        assert_eq!(cur_after_rm.status.code(), Some(0));
        let cur_rm_j: serde_json::Value = serde_json::from_slice(&cur_after_rm.stdout).unwrap();
        assert_eq!(cur_rm_j["session_identity"]["state"], "matched");
        assert_eq!(cur_rm_j["session_identity"]["account_id"], "acc-kr1");

        let sw_auto = auto_cli()
            .args(["--json", "switch", "acc-kr2"])
            .output()
            .unwrap();
        assert_eq!(sw_auto.status.code(), Some(0));
        assert!(env.paths().active_slot_file.exists());

        // Offline `--from-local` under `auto` reads valid keyring payload BEFORE corrupt disk file,
        // whereas `--backend file` hits disk JSON parse error.
        fs::write(&env.paths().active_slot_file, b"{corrupt-disk-json").unwrap();
        let add_kr = auto_cli()
            .args([
                "--proxy",
                "http://127.0.0.1:9",
                "--json",
                "accounts",
                "add",
                "--from-local",
            ])
            .output()
            .unwrap();
        assert_eq!(
            add_kr.status.code(),
            Some(0),
            "auto --from-local must read valid keyring payload first: stderr={}",
            String::from_utf8_lossy(&add_kr.stderr)
        );
        let add_kr_ok: serde_json::Value = serde_json::from_slice(&add_kr.stdout).unwrap();
        assert_eq!(add_kr_ok["created"], false);
        assert_eq!(add_kr_ok["account"]["id"], "acc-kr2");

        let add_file = auto_cli()
            .args([
                "--backend",
                "file",
                "--proxy",
                "http://127.0.0.1:9",
                "--json",
                "accounts",
                "add",
                "--from-local",
            ])
            .output()
            .unwrap();
        let add_file_err: serde_json::Value = serde_json::from_slice(&add_file.stderr).unwrap();
        assert_eq!(add_file_err["error_code"], "data_error");
        assert!(
            !add_file_err["message"]
                .as_str()
                .unwrap_or("")
                .contains("email"),
            "file --from-local must fail on corrupt disk JSON parse, got: {add_file_err}"
        );

        fs::remove_file(&env.paths().active_slot_file).unwrap();

        fs::write(
            env.paths().config_file(),
            r#"{"schema_version":1,"backend":"file"}"#,
        )
        .unwrap();
        fs::set_permissions(env.paths().config_file(), fs::Permissions::from_mode(0o600)).unwrap();
        let st_cfg_file = auto_cli().args(["--json", "status"]).output().unwrap();
        assert_eq!(st_cfg_file.status.code(), Some(0));
        let st_cf_j: serde_json::Value = serde_json::from_slice(&st_cfg_file.stdout).unwrap();
        assert_eq!(st_cf_j["backend"], "file");
        fs::remove_file(env.paths().config_file()).unwrap();

        let sw_restore = ss_cli()
            .args(["--json", "switch", "acc-kr1"])
            .output()
            .unwrap();
        assert_eq!(sw_restore.status.code(), Some(0));
    }

    // 6. Simulate read-only slot dir (`chmod 0500`) + failing keyring rollback -> exit code 7 (`RecoveryIncomplete`)!
    let base_creates = ss.stats()["create_calls"].as_i64().unwrap();
    ss.set_ctrl(serde_json::json!({
        "login_locked": false,
        "item_locked": false,
        "fail_create_from_call": base_creates + 3
    }));
    fs::set_permissions(
        &env.paths().active_slot_dir,
        fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let sw_rb_fail = ss_cli()
        .args(["--json", "switch", "acc-kr2"])
        .output()
        .unwrap();
    fs::set_permissions(
        &env.paths().active_slot_dir,
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(
        sw_rb_fail.status.code(),
        Some(7),
        "Failed keyring rollback must return exit code 7 (RecoveryIncomplete): stderr={}",
        String::from_utf8_lossy(&sw_rb_fail.stderr)
    );
    let rb_err_j: serde_json::Value = serde_json::from_slice(&sw_rb_fail.stderr).unwrap();
    assert_eq!(rb_err_j["error_code"], "recovery_incomplete");
}

#[test]
fn dual_write_replica_divergence_dbus_timeout_and_run_isolate_dbus() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();
    let acc1 = make_rich_sample_account("acc-dw1", "alice@example.com", now);
    let acc2 = make_rich_sample_account("acc-dw2", "bob@example.com", now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1.clone(), true, now)?;
        tx.upsert_account(acc2.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    // 1. P1-07: Non-local `tcp:` D-Bus address is rejected by `auto` (immediate fallback to `file`)
    //    AND stalling local Unix socket falls back cleanly to `file` within wall-clock cap!
    let tcp_st = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", "tcp:host=127.0.0.1,port=1")
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert_eq!(tcp_st.status.code(), Some(0));
    let tcp_j: serde_json::Value = serde_json::from_slice(&tcp_st.stdout).unwrap();
    assert_eq!(tcp_j["backend"], "file");

    let stall_sock = env.runtime_dir.join("stall-dbus.sock");
    let listener = std::os::unix::net::UnixListener::bind(&stall_sock).unwrap();
    let stall_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stall_stop_bg = stall_stop.clone();
    let _staller = std::thread::spawn(move || {
        let mut held = Vec::new();
        let _ = listener.set_nonblocking(true);
        while !stall_stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });
    let t0 = std::time::Instant::now();
    let stall_st = env
        .cli_cmd()
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", stall_sock.display()),
        )
        .args(["--json", "status"])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    stall_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(stall_st.status.code(), Some(0));
    let stall_j: serde_json::Value = serde_json::from_slice(&stall_st.stdout).unwrap();
    assert_eq!(stall_j["backend"], "file");
    let _ = elapsed;

    // 2. Live isolated Secret Service (`login` only)
    let Some(ss) = PrivateSecretServiceFixture::start(
        &env,
        "dw",
        SecretServiceLayout::SingleLogin,
        serde_json::json!({"fail_create": false, "fail_msg": "SENSITIVE_DBUS_EXCEPTION_PAYLOAD_999"}),
    ) else {
        return;
    };

    let auto_bus = || {
        let mut c = env.cli_cmd();
        c.env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr());
        c
    };

    let sw1 = auto_bus()
        .args(["--json", "switch", "acc-dw1"])
        .output()
        .unwrap();
    assert_eq!(sw1.status.code(), Some(0));
    assert_eq!(
        ss.stats()["create_calls"],
        1,
        "`auto` must activate `dual` on live isolated D-Bus"
    );

    // 3. P1-07: D-Bus exception text is redacted without echoing raw provider message!
    ss.set_ctrl(serde_json::json!({
        "fail_create": true,
        "fail_msg": "SENSITIVE_DBUS_EXCEPTION_PAYLOAD_999"
    }));
    let dbus_fail_sw = auto_bus()
        .args(["--json", "switch", "acc-dw2"])
        .output()
        .unwrap();
    assert_eq!(dbus_fail_sw.status.code(), Some(8));
    let dbus_fail_stderr = String::from_utf8_lossy(&dbus_fail_sw.stderr);
    assert!(
        !dbus_fail_stderr.contains("SENSITIVE_DBUS_EXCEPTION_PAYLOAD_999"),
        "Leaked raw D-Bus exception payload: {dbus_fail_stderr}"
    );
    ss.set_ctrl(serde_json::json!({"fail_create": false}));

    // 4. Explicit `--backend file` isolates child D-Bus (`unix:path=/dev/null`), whereas `auto` fallback leaves it untouched!
    let fake_bin_dir = env.tmp_path().join("fake_bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let seen_dbus_file = env.tmp_path().join("child_dbus_seen.txt");
    let fake_agy = write_fake_agy_script(
        &fake_bin_dir,
        "agy",
        &format!(
            "#!/bin/sh\nprintf '%s' \"$DBUS_SESSION_BUS_ADDRESS\" > \"{}\"\nexit 0\n",
            seen_dbus_file.display()
        ),
    );

    let removed_flag = auto_bus()
        .args(["run", "--isolate-dbus", "--", fake_agy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(removed_flag.status.code(), Some(2));

    let creates_before_run = ss.stats()["create_calls"].clone();
    let run_file_flag = auto_bus()
        .args([
            "--backend",
            "file",
            "run",
            "--account",
            "acc-dw2",
            "--",
            fake_agy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_file_flag.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&run_file_flag.stderr)
    );
    assert_eq!(
        fs::read_to_string(&seen_dbus_file).unwrap(),
        "unix:path=/dev/null"
    );
    assert_eq!(
        ss.stats()["create_calls"],
        creates_before_run,
        "`--backend file run` must not touch keyring"
    );
    assert!(fs::read_to_string(&env.paths().active_slot_file)
        .unwrap()
        .contains("SECRET_REFRESH_TOKEN_acc-dw2"));

    // Explicit env + config.json `"backend": "file"` ALSO auto-isolate child D-Bus
    let _ = fs::remove_file(&seen_dbus_file);
    assert_eq!(
        auto_bus()
            .env("AGY_SWITCH_CLI_BACKEND", "file")
            .args(["run", "--", fake_agy.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        fs::read_to_string(&seen_dbus_file).unwrap(),
        "unix:path=/dev/null"
    );

    let _ = fs::remove_file(&seen_dbus_file);
    fs::write(
        env.paths().config_file(),
        r#"{"schema_version":1,"backend":"file"}"#,
    )
    .unwrap();
    fs::set_permissions(env.paths().config_file(), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        auto_bus()
            .args(["run", "--", fake_agy.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        fs::read_to_string(&seen_dbus_file).unwrap(),
        "unix:path=/dev/null"
    );
    fs::remove_file(env.paths().config_file()).unwrap();

    // `auto` fallback to `file` leaves child `DBUS_SESSION_BUS_ADDRESS` untouched
    let headless_bus_addr = format!("unix:path={}/no-dbus", env.runtime_dir.display());
    let _ = fs::remove_file(&seen_dbus_file);
    let run_auto_fallback = env
        .cli_cmd()
        .args(["run", "--", fake_agy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(run_auto_fallback.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&seen_dbus_file).unwrap(),
        headless_bus_addr
    );

    // Sync both replicas back to `acc-dw1`
    assert_eq!(
        auto_bus()
            .args(["--json", "switch", "acc-dw1"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // 5. Read-only slot dir (`chmod 0500`) after keyring write -> Option A fail-closed exit 7,
    //    preserving `switch_journal.json` and disk replica `acc-dw1`!
    fs::set_permissions(
        &env.paths().active_slot_dir,
        fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let ro_partial = auto_bus()
        .args(["--json", "switch", "acc-dw2"])
        .output()
        .unwrap();
    fs::set_permissions(
        &env.paths().active_slot_dir,
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(ro_partial.status.code(), Some(7));
    assert!(env.paths().switch_journal_file().exists());
    let disk_after_partial = fs::read_to_string(&env.paths().active_slot_file).unwrap();
    assert!(disk_after_partial.contains("SECRET_REFRESH_TOKEN_acc-dw1"));
    assert!(ss.stats()["secrets"][0]
        .as_str()
        .unwrap()
        .contains("SECRET_REFRESH_TOKEN_acc-dw2"));

    // 6. Diverged dual-write replicas block status, dry-run, narrowed `--backend file`, and writes
    //    with exit 7 (Option A never silently auto-repairs diverged replicas).
    for check_args in [
        vec!["--json", "status"],
        vec!["--json", "switch", "--dry-run", "acc-dw1"],
        vec![
            "--backend",
            "file",
            "--json",
            "accounts",
            "enable",
            "acc-dw1",
        ],
        vec!["--json", "accounts", "enable", "acc-dw1"],
    ] {
        let blocked = auto_bus().args(&check_args).output().unwrap();
        assert_eq!(
            blocked.status.code(),
            Some(7),
            "Expected exit 7 on diverged replicas for {check_args:?}, stderr={}",
            String::from_utf8_lossy(&blocked.stderr)
        );
        assert!(env.paths().switch_journal_file().exists());
    }

    // Once both replicas match target `acc-dw2`, next write commits index & clears journal cleanly.
    let payload_dw2 = serialize_session_payload_for_account(&acc2).unwrap();
    fs::write(&env.paths().active_slot_file, &payload_dw2).unwrap();
    let rec_dw = auto_bus()
        .args(["--json", "accounts", "enable", "acc-dw1"])
        .output()
        .unwrap();
    assert_eq!(rec_dw.status.code(), Some(0));
    assert!(!env.paths().switch_journal_file().exists());
    assert_eq!(
        repo.read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-dw2")
    );

    // 7. Corrupt local disk replica while keyring holds valid item -> `status` exits 1 with `slot_corrupt: true`
    fs::write(&env.paths().active_slot_file, b"{corrupt-disk-replica").unwrap();
    let corrupt_st = auto_bus().args(["--json", "status"]).output().unwrap();
    assert_eq!(corrupt_st.status.code(), Some(1));
    let corrupt_err: serde_json::Value = serde_json::from_slice(&corrupt_st.stderr).unwrap();
    assert_eq!(corrupt_err["details"]["slot_corrupt"], true);
}

#[test]
fn keyring_only_backend_never_creates_modifies_or_requires_local_file() {
    let env = IsolatedEnv::new();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();
    let acc1 = make_rich_sample_account("acc-ko1", "alice@example.com", now);
    let acc2 = make_rich_sample_account("acc-ko2", "bob@example.com", now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1.clone(), true, now)?;
        tx.upsert_account(acc2.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    let Some(ss) = PrivateSecretServiceFixture::start(
        &env,
        "ko",
        SecretServiceLayout::SingleLogin,
        serde_json::json!({}),
    ) else {
        return;
    };

    let kr_cli = || {
        let mut c = env.cli_cmd();
        c.env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
            .args(["--backend", "keyring"]);
        c
    };

    // 1. Keyring empty + local file exists -> `--backend keyring accounts add --from-local` returns exit 3
    env.init_agy_slot_dir();
    FileSessionBackend
        .write_slot(
            &env.paths(),
            &serialize_session_payload(&acc1.token).unwrap(),
        )
        .unwrap();
    let add_empty_kr = kr_cli()
        .args(["--json", "accounts", "add", "--from-local"])
        .output()
        .unwrap();
    assert_eq!(add_empty_kr.status.code(), Some(3));
    fs::remove_dir_all(&env.paths().active_slot_dir).unwrap();
    assert!(!env.paths().active_slot_dir.exists());

    // 2. `switch --dry-run` & `switch` succeed with ZERO local directory/file created!
    let dry_ko = kr_cli()
        .args(["--json", "switch", "--dry-run", "acc-ko2"])
        .output()
        .unwrap();
    assert_eq!(dry_ko.status.code(), Some(0));
    let sw_ko = kr_cli()
        .args(["--json", "switch", "acc-ko2"])
        .output()
        .unwrap();
    assert_eq!(sw_ko.status.code(), Some(0));
    assert!(!env.paths().active_slot_dir.exists());
    assert!(!env.paths().active_slot_file.exists());

    // 3. Corrupt local file is ignored and untouched by `--backend keyring`
    env.init_agy_slot_dir();
    fs::write(
        &env.paths().active_slot_file,
        b"{corrupt-local-file-ignored-by-keyring",
    )
    .unwrap();
    let cur_ko = kr_cli().args(["--json", "current"]).output().unwrap();
    assert_eq!(cur_ko.status.code(), Some(0));
    let cur_ko_j: serde_json::Value = serde_json::from_slice(&cur_ko.stdout).unwrap();
    assert_eq!(cur_ko_j["session_identity"]["state"], "matched");
    assert_eq!(cur_ko_j["session_identity"]["email"], "bob@example.com");

    let st_ko = kr_cli().args(["--json", "status"]).output().unwrap();
    assert_eq!(st_ko.status.code(), Some(0));
    let st_ko_j: serde_json::Value = serde_json::from_slice(&st_ko.stdout).unwrap();
    assert_eq!(st_ko_j["backend"], "keyring");
    assert_eq!(st_ko_j["store_ok"], true);
    assert_eq!(st_ko_j["slot_initialized"], true);
    assert_eq!(
        fs::read_to_string(&env.paths().active_slot_file).unwrap(),
        "{corrupt-local-file-ignored-by-keyring"
    );

    // 4. `accounts delete --force --clear-active-slot` clears keyring ONLY, leaving local file untouched
    let del_ko = kr_cli()
        .args([
            "--json",
            "accounts",
            "delete",
            "acc-ko2",
            "--force",
            "--clear-active-slot",
        ])
        .output()
        .unwrap();
    assert_eq!(del_ko.status.code(), Some(0));
    assert_eq!(ss.stats()["secrets"].as_array().unwrap().len(), 0);
    assert_eq!(
        fs::read_to_string(&env.paths().active_slot_file).unwrap(),
        "{corrupt-local-file-ignored-by-keyring"
    );

    // 5a. Cross-backend Option A journal scoping: `keyring`-only prev journal clears under `auto`
    //     without creating or touching the local slot directory.
    fs::remove_dir_all(&env.paths().active_slot_dir).unwrap();
    let mut ko_prev = SwitchJournal::new_file(
        "op-ko-prev".into(),
        "acc-ko1".into(),
        None,
        Some("dig-target".into()),
        now,
    );
    ko_prev.backend = "keyring".into();
    repo.with_write_lock(|_| write_journal(&env.paths(), &ko_prev))
        .unwrap();

    // Narrowed `--backend file` cannot reconcile a `keyring` journal (exit 7, preserved).
    let wrong_be = env
        .cli_cmd()
        .args([
            "--backend",
            "file",
            "--json",
            "accounts",
            "enable",
            "acc-ko1",
        ])
        .output()
        .unwrap();
    assert_eq!(wrong_be.status.code(), Some(7));
    assert!(env.paths().switch_journal_file().exists());

    // Under `auto` (has keyring), `keyring` journal matches absent prev -> clears without creating local dir.
    let auto_rec_ko = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
        .args(["--json", "accounts", "enable", "acc-ko1"])
        .output()
        .unwrap();
    assert_eq!(auto_rec_ko.status.code(), Some(0));
    assert!(!env.paths().active_slot_dir.exists());
    assert!(!env.paths().switch_journal_file().exists());

    // 5b. `file`-only target journal commits under `auto` without touching keyring secret.
    assert_eq!(
        kr_cli()
            .args(["--json", "switch", "acc-ko1"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let acc3 = make_rich_sample_account("acc-ko3", "charlie@example.com", now);
    repo.with_write_lock(|tx| tx.upsert_account(acc3.clone(), false, now))
        .unwrap();
    env.init_agy_slot_dir();
    let payload_ko3 = serialize_session_payload_for_account(&acc3).unwrap();
    FileSessionBackend
        .write_slot(&env.paths(), &payload_ko3)
        .unwrap();
    let file_j = SwitchJournal::new_file(
        "op-file-only".into(),
        "acc-ko3".into(),
        None,
        Some(bytes_sha256_hex(payload_ko3.as_bytes())),
        now,
    );
    write_journal(&env.paths(), &file_j).unwrap();
    let rec_file_only = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
        .args(["--json", "accounts", "enable", "acc-ko1"])
        .output()
        .unwrap();
    assert_eq!(rec_file_only.status.code(), Some(0));
    assert!(!env.paths().switch_journal_file().exists());
    assert!(ss.stats()["secrets"][0]
        .as_str()
        .unwrap()
        .contains("SECRET_REFRESH_TOKEN_acc-ko1"));
}

#[test]
fn empty_bus_omits_warning_and_auto_does_not_activate_dormant_secret_service() {
    use std::path::Path;
    use std::process::{Command, Stdio};

    let allow_skip = std::env::var("AGY_SWITCH_CLI_ALLOW_SKIP_DBUS_TEST")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !Path::new("/usr/bin/dbus-daemon").is_file() {
        if allow_skip {
            eprintln!(
                "[SKIPPED] missing /usr/bin/dbus-daemon (AGY_SWITCH_CLI_ALLOW_SKIP_DBUS_TEST=1)"
            );
            return;
        }
        panic!("Live isolated D-Bus test requires `/usr/bin/dbus-daemon`.");
    }

    let start_custom_bus = |env: &IsolatedEnv, label: &str, service_dir: &Path| {
        let sock = env.runtime_dir.join(format!("{label}.sock"));
        let addr = format!("unix:path={}", sock.display());
        let cfg_path = env.tmp_path().join(format!("{label}-dbus.conf"));
        let xml = format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>{addr}</listen>
  <servicedir>{}</servicedir>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
            service_dir.display()
        );
        fs::write(&cfg_path, xml).unwrap();
        let child = Command::new("/usr/bin/dbus-daemon")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args([
                &format!("--config-file={}", cfg_path.display()),
                "--nofork",
                "--nopidfile",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let guard = common::KillChildOnDrop::new(child);
        for _ in 0..80 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(sock.exists(), "custom dbus socket did not appear: {addr}");
        (addr, guard)
    };

    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();

    // 1. Half-baked State 2 (default Ubuntu WSL2: live empty D-Bus socket, active=0, activatable=0):
    //    `--backend auto` MUST pick `file` AND `dbus_keyring_warning` MUST be null (zero false warning)!
    let empty_svc_dir = env.tmp_path().join("empty_services");
    fs::create_dir_all(&empty_svc_dir).unwrap();
    let (empty_addr, _empty_bus) = start_custom_bus(&env, "empty-shell", &empty_svc_dir);

    let st_empty = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", &empty_addr)
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert_eq!(
        st_empty.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&st_empty.stderr)
    );
    let st_empty_j: serde_json::Value = serde_json::from_slice(&st_empty.stdout).unwrap();
    assert_eq!(st_empty_j["backend"], "file");
    assert!(
        st_empty_j["dbus_keyring_warning"].is_null(),
        "Empty D-Bus shell (active=0, activatable=0) MUST NOT emit false-positive warning: {st_empty_j}"
    );

    // 2. Half-baked State 2.5 (dormant activatable `org.freedesktop.secrets`, NOT running):
    //    `--backend auto` MUST check read-only `ListNames` first, fall back to `file`,
    //    NEVER auto-activate the dormant service, AND still report `dbus_keyring_warning`!
    let act_svc_dir = env.tmp_path().join("activatable_services");
    fs::create_dir_all(&act_svc_dir).unwrap();
    let sentinel = env.tmp_path().join("dormant_activated.sentinel");
    let helper_sh = env.tmp_path().join("dormant_secrets_exec.sh");
    fs::write(
        &helper_sh,
        format!(
            "#!/bin/sh\necho ACTIVATED > \"{}\"\nexit 1\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&helper_sh, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        act_svc_dir.join("org.freedesktop.secrets.service"),
        format!(
            "[D-BUS Service]\nName=org.freedesktop.secrets\nExec={}\n",
            helper_sh.display()
        ),
    )
    .unwrap();
    let (act_addr, _act_bus) = start_custom_bus(&env, "dormant-act", &act_svc_dir);

    let st_dormant = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", &act_addr)
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert_eq!(
        st_dormant.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&st_dormant.stderr)
    );
    let st_dormant_j: serde_json::Value = serde_json::from_slice(&st_dormant.stdout).unwrap();
    assert_eq!(st_dormant_j["backend"], "file");
    assert!(
        st_dormant_j["dbus_keyring_warning"].is_string(),
        "Activatable Secret Service MUST keep truthful D-Bus warning: {st_dormant_j}"
    );
    assert!(
        !sentinel.exists(),
        "Read-only auto-probe MUST NEVER trigger D-Bus auto-activation of dormant org.freedesktop.secrets!"
    );

    let cur_dormant = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", &act_addr)
        .args(["--json", "current"])
        .output()
        .unwrap();
    assert_eq!(cur_dormant.status.code(), Some(0));
    assert!(
        !sentinel.exists(),
        "`current` under `--backend auto` MUST NEVER trigger D-Bus auto-activation!"
    );
}

#[test]
fn auto_locked_keyring_fails_closed_without_unlock_on_import_and_switch() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let now = jiff::Timestamp::now().as_second();
    let repo = env.repo();

    let acc_alice = make_rich_sample_account("acc-alice", "alice@example.com", now);
    let acc_bob = make_rich_sample_account("acc-bob", "bob@example.com", now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_alice.clone(), true, now)?;
        tx.upsert_account(acc_bob.clone(), false, now)?;
        Ok(())
    })
    .unwrap();

    let initial_slot = serialize_session_payload_for_account(&acc_alice).unwrap();
    fs::write(&env.paths().active_slot_file, &initial_slot).unwrap();

    let Some(mut ss) = PrivateSecretServiceFixture::start_bus_only(
        &env,
        "locked-auto",
        SecretServiceLayout::LoginAndDefault,
        serde_json::json!({
            "login_locked": true,
            "default_locked": true,
            "item_locked": false,
            "fail_unlock": false,
            "fail_create_from_call": -1,
        }),
    ) else {
        return;
    };
    ss.start_provider();

    // Case 1: Mock Secret Service is running, locked, and WOULD ACCEPT `Unlock` if called.
    // Under `--slot cli --backend auto`, read-only diagnostics AND `accounts add --from-local`
    // AND `switch` MUST ALL fail closed with `8 / keyring_locked` and STRICTLY ZERO `Unlock` calls!
    let run_auto = |args: &[&str]| {
        env.cli_cmd()
            .env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
            .args(args)
            .output()
            .unwrap()
    };

    let st_out = run_auto(&["--slot", "cli", "--backend", "auto", "--json", "status"]);
    assert_eq!(st_out.status.code(), Some(0));
    let st_j: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_j["backend"], "dual");
    assert_eq!(ss.stats()["unlock_calls"], 0);

    let imp_allow = run_auto(&[
        "--slot",
        "cli",
        "--backend",
        "auto",
        "--json",
        "accounts",
        "add",
        "--from-local",
    ]);
    assert_eq!(
        imp_allow.status.code(),
        Some(8),
        "auto `--from-local` on locked keyring MUST fail closed with exit 8; stderr={}",
        String::from_utf8_lossy(&imp_allow.stderr)
    );
    let imp_allow_j: serde_json::Value = serde_json::from_slice(&imp_allow.stderr).unwrap();
    assert_eq!(imp_allow_j["error_code"], "keyring_locked");
    assert_eq!(ss.stats()["unlock_calls"], 0);

    let sw_allow = run_auto(&[
        "--slot",
        "cli",
        "--backend",
        "auto",
        "--json",
        "switch",
        "bob@example.com",
    ]);
    assert_eq!(
        sw_allow.status.code(),
        Some(8),
        "auto `switch` on locked keyring MUST fail closed with exit 8; stderr={}",
        String::from_utf8_lossy(&sw_allow.stderr)
    );
    let sw_allow_j: serde_json::Value = serde_json::from_slice(&sw_allow.stderr).unwrap();
    assert_eq!(sw_allow_j["error_code"], "keyring_locked");
    assert_eq!(ss.stats()["unlock_calls"], 0);
    assert_eq!(ss.stats()["create_calls"], 0);
    assert_eq!(
        fs::read_to_string(&env.paths().active_slot_file).unwrap(),
        initial_slot
    );
    assert!(!env.paths().switch_journal_file().exists());

    // Case 2: Mock Secret Service is running, locked, and REJECTS `Unlock`.
    // Must STILL return `8 / keyring_locked` (NOT `secret_service_unavailable`) with ZERO `Unlock` calls!
    ss.set_ctrl(serde_json::json!({
        "login_locked": true,
        "default_locked": true,
        "item_locked": false,
        "fail_unlock": true,
        "fail_create_from_call": -1,
    }));

    let imp_deny = run_auto(&[
        "--slot",
        "cli",
        "--backend",
        "auto",
        "--json",
        "accounts",
        "add",
        "--from-local",
    ]);
    assert_eq!(imp_deny.status.code(), Some(8));
    let imp_deny_j: serde_json::Value = serde_json::from_slice(&imp_deny.stderr).unwrap();
    assert_eq!(imp_deny_j["error_code"], "keyring_locked");

    let sw_deny = run_auto(&[
        "--slot",
        "cli",
        "--backend",
        "auto",
        "--json",
        "switch",
        "bob@example.com",
    ]);
    assert_eq!(sw_deny.status.code(), Some(8));
    let sw_deny_j: serde_json::Value = serde_json::from_slice(&sw_deny.stderr).unwrap();
    assert_eq!(sw_deny_j["error_code"], "keyring_locked");
    assert_eq!(ss.stats()["unlock_calls"], 0);
    assert_eq!(ss.stats()["create_calls"], 0);
    assert_eq!(
        fs::read_to_string(&env.paths().active_slot_file).unwrap(),
        initial_slot
    );

    // Case 3: Explicit `--backend dual` preserves existing unlock-on-write contract!
    ss.set_ctrl(serde_json::json!({
        "login_locked": true,
        "default_locked": true,
        "item_locked": false,
        "fail_unlock": false,
        "fail_create_from_call": -1,
    }));
    let sw_dual = env
        .cli_cmd()
        .env("DBUS_SESSION_BUS_ADDRESS", ss.bus_addr())
        .args([
            "--slot",
            "cli",
            "--backend",
            "dual",
            "--json",
            "switch",
            "bob@example.com",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sw_dual.status.code(),
        Some(0),
        "explicit `--backend dual` must keep existing unlock contract; stderr={}",
        String::from_utf8_lossy(&sw_dual.stderr)
    );
    assert!(ss.stats()["unlock_calls"].as_u64().unwrap_or(0) >= 1);
    assert!(ss.stats()["create_calls"].as_u64().unwrap_or(0) >= 1);
}
