mod common;

use agy_switch_cli::domain::account::AccountRecord;
use agy_switch_cli::error::ExitCode;
use agy_switch_cli::oauth::registry::OAuthClientRegistry;
use agy_switch_cli::session::backend::{CredentialBackend, FileSessionBackend};
use agy_switch_cli::session::journal::{reconcile_journal_locked, write_journal, SwitchJournal};
use agy_switch_cli::session::payload::{bytes_sha256_hex, serialize_session_payload};
use agy_switch_cli::store::fs_atomic::{cleanup_owned_orphan_temp_files, OWNED_TMP_MARKER};
use agy_switch_cli::store::locks::ActiveSlotLock;
use agy_switch_cli::switching::executor::{execute_switch, SwitchOptions};
use common::{make_synthetic_account, run_isolated_subtest, IsolatedEnv};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

fn make_account(id: &str, email: &str, rt: &str, expiry: i64, now: i64) -> AccountRecord {
    let mut acc = make_synthetic_account(id, email, rt, expiry, now);
    acc.token.access_token = format!("ya29.{id}");
    acc
}

#[test]
fn slot_write_failure_on_readonly_dir_preserves_previous_slot_and_store() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let paths = env.paths();
    let repo = env.repo();
    let backend = FileSessionBackend;
    let now = jiff::Timestamp::now().as_second();

    let acc_a = make_account("acc-a", "alice@example.com", "1//RT_A", now + 7200, now);
    let acc_b = make_account("acc-b", "bob@example.com", "1//RT_B", now + 7200, now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_a.clone(), true, now)?;
        tx.upsert_account(acc_b.clone(), false, now)?;
        Ok(())
    })
    .unwrap();
    let payload_a = serialize_session_payload(&acc_a.token).unwrap();
    backend.write_slot(&paths, &payload_a).unwrap();

    fs::set_permissions(&paths.active_slot_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let out = env
        .cli_cmd()
        .args(["--backend", "file", "--json", "switch", "acc-b"])
        .output()
        .unwrap();
    fs::set_permissions(&paths.active_slot_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(out.status.code(), Some(1));
    let err_j: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err_j["error_code"], "permission_denied");
    assert_eq!(
        fs::read_to_string(&paths.active_slot_file).unwrap(),
        payload_a
    );
    assert_eq!(
        repo.read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-a")
    );
    assert!(!paths.switch_journal_file().exists());
}

#[test]
fn preseeded_journal_reconciles_target_prev_corrupt_and_external_drift() {
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let paths = env.paths();
    let repo = env.repo();
    let backend = FileSessionBackend;
    let now = jiff::Timestamp::now().as_second();

    let acc_a = make_account("acc-a", "alice@example.com", "1//RT_A", now + 7200, now);
    let acc_b = make_account("acc-b", "bob@example.com", "1//RT_B", now + 7200, now);
    let acc_ext = make_account("acc-ext", "carol@example.com", "1//RT_EXT", now + 7200, now);
    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_a.clone(), true, now)?;
        tx.upsert_account(acc_b.clone(), false, now)?;
        Ok(())
    })
    .unwrap();
    let payload_a = serialize_session_payload(&acc_a.token).unwrap();
    let payload_b = serialize_session_payload(&acc_b.token).unwrap();
    let payload_ext = serialize_session_payload(&acc_ext.token).unwrap();
    let dig_a = bytes_sha256_hex(payload_a.as_bytes());
    let dig_b = bytes_sha256_hex(payload_b.as_bytes());

    // 1. Active slot matches target digest -> status returns exit 7, next write commits index & clears journal.
    backend.write_slot(&paths, &payload_b).unwrap();
    let j_target = SwitchJournal::new_file(
        "op-target".into(),
        "acc-b".into(),
        Some(dig_a.clone()),
        Some(dig_b.clone()),
        now,
    );
    write_journal(&paths, &j_target).unwrap();

    let st = env
        .cli_cmd()
        .args(["--backend", "file", "--json", "status"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(7));
    assert!(paths.switch_journal_file().exists());

    // Readonly `data_dir` prevents index commit and MUST preserve `switch_journal.json` (exit 7).
    fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let l1 = ActiveSlotLock::try_acquire(&paths, false).unwrap();
    let ro_err = reconcile_journal_locked(&l1, &repo, &backend, now + 1).unwrap_err();
    drop(l1);
    fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(ro_err.exit_code, ExitCode::PartialCommitOrRecovery);
    assert!(paths.switch_journal_file().exists());

    // Once writable again, reconciliation commits `acc-b` and clears journal.
    let rec = env
        .cli_cmd()
        .args(["--backend", "file", "--json", "accounts", "enable", "acc-a"])
        .output()
        .unwrap();
    assert_eq!(rec.status.code(), Some(0));
    assert!(!paths.switch_journal_file().exists());
    assert_eq!(
        repo.read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-b")
    );

    // 2. Active slot matches prev digest -> clears journal without changing selected account.
    let j_prev = SwitchJournal::new_file(
        "op-prev".into(),
        "acc-a".into(),
        Some(dig_b.clone()),
        Some(dig_a.clone()),
        now + 2,
    );
    write_journal(&paths, &j_prev).unwrap();
    let l1 = ActiveSlotLock::try_acquire(&paths, false).unwrap();
    reconcile_journal_locked(&l1, &repo, &backend, now + 3).unwrap();
    drop(l1);
    assert!(!paths.switch_journal_file().exists());
    assert_eq!(
        repo.read_snapshot()
            .unwrap()
            .index
            .selected_account_id
            .as_deref(),
        Some("acc-b")
    );

    // 3. External login during pending journal -> exits 7 & never overwrites external slot.
    backend.write_slot(&paths, &payload_ext).unwrap();
    write_journal(&paths, &j_prev).unwrap();
    let l1 = ActiveSlotLock::try_acquire(&paths, false).unwrap();
    let ext_err = reconcile_journal_locked(&l1, &repo, &backend, now + 4).unwrap_err();
    drop(l1);
    assert_eq!(ext_err.exit_code, ExitCode::PartialCommitOrRecovery);
    assert!(paths.switch_journal_file().exists());
    assert_eq!(
        fs::read_to_string(&paths.active_slot_file).unwrap(),
        payload_ext
    );

    // 4. Corrupt journal JSON -> preserved, exits 7 on status and writes.
    fs::write(paths.switch_journal_file(), b"{corrupt-journal").unwrap();
    let corrupt_st = env
        .cli_cmd()
        .args(["--backend", "file", "--json", "status"])
        .output()
        .unwrap();
    assert_eq!(corrupt_st.status.code(), Some(7));
    assert!(paths.switch_journal_file().exists());
}

#[tokio::test]
async fn concurrent_non_slot_store_writes_succeed_during_held_l1_without_timeout() {
    if std::env::var_os("AGY_SUBTEST_FI_CONC_L1").is_none() {
        let tmp_proc = tempfile::tempdir().unwrap();
        run_isolated_subtest(
            "concurrent_non_slot_store_writes_succeed_during_held_l1_without_timeout",
            "AGY_SUBTEST_FI_CONC_L1",
            &[("AGY_SWITCH_CLI_PROC_ROOT", tmp_proc.path().as_os_str())],
        );
        return;
    }
    let env = IsolatedEnv::new();
    env.init_agy_slot_dir();
    let paths = env.paths();
    let repo = env.repo();
    let backend = FileSessionBackend;
    let now = jiff::Timestamp::now().as_second();

    let acc_a = make_account("acc-a", "alice@example.com", "1//RT_A", now + 7200, now);
    let acc_b = make_account("acc-b", "bob@example.com", "1//RT_B_OLD", now - 10, now);
    let mut acc_c = make_account("acc-c", "carol@example.com", "1//RT_C", now + 7200, now);
    acc_c.disabled = true;

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc_a.clone(), true, now)?;
        tx.upsert_account(acc_b.clone(), false, now)?;
        tx.upsert_account(acc_c.clone(), false, now)?;
        Ok(())
    })
    .unwrap();
    backend
        .write_slot(&paths, &serialize_session_payload(&acc_a.token).unwrap())
        .unwrap();

    let l1_hold = ActiveSlotLock::try_acquire(&paths, false).unwrap();
    let prepared_journal = SwitchJournal::new_file(
        "op-concurrent-l1".into(),
        "acc-b".into(),
        backend
            .inspect_slot(&paths)
            .raw_digest()
            .map(str::to_string),
        Some("dig-target-placeholder".into()),
        now,
    );
    write_journal(&paths, &prepared_journal).unwrap();

    // Concurrent non-slot store writes succeed while L1 is held; competing switch returns exit 5.
    assert_eq!(
        env.cli_cmd()
            .args(["accounts", "list", "--move", "acc-c", "--to", "1"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        env.cli_cmd()
            .args(["accounts", "enable", "acc-c"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        env.cli_cmd()
            .args(["switch", "acc-c"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(5)
    );

    drop(l1_hold);
    let sw_outcome = execute_switch(
        &repo,
        &FileSessionBackend,
        &OAuthClientRegistry::parse_from_raw(None, None),
        "acc-b",
        &SwitchOptions {
            dry_run: false,
            allow_running: false,
        },
        now,
    )
    .unwrap();
    assert_eq!(sw_outcome.target_account_id, "acc-b");

    let final_snap = repo.read_snapshot().unwrap();
    assert_eq!(
        final_snap.index.selected_account_id.as_deref(),
        Some("acc-b")
    );
    assert_eq!(
        final_snap.index.account_order.first().map(String::as_str),
        Some("acc-c")
    );
    assert!(!repo.read_account_unchecked("acc-c").unwrap().disabled);
}

#[test]
fn orphan_owned_temp_files_cleaned_without_touching_foreign_files() {
    let tmp = tempfile::tempdir().unwrap();
    let owned = tmp.path().join(format!(
        "antigravity-oauth-token{OWNED_TMP_MARKER}{}",
        uuid::Uuid::new_v4()
    ));
    let other_prefix = tmp.path().join(format!(
        "other-file{OWNED_TMP_MARKER}{}",
        uuid::Uuid::new_v4()
    ));
    let foreign = tmp.path().join("antigravity-oauth-token.tmp.foreign");
    fs::write(&owned, b"owned").unwrap();
    fs::write(&other_prefix, b"other").unwrap();
    fs::write(&foreign, b"foreign").unwrap();

    let removed = cleanup_owned_orphan_temp_files(
        tmp.path(),
        Some("antigravity-oauth-token"),
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(removed, 1);
    assert!(!owned.exists());
    assert!(other_prefix.exists());
    assert!(foreign.exists());
}
