mod common;

use agy_switch_cli::session::payload::serialize_session_payload;
use agy_switch_cli::store::repository::StoreRepository;
use agy_switch_cli::terminal::strip_ansi_codes;
use common::{make_rich_sample_account, IsolatedEnv};
use std::fs;
use std::io::Write;
use std::process::Stdio;

fn seed_two_accounts(env: &IsolatedEnv) {
    let now = jiff::Timestamp::now().as_second();
    let repo = StoreRepository::new(env.paths());
    let mut acc1 = make_rich_sample_account("acc-0001", "alice@example.invalid", now);
    acc1.custom_label = Some("init-tag".into());
    let mut acc2 = make_rich_sample_account("acc-0002", "bob@example.invalid", now);
    acc2.custom_label = None;

    let payload = serialize_session_payload(&acc1.token).unwrap();
    fs::create_dir_all(&env.paths().active_slot_dir).unwrap();
    fs::write(&env.paths().active_slot_file, payload).unwrap();

    repo.with_write_lock(|tx| {
        tx.upsert_account(acc1, true, now)?;
        tx.upsert_account(acc2, false, now)?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn accounts_label_command_sets_updates_clears_and_validates_args() {
    let env = IsolatedEnv::new();
    seed_two_accounts(&env);

    // 1. Set label via full command + `--json`
    let out = env
        .cli_cmd()
        .args([
            "--json",
            "accounts",
            "label",
            "bob@example.invalid",
            "主号 Pro",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["account"]["id"], "acc-0002");
    assert_eq!(json["account"]["custom_label"], "主号 Pro");

    // 2. Update label via shell shortcut `label` (human output)
    let out2 = env
        .cli_cmd()
        .args(["label", "acc-0002", "work   backup"])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("Updated label"));
    assert!(stdout2.contains("\"work backup\""));

    // 3. Clear label via `--clear`
    let out3 = env
        .cli_cmd()
        .args(["--json", "accounts", "label", "acc-0002", "--clear"])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(0));
    let json3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert!(json3["account"]["custom_label"].is_null());

    // 4. Clear label via whitespace-only text
    let out4 = env
        .cli_cmd()
        .args(["accounts", "label", "alice@example.invalid", "   "])
        .output()
        .unwrap();
    assert_eq!(out4.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out4.stdout).contains("Cleared label"));
    let snap = StoreRepository::new(env.paths()).read_snapshot().unwrap();
    assert_eq!(snap.select("acc-0001").unwrap().custom_label, None);

    // 5. Usage and not-found guards
    let missing_text = env
        .cli_cmd()
        .args(["accounts", "label", "acc-0001"])
        .output()
        .unwrap();
    assert_eq!(missing_text.status.code(), Some(2));

    let conflict = env
        .cli_cmd()
        .args(["accounts", "label", "acc-0001", "foo", "--clear"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    let not_found = env
        .cli_cmd()
        .args(["accounts", "label", "missing@example.invalid", "foo"])
        .output()
        .unwrap();
    assert_eq!(not_found.status.code(), Some(3));
}

#[test]
fn cli_highlighting_respects_clicolor_force_no_color_and_sanitizes_ansi() {
    let env = IsolatedEnv::new();
    seed_two_accounts(&env);

    // Put raw ANSI in label to confirm dynamic text is STILL sanitized when color is enabled.
    let repo = StoreRepository::new(env.paths());
    repo.with_write_lock(|tx| {
        tx.set_account_custom_label("acc-0001", Some("tag-\x1b[31mINJECTED\x1b[0m"))
    })
    .unwrap();

    for args in [
        vec!["accounts", "list"],
        vec!["current"],
        vec!["quota"],
        vec!["status"],
        vec!["switch", "acc-0002", "--dry-run"],
    ] {
        // Default piped stdout -> plain (zero ANSI)
        let plain = env
            .cli_cmd()
            .env_remove("CLICOLOR_FORCE")
            .env_remove("NO_COLOR")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(plain.status.code(), Some(0), "plain failed for {args:?}");
        let plain_out = String::from_utf8_lossy(&plain.stdout);
        assert!(
            !plain_out.contains('\x1b'),
            "piped output should stay plain for {args:?}: {plain_out}"
        );

        // Forced color -> emits ANSI, strips back to exact same text!
        let forced = env
            .cli_cmd()
            .env("CLICOLOR_FORCE", "1")
            .env_remove("NO_COLOR")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(forced.status.code(), Some(0), "forced failed for {args:?}");
        let forced_out = String::from_utf8_lossy(&forced.stdout);
        assert!(
            forced_out.contains('\x1b'),
            "CLICOLOR_FORCE=1 should highlight {args:?}: {forced_out}"
        );
        assert_eq!(
            strip_ansi_codes(&forced_out),
            plain_out,
            "highlighted text must match plain text for {args:?}"
        );

        // NO_COLOR overrides CLICOLOR_FORCE
        let no_color = env
            .cli_cmd()
            .env("CLICOLOR_FORCE", "1")
            .env("NO_COLOR", "1")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(no_color.status.code(), Some(0));
        let no_color_out = String::from_utf8_lossy(&no_color.stdout);
        assert!(
            !no_color_out.contains('\x1b'),
            "NO_COLOR=1 must suppress ANSI for {args:?}"
        );
    }

    // Error prefix highlights on stderr with CLICOLOR_FORCE=1
    let err_out = env
        .cli_cmd()
        .env("CLICOLOR_FORCE", "1")
        .env_remove("NO_COLOR")
        .args(["switch", "nobody@example.invalid"])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(3));
    let err_str = String::from_utf8_lossy(&err_out.stderr);
    assert!(err_str.contains("\x1b[1;31merror:\x1b[0m"));
}

#[test]
fn repl_session_supports_short_commands_account_codes_at_labels_and_guards() {
    let env = IsolatedEnv::new();
    seed_two_accounts(&env);

    // 1. Happy path scripted REPL session: ls -> label a1 / a2 -> sw @label -> cur -> qt a1 -> q
    let script = "\
# comment line should be ignored
ls
label a1 work
label a2 \"personal main\"
ls
sw @work --dry-run
sw a2 --dry-run
cur
qt a1
h
h sw
label @work --clear
q
";
    let mut child = env
        .cli_cmd()
        .args(["repl"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "REPL script failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("a1  * alice@example.invalid"));
    assert!(stdout.contains("a2    bob@example.invalid"));
    assert!(stdout.contains("Updated label for acc-0001 (alice@example.invalid) to \"work\"."));
    assert!(
        stdout.contains("Updated label for acc-0002 (bob@example.invalid) to \"personal main\".")
    );
    assert!(stdout.contains("[dry-run] Ready to switch active slot to acc-0001"));
    assert!(stdout.contains("[dry-run] Ready to switch active slot to acc-0002"));
    assert!(stdout.contains("Cleared label for acc-0001"));
    assert!(stderr.contains("Short commands"));
    assert!(stderr.contains("Usage: agy-switch-cli switch"));

    // Verify persisted label state after REPL exited
    let snap = StoreRepository::new(env.paths()).read_snapshot().unwrap();
    assert_eq!(snap.select("acc-0001").unwrap().custom_label, None);
    assert_eq!(
        snap.select("acc-0002").unwrap().custom_label.as_deref(),
        Some("personal main")
    );

    // 2. Error resilience + secret redaction + stale code invalidation after delete
    let err_script = "\
sw a1
add 1//0gReplSecretNeverEcho
ls
rm a2
sw a1
ls
sw a1 --dry-run
q
";
    let mut child2 = env
        .cli_cmd()
        .args(["repl"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(err_script.as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    // Piped REPL returns non-zero when any command failed, while still running later lines!
    assert_eq!(out2.status.code(), Some(1));
    assert!(!stderr2.contains("0gReplSecretNeverEcho"));
    assert!(stderr2.contains("has no displayed list yet"));
    assert!(stdout2.contains("Deleted account acc-0002"));
    // After delete, stale `a1` was rejected until `ls` ran again, then final `sw a1 --dry-run` succeeded!
    assert!(stdout2.contains("[dry-run] Ready to switch active slot to acc-0001"));
}
