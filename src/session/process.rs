use crate::domain::account::{RuntimeState, STORE_SCHEMA_VERSION};
use crate::error::{CliError, CliResult};
use crate::paths::{HeadlessPaths, SlotKind};
use crate::store::fs_atomic::{ensure_private_dir, read_regular_file_opt_bounded};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_LEASE_BYTES: usize = 64 * 1024;
const MAX_CMDLINE_BYTES: usize = 256 * 1024;

/// Two-factor managed process lease (`<data_dir>/state/leases/<pid>.json`).
/// Binds `pid` and `/proc/<pid>/stat` field 22 `starttime` so OS PID recycling does not match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLease {
    pub schema_version: u32,
    pub pid: u32,
    pub proc_starttime_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_basename: Option<String>,
    pub account_id: String,
    pub started_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcIdentity {
    pub pid: u32,
    pub starttime_ticks: u64,
    pub exe_basename: Option<String>,
    pub exe_path: Option<PathBuf>,
    pub uid: u32,
}

/// Read the current process effective UID via `/proc/self` metadata (zero `unsafe`).
pub(crate) fn current_euid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

fn parse_proc_stat(stat_content: &str) -> Option<(u32, String, u64)> {
    let trimmed = stat_content.trim();
    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = trimmed[..open].trim().parse::<u32>().ok()?;
    let comm = trimmed[open + 1..close].trim().to_string();
    let mut fields = trimmed[close + 1..].split_whitespace();
    let state = fields.next()?.chars().next()?;
    if matches!(state, 'Z' | 'X' | 'x') {
        return None;
    }
    let starttime_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    Some((pid, comm, starttime_ticks))
}

/// Parse `/proc/<pid>/stat` after the last `')'`, rejecting zombie (`Z`) and dead (`X`/`x`) entries.
pub fn parse_proc_stat_starttime(stat_content: &str) -> Option<(u32, u64)> {
    parse_proc_stat(stat_content).map(|(pid, _, st)| (pid, st))
}

pub fn proc_root() -> PathBuf {
    std::env::var_os("AGY_SWITCH_CLI_PROC_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc"))
}

/// Inspect a single `/proc/<pid>` directory, returning `None` if the process exited, is zombie,
/// or cannot be read (per-PID errors are skipped rather than treated as `Unverified`).
pub fn inspect_proc_pid(proc_dir: &Path, pid: u32) -> Option<ProcIdentity> {
    let entry_dir = proc_dir.join(pid.to_string());
    let uid = fs::metadata(&entry_dir).ok()?.uid();
    let stat_text = fs::read_to_string(entry_dir.join("stat")).ok()?;
    let (parsed_pid, stat_comm, starttime_ticks) = parse_proc_stat(&stat_text)?;
    if parsed_pid != pid {
        return None;
    }
    let exe_path = fs::read_link(entry_dir.join("exe")).ok();
    let comm_file = fs::read_to_string(entry_dir.join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let exe_basename = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|s| s.strip_suffix(" (deleted)").unwrap_or(s).to_string())
        .or(comm_file)
        .or_else(|| (!stat_comm.is_empty()).then_some(stat_comm));

    Some(ProcIdentity {
        pid,
        starttime_ticks,
        exe_basename,
        exe_path,
        uid,
    })
}

pub fn write_process_lease(
    paths: &HeadlessPaths,
    pid: u32,
    account_id: &str,
    now_unix: i64,
) -> CliResult<ProcessLease> {
    let proc_info = inspect_proc_pid(&proc_root(), pid).ok_or_else(|| {
        CliError::io(
            "lease_proc_missing",
            format!("Child process {pid} disappeared before lease registration."),
        )
    })?;
    let lease = ProcessLease {
        schema_version: STORE_SCHEMA_VERSION,
        pid,
        proc_starttime_ticks: proc_info.starttime_ticks,
        exe_basename: proc_info.exe_basename,
        account_id: account_id.to_string(),
        started_at: now_unix,
    };
    ensure_private_dir(&paths.leases_dir())?;
    let lease_path = paths.leases_dir().join(format!("{pid}.json"));
    let bytes = serde_json::to_vec(&lease)
        .map_err(|_| CliError::data("Failed to serialize process lease."))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&lease_path)
        .map_err(|e| CliError::io("lease_write_failed", format!("Failed writing lease: {e}")))?;
    file.write_all(&bytes)
        .map_err(|e| CliError::io("lease_write_failed", format!("Failed writing lease: {e}")))?;
    Ok(lease)
}

pub fn remove_process_lease(paths: &HeadlessPaths, pid: u32) {
    let _ = fs::remove_file(paths.leases_dir().join(format!("{pid}.json")));
}

/// Sweep stale or corrupt leases when caller holds `StoreWriteLock`. Never called by read-only commands.
pub fn cleanup_stale_leases_under_write_lock(paths: &HeadlessPaths) {
    let proc_dir = proc_root();
    if fs::read_dir(&proc_dir).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(paths.leases_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(Some(bytes)) =
            read_regular_file_opt_bounded(&path, MAX_LEASE_BYTES, "Process lease")
        else {
            continue;
        };
        let keep = serde_json::from_slice::<ProcessLease>(&bytes)
            .ok()
            .filter(|l| l.schema_version == STORE_SCHEMA_VERSION)
            .is_some_and(|l| is_lease_alive(&proc_dir, &l));
        if !keep {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn is_lease_alive(proc_dir: &Path, lease: &ProcessLease) -> bool {
    inspect_proc_pid(proc_dir, lease.pid)
        .is_some_and(|live| live.starttime_ticks == lease.proc_starttime_ticks)
}

fn open_proc_table() -> Result<(PathBuf, fs::ReadDir, u32), String> {
    let proc_dir = proc_root();
    match fs::metadata(&proc_dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "Process table '{}' is not a directory.",
                proc_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "Process table '{}' is unavailable: {e}",
                proc_dir.display()
            ));
        }
    }
    let entries = fs::read_dir(&proc_dir).map_err(|e| {
        format!(
            "Cannot enumerate process table '{}' ({e}).",
            proc_dir.display()
        )
    })?;
    let uid = current_euid().ok_or_else(|| "Cannot read `/proc/self` owner UID.".to_string())?;
    Ok((proc_dir, entries, uid))
}

fn visit_same_uid_procs(
    proc_dir: &Path,
    entries: fs::ReadDir,
    current_uid: u32,
    skip_pid: impl Fn(u32) -> bool,
    mut on_proc: impl FnMut(u32, &Path, ProcIdentity),
) {
    let own_pid = std::process::id();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == own_pid || skip_pid(pid) {
            continue;
        }
        let Some(info) = inspect_proc_pid(proc_dir, pid) else {
            continue;
        };
        if info.uid == current_uid {
            on_proc(pid, &proc_dir.join(pid.to_string()), info);
        }
    }
}

fn matches_agy_exe(canonical_bin: Option<&Path>, info: &ProcIdentity) -> bool {
    if let Some(target_bin) = canonical_bin {
        let Some(exe_p) = info.exe_path.as_ref() else {
            return false;
        };
        let clean = exe_p
            .to_str()
            .and_then(|s| s.strip_suffix(" (deleted)"))
            .map(PathBuf::from)
            .unwrap_or_else(|| exe_p.clone());
        let norm = fs::canonicalize(&clean).unwrap_or(clean);
        norm == target_bin
    } else {
        info.exe_basename.as_deref() == Some("agy")
    }
}

/// Read-only runtime process observation (`Idle`, `ManagedRunning`, `UnmanagedRunning`, `Unverified`).
/// Returns `Unverified` ONLY when the `/proc` root directory itself cannot be opened/enumerated;
/// individual exited/unreadable PID entries and corrupt lease files are skipped.
pub fn observe_runtime_state(paths: &HeadlessPaths) -> RuntimeState {
    let (proc_dir, proc_entries, current_uid) = match open_proc_table() {
        Ok(tuple) => tuple,
        Err(detail) => return RuntimeState::Unverified { detail },
    };
    if paths.slot_kind == SlotKind::App {
        return observe_app_runtime_state(&proc_dir, proc_entries, current_uid);
    }

    let mut managed_by_pid: HashMap<u32, String> = HashMap::new();
    if let Ok(entries) = fs::read_dir(paths.leases_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !fname.ends_with(".json") || fname.contains(".tmp.") {
                continue;
            }
            let Ok(Some(bytes)) =
                read_regular_file_opt_bounded(&path, MAX_LEASE_BYTES, "Process lease")
            else {
                continue;
            };
            let Ok(lease) = serde_json::from_slice::<ProcessLease>(&bytes) else {
                continue;
            };
            if lease.schema_version == STORE_SCHEMA_VERSION && is_lease_alive(&proc_dir, &lease) {
                managed_by_pid.insert(lease.pid, lease.account_id);
            }
        }
    }

    let canonical_bin = std::env::var_os("AGY_SWITCH_CLI_AGY_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(|p| fs::canonicalize(&p).unwrap_or(p));
    let mut unmanaged_pids = BTreeSet::new();
    visit_same_uid_procs(
        &proc_dir,
        proc_entries,
        current_uid,
        |pid| managed_by_pid.contains_key(&pid),
        |pid, _, info| {
            if matches_agy_exe(canonical_bin.as_deref(), &info) {
                unmanaged_pids.insert(pid);
            }
        },
    );

    if !unmanaged_pids.is_empty() {
        let mut managed_account_ids: Vec<String> = managed_by_pid.into_values().collect();
        managed_account_ids.sort();
        managed_account_ids.dedup();
        return RuntimeState::UnmanagedRunning {
            pids: unmanaged_pids.into_iter().collect(),
            managed_account_ids,
        };
    }
    if !managed_by_pid.is_empty() {
        let mut pids: Vec<u32> = managed_by_pid.keys().copied().collect();
        pids.sort_unstable();
        let mut account_ids: Vec<String> = managed_by_pid.into_values().collect();
        account_ids.sort();
        account_ids.dedup();
        return RuntimeState::ManagedRunning {
            count: pids.len(),
            account_ids,
            pids,
        };
    }
    RuntimeState::Idle
}

const OVERRIDE_IDE_NAME_FLAGS: [&str; 4] = [
    "--override_ide_name",
    "--override-ide-name",
    "-override_ide_name",
    "-override-ide-name",
];
const SUBCLIENT_TYPE_FLAGS: [&str; 4] = [
    "--subclient_type",
    "--subclient-type",
    "-subclient_type",
    "-subclient-type",
];

fn path_indicates_antigravity_language_server(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let clean = Path::new(raw.strip_suffix(" (deleted)").unwrap_or(&raw));
    let fname_ok = clean
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("language_server"));
    fname_ok
        && clean.components().any(|c| match c {
            std::path::Component::Normal(p) => p
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("antigravity"),
            _ => false,
        })
}

fn flag_equals_value(args: &[String], flags: &[&str], expected: &str) -> bool {
    for (idx, arg) in args.iter().enumerate().skip(1) {
        if arg == "--" {
            break;
        }
        for flag in flags {
            if arg == flag {
                if args
                    .get(idx + 1)
                    .is_some_and(|v| v.eq_ignore_ascii_case(expected))
                {
                    return true;
                }
            } else if let Some(val) = arg.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
                if val.eq_ignore_ascii_case(expected) {
                    return true;
                }
            }
        }
    }
    false
}

/// Inspect a same-UID `language_server` `/proc/<pid>/cmdline` (and optional `exe`) for Antigravity App hub.
pub(crate) fn is_antigravity_app_backend_cmdline(
    cmdline_bytes: &[u8],
    exe_path: Option<&Path>,
) -> bool {
    let args: Vec<String> = cmdline_bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    let Some(argv0) = args.first() else {
        return false;
    };
    let path_matches = exe_path.is_some_and(path_indicates_antigravity_language_server)
        || path_indicates_antigravity_language_server(Path::new(argv0));
    path_matches
        && flag_equals_value(&args, &OVERRIDE_IDE_NAME_FLAGS, "antigravity")
        && flag_equals_value(&args, &SUBCLIENT_TYPE_FLAGS, "hub")
}

fn observe_app_runtime_state(
    proc_dir: &Path,
    proc_entries: fs::ReadDir,
    current_uid: u32,
) -> RuntimeState {
    let mut app_pids = BTreeSet::new();
    visit_same_uid_procs(
        proc_dir,
        proc_entries,
        current_uid,
        |_| false,
        |pid, pid_dir, info| {
            if !info
                .exe_basename
                .as_deref()
                .is_some_and(|b| b.starts_with("language_server"))
            {
                return;
            }
            let Ok(file) = fs::File::open(pid_dir.join("cmdline")) else {
                return;
            };
            let mut buf = Vec::new();
            if file
                .take(MAX_CMDLINE_BYTES as u64)
                .read_to_end(&mut buf)
                .is_ok()
                && is_antigravity_app_backend_cmdline(&buf, info.exe_path.as_deref())
            {
                app_pids.insert(pid);
            }
        },
    );
    if app_pids.is_empty() {
        RuntimeState::Idle
    } else {
        RuntimeState::UnmanagedRunning {
            pids: app_pids.into_iter().collect(),
            managed_account_ids: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_starttime_with_nested_parens_and_rejects_zombies() {
        let stat1 = "12345 (agy) S 1000 12345 12345 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 987654321 1234567 100";
        assert_eq!(parse_proc_stat_starttime(stat1), Some((12345, 987654321)));
        let stat_evil = "4242 (weird ) name (agy) v2) R 1 4242 4242 0 -1 0 0 0 0 0 1 2 3 4 20 0 1 0 555666777 99999 10";
        assert_eq!(
            parse_proc_stat_starttime(stat_evil),
            Some((4242, 555666777))
        );
        let stat_zombie = "5001 (agy) Z 1 5001 5001 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555666777 0 0";
        assert_eq!(parse_proc_stat_starttime(stat_zombie), None);
        let stat_dead = "5002 (agy) X 1 5002 5002 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555666777 0 0";
        assert_eq!(parse_proc_stat_starttime(stat_dead), None);
    }

    #[test]
    fn stale_lease_with_recycled_pid_is_ignored_without_deleting_in_readonly() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_proc = tmp.path().join("proc");
        fs::create_dir_all(fake_proc.join("777")).unwrap();
        fs::write(
            fake_proc.join("777/stat"),
            "777 (bash) S 1 777 777 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999999 1000 10",
        )
        .unwrap();

        let paths = HeadlessPaths::with_explicit(
            tmp.path().join("home"),
            tmp.path().join("data"),
            tmp.path().join("cache"),
        );
        ensure_private_dir(&paths.leases_dir()).unwrap();
        let stale = ProcessLease {
            schema_version: 1,
            pid: 777,
            proc_starttime_ticks: 111111,
            exe_basename: Some("agy".into()),
            account_id: "acc-1".into(),
            started_at: 100,
        };
        let lease_file = paths.leases_dir().join("777.json");
        fs::write(&lease_file, serde_json::to_vec(&stale).unwrap()).unwrap();
        assert!(!is_lease_alive(&fake_proc, &stale));
        assert!(is_lease_alive(
            &fake_proc,
            &ProcessLease {
                proc_starttime_ticks: 999999,
                ..stale
            }
        ));
        assert!(lease_file.exists());
    }

    #[test]
    fn app_backend_cmdline_matcher_identifies_hub_and_rejects_others() {
        let hub = b"/home/alice/.antigravity-server/bin/2.36.0/language_server\0--override_ide_name\0antigravity\0--subclient_type\0hub\0";
        assert!(is_antigravity_app_backend_cmdline(
            hub,
            Some(Path::new(
                "/home/alice/.antigravity-server/bin/2.36.0/language_server"
            ))
        ));
        let eq = b"/home/alice/.antigravity-server/bin/2.36.0/language_server\0--override_ide_name=antigravity\0--subclient_type=hub\0";
        assert!(is_antigravity_app_backend_cmdline(eq, None));
        let unrelated =
            b"/usr/bin/language_server\0--override_ide_name\0antigravity\0--subclient_type\0hub\0";
        assert!(!is_antigravity_app_backend_cmdline(
            unrelated,
            Some(Path::new("/usr/bin/language_server"))
        ));
        let missing = b"/home/alice/.antigravity-server/bin/2.36.0/language_server\0--override_ide_name\0antigravity\0";
        assert!(!is_antigravity_app_backend_cmdline(missing, None));
        assert!(!is_antigravity_app_backend_cmdline(b"", None));
    }
}
