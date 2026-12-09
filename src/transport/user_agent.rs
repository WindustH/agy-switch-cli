use crate::paths::normalize_components;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// `agy-switch-cli` own package version (`CARGO_PKG_VERSION`), strictly for `--version` and diagnostics.
pub const CLI_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Extract the first ASCII `major.minor.patch` triplet (`\d+\.\d+\.\d+`) from `text`.
pub fn parse_semver_triplet(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i < b.len() && b[i] == b'.' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i < b.len() && b[i] == b'.' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                return Some(text[start..i].to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub enum LocalAgyProbeOutcome {
    NotFound,
    Detected {
        executable: PathBuf,
        version: String,
    },
    Failed {
        executable: PathBuf,
        error: String,
    },
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    pipe_opt: Option<R>,
    max_bytes: u64,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    if let Some(pipe) = pipe_opt {
        let _ = pipe.take(max_bytes).read_to_end(&mut buf).await;
    }
    buf
}

/// Probe the local `agy` executable version via `agy --version` with bounded output, 3s timeout,
/// and D-Bus isolation (`DBUS_SESSION_BUS_ADDRESS=unix:path=/dev/null`).
pub async fn probe_local_agy_for_status() -> LocalAgyProbeOutcome {
    const MAX_PROBE_OUTPUT_BYTES: u64 = 64 * 1024;

    let Some(bin) = resolve_agy_executable() else {
        return LocalAgyProbeOutcome::NotFound;
    };

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("--version")
        .kill_on_drop(true)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .env("NO_PROXY", "*")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return LocalAgyProbeOutcome::Failed {
                executable: bin.clone(),
                error: format!("Failed to execute `{} --version`: {e}", bin.display()),
            };
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let wait_res = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            child.wait(),
            read_capped(stdout_pipe, MAX_PROBE_OUTPUT_BYTES),
            read_capped(stderr_pipe, MAX_PROBE_OUTPUT_BYTES),
        )
    })
    .await;

    let (status, out_bytes, err_bytes) = match wait_res {
        Ok((Ok(st), out_b, err_b)) => (st, out_b, err_b),
        Ok((Err(e), _, _)) => {
            let _ = child.kill().await;
            return LocalAgyProbeOutcome::Failed {
                executable: bin.clone(),
                error: format!("Failed waiting for `{} --version`: {e}", bin.display()),
            };
        }
        Err(_) => {
            let _ = child.kill().await;
            return LocalAgyProbeOutcome::Failed {
                executable: bin.clone(),
                error: format!("Timed out running `{} --version`.", bin.display()),
            };
        }
    };

    if !status.success() {
        return LocalAgyProbeOutcome::Failed {
            executable: bin.clone(),
            error: format!("`{} --version` exited with status {status}.", bin.display()),
        };
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_bytes),
        String::from_utf8_lossy(&err_bytes)
    );
    match parse_semver_triplet(&combined) {
        Some(version) => LocalAgyProbeOutcome::Detected {
            executable: bin,
            version,
        },
        None => LocalAgyProbeOutcome::Failed {
            executable: bin.clone(),
            error: format!(
                "Could not parse version from `{} --version` output.",
                bin.display()
            ),
        },
    }
}

/// Pure read-only detection of a Windows Subsystem for Linux (WSL2) environment.
pub fn is_wsl_environment() -> bool {
    if std::env::var_os("WSL_DISTRO_NAME").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WSL_INTEROP").is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .is_some_and(|s| s.to_ascii_lowercase().contains("microsoft"))
}

/// Returns `true` for Windows DrvFs mount paths under WSL (`/mnt/<drive>` or `/mnt/<drive>/...`).
pub(crate) fn is_wsl_drvfs_path(path: &Path) -> bool {
    let norm = normalize_components(path);
    let mut comps = norm.components();
    matches!(comps.next(), Some(Component::RootDir))
        && matches!(comps.next(), Some(Component::Normal(mnt)) if mnt == OsStr::new("mnt"))
        && matches!(comps.next(), Some(Component::Normal(drive)) if {
            let s = drive.to_string_lossy();
            s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic()
        })
}

pub(crate) fn resolve_agy_executable_in_path(
    path_var: &OsStr,
    skip_wsl_drvfs: bool,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if skip_wsl_drvfs && is_wsl_drvfs_path(&dir) {
            continue;
        }
        let candidate = dir.join("agy");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn resolve_agy_executable() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("AGY_SWITCH_CLI_AGY_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        return p.is_file().then_some(p);
    }
    let path_var = std::env::var_os("PATH")?;
    resolve_agy_executable_in_path(&path_var, is_wsl_environment())
}

pub const ANTIGRAVITY_APP_DIR_ENV: &str = "AGY_SWITCH_CLI_ANTIGRAVITY_APP_DIR";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAntigravityAppProbeOutcome {
    NotFound,
    Detected { path: PathBuf, version: String },
}

fn read_json_object_bounded(path: &Path, max_bytes: u64) -> Option<serde_json::Value> {
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn extract_manifest_semver(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    let is_agy = [
        "name",
        "productName",
        "applicationName",
        "nameShort",
        "nameLong",
        "dataFolderName",
    ]
    .iter()
    .any(|key| {
        obj.get(*key)
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.to_ascii_lowercase().contains("antigravity"))
    });
    if !is_agy {
        return None;
    }
    ["antigravityVersion", "ideVersion", "version"]
        .iter()
        .find_map(|key| obj.get(*key)?.as_str().and_then(parse_semver_triplet))
}

/// Read-only, bounded ASAR reader extracting `product.json` / `package.json` from an
/// Electron `resources/app.asar` archive without executing the desktop binary.
pub(crate) fn extract_antigravity_version_from_asar(asar_path: &Path) -> Option<String> {
    const MAX_ASAR_HEADER_BYTES: u32 = 8 * 1024 * 1024;
    const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

    let mut file = fs::File::open(asar_path).ok()?;
    let meta = file.metadata().ok()?;
    let file_len = meta.len();
    if !meta.is_file() || file_len < 16 {
        return None;
    }
    let mut prefix = [0u8; 16];
    file.read_exact(&mut prefix).ok()?;
    let p1 = u32::from_le_bytes(prefix[0..4].try_into().ok()?);
    let header_size = u32::from_le_bytes(prefix[4..8].try_into().ok()?);
    let json_len = u32::from_le_bytes(prefix[12..16].try_into().ok()?);
    let data_base = 8u64.checked_add(header_size as u64)?;
    if p1 != 4
        || json_len == 0
        || json_len > MAX_ASAR_HEADER_BYTES
        || 16u64.checked_add(json_len as u64)? > data_base
        || data_base > file_len
    {
        return None;
    }

    let mut hdr_bytes = vec![0u8; json_len as usize];
    file.read_exact(&mut hdr_bytes).ok()?;
    let header_val: serde_json::Value = serde_json::from_slice(&hdr_bytes).ok()?;
    let files = header_val.get("files")?.as_object()?;

    for name in ["product.json", "package.json"] {
        let Some(entry) = files.get(name).and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(size) = entry
            .get("size")
            .and_then(|v| v.as_u64())
            .filter(|&s| s > 0 && s <= MAX_MANIFEST_BYTES)
        else {
            continue;
        };
        let rel_off = match entry.get("offset") {
            Some(serde_json::Value::String(s)) => s.parse::<u64>().ok(),
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            _ => None,
        };
        let Some(start) = rel_off.and_then(|o| data_base.checked_add(o)) else {
            continue;
        };
        if start.checked_add(size).is_none_or(|end| end > file_len)
            || file.seek(SeekFrom::Start(start)).is_err()
        {
            continue;
        }
        let mut manifest_bytes = vec![0u8; size as usize];
        if file.read_exact(&mut manifest_bytes).is_ok() {
            if let Some(ver) = serde_json::from_slice::<serde_json::Value>(&manifest_bytes)
                .ok()
                .and_then(|v| extract_manifest_semver(&v))
            {
                return Some(ver);
            }
        }
    }
    None
}

pub(crate) fn probe_antigravity_app_install_dir(install_dir: &Path) -> Option<String> {
    const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
    let resources = install_dir.join("resources");
    extract_antigravity_version_from_asar(&resources.join("app.asar")).or_else(|| {
        ["app/product.json", "app/package.json"]
            .iter()
            .find_map(|rel| {
                read_json_object_bounded(&resources.join(rel), MAX_MANIFEST_BYTES)
                    .and_then(|val| extract_manifest_semver(&val))
            })
    })
}

fn display_path_for_install_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("antigravity");
    if bin.is_file() {
        bin
    } else {
        dir.to_path_buf()
    }
}

fn parse_semver_key(ver: &str) -> Option<(u64, u64, u64)> {
    let mut parts = ver.split('.');
    let key = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(key)
}

/// Pure read-only detection of a WSL2/remote Antigravity App backend under
/// `$HOME/.antigravity-server/bin/<semver>/language_server`.
pub(crate) fn probe_antigravity_server_dir(home_dir: &Path) -> Option<(PathBuf, String)> {
    let entries = fs::read_dir(home_dir.join(".antigravity-server").join("bin")).ok()?;
    let mut best: Option<((u64, u64, u64), PathBuf, String)> = None;
    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(ver) = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_semver_triplet)
        else {
            continue;
        };
        let Some(key) = parse_semver_key(&ver) else {
            continue;
        };
        let ls_bin = dir.join("language_server");
        if ls_bin.is_file() && best.as_ref().is_none_or(|(bk, _, _)| key > *bk) {
            best = Some((key, ls_bin, ver));
        }
    }
    best.map(|(_, path, ver)| (path, ver))
}

/// Read-only, zero-subprocess detection of an installed Linux desktop Antigravity App
/// (or WSL2 `~/.antigravity-server/bin/<ver>/language_server` backend).
pub fn probe_local_antigravity_app_for_status() -> LocalAntigravityAppProbeOutcome {
    if let Some(explicit_dir) = std::env::var_os(ANTIGRAVITY_APP_DIR_ENV).filter(|v| !v.is_empty())
    {
        let dir = PathBuf::from(explicit_dir);
        return match probe_antigravity_app_install_dir(&dir) {
            Some(version) => LocalAntigravityAppProbeOutcome::Detected {
                path: display_path_for_install_dir(&dir),
                version,
            },
            None => LocalAntigravityAppProbeOutcome::NotFound,
        };
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let skip_drvfs = is_wsl_environment();
        for dir in std::env::split_paths(&path_var) {
            if skip_drvfs && is_wsl_drvfs_path(&dir) {
                continue;
            }
            let candidate = dir.join("antigravity");
            if !candidate.is_file() {
                continue;
            }
            let resolved = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            if let Some(parent) = resolved.parent() {
                if let Some(version) = probe_antigravity_app_install_dir(parent) {
                    return LocalAntigravityAppProbeOutcome::Detected {
                        path: candidate,
                        version,
                    };
                }
                if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
                    if let Some(version) =
                        parent.parent().and_then(probe_antigravity_app_install_dir)
                    {
                        return LocalAntigravityAppProbeOutcome::Detected {
                            path: candidate,
                            version,
                        };
                    }
                }
            }
        }
    }

    for fallback in [
        "/opt/Antigravity",
        "/opt/antigravity",
        "/usr/share/antigravity",
        "/usr/lib/antigravity",
    ] {
        let dir = Path::new(fallback);
        if let Some(version) = probe_antigravity_app_install_dir(dir) {
            return LocalAntigravityAppProbeOutcome::Detected {
                path: display_path_for_install_dir(dir),
                version,
            };
        }
    }

    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
    {
        if let Some((path, version)) = probe_antigravity_server_dir(&home) {
            return LocalAntigravityAppProbeOutcome::Detected { path, version };
        }
    }

    LocalAntigravityAppProbeOutcome::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file_map = serde_json::Map::new();
        let mut payload = Vec::new();
        for (name, bytes) in files {
            let offset = payload.len();
            payload.extend_from_slice(bytes);
            file_map.insert(
                (*name).to_string(),
                serde_json::json!({ "size": bytes.len(), "offset": offset.to_string() }),
            );
        }
        let header_json = serde_json::to_vec(&serde_json::json!({ "files": file_map })).unwrap();
        let json_len = header_json.len() as u32;
        let pad = (4 - (header_json.len() % 4)) % 4;
        let inner_size = 4u32 + json_len + (pad as u32);
        let header_size = 4u32 + inner_size;

        let mut out = Vec::with_capacity(8 + header_size as usize + payload.len());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&inner_size.to_le_bytes());
        out.extend_from_slice(&json_len.to_le_bytes());
        out.extend_from_slice(&header_json);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn parse_semver_triplet_and_app_probe_read_asar_and_unpacked() {
        assert_eq!(
            parse_semver_triplet("agy v1.5.17-beta"),
            Some("1.5.17".into())
        );
        assert_eq!(parse_semver_triplet("v1.2 / 2.33.0"), Some("2.33.0".into()));
        assert_eq!(parse_semver_triplet("no version 1.2 here"), None);

        let tmp = tempfile::tempdir().unwrap();
        let asar_dir = tmp.path().join("electron_asar");
        fs::create_dir_all(asar_dir.join("resources")).unwrap();
        fs::write(asar_dir.join("version"), b"44.9.1\n").unwrap();
        let pkg = br#"{"name":"antigravity","productName":"Antigravity","version":"2.33.0"}"#;
        fs::write(
            asar_dir.join("resources/app.asar"),
            build_synthetic_asar(&[("package.json", pkg)]),
        )
        .unwrap();
        assert_eq!(
            probe_antigravity_app_install_dir(&asar_dir).as_deref(),
            Some("2.33.0")
        );

        let unpacked = tmp.path().join("unpacked_ide");
        fs::create_dir_all(unpacked.join("resources/app")).unwrap();
        fs::write(
            unpacked.join("resources/app/product.json"),
            br#"{"applicationName":"antigravity","ideVersion":"1.19.4","version":"1.99.0"}"#,
        )
        .unwrap();
        assert_eq!(
            probe_antigravity_app_install_dir(&unpacked).as_deref(),
            Some("1.19.4")
        );

        let other = tmp.path().join("other_electron");
        fs::create_dir_all(other.join("resources")).unwrap();
        fs::write(
            other.join("resources/app.asar"),
            build_synthetic_asar(&[(
                "package.json",
                br#"{"name":"other-editor","version":"9.9.9"}"#,
            )]),
        )
        .unwrap();
        assert_eq!(probe_antigravity_app_install_dir(&other), None);

        let bad = tmp.path().join("corrupt_asar");
        fs::create_dir_all(bad.join("resources")).unwrap();
        fs::write(bad.join("resources/app.asar"), b"\x04\x00\x00\x00\xff").unwrap();
        assert_eq!(probe_antigravity_app_install_dir(&bad), None);
    }

    #[test]
    fn wsl_drvfs_path_filter_skips_windows_mounts_and_probes_antigravity_server_versions() {
        assert!(is_wsl_drvfs_path(Path::new("/mnt/c")));
        assert!(is_wsl_drvfs_path(Path::new("/mnt/c/Users/alice/bin")));
        assert!(is_wsl_drvfs_path(Path::new("/mnt/c/../d/bin")));
        assert!(!is_wsl_drvfs_path(Path::new("/mnt/data/bin")));
        assert!(!is_wsl_drvfs_path(Path::new("/usr/local/bin")));

        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = tmp.path().join("linux_bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let linux_agy = fake_bin.join("agy");
        fs::write(&linux_agy, b"#!/bin/sh\necho 1.5.17\n").unwrap();

        let path_val = std::env::join_paths([
            PathBuf::from("/mnt/c/Users/alice/AppData/Local/Antigravity/bin"),
            fake_bin,
        ])
        .unwrap();
        assert_eq!(
            resolve_agy_executable_in_path(&path_val, true),
            Some(linux_agy)
        );

        let home = tmp.path().join("wsl_home");
        for ver in ["2.33.0", "2.36.0"] {
            let dir = home.join(".antigravity-server/bin").join(ver);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("language_server"), b"bin").unwrap();
        }
        fs::create_dir_all(home.join(".antigravity-server/bin/9.9.9")).unwrap();
        let (path, ver) = probe_antigravity_server_dir(&home).unwrap();
        assert_eq!(ver, "2.36.0");
        assert_eq!(
            path,
            home.join(".antigravity-server/bin/2.36.0/language_server")
        );
    }
}
