use crate::domain::config::{redact_proxy_url_for_debug, NetworkConfig};
use crate::error::{CliError, CliResult};
use std::fmt;
use url::Url;

const LOOPBACK_BYPASS: &str = "127.0.0.0/8,127.0.0.1,localhost,::1";
const PROXY_ENV_VARS: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Parsed headless proxy routing configuration.
#[derive(Clone, PartialEq, Eq)]
pub enum ProxyMode {
    /// Force direct connection, ignoring all proxy env vars.
    Direct,
    /// Explicit proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`) + `NO_PROXY` rules.
    Explicit {
        proxy_url: String,
        no_proxy: Option<String>,
    },
    /// Ambient Linux proxy environment variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`).
    FromEnv {
        https_proxy: Option<String>,
        http_proxy: Option<String>,
        all_proxy: Option<String>,
        no_proxy: Option<String>,
    },
}

impl fmt::Debug for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => write!(f, "Direct"),
            Self::Explicit {
                proxy_url,
                no_proxy,
            } => f
                .debug_struct("Explicit")
                .field("proxy_url", &redact_proxy_url_for_debug(proxy_url))
                .field("no_proxy", no_proxy)
                .finish(),
            Self::FromEnv {
                https_proxy,
                http_proxy,
                all_proxy,
                no_proxy,
            } => f
                .debug_struct("FromEnv")
                .field(
                    "https_proxy",
                    &https_proxy.as_deref().map(redact_proxy_url_for_debug),
                )
                .field(
                    "http_proxy",
                    &http_proxy.as_deref().map(redact_proxy_url_for_debug),
                )
                .field(
                    "all_proxy",
                    &all_proxy.as_deref().map(redact_proxy_url_for_debug),
                )
                .field("no_proxy", no_proxy)
                .finish(),
        }
    }
}

enum ExplicitProxyChoice {
    None,
    Direct,
    Url(String),
}

fn resolve_explicit_proxy_choice(
    cli_proxy: Option<&str>,
    network_cfg: Option<&NetworkConfig>,
) -> CliResult<ExplicitProxyChoice> {
    let env_override = std::env::var("AGY_SWITCH_CLI_PROXY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg_proxy = network_cfg
        .and_then(|c| c.proxy_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cli_clean = cli_proxy.map(str::trim).filter(|s| !s.is_empty());

    let choice = if let Some(c) = cli_clean {
        Some((c, "`--proxy`"))
    } else if let Some(ref e) = env_override {
        Some((e.as_str(), "`AGY_SWITCH_CLI_PROXY`"))
    } else {
        cfg_proxy.map(|c| (c, "`config.json` (`network.proxy_url`)"))
    };

    let Some((spec, source_name)) = choice else {
        return Ok(ExplicitProxyChoice::None);
    };
    if is_direct_keyword(spec) {
        return Ok(ExplicitProxyChoice::Direct);
    }
    let normalized = normalize_proxy_url(spec);
    validate_proxy_url_for_source(&normalized, Some(source_name))?;
    Ok(ExplicitProxyChoice::Url(normalized))
}

fn trimmed_cfg_no_proxy(network_cfg: Option<&NetworkConfig>) -> Option<&str> {
    network_cfg
        .and_then(|c| c.no_proxy.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

impl ProxyMode {
    /// Resolve proxy mode and collect secret-free warnings (containing only literal environment
    /// variable names) when malformed ambient proxy variables are ignored.
    pub fn resolve_with_config_and_warnings(
        cli_proxy: Option<&str>,
        network_cfg: Option<&NetworkConfig>,
    ) -> CliResult<(Self, Vec<String>)> {
        let cfg_no_proxy = trimmed_cfg_no_proxy(network_cfg);
        let raw_no_proxy = first_non_empty_env(&["NO_PROXY", "no_proxy"]).map(|(_, v)| v);
        let merged_no_proxy = Some(merge_no_proxy_sources(
            cfg_no_proxy,
            raw_no_proxy.as_deref(),
        ));

        match resolve_explicit_proxy_choice(cli_proxy, network_cfg)? {
            ExplicitProxyChoice::Direct => return Ok((Self::Direct, Vec::new())),
            ExplicitProxyChoice::Url(proxy_url) => {
                return Ok((
                    Self::Explicit {
                        proxy_url,
                        no_proxy: merged_no_proxy,
                    },
                    Vec::new(),
                ));
            }
            ExplicitProxyChoice::None => {}
        }

        let mut warnings = Vec::new();
        let https_proxy = resolve_ambient_proxy_env(&["HTTPS_PROXY", "https_proxy"], &mut warnings);
        let http_proxy = resolve_ambient_proxy_env(&["HTTP_PROXY", "http_proxy"], &mut warnings);
        let all_proxy = resolve_ambient_proxy_env(&["ALL_PROXY", "all_proxy"], &mut warnings);

        if https_proxy.is_none() && http_proxy.is_none() && all_proxy.is_none() {
            return Ok((Self::Direct, warnings));
        }
        Ok((
            Self::FromEnv {
                https_proxy,
                http_proxy,
                all_proxy,
                no_proxy: merged_no_proxy,
            },
            warnings,
        ))
    }
}

fn is_direct_keyword(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("direct") || raw.eq_ignore_ascii_case("none")
}

/// Normalize documented proxy shorthands into canonical `reqwest`-compatible URLs:
/// - Maps `socks://` alias to `socks5h://` (remote DNS over SOCKS5);
/// - Prepends `http://` to scheme-less `host:port` / `[::1]:port` specifications.
pub fn normalize_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_direct_keyword(trimmed) {
        return trimmed.to_string();
    }
    if let Some(idx) = trimmed.find("://") {
        let (scheme, rest) = (&trimmed[..idx + 3], &trimmed[idx + 3..]);
        if scheme.eq_ignore_ascii_case("socks://") {
            return format!("socks5h://{rest}");
        }
        return trimmed.to_string();
    }
    let candidate = trimmed.trim_end_matches('/');
    if !candidate.contains(['/', '?', '#']) {
        if let Some((host_or_auth, port_str)) = candidate.rsplit_once(':') {
            if !host_or_auth.is_empty() && port_str.parse::<u16>().is_ok_and(|p| p > 0) {
                return format!("http://{candidate}");
            }
        }
    }
    trimmed.to_string()
}

fn resolve_ambient_proxy_env(names: &[&'static str], warnings: &mut Vec<String>) -> Option<String> {
    let (var_name, raw_val) = first_non_empty_env(names)?;
    if raw_val.is_empty() || is_direct_keyword(&raw_val) {
        return None;
    }
    let normalized = normalize_proxy_url(&raw_val);
    match validate_proxy_url(&normalized) {
        Ok(_) => Some(normalized),
        Err(_) => {
            tracing::warn!(
                env_var = var_name,
                "Ignoring unsupported or malformed proxy URL in ambient environment variable"
            );
            warnings.push(format!(
                "Ignored unsupported or malformed proxy URL in `{var_name}` environment variable."
            ));
            None
        }
    }
}

pub fn validate_proxy_url(raw: &str) -> CliResult<Url> {
    validate_proxy_url_for_source(raw, None)
}

fn validate_proxy_url_for_source(raw: &str, source_name: Option<&str>) -> CliResult<Url> {
    let ctx = source_name.map(|s| format!(" in {s}")).unwrap_or_default();
    let parsed = Url::parse(raw.trim()).map_err(|_| {
        CliError::usage(format!(
            "Invalid proxy URL format{ctx}. Supported formats: http://host:port, https://host:port, socks5://host:port, socks5h://host:port, host:port, or `direct`."
        ))
    })?;
    match parsed.scheme() {
        "http" | "https" | "socks5" | "socks5h" => {}
        _ => {
            return Err(CliError::usage(format!(
                "Unsupported proxy scheme{ctx}. Supported schemes: http, https, socks5, socks5h (or socks), or `direct`."
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(CliError::usage(format!(
            "Proxy URL{ctx} is missing a host."
        )));
    }
    Ok(parsed)
}

pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn merge_no_proxy_sources(cfg_no_proxy: Option<&str>, env_no_proxy: Option<&str>) -> String {
    let mut parts = Vec::with_capacity(3);
    if let Some(c) = cfg_no_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(c);
    }
    if let Some(e) = env_no_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(e);
    }
    parts.push(LOOPBACK_BYPASS);
    parts.join(",")
}

fn first_non_empty_env<'a>(names: &'a [&'a str]) -> Option<(&'a str, String)> {
    for &name in names {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((name, trimmed.to_string()));
            }
        }
    }
    None
}

/// Resolved proxy environment directive applied when invoking `agy -p "/usage"`.
#[derive(Clone, PartialEq, Eq)]
pub enum SubprocessProxyOverride {
    Inherit {
        no_proxy: Option<String>,
    },
    Direct,
    Explicit {
        proxy_url: String,
        no_proxy: Option<String>,
    },
}

impl fmt::Debug for SubprocessProxyOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inherit { no_proxy } => f
                .debug_struct("Inherit")
                .field("no_proxy", no_proxy)
                .finish(),
            Self::Direct => write!(f, "Direct"),
            Self::Explicit {
                proxy_url,
                no_proxy,
            } => f
                .debug_struct("Explicit")
                .field("proxy_url", &redact_proxy_url_for_debug(proxy_url))
                .field("no_proxy", no_proxy)
                .finish(),
        }
    }
}

impl SubprocessProxyOverride {
    pub fn resolve(
        cli_proxy: Option<&str>,
        network_cfg: Option<&NetworkConfig>,
    ) -> CliResult<Self> {
        let cfg_no_proxy = trimmed_cfg_no_proxy(network_cfg);
        let raw_no_proxy = first_non_empty_env(&["NO_PROXY", "no_proxy"]).map(|(_, v)| v);
        match resolve_explicit_proxy_choice(cli_proxy, network_cfg)? {
            ExplicitProxyChoice::Direct => Ok(Self::Direct),
            ExplicitProxyChoice::Url(proxy_url) => Ok(Self::Explicit {
                proxy_url,
                no_proxy: Some(merge_no_proxy_sources(
                    cfg_no_proxy,
                    raw_no_proxy.as_deref(),
                )),
            }),
            ExplicitProxyChoice::None => Ok(Self::Inherit {
                no_proxy: cfg_no_proxy
                    .map(|c| merge_no_proxy_sources(Some(c), raw_no_proxy.as_deref())),
            }),
        }
    }

    pub fn apply_to_tokio_command(&self, cmd: &mut tokio::process::Command) {
        match self {
            Self::Inherit { no_proxy } => {
                if let Some(ref np) = no_proxy {
                    cmd.env("NO_PROXY", np).env("no_proxy", np);
                }
            }
            Self::Direct => {
                for var in PROXY_ENV_VARS {
                    cmd.env_remove(var);
                }
            }
            Self::Explicit {
                proxy_url,
                no_proxy,
            } => {
                for var in PROXY_ENV_VARS {
                    cmd.env(var, proxy_url);
                }
                if let Some(ref np) = no_proxy {
                    cmd.env("NO_PROXY", np).env("no_proxy", np);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_schemes_loopback_and_normalizes_documented_shorthands() {
        assert!(validate_proxy_url("socks5h://127.0.0.1:1080").is_ok());
        assert!(validate_proxy_url("socks5://proxy.example.com:1080").is_ok());
        assert!(validate_proxy_url("http://proxy.example.com:8080").is_ok());
        assert!(validate_proxy_url("https://proxy.example.com:8443").is_ok());
        assert!(validate_proxy_url("ftp://proxy.example.com:21").is_err());

        assert!(is_loopback_url(
            &Url::parse("http://127.0.0.1:43210/cb").unwrap()
        ));
        assert!(is_loopback_url(
            &Url::parse("http://localhost:8080/cb").unwrap()
        ));
        assert!(is_loopback_url(
            &Url::parse("http://[::1]:8080/cb").unwrap()
        ));
        assert!(!is_loopback_url(
            &Url::parse("https://oauth2.googleapis.com/token").unwrap()
        ));
        assert!(!is_loopback_url(
            &Url::parse("http://127.attacker.invalid/cb").unwrap()
        ));

        assert_eq!(
            normalize_proxy_url("127.0.0.1:2080"),
            "http://127.0.0.1:2080"
        );
        assert_eq!(
            normalize_proxy_url("localhost:2080"),
            "http://localhost:2080"
        );
        assert_eq!(normalize_proxy_url("[::1]:2080"), "http://[::1]:2080");
        assert_eq!(
            normalize_proxy_url("socks://127.0.0.1:2080"),
            "socks5h://127.0.0.1:2080"
        );

        assert!(ProxyMode::resolve_with_config_and_warnings(Some("directt"), None).is_err());
        assert!(
            ProxyMode::resolve_with_config_and_warnings(Some("ftp://127.0.0.1:21"), None).is_err()
        );
        assert_eq!(
            SubprocessProxyOverride::resolve(Some("direct"), None).unwrap(),
            SubprocessProxyOverride::Direct
        );
        let cfg = NetworkConfig {
            proxy_url: Some("127.0.0.1:7890".into()),
            no_proxy: Some("corp.internal".into()),
        };
        let resolved = SubprocessProxyOverride::resolve(None, Some(&cfg)).unwrap();
        match resolved {
            SubprocessProxyOverride::Explicit {
                proxy_url,
                no_proxy,
            } => {
                assert_eq!(proxy_url, "http://127.0.0.1:7890");
                assert!(no_proxy.unwrap().contains("corp.internal"));
            }
            SubprocessProxyOverride::Direct => {
                assert!(std::env::var("AGY_SWITCH_CLI_PROXY")
                    .ok()
                    .is_some_and(|v| v.eq_ignore_ascii_case("direct")));
            }
            other => panic!("unexpected subprocess proxy override: {other:?}"),
        }
    }
}
