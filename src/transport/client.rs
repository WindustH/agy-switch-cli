use crate::error::{CliError, CliResult};
use crate::transport::proxy::ProxyMode;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutClass {
    StandardApi,
    OAuthToken,
}

impl TimeoutClass {
    pub fn total_timeout(self) -> Duration {
        match self {
            Self::StandardApi => Duration::from_secs(15),
            Self::OAuthToken => Duration::from_secs(30),
        }
    }
}

#[derive(Clone)]
pub enum RequestBody {
    Empty,
    Form(Vec<(String, String)>),
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "Empty"),
            Self::Form(pairs) => {
                let keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
                f.debug_struct("Form").field("keys", &keys).finish()
            }
        }
    }
}

#[derive(Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: RequestBody,
    pub timeout_class: TimeoutClass,
}

pub fn redact_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_query_or_frag = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    redact_inline_url_userinfo(no_query_or_frag)
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("proxy-authorization")
                    || k.eq_ignore_ascii_case("cookie")
                    || k.eq_ignore_ascii_case("set-cookie")
                    || k.eq_ignore_ascii_case("x-goog-api-key")
                {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &redact_url_for_debug(&self.url))
            .field("headers", &safe_headers)
            .field("body", &self.body)
            .field("timeout_class", &self.timeout_class)
            .finish()
    }
}

impl HttpRequest {
    pub fn get(url: impl Into<String>, timeout_class: TimeoutClass) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            body: RequestBody::Empty,
            timeout_class,
        }
    }

    pub fn post_form(
        url: impl Into<String>,
        form: Vec<(String, String)>,
        timeout_class: TimeoutClass,
    ) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            body: RequestBody::Form(form),
            timeout_class,
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_bearer_auth(self, access_token: &str) -> Self {
        self.with_header("Authorization", format!("Bearer {access_token}"))
    }
}

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.get(&lower).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct TransportError {
    pub message: String,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait HttpTransport: Send + Sync {
    fn execute<'a>(
        &'a self,
        req: HttpRequest,
    ) -> BoxFuture<'a, Result<HttpResponse, TransportError>>;
}

/// Production `reqwest` (`rustls-tls-native-roots` + `socks`) HTTP transport.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn build(proxy_mode: ProxyMode) -> CliResult<Self> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .tls_built_in_native_certs(true)
            .no_proxy();

        match &proxy_mode {
            ProxyMode::Direct => {}
            ProxyMode::Explicit {
                proxy_url,
                no_proxy,
            } => {
                let mut p = reqwest::Proxy::all(proxy_url).map_err(|e| {
                    CliError::usage(format!(
                        "Invalid proxy configuration: {}",
                        sanitize_reqwest_error(&e)
                    ))
                })?;
                if let Some(ref np) = no_proxy {
                    p = p.no_proxy(reqwest::NoProxy::from_string(np));
                }
                builder = builder.proxy(p);
            }
            ProxyMode::FromEnv {
                https_proxy,
                http_proxy,
                all_proxy,
                no_proxy,
            } => {
                let np = no_proxy.as_deref().and_then(reqwest::NoProxy::from_string);
                if let Some(ref hp) = https_proxy {
                    let p = reqwest::Proxy::https(hp)
                        .map_err(|e| {
                            CliError::usage(format!(
                                "Invalid HTTPS_PROXY: {}",
                                sanitize_reqwest_error(&e)
                            ))
                        })?
                        .no_proxy(np.clone());
                    builder = builder.proxy(p);
                }
                if let Some(ref hp) = http_proxy {
                    let p = reqwest::Proxy::http(hp)
                        .map_err(|e| {
                            CliError::usage(format!(
                                "Invalid HTTP_PROXY: {}",
                                sanitize_reqwest_error(&e)
                            ))
                        })?
                        .no_proxy(np.clone());
                    builder = builder.proxy(p);
                }
                if let Some(ref ap) = all_proxy {
                    let p = reqwest::Proxy::all(ap)
                        .map_err(|e| {
                            CliError::usage(format!(
                                "Invalid ALL_PROXY: {}",
                                sanitize_reqwest_error(&e)
                            ))
                        })?
                        .no_proxy(np);
                    builder = builder.proxy(p);
                }
            }
        }

        let client = builder.build().map_err(|e| {
            CliError::io(
                "http_client_init_failed",
                format!(
                    "Cannot initialize HTTP client: {}",
                    sanitize_reqwest_error(&e)
                ),
            )
        })?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn execute<'a>(
        &'a self,
        req: HttpRequest,
    ) -> BoxFuture<'a, Result<HttpResponse, TransportError>> {
        Box::pin(async move {
            let mut rb = match req.method {
                HttpMethod::Get => self.client.get(&req.url),
                HttpMethod::Post => self.client.post(&req.url),
            }
            .timeout(req.timeout_class.total_timeout());

            for (k, v) in &req.headers {
                rb = rb.header(k, v);
            }
            if let RequestBody::Form(ref pairs) = req.body {
                rb = rb.form(pairs);
            }

            let resp = rb.send().await.map_err(|e| TransportError {
                message: sanitize_reqwest_error(&e),
            })?;

            let status = resp.status().as_u16();
            let mut headers = HashMap::new();
            for (k, v) in resp.headers() {
                if let Ok(val_str) = v.to_str() {
                    headers.insert(k.as_str().to_ascii_lowercase(), val_str.to_string());
                }
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| TransportError {
                    message: sanitize_reqwest_error(&e),
                })?
                .to_vec();

            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    let mut base = err.to_string();
    if let Some(url) = err.url() {
        let mut clean = url.clone();
        clean.set_query(None);
        clean.set_fragment(None);
        if !clean.username().is_empty() || clean.password().is_some() {
            let _ = clean.set_username("REDACTED");
            let _ = clean.set_password(None);
        }
        if clean.as_str() != url.as_str() {
            base = base.replace(url.as_str(), clean.as_str());
        }
    }
    redact_inline_url_userinfo(&base)
}

fn redact_inline_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_sep) = rest.find("://") {
        let after_scheme_idx = scheme_sep + 3;
        out.push_str(&rest[..after_scheme_idx]);
        let after_scheme = &rest[after_scheme_idx..];
        let authority_end = after_scheme
            .find(['/', '?', '#', ' ', ')', '\'', '"'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some((_, host_part)) = authority.rsplit_once('@') {
            out.push_str("REDACTED@");
            out.push_str(host_part);
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[authority_end..];
    }
    out.push_str(rest);
    out
}
