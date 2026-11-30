//! HTTP fetching with scope checks, DNS safety, retries, rate limiting,
//! redirect validation, size limits and caching.

pub mod client;
pub mod redirect;
pub mod request;
pub mod response;
pub mod retry;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

use crate::core::config::Settings;
use crate::crawler::scope::ScopeSet;
use crate::storage::cache::{cache_key, is_cacheable_status};
use crate::storage::database::{CachedResponse, Database};
use crate::storage::models::{ErrorKind, ResourceKind};
use crate::transport::TransportRuntime;
use crate::transport::tls::{TlsProfile, TlsVersion};
use crate::utils::domain::{effective_port, host_from_url, resolve_and_validate};
use crate::utils::error::{ArtemisError, Result};
use crate::utils::normalize::{has_sensitive_query, normalize_url, redacted_url};
use crate::utils::time::{duration_ms, epoch_ms, parse_retry_after};

use self::client::{HostGate, SafeResolver};
use self::redirect::{RedirectTrace, is_redirect_status};
use self::request::{redact_header_value, redact_headers};
use self::response::{read_limited_body, sanitize_response_headers};
use self::retry::retry_delay;

/// A bounded GET request issued by the crawler.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub url: Url,
    pub resource_kind: ResourceKind,
    pub delay_hint: Option<Duration>,
}

impl FetchRequest {
    pub fn new(url: Url, resource_kind: ResourceKind) -> Self {
        Self {
            url,
            resource_kind,
            delay_hint: None,
        }
    }
}

/// A successful HTTP response, including redirect traces.
#[derive(Debug, Clone)]
pub struct FetchResponse {
    pub requested_url: Url,
    pub final_url: Url,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub body: Vec<u8>,
    pub body_bytes: usize,
    pub elapsed_ms: u64,
    pub from_cache: bool,
    pub truncated: bool,
    pub redirects: Vec<RedirectTrace>,
    pub request_headers: BTreeMap<String, String>,
    pub attempts: u32,
    pub resource_kind: ResourceKind,
}

/// A failed fetch after retries were exhausted or a safety check failed.
#[derive(Debug, Clone)]
pub struct FetchFailure {
    pub url: Url,
    pub kind: ErrorKind,
    pub message: String,
    pub redirects: Vec<RedirectTrace>,
    pub attempts: u32,
}

/// Shared HTTP fetcher used by all crawl workers.
pub struct Fetcher {
    /// One client per configured proxy endpoint, or a single direct client.
    http: Vec<reqwest::Client>,
    settings: Arc<Settings>,
    scopes: Arc<ScopeSet>,
    cache: Option<Arc<Database>>,
    gate: HostGate,
    base_headers: BTreeMap<String, String>,
    transport: Option<Arc<TransportRuntime>>,
}

impl Fetcher {
    pub fn new(
        settings: Arc<Settings>,
        scopes: Arc<ScopeSet>,
        cache: Option<Arc<Database>>,
        transport: Option<Arc<TransportRuntime>>,
    ) -> Result<Self> {
        let tls = transport.as_ref().map(|runtime| runtime.tls().clone());
        let mut http = Vec::new();
        match transport
            .as_ref()
            .and_then(|runtime| runtime.proxy_rotator())
        {
            Some(rotator) => {
                for endpoint in rotator.endpoints() {
                    http.push(build_client(
                        &settings,
                        tls.as_ref(),
                        Some(endpoint.url.as_str()),
                    )?);
                }
            }
            None => http.push(build_client(&settings, tls.as_ref(), None)?),
        }

        let mut base_headers = base_header_map(&settings);
        if !base_headers.contains_key("accept") {
            base_headers.insert(
                "accept".to_string(),
                "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.5"
                    .to_string(),
            );
        }
        base_headers
            .entry("user-agent".to_string())
            .or_insert_with(|| settings.user_agent.clone());

        Ok(Self {
            http,
            settings,
            scopes,
            cache,
            gate: HostGate::new(),
            base_headers,
            transport,
        })
    }

    /// Canonical base headers before per-request mutation.
    pub fn base_headers(&self) -> &BTreeMap<String, String> {
        &self.base_headers
    }

    /// Describe the active transport layer for the report.
    pub fn transport_summary(
        &self,
        sample_url: Option<&Url>,
    ) -> crate::transport::TransportSummary {
        match &self.transport {
            Some(runtime) => runtime.summary(sample_url, &self.base_headers),
            None => crate::transport::TransportSummary::default(),
        }
    }

    /// The shared transport runtime, if enabled.
    pub fn transport(&self) -> Option<&Arc<TransportRuntime>> {
        self.transport.as_ref()
    }

    fn client(&self) -> &reqwest::Client {
        let index = self
            .transport
            .as_ref()
            .and_then(|runtime| runtime.select_proxy())
            .unwrap_or(0);
        &self.http[index.min(self.http.len().saturating_sub(1))]
    }

    fn request_headers(&self) -> std::result::Result<HeaderMap, String> {
        let mut map = self.base_headers.clone();
        if let Some(runtime) = &self.transport {
            if let Some(diff) = runtime
                .mutate_headers(&map)
                .map_err(|error| error.to_string())?
            {
                map = diff.after;
            }
        }
        header_map(&map)
    }

    fn display_headers(&self) -> BTreeMap<String, String> {
        self.base_headers
            .iter()
            .map(|(name, value)| (name.clone(), redact_header_value(name, value)))
            .collect()
    }

    pub async fn fetch(
        &self,
        request: FetchRequest,
    ) -> std::result::Result<FetchResponse, FetchFailure> {
        let requested_url = request.url.clone();
        let normalized = normalize_url(&requested_url);
        let cache_allowed = self.cache.is_some()
            && self.settings.cache_enabled
            && !has_sensitive_query(&requested_url);

        if cache_allowed {
            if let Some(cache) = &self.cache {
                let key = cache_key("GET", &normalized);
                match cache.cache_get(&key, epoch_ms() as i64) {
                    Ok(Some(cached)) => {
                        if let Ok(response) = self.response_from_cache(&request, cached) {
                            return Ok(response);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::debug!(%error, "cache read failed");
                    }
                }
            }
        }

        if let Err(reason) = self.scopes.check(&requested_url) {
            return Err(FetchFailure {
                url: requested_url,
                kind: ErrorKind::Blocked,
                message: format!("scope check failed: {reason}"),
                redirects: Vec::new(),
                attempts: 0,
            });
        }
        if let Err(reason) = self.validate_network_target(&requested_url).await {
            return Err(FetchFailure {
                url: requested_url,
                kind: ErrorKind::Blocked,
                message: reason,
                redirects: Vec::new(),
                attempts: 0,
            });
        }

        let mut last_failure: Option<FetchFailure> = None;
        let mut attempts = 0_u32;
        for attempt in 0..=self.settings.max_retries {
            attempts = attempt + 1;
            match self.attempt(&request, attempt).await {
                Ok(outcome) => {
                    let retryable_status = matches!(
                        outcome.response.status,
                        408 | 425 | 429 | 500 | 502 | 503 | 504
                    );
                    if retryable_status && attempt < self.settings.max_retries {
                        let retry_after = outcome
                            .response
                            .headers
                            .get("retry-after")
                            .and_then(|value| parse_retry_after(value));
                        let delay = retry_delay(attempt, self.settings.retry_base_ms, retry_after);
                        tracing::debug!(
                            url = %redacted_url(&request.url),
                            status = outcome.response.status,
                            delay_ms = duration_ms(delay),
                            "retrying response"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }

                    let mut response = outcome.response;
                    response.attempts = attempts;
                    if cache_allowed && (200..300).contains(&response.status) && !response.truncated
                    {
                        self.write_cache(&requested_url, &normalized, &response);
                    }
                    return Ok(response);
                }
                Err(failure) => {
                    let retryable = matches!(
                        failure.kind,
                        ErrorKind::Timeout | ErrorKind::Connect | ErrorKind::Dns | ErrorKind::Other
                    );
                    last_failure = Some(failure);
                    if retryable && attempt < self.settings.max_retries {
                        let delay = retry_delay(attempt, self.settings.retry_base_ms, None);
                        tracing::debug!(
                            url = %redacted_url(&request.url),
                            delay_ms = duration_ms(delay),
                            "retrying request failure"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    break;
                }
            }
        }

        let mut failure = last_failure.unwrap_or_else(|| FetchFailure {
            url: requested_url,
            kind: ErrorKind::Other,
            message: "request failed without a recorded error".to_string(),
            redirects: Vec::new(),
            attempts,
        });
        failure.attempts = attempts;
        Err(failure)
    }

    async fn attempt(
        &self,
        request: &FetchRequest,
        _attempt: u32,
    ) -> std::result::Result<AttemptOutcome, FetchFailure> {
        let started = Instant::now();
        let mut current = request.url.clone();
        let mut redirects = Vec::new();

        loop {
            if let Err(reason) = self.scopes.check(&current) {
                return Err(FetchFailure {
                    url: current,
                    kind: ErrorKind::Blocked,
                    message: format!("scope check failed: {reason}"),
                    redirects,
                    attempts: 1,
                });
            }
            if let Err(reason) = self.validate_network_target(&current).await {
                return Err(FetchFailure {
                    url: current,
                    kind: ErrorKind::Blocked,
                    message: reason,
                    redirects,
                    attempts: 1,
                });
            }

            let origin = origin_key(&current);
            let interval = request
                .delay_hint
                .unwrap_or_else(|| self.settings.host_interval());
            self.gate.acquire(&origin, interval).await;

            let headers = match self.request_headers() {
                Ok(headers) => headers,
                Err(message) => {
                    return Err(FetchFailure {
                        url: current,
                        kind: ErrorKind::Other,
                        message: format!("failed to build request headers: {message}"),
                        redirects,
                        attempts: 1,
                    });
                }
            };

            let result = self
                .client()
                .get(current.clone())
                .headers(headers.clone())
                .timeout(self.settings.timeout())
                .send()
                .await;

            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    let message = sanitize_error(&error, &current);
                    return Err(FetchFailure {
                        url: current,
                        kind: classify_error(&error),
                        message,
                        redirects,
                        attempts: 1,
                    });
                }
            };

            let status = response.status();
            let response_headers = sanitize_response_headers(response.headers());

            if is_redirect_status(status.as_u16()) {
                if let Some(location) = response_headers.get("location") {
                    let redirected = current.join(location.trim()).ok();
                    let Some(redirected) = redirected else {
                        return self
                            .finish_response(
                                request, current, response, started, redirects, headers,
                            )
                            .await;
                    };
                    let mut target = redirected;
                    target.set_fragment(None);

                    if let Err(reason) = self.scopes.check(&target) {
                        redirects.push(RedirectTrace {
                            from: current.clone(),
                            to: target,
                            status: status.as_u16(),
                            allowed: false,
                            reason: Some(reason),
                        });
                        return self
                            .finish_response(
                                request, current, response, started, redirects, headers,
                            )
                            .await;
                    }
                    if let Err(reason) = self.validate_network_target(&target).await {
                        redirects.push(RedirectTrace {
                            from: current.clone(),
                            to: target,
                            status: status.as_u16(),
                            allowed: false,
                            reason: Some(reason),
                        });
                        return self
                            .finish_response(
                                request, current, response, started, redirects, headers,
                            )
                            .await;
                    }
                    if redirects.len() >= self.settings.max_redirects {
                        redirects.push(RedirectTrace {
                            from: current.clone(),
                            to: target,
                            status: status.as_u16(),
                            allowed: false,
                            reason: Some(format!(
                                "redirect limit of {} reached",
                                self.settings.max_redirects
                            )),
                        });
                        return self
                            .finish_response(
                                request, current, response, started, redirects, headers,
                            )
                            .await;
                    }

                    redirects.push(RedirectTrace {
                        from: current,
                        to: target.clone(),
                        status: status.as_u16(),
                        allowed: true,
                        reason: None,
                    });
                    current = target;
                    continue;
                }
            }

            return self
                .finish_response(request, current, response, started, redirects, headers)
                .await;
        }
    }

    async fn finish_response(
        &self,
        request: &FetchRequest,
        current: Url,
        response: reqwest::Response,
        started: Instant,
        redirects: Vec<RedirectTrace>,
        request_headers: HeaderMap,
    ) -> std::result::Result<AttemptOutcome, FetchFailure> {
        let status = response.status().as_u16();
        let headers = sanitize_response_headers(response.headers());
        let content_type = headers.get("content-type").cloned();
        let content_length = headers
            .get("content-length")
            .and_then(|value| value.parse::<u64>().ok());
        let final_url = response.url().clone();
        let body_result = tokio::time::timeout(
            self.settings.timeout(),
            read_limited_body(response, self.settings.max_body_bytes),
        )
        .await;
        let (body, truncated) = match body_result {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                return Err(FetchFailure {
                    url: current,
                    kind: ErrorKind::Http,
                    message: format!("failed to read response body: {error}"),
                    redirects,
                    attempts: 1,
                });
            }
            Err(_) => {
                return Err(FetchFailure {
                    url: current,
                    kind: ErrorKind::Timeout,
                    message: "timed out while reading the response body".to_string(),
                    redirects,
                    attempts: 1,
                });
            }
        };
        let body_bytes = body.len();
        Ok(AttemptOutcome {
            response: FetchResponse {
                requested_url: request.url.clone(),
                final_url,
                status,
                headers,
                content_type,
                content_length,
                body,
                body_bytes,
                elapsed_ms: duration_ms(started.elapsed()),
                from_cache: false,
                truncated,
                redirects,
                request_headers: redact_headers(&request_headers),
                attempts: 1,
                resource_kind: request.resource_kind,
            },
        })
    }

    async fn validate_network_target(&self, url: &Url) -> std::result::Result<(), String> {
        let host = host_from_url(url).ok_or_else(|| "URL has no valid host".to_string())?;
        resolve_and_validate(&host, self.settings.allow_private_network)
            .await
            .map(|_| ())
            .map_err(|error| {
                if error.starts_with("refusing") {
                    format!("network safety check failed: {error}")
                } else {
                    format!("DNS validation failed: {error}")
                }
            })
    }

    fn response_from_cache(
        &self,
        request: &FetchRequest,
        cached: CachedResponse,
    ) -> std::result::Result<FetchResponse, ()> {
        let final_url = Url::parse(&cached.final_url).map_err(|_| ())?;
        if let Err(reason) = self.scopes.check(&final_url) {
            tracing::debug!(%reason, url = %redacted_url(&final_url), "discarding out-of-scope cache entry");
            return Err(());
        }
        let mut body = cached.body;
        let mut truncated = false;
        if body.len() > self.settings.max_body_bytes {
            body.truncate(self.settings.max_body_bytes);
            truncated = true;
        }
        let content_type = cached.headers.get("content-type").cloned();
        let content_length = cached
            .headers
            .get("content-length")
            .and_then(|value| value.parse::<u64>().ok());
        let body_bytes = body.len();
        Ok(FetchResponse {
            requested_url: request.url.clone(),
            final_url,
            status: cached.status,
            headers: cached.headers,
            content_type,
            content_length,
            body,
            body_bytes,
            elapsed_ms: 0,
            from_cache: true,
            truncated,
            redirects: Vec::new(),
            request_headers: self.display_headers(),
            attempts: 0,
            resource_kind: request.resource_kind,
        })
    }

    fn write_cache(
        &self,
        requested_url: &Url,
        normalized: &crate::utils::normalize::NormalizedUrl,
        response: &FetchResponse,
    ) {
        let Some(cache) = &self.cache else {
            return;
        };
        if !is_cacheable_status(response.status) {
            return;
        }
        let cached = CachedResponse {
            final_url: response.final_url.to_string(),
            status: response.status,
            headers: response.headers.clone(),
            body: response.body.clone(),
            fetched_at: epoch_ms() as i64,
        };
        let key = cache_key("GET", normalized);
        if let Err(error) = cache.cache_put(
            &key,
            &redacted_url(requested_url),
            &cached,
            self.settings.cache_ttl_secs,
        ) {
            tracing::debug!(%error, "cache write failed");
        }
    }
}

struct AttemptOutcome {
    response: FetchResponse,
}

fn build_client(
    settings: &Settings,
    tls: Option<&TlsProfile>,
    proxy: Option<&str>,
) -> Result<reqwest::Client> {
    let resolver = SafeResolver::new(settings.allow_private_network);
    let mut builder = reqwest::Client::builder()
        .user_agent(settings.user_agent.clone())
        .connect_timeout(settings.connect_timeout())
        .timeout(settings.timeout())
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(settings.concurrency)
        .dns_resolver(Arc::new(resolver));

    if let Some(profile) = tls {
        if profile.http1_only {
            builder = builder.http1_only();
        }
        if let Some(min) = profile.min_version {
            builder = builder.min_tls_version(tls_version(min));
        }
        if let Some(max) = profile.max_version {
            builder = builder.max_tls_version(tls_version(max));
        }
    }

    if let Ok(value) = std::env::var("ARTEMIS_HTTP2") {
        if value == "0" {
            builder = builder.http1_only();
        }
    }

    builder = match proxy {
        Some(url) => {
            let proxy = reqwest::Proxy::all(url).map_err(|error| {
                ArtemisError::Config(format!(
                    "failed to configure proxy '{}': {error}",
                    crate::transport::proxy::ProxyEndpoint::parse(url)
                        .map(|endpoint| endpoint.display())
                        .unwrap_or_else(|_| "invalid endpoint".to_string())
                ))
            })?;
            builder.proxy(proxy)
        }
        // Ignore ambient HTTP_PROXY/HTTPS_PROXY variables unless configured.
        None => builder.no_proxy(),
    };

    builder
        .build()
        .map_err(|error| ArtemisError::Config(format!("failed to build HTTP client: {error}")))
}

fn tls_version(version: TlsVersion) -> reqwest::tls::Version {
    match version {
        TlsVersion::Tls12 => reqwest::tls::Version::TLS_1_2,
        TlsVersion::Tls13 => reqwest::tls::Version::TLS_1_3,
    }
}

fn base_header_map(settings: &Settings) -> BTreeMap<String, String> {
    settings
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect()
}

fn header_map(map: &BTreeMap<String, String>) -> std::result::Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    for (name, value) in map {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid header name '{name}': {error}"))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|error| format!("invalid value for header '{name}': {error}"))?;
        headers.insert(header_name, header_value);
    }
    Ok(headers)
}

fn origin_key(url: &Url) -> String {
    format!(
        "{}|{}|{}",
        url.scheme(),
        url.host_str().unwrap_or(""),
        effective_port(url).unwrap_or(0)
    )
}

fn classify_error(error: &reqwest::Error) -> ErrorKind {
    if error.is_timeout() {
        return ErrorKind::Timeout;
    }
    if error.is_connect() {
        let text = error.to_string().to_ascii_lowercase();
        if text.contains("certificate") || text.contains("tls") {
            return ErrorKind::Tls;
        }
        return ErrorKind::Connect;
    }
    if error.is_body() || error.is_decode() {
        return ErrorKind::Http;
    }
    if error.is_request() {
        return ErrorKind::Other;
    }
    ErrorKind::Other
}

fn sanitize_error(error: &reqwest::Error, url: &Url) -> String {
    let raw = format!("{error}");
    raw.replace(url.as_str(), &redacted_url(url))
}
