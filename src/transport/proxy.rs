//! Explicit proxy routing.
//!
//! Proxy selection is kept separate from the HTTP client: a [`ProxyProvider`]
//! only decides *which* endpoint is used, while the fetcher builds one client
//! per configured endpoint. Endpoints always come from the caller's
//! configuration; ARTEMIS never scrapes or discovers proxies on its own.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProxyError {
    #[error("proxy endpoint must not be empty")]
    Empty,
    #[error("invalid proxy URL '{value}': {reason}")]
    InvalidUrl { value: String, reason: String },
    #[error("unsupported proxy scheme '{scheme}'; expected http, https, socks5 or socks5h")]
    UnsupportedScheme { scheme: String },
    #[error("proxy endpoint '{value}' has no host")]
    MissingHost { value: String },
}

/// Transport family of a proxy endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Http,
    Https,
    Socks5,
    Socks5h,
}

impl ProxyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }

    fn from_scheme(scheme: &str) -> Option<Self> {
        match scheme {
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            "socks5" => Some(Self::Socks5),
            "socks5h" => Some(Self::Socks5h),
            _ => None,
        }
    }
}

/// A single explicitly configured proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    /// Canonical URL passed to the HTTP backend.
    pub url: String,
    pub kind: ProxyKind,
    /// Whether credentials were supplied in the URL.
    pub authenticated: bool,
}

impl ProxyEndpoint {
    /// Parse and validate a proxy URL. Credentials embedded in the URL are
    /// preserved for the backend but never shown in summaries.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ProxyError::Empty);
        }
        if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(ProxyError::InvalidUrl {
                value: redacted_proxy(raw),
                reason: "endpoint contains whitespace or control characters".to_string(),
            });
        }
        let url = Url::parse(raw).map_err(|error| ProxyError::InvalidUrl {
            value: redacted_proxy(raw),
            reason: error.to_string(),
        })?;
        let kind =
            ProxyKind::from_scheme(url.scheme()).ok_or_else(|| ProxyError::UnsupportedScheme {
                scheme: url.scheme().to_string(),
            })?;
        if url.host_str().is_none_or(str::is_empty) {
            return Err(ProxyError::MissingHost {
                value: redacted_proxy(raw),
            });
        }
        let authenticated = !url.username().is_empty() || url.password().is_some();
        Ok(Self {
            url: url.to_string(),
            kind,
            authenticated,
        })
    }

    /// A display form with credentials removed.
    pub fn display(&self) -> String {
        redacted_proxy(&self.url)
    }
}

/// How the caller wants endpoints distributed across requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RotationStrategy {
    /// Always use the first endpoint.
    #[default]
    Sticky,
    /// Cycle through endpoints in order.
    RoundRobin,
    /// Pick an endpoint uniformly at random.
    Random,
}

impl RotationStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sticky => "sticky",
            Self::RoundRobin => "round-robin",
            Self::Random => "random",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sticky" | "first" => Ok(Self::Sticky),
            "round-robin" | "round_robin" | "rr" => Ok(Self::RoundRobin),
            "random" => Ok(Self::Random),
            other => Err(format!(
                "unknown proxy rotation '{other}'; expected sticky, round-robin or random"
            )),
        }
    }
}

/// Decides which configured endpoint a request should use.
///
/// Implementations must be cheap, thread-safe and side-effect free apart from
/// their own rotation cursor.
pub trait ProxyProvider: Send + Sync {
    /// Return an index in `0..count`, or `None` to request the direct client.
    fn select(&self, count: usize) -> Option<usize>;

    /// Human-readable strategy name used in reports.
    fn label(&self) -> &'static str;
}

/// Always selects the first endpoint.
#[derive(Debug, Default)]
pub struct StickyProvider;

impl ProxyProvider for StickyProvider {
    fn select(&self, count: usize) -> Option<usize> {
        (count > 0).then_some(0)
    }

    fn label(&self) -> &'static str {
        "sticky"
    }
}

/// Cycles through endpoints in declaration order.
#[derive(Debug, Default)]
pub struct RoundRobinProvider {
    cursor: AtomicUsize,
}

impl ProxyProvider for RoundRobinProvider {
    fn select(&self, count: usize) -> Option<usize> {
        (count > 0).then(|| self.cursor.fetch_add(1, Ordering::Relaxed) % count)
    }

    fn label(&self) -> &'static str {
        "round-robin"
    }
}

/// Chooses an endpoint uniformly at random.
#[derive(Debug, Default)]
pub struct RandomProvider;

impl ProxyProvider for RandomProvider {
    fn select(&self, count: usize) -> Option<usize> {
        (count > 0).then(|| rand::random::<u32>() as usize % count)
    }

    fn label(&self) -> &'static str {
        "random"
    }
}

pub fn provider_for(strategy: RotationStrategy) -> Box<dyn ProxyProvider> {
    match strategy {
        RotationStrategy::Sticky => Box::new(StickyProvider),
        RotationStrategy::RoundRobin => Box::new(RoundRobinProvider::default()),
        RotationStrategy::Random => Box::new(RandomProvider),
    }
}

/// A validated endpoint list paired with a selection strategy.
pub struct ProxyRotator {
    endpoints: Vec<ProxyEndpoint>,
    provider: Box<dyn ProxyProvider>,
}

impl ProxyRotator {
    pub fn new(
        endpoints: Vec<ProxyEndpoint>,
        strategy: RotationStrategy,
    ) -> Result<Option<Self>, ProxyError> {
        if endpoints.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            endpoints,
            provider: provider_for(strategy),
        }))
    }

    pub fn endpoints(&self) -> &[ProxyEndpoint] {
        &self.endpoints
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn strategy(&self) -> &'static str {
        self.provider.label()
    }

    /// Select the endpoint index for the next request.
    pub fn select(&self) -> Option<usize> {
        let index = self.provider.select(self.endpoints.len())?;
        (index < self.endpoints.len()).then_some(index)
    }
}

impl std::fmt::Debug for ProxyRotator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRotator")
            .field("endpoints", &self.endpoints.len())
            .field("strategy", &self.strategy())
            .finish()
    }
}

/// Whether `endpoint` is already present in `existing` (URL comparison).
pub fn proxy_endpoint_duplicate(existing: &[ProxyEndpoint], endpoint: &ProxyEndpoint) -> bool {
    existing.iter().any(|item| item.url == endpoint.url)
}

fn redacted_proxy(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut url) => {
            if !url.username().is_empty() || url.password().is_some() {
                let _ = url.set_username("redacted");
                let _ = url.set_password(Some("redacted"));
            }
            url.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_proxy_schemes() {
        let http = ProxyEndpoint::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(http.kind, ProxyKind::Http);
        assert!(!http.authenticated);

        let socks = ProxyEndpoint::parse("socks5h://127.0.0.1:1080").unwrap();
        assert_eq!(socks.kind, ProxyKind::Socks5h);

        let auth = ProxyEndpoint::parse("http://user:pass@127.0.0.1:8080").unwrap();
        assert!(auth.authenticated);
        assert!(!auth.display().contains("pass"));
    }

    #[test]
    fn rejects_unsupported_or_malformed_endpoints() {
        assert!(ProxyEndpoint::parse("").is_err());
        assert!(ProxyEndpoint::parse("ftp://127.0.0.1:21").is_err());
        assert!(ProxyEndpoint::parse("http://").is_err());
        assert!(ProxyEndpoint::parse("http://127.0.0.1:8080 extra").is_err());
    }

    #[test]
    fn round_robin_cycles_and_wraps() {
        let rotator = ProxyRotator::new(
            vec![
                ProxyEndpoint::parse("http://127.0.0.1:8080").unwrap(),
                ProxyEndpoint::parse("http://127.0.0.1:8081").unwrap(),
            ],
            RotationStrategy::RoundRobin,
        )
        .unwrap()
        .unwrap();

        let picks = (0..5)
            .map(|_| rotator.select().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(picks, vec![0, 1, 0, 1, 0]);
        assert_eq!(rotator.strategy(), "round-robin");
    }

    #[test]
    fn sticky_provider_selects_first_endpoint() {
        let rotator = ProxyRotator::new(
            vec![ProxyEndpoint::parse("socks5://127.0.0.1:9050").unwrap()],
            RotationStrategy::Sticky,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rotator.select(), Some(0));
    }
}
