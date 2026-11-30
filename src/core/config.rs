use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::storage::models::ScopeMode;
use crate::utils::error::{ArtemisError, Result};

pub const DEFAULT_USER_AGENT: &str = concat!(
    "artemis/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/JailaniGans/artemis)"
);

/// Which discovery sources are enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySources {
    /// Parse HTML pages and follow same-scope hyperlinks.
    pub html: bool,
    /// Extract links, canonical URLs, redirects and related references.
    pub links: bool,
    /// Extract forms and their field names without submitting anything.
    pub forms: bool,
    /// Statically analyze inline and external JavaScript.
    pub javascript: bool,
    /// Fetch and respect robots.txt.
    pub robots: bool,
    /// Parse sitemaps advertised by robots.txt or linked from pages.
    pub sitemap: bool,
    /// Parse OpenAPI/Swagger documents that are explicitly linked.
    pub openapi: bool,
    /// Extract page metadata and technology fingerprints.
    pub metadata: bool,
}

impl Default for DiscoverySources {
    fn default() -> Self {
        Self {
            html: true,
            links: true,
            forms: true,
            javascript: true,
            robots: true,
            sitemap: true,
            openapi: true,
            metadata: true,
        }
    }
}

impl DiscoverySources {
    /// Parse a comma-separated `--discover` value.
    pub fn parse_list(value: &str) -> std::result::Result<Self, String> {
        let mut sources = Self {
            html: false,
            links: false,
            forms: false,
            javascript: false,
            robots: false,
            sitemap: false,
            openapi: false,
            metadata: false,
        };

        for raw in value.split(',') {
            let item = raw.trim().to_ascii_lowercase();
            if item.is_empty() {
                continue;
            }
            match item.as_str() {
                "all" => sources = Self::default(),
                "none" => sources = sources_with_all(false),
                "html" => sources.html = true,
                "links" | "link" => {
                    sources.links = true;
                    sources.html = true;
                }
                "forms" | "form" => {
                    sources.forms = true;
                    sources.html = true;
                }
                "js" | "javascript" | "scripts" => {
                    sources.javascript = true;
                    sources.html = true;
                }
                "robots" => sources.robots = true,
                "sitemap" | "sitemaps" => {
                    sources.sitemap = true;
                    sources.html = true;
                }
                "openapi" | "swagger" => {
                    sources.openapi = true;
                    sources.html = true;
                }
                "metadata" | "meta" => {
                    sources.metadata = true;
                    sources.html = true;
                }
                other => {
                    return Err(format!(
                        "unknown discovery source '{other}'; expected html, links, forms, javascript, robots, sitemap, openapi, metadata, all or none"
                    ));
                }
            }
        }

        if sources == sources_with_all(false) {
            return Err("--discover must enable at least one source".to_string());
        }
        Ok(sources)
    }

    pub fn any(&self) -> bool {
        self.html
            || self.links
            || self.forms
            || self.javascript
            || self.robots
            || self.sitemap
            || self.openapi
            || self.metadata
    }

    /// Whether HTML needs to be parsed to satisfy any enabled source.
    pub fn needs_html_parse(&self) -> bool {
        self.html
            || self.links
            || self.forms
            || self.javascript
            || self.metadata
            || self.openapi
            || self.sitemap
    }

    pub fn labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        if self.html {
            labels.push("html");
        }
        if self.links {
            labels.push("links");
        }
        if self.forms {
            labels.push("forms");
        }
        if self.javascript {
            labels.push("javascript");
        }
        if self.robots {
            labels.push("robots");
        }
        if self.sitemap {
            labels.push("sitemap");
        }
        if self.openapi {
            labels.push("openapi");
        }
        if self.metadata {
            labels.push("metadata");
        }
        labels
    }
}

fn sources_with_all(value: bool) -> DiscoverySources {
    DiscoverySources {
        html: value,
        links: value,
        forms: value,
        javascript: value,
        robots: value,
        sitemap: value,
        openapi: value,
        metadata: value,
    }
}

/// Runtime configuration for a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    // Network and resource limits.
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub requests_per_second: f64,
    pub max_retries: u32,
    pub retry_base_ms: u64,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub max_total_bytes: u64,
    pub max_url_length: usize,

    // Crawl limits.
    pub max_urls: usize,
    pub max_pages: usize,
    pub max_depth: u16,
    pub max_js_files: usize,
    pub max_sitemaps: usize,
    pub max_openapi_documents: usize,
    pub max_js_findings: usize,

    // Scope.
    pub scope: ScopeMode,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub allow_private_network: bool,

    // Discovery.
    pub discovery: DiscoverySources,
    pub respect_robots: bool,

    // Active discovery.
    /// Probe a path wordlist in addition to passive crawling.
    pub active_paths: bool,
    /// Confirm hidden query parameters with differential probes.
    pub active_parameters: bool,
    /// Optional custom path wordlist. The built-in list is used when omitted.
    pub wordlist_path: Option<PathBuf>,
    /// Maximum number of wordlist entries loaded per scan.
    pub path_wordlist_limit: usize,
    /// Maximum number of active path requests across all targets.
    pub max_path_probes: usize,
    /// Maximum number of active parameter probe requests across all targets.
    pub max_parameter_probes: usize,
    /// Maximum number of endpoints considered for parameter probing.
    pub parameter_probe_endpoints: usize,
    /// Maximum number of parameter names tried per endpoint.
    pub parameter_probe_names: usize,

    // Client behaviour.
    pub user_agent: String,
    pub headers: BTreeMap<String, String>,

    // Explicit request transforms (lab/testing).
    pub transport: crate::transport::config::TransportSettings,

    // Persistence.
    pub database_enabled: bool,
    pub database_path: Option<PathBuf>,
    pub cache_enabled: bool,
    pub cache_ttl_secs: u64,

    // Output.
    pub output_dir: Option<PathBuf>,
    pub show_progress: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            concurrency: 8,
            timeout_secs: 15,
            connect_timeout_secs: 5,
            requests_per_second: 4.0,
            max_retries: 2,
            retry_base_ms: 300,
            max_redirects: 5,
            max_body_bytes: 2 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_url_length: 8192,

            max_urls: 2_000,
            max_pages: 500,
            max_depth: 5,
            max_js_files: 150,
            max_sitemaps: 25,
            max_openapi_documents: 25,
            max_js_findings: 250,

            scope: ScopeMode::Host,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            allow_private_network: false,

            discovery: DiscoverySources::default(),
            respect_robots: true,

            active_paths: true,
            active_parameters: true,
            wordlist_path: None,
            path_wordlist_limit: 200,
            max_path_probes: 200,
            max_parameter_probes: 120,
            parameter_probe_endpoints: 8,
            parameter_probe_names: 24,

            user_agent: DEFAULT_USER_AGENT.to_string(),
            headers: BTreeMap::new(),

            transport: crate::transport::config::TransportSettings::default(),

            database_enabled: true,
            database_path: None,
            cache_enabled: true,
            cache_ttl_secs: 60 * 60,

            output_dir: None,
            show_progress: true,
        }
    }
}

impl Settings {
    /// Load settings from a TOML file. Omitted fields use their defaults.
    pub fn load_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            ArtemisError::Config(format!(
                "failed to read config file {}: {error}",
                path.display()
            ))
        })?;
        let settings: Self = toml::from_str(&text).map_err(|error| {
            ArtemisError::Config(format!(
                "failed to parse config file {}: {error}",
                path.display()
            ))
        })?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validate that all limits are usable and internally consistent.
    pub fn validate(&self) -> Result<()> {
        if !(1..=64).contains(&self.concurrency) {
            return Err(ArtemisError::Config(
                "concurrency must be between 1 and 64".to_string(),
            ));
        }
        if self.timeout_secs == 0 || self.timeout_secs > 600 {
            return Err(ArtemisError::Config(
                "timeout_secs must be between 1 and 600".to_string(),
            ));
        }
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > self.timeout_secs {
            return Err(ArtemisError::Config(
                "connect_timeout_secs must be between 1 and timeout_secs".to_string(),
            ));
        }
        if !self.requests_per_second.is_finite() || self.requests_per_second <= 0.0 {
            return Err(ArtemisError::Config(
                "requests_per_second must be a positive number".to_string(),
            ));
        }
        if self.max_retries > 10 {
            return Err(ArtemisError::Config(
                "max_retries must be 10 or lower".to_string(),
            ));
        }
        if self.max_redirects > 20 {
            return Err(ArtemisError::Config(
                "max_redirects must be 20 or lower".to_string(),
            ));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > 128 * 1024 * 1024 {
            return Err(ArtemisError::Config(
                "max_body_bytes must be between 1 and 134217728".to_string(),
            ));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > 8 * 1024 * 1024 * 1024 {
            return Err(ArtemisError::Config(
                "max_total_bytes must be between 1 and 8589934592".to_string(),
            ));
        }
        if self.max_urls == 0 || self.max_urls > 1_000_000 {
            return Err(ArtemisError::Config(
                "max_urls must be between 1 and 1000000".to_string(),
            ));
        }
        if self.max_pages == 0 || self.max_pages > 1_000_000 {
            return Err(ArtemisError::Config(
                "max_pages must be between 1 and 1000000".to_string(),
            ));
        }
        if self.max_depth > 100 {
            return Err(ArtemisError::Config(
                "max_depth must be 100 or lower".to_string(),
            ));
        }
        if self.max_js_files == 0 || self.max_js_files > 100_000 {
            return Err(ArtemisError::Config(
                "max_js_files must be between 1 and 100000".to_string(),
            ));
        }
        if self.max_sitemaps == 0 || self.max_sitemaps > 10_000 {
            return Err(ArtemisError::Config(
                "max_sitemaps must be between 1 and 10000".to_string(),
            ));
        }
        if self.max_openapi_documents == 0 || self.max_openapi_documents > 10_000 {
            return Err(ArtemisError::Config(
                "max_openapi_documents must be between 1 and 10000".to_string(),
            ));
        }
        if self.max_js_findings == 0 || self.max_js_findings > 100_000 {
            return Err(ArtemisError::Config(
                "max_js_findings must be between 1 and 100000".to_string(),
            ));
        }
        if self.path_wordlist_limit == 0 || self.path_wordlist_limit > 100_000 {
            return Err(ArtemisError::Config(
                "path_wordlist_limit must be between 1 and 100000".to_string(),
            ));
        }
        if self.max_path_probes > 1_000_000 {
            return Err(ArtemisError::Config(
                "max_path_probes must be 1000000 or lower".to_string(),
            ));
        }
        if self.max_parameter_probes > 1_000_000 {
            return Err(ArtemisError::Config(
                "max_parameter_probes must be 1000000 or lower".to_string(),
            ));
        }
        if self.parameter_probe_endpoints > 10_000 {
            return Err(ArtemisError::Config(
                "parameter_probe_endpoints must be 10000 or lower".to_string(),
            ));
        }
        if self.parameter_probe_names > 10_000 {
            return Err(ArtemisError::Config(
                "parameter_probe_names must be 10000 or lower".to_string(),
            ));
        }
        if self.max_url_length < 32 || self.max_url_length > 1_000_000 {
            return Err(ArtemisError::Config(
                "max_url_length must be between 32 and 1000000".to_string(),
            ));
        }
        if self.user_agent.trim().is_empty() || self.user_agent.len() > 1024 {
            return Err(ArtemisError::Config(
                "user_agent must be non-empty and at most 1024 bytes".to_string(),
            ));
        }
        if self.cache_ttl_secs > 30 * 24 * 60 * 60 {
            return Err(ArtemisError::Config(
                "cache_ttl_secs must be 2592000 (30 days) or lower".to_string(),
            ));
        }
        if !self.discovery.any() {
            return Err(ArtemisError::Config(
                "at least one discovery source must be enabled".to_string(),
            ));
        }
        for path in self.include_paths.iter().chain(self.exclude_paths.iter()) {
            if !path.starts_with('/') {
                return Err(ArtemisError::Config(format!(
                    "scope path '{path}' must start with '/'"
                )));
            }
            if path.contains(['?', '#']) {
                return Err(ArtemisError::Config(format!(
                    "scope path '{path}' must not contain a query or fragment"
                )));
            }
        }
        for name in self.headers.keys() {
            validate_header_name(name)?;
        }
        self.transport.validate().map_err(ArtemisError::Config)?;
        Ok(())
    }

    pub fn host_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs_f64(1.0 / self.requests_per_second)
    }

    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_secs)
    }

    pub fn connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.connect_timeout_secs)
    }

    /// Default database location in the platform's user data directory.
    pub fn resolved_database_path(&self) -> Option<PathBuf> {
        if !self.database_enabled {
            return None;
        }
        if let Some(path) = &self.database_path {
            return Some(path.clone());
        }
        dirs::data_dir().map(|dir| dir.join("artemis").join("artemis.db"))
    }
}

/// Parse a `Name: value` request header.
pub fn parse_header(raw: &str) -> Result<(String, String)> {
    let (name, value) = raw.split_once(':').ok_or_else(|| {
        ArtemisError::Config(format!(
            "invalid header '{raw}'; expected the form 'Name: value'"
        ))
    })?;
    let name = name.trim().to_string();
    let value = value.trim().to_string();
    validate_header_name(&name)?;
    if value.chars().any(|ch| ch == '\r' || ch == '\n') {
        return Err(ArtemisError::Config(format!(
            "header '{name}' contains a line break"
        )));
    }
    if name.is_empty() || value.is_empty() {
        return Err(ArtemisError::Config(
            "header names and values must not be empty".to_string(),
        ));
    }
    Ok((name, value))
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(ch))
    {
        return Err(ArtemisError::Config(format!(
            "invalid HTTP header name '{name}'"
        )));
    }
    Ok(())
}

/// Parse a scope mode argument.
pub fn parse_scope(value: &str) -> Result<ScopeMode> {
    ScopeMode::from_str(value).map_err(ArtemisError::Config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_are_valid() {
        Settings::default().validate().unwrap();
    }

    #[test]
    fn parses_discovery_lists() {
        let sources = DiscoverySources::parse_list("links,forms,robots").unwrap();
        assert!(sources.html);
        assert!(sources.links);
        assert!(sources.forms);
        assert!(sources.robots);
        assert!(!sources.javascript);
        assert!(DiscoverySources::parse_list("none").is_err());
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(parse_header("X-Test: yes").is_ok());
        assert!(parse_header("X-Test").is_err());
        assert!(parse_header("Bad Header: yes").is_err());
        assert!(parse_header("X-Test: a\nb").is_err());
    }
}
