use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0";

/// Scope policy used to decide which hosts may be requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeMode {
    Origin,
    Host,
    Domain,
}

impl Default for ScopeMode {
    fn default() -> Self {
        Self::Host
    }
}

impl fmt::Display for ScopeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Origin => f.write_str("origin"),
            Self::Host => f.write_str("host"),
            Self::Domain => f.write_str("domain"),
        }
    }
}

impl FromStr for ScopeMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "origin" => Ok(Self::Origin),
            "host" => Ok(Self::Host),
            "domain" => Ok(Self::Domain),
            other => Err(format!(
                "invalid scope '{other}'; expected origin, host, or domain"
            )),
        }
    }
}

/// HTTP methods understood by the analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Trace,
    Connect,
}

impl Default for HttpMethod {
    fn default() -> Self {
        Self::Get
    }
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
        }
    }

    /// Methods that are safe to use for a read-only reconnaissance crawl.
    pub fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            "HEAD" => Ok(Self::Head),
            "OPTIONS" => Ok(Self::Options),
            "TRACE" => Ok(Self::Trace),
            "CONNECT" => Ok(Self::Connect),
            other => Err(format!("unknown HTTP method '{other}'")),
        }
    }
}

/// Where an endpoint or parameter was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiscoverySource {
    Seed,
    HtmlLink,
    HtmlForm,
    HtmlScript,
    InlineScript,
    JavascriptStatic,
    Sitemap,
    Robots,
    OpenApi,
    Redirect,
    Canonical,
    /// Candidate produced from a path wordlist (active discovery).
    Wordlist,
    /// Parameter confirmed by an active differential probe.
    ParameterProbe,
}

impl DiscoverySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "SEED",
            Self::HtmlLink => "HTML_LINK",
            Self::HtmlForm => "HTML_FORM",
            Self::HtmlScript => "HTML_SCRIPT",
            Self::InlineScript => "INLINE_SCRIPT",
            Self::JavascriptStatic => "JAVASCRIPT_STATIC",
            Self::Sitemap => "SITEMAP",
            Self::Robots => "ROBOTS",
            Self::OpenApi => "OPENAPI",
            Self::Redirect => "REDIRECT",
            Self::Canonical => "CANONICAL",
            Self::Wordlist => "WORDLIST",
            Self::ParameterProbe => "PARAMETER_PROBE",
        }
    }
}

impl fmt::Display for DiscoverySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parameter category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParameterType {
    Query,
    Form,
    JavaScript,
    OpenApi,
    Path,
    Body,
    Header,
    Cookie,
}

impl ParameterType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Form => "form",
            Self::JavaScript => "javascript",
            Self::OpenApi => "openapi",
            Self::Path => "path",
            Self::Body => "body",
            Self::Header => "header",
            Self::Cookie => "cookie",
        }
    }
}

impl fmt::Display for ParameterType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How strongly an observation is supported by evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Directly observed in a fetched resource or HTML document.
    Observed,
    /// Inferred from static JavaScript analysis.
    Inferred,
    /// Derived from a machine-readable schema (OpenAPI/Swagger).
    SchemaDerived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl fmt::Display for ConfidenceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => f.write_str("low"),
            Self::Medium => f.write_str("medium"),
            Self::High => f.write_str("high"),
        }
    }
}

/// Confidence score with an explanation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Confidence {
    pub score: f32,
    pub level: ConfidenceLevel,
    pub reason: String,
}

impl Confidence {
    pub fn new(score: f32, reason: impl Into<String>) -> Self {
        let score = score.clamp(0.0, 1.0);
        let level = if score >= 0.8 {
            ConfidenceLevel::High
        } else if score >= 0.55 {
            ConfidenceLevel::Medium
        } else {
            ConfidenceLevel::Low
        };
        Self {
            score,
            level,
            reason: reason.into(),
        }
    }

    pub fn high(reason: impl Into<String>) -> Self {
        Self::new(0.95, reason)
    }

    pub fn medium(reason: impl Into<String>) -> Self {
        Self::new(0.7, reason)
    }

    pub fn low(reason: impl Into<String>) -> Self {
        Self::new(0.4, reason)
    }
}

impl Default for Confidence {
    fn default() -> Self {
        Self::low("unspecified")
    }
}

/// Severity for diagnostics recorded during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Dns,
    Connect,
    Timeout,
    Tls,
    Http,
    TooLarge,
    Blocked,
    Parse,
    Robots,
    Redirect,
    Queue,
    Storage,
    Interrupted,
    Internal,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Page,
    JavaScript,
    Sitemap,
    OpenApi,
    Robots,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaScriptKind {
    External,
    Inline,
}

/// Tool metadata embedded in every report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    pub description: String,
}

impl Default for ToolInfo {
    fn default() -> Self {
        Self {
            name: "artemis".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            description:
                "Active and passive web reconnaissance with hidden path and parameter discovery"
                    .to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub input: String,
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub registrable_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeSummary {
    pub target: String,
    pub mode: ScopeMode,
    pub base_host: String,
    pub base_origin: String,
    pub registrable_domain: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub excluded_hosts: Vec<String>,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub allow_private_network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechnologyRecord {
    pub name: String,
    pub category: String,
    pub evidence: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRecord {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub depth: u16,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub body_bytes: usize,
    pub sha256: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub language: Option<String>,
    pub generator: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub technologies: Vec<TechnologyRecord>,
    pub headers: BTreeMap<String, String>,
    pub fetched_at: String,
    pub elapsed_ms: u64,
    pub from_cache: bool,
    pub truncated: bool,
    pub resource_kind: ResourceKind,
    pub links_found: u32,
    pub inline_scripts: u32,
    pub external_scripts: u32,
    pub forms_found: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseRecord {
    pub url: String,
    pub final_url: String,
    pub method: HttpMethod,
    pub status: u16,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub body_bytes: usize,
    pub elapsed_ms: u64,
    pub from_cache: bool,
    pub truncated: bool,
    pub sha256: Option<String>,
    pub resource_kind: ResourceKind,
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
}

/// A single observed URL occurrence, preserving its provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub url: String,
    pub normalized_url: String,
    pub path_pattern: String,
    pub source: DiscoverySource,
    pub evidence_url: String,
    pub method: Option<HttpMethod>,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub confidence: Confidence,
    pub depth: u16,
    pub evidence_kind: EvidenceKind,
    pub origin_host: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub note: Option<String>,
}

/// Aggregated endpoint information across all original observations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRecord {
    pub endpoint: String,
    pub path: String,
    pub path_pattern: String,
    pub hosts: Vec<String>,
    pub methods: Vec<HttpMethod>,
    pub sources: Vec<DiscoverySource>,
    pub confidence: Confidence,
    pub observed: bool,
    pub inferred: bool,
    pub schema_derived: bool,
    pub occurrences: u32,
    pub original_urls: Vec<String>,
    pub evidence_urls: Vec<String>,
    pub parameters: Vec<String>,
    pub status_codes: Vec<u16>,
    pub content_types: Vec<String>,
    pub min_depth: Option<u16>,
    pub first_seen: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParameterRecord {
    pub name: String,
    pub parameter_type: ParameterType,
    pub endpoint: Option<String>,
    pub path_pattern: Option<String>,
    pub source: DiscoverySource,
    pub method: Option<HttpMethod>,
    pub evidence_url: String,
    pub confidence: Confidence,
    pub occurrences: u32,
    pub sensitive: bool,
    pub evidence_kind: EvidenceKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormField {
    pub name: String,
    pub field_type: String,
    pub required: bool,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormRecord {
    pub page_url: String,
    pub action: String,
    pub method: HttpMethod,
    pub enctype: Option<String>,
    pub id: Option<String>,
    pub name: Option<String>,
    pub fields: Vec<FormField>,
    pub evidence_kind: EvidenceKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JavaScriptFileRecord {
    pub url: String,
    pub page_url: Option<String>,
    pub kind: JavaScriptKind,
    pub size: usize,
    pub sha256: String,
    pub lines: usize,
    pub endpoints_found: usize,
    pub parameters_found: usize,
    pub parse_errors: usize,
    pub truncated: bool,
    pub analyzed_at: String,
    pub sample_findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SitemapRecord {
    pub url: String,
    pub status: Option<u16>,
    pub is_index: bool,
    pub url_count: usize,
    pub child_sitemap_count: usize,
    pub sample_urls: Vec<String>,
    pub sha256: Option<String>,
    pub fetched_at: String,
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenApiDocumentRecord {
    pub url: String,
    pub title: Option<String>,
    pub spec_version: Option<String>,
    pub api_version: Option<String>,
    pub servers: Vec<String>,
    pub operation_count: usize,
    pub path_count: usize,
    pub schema_ref_count: usize,
    pub sample_paths: Vec<String>,
    pub sha256: Option<String>,
    pub fetched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RobotsRecord {
    pub url: String,
    pub status: Option<u16>,
    pub sitemaps: Vec<String>,
    pub crawl_delay_seconds: Option<f64>,
    pub group_count: usize,
    pub allow_count: usize,
    pub disallow_count: usize,
    pub sha256: Option<String>,
    pub fetched_at: String,
    pub respected: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectRecord {
    pub from: String,
    pub to: String,
    pub status: u16,
    pub allowed: bool,
    pub reason: Option<String>,
    pub page_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalReference {
    pub url: String,
    pub host: String,
    pub source: DiscoverySource,
    pub evidence_url: String,
    pub resource_kind: ResourceKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanErrorRecord {
    pub url: String,
    pub kind: ErrorKind,
    pub severity: Severity,
    pub message: String,
    pub occurred_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub requests: u64,
    pub successful_requests: u64,
    pub failed_requests: u64,
    pub blocked_requests: u64,
    pub pages_fetched: u64,
    pub resources_fetched: u64,
    pub observations: u64,
    pub endpoints: u64,
    pub unique_paths: u64,
    pub unique_parameters: u64,
    /// Path wordlist requests actually issued.
    #[serde(default)]
    pub path_probes_requested: u64,
    /// Path wordlist requests that returned a non-error (2xx/3xx) response.
    #[serde(default)]
    pub path_probes_responded: u64,
    /// Differential parameter requests actually issued.
    #[serde(default)]
    pub parameter_probes_requested: u64,
    /// Differential parameter requests that confirmed a hidden parameter.
    #[serde(default)]
    pub parameter_probes_confirmed: u64,
    pub javascript_files: u64,
    pub javascript_bytes: u64,
    pub bytes_downloaded: u64,
    pub average_response_ms: f64,
    pub crawl_duration_ms: u64,
    pub queue_size_current: u64,
    pub queue_peak: u64,
    pub cache_hits: u64,
    pub retries: u64,
    pub robots_blocked: u64,
    pub rules_skipped: u64,
    pub truncated_records: u64,
    pub peak_memory_estimate_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub targets: Vec<TargetInfo>,
    pub scopes: Vec<ScopeSummary>,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub interrupted: bool,
    pub pages: Vec<PageRecord>,
    pub responses: Vec<ResponseRecord>,
    pub observations: Vec<Observation>,
    pub endpoints: Vec<EndpointRecord>,
    pub parameters: Vec<ParameterRecord>,
    pub forms: Vec<FormRecord>,
    pub javascript_files: Vec<JavaScriptFileRecord>,
    pub sitemaps: Vec<SitemapRecord>,
    pub openapi_documents: Vec<OpenApiDocumentRecord>,
    pub robots: Vec<RobotsRecord>,
    pub redirects: Vec<RedirectRecord>,
    pub external_references: Vec<ExternalReference>,
    pub errors: Vec<ScanErrorRecord>,
    pub metrics: MetricsSnapshot,
    /// Explicit request-transform settings used for this scan.
    #[serde(default)]
    pub transport: crate::transport::TransportSummary,
}
