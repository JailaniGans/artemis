//! Discovery extractors and active candidate generation.
//!
//! Passive extractors observe only data present in a fetched resource. The
//! active module supplies bounded path words and parameter names; the engine
//! issues ordinary GET requests against them and records the responses. No
//! module executes JavaScript, submits a form or injects payloads.

pub mod active;
pub mod forms;
pub mod html;
pub mod js;
pub mod links;
pub mod metadata;
pub mod openapi;
pub mod sitemap;

use url::Url;

use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, FormRecord, HttpMethod, ParameterType, ResourceKind,
};
use crate::utils::normalize::TemplateUrl;

/// A URL found in page markup or a structured document.
#[derive(Debug, Clone)]
pub struct DiscoveredUrl {
    pub url: Url,
    pub source: DiscoverySource,
    pub evidence_kind: EvidenceKind,
    pub resource_kind: ResourceKind,
    pub method: Option<HttpMethod>,
    pub confidence: Confidence,
    pub evidence_url: Url,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub note: Option<String>,
    /// Whether the crawler may request this URL. Form actions, assets and
    /// inferred API endpoints are recorded but never fetched.
    pub fetch: bool,
    /// Original URL template for discoveries that contain placeholders.
    pub template: Option<TemplateUrl>,
}

/// A parameter name discovered in markup, JavaScript or a schema.
#[derive(Debug, Clone)]
pub struct DiscoveredParameter {
    pub name: String,
    pub parameter_type: ParameterType,
    pub endpoint: Option<String>,
    pub path_pattern: Option<String>,
    pub source: DiscoverySource,
    pub method: Option<HttpMethod>,
    pub evidence_url: Url,
    pub confidence: Confidence,
    pub sensitive: bool,
    pub evidence_kind: EvidenceKind,
}

/// A parsed form and the parameters carried by its fields.
#[derive(Debug, Clone)]
pub struct FormAnalysis {
    pub form: FormRecord,
    pub parameters: Vec<DiscoveredParameter>,
}

pub(crate) fn confidence_for(source: DiscoverySource, observed: bool) -> Confidence {
    match (source, observed) {
        (DiscoverySource::Seed, _) => Confidence::high("scan target"),
        (DiscoverySource::HtmlLink | DiscoverySource::HtmlScript, true) => {
            Confidence::high("linked from an HTML document")
        }
        (DiscoverySource::HtmlForm, true) => Confidence::high("form action in an HTML document"),
        (DiscoverySource::Canonical, true) => Confidence::high("declared canonical URL"),
        (DiscoverySource::Redirect, true) => Confidence::high("observed HTTP redirect"),
        (DiscoverySource::Sitemap, true) => Confidence::high("listed in a sitemap"),
        (DiscoverySource::Robots, true) => Confidence::high("listed in robots.txt"),
        (DiscoverySource::OpenApi, _) => Confidence::high("declared in an OpenAPI document"),
        (DiscoverySource::JavascriptStatic | DiscoverySource::InlineScript, _) => {
            Confidence::new(0.55, "static JavaScript string; not requested")
        }
        _ => Confidence::medium("observed reference"),
    }
}

pub(crate) fn classify_resource(url: &Url, hinted: ResourceKind) -> ResourceKind {
    if hinted != ResourceKind::Page && hinted != ResourceKind::Other {
        return hinted;
    }
    let path = url.path().to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or("");
    if file.ends_with(".js") || file.ends_with(".mjs") || file.ends_with(".cjs") {
        return ResourceKind::JavaScript;
    }
    if file.ends_with(".xml") && (file.contains("sitemap") || file == "sitemap.xml") {
        return ResourceKind::Sitemap;
    }
    if matches!(
        file,
        "openapi.json"
            | "openapi.yaml"
            | "openapi.yml"
            | "swagger.json"
            | "swagger.yaml"
            | "swagger.yml"
    ) || file.contains("openapi.")
        || file.contains("swagger.")
    {
        return ResourceKind::OpenApi;
    }
    hinted
}
