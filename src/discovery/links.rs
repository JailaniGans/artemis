use std::collections::HashSet;

use scraper::Html;
use url::Url;

use crate::discovery::{DiscoveredUrl, classify_resource, confidence_for};
use crate::storage::models::{DiscoverySource, EvidenceKind, HttpMethod, ResourceKind};

/// Extract same-document references from common HTML elements.
pub fn extract_links(
    document: &Html,
    base: &Url,
    page_url: &Url,
    source_filters: LinkFilters,
) -> Vec<DiscoveredUrl> {
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    let mut add = |raw: &str,
                   element: &str,
                   hinted: ResourceKind,
                   source: DiscoverySource,
                   fetch_hint: bool,
                   note: Option<String>| {
        let Some(url) = resolve_http_url(base, raw) else {
            return;
        };
        let resource_kind = classify_resource(&url, hinted);
        let extension_asset = looks_like_asset(&url);
        let fetch = fetch_hint
            && !extension_asset
            && matches!(
                resource_kind,
                ResourceKind::Page
                    | ResourceKind::JavaScript
                    | ResourceKind::Sitemap
                    | ResourceKind::OpenApi
            );
        let key = format!(
            "{url}|{}|{}",
            resource_kind_name(resource_kind),
            source.as_str()
        );
        if !seen.insert(key) {
            return;
        }
        let mut confidence = confidence_for(source, true);
        if extension_asset {
            confidence =
                crate::storage::models::Confidence::medium(format!("referenced by <{element}>"));
        }
        findings.push(DiscoveredUrl {
            url,
            source,
            evidence_kind: EvidenceKind::Observed,
            resource_kind,
            method: None,
            confidence,
            evidence_url: page_url.clone(),
            file: None,
            line: None,
            note: note.or_else(|| Some(format!("HTML <{element}>"))),
            fetch,
            template: None,
        });
    };

    if source_filters.links {
        for (selector, element) in [
            ("a[href]", "a"),
            ("area[href]", "area"),
            ("iframe[src]", "iframe"),
            ("frame[src]", "frame"),
        ] {
            let Ok(selector) = scraper::Selector::parse(selector) else {
                continue;
            };
            for node in document.select(&selector) {
                let Some(raw) = node
                    .value()
                    .attr("href")
                    .or_else(|| node.value().attr("src"))
                else {
                    continue;
                };
                let rel = node.value().attr("rel").unwrap_or("").to_ascii_lowercase();
                let note = if rel.split_whitespace().any(|token| token == "nofollow") {
                    Some(format!("HTML <{element}> (nofollow)"))
                } else {
                    None
                };
                let download = node.value().attr("download").is_some();
                add(
                    raw,
                    element,
                    ResourceKind::Page,
                    DiscoverySource::HtmlLink,
                    !download,
                    note,
                );
            }
        }
    }

    if source_filters.links || source_filters.openapi || source_filters.sitemap {
        if let Ok(selector) = scraper::Selector::parse("link[href]") {
            for node in document.select(&selector) {
                let Some(raw) = node.value().attr("href") else {
                    continue;
                };
                let rel = node.value().attr("rel").unwrap_or("").to_ascii_lowercase();
                let href_lower = raw.to_ascii_lowercase();
                let is_sitemap = rel.split_whitespace().any(|token| token == "sitemap")
                    || href_lower.contains("sitemap");
                let is_openapi = rel.contains("openapi")
                    || rel.contains("swagger")
                    || href_lower.contains("openapi")
                    || href_lower.contains("swagger");
                let is_canonical = rel.split_whitespace().any(|token| token == "canonical");
                if is_canonical {
                    continue;
                }
                if is_sitemap && source_filters.sitemap {
                    add(
                        raw,
                        "link",
                        ResourceKind::Sitemap,
                        DiscoverySource::HtmlLink,
                        true,
                        Some("HTML <link rel=sitemap>".to_string()),
                    );
                } else if is_openapi && source_filters.openapi {
                    add(
                        raw,
                        "link",
                        ResourceKind::OpenApi,
                        DiscoverySource::HtmlLink,
                        true,
                        Some("HTML <link> referencing an API description".to_string()),
                    );
                } else if source_filters.links {
                    let hinted = if is_openapi {
                        ResourceKind::OpenApi
                    } else if is_sitemap {
                        ResourceKind::Sitemap
                    } else {
                        ResourceKind::Other
                    };
                    add(
                        raw,
                        "link",
                        hinted,
                        DiscoverySource::HtmlLink,
                        false,
                        Some(format!("HTML <link rel='{rel}'>")),
                    );
                }
            }
        }
    }

    if source_filters.javascript {
        if let Ok(selector) = scraper::Selector::parse("script[src]") {
            for node in document.select(&selector) {
                if let Some(raw) = node.value().attr("src") {
                    add(
                        raw,
                        "script",
                        ResourceKind::JavaScript,
                        DiscoverySource::HtmlScript,
                        true,
                        Some("HTML <script src>".to_string()),
                    );
                }
            }
        }
    }

    if source_filters.links {
        for (selector, attribute, element) in [
            ("img[src]", "src", "img"),
            ("source[src]", "src", "source"),
            ("video[src]", "src", "video"),
            ("audio[src]", "src", "audio"),
            ("track[src]", "src", "track"),
            ("embed[src]", "src", "embed"),
            ("object[data]", "data", "object"),
            ("input[type='image'][src]", "src", "input"),
        ] {
            let Ok(selector) = scraper::Selector::parse(selector) else {
                continue;
            };
            for node in document.select(&selector) {
                if let Some(raw) = node.value().attr(attribute) {
                    add(
                        raw,
                        element,
                        ResourceKind::Other,
                        DiscoverySource::HtmlLink,
                        false,
                        Some(format!("HTML <{element}> asset")),
                    );
                }
            }
        }
    }

    findings
}

#[derive(Debug, Clone, Copy)]
pub struct LinkFilters {
    pub links: bool,
    pub javascript: bool,
    pub sitemap: bool,
    pub openapi: bool,
}

fn resolve_http_url(base: &Url, raw: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    for prefix in [
        "javascript:",
        "mailto:",
        "tel:",
        "data:",
        "blob:",
        "about:",
        "ftp:",
        "file:",
        "ws:",
        "wss:",
    ] {
        if lower.starts_with(prefix) {
            return None;
        }
    }
    let mut url = base.join(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

fn looks_like_asset(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or("");
    if file.is_empty() {
        return false;
    }
    const ASSET_EXTENSIONS: &[&str] = &[
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif", ".woff",
        ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".ogg", ".mp3", ".wav", ".pdf", ".zip",
        ".gz", ".tar", ".rar", ".7z", ".exe", ".msi", ".dmg", ".apk", ".map",
    ];
    ASSET_EXTENSIONS
        .iter()
        .any(|extension| file.ends_with(extension))
}

fn resource_kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Page => "page",
        ResourceKind::JavaScript => "javascript",
        ResourceKind::Sitemap => "sitemap",
        ResourceKind::OpenApi => "openapi",
        ResourceKind::Robots => "robots",
        ResourceKind::Other => "other",
    }
}

#[allow(dead_code)]
fn default_method() -> Option<HttpMethod> {
    None
}
