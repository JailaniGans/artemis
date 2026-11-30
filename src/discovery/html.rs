use std::collections::BTreeMap;

use scraper::Html;
use url::Url;

use crate::core::config::DiscoverySources;
use crate::discovery::links::{LinkFilters, extract_links};
use crate::discovery::metadata::PageMetadata;
use crate::discovery::{DiscoveredUrl, FormAnalysis, forms};
use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, ResourceKind, TechnologyRecord,
};

#[derive(Debug, Clone)]
pub struct InlineScript {
    pub index: usize,
    pub code: String,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct HtmlAnalysis {
    pub metadata: PageMetadata,
    pub links: Vec<DiscoveredUrl>,
    pub forms: Vec<FormAnalysis>,
    pub inline_scripts: Vec<InlineScript>,
    pub technologies: Vec<TechnologyRecord>,
}

/// Parse an HTML document and extract all enabled discovery sources.
pub fn analyze_html(
    raw: &str,
    final_url: &Url,
    headers: &BTreeMap<String, String>,
    sources: &DiscoverySources,
) -> HtmlAnalysis {
    let document = Html::parse_document(raw);
    let metadata = if sources.metadata || sources.links {
        PageMetadata::from_html(&document, raw, headers, final_url)
    } else {
        PageMetadata::default()
    };

    let base = document
        .select(&scraper::Selector::parse("base[href]").expect("valid base selector"))
        .next()
        .and_then(|node| node.value().attr("href"))
        .and_then(|href| final_url.join(href).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .unwrap_or_else(|| final_url.clone());

    let mut links = extract_links(
        &document,
        &base,
        final_url,
        LinkFilters {
            links: sources.links,
            javascript: sources.javascript,
            sitemap: sources.sitemap,
            openapi: sources.openapi,
        },
    );

    if sources.links {
        if let Some(canonical) = &metadata.canonical {
            links.push(DiscoveredUrl {
                url: canonical.clone(),
                source: DiscoverySource::Canonical,
                evidence_kind: EvidenceKind::Observed,
                resource_kind: ResourceKind::Page,
                method: None,
                confidence: Confidence::high("declared canonical URL"),
                evidence_url: final_url.clone(),
                file: None,
                line: None,
                note: Some("HTML <link rel=canonical>".to_string()),
                fetch: true,
                template: None,
            });
        }
        if let Some(refresh) = &metadata.meta_refresh {
            links.push(DiscoveredUrl {
                url: refresh.clone(),
                source: DiscoverySource::HtmlLink,
                evidence_kind: EvidenceKind::Observed,
                resource_kind: ResourceKind::Page,
                method: None,
                confidence: Confidence::medium("meta refresh target"),
                evidence_url: final_url.clone(),
                file: None,
                line: None,
                note: Some("HTML meta refresh".to_string()),
                fetch: true,
                template: None,
            });
        }
    }

    let forms = if sources.forms {
        forms::extract_forms(&document, final_url)
    } else {
        Vec::new()
    };

    let inline_scripts = if sources.javascript {
        extract_inline_scripts(&document, raw)
    } else {
        Vec::new()
    };

    HtmlAnalysis {
        technologies: metadata.technologies.clone(),
        metadata,
        links,
        forms,
        inline_scripts,
    }
}

fn extract_inline_scripts(document: &Html, raw: &str) -> Vec<InlineScript> {
    let Ok(selector) = scraper::Selector::parse("script:not([src])") else {
        return Vec::new();
    };
    let mut scripts = Vec::new();
    for (index, node) in document.select(&selector).enumerate() {
        if node.value().attr("src").is_some() {
            continue;
        }
        let code = node.text().collect::<String>();
        if code.trim().is_empty() {
            continue;
        }
        let line = approximate_line(raw, &code);
        scripts.push(InlineScript { index, code, line });
    }
    scripts
}

fn approximate_line(raw: &str, code: &str) -> u32 {
    let probe: String = code
        .trim()
        .chars()
        .take(48)
        .collect::<String>()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .take(24)
        .collect();
    if probe.is_empty() {
        return 1;
    }
    raw.find(&probe)
        .map(|offset| raw[..offset].bytes().filter(|byte| *byte == b'\n').count() as u32 + 1)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_links_forms_and_inline_scripts() {
        let html = r#"
        <html><head><title>App</title><base href="/app/"></head>
        <body>
          <a href="../docs">Docs</a>
          <script src="/static/main.js"></script>
          <script>fetch('/api/users/' + userId)</script>
          <form action="/submit"><input name="q"></form>
        </body></html>"#;
        let sources = DiscoverySources::default();
        let analysis = analyze_html(
            html,
            &Url::parse("https://example.com/app/page").unwrap(),
            &BTreeMap::new(),
            &sources,
        );
        assert_eq!(analysis.metadata.title.as_deref(), Some("App"));
        assert!(
            analysis
                .links
                .iter()
                .any(|link| link.url.as_str() == "https://example.com/docs")
        );
        assert!(
            analysis
                .links
                .iter()
                .any(|link| link.url.as_str() == "https://example.com/static/main.js")
        );
        assert_eq!(analysis.forms.len(), 1);
        assert_eq!(analysis.inline_scripts.len(), 1);
    }
}
