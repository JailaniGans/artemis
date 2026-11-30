use std::io::Read;

use flate2::read::GzDecoder;
use roxmltree::Document;
use sha2::{Digest, Sha256};
use url::Url;

use crate::discovery::DiscoveredUrl;
use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, ResourceKind, SitemapRecord,
};
use crate::utils::time::now_iso;

#[derive(Debug, Clone)]
pub struct SitemapAnalysis {
    pub record: SitemapRecord,
    pub urls: Vec<DiscoveredUrl>,
}

/// Parse a sitemap or sitemap index. Gzip-compressed bodies are supported.
pub fn analyze_sitemap(
    body: &[u8],
    url: &Url,
    status: Option<u16>,
    truncated: bool,
    max_findings: usize,
) -> SitemapAnalysis {
    let sha256 = format!("{:x}", Sha256::digest(body));
    let decoded = if body.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = GzDecoder::new(body);
        let mut output = Vec::new();
        match decoder.read_to_end(&mut output) {
            Ok(_) => output,
            Err(error) => {
                return SitemapAnalysis {
                    record: SitemapRecord {
                        url: url.to_string(),
                        status,
                        is_index: false,
                        url_count: 0,
                        child_sitemap_count: 0,
                        sample_urls: Vec::new(),
                        sha256: Some(sha256),
                        fetched_at: now_iso(),
                        truncated,
                        error: Some(format!("gzip decode failed: {error}")),
                    },
                    urls: Vec::new(),
                };
            }
        }
    } else {
        body.to_vec()
    };

    let text = String::from_utf8_lossy(&decoded);
    let document = match Document::parse(&text) {
        Ok(document) => document,
        Err(error) => {
            return SitemapAnalysis {
                record: SitemapRecord {
                    url: url.to_string(),
                    status,
                    is_index: false,
                    url_count: 0,
                    child_sitemap_count: 0,
                    sample_urls: Vec::new(),
                    sha256: Some(sha256),
                    fetched_at: now_iso(),
                    truncated,
                    error: Some(format!("Invalid sitemap XML: {error}")),
                },
                urls: Vec::new(),
            };
        }
    };

    let root = document.root_element();
    let is_index = root.tag_name().name().eq_ignore_ascii_case("sitemapindex");
    let is_urlset = root.tag_name().name().eq_ignore_ascii_case("urlset");
    let mut url_count = 0_usize;
    let mut child_count = 0_usize;
    let mut sample_urls = Vec::new();
    let mut findings = Vec::new();

    if is_index {
        for node in root.children().filter(|node| {
            node.is_element() && node.tag_name().name().eq_ignore_ascii_case("sitemap")
        }) {
            let location = node
                .children()
                .find(|child| {
                    child.is_element() && child.tag_name().name().eq_ignore_ascii_case("loc")
                })
                .and_then(|child| child.text())
                .and_then(|text| child_location(Some(text)));
            let Some(location) = location else {
                continue;
            };
            child_count += 1;
            if sample_urls.len() < 20 {
                sample_urls.push(location.to_string());
            }
            push_finding(
                &mut findings,
                location,
                ResourceKind::Sitemap,
                url,
                max_findings,
            );
        }
    } else if is_urlset {
        for node in root
            .children()
            .filter(|node| node.is_element() && node.tag_name().name().eq_ignore_ascii_case("url"))
        {
            let location = node
                .children()
                .find(|child| {
                    child.is_element() && child.tag_name().name().eq_ignore_ascii_case("loc")
                })
                .and_then(|child| child.text())
                .and_then(|text| child_location(Some(text)));
            let Some(location) = location else {
                continue;
            };
            url_count += 1;
            if sample_urls.len() < 20 {
                sample_urls.push(location.to_string());
            }
            push_finding(
                &mut findings,
                location,
                ResourceKind::Page,
                url,
                max_findings,
            );
        }
    }

    let error = if is_index || is_urlset {
        None
    } else {
        Some(format!(
            "Unsupported sitemap root element <{}>",
            root.tag_name().name()
        ))
    };

    SitemapAnalysis {
        record: SitemapRecord {
            url: url.to_string(),
            status,
            is_index,
            url_count,
            child_sitemap_count: child_count,
            sample_urls,
            sha256: Some(sha256),
            fetched_at: now_iso(),
            truncated,
            error,
        },
        urls: findings,
    }
}

fn push_finding(
    findings: &mut Vec<DiscoveredUrl>,
    url: Url,
    resource_kind: ResourceKind,
    evidence: &Url,
    max_findings: usize,
) {
    if findings.len() >= max_findings {
        return;
    }
    findings.push(DiscoveredUrl {
        url,
        source: DiscoverySource::Sitemap,
        evidence_kind: EvidenceKind::Observed,
        resource_kind,
        method: None,
        confidence: Confidence::high("listed in a sitemap"),
        evidence_url: evidence.clone(),
        file: None,
        line: None,
        note: Some("Sitemap <loc>".to_string()),
        fetch: true,
        template: None,
    });
}

fn child_location(value: Option<&str>) -> Option<Url> {
    let value = value?.trim();
    let mut url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urlset() {
        let xml = r#"<?xml version="1.0"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.com/a</loc></url>
          <url><loc>https://example.com/b?x=1</loc></url>
        </urlset>"#;
        let analysis = analyze_sitemap(
            xml.as_bytes(),
            &Url::parse("https://example.com/sitemap.xml").unwrap(),
            Some(200),
            false,
            100,
        );
        assert_eq!(analysis.record.url_count, 2);
        assert_eq!(analysis.urls.len(), 2);
        assert!(!analysis.record.is_index);
    }

    #[test]
    fn parses_index() {
        let xml = r#"<?xml version="1.0"?>
        <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <sitemap><loc>https://example.com/a.xml</loc></sitemap>
        </sitemapindex>"#;
        let analysis = analyze_sitemap(
            xml.as_bytes(),
            &Url::parse("https://example.com/sitemap.xml").unwrap(),
            Some(200),
            false,
            100,
        );
        assert!(analysis.record.is_index);
        assert_eq!(analysis.record.child_sitemap_count, 1);
    }
}
