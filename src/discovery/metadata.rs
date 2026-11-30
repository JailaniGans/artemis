use std::collections::BTreeMap;

use scraper::Html;

use crate::storage::models::{Confidence, TechnologyRecord};
use url::Url;

use crate::utils::normalize::redacted_url;

/// Metadata extracted from an HTML document and response headers.
#[derive(Debug, Clone, Default)]
pub struct PageMetadata {
    pub title: Option<String>,
    pub description: Option<String>,
    pub language: Option<String>,
    pub generator: Option<String>,
    pub canonical: Option<Url>,
    pub meta_refresh: Option<Url>,
    pub technologies: Vec<TechnologyRecord>,
}

impl PageMetadata {
    pub fn from_html(
        document: &Html,
        raw: &str,
        headers: &BTreeMap<String, String>,
        base_url: &Url,
    ) -> Self {
        let mut metadata = Self::default();

        if let Ok(selector) = scraper::Selector::parse("title") {
            if let Some(title) = document.select(&selector).next() {
                metadata.title = clean_text(title.text().collect::<Vec<_>>().join(" "));
            }
        }
        if metadata.title.is_none() {
            if let Ok(selector) = scraper::Selector::parse("meta[property='og:title']") {
                if let Some(element) = document.select(&selector).next() {
                    metadata.title = element.value().attr("content").and_then(clean_text);
                }
            }
        }
        if let Ok(selector) = scraper::Selector::parse("meta[name='description']") {
            if let Some(element) = document.select(&selector).next() {
                metadata.description = element.value().attr("content").and_then(clean_text);
            }
        }
        if let Ok(selector) = scraper::Selector::parse("html[lang]") {
            if let Some(element) = document.select(&selector).next() {
                metadata.language = element.value().attr("lang").and_then(clean_text);
            }
        }
        if let Ok(selector) = scraper::Selector::parse("meta[name='generator']") {
            if let Some(element) = document.select(&selector).next() {
                metadata.generator = element.value().attr("content").and_then(clean_text);
            }
        }
        if let Ok(selector) = scraper::Selector::parse("link[rel]") {
            for element in document.select(&selector) {
                let rel = element
                    .value()
                    .attr("rel")
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if rel.split_whitespace().any(|token| token == "canonical") {
                    if let Some(href) = element.value().attr("href") {
                        metadata.canonical = resolve_http_url(base_url, href);
                    }
                    break;
                }
            }
        }
        if let Ok(selector) = scraper::Selector::parse("meta[http-equiv]") {
            for element in document.select(&selector) {
                let equiv = element
                    .value()
                    .attr("http-equiv")
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if equiv == "refresh" {
                    if let Some(content) = element.value().attr("content") {
                        if let Some(url) = parse_refresh(content, base_url) {
                            metadata.meta_refresh = Some(url);
                        }
                    }
                }
            }
        }

        metadata.technologies = fingerprint(raw, headers, &metadata);
        metadata
    }
}

fn clean_text(value: impl AsRef<str>) -> Option<String> {
    let trimmed = value
        .as_ref()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(512).collect())
    }
}

fn resolve_http_url(base: &Url, value: &str) -> Option<Url> {
    let value = value.trim();
    if value.is_empty() || value.starts_with('#') {
        return None;
    }
    let url = base.join(value).ok()?;
    if matches!(url.scheme(), "http" | "https") {
        Some(url)
    } else {
        None
    }
}

fn parse_refresh(content: &str, base: &Url) -> Option<Url> {
    let (_, rest) = content.split_once(';')?;
    let (_, target) = rest.split_once('=')?;
    let target = target.trim().trim_matches(['\'', '"']);
    resolve_http_url(base, target)
}

/// Reduce a generator string such as `WordPress 6.4` to its product name.
fn generator_product_name(generator: &str) -> String {
    generator
        .split_whitespace()
        .next()
        .unwrap_or(generator)
        .trim_end_matches(['/', '-'])
        .to_string()
}

fn fingerprint(
    raw: &str,
    headers: &BTreeMap<String, String>,
    metadata: &PageMetadata,
) -> Vec<TechnologyRecord> {
    let mut records = Vec::new();
    let mut push = |name: String, category: &str, evidence: String, confidence: Confidence| {
        if !records
            .iter()
            .any(|record: &TechnologyRecord| record.name.eq_ignore_ascii_case(&name))
        {
            records.push(TechnologyRecord {
                name,
                category: category.to_string(),
                evidence,
                confidence,
            });
        }
    };

    if let Some(server) = headers.get("server") {
        push(
            server.clone(),
            "server",
            "HTTP Server response header".to_string(),
            Confidence::high("explicit response header"),
        );
    }
    if let Some(powered) = headers.get("x-powered-by") {
        push(
            powered.clone(),
            "framework",
            "HTTP X-Powered-By response header".to_string(),
            Confidence::high("explicit response header"),
        );
    }
    if let Some(generator) = &metadata.generator {
        push(
            generator_product_name(generator),
            "generator",
            "HTML meta generator tag".to_string(),
            Confidence::high("declared by the page"),
        );
    }

    let lower = raw.to_ascii_lowercase();
    let indicators: &[(&str, &str, &[&str])] = &[
        (
            "WordPress",
            "cms",
            &["wp-content/", "wp-includes/", "/wp-json/"],
        ),
        ("Next.js", "framework", &["__next_data__", "/_next/static/"]),
        ("Nuxt", "framework", &["__nuxt__", "/_nuxt/"]),
        (
            "React",
            "javascript-library",
            &["data-reactroot", "react-dom"],
        ),
        ("Vue.js", "javascript-library", &["data-v-", "__vue__"]),
        ("Angular", "framework", &["ng-version=", "ng-app="]),
        ("Svelte", "framework", &["svelte-", "__svelte"]),
        (
            "Drupal",
            "cms",
            &["drupal-settings-json", "/sites/default/files/"],
        ),
        ("Joomla", "cms", &["/media/jui/", "joomla!"]),
        ("Shopify", "platform", &["cdn.shopify.com", "shopify.theme"]),
        (
            "Bootstrap",
            "css-framework",
            &["bootstrap.min.css", "bootstrap.css"],
        ),
        (
            "Tailwind CSS",
            "css-framework",
            &["tailwindcss", "tailwind.config"],
        ),
    ];
    for (name, category, needles) in indicators {
        if let Some(needle) = needles.iter().find(|needle| lower.contains(**needle)) {
            push(
                (*name).to_string(),
                category,
                format!("HTML contains '{needle}'"),
                Confidence::medium("passive content fingerprint"),
            );
        }
    }

    if let Some(canonical) = &metadata.canonical {
        let _ = redacted_url(canonical);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_title_and_technologies() {
        let html = r#"<html lang="en"><head><title>Hello  World</title>
            <meta name="description" content="A page">
            <meta name="generator" content="WordPress 6">
            <link rel="canonical" href="/canonical"></head>
            <body><script src="/_next/static/app.js"></script></body></html>"#;
        let document = Html::parse_document(html);
        let meta = PageMetadata::from_html(
            &document,
            html,
            &BTreeMap::new(),
            &Url::parse("https://example.com/page").unwrap(),
        );
        assert_eq!(meta.title.as_deref(), Some("Hello World"));
        assert_eq!(meta.language.as_deref(), Some("en"));
        assert_eq!(
            meta.canonical.as_ref().unwrap().as_str(),
            "https://example.com/canonical"
        );
        assert!(
            meta.technologies
                .iter()
                .any(|tech| tech.name == "WordPress")
        );
        assert!(meta.technologies.iter().any(|tech| tech.name == "Next.js"));
    }
}
