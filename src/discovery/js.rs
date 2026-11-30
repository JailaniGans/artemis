use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, CallExpression, Expression, ObjectProperty, ObjectPropertyKind, PropertyKey,
    StringLiteral, TemplateLiteral,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{SourceType, Span};
use sha2::{Digest, Sha256};
use url::Url;

use crate::discovery::{DiscoveredParameter, DiscoveredUrl, classify_resource};
use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, JavaScriptFileRecord, JavaScriptKind, ParameterType,
    ResourceKind,
};
use crate::utils::normalize::{TemplateUrl, is_sensitive_param, template_from_str};
use crate::utils::time::now_iso;

#[derive(Debug, Clone)]
pub struct JsAnalysis {
    pub record: JavaScriptFileRecord,
    pub endpoints: Vec<DiscoveredUrl>,
    pub parameters: Vec<DiscoveredParameter>,
}

/// Statically analyze JavaScript. The source is never executed.
#[allow(clippy::too_many_arguments)]
pub fn analyze_javascript(
    source: &str,
    record_url: String,
    page_url: Option<Url>,
    evidence_url: Url,
    kind: JavaScriptKind,
    truncated: bool,
    max_findings: usize,
) -> JsAnalysis {
    let line_starts = line_starts(source);
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();
    let parse_errors = parsed.diagnostics.len();

    let mut visitor = JsVisitor {
        line_starts: &line_starts,
        strings: Vec::new(),
        parameter_names: Vec::new(),
        max_raw: max_findings.saturating_mul(8).max(64),
    };
    visitor.visit_program(&parsed.program);

    let source_kind = match kind {
        JavaScriptKind::External => DiscoverySource::JavascriptStatic,
        JavaScriptKind::Inline => DiscoverySource::InlineScript,
    };
    let mut endpoints = Vec::new();
    let mut seen = HashSet::new();
    for raw in visitor.strings {
        if !looks_like_url_candidate(&raw.value) {
            continue;
        }
        let Some(template) = template_from_str(&raw.value, &evidence_url) else {
            continue;
        };
        if template.path == "/" && template.query_params.is_empty() && !template.has_placeholders {
            continue;
        }
        if is_ignored_asset(&template.path) {
            continue;
        }
        let Some(url) = template_to_url(&template) else {
            continue;
        };
        let mut resource_kind = classify_inferred_resource(&template);
        let mut fetch = false;
        let lower = template.display.to_ascii_lowercase();
        if lower.contains("openapi") || lower.contains("swagger") {
            resource_kind = ResourceKind::OpenApi;
            fetch = !template.has_placeholders;
        } else if resource_kind == ResourceKind::Sitemap {
            fetch = !template.has_placeholders;
        } else {
            resource_kind = classify_resource(&url, resource_kind);
        }

        let key = format!(
            "{}|{}",
            template.identity,
            resource_kind_name(resource_kind)
        );
        if !seen.insert(key) {
            continue;
        }
        requires_fetch_allowed(&template, &mut fetch);
        endpoints.push(DiscoveredUrl {
            url,
            source: source_kind,
            evidence_kind: EvidenceKind::Inferred,
            resource_kind,
            method: None,
            confidence: Confidence::new(0.5, "static JavaScript string; not executed"),
            evidence_url: evidence_url.clone(),
            file: Some(record_url.clone()),
            line: Some(raw.line),
            note: Some(format!("JavaScript string: {}", truncate(&raw.value, 160))),
            fetch,
            template: Some(template),
        });
        if endpoints.len() >= max_findings {
            break;
        }
    }

    let mut parameters = Vec::new();
    let mut seen_params = HashSet::new();
    for raw in visitor.parameter_names {
        if !is_plausible_parameter(&raw.value) {
            continue;
        }
        if !seen_params.insert(raw.value.clone()) {
            continue;
        }
        parameters.push(DiscoveredParameter {
            name: raw.value,
            parameter_type: ParameterType::JavaScript,
            endpoint: None,
            path_pattern: None,
            source: source_kind,
            method: None,
            evidence_url: evidence_url.clone(),
            confidence: Confidence::new(0.45, "JavaScript parameter usage"),
            sensitive: false,
            evidence_kind: EvidenceKind::Inferred,
        });
        let _ = raw.line;
    }

    let sample_findings = endpoints
        .iter()
        .take(5)
        .map(|endpoint| {
            endpoint
                .template
                .as_ref()
                .map(|template| template.display.clone())
                .unwrap_or_else(|| endpoint.url.to_string())
        })
        .collect();

    let sha256 = format!("{:x}", Sha256::digest(source.as_bytes()));
    let record = JavaScriptFileRecord {
        url: record_url,
        page_url: page_url.map(|url| url.to_string()),
        kind,
        size: source.len(),
        sha256,
        lines: source.lines().count().max(1),
        endpoints_found: endpoints.len(),
        parameters_found: parameters.len(),
        parse_errors,
        truncated,
        analyzed_at: now_iso(),
        sample_findings,
    };

    JsAnalysis {
        record,
        endpoints,
        parameters,
    }
}

#[derive(Debug)]
struct RawString {
    value: String,
    line: u32,
}

#[derive(Debug)]
struct RawParameter {
    value: String,
    line: u32,
}

struct JsVisitor<'a> {
    line_starts: &'a [u32],
    strings: Vec<RawString>,
    parameter_names: Vec<RawParameter>,
    max_raw: usize,
}

impl<'a> Visit<'a> for JsVisitor<'_> {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if self.strings.len() < self.max_raw {
            if let Some(value) = it.value.as_str() {
                self.strings.push(RawString {
                    value: value.to_string(),
                    line: line_of(it.span, self.line_starts),
                });
            }
        }
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if self.strings.len() < self.max_raw {
            let mut value = String::new();
            for (index, quasi) in it.quasis.iter().enumerate() {
                if let Some(cooked) = quasi
                    .value
                    .cooked
                    .as_ref()
                    .and_then(|cooked| cooked.as_str())
                {
                    value.push_str(cooked);
                } else {
                    value.push_str(quasi.value.raw.as_str());
                }
                if let Some(expression) = it.expressions.get(index) {
                    value.push('{');
                    value.push_str(&placeholder_name(expression));
                    value.push('}');
                }
            }
            if !value.is_empty() {
                self.strings.push(RawString {
                    value,
                    line: line_of(it.span, self.line_starts),
                });
            }
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if self.parameter_names.len() < self.max_raw {
            if let Expression::StaticMemberExpression(member) = &it.callee {
                let method = member.property.name.as_str();
                if matches!(
                    method,
                    "get" | "set" | "append" | "delete" | "has" | "getAll"
                ) {
                    if let Some(Argument::StringLiteral(literal)) = it.arguments.first() {
                        if let Some(value) = literal.value.as_str() {
                            self.parameter_names.push(RawParameter {
                                value: value.to_string(),
                                line: line_of(it.span, self.line_starts),
                            });
                        }
                    }
                }
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if self.parameter_names.len() < self.max_raw {
            if property_key_name(&it.key).is_some_and(|name| name.eq_ignore_ascii_case("params")) {
                if let Expression::ObjectExpression(object) = &it.value {
                    for property in &object.properties {
                        if let ObjectPropertyKind::ObjectProperty(property) = property {
                            if let Some(name) = property_key_name(&property.key) {
                                self.parameter_names.push(RawParameter {
                                    value: name.to_string(),
                                    line: line_of(property.span, self.line_starts),
                                });
                            }
                        }
                    }
                }
            }
        }
        walk::walk_object_property(self, it);
    }
}

fn property_key_name<'a>(key: &'a PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(identifier) => Some(identifier.name.as_str()),
        PropertyKey::StaticStringLiteral(literal) => literal.value.as_str(),
        _ => None,
    }
}

fn placeholder_name(expression: &Expression<'_>) -> String {
    match expression {
        Expression::Identifier(identifier) => identifier.name.as_str().to_string(),
        Expression::StaticMemberExpression(member) => member.property.name.as_str().to_string(),
        _ => "param".to_string(),
    }
}

fn line_starts(source: &str) -> Vec<u32> {
    let mut starts = vec![0_u32];
    for (index, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            starts.push((index + 1) as u32);
        }
    }
    starts
}

fn line_of(span: Span, starts: &[u32]) -> u32 {
    let offset = span.start;
    let index = starts.partition_point(|start| *start <= offset);
    index.max(1) as u32
}

fn looks_like_url_candidate(value: &str) -> bool {
    let value = value.trim();
    if value.len() < 2 || value.len() > 8192 || value.contains(['\n', '\r', '\t', ' ']) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    lower.starts_with('/')
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("./")
        || lower.starts_with("../")
        || lower.starts_with('?')
        || lower.contains("/api/")
        || lower.contains("=http")
}

fn is_ignored_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or("");
    const IGNORED: &[&str] = &[
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
        ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip", ".map",
    ];
    IGNORED.iter().any(|extension| file.ends_with(extension))
}

fn classify_inferred_resource(template: &TemplateUrl) -> ResourceKind {
    let lower = template.path.to_ascii_lowercase();
    if lower.contains("sitemap") && lower.ends_with(".xml") {
        ResourceKind::Sitemap
    } else if lower.contains("openapi") || lower.contains("swagger") {
        ResourceKind::OpenApi
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
        ResourceKind::JavaScript
    } else {
        ResourceKind::Other
    }
}

fn template_to_url(template: &TemplateUrl) -> Option<Url> {
    let mut url = Url::parse(&format!("{}://{}/", template.scheme, template.host)).ok()?;
    url.set_path(&template.path);
    Some(url)
}

fn requires_fetch_allowed(template: &TemplateUrl, fetch: &mut bool) {
    if template.has_placeholders {
        *fetch = false;
    }
}

fn is_plausible_parameter(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_-.[]$".contains(ch))
        && !name.starts_with('.')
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

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value.chars().take(max).collect::<String>() + "..."
    }
}

fn _sensitive_parameter(name: &str) -> bool {
    is_sensitive_param(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_endpoints_and_parameters_without_executing() {
        let source = r#"
            const base = "/api";
            fetch(`/api/users/${userId}/posts?limit=10`);
            const params = new URLSearchParams();
            params.set("q", value);
            axios.get("/v1/items", { params: { page: 1, filter: "x" } });
            const docs = "/swagger.json";
        "#;
        let analysis = analyze_javascript(
            source,
            "https://example.com/app.js".to_string(),
            Some(Url::parse("https://example.com/").unwrap()),
            Url::parse("https://example.com/app.js").unwrap(),
            JavaScriptKind::External,
            false,
            100,
        );
        assert!(
            analysis.endpoints.iter().any(|endpoint| endpoint
                .template
                .as_ref()
                .unwrap()
                .path_pattern
                == "/api/users/{userId}/posts")
        );
        assert!(
            analysis
                .endpoints
                .iter()
                .any(|endpoint| endpoint.resource_kind == ResourceKind::OpenApi)
        );
        assert!(analysis.parameters.iter().any(|param| param.name == "page"));
        assert!(analysis.parameters.iter().any(|param| param.name == "q"));
    }

    #[test]
    fn template_placeholders_are_named() {
        let source = "const url = `/api/users/${userId}/items/${item.id}`;";
        let analysis = analyze_javascript(
            source,
            "https://example.com/app.js".to_string(),
            None,
            Url::parse("https://example.com/app.js").unwrap(),
            JavaScriptKind::External,
            false,
            100,
        );
        assert!(
            analysis.endpoints.iter().any(|endpoint| endpoint
                .template
                .as_ref()
                .unwrap()
                .path_pattern
                == "/api/users/{userId}/items/{id}")
        );
    }
}
