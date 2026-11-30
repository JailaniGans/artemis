use serde_json::Value;
use url::Url;

use crate::discovery::{DiscoveredParameter, DiscoveredUrl};
use crate::storage::models::{
    Confidence, DiscoverySource, EvidenceKind, HttpMethod, OpenApiDocumentRecord, ParameterType,
    ResourceKind,
};
use crate::utils::normalize::{TemplateUrl, is_sensitive_param, template_from_str};
use crate::utils::time::now_iso;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct OpenApiAnalysis {
    pub record: OpenApiDocumentRecord,
    pub endpoints: Vec<DiscoveredUrl>,
    pub parameters: Vec<DiscoveredParameter>,
}

/// Parse an OpenAPI 2/3 or Swagger document that was explicitly referenced.
pub fn analyze_openapi(body: &[u8], url: &Url) -> Option<OpenApiAnalysis> {
    let text = String::from_utf8_lossy(body);
    let value: Value = serde_json::from_str(&text)
        .or_else(|_| serde_yaml::from_str::<Value>(&text))
        .ok()?;
    let object = value.as_object()?;

    let spec_version = object
        .get("openapi")
        .or_else(|| object.get("swagger"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if spec_version.is_none() {
        return None;
    }

    let title = object
        .get("info")
        .and_then(Value::as_object)
        .and_then(|info| info.get("title"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let api_version = object
        .get("info")
        .and_then(Value::as_object)
        .and_then(|info| info.get("version"))
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let servers = extract_servers(object, url);
    let api_base = servers.first().cloned().unwrap_or_else(|| origin(url));

    let mut endpoints = Vec::new();
    let mut parameters = Vec::new();
    let mut sample_paths = Vec::new();
    let mut path_count = 0_usize;
    let mut operation_count = 0_usize;

    if let Some(paths) = object.get("paths").and_then(Value::as_object) {
        for (path, path_item) in paths {
            if !path.starts_with('/') {
                continue;
            }
            let Some(path_item) = path_item.as_object() else {
                continue;
            };
            path_count += 1;
            if sample_paths.len() < 20 {
                sample_paths.push(path.clone());
            }
            let path_parameters = path_item
                .get("parameters")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            for (method_name, operation) in path_item {
                let Some(method) = parse_method(method_name) else {
                    continue;
                };
                let Some(operation) = operation.as_object() else {
                    continue;
                };
                operation_count += 1;

                let joined = join_api_path(&api_base, path);
                let template = template_from_str(&joined, url);
                let (endpoint_url, path_pattern, display) = if let Some(template) = &template {
                    (
                        template_to_url(template),
                        template.path_pattern.clone(),
                        template.display.clone(),
                    )
                } else {
                    let Some(endpoint_url) = Url::parse(&joined).ok() else {
                        continue;
                    };
                    let path_pattern = crate::utils::normalize::route_pattern(endpoint_url.path());
                    let display = endpoint_url.to_string();
                    (Some(endpoint_url), path_pattern, display)
                };
                let Some(endpoint_url) = endpoint_url else {
                    continue;
                };

                endpoints.push(DiscoveredUrl {
                    url: endpoint_url,
                    source: DiscoverySource::OpenApi,
                    evidence_kind: EvidenceKind::SchemaDerived,
                    resource_kind: ResourceKind::Other,
                    method: Some(method),
                    confidence: Confidence::high("declared in an OpenAPI document"),
                    evidence_url: url.clone(),
                    file: None,
                    line: None,
                    note: Some(format!("OpenAPI {method} {path}")),
                    fetch: false,
                    template: template.clone(),
                });

                for parameter in path_parameters.iter().chain(
                    operation
                        .get("parameters")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten(),
                ) {
                    if let Some(record) = parameter_record(
                        parameter,
                        &endpoint_base(&display),
                        &path_pattern,
                        method,
                        url,
                    ) {
                        parameters.push(record);
                    }
                }

                if let Some(body_parameters) = request_body_parameters(operation) {
                    for name in body_parameters {
                        parameters.push(DiscoveredParameter {
                            name: name.clone(),
                            parameter_type: ParameterType::Body,
                            endpoint: Some(endpoint_base(&display)),
                            path_pattern: Some(path_pattern.clone()),
                            source: DiscoverySource::OpenApi,
                            method: Some(method),
                            evidence_url: url.clone(),
                            confidence: Confidence::high(
                                "request body schema in an OpenAPI document",
                            ),
                            sensitive: is_sensitive_param(&name),
                            evidence_kind: EvidenceKind::SchemaDerived,
                        });
                    }
                }
            }
        }
    }

    let mut schema_ref_count = 0_usize;
    count_refs(&value, &mut schema_ref_count);
    let sha256 = format!("{:x}", Sha256::digest(body));

    Some(OpenApiAnalysis {
        record: OpenApiDocumentRecord {
            url: url.to_string(),
            title,
            spec_version,
            api_version,
            servers,
            operation_count,
            path_count,
            schema_ref_count,
            sample_paths,
            sha256: Some(sha256),
            fetched_at: now_iso(),
        },
        endpoints,
        parameters,
    })
}

fn extract_servers(object: &serde_json::Map<String, Value>, url: &Url) -> Vec<String> {
    let mut servers = Vec::new();
    if let Some(items) = object.get("servers").and_then(Value::as_array) {
        for server in items {
            if let Some(server_url) = server
                .as_object()
                .and_then(|server| server.get("url"))
                .and_then(Value::as_str)
            {
                let resolved = url
                    .join(server_url)
                    .map(|url| url.to_string())
                    .unwrap_or_else(|_| server_url.to_string());
                if !servers.contains(&resolved) {
                    servers.push(resolved);
                }
            }
        }
    }
    if servers.is_empty() {
        if let Some(host) = object.get("host").and_then(Value::as_str) {
            let scheme = object
                .get("schemes")
                .and_then(Value::as_array)
                .and_then(|schemes| schemes.first())
                .and_then(Value::as_str)
                .unwrap_or(url.scheme());
            let base_path = object.get("basePath").and_then(Value::as_str).unwrap_or("");
            servers.push(format!(
                "{}://{}{}",
                scheme,
                host.trim_end_matches('/'),
                base_path.trim_end_matches('/')
            ));
        }
    }
    if servers.is_empty() {
        servers.push(origin(url));
    }
    servers
}

fn origin(url: &Url) -> String {
    let mut clone = url.clone();
    clone.set_path("");
    clone.set_query(None);
    clone.set_fragment(None);
    clone.to_string().trim_end_matches('/').to_string()
}

fn join_api_path(base: &str, path: &str) -> String {
    let mut base = base.trim().to_string();
    if let Some(query) = base.find('?') {
        base.truncate(query);
    }
    if base.starts_with("http://") || base.starts_with("https://") {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    } else {
        format!(
            "/{}/{}",
            base.trim_matches('/'),
            path.trim_start_matches('/')
        )
    }
}

fn template_to_url(template: &TemplateUrl) -> Option<Url> {
    let mut url = Url::parse(&format!("{}://{}/", template.scheme, template.host)).ok()?;
    url.set_path(&template.path);
    Some(url)
}

fn endpoint_base(display: &str) -> String {
    match display.find('?') {
        Some(index) => display[..index].to_string(),
        None => display.to_string(),
    }
}

fn parse_method(value: &str) -> Option<HttpMethod> {
    match value.to_ascii_lowercase().as_str() {
        "get" => Some(HttpMethod::Get),
        "post" => Some(HttpMethod::Post),
        "put" => Some(HttpMethod::Put),
        "patch" => Some(HttpMethod::Patch),
        "delete" => Some(HttpMethod::Delete),
        "head" => Some(HttpMethod::Head),
        "options" => Some(HttpMethod::Options),
        "trace" => Some(HttpMethod::Trace),
        _ => None,
    }
}

fn parameter_record(
    parameter: &Value,
    endpoint: &str,
    path_pattern: &str,
    method: HttpMethod,
    evidence: &Url,
) -> Option<DiscoveredParameter> {
    let object = parameter.as_object()?;
    if object.get("in").and_then(Value::as_str) == Some("header")
        && object.get("name").and_then(Value::as_str) == Some("Authorization")
    {
        // Header names are still evidence; values are never present.
    }
    let name = object.get("name").and_then(Value::as_str)?.to_string();
    if name.is_empty() {
        return None;
    }
    let location = object
        .get("in")
        .and_then(Value::as_str)
        .unwrap_or("query")
        .to_ascii_lowercase();
    let parameter_type = match location.as_str() {
        "query" => ParameterType::Query,
        "path" => ParameterType::Path,
        "header" => ParameterType::Header,
        "cookie" => ParameterType::Cookie,
        "body" => ParameterType::Body,
        _ => ParameterType::OpenApi,
    };
    Some(DiscoveredParameter {
        sensitive: is_sensitive_param(&name)
            || (parameter_type == ParameterType::Header
                && name.eq_ignore_ascii_case("authorization")),
        name,
        parameter_type,
        endpoint: Some(endpoint.to_string()),
        path_pattern: Some(path_pattern.to_string()),
        source: DiscoverySource::OpenApi,
        method: Some(method),
        evidence_url: evidence.clone(),
        confidence: Confidence::high("declared in an OpenAPI document"),
        evidence_kind: EvidenceKind::SchemaDerived,
    })
}

fn request_body_parameters(operation: &serde_json::Map<String, Value>) -> Option<Vec<String>> {
    let content = operation
        .get("requestBody")
        .and_then(Value::as_object)
        .and_then(|body| body.get("content"))
        .and_then(Value::as_object)?;
    let schema = content
        .values()
        .find_map(|media| media.as_object()?.get("schema"))
        .and_then(Value::as_object)?;
    let properties = schema.get("properties")?.as_object()?;
    Some(properties.keys().cloned().collect())
}

fn count_refs(value: &Value, count: &mut usize) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if key == "$ref" {
                    *count += 1;
                }
                count_refs(value, count);
            }
        }
        Value::Array(array) => {
            for value in array {
                count_refs(value, count);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openapi_paths_and_parameters() {
        let document = r#"{
          "openapi": "3.0.0",
          "info": {"title": "Example API", "version": "1.0"},
          "servers": [{"url": "https://api.example.com/v1"}],
          "paths": {
            "/users/{id}": {
              "get": {
                "parameters": [
                  {"name": "id", "in": "path"},
                  {"name": "expand", "in": "query"}
                ],
                "requestBody": {
                  "content": {
                    "application/json": {
                      "schema": {"properties": {"name": {"type": "string"}}}
                    }
                  }
                }
              }
            }
          }
        }"#;
        let analysis = analyze_openapi(
            document.as_bytes(),
            &Url::parse("https://example.com/openapi.json").unwrap(),
        )
        .unwrap();
        assert_eq!(analysis.record.path_count, 1);
        assert_eq!(analysis.record.operation_count, 1);
        assert!(
            analysis.endpoints.iter().any(|endpoint| endpoint
                .template
                .as_ref()
                .unwrap()
                .path_pattern
                == "/v1/users/{id}")
        );
        assert!(
            analysis
                .parameters
                .iter()
                .any(|param| param.name == "expand")
        );
        assert!(analysis.parameters.iter().any(|param| param.name == "name"));
    }

    #[test]
    fn rejects_non_openapi_json() {
        assert!(
            analyze_openapi(
                br#"{"hello":"world"}"#,
                &Url::parse("https://example.com/x.json").unwrap()
            )
            .is_none()
        );
    }
}
