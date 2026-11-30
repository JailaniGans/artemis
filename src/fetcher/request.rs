use std::collections::BTreeMap;

use reqwest::header::HeaderMap;
use url::Url;

use crate::utils::normalize::{has_sensitive_query, redacted_url};

/// Render request headers for reports and HAR output with credentials removed.
pub fn redact_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut output = BTreeMap::new();
    for name in headers.keys() {
        let values = headers
            .get_all(name)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        output.insert(
            name.as_str().to_ascii_lowercase(),
            redact_header_value(name.as_str(), &values),
        );
    }
    output
}

/// Redact a single header value when the header is sensitive or carries a URL.
pub fn redact_header_value(name: &str, value: &str) -> String {
    if is_sensitive_header(name) {
        return "[REDACTED]".to_string();
    }
    if name.eq_ignore_ascii_case("location")
        || name.eq_ignore_ascii_case("content-location")
        || name.eq_ignore_ascii_case("referer")
        || name.eq_ignore_ascii_case("origin")
    {
        if let Ok(url) = Url::parse(value) {
            if has_sensitive_query(&url) || !url.query().is_none() {
                return redacted_url(&url);
            }
        }
    }
    value.to_string()
}

/// Whether a request or response header commonly carries credentials.
pub fn is_sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-amz-security-token"
            | "x-goog-api-key"
    ) || name.contains("api-key")
        || name.contains("apikey")
        || name.contains("access-token")
        || name.contains("auth-token")
}
