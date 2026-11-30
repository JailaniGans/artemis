use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::Regex;
use url::{Url, form_urlencoded};

/// A query parameter name and whether its value is considered sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryParamInfo {
    pub name: String,
    pub sensitive: bool,
}

/// Result of normalizing an observed URL.
#[derive(Debug, Clone)]
pub struct NormalizedUrl {
    /// Clean URL used for the actual request (fragment removed, credentials
    /// stripped, path encoding normalized). Query ordering is preserved.
    pub url: Url,
    /// Stable identity key with sorted query pairs. Contains raw values and is
    /// intended for in-memory deduplication only, never for reports.
    pub identity: String,
    /// Redacted, human-readable URL preserving the original query order.
    pub display: String,
    /// Redacted, human-readable URL with sorted query pairs.
    pub normalized_display: String,
    /// Normalized path with no query string.
    pub path: String,
    /// Route-clustered path pattern (for example `/users/{numeric_id}`).
    pub path_pattern: String,
    pub query_params: Vec<QueryParamInfo>,
    pub sensitive_query: bool,
}

/// A statically discovered URL template, possibly containing `{placeholder}`
/// segments derived from JavaScript template literals.
#[derive(Debug, Clone)]
pub struct TemplateUrl {
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub path_pattern: String,
    pub display: String,
    pub identity: String,
    pub query_params: Vec<QueryParamInfo>,
    pub sensitive_query: bool,
    pub explicit_absolute: bool,
    pub has_placeholders: bool,
}

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .expect("valid uuid regex")
});
static DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid date regex"));
static HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[0-9a-f]{16,}$").expect("valid hex regex"));
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
        .expect("valid jwt regex")
});
static LONG_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{24,}$").expect("valid token regex"));
static NUMERIC_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{1,12})\.([A-Za-z0-9]{1,8})$").expect("valid numeric extension regex")
});
static UUID_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([A-Za-z0-9]{1,8})$",
    )
    .expect("valid uuid extension regex")
});
static ABSOLUTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(https?)://([^/?#]+)(.*)$").expect("valid absolute regex"));
static SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").expect("valid scheme regex"));

const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/// Parse and validate a target provided on the command line or in a file.
///
/// Bare hostnames get an `https://` scheme. Credentials, fragments and
/// non-HTTP(S) schemes are rejected.
pub fn parse_target(input: &str, max_url_length: usize) -> std::result::Result<Url, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("target is empty".to_string());
    }
    if trimmed.len() > max_url_length {
        return Err(format!(
            "target exceeds the configured maximum URL length ({max_url_length} bytes)"
        ));
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let mut url = Url::parse(&candidate).map_err(|error| format!("invalid URL: {error}"))?;

    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "unsupported URL scheme '{scheme}'; only http and https are allowed"
            ));
        }
    }

    if url.host_str().is_none() {
        return Err("target URL has no host".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("target URLs must not contain embedded credentials".to_string());
    }

    url.set_fragment(None);
    Ok(url)
}

/// Normalize an observed URL for deduplication and reporting.
pub fn normalize_url(url: &Url) -> NormalizedUrl {
    let mut clean = url.clone();
    clean.set_fragment(None);
    let _ = clean.set_username("");
    clean.set_password(None).ok();

    let path = normalize_percent_encoding(clean.path());
    clean.set_path(&path);

    let raw_pairs: Vec<(String, String)> = clean
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();

    let query_params: Vec<QueryParamInfo> = raw_pairs
        .iter()
        .map(|(name, _)| QueryParamInfo {
            name: name.clone(),
            sensitive: is_sensitive_param(name),
        })
        .collect();
    let sensitive_query = query_params.iter().any(|param| param.sensitive);

    let display = build_display(&clean, &raw_pairs, false);
    let mut sorted_pairs = raw_pairs.clone();
    sorted_pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let normalized_display = build_display(&clean, &sorted_pairs, true);

    let mut canonical = clean.clone();
    if sorted_pairs.is_empty() {
        canonical.set_query(None);
    } else {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs(sorted_pairs.iter().map(|(n, v)| (n, v)));
        let query = serializer.finish();
        canonical.set_query(Some(&query));
    }
    canonical.set_fragment(None);

    let path_pattern = route_pattern(&path);
    let identity = canonical.to_string();

    NormalizedUrl {
        url: clean,
        identity,
        display,
        normalized_display,
        path,
        path_pattern,
        query_params,
        sensitive_query,
    }
}

/// Produce a redacted URL string suitable for reports and logs.
pub fn redacted_url(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_fragment(None);
    let _ = clean.set_username("");
    clean.set_password(None).ok();
    let pairs: Vec<(String, String)> = clean
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    build_display(&clean, &pairs, false)
}

fn build_display(url: &Url, pairs: &[(String, String)], sorted_already: bool) -> String {
    let mut clone = url.clone();
    clone.set_fragment(None);
    let _ = clone.set_username("");
    clone.set_password(None).ok();

    let pairs = if sorted_already {
        pairs.to_vec()
    } else {
        pairs.to_vec()
    };
    if pairs.is_empty() {
        clone.set_query(None);
        return clone.to_string();
    }

    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs.iter().map(|(name, value)| {
        if is_sensitive_param(name) {
            (name.as_str(), "[REDACTED]")
        } else {
            (name.as_str(), value.as_str())
        }
    }));
    let query = serializer.finish();
    clone.set_query(Some(&query));
    clone.to_string()
}

/// Parse a static URL template found in JavaScript.
pub fn template_from_str(raw: &str, base: &Url) -> Option<TemplateUrl> {
    let raw = raw.trim();
    if raw.len() < 2
        || raw.len() > 8192
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('<')
        || raw.contains('>')
    {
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
        "chrome-extension:",
        "file:",
        "ftp:",
        "ws:",
        "wss:",
    ] {
        if lower.starts_with(prefix) {
            return None;
        }
    }

    let has_placeholders = raw.contains('{') && raw.contains('}');

    let (scheme, host, mut rest, explicit_absolute) = if let Some(caps) = ABSOLUTE_RE.captures(raw)
    {
        let scheme = caps.get(1)?.as_str().to_ascii_lowercase();
        let authority = caps.get(2)?.as_str();
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let probe = Url::parse(&format!("{scheme}://{authority}/")).ok()?;
        let host = probe.host_str()?.to_ascii_lowercase();
        (scheme, host, caps.get(3)?.as_str().to_string(), true)
    } else if SCHEME_RE.is_match(raw) {
        return None;
    } else {
        let scheme = base.scheme().to_ascii_lowercase();
        let host = base.host_str()?.to_ascii_lowercase();
        let rest = if raw.starts_with('/') {
            raw.to_string()
        } else if let Some(stripped) = raw.strip_prefix("./") {
            let dir = base
                .path()
                .rsplit_once('/')
                .map(|(dir, _)| dir)
                .unwrap_or("");
            format!("{dir}/{stripped}")
        } else if raw.starts_with("../") {
            let dir = base
                .path()
                .rsplit_once('/')
                .map(|(dir, _)| dir)
                .unwrap_or("");
            format!("{dir}/{raw}")
        } else if raw.starts_with('?') {
            format!("{}{raw}", base.path())
        } else {
            format!("/{raw}")
        };
        (scheme, host, rest, false)
    };

    if rest.is_empty() {
        rest.push('/');
    }
    if let Some(hash) = rest.find('#') {
        rest.truncate(hash);
    }

    let (path_raw, query_raw) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest.as_str(), None),
    };

    let mut path = if path_raw.starts_with('/') {
        path_raw.to_string()
    } else {
        format!("/{path_raw}")
    };
    path = remove_dot_segments(&path);
    path = normalize_template_path(&path);

    let mut query_params = Vec::new();
    let mut display_query = String::new();
    let mut identity_query_parts = Vec::new();
    let mut sensitive_query = false;

    if let Some(query) = query_raw {
        let mut display_parts = Vec::new();
        for part in query.split('&').filter(|part| !part.is_empty()) {
            let (name_raw, value_raw) = part.split_once('=').unwrap_or((part, ""));
            let name = percent_decode_str(name_raw)
                .decode_utf8_lossy()
                .into_owned();
            if name.is_empty() {
                continue;
            }
            let value = percent_decode_str(value_raw)
                .decode_utf8_lossy()
                .into_owned();
            let sensitive = is_sensitive_param(&name);
            sensitive_query |= sensitive;
            query_params.push(QueryParamInfo {
                name: name.clone(),
                sensitive,
            });
            identity_query_parts.push(format!("{name}={value}"));
            display_parts.push(if sensitive {
                format!("{name}=[REDACTED]")
            } else {
                format!("{name}={value}")
            });
        }
        display_query = display_parts.join("&");
        identity_query_parts.sort();
    }

    let path_pattern = route_pattern(&path);
    let origin = format!("{scheme}://{host}");
    let identity = if identity_query_parts.is_empty() {
        format!("{origin}{path}")
    } else {
        format!("{origin}{path}?{}", identity_query_parts.join("&"))
    };
    let display = if display_query.is_empty() {
        format!("{origin}{path}")
    } else {
        format!("{origin}{path}?{display_query}")
    };

    Some(TemplateUrl {
        scheme,
        host,
        path,
        path_pattern,
        display,
        identity,
        query_params,
        sensitive_query,
        explicit_absolute,
        has_placeholders,
    })
}

fn normalize_template_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '{' || (ch == '$' && chars.peek() == Some(&'{')) {
            if ch == '$' {
                chars.next();
            }
            out.push('{');
            let mut inner = String::new();
            for next in chars.by_ref() {
                if next == '}' {
                    break;
                }
                inner.push(next);
            }
            let inner = sanitize_placeholder(&inner);
            out.push_str(&inner);
            out.push('}');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else if !out.starts_with('/') {
        format!("/{out}")
    } else {
        out
    }
}

fn sanitize_placeholder(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "param".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Convert a concrete path into a route pattern by clustering likely dynamic
/// segments while keeping stable, human-readable names.
pub fn route_pattern(path: &str) -> String {
    let path = normalize_percent_encoding(path);
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }

    let mut out = String::with_capacity(path.len());
    let mut first = true;
    for segment in path.split('/') {
        if first {
            first = false;
            if segment.is_empty() {
                continue;
            }
        }
        out.push('/');
        if segment.is_empty() {
            continue;
        }

        if segment.starts_with('{') && segment.ends_with('}') && segment.len() > 2 {
            out.push('{');
            out.push_str(&sanitize_placeholder(&segment[1..segment.len() - 1]));
            out.push('}');
            continue;
        }

        out.push_str(&cluster_segment(segment));
    }

    if out.is_empty() { "/".to_string() } else { out }
}

fn cluster_segment(segment: &str) -> String {
    if UUID_RE.is_match(segment) {
        return "{uuid}".to_string();
    }
    if DATE_RE.is_match(segment) {
        return "{date}".to_string();
    }
    if JWT_RE.is_match(segment) {
        return "{jwt}".to_string();
    }
    if segment.chars().all(|c| c.is_ascii_digit()) && !segment.is_empty() {
        return "{numeric_id}".to_string();
    }
    if HEX_RE.is_match(segment) {
        return "{hex_id}".to_string();
    }
    if let Some(caps) = UUID_EXT_RE.captures(segment) {
        return format!("{{uuid}}.{}", caps.get(2).map_or("", |m| m.as_str()));
    }
    if let Some(caps) = NUMERIC_EXT_RE.captures(segment) {
        return format!("{{numeric_id}}.{}", caps.get(2).map_or("", |m| m.as_str()));
    }
    if LONG_TOKEN_RE.is_match(segment)
        && segment.chars().any(|c| c.is_ascii_digit())
        && segment.chars().any(|c| c.is_ascii_alphabetic())
    {
        return "{token}".to_string();
    }
    segment.to_string()
}

/// Normalize percent-encoding: decode unreserved characters and uppercase the
/// hex digits of reserved escapes. This keeps semantically significant escapes
/// such as `%2F` intact.
pub fn normalize_percent_encoding(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let rest = &value[index + 1..];
        if rest.len() >= 2 {
            let hex = &rest[..2];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                if UNRESERVED.contains(&byte) {
                    out.push(byte as char);
                    chars.next();
                    chars.next();
                    continue;
                }
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
                chars.next();
                chars.next();
                continue;
            }
        }
        out.push('%');
    }
    out
}

fn remove_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = format!("/{}", stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    if out.is_empty() { "/".to_string() } else { out }
}

/// Whether a parameter name commonly carries credentials or secrets.
pub fn is_sensitive_param(name: &str) -> bool {
    let name = name
        .trim()
        .trim_start_matches('$')
        .to_ascii_lowercase()
        .replace(['-', ' '], "_");

    if matches!(
        name.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "api_key"
            | "apikey"
            | "auth"
            | "authorization"
            | "session"
            | "sessionid"
            | "session_id"
            | "sid"
            | "jwt"
            | "signature"
            | "sig"
            | "key"
            | "credentials"
            | "credential"
            | "csrf"
            | "csrf_token"
            | "xsrf"
            | "xsrf_token"
            | "nonce"
            | "otp"
            | "code"
            | "private_key"
            | "access_key"
            | "secret_key"
    ) {
        return true;
    }

    const NEEDLES: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "session",
        "apikey",
        "api_key",
        "authorization",
        "signature",
        "credential",
        "private_key",
        "access_key",
    ];
    NEEDLES.iter().any(|needle| name.contains(needle))
}

/// Convert a path to a URL-safe template for reports.
pub fn normalize_template_for_report(value: &str) -> String {
    value.replace(' ', "%20")
}

/// Check whether a URL contains a query parameter whose value should not be
/// cached or persisted.
pub fn has_sensitive_query(url: &Url) -> bool {
    url.query_pairs()
        .any(|(name, _)| is_sensitive_param(name.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_sorts_query() {
        let url = Url::parse("https://Example.COM:443/a/../b/%7Euser?b=2&a=1#frag").unwrap();
        let normalized = normalize_url(&url);
        assert_eq!(normalized.path, "/b/~user");
        assert!(normalized.identity.ends_with("/b/~user?a=1&b=2"));
        assert!(normalized.display.ends_with("/b/~user?b=2&a=1"));
    }

    #[test]
    fn redacts_sensitive_values() {
        let url = Url::parse("https://example.com/x?q=rust&token=abc123&page=2").unwrap();
        let normalized = normalize_url(&url);
        assert!(normalized.display.contains("token=%5BREDACTED%5D"));
        assert!(!normalized.display.contains("abc123"));
        assert!(normalized.sensitive_query);
    }

    #[test]
    fn clusters_dynamic_segments() {
        assert_eq!(route_pattern("/users/1"), "/users/{numeric_id}");
        assert_eq!(
            route_pattern("/users/550e8400-e29b-41d4-a716-446655440000"),
            "/users/{uuid}"
        );
        assert_eq!(route_pattern("/api/users/{userId}"), "/api/users/{userId}");
        assert_eq!(route_pattern("/reports/2024-01-31"), "/reports/{date}");
        assert_eq!(route_pattern("/"), "/");
    }

    #[test]
    fn parses_templates() {
        let base = Url::parse("https://example.com/app/main.js").unwrap();
        let template = template_from_str("/api/users/${userId}/posts", &base).unwrap();
        assert_eq!(template.path, "/api/users/{userId}/posts");
        assert_eq!(template.path_pattern, "/api/users/{userId}/posts");
        assert_eq!(template.host, "example.com");
        assert!(template.has_placeholders);

        let absolute =
            template_from_str("https://api.example.com/v1/items/${itemId}", &base).unwrap();
        assert_eq!(absolute.host, "api.example.com");
        assert_eq!(absolute.path, "/v1/items/{itemId}");
    }

    #[test]
    fn normalizes_percent_encoding() {
        assert_eq!(normalize_percent_encoding("/a%7eb%2fc"), "/a~b%2Fc");
    }
}
