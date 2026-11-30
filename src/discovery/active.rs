//! Active discovery support: path wordlists, parameter candidates and
//! differential response fingerprints.
//!
//! Active requests are ordinary bounded GET requests. This module contains no
//! payload construction and never attempts to bypass an intermediary.

use std::collections::HashSet;
use std::path::Path;

use sha2::{Digest, Sha256};
use url::Url;

use crate::utils::error::{ArtemisError, Result};

/// A compact response fingerprint used to compare a baseline with probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub status: u16,
    pub length: usize,
    pub hash: String,
    pub content_type: Option<String>,
}

impl Fingerprint {
    pub fn from_parts(status: u16, body: &[u8], content_type: Option<&str>) -> Self {
        Self {
            status,
            length: body.len(),
            hash: format!("{:x}", Sha256::digest(body)),
            content_type: content_type.map(ToString::to_string),
        }
    }

    pub fn differs(&self, other: &Self) -> bool {
        self.status != other.status || self.hash != other.hash
    }
}

/// Load path candidates from a custom file, or the built-in list when no file
/// is configured. Blank lines and `#` comments are ignored.
pub fn load_path_wordlist(path: Option<&Path>, limit: usize) -> Result<Vec<String>> {
    let raw = match path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|error| {
                ArtemisError::Config(format!(
                    "failed to read wordlist {}: {error}",
                    path.display()
                ))
            })?;
            text.lines()
                .filter_map(normalize_word)
                .collect::<Vec<String>>()
        }
        None => DEFAULT_PATH_WORDS
            .iter()
            .filter_map(|word| normalize_word(word))
            .collect(),
    };

    Ok(dedup_limited(raw, limit))
}

/// Parameter names tried by the differential probe phase.
pub fn parameter_candidates(limit: usize) -> Vec<String> {
    let words = DEFAULT_PARAMETER_NAMES
        .iter()
        .filter_map(|word| normalize_parameter(word))
        .collect::<Vec<String>>();
    dedup_limited(words, limit)
}

/// A random control parameter name used to detect generic query reflection.
pub fn control_parameter_name() -> String {
    format!("artemis_ctrl_{:08x}", rand::random::<u32>())
}

/// Append a query parameter while preserving any existing query string.
pub fn with_query_parameter(base: &Url, name: &str, value: &str) -> Url {
    let mut url = base.clone();
    url.query_pairs_mut().append_pair(name, value);
    url
}

/// Append a query parameter whose value is already percent-encoded.
///
/// Used by the payload pipeline so encoded bytes are not escaped twice while
/// any existing query string is preserved byte for byte.
pub fn with_query_parameter_encoded(base: &Url, name: &str, encoded_value: &str) -> Url {
    let mut url = base.clone();
    let mut query = url.query().unwrap_or("").to_string();
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(name);
    query.push('=');
    query.push_str(encoded_value);
    url.set_query(Some(&query));
    url
}

/// Whether a URL path clearly points at a static asset that is not useful for
/// parameter probing.
pub fn is_static_asset(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or("");
    if file.is_empty() {
        return false;
    }
    const EXTENSIONS: &[&str] = &[
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif", ".woff",
        ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".ogg", ".mp3", ".wav", ".pdf", ".zip",
        ".gz", ".tar", ".rar", ".7z", ".exe", ".msi", ".dmg", ".apk", ".map", ".js", ".mjs",
        ".cjs", ".wasm",
    ];
    EXTENSIONS.iter().any(|extension| file.ends_with(extension))
}

/// Whether a response content type is worth parameter probing.
pub fn is_probeable_content_type(content_type: Option<&str>) -> bool {
    let Some(content_type) = content_type else {
        return true;
    };
    let lower = content_type.to_ascii_lowercase();
    lower.contains("text/html")
        || lower.contains("application/xhtml")
        || lower.contains("application/json")
        || lower.contains("text/plain")
        || lower.contains("application/xml")
        || lower.contains("text/xml")
}

fn normalize_word(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') || raw.starts_with("//") {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return None;
    }
    let mut word = raw
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if word.is_empty() {
        return None;
    }
    if !word.starts_with('/') {
        word.insert(0, '/');
    }
    if word.len() > 2048 {
        return None;
    }
    Some(word)
}

fn normalize_parameter(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "_-.[]".contains(ch))
    {
        return None;
    }
    if name.starts_with('.') {
        return None;
    }
    Some(name.to_string())
}

fn dedup_limited(words: Vec<String>, limit: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for word in words {
        if result.len() >= limit {
            break;
        }
        if seen.insert(word.clone()) {
            result.push(word);
        }
    }
    result
}

/// A small, curated set of commonly deployed hidden paths. Applications should
/// provide a custom wordlist for deeper coverage; this list keeps the default
/// scan bounded and predictable.
pub const DEFAULT_PATH_WORDS: &[&str] = &[
    "/admin",
    "/administrator",
    "/admin/login",
    "/admin/dashboard",
    "/login",
    "/logout",
    "/signin",
    "/signup",
    "/register",
    "/auth",
    "/oauth",
    "/oauth2",
    "/sso",
    "/dashboard",
    "/account",
    "/accounts",
    "/profile",
    "/settings",
    "/config",
    "/configuration",
    "/setup",
    "/install",
    "/backup",
    "/backups",
    "/db",
    "/database",
    "/sql",
    "/dump",
    "/export",
    "/import",
    "/.git",
    "/.git/config",
    "/.git/HEAD",
    "/.svn",
    "/.hg",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/env",
    "/secrets",
    "/secret",
    "/private",
    "/internal",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/api/docs",
    "/api-docs",
    "/api/swagger",
    "/v1",
    "/v2",
    "/v3",
    "/rest",
    "/graphql",
    "/graphiql",
    "/playground",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/docs",
    "/documentation",
    "/redoc",
    "/health",
    "/healthz",
    "/ready",
    "/readiness",
    "/live",
    "/liveness",
    "/metrics",
    "/status",
    "/version",
    "/info",
    "/debug",
    "/debug/vars",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/test",
    "/tests",
    "/testing",
    "/staging",
    "/dev",
    "/development",
    "/demo",
    "/sandbox",
    "/upload",
    "/uploads",
    "/download",
    "/downloads",
    "/files",
    "/file",
    "/media",
    "/images",
    "/assets",
    "/static",
    "/public",
    "/tmp",
    "/temp",
    "/cache",
    "/logs",
    "/log",
    "/console",
    "/phpmyadmin",
    "/pma",
    "/adminer",
    "/jenkins",
    "/gitlab",
    "/github",
    "/bitbucket",
    "/monitoring",
    "/grafana",
    "/kibana",
    "/prometheus",
    "/sentry",
    "/webhook",
    "/webhooks",
    "/callback",
    "/callbacks",
    "/cron",
    "/jobs",
    "/queue",
    "/worker",
    "/workers",
    "/users",
    "/user",
    "/teams",
    "/organizations",
    "/orgs",
    "/projects",
    "/project",
    "/workspaces",
    "/billing",
    "/invoices",
    "/payments",
    "/orders",
    "/products",
    "/reports",
    "/analytics",
    "/search",
    "/help",
    "/support",
    "/contact",
    "/about",
    "/terms",
    "/privacy",
    "/security",
    "/.well-known",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/change-password",
    "/security.txt",
    "/humans.txt",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/manifest.json",
    "/site.webmanifest",
    "/web.config",
    "/app.config",
    "/config.json",
    "/config.yml",
    "/config.yaml",
    "/config.php",
    "/server-status",
    "/server-info",
    "/trace",
    "/.DS_Store",
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/database.sql",
    "/dump.sql",
];

/// Common query parameter names used as active probe candidates.
pub const DEFAULT_PARAMETER_NAMES: &[&str] = &[
    "id",
    "user_id",
    "userId",
    "account_id",
    "accountId",
    "uid",
    "uuid",
    "page",
    "limit",
    "offset",
    "per_page",
    "page_size",
    "sort",
    "order",
    "filter",
    "q",
    "query",
    "search",
    "s",
    "keyword",
    "term",
    "lang",
    "language",
    "locale",
    "country",
    "region",
    "timezone",
    "redirect",
    "redirect_uri",
    "return",
    "return_url",
    "next",
    "callback",
    "url",
    "uri",
    "path",
    "file",
    "filename",
    "dir",
    "folder",
    "download",
    "upload",
    "token",
    "access_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "sid",
    "debug",
    "test",
    "admin",
    "role",
    "permissions",
    "scope",
    "include",
    "exclude",
    "fields",
    "expand",
    "embed",
    "format",
    "type",
    "action",
    "cmd",
    "command",
    "method",
    "mode",
    "view",
    "template",
    "theme",
    "layout",
    "output",
    "json",
    "jsonp",
    "cache",
    "nocache",
    "raw",
    "pretty",
    "verbose",
    "trace",
    "email",
    "username",
    "name",
    "first_name",
    "last_name",
    "phone",
    "mobile",
    "address",
    "city",
    "state",
    "zip",
    "postal",
    "country_code",
    "currency",
    "amount",
    "price",
    "quantity",
    "status",
    "enabled",
    "active",
    "verified",
    "created_at",
    "updated_at",
    "date",
    "start",
    "end",
    "from",
    "to",
    "since",
    "until",
    "ts",
    "nonce",
    "csrf",
    "csrf_token",
    "_method",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_limits_wordlists() {
        let words = load_path_wordlist(None, 5).unwrap();
        assert_eq!(words.len(), 5);
        assert!(words.iter().all(|word| word.starts_with('/')));
    }

    #[test]
    fn appends_parameters_without_dropping_existing_query() {
        let url = Url::parse("https://example.com/search?q=rust").unwrap();
        let probe = with_query_parameter(&url, "page", "1");
        assert!(probe.as_str().contains("q=rust"));
        assert!(probe.as_str().contains("page=1"));
    }

    #[test]
    fn parameter_candidates_are_bounded() {
        let candidates = parameter_candidates(3);
        assert_eq!(candidates.len(), 3);
    }
}
