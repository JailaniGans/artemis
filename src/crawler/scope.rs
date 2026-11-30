use url::Url;

use crate::storage::models::{ScopeMode, ScopeSummary, TargetInfo};
use crate::utils::domain::{
    effective_port, host_from_url, host_matches_or_subdomain, normalize_host, origin_of,
    registrable_domain,
};
use crate::utils::error::{ArtemisError, Result};

/// A validated scope for one scan target.
#[derive(Debug, Clone)]
pub struct Scope {
    pub target: TargetInfo,
    pub mode: ScopeMode,
    pub base_host: String,
    pub base_origin: String,
    pub base_port: Option<u16>,
    pub base_scheme: String,
    pub registrable: Option<String>,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub allow_private_network: bool,
}

impl Scope {
    pub fn new(
        url: &Url,
        mode: ScopeMode,
        include_paths: Vec<String>,
        exclude_paths: Vec<String>,
        allow_private_network: bool,
    ) -> Result<Self> {
        let host = host_from_url(url)
            .ok_or_else(|| ArtemisError::Target(format!("target has no valid host: {url}")))?;
        let registrable = registrable_domain(&host);
        let base_origin = origin_of(url);
        let base_port = effective_port(url);
        let base_scheme = url.scheme().to_string();
        let target = TargetInfo {
            input: url.to_string(),
            url: url.to_string(),
            scheme: url.scheme().to_string(),
            host: host.clone(),
            port: url.port(),
            registrable_domain: registrable.clone(),
        };

        let mut scope = Self {
            target,
            mode,
            base_host: host,
            base_origin,
            base_port,
            base_scheme,
            registrable,
            include_paths,
            exclude_paths,
            allow_private_network,
        };
        scope.normalize_paths();
        Ok(scope)
    }

    fn normalize_paths(&mut self) {
        self.include_paths = normalize_paths(&self.include_paths);
        self.exclude_paths = normalize_paths(&self.exclude_paths);
    }

    /// Check whether a URL is in scope and permitted by path filters.
    ///
    /// This performs no DNS lookups. Network-address safety is enforced by the
    /// fetcher and its DNS resolver.
    pub fn check(&self, url: &Url) -> std::result::Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("unsupported scheme '{}'", url.scheme()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("URL contains embedded credentials".to_string());
        }
        let host = host_from_url(url).ok_or_else(|| "URL has no valid host".to_string())?;

        let host_ok = match self.mode {
            ScopeMode::Origin => {
                host == self.base_host
                    && url.scheme() == self.base_scheme
                    && effective_port(url) == self.base_port
            }
            ScopeMode::Host => host == self.base_host,
            ScopeMode::Domain => {
                if self.base_host.parse::<std::net::IpAddr>().is_ok() {
                    host == self.base_host
                } else {
                    match &self.registrable {
                        Some(domain) => registrable_domain(&host)
                            .as_deref()
                            .is_some_and(|candidate| candidate == domain),
                        None => host == self.base_host,
                    }
                }
            }
        };
        if !host_ok {
            return Err(format!(
                "host {host} is outside the {} scope rooted at {}",
                self.mode, self.base_host
            ));
        }

        let path = url.path();
        if !self.include_paths.is_empty()
            && !self
                .include_paths
                .iter()
                .any(|prefix| path_matches(path, prefix))
        {
            return Err(format!("path {path} is not in the include-path list"));
        }
        if self
            .exclude_paths
            .iter()
            .any(|prefix| path_matches(path, prefix))
        {
            return Err(format!("path {path} is in the exclude-path list"));
        }
        Ok(())
    }

    pub fn allows_host(&self, host: &str) -> bool {
        let Some(host) = normalize_host(host) else {
            return false;
        };
        match self.mode {
            ScopeMode::Origin | ScopeMode::Host => host == self.base_host,
            ScopeMode::Domain => {
                if self.base_host.parse::<std::net::IpAddr>().is_ok() {
                    host == self.base_host
                } else {
                    self.registrable
                        .as_deref()
                        .is_some_and(|domain| host_matches_or_subdomain(&host, domain))
                }
            }
        }
    }

    pub fn summary(&self) -> ScopeSummary {
        let allowed_hosts = match self.mode {
            ScopeMode::Origin | ScopeMode::Host => vec![self.base_host.clone()],
            ScopeMode::Domain => self
                .registrable
                .clone()
                .map(|domain| vec![format!("*.{domain}"), domain])
                .unwrap_or_else(|| vec![self.base_host.clone()]),
        };
        ScopeSummary {
            target: self.target.url.clone(),
            mode: self.mode,
            base_host: self.base_host.clone(),
            base_origin: self.base_origin.clone(),
            registrable_domain: self.registrable.clone(),
            allowed_hosts,
            excluded_hosts: Vec::new(),
            include_paths: self.include_paths.clone(),
            exclude_paths: self.exclude_paths.clone(),
            allow_private_network: self.allow_private_network,
        }
    }
}

fn normalize_paths(paths: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for raw in paths {
        let mut path = raw.trim().to_string();
        if path.is_empty() {
            continue;
        }
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if path.len() > 1 {
            path = path.trim_end_matches('/').to_string();
        }
        if !result.contains(&path) {
            result.push(path);
        }
    }
    result
}

fn path_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The union of all scopes for a multi-target scan.
#[derive(Debug, Clone)]
pub struct ScopeSet {
    scopes: Vec<Scope>,
}

impl ScopeSet {
    pub fn new(scopes: Vec<Scope>) -> Self {
        Self { scopes }
    }

    pub fn check(&self, url: &Url) -> std::result::Result<(), String> {
        let mut last = String::from("URL is outside every configured scope");
        for scope in &self.scopes {
            match scope.check(url) {
                Ok(()) => return Ok(()),
                Err(reason) => last = reason,
            }
        }
        Err(last)
    }

    pub fn check_any(&self, url: &Url) -> bool {
        self.check(url).is_ok()
    }

    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    pub fn summaries(&self) -> Vec<ScopeSummary> {
        self.scopes.iter().map(Scope::summary).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(mode: ScopeMode, target: &str) -> Scope {
        Scope::new(
            &Url::parse(target).unwrap(),
            mode,
            Vec::new(),
            Vec::new(),
            false,
        )
        .unwrap()
    }

    #[test]
    fn host_scope_matches_host_only() {
        let scope = scope(ScopeMode::Host, "https://app.example.com/");
        assert!(
            scope
                .check(&Url::parse("http://app.example.com/a").unwrap())
                .is_ok()
        );
        assert!(
            scope
                .check(&Url::parse("https://api.example.com/").unwrap())
                .is_err()
        );
        assert!(
            scope
                .check(&Url::parse("https://example.com/").unwrap())
                .is_err()
        );
    }

    #[test]
    fn origin_scope_checks_scheme_and_port() {
        let scope = scope(ScopeMode::Origin, "https://example.com:8443/");
        assert!(
            scope
                .check(&Url::parse("https://example.com:8443/a").unwrap())
                .is_ok()
        );
        assert!(
            scope
                .check(&Url::parse("http://example.com:8443/a").unwrap())
                .is_err()
        );
        assert!(
            scope
                .check(&Url::parse("https://example.com/a").unwrap())
                .is_err()
        );
    }

    #[test]
    fn domain_scope_uses_registrable_domain() {
        let scope = scope(ScopeMode::Domain, "https://app.example.co.uk/");
        assert!(
            scope
                .check(&Url::parse("https://api.example.co.uk/a").unwrap())
                .is_ok()
        );
        assert!(
            scope
                .check(&Url::parse("https://evil.co.uk/a").unwrap())
                .is_err()
        );
    }

    #[test]
    fn path_filters_are_prefix_aware() {
        let scope = Scope::new(
            &Url::parse("https://example.com/").unwrap(),
            ScopeMode::Host,
            vec!["/app".to_string()],
            vec!["/app/private".to_string()],
            false,
        )
        .unwrap();
        assert!(
            scope
                .check(&Url::parse("https://example.com/app/x").unwrap())
                .is_ok()
        );
        assert!(
            scope
                .check(&Url::parse("https://example.com/apple").unwrap())
                .is_err()
        );
        assert!(
            scope
                .check(&Url::parse("https://example.com/app/private/x").unwrap())
                .is_err()
        );
    }
}
