use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Normalize a hostname (or IP literal) to a canonical lowercase form.
///
/// IPv6 brackets are removed. Returns `None` for malformed hosts.
pub fn normalize_host(input: &str) -> Option<String> {
    let mut raw = input.trim();
    if raw.is_empty() {
        return None;
    }

    // Tolerate bracketed IPv6 input.
    if raw.starts_with('[') && raw.ends_with(']') && raw.len() > 2 {
        raw = &raw[1..raw.len() - 1];
    }

    if raw.ends_with('.') {
        raw = raw.trim_end_matches('.');
    }

    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.chars().any(char::is_whitespace)
    {
        return None;
    }

    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }

    match Host::parse(raw).ok()? {
        Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() || domain.len() > 253 {
                None
            } else {
                Some(domain)
            }
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// Extract a canonical host string from a URL.
pub fn host_from_url(url: &Url) -> Option<String> {
    url.host_str().and_then(normalize_host)
}

/// True when the host is an IP address literal.
pub fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Return the registrable domain (eTLD+1) using the embedded Public Suffix List.
///
/// IP addresses are returned unchanged. `localhost` and other single-label
/// hosts have no registrable domain.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_host(host)?;
    if is_ip_literal(&host) {
        return Some(host);
    }
    psl::domain_str(&host).map(|d| d.to_ascii_lowercase())
}

/// Whether `host` equals `expected` or is a subdomain of it.
pub fn host_matches_or_subdomain(host: &str, expected: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let expected = expected.trim_end_matches('.').to_ascii_lowercase();
    host == expected || host.ends_with(&format!(".{expected}"))
}

/// Return the URL origin without a trailing slash (`scheme://host[:port]`).
pub fn origin_of(url: &Url) -> String {
    let mut clone = url.clone();
    clone.set_path("");
    clone.set_query(None);
    clone.set_fragment(None);
    let mut value = clone.to_string();
    while value.ends_with('/') {
        value.pop();
    }
    value
}

/// Effective port for a URL, taking default ports into account.
pub fn effective_port(url: &Url) -> Option<u16> {
    url.port_or_known_default()
}

/// Whether an IP address must not be contacted by default.
///
/// This blocks loopback, private, link-local, shared, documentation,
/// multicast, benchmarking and otherwise reserved address space.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_forbidden_ipv4(ip),
        IpAddr::V6(ip) => is_forbidden_ipv6(ip),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let in_range = |base: [u8; 4], prefix: u32| -> bool {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(base)) & mask)
    };

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || in_range([100, 64, 0, 0], 10) // CGNAT
        || in_range([192, 0, 0, 0], 24) // IETF protocol assignments
        || in_range([198, 18, 0, 0], 15) // benchmarking
        || octets[0] == 0
        || octets[0] >= 240
        || ip == Ipv4Addr::new(255, 255, 255, 255)
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }

    let segments = ip.segments();
    let unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let link_local = (segments[0] & 0xffc0) == 0xfe80;
    let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let multicast = segments[0] & 0xff00 == 0xff00;

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || unique_local
        || link_local
        || documentation
        || multicast
}

/// Hostnames that always refer to local or special-use namespaces.
pub fn is_forbidden_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host == "home.arpa"
        || host.ends_with(".test")
        || host.ends_with(".invalid")
        || host.ends_with(".example")
}

/// Resolve a hostname and validate every resolved address.
///
/// Returns the validated addresses. When `allow_private` is true the checks are
/// skipped, which is intended only for explicitly authorized internal scans and
/// for tests.
pub async fn resolve_and_validate(
    host: &str,
    allow_private: bool,
) -> std::result::Result<Vec<IpAddr>, String> {
    let normalized = normalize_host(host).ok_or_else(|| format!("invalid host: {host}"))?;

    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if !allow_private && is_forbidden_ip(ip) {
            return Err(format!(
                "refusing to contact non-public address {ip} for host {normalized}"
            ));
        }
        return Ok(vec![ip]);
    }

    if !allow_private && is_forbidden_hostname(&normalized) {
        return Err(format!(
            "refusing to contact local or special-use hostname {normalized}"
        ));
    }

    let addrs: Vec<IpAddr> = tokio::net::lookup_host((normalized.as_str(), 0))
        .await
        .map_err(|error| format!("DNS resolution failed for {normalized}: {error}"))?
        .map(|addr| addr.ip())
        .collect();

    if addrs.is_empty() {
        return Err(format!(
            "DNS resolution returned no addresses for {normalized}"
        ));
    }

    if !allow_private {
        let blocked: Vec<IpAddr> = addrs
            .iter()
            .copied()
            .filter(|ip| is_forbidden_ip(*ip))
            .collect();
        if !blocked.is_empty() {
            return Err(format!(
                "refusing to contact {normalized}: DNS resolved to non-public address {}",
                blocked
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts() {
        assert_eq!(
            normalize_host(" Example.COM. ").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_host("[::1]").as_deref(), Some("::1"));
        assert_eq!(normalize_host("bad/host"), None);
    }

    #[test]
    fn finds_registrable_domains() {
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("127.0.0.1").as_deref(),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn blocks_private_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(
                is_forbidden_ip(ip.parse().unwrap()),
                "{ip} should be blocked"
            );
        }
        assert!(!is_forbidden_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:2800:220:1::1".parse().unwrap()));
    }
}
