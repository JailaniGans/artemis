//! Explicit TLS client profiles.
//!
//! A profile is a *descriptive* connector configuration: TLS version bounds,
//! HTTP/1.1 preference and the advertised ALPN set. Profiles are never chosen
//! automatically and ARTEMIS does not claim to reproduce a browser's full TLS
//! fingerprint (cipher order, extensions, GREASE and so on). The fingerprint
//! text below is part of the report so the operator can see exactly what was
//! requested.

use serde::{Deserialize, Serialize};

/// TLS protocol version accepted by a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

impl TlsVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS1.2",
            Self::Tls13 => "TLS1.3",
        }
    }
}

/// A fully resolved, explicit TLS profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsProfile {
    pub id: String,
    pub description: String,
    pub min_version: Option<TlsVersion>,
    pub max_version: Option<TlsVersion>,
    pub http1_only: bool,
    pub alpn: Vec<String>,
    /// Honest summary of the fingerprint the backend will present.
    pub fingerprint: String,
}

impl TlsProfile {
    pub fn is_default(&self) -> bool {
        self.id == "default"
    }

    /// Compact one-line label for the terminal report.
    pub fn label(&self) -> String {
        let versions = match (self.min_version, self.max_version) {
            (None, None) => "TLS1.2-1.3".to_string(),
            (Some(min), Some(max)) if min == max => min.as_str().to_string(),
            (Some(min), None) => format!("{}+", min.as_str()),
            (None, Some(max)) => format!("<= {}", max.as_str()),
            (Some(min), Some(max)) => format!("{}-{}", min.as_str(), max.as_str()),
        };
        let protocol = if self.http1_only {
            "HTTP/1.1"
        } else {
            "ALPN h2/http1.1"
        };
        format!("{} ({versions}, {protocol})", self.id)
    }
}

/// Source of named TLS profiles.
pub trait TlsProfileProvider {
    fn profile(&self, id: &str) -> Option<TlsProfile>;
    fn available(&self) -> Vec<String>;
}

/// Built-in profile registry.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuiltinTlsProfiles;

impl TlsProfileProvider for BuiltinTlsProfiles {
    fn profile(&self, id: &str) -> Option<TlsProfile> {
        builtin_profile(id)
    }

    fn available(&self) -> Vec<String> {
        BUILTIN_PROFILE_IDS
            .iter()
            .map(|id| id.to_string())
            .collect()
    }
}

/// The id used when the operator does not request a profile.
pub const DEFAULT_TLS_PROFILE: &str = "default";

/// All profiles shipped with ARTEMIS.
pub const BUILTIN_PROFILE_IDS: &[&str] = &["default", "tls12", "tls13", "http1"];

/// Resolve a built-in profile by id.
pub fn builtin_profile(id: &str) -> Option<TlsProfile> {
    let profile = match id.trim().to_ascii_lowercase().as_str() {
        "default" => TlsProfile {
            id: "default".to_string(),
            description: "Backend defaults with TLS 1.2 and 1.3 enabled.".to_string(),
            min_version: None,
            max_version: None,
            http1_only: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint:
                "rustls default suite selection; ALPN h2,http/1.1; no browser impersonation."
                    .to_string(),
        },
        "tls12" => TlsProfile {
            id: "tls12".to_string(),
            description: "Force TLS 1.2 for endpoints that reject TLS 1.3.".to_string(),
            min_version: Some(TlsVersion::Tls12),
            max_version: Some(TlsVersion::Tls12),
            http1_only: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint:
                "rustls TLS1.2 suite selection; ALPN h2,http/1.1; no browser impersonation."
                    .to_string(),
        },
        "tls13" => TlsProfile {
            id: "tls13".to_string(),
            description: "Require TLS 1.3; fails fast against TLS 1.2-only peers.".to_string(),
            min_version: Some(TlsVersion::Tls13),
            max_version: Some(TlsVersion::Tls13),
            http1_only: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            fingerprint: "rustls TLS1.3 only; ALPN h2,http/1.1; no browser impersonation."
                .to_string(),
        },
        "http1" => TlsProfile {
            id: "http1".to_string(),
            description: "Negotiate TLS 1.2 or 1.3 but restrict framing to HTTP/1.1.".to_string(),
            min_version: Some(TlsVersion::Tls12),
            max_version: None,
            http1_only: true,
            alpn: vec!["http/1.1".to_string()],
            fingerprint:
                "rustls default suites; HTTP/1.1 only; ALPN http/1.1; no browser impersonation."
                    .to_string(),
        },
        _ => return None,
    };
    Some(profile)
}

/// Validate a profile id against the built-in registry.
pub fn validate_profile_id(id: &str) -> Result<(), String> {
    if builtin_profile(id).is_some() {
        Ok(())
    } else {
        Err(format!(
            "unknown TLS profile '{id}'; expected one of: {}",
            BUILTIN_PROFILE_IDS.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_built_in_profiles() {
        for id in BUILTIN_PROFILE_IDS {
            let profile = builtin_profile(id).unwrap();
            assert_eq!(&profile.id, id);
            assert!(!profile.fingerprint.is_empty());
        }
        assert!(builtin_profile("chrome").is_none());
    }

    #[test]
    fn validates_profile_ids() {
        assert!(validate_profile_id("tls13").is_ok());
        assert!(validate_profile_id("default").is_ok());
        assert!(validate_profile_id("safari").is_err());
    }

    #[test]
    fn labels_profiles_readably() {
        let profile = builtin_profile("tls13").unwrap();
        assert!(profile.label().contains("TLS1.3"));
        let http1 = builtin_profile("http1").unwrap();
        assert!(http1.label().contains("HTTP/1.1"));
    }
}
