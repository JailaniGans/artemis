//! Declarative transport configuration.
//!
//! Every transport technique is opt-in. [`TransportSettings::enabled`] must be
//! set explicitly (the CLI does this when a transform flag is supplied), and
//! validation refuses to silently ignore non-default settings.

use serde::{Deserialize, Serialize};

use crate::transport::bytes::BytePipeline;
use crate::transport::headers::HeaderMutationConfig;
use crate::transport::payload::PayloadConfig;
use crate::transport::proxy::{ProxyEndpoint, RotationStrategy, proxy_endpoint_duplicate};
use crate::transport::tls::{DEFAULT_TLS_PROFILE, builtin_profile};

const MAX_PROXIES: usize = 64;
const MAX_RAW_OPS: usize = 64;
const MAX_PAYLOAD_STAGES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSettings {
    /// Global switch. Validated against the rest of this section.
    pub enabled: bool,
    /// Explicit proxy endpoint URLs (http, https, socks5, socks5h).
    pub proxies: Vec<String>,
    pub proxy_rotation: RotationStrategy,
    pub headers: HeaderMutationConfig,
    /// Built-in TLS profile id.
    pub tls_profile: String,
    pub payload: PayloadConfig,
    /// Raw byte operations applied to the serialized request preview.
    pub raw: BytePipeline,
    /// Include before/after previews in the terminal report.
    pub show_preview: bool,
}

impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            proxies: Vec::new(),
            proxy_rotation: RotationStrategy::Sticky,
            headers: HeaderMutationConfig::default(),
            tls_profile: DEFAULT_TLS_PROFILE.to_string(),
            payload: PayloadConfig::default(),
            raw: BytePipeline::default(),
            show_preview: true,
        }
    }
}

impl TransportSettings {
    /// Whether any technique is configured.
    pub fn is_active(&self) -> bool {
        !self.proxies.is_empty()
            || self.headers.is_active()
            || !self.tls_profile.eq_ignore_ascii_case(DEFAULT_TLS_PROFILE)
            || self.payload.is_active()
            || !self.raw.is_empty()
    }

    /// Whether a payload value should be transformed before probing.
    pub fn payload_active(&self) -> bool {
        self.enabled && self.payload.is_active()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled && self.is_active() {
            return Err(
                "transport transforms are configured but transport.enabled is false".to_string(),
            );
        }
        if self.proxies.len() > MAX_PROXIES {
            return Err(format!(
                "at most {MAX_PROXIES} proxy endpoints may be configured"
            ));
        }
        let mut parsed = Vec::with_capacity(self.proxies.len());
        for raw in &self.proxies {
            let endpoint = ProxyEndpoint::parse(raw).map_err(|error| error.to_string())?;
            if proxy_endpoint_duplicate(&parsed, &endpoint) {
                return Err(format!("duplicate proxy endpoint '{}'", endpoint.display()));
            }
            parsed.push(endpoint);
        }

        self.headers.validate().map_err(|error| error.to_string())?;
        builtin_profile(&self.tls_profile)
            .ok_or_else(|| format!("unknown TLS profile '{}'", self.tls_profile))?;
        self.payload.validate().map_err(|error| error.to_string())?;
        if self.payload.encoders.len() + self.payload.normalizers.len() > MAX_PAYLOAD_STAGES {
            return Err(format!(
                "at most {MAX_PAYLOAD_STAGES} payload stages may be configured"
            ));
        }
        if self.raw.ops.len() > MAX_RAW_OPS {
            return Err(format!(
                "at most {MAX_RAW_OPS} byte operations may be configured"
            ));
        }
        self.raw.validate().map_err(|error| error.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::bytes::ByteOp;
    use crate::transport::payload::EncoderSpec;

    #[test]
    fn defaults_are_inactive_and_valid() {
        let settings = TransportSettings::default();
        assert!(!settings.is_active());
        settings.validate().unwrap();
    }

    #[test]
    fn inactive_settings_reject_configured_transforms() {
        let settings = TransportSettings {
            proxies: vec!["http://127.0.0.1:8080".to_string()],
            ..Default::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn enabled_settings_validate_each_section() {
        let settings = TransportSettings {
            enabled: true,
            proxies: vec!["socks5://127.0.0.1:9050".to_string()],
            proxy_rotation: RotationStrategy::RoundRobin,
            tls_profile: "tls13".to_string(),
            payload: PayloadConfig {
                encoders: vec![EncoderSpec::Base64],
                ..Default::default()
            },
            raw: BytePipeline::new(vec![ByteOp::Reverse], Some(4096)),
            ..Default::default()
        };
        settings.validate().unwrap();

        let mut bad = settings.clone();
        bad.tls_profile = "chrome".to_string();
        assert!(bad.validate().is_err());

        let mut dup = settings;
        dup.proxies = vec![
            "http://127.0.0.1:8080".to_string(),
            "http://127.0.0.1:8080".to_string(),
        ];
        assert!(dup.validate().is_err());
    }
}
