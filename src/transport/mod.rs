//! Modular request-transport layer.
//!
//! Each technique lives in its own module behind a small trait:
//!
//! | Module | Trait | Purpose |
//! | --- | --- | --- |
//! | [`bytes`] | [`bytes::ByteOp`] / [`bytes::BytePipeline`] | Binary-safe byte transforms |
//! | [`raw`] | [`raw::RawRequest`] | Serialized HTTP/1.1 request plans |
//! | [`proxy`] | [`proxy::ProxyProvider`] | Explicit proxy endpoint selection |
//! | [`headers`] | [`headers::HeaderMutator`] | Header/User-Agent mutation with diffs |
//! | [`tls`] | [`tls::TlsProfileProvider`] | Explicit TLS connector profiles |
//! | [`payload`] | [`payload::Encoder`] / [`payload::Normalizer`] | Payload pipelines |
//! | [`config`] | [`config::TransportSettings`] | Declarative, validated settings |
//!
//! Everything is opt-in. ARTEMIS does not discover proxies automatically,
//! impersonate a specific browser, or randomize requests to evade a WAF.

pub mod bytes;
pub mod config;
pub mod headers;
pub mod payload;
pub mod proxy;
pub mod raw;
pub mod tls;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::transport::bytes::{BytePipeline, BytePreview};
use crate::transport::config::TransportSettings;
use crate::transport::headers::{ConfiguredHeaderMutator, HeaderDiff, HeaderError, HeaderMutator};
use crate::transport::payload::{PayloadError, PayloadPipeline};
use crate::transport::proxy::{ProxyEndpoint, ProxyError, ProxyRotator};
use crate::transport::raw::RawTransform;
use crate::transport::tls::{BuiltinTlsProfiles, TlsProfile, TlsProfileProvider};

const PREVIEW_LIMIT: usize = 512;

/// A compiled transport layer shared by the fetcher and the scan engine.
pub struct TransportRuntime {
    settings: TransportSettings,
    proxies: Option<ProxyRotator>,
    header_mutator: Option<Box<dyn HeaderMutator>>,
    tls: TlsProfile,
    payload: Option<PayloadPipeline>,
    raw: BytePipeline,
}

impl TransportRuntime {
    /// Compile validated settings into runtime components.
    ///
    /// Returns `None` when transport is disabled, which keeps the default scan
    /// path completely unchanged.
    pub fn from_settings(settings: &TransportSettings) -> Result<Option<Self>, String> {
        settings.validate()?;
        if !settings.enabled || !settings.is_active() {
            return Ok(None);
        }

        let mut endpoints = Vec::with_capacity(settings.proxies.len());
        for raw in &settings.proxies {
            endpoints.push(ProxyEndpoint::parse(raw).map_err(proxy_error)?);
        }
        let proxies = ProxyRotator::new(endpoints, settings.proxy_rotation).map_err(proxy_error)?;

        let header_mutator = if settings.headers.is_active() {
            let mutator = ConfiguredHeaderMutator::new(&settings.headers).map_err(header_error)?;
            Some(Box::new(mutator) as Box<dyn HeaderMutator>)
        } else {
            None
        };

        let tls = BuiltinTlsProfiles
            .profile(&settings.tls_profile)
            .ok_or_else(|| format!("unknown TLS profile '{}'", settings.tls_profile))?;

        let payload = if settings.payload.is_active() {
            Some(PayloadPipeline::from_config(&settings.payload).map_err(payload_error)?)
        } else {
            None
        };

        Ok(Some(Self {
            settings: settings.clone(),
            proxies,
            header_mutator,
            tls,
            payload,
            raw: settings.raw.clone(),
        }))
    }

    pub fn settings(&self) -> &TransportSettings {
        &self.settings
    }

    pub fn tls(&self) -> &TlsProfile {
        &self.tls
    }

    pub fn proxy_rotator(&self) -> Option<&ProxyRotator> {
        self.proxies.as_ref()
    }

    pub fn header_mutator(&self) -> Option<&dyn HeaderMutator> {
        self.header_mutator.as_deref()
    }

    pub fn raw_pipeline(&self) -> &BytePipeline {
        &self.raw
    }

    /// Select the proxy index for the next request.
    pub fn select_proxy(&self) -> Option<usize> {
        self.proxies.as_ref().and_then(ProxyRotator::select)
    }

    /// Apply the configured header policy, returning a diff when there is one.
    pub fn mutate_headers(
        &self,
        base: &BTreeMap<String, String>,
    ) -> Result<Option<HeaderDiff>, HeaderError> {
        match &self.header_mutator {
            Some(mutator) => mutator.mutate(base).map(Some),
            None => Ok(None),
        }
    }

    /// Render an active payload for a probe value.
    pub fn probe_value(&self, default: &str) -> Result<String, PayloadError> {
        match &self.payload {
            Some(pipeline) => {
                let trace = pipeline.render(self.settings.payload.value.as_bytes())?;
                Ok(trace.query_component())
            }
            None => Ok(default.to_string()),
        }
    }

    /// Describe the runtime configuration for the terminal report.
    pub fn summary(
        &self,
        sample_url: Option<&Url>,
        base_headers: &BTreeMap<String, String>,
    ) -> TransportSummary {
        let mut summary = TransportSummary {
            enabled: true,
            proxy_rotation: self
                .proxies
                .as_ref()
                .map(|rotator| rotator.strategy().to_string())
                .unwrap_or_else(|| "direct".to_string()),
            tls_profile: self.tls.label(),
            tls_description: self.tls.description.clone(),
            tls_fingerprint: self.tls.fingerprint.clone(),
            ..Default::default()
        };

        if let Some(rotator) = &self.proxies {
            summary.proxies = rotator
                .endpoints()
                .iter()
                .map(ProxyEndpoint::display)
                .collect();
        }

        if let Some(mutator) = &self.header_mutator {
            summary.header_policy = mutator.describe();
            match mutator.preview(base_headers) {
                Ok(diff) => {
                    summary.header_changes = diff.lines();
                    summary.preserved_headers = diff.preserved;
                }
                Err(error) => summary
                    .header_changes
                    .push(format!("mutation error: {error}")),
            }
        }

        if let Some(pipeline) = &self.payload {
            summary.payload_stages = pipeline.stage_labels();
            if let Ok(trace) = pipeline.render(self.settings.payload.value.as_bytes()) {
                summary.payload_preview = Some(format!(
                    "{} -> {}",
                    String::from_utf8_lossy(&trace.input),
                    trace.query_component()
                ));
            }
        }

        if !self.raw.is_empty() {
            summary.raw_ops = self.raw.describe();
            if self.settings.show_preview {
                if let Some(url) = sample_url {
                    let request =
                        raw::RawRequest::new("GET", url).with_headers(base_headers.clone());
                    if let Ok(transform) = raw::transform(&request, &self.raw, PREVIEW_LIMIT) {
                        let RawTransform { before, after, .. } = transform;
                        summary.raw_before = Some(before);
                        summary.raw_after = Some(after);
                    }
                }
            }
        }

        summary
    }
}

/// Serializable description of the active transport layer.
///
/// Stored in the scan report so `history show` can reproduce the same summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSummary {
    pub enabled: bool,
    pub proxies: Vec<String>,
    pub proxy_rotation: String,
    pub tls_profile: String,
    pub tls_description: String,
    pub tls_fingerprint: String,
    pub header_policy: Vec<String>,
    pub header_changes: Vec<String>,
    pub preserved_headers: Vec<String>,
    pub payload_stages: Vec<String>,
    pub payload_preview: Option<String>,
    pub raw_ops: Vec<String>,
    pub raw_before: Option<BytePreview>,
    pub raw_after: Option<BytePreview>,
}

impl TransportSummary {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

fn proxy_error(error: ProxyError) -> String {
    error.to_string()
}

fn header_error(error: HeaderError) -> String {
    error.to_string()
}

fn payload_error(error: PayloadError) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::bytes::ByteOp;
    use crate::transport::payload::EncoderSpec;
    use crate::transport::proxy::RotationStrategy;

    fn base_headers() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("user-agent".to_string(), "artemis/1.0".to_string()),
            ("accept".to_string(), "*/*".to_string()),
        ])
    }

    #[test]
    fn disabled_transport_compiles_to_none() {
        assert!(
            TransportRuntime::from_settings(&TransportSettings::default())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn builds_full_runtime_and_summary() {
        let settings = TransportSettings {
            enabled: true,
            proxies: vec!["http://127.0.0.1:8080".to_string()],
            proxy_rotation: RotationStrategy::RoundRobin,
            tls_profile: "http1".to_string(),
            headers: crate::transport::headers::HeaderMutationConfig {
                user_agents: vec!["lab/1.0".to_string()],
                ..Default::default()
            },
            payload: crate::transport::payload::PayloadConfig {
                encoders: vec![EncoderSpec::Hex],
                ..Default::default()
            },
            raw: BytePipeline::new(vec![ByteOp::Reverse], Some(4096)),
            ..Default::default()
        };
        let runtime = TransportRuntime::from_settings(&settings).unwrap().unwrap();
        let url = Url::parse("https://example.com/").unwrap();
        let summary = runtime.summary(Some(&url), &base_headers());

        assert!(summary.enabled);
        assert_eq!(summary.proxies.len(), 1);
        assert_eq!(summary.proxy_rotation, "round-robin");
        assert!(summary.tls_profile.contains("http1"));
        assert_eq!(summary.header_changes.len(), 1);
        assert_eq!(summary.payload_stages, vec!["hex"]);
        assert_eq!(summary.raw_ops, vec!["reverse"]);
        assert!(summary.raw_before.is_some());
        assert!(summary.raw_after.is_some());
    }

    #[test]
    fn probe_value_uses_payload_pipeline() {
        let settings = TransportSettings {
            enabled: true,
            payload: crate::transport::payload::PayloadConfig {
                value: "a".to_string(),
                encoders: vec![EncoderSpec::Hex],
                ..Default::default()
            },
            tls_profile: "tls13".to_string(),
            ..Default::default()
        };
        let runtime = TransportRuntime::from_settings(&settings).unwrap().unwrap();
        assert_eq!(runtime.probe_value("1").unwrap(), "61");
    }
}
