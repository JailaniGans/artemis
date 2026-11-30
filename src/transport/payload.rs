//! Composable payload transformation: payload -> encoders -> normalizers.
//!
//! Stages are generic encoders and normalizers for exercising input handling.
//! They are not exploit payloads and do not attempt to bypass filters. Each
//! pipeline records every stage so callers can show how an input was rendered
//! before it became a query value.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::transport::bytes::hex_encode;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PayloadError {
    #[error("payload value must not exceed {limit} bytes")]
    ValueTooLarge { limit: usize },
    #[error("payload stage '{stage}' exceeded the {limit}-byte output limit")]
    OutputTooLarge { stage: String, limit: usize },
    #[error("prefix/suffix value must not exceed {limit} bytes")]
    AffixTooLarge { limit: usize },
}

/// One encoder stage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncoderSpec {
    /// Pass the payload through unchanged.
    #[default]
    Identity,
    /// Standard base64 with padding.
    Base64,
    /// Lowercase hexadecimal.
    Hex,
    /// Reverse the byte order.
    Reverse,
}

/// One normalizer stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NormalizerSpec {
    /// Strip leading and trailing ASCII whitespace.
    Trim,
    Lowercase,
    Uppercase,
    CollapseWhitespace,
    /// Prefix the payload with a literal value.
    Prefix {
        value: String,
    },
    /// Append a literal value.
    Suffix {
        value: String,
    },
}

/// User-facing pipeline configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PayloadConfig {
    /// Base value before transformation.
    pub value: String,
    /// Encoders applied in order.
    pub encoders: Vec<EncoderSpec>,
    /// Normalizers applied in order after all encoders.
    pub normalizers: Vec<NormalizerSpec>,
    /// Upper bound for any intermediate stage.
    pub max_output_bytes: usize,
}

impl Default for PayloadConfig {
    fn default() -> Self {
        Self {
            value: "1".to_string(),
            encoders: Vec::new(),
            normalizers: Vec::new(),
            max_output_bytes: 8192,
        }
    }
}

impl PayloadConfig {
    pub fn is_active(&self) -> bool {
        !self.encoders.is_empty() || !self.normalizers.is_empty()
    }

    pub fn validate(&self) -> Result<(), PayloadError> {
        if self.value.len() > self.max_output_bytes {
            return Err(PayloadError::ValueTooLarge {
                limit: self.max_output_bytes,
            });
        }
        for normalizer in &self.normalizers {
            let length = match normalizer {
                NormalizerSpec::Prefix { value } | NormalizerSpec::Suffix { value } => value.len(),
                _ => 0,
            };
            if length > self.max_output_bytes {
                return Err(PayloadError::AffixTooLarge {
                    limit: self.max_output_bytes,
                });
            }
        }
        Ok(())
    }

    /// Stage labels in application order.
    pub fn stage_labels(&self) -> Vec<String> {
        self.encoders
            .iter()
            .map(|encoder| match encoder {
                EncoderSpec::Identity => "identity".to_string(),
                EncoderSpec::Base64 => "base64".to_string(),
                EncoderSpec::Hex => "hex".to_string(),
                EncoderSpec::Reverse => "reverse".to_string(),
            })
            .chain(self.normalizers.iter().map(|normalizer| match normalizer {
                NormalizerSpec::Trim => "trim".to_string(),
                NormalizerSpec::Lowercase => "lowercase".to_string(),
                NormalizerSpec::Uppercase => "uppercase".to_string(),
                NormalizerSpec::CollapseWhitespace => "collapse-whitespace".to_string(),
                NormalizerSpec::Prefix { value } => format!("prefix({})", preview(value)),
                NormalizerSpec::Suffix { value } => format!("suffix({})", preview(value)),
            }))
            .collect()
    }
}

/// A byte-level transformation stage.
pub trait PayloadStage: Send + Sync {
    fn label(&self) -> String;
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError>;
}

/// Marker for encoder stages.
pub trait Encoder: PayloadStage {}

/// Marker for normalizer stages.
pub trait Normalizer: PayloadStage {}

struct IdentityEncoder;
impl PayloadStage for IdentityEncoder {
    fn label(&self) -> String {
        "identity".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        Ok(input.to_vec())
    }
}
impl Encoder for IdentityEncoder {}

struct Base64Encoder;
impl PayloadStage for Base64Encoder {
    fn label(&self) -> String {
        "base64".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        use base64::Engine as _;
        Ok(base64::engine::general_purpose::STANDARD
            .encode(input)
            .into_bytes())
    }
}
impl Encoder for Base64Encoder {}

struct HexEncoder;
impl PayloadStage for HexEncoder {
    fn label(&self) -> String {
        "hex".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        Ok(hex_encode(input).into_bytes())
    }
}
impl Encoder for HexEncoder {}

struct ReverseEncoder;
impl PayloadStage for ReverseEncoder {
    fn label(&self) -> String {
        "reverse".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        let mut output = input.to_vec();
        output.reverse();
        Ok(output)
    }
}
impl Encoder for ReverseEncoder {}

struct TrimNormalizer;
impl PayloadStage for TrimNormalizer {
    fn label(&self) -> String {
        "trim".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        let start = input
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .unwrap_or(input.len());
        let end = input
            .iter()
            .rposition(|byte| !byte.is_ascii_whitespace())
            .map(|index| index + 1)
            .unwrap_or(start);
        Ok(input[start..end].to_vec())
    }
}
impl Normalizer for TrimNormalizer {}

struct CaseNormalizer {
    upper: bool,
}
impl PayloadStage for CaseNormalizer {
    fn label(&self) -> String {
        if self.upper { "uppercase" } else { "lowercase" }.to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        Ok(input
            .iter()
            .map(|byte| {
                if self.upper {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                }
            })
            .collect())
    }
}
impl Normalizer for CaseNormalizer {}

struct CollapseWhitespaceNormalizer;
impl PayloadStage for CollapseWhitespaceNormalizer {
    fn label(&self) -> String {
        "collapse-whitespace".to_string()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        let mut output = Vec::with_capacity(input.len());
        let mut in_space = false;
        for byte in input {
            if byte.is_ascii_whitespace() {
                if !in_space {
                    output.push(b' ');
                }
                in_space = true;
            } else {
                output.push(*byte);
                in_space = false;
            }
        }
        Ok(output)
    }
}
impl Normalizer for CollapseWhitespaceNormalizer {}

struct AffixNormalizer {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    label: String,
}
impl PayloadStage for AffixNormalizer {
    fn label(&self) -> String {
        self.label.clone()
    }
    fn apply(&self, input: &[u8]) -> Result<Vec<u8>, PayloadError> {
        let mut output = Vec::with_capacity(self.prefix.len() + input.len() + self.suffix.len());
        output.extend_from_slice(&self.prefix);
        output.extend_from_slice(input);
        output.extend_from_slice(&self.suffix);
        Ok(output)
    }
}
impl Normalizer for AffixNormalizer {}

fn build_encoder(spec: &EncoderSpec) -> Box<dyn Encoder> {
    match spec {
        EncoderSpec::Identity => Box::new(IdentityEncoder),
        EncoderSpec::Base64 => Box::new(Base64Encoder),
        EncoderSpec::Hex => Box::new(HexEncoder),
        EncoderSpec::Reverse => Box::new(ReverseEncoder),
    }
}

fn build_normalizer(spec: &NormalizerSpec) -> Box<dyn Normalizer> {
    match spec {
        NormalizerSpec::Trim => Box::new(TrimNormalizer),
        NormalizerSpec::Lowercase => Box::new(CaseNormalizer { upper: false }),
        NormalizerSpec::Uppercase => Box::new(CaseNormalizer { upper: true }),
        NormalizerSpec::CollapseWhitespace => Box::new(CollapseWhitespaceNormalizer),
        NormalizerSpec::Prefix { value } => Box::new(AffixNormalizer {
            prefix: value.as_bytes().to_vec(),
            suffix: Vec::new(),
            label: format!("prefix({})", preview(value)),
        }),
        NormalizerSpec::Suffix { value } => Box::new(AffixNormalizer {
            prefix: Vec::new(),
            suffix: value.as_bytes().to_vec(),
            label: format!("suffix({})", preview(value)),
        }),
    }
}

/// A compiled, composable payload pipeline.
pub struct PayloadPipeline {
    encoders: Vec<Box<dyn Encoder>>,
    normalizers: Vec<Box<dyn Normalizer>>,
    max_output_bytes: usize,
}

impl PayloadPipeline {
    pub fn from_config(config: &PayloadConfig) -> Result<Self, PayloadError> {
        config.validate()?;
        Ok(Self {
            encoders: config.encoders.iter().map(build_encoder).collect(),
            normalizers: config.normalizers.iter().map(build_normalizer).collect(),
            max_output_bytes: config.max_output_bytes,
        })
    }

    pub fn stage_labels(&self) -> Vec<String> {
        self.encoders
            .iter()
            .map(|stage| stage.label())
            .chain(self.normalizers.iter().map(|stage| stage.label()))
            .collect()
    }

    /// Apply every encoder, then every normalizer, recording each stage.
    pub fn render(&self, payload: &[u8]) -> Result<PayloadTrace, PayloadError> {
        if payload.len() > self.max_output_bytes {
            return Err(PayloadError::ValueTooLarge {
                limit: self.max_output_bytes,
            });
        }

        let input = payload.to_vec();
        let mut current = input.clone();
        let mut stages = Vec::new();

        for stage in &self.encoders {
            current = apply_stage(stage.as_ref(), &current, self.max_output_bytes, &mut stages)?;
        }
        let encoded = current.clone();
        for stage in &self.normalizers {
            current = apply_stage(stage.as_ref(), &current, self.max_output_bytes, &mut stages)?;
        }

        Ok(PayloadTrace {
            input,
            encoded,
            normalized: current,
            stages,
        })
    }
}

fn apply_stage(
    stage: &dyn PayloadStage,
    input: &[u8],
    limit: usize,
    stages: &mut Vec<PayloadStageTrace>,
) -> Result<Vec<u8>, PayloadError> {
    let output = stage.apply(input)?;
    if output.len() > limit {
        return Err(PayloadError::OutputTooLarge {
            stage: stage.label(),
            limit,
        });
    }
    stages.push(PayloadStageTrace {
        stage: stage.label(),
        bytes_before: input.len(),
        bytes_after: output.len(),
    });
    Ok(output)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadStageTrace {
    pub stage: String,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadTrace {
    pub input: Vec<u8>,
    pub encoded: Vec<u8>,
    pub normalized: Vec<u8>,
    pub stages: Vec<PayloadStageTrace>,
}

impl PayloadTrace {
    /// Final bytes as an RFC 3986 query component.
    ///
    /// Unreserved ASCII passes through; everything else is percent-encoded so
    /// arbitrary binary output can be carried in a URL.
    pub fn query_component(&self) -> String {
        percent_encode_component(&self.normalized)
    }
}

/// Percent-encode arbitrary bytes for use as a query value.
pub fn percent_encode_component(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for byte in bytes {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn preview(value: &str) -> String {
    let mut text = value.chars().take(24).collect::<String>();
    if value.chars().count() > 24 {
        text.push_str("...");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composes_encoders_then_normalizers() {
        let pipeline = PayloadPipeline::from_config(&PayloadConfig {
            encoders: vec![EncoderSpec::Base64],
            normalizers: vec![
                NormalizerSpec::Suffix {
                    value: "!".to_string(),
                },
                NormalizerSpec::Uppercase,
            ],
            ..Default::default()
        })
        .unwrap();

        let trace = pipeline.render(b"ab").unwrap();
        assert_eq!(trace.input, b"ab");
        assert_eq!(trace.encoded, b"YWI=");
        assert_eq!(trace.normalized, b"YWI=!");
        assert_eq!(trace.stages.len(), 3);
        assert_eq!(trace.query_component(), "YWI%3D%21");
    }

    #[test]
    fn percent_encodes_binary_output() {
        let pipeline = PayloadPipeline::from_config(&PayloadConfig {
            encoders: vec![EncoderSpec::Reverse],
            ..Default::default()
        })
        .unwrap();
        let trace = pipeline.render(&[0x00, 0xff, b'A']).unwrap();
        assert_eq!(trace.normalized, vec![b'A', 0xff, 0x00]);
        assert_eq!(trace.query_component(), "A%FF%00");
    }

    #[test]
    fn enforces_output_limit() {
        let pipeline = PayloadPipeline::from_config(&PayloadConfig {
            encoders: vec![EncoderSpec::Hex],
            max_output_bytes: 4,
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            pipeline.render(b"abc"),
            Err(PayloadError::OutputTooLarge { .. })
        ));
    }

    #[test]
    fn identity_is_a_no_op() {
        let pipeline = PayloadPipeline::from_config(&PayloadConfig {
            encoders: vec![EncoderSpec::Identity],
            normalizers: vec![NormalizerSpec::Trim],
            ..Default::default()
        })
        .unwrap();
        let trace = pipeline.render(b"  value  ").unwrap();
        assert_eq!(trace.normalized, b"value");
    }
}
