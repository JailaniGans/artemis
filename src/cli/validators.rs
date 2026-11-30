//! Value parsers shared by the command-line definition.
//!
//! Each parser returns a human-readable error so clap can render it directly
//! below the offending option.

use crate::core::config::DiscoverySources;
use crate::storage::models::ScopeMode;
use crate::transport::bytes::{ByteOp, hex_decode};
use crate::transport::payload::{EncoderSpec, NormalizerSpec};
use crate::transport::proxy::{ProxyEndpoint, RotationStrategy};
use crate::transport::tls::validate_profile_id;

/// Parse the comma-separated `--discover` source list.
pub fn discovery(value: &str) -> Result<DiscoverySources, String> {
    DiscoverySources::parse_list(value)
}

/// Parse a scope mode (`origin`, `host` or `domain`).
pub fn scope(value: &str) -> Result<ScopeMode, String> {
    value.parse()
}

/// Reject empty custom header strings before they reach configuration.
pub fn header(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("header must not be empty; expected 'Name: value'".to_string());
    }
    if !value.contains(':') {
        return Err(format!(
            "invalid header '{value}'; expected the form 'Name: value'"
        ));
    }
    Ok(value.to_string())
}

/// Validate an explicit proxy endpoint.
pub fn proxy(value: &str) -> Result<String, String> {
    ProxyEndpoint::parse(value)
        .map(|endpoint| endpoint.url)
        .map_err(|error| error.to_string())
}

/// Parse a proxy rotation strategy.
pub fn proxy_rotation(value: &str) -> Result<RotationStrategy, String> {
    RotationStrategy::parse(value)
}

/// Validate a built-in TLS profile id.
pub fn tls_profile(value: &str) -> Result<String, String> {
    validate_profile_id(value)?;
    Ok(value.trim().to_ascii_lowercase())
}

/// Parse a payload encoder stage.
pub fn payload_encoder(value: &str) -> Result<EncoderSpec, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "identity" | "none" => Ok(EncoderSpec::Identity),
        "base64" | "b64" => Ok(EncoderSpec::Base64),
        "hex" => Ok(EncoderSpec::Hex),
        "reverse" => Ok(EncoderSpec::Reverse),
        other => Err(format!(
            "unknown payload encoder '{other}'; expected identity, base64, hex or reverse"
        )),
    }
}

/// Parse a payload normalizer stage (`name` or `name=value`).
pub fn payload_normalizer(value: &str) -> Result<NormalizerSpec, String> {
    let value = value.trim();
    let (name, argument) = match value.split_once('=') {
        Some((name, argument)) => (name.trim(), Some(argument)),
        None => (value, None),
    };
    match name.to_ascii_lowercase().as_str() {
        "trim" => Ok(NormalizerSpec::Trim),
        "lowercase" | "lower" => Ok(NormalizerSpec::Lowercase),
        "uppercase" | "upper" => Ok(NormalizerSpec::Uppercase),
        "collapse-whitespace" | "collapse" => Ok(NormalizerSpec::CollapseWhitespace),
        "prefix" => argument
            .filter(|argument| !argument.is_empty())
            .map(|argument| NormalizerSpec::Prefix {
                value: argument.to_string(),
            })
            .ok_or_else(|| "prefix normalizer requires a value, e.g. prefix=lab-".to_string()),
        "suffix" => argument
            .filter(|argument| !argument.is_empty())
            .map(|argument| NormalizerSpec::Suffix {
                value: argument.to_string(),
            })
            .ok_or_else(|| "suffix normalizer requires a value, e.g. suffix=-lab".to_string()),
        other => Err(format!(
            "unknown payload normalizer '{other}'; expected trim, lowercase, uppercase, collapse-whitespace, prefix=<value> or suffix=<value>"
        )),
    }
}

/// Parse a raw byte operation.
///
/// Accepted forms:
///
/// ```text
/// replace=<hex>:<hex>[:all]
/// insert=<offset>:<hex>
/// delete=<offset>:<length>
/// xor=<hex-byte>
/// hex-encode | hex-decode | reverse
/// ```
pub fn byte_op(value: &str) -> Result<ByteOp, String> {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    if lower == "hex-encode" {
        return Ok(ByteOp::HexEncode);
    }
    if lower == "hex-decode" {
        return Ok(ByteOp::HexDecode);
    }
    if lower == "reverse" {
        return Ok(ByteOp::Reverse);
    }

    let (name, rest) = value
        .split_once('=')
        .ok_or_else(|| format!("invalid byte op '{value}'; expected name=arguments"))?;
    let name = name.trim().to_ascii_lowercase();
    match name.as_str() {
        "replace" | "replace-all" => {
            let mut parts = rest.split(':');
            let find = parts
                .next()
                .ok_or_else(|| "replace requires find and replacement hex values".to_string())?;
            let replacement = parts
                .next()
                .ok_or_else(|| "replace requires find and replacement hex values".to_string())?;
            let all = match parts.next() {
                None => name == "replace-all",
                Some(flag) if flag.eq_ignore_ascii_case("all") => true,
                Some(flag) => {
                    return Err(format!("replace flag must be 'all', not '{flag}'"));
                }
            };
            hex_decode(find).map_err(|error| error.to_string())?;
            hex_decode(replacement).map_err(|error| error.to_string())?;
            Ok(ByteOp::Replace {
                find_hex: find.trim().to_string(),
                with_hex: replacement.trim().to_string(),
                all,
            })
        }
        "insert" => {
            let (offset, data) = rest
                .split_once(':')
                .ok_or_else(|| "insert requires '<offset>:<hex>'".to_string())?;
            let offset = offset
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid insert offset '{offset}'"))?;
            hex_decode(data).map_err(|error| error.to_string())?;
            Ok(ByteOp::Insert {
                offset,
                data_hex: data.trim().to_string(),
            })
        }
        "delete" => {
            let (offset, length) = rest
                .split_once(':')
                .ok_or_else(|| "delete requires '<offset>:<length>'".to_string())?;
            let offset = offset
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid delete offset '{offset}'"))?;
            let length = length
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid delete length '{length}'"))?;
            Ok(ByteOp::Delete { offset, length })
        }
        "xor" => {
            let byte = hex_decode(rest).map_err(|error| error.to_string())?;
            if byte.len() != 1 {
                return Err("xor requires exactly one hex byte, e.g. xor=5a".to_string());
            }
            Ok(ByteOp::Xor { key: byte[0] })
        }
        other => Err(format!(
            "unknown byte op '{other}'; expected replace, replace-all, insert, delete, xor, hex-encode, hex-decode or reverse"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_byte_operations() {
        assert!(matches!(
            byte_op("xor=5a").unwrap(),
            ByteOp::Xor { key: 0x5a }
        ));
        assert!(matches!(
            byte_op("insert=2:4142").unwrap(),
            ByteOp::Insert { offset: 2, .. }
        ));
        assert!(matches!(
            byte_op("delete=0:4").unwrap(),
            ByteOp::Delete {
                offset: 0,
                length: 4
            }
        ));
        assert!(matches!(
            byte_op("replace=61:62:all").unwrap(),
            ByteOp::Replace { all: true, .. }
        ));
        assert!(byte_op("xor=zz").is_err());
        assert!(byte_op("explode=1").is_err());
        assert!(byte_op("delete=1").is_err());
    }

    #[test]
    fn parses_payload_stages() {
        assert_eq!(payload_encoder("b64").unwrap(), EncoderSpec::Base64);
        assert_eq!(
            payload_normalizer("suffix=-lab").unwrap(),
            NormalizerSpec::Suffix {
                value: "-lab".to_string()
            }
        );
        assert!(payload_normalizer("prefix").is_err());
        assert!(payload_encoder("rot13").is_err());
    }

    #[test]
    fn rejects_unknown_profiles() {
        assert!(tls_profile("default").is_ok());
        assert!(tls_profile("chrome").is_err());
    }
}
