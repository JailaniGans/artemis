//! Raw byte transformations for request/response diagnostics.
//!
//! Operations work on `&[u8]`, never on `&str`, so arbitrary binary bodies and
//! malformed HTTP messages can be exercised without assuming UTF-8. Every
//! pipeline keeps the original bytes and a per-step trace so callers can show
//! the request before and after transformation.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ByteError {
    #[error("replace pattern must not be empty")]
    EmptyPattern,

    #[error("offset {offset} exceeds buffer length {length}")]
    OffsetOutOfRange { offset: usize, length: usize },

    #[error("invalid hex string: {0}")]
    InvalidHex(String),

    #[error("transformed bytes exceed the configured limit of {limit} bytes")]
    TooLarge { limit: usize },
}

/// One deterministic byte transformation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ByteOp {
    /// Replace `find_hex` with `with_hex`, either once or everywhere.
    Replace {
        find_hex: String,
        with_hex: String,
        #[serde(default)]
        all: bool,
    },
    /// Insert arbitrary bytes at a byte offset.
    Insert { offset: usize, data_hex: String },
    /// Delete a byte range.
    Delete { offset: usize, length: usize },
    /// XOR every byte with a single key. Intended for parser testing.
    Xor { key: u8 },
    /// Change the representation to lowercase hexadecimal.
    HexEncode,
    /// Decode a hexadecimal representation back into raw bytes.
    HexDecode,
    /// Reverse the byte order.
    Reverse,
}

impl ByteOp {
    pub fn label(&self) -> String {
        match self {
            Self::Replace { all, .. } => {
                if *all {
                    "replace-all".to_string()
                } else {
                    "replace".to_string()
                }
            }
            Self::Insert { .. } => "insert".to_string(),
            Self::Delete { .. } => "delete".to_string(),
            Self::Xor { key } => format!("xor-{key:02x}"),
            Self::HexEncode => "hex-encode".to_string(),
            Self::HexDecode => "hex-decode".to_string(),
            Self::Reverse => "reverse".to_string(),
        }
    }

    /// Apply this operation to a byte buffer.
    pub fn apply(&self, input: &[u8]) -> Result<Vec<u8>, ByteError> {
        match self {
            Self::Replace {
                find_hex,
                with_hex,
                all,
            } => {
                let find = hex_decode(find_hex)?;
                if find.is_empty() {
                    return Err(ByteError::EmptyPattern);
                }
                let replacement = hex_decode(with_hex)?;
                Ok(replace_bytes(input, &find, &replacement, *all))
            }
            Self::Insert { offset, data_hex } => {
                let data = hex_decode(data_hex)?;
                if *offset > input.len() {
                    return Err(ByteError::OffsetOutOfRange {
                        offset: *offset,
                        length: input.len(),
                    });
                }
                let mut output = Vec::with_capacity(input.len() + data.len());
                output.extend_from_slice(&input[..*offset]);
                output.extend_from_slice(&data);
                output.extend_from_slice(&input[*offset..]);
                Ok(output)
            }
            Self::Delete { offset, length } => {
                if *offset > input.len() {
                    return Err(ByteError::OffsetOutOfRange {
                        offset: *offset,
                        length: input.len(),
                    });
                }
                let end = offset.saturating_add(*length).min(input.len());
                let mut output = Vec::with_capacity(input.len());
                output.extend_from_slice(&input[..*offset]);
                output.extend_from_slice(&input[end..]);
                Ok(output)
            }
            Self::Xor { key } => Ok(input.iter().map(|byte| byte ^ key).collect()),
            Self::HexEncode => Ok(hex_encode(input).into_bytes()),
            Self::HexDecode => {
                let text = String::from_utf8_lossy(input);
                hex_decode(&text)
            }
            Self::Reverse => {
                let mut output = input.to_vec();
                output.reverse();
                Ok(output)
            }
        }
    }
}

/// A composable sequence of byte operations with a bounded output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BytePipeline {
    pub ops: Vec<ByteOp>,
    pub max_output_bytes: Option<usize>,
}

impl BytePipeline {
    pub fn new(ops: Vec<ByteOp>, max_output_bytes: Option<usize>) -> Self {
        Self {
            ops,
            max_output_bytes,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn describe(&self) -> Vec<String> {
        self.ops.iter().map(ByteOp::label).collect()
    }

    /// Validate static properties that do not depend on the input buffer.
    pub fn validate(&self) -> Result<(), ByteError> {
        if let Some(limit) = self.max_output_bytes {
            if limit == 0 {
                return Err(ByteError::TooLarge { limit });
            }
        }
        for op in &self.ops {
            if let ByteOp::Replace {
                find_hex, with_hex, ..
            } = op
            {
                if hex_decode(find_hex)?.is_empty() {
                    return Err(ByteError::EmptyPattern);
                }
                let _ = hex_decode(with_hex)?;
            }
        }
        Ok(())
    }

    /// Apply every operation in order and retain a complete trace.
    pub fn apply(&self, input: &[u8]) -> Result<ByteTransformTrace, ByteError> {
        let before = input.to_vec();
        let mut current = before.clone();
        let mut steps = Vec::with_capacity(self.ops.len());

        for op in &self.ops {
            let previous = current.clone();
            current = op.apply(&previous)?;
            if let Some(limit) = self.max_output_bytes {
                if current.len() > limit {
                    return Err(ByteError::TooLarge { limit });
                }
            }
            steps.push(ByteStep {
                op: op.label(),
                bytes_before: previous.len(),
                bytes_after: current.len(),
                changed: previous != current,
            });
        }

        Ok(ByteTransformTrace {
            before,
            after: current,
            steps,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteStep {
    pub op: String,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteTransformTrace {
    pub before: Vec<u8>,
    pub after: Vec<u8>,
    pub steps: Vec<ByteStep>,
}

impl ByteTransformTrace {
    pub fn changed(&self) -> bool {
        self.before != self.after
    }

    pub fn preview_before(&self, limit: usize) -> BytePreview {
        preview(&self.before, limit)
    }

    pub fn preview_after(&self, limit: usize) -> BytePreview {
        preview(&self.after, limit)
    }
}

/// A loss-tolerant view of arbitrary bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePreview {
    pub bytes: usize,
    pub truncated: bool,
    /// Lossy UTF-8 rendering for humans. Never used for transformations.
    pub text: String,
    /// Lowercase hexadecimal of the captured bytes.
    pub hex: String,
}

pub fn preview(bytes: &[u8], limit: usize) -> BytePreview {
    let captured = bytes.len().min(limit);
    let slice = &bytes[..captured];
    BytePreview {
        bytes: bytes.len(),
        truncated: bytes.len() > captured,
        text: String::from_utf8_lossy(slice).into_owned(),
        hex: hex_encode(slice),
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(value: &str) -> Result<Vec<u8>, ByteError> {
    let cleaned = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))
        .unwrap_or(value.trim())
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != ':' && *ch != '_' && *ch != '-')
        .collect::<String>();

    if cleaned.len() % 2 != 0 {
        return Err(ByteError::InvalidHex(format!(
            "'{value}' has an odd number of hex digits"
        )));
    }

    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let chars = cleaned.as_bytes();
    let mut index = 0;
    while index < chars.len() {
        let high = hex_value(chars[index]).ok_or_else(|| {
            ByteError::InvalidHex(format!("'{value}' contains a non-hex character"))
        })?;
        let low = hex_value(chars[index + 1]).ok_or_else(|| {
            ByteError::InvalidHex(format!("'{value}' contains a non-hex character"))
        })?;
        bytes.push((high << 4) | low);
        index += 2;
    }
    Ok(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn replace_bytes(input: &[u8], find: &[u8], replacement: &[u8], all: bool) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index..].starts_with(find) {
            output.extend_from_slice(replacement);
            index += find.len();
            if !all {
                output.extend_from_slice(&input[index..]);
                return output;
            }
        } else {
            output.push(input[index]);
            index += 1;
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_hex_with_arbitrary_bytes() {
        let bytes = [0x00, 0xff, 0x80, b'A', b'\n'];
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded, "00ff80410a");
        assert_eq!(hex_decode(&encoded).unwrap(), bytes);
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn applies_replace_insert_and_delete() {
        let replace = ByteOp::Replace {
            find_hex: hex_encode(b"secret"),
            with_hex: hex_encode(b"public"),
            all: true,
        };
        assert_eq!(replace.apply(b"secret secret").unwrap(), b"public public");

        let insert = ByteOp::Insert {
            offset: 2,
            data_hex: hex_encode(b"XY"),
        };
        assert_eq!(insert.apply(b"abcd").unwrap(), b"abXYcd");

        let delete = ByteOp::Delete {
            offset: 1,
            length: 2,
        };
        assert_eq!(delete.apply(b"abcd").unwrap(), b"ad");
    }

    #[test]
    fn xor_is_reversible() {
        let op = ByteOp::Xor { key: 0x5a };
        let encoded = op.apply(b"binary\x00data").unwrap();
        assert_eq!(op.apply(&encoded).unwrap(), b"binary\x00data");
    }

    #[test]
    fn pipeline_keeps_before_and_after() {
        let pipeline = BytePipeline::new(
            vec![
                ByteOp::Replace {
                    find_hex: hex_encode(b"a"),
                    with_hex: hex_encode(b"b"),
                    all: true,
                },
                ByteOp::HexEncode,
            ],
            Some(1024),
        );
        let trace = pipeline.apply(b"a\xffa").unwrap();
        assert_eq!(trace.before, b"a\xffa");
        assert_eq!(trace.after, b"62ff62");
        assert_eq!(trace.steps.len(), 2);
        assert!(trace.changed());
    }

    #[test]
    fn previews_non_utf8_without_panicking() {
        let preview = preview(&[0xff, 0xfe, b'a'], 16);
        assert_eq!(preview.bytes, 3);
        assert!(!preview.truncated);
        assert_eq!(preview.hex, "fffe61");
        assert!(preview.text.contains('a'));
    }

    #[test]
    fn rejects_bad_offsets_and_empty_patterns() {
        assert!(
            ByteOp::Insert {
                offset: 5,
                data_hex: "00".into()
            }
            .apply(b"abc")
            .is_err()
        );
        assert!(
            ByteOp::Replace {
                find_hex: String::new(),
                with_hex: String::new(),
                all: false,
            }
            .apply(b"abc")
            .is_err()
        );
    }
}
