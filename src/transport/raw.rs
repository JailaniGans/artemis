//! Canonical raw HTTP/1.1 request plans for byte-level diagnostics.
//!
//! [`RawRequest`] serializes a request into the bytes an HTTP/1.1 peer would
//! read. A [`BytePipeline`] can then transform those bytes and retain a
//! before/after trace.
//!
//! The regular fetcher transmits parsed requests through its HTTP backend, so
//! a raw plan is not sent as-is: it is a reproducible, binary-safe view used to
//! inspect transformations for parser testing and to record exactly which
//! bytes would reach the wire.

use std::collections::BTreeMap;

use url::Url;

use crate::transport::bytes::{ByteError, BytePipeline, BytePreview, ByteTransformTrace, preview};

/// A method, URL, header map and optional body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl RawRequest {
    pub fn new(method: impl Into<String>, url: &Url) -> Self {
        Self {
            method: method.into(),
            url: url.to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn with_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Serialize to HTTP/1.1 wire bytes using CRLF line endings.
    ///
    /// A `Host` header is synthesized when the caller did not provide one.
    /// Other framing headers are left untouched so callers can deliberately
    /// produce malformed messages for parser testing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.request_target().as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\n");

        let mut headers = self.headers.clone();
        if !headers.keys().any(|name| name.eq_ignore_ascii_case("host")) {
            if let Ok(url) = Url::parse(&self.url) {
                let host = match url.port() {
                    Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
                    None => url.host_str().unwrap_or("").to_string(),
                };
                if !host.is_empty() {
                    headers.insert("host".to_string(), host);
                }
            }
        }
        if !self.body.is_empty()
            && !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-length"))
        {
            headers.insert("content-length".to_string(), self.body.len().to_string());
        }

        for (name, value) in headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    fn request_target(&self) -> String {
        match Url::parse(&self.url) {
            Ok(url) => {
                let mut target = url.path().to_string();
                if target.is_empty() {
                    target.push('/');
                }
                if let Some(query) = url.query() {
                    target.push('?');
                    target.push_str(query);
                }
                target
            }
            Err(_) => self.url.clone(),
        }
    }
}

/// Before/after view of a raw request transformation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTransform {
    pub trace: ByteTransformTrace,
    pub before: BytePreview,
    pub after: BytePreview,
    pub ops: Vec<String>,
}

impl RawTransform {
    pub fn changed(&self) -> bool {
        self.trace.changed()
    }

    /// One-line description of the applied operation chain.
    pub fn chain(&self) -> String {
        if self.ops.is_empty() {
            "(no operations)".to_string()
        } else {
            self.ops.join(" -> ")
        }
    }
}

/// Serialize `request`, apply `pipeline`, and capture previews.
pub fn transform(
    request: &RawRequest,
    pipeline: &BytePipeline,
    preview_limit: usize,
) -> Result<RawTransform, ByteError> {
    pipeline.validate()?;
    let trace = pipeline.apply(&request.to_bytes())?;
    Ok(RawTransform {
        before: preview(&trace.before, preview_limit),
        after: preview(&trace.after, preview_limit),
        ops: pipeline.describe(),
        trace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::bytes::{ByteOp, hex_encode};

    #[test]
    fn serializes_request_with_host_and_body() {
        let url = Url::parse("https://example.com/search?q=rust").unwrap();
        let request = RawRequest::new("POST", &url)
            .with_headers(BTreeMap::from([(
                "user-agent".to_string(),
                "artemis/1.0".to_string(),
            )]))
            .with_body(b"x=1".to_vec());
        let text = String::from_utf8(request.to_bytes()).unwrap();
        assert!(text.starts_with("POST /search?q=rust HTTP/1.1\r\n"));
        assert!(text.contains("host: example.com\r\n"));
        assert!(text.contains("content-length: 3\r\n"));
        assert!(text.ends_with("\r\n\r\nx=1"));
    }

    #[test]
    fn transforms_raw_bytes_and_keeps_before_and_after() {
        let url = Url::parse("http://example.com/").unwrap();
        let request = RawRequest::new("GET", &url);
        let pipeline = BytePipeline::new(
            vec![ByteOp::Replace {
                find_hex: hex_encode(b"HTTP/1.1"),
                with_hex: hex_encode(b"HTTP/1.0"),
                all: false,
            }],
            Some(4096),
        );
        let transform = transform(&request, &pipeline, 256).unwrap();
        assert!(transform.changed());
        assert!(String::from_utf8_lossy(&transform.trace.after).contains("HTTP/1.0"));
        assert_eq!(transform.chain(), "replace");
        assert!(!transform.before.text.is_empty());
    }

    #[test]
    fn preserves_non_utf8_bodies() {
        let url = Url::parse("http://example.com/").unwrap();
        let request = RawRequest::new("POST", &url).with_body(vec![0xff, 0x00, 0xfe]);
        let pipeline = BytePipeline::new(vec![ByteOp::Xor { key: 0x01 }], None);
        let transform = transform(&request, &pipeline, 512).unwrap();
        assert_eq!(transform.after.bytes, request.to_bytes().len());
        assert!(transform.after.hex.contains("fe01ff"));
    }
}
