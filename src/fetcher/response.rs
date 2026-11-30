use std::collections::BTreeMap;
use std::io;

use bytes::Bytes;
use futures::StreamExt;
use reqwest::header::HeaderMap;

use crate::fetcher::request::redact_header_value;

/// Read a response body up to `limit` bytes, reporting whether it was cut off.
pub async fn read_limited_body(
    response: reqwest::Response,
    limit: usize,
) -> std::result::Result<(Vec<u8>, bool), io::Error> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::with_capacity(limit.min(64 * 1024));
    let mut truncated = false;

    while let Some(chunk) = stream.next().await {
        let chunk: Bytes = chunk.map_err(io::Error::other)?;
        if body.len().saturating_add(chunk.len()) > limit {
            let remaining = limit.saturating_sub(body.len());
            body.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
        if body.len() >= limit {
            truncated = true;
            break;
        }
    }
    Ok((body, truncated))
}

/// Convert response headers into a deterministic, redacted string map.
pub fn sanitize_response_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut output = BTreeMap::new();
    for name in headers.keys() {
        let values = headers
            .get_all(name)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        output.insert(
            name.as_str().to_ascii_lowercase(),
            redact_header_value(name.as_str(), &values),
        );
    }
    output
}
