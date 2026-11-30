//! Response-cache helpers.
//!
//! The concrete SQLite cache lives in [`crate::storage::database::Database`].
//! This module contains the stable key construction used by the fetcher.

use sha2::{Digest, Sha256};

use crate::utils::normalize::NormalizedUrl;

/// Build a cache key scoped to the HTTP method and normalized URL.
pub fn cache_key(method: &str, normalized: &NormalizedUrl) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized.identity.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Cacheable status codes for read-only content.
pub fn is_cacheable_status(status: u16) -> bool {
    matches!(
        status,
        200 | 203 | 204 | 206 | 300 | 301 | 302 | 307 | 308 | 404 | 410
    )
}
