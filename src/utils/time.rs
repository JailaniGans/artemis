use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};

/// Current UTC time formatted as RFC 3339 with milliseconds.
pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Milliseconds since the Unix epoch.
pub fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parse an HTTP `Retry-After` header value.
///
/// Supports both delta-seconds and HTTP-date formats. Returns `None` when the
/// value is malformed or represents a time in the past.
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }

    if let Ok(date) = DateTime::parse_from_rfc2822(value) {
        let delta = date.with_timezone(&Utc) - Utc::now();
        return delta.to_std().ok();
    }

    if let Ok(date) = DateTime::parse_from_rfc3339(value) {
        let delta = date.with_timezone(&Utc) - Utc::now();
        return delta.to_std().ok();
    }

    None
}

/// Format a duration as whole milliseconds.
pub fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u64::MAX as u128) as u64
}
