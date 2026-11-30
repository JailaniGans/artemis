use std::time::Duration;

use rand::Rng;

/// Compute an exponential backoff delay with jitter. A server-provided
/// Retry-After value takes precedence, capped at 30 seconds so an instruction
/// cannot stall the scan indefinitely.
pub fn retry_delay(attempt: u32, base_ms: u64, retry_after: Option<Duration>) -> Duration {
    const CAP: Duration = Duration::from_secs(30);
    if let Some(delay) = retry_after {
        return delay.min(CAP);
    }
    let exponential = base_ms.saturating_mul(1_u64 << attempt.min(8));
    let jitter = if exponential == 0 {
        0
    } else {
        rand::rng().random_range(0..=(exponential / 2).max(1))
    };
    Duration::from_millis(exponential.saturating_add(jitter)).min(CAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_retry_after() {
        assert_eq!(
            retry_delay(0, 100, Some(Duration::from_secs(120))),
            Duration::from_secs(30)
        );
        assert!(retry_delay(3, 100, None) >= Duration::from_millis(800));
    }
}
