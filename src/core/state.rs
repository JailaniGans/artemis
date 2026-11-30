use std::time::Instant;

use crate::storage::models::{MetricsSnapshot, ResourceKind};
use crate::utils::time::duration_ms;

/// Cumulative scan counters. The structure is deliberately fixed-size so a
/// long scan cannot grow memory through metric bookkeeping.
#[derive(Debug)]
pub struct ScanState {
    pub metrics: MetricsSnapshot,
    pub started: Instant,
    pub max_errors: usize,
}

impl ScanState {
    pub fn new() -> Self {
        Self {
            metrics: MetricsSnapshot::default(),
            started: Instant::now(),
            max_errors: 2_000,
        }
    }

    pub fn record_response(
        &mut self,
        status: u16,
        bytes: usize,
        elapsed_ms: u64,
        from_cache: bool,
        truncated: bool,
        retries: u32,
        kind: ResourceKind,
    ) {
        self.metrics.requests = self.metrics.requests.saturating_add(1);
        if (200..400).contains(&status) {
            self.metrics.successful_requests = self.metrics.successful_requests.saturating_add(1);
        } else {
            self.metrics.failed_requests = self.metrics.failed_requests.saturating_add(1);
        }
        self.metrics.bytes_downloaded = self.metrics.bytes_downloaded.saturating_add(bytes as u64);
        self.metrics.retries = self.metrics.retries.saturating_add(retries as u64);
        if from_cache {
            self.metrics.cache_hits = self.metrics.cache_hits.saturating_add(1);
        }
        if truncated {
            self.metrics.truncated_records = self.metrics.truncated_records.saturating_add(1);
        }
        match kind {
            ResourceKind::Page => {
                self.metrics.pages_fetched = self.metrics.pages_fetched.saturating_add(1);
            }
            ResourceKind::JavaScript => {
                self.metrics.javascript_files = self.metrics.javascript_files.saturating_add(1);
                self.metrics.javascript_bytes =
                    self.metrics.javascript_bytes.saturating_add(bytes as u64);
            }
            _ => {
                self.metrics.resources_fetched = self.metrics.resources_fetched.saturating_add(1);
            }
        }

        let total = self.metrics.average_response_ms.mul_add(
            self.metrics.requests.saturating_sub(1) as f64,
            elapsed_ms as f64,
        );
        self.metrics.average_response_ms = total / self.metrics.requests.max(1) as f64;
    }

    pub fn record_failure(&mut self, blocked: bool) {
        self.metrics.requests = self.metrics.requests.saturating_add(1);
        self.metrics.failed_requests = self.metrics.failed_requests.saturating_add(1);
        if blocked {
            self.metrics.blocked_requests = self.metrics.blocked_requests.saturating_add(1);
        }
    }

    pub fn record_blocked(&mut self) {
        self.metrics.blocked_requests = self.metrics.blocked_requests.saturating_add(1);
    }

    pub fn record_robots_blocked(&mut self) {
        self.metrics.robots_blocked = self.metrics.robots_blocked.saturating_add(1);
    }

    pub fn note_path_probe(&mut self) {
        self.metrics.path_probes_requested = self.metrics.path_probes_requested.saturating_add(1);
    }

    pub fn note_path_probe_hit(&mut self) {
        self.metrics.path_probes_responded = self.metrics.path_probes_responded.saturating_add(1);
    }

    pub fn note_parameter_probe(&mut self) {
        self.metrics.parameter_probes_requested =
            self.metrics.parameter_probes_requested.saturating_add(1);
    }

    pub fn note_parameter_confirmed(&mut self) {
        self.metrics.parameter_probes_confirmed =
            self.metrics.parameter_probes_confirmed.saturating_add(1);
    }

    pub fn note_queue(&mut self, current: usize, peak: usize) {
        self.metrics.queue_size_current = current as u64;
        self.metrics.queue_peak = self.metrics.queue_peak.max(peak as u64);
    }

    pub fn note_observation(&mut self) {
        self.metrics.observations = self.metrics.observations.saturating_add(1);
    }

    pub fn note_javascript_bytes(&mut self, bytes: usize) {
        self.metrics.javascript_bytes = self.metrics.javascript_bytes.saturating_add(bytes as u64);
    }

    pub fn finish(&mut self) {
        self.metrics.crawl_duration_ms = duration_ms(self.started.elapsed());
        self.metrics.queue_size_current = 0;
    }

    pub fn may_record_error(&self, current_errors: usize) -> bool {
        current_errors < self.max_errors
    }
}

impl Default for ScanState {
    fn default() -> Self {
        Self::new()
    }
}
