use std::time::Duration;

use crate::storage::models::ResourceKind;

/// Tracks page budget and computes the effective request delay.
#[derive(Debug)]
pub struct Scheduler {
    max_pages: usize,
    pages_started: usize,
    base_interval: Duration,
}

impl Scheduler {
    pub fn new(max_pages: usize, base_interval: Duration) -> Self {
        Self {
            max_pages,
            pages_started: 0,
            base_interval,
        }
    }

    pub fn may_fetch(&self, kind: ResourceKind) -> bool {
        if matches!(kind, ResourceKind::Page) {
            self.pages_started < self.max_pages
        } else {
            true
        }
    }

    pub fn note_fetch(&mut self, kind: ResourceKind) {
        if matches!(kind, ResourceKind::Page) {
            self.pages_started = self.pages_started.saturating_add(1);
        }
    }

    pub fn pages_started(&self) -> usize {
        self.pages_started
    }

    pub fn effective_interval(&self, robots_delay: Option<f64>) -> Duration {
        match robots_delay {
            Some(seconds) if seconds.is_finite() && seconds > 0.0 => {
                self.base_interval.max(Duration::from_secs_f64(seconds))
            }
            _ => self.base_interval,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_pages_but_not_scripts() {
        let mut scheduler = Scheduler::new(1, Duration::from_millis(100));
        assert!(scheduler.may_fetch(ResourceKind::Page));
        scheduler.note_fetch(ResourceKind::Page);
        assert!(!scheduler.may_fetch(ResourceKind::Page));
        assert!(scheduler.may_fetch(ResourceKind::JavaScript));
        assert_eq!(
            scheduler.effective_interval(Some(2.0)),
            Duration::from_secs(2)
        );
    }
}
