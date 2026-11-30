use std::collections::VecDeque;

use url::Url;

use crate::crawler::dedup::DedupSet;
use crate::storage::models::{Confidence, DiscoverySource, EvidenceKind, HttpMethod, ResourceKind};
use crate::utils::normalize::{NormalizedUrl, normalize_url};

/// A URL waiting to be fetched or analyzed.
#[derive(Debug, Clone)]
pub struct QueueItem {
    pub url: Url,
    pub normalized: NormalizedUrl,
    pub depth: u16,
    pub source: DiscoverySource,
    pub evidence_url: Url,
    pub evidence_kind: EvidenceKind,
    pub resource_kind: ResourceKind,
    pub method: Option<HttpMethod>,
    pub confidence: Confidence,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub note: Option<String>,
}

impl QueueItem {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        url: Url,
        depth: u16,
        source: DiscoverySource,
        evidence_url: Url,
        evidence_kind: EvidenceKind,
        resource_kind: ResourceKind,
        method: Option<HttpMethod>,
        confidence: Confidence,
    ) -> Self {
        let normalized = normalize_url(&url);
        Self {
            url,
            normalized,
            depth,
            source,
            evidence_url,
            evidence_kind,
            resource_kind,
            method,
            confidence,
            file: None,
            line: None,
            note: None,
        }
    }

    pub fn with_location(mut self, file: Option<String>, line: Option<u32>) -> Self {
        self.file = file;
        self.line = line;
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Added,
    Duplicate,
    Full,
}

/// Bounded FIFO frontier with URL deduplication.
#[derive(Debug)]
pub struct Frontier {
    pending: VecDeque<QueueItem>,
    seen: DedupSet,
    peak: usize,
}

impl Frontier {
    pub fn new(max_urls: usize) -> Self {
        Self {
            pending: VecDeque::new(),
            seen: DedupSet::new(max_urls),
            peak: 0,
        }
    }

    pub fn push(&mut self, item: QueueItem) -> PushOutcome {
        let identity = format!("{}:{}", item.normalized.identity, item.resource_kind_key());
        if self.seen.contains(&identity) {
            return PushOutcome::Duplicate;
        }
        if self.seen.is_full() {
            return PushOutcome::Full;
        }
        self.seen.insert(identity);
        self.pending.push_back(item);
        self.peak = self.peak.max(self.pending.len());
        PushOutcome::Added
    }

    pub fn pop(&mut self) -> Option<QueueItem> {
        self.pending.pop_front()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn peak(&self) -> usize {
        self.peak
    }

    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }
}

impl QueueItem {
    fn resource_kind_key(&self) -> &'static str {
        match self.resource_kind {
            ResourceKind::Page => "page",
            ResourceKind::JavaScript => "js",
            ResourceKind::Sitemap => "sitemap",
            ResourceKind::OpenApi => "openapi",
            ResourceKind::Robots => "robots",
            ResourceKind::Other => "other",
        }
    }
}
