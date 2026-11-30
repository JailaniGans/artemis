use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use crate::storage::models::{
    Confidence, EndpointRecord, EvidenceKind, HttpMethod, Observation, ParameterRecord,
};
use crate::utils::time::now_iso;

#[derive(Debug, Default)]
pub struct EndpointAccumulator {
    entries: BTreeMap<String, EndpointBuilder>,
}

#[derive(Debug)]
struct EndpointBuilder {
    endpoint: String,
    path: String,
    path_pattern: String,
    hosts: BTreeSet<String>,
    methods: BTreeSet<HttpMethod>,
    sources: BTreeSet<crate::storage::models::DiscoverySource>,
    confidence: Confidence,
    observed: bool,
    inferred: bool,
    schema_derived: bool,
    occurrences: u32,
    original_urls: Vec<String>,
    evidence_urls: Vec<String>,
    parameters: BTreeSet<String>,
    status_codes: BTreeSet<u16>,
    content_types: BTreeSet<String>,
    min_depth: Option<u16>,
    first_seen: String,
    notes: Vec<String>,
}

impl EndpointAccumulator {
    pub fn observe(&mut self, observation: &Observation) {
        let endpoint = endpoint_for_observation(observation);
        let entry = self
            .entries
            .entry(endpoint.clone())
            .or_insert_with(|| EndpointBuilder {
                endpoint,
                path: observation.path_pattern.clone(),
                path_pattern: observation.path_pattern.clone(),
                hosts: BTreeSet::new(),
                methods: BTreeSet::new(),
                sources: BTreeSet::new(),
                confidence: Confidence::low("observed reference"),
                observed: false,
                inferred: false,
                schema_derived: false,
                occurrences: 0,
                original_urls: Vec::new(),
                evidence_urls: Vec::new(),
                parameters: BTreeSet::new(),
                status_codes: BTreeSet::new(),
                content_types: BTreeSet::new(),
                min_depth: None,
                first_seen: now_iso(),
                notes: Vec::new(),
            });

        entry.occurrences = entry.occurrences.saturating_add(1);
        entry
            .methods
            .insert(observation.method.unwrap_or(HttpMethod::Get));
        entry.sources.insert(observation.source);
        if observation.confidence.score > entry.confidence.score {
            entry.confidence = observation.confidence.clone();
        }
        match observation.evidence_kind {
            EvidenceKind::Observed => entry.observed = true,
            EvidenceKind::Inferred => entry.inferred = true,
            EvidenceKind::SchemaDerived => entry.schema_derived = true,
        }
        entry.hosts.insert(observation.origin_host.clone());
        if let Some(status) = observation.status {
            entry.status_codes.insert(status);
        }
        if let Some(content_type) = &observation.content_type {
            if !content_type.is_empty() {
                entry.content_types.insert(content_type.clone());
            }
        }
        entry.min_depth = Some(
            entry
                .min_depth
                .map_or(observation.depth, |current| current.min(observation.depth)),
        );
        push_unique(&mut entry.original_urls, observation.url.clone(), 50);
        push_unique(
            &mut entry.evidence_urls,
            observation.evidence_url.clone(),
            50,
        );
        if let Some(note) = &observation.note {
            push_unique(&mut entry.notes, note.clone(), 20);
        }
    }

    pub fn attach_parameters(&mut self, parameters: &[ParameterRecord]) {
        for parameter in parameters {
            if let Some(endpoint) = &parameter.endpoint {
                if let Some(entry) = self.entries.get_mut(endpoint) {
                    entry.parameters.insert(parameter.name.clone());
                }
            }
        }
    }

    pub fn finish(self) -> Vec<EndpointRecord> {
        let mut records = self
            .entries
            .into_values()
            .map(|entry| EndpointRecord {
                endpoint: entry.endpoint,
                path: entry.path,
                path_pattern: entry.path_pattern,
                hosts: entry.hosts.into_iter().collect(),
                methods: entry.methods.into_iter().collect(),
                sources: entry.sources.into_iter().collect(),
                confidence: entry.confidence,
                observed: entry.observed,
                inferred: entry.inferred,
                schema_derived: entry.schema_derived,
                occurrences: entry.occurrences,
                original_urls: entry.original_urls,
                evidence_urls: entry.evidence_urls,
                parameters: entry.parameters.into_iter().collect(),
                status_codes: entry.status_codes.into_iter().collect(),
                content_types: entry.content_types.into_iter().collect(),
                min_depth: entry.min_depth,
                first_seen: Some(entry.first_seen),
                notes: entry.notes,
            })
            .collect::<Vec<_>>();
        records.sort_by(|a, b| a.endpoint.cmp(&b.endpoint));
        records
    }
}

fn endpoint_for_observation(observation: &Observation) -> String {
    let base = endpoint_base(&observation.normalized_url)
        .or_else(|| endpoint_base(&observation.url))
        .unwrap_or_else(|| format!("https://{}", observation.origin_host));
    format!("{}{}", base.trim_end_matches('/'), observation.path_pattern)
}

fn endpoint_base(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    let mut clone = url;
    clone.set_path("");
    clone.set_query(None);
    clone.set_fragment(None);
    let base = clone.to_string();
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn push_unique(values: &mut Vec<String>, value: String, capacity: usize) {
    if values.len() < capacity && !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}
