use std::collections::BTreeMap;

use crate::storage::models::{ParameterRecord, ParameterType};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ParameterKey {
    name: String,
    parameter_type: ParameterType,
    endpoint: Option<String>,
    method: Option<crate::storage::models::HttpMethod>,
    source: crate::storage::models::DiscoverySource,
}

#[derive(Debug, Default)]
pub struct ParameterAccumulator {
    entries: BTreeMap<ParameterKey, ParameterRecord>,
}

impl ParameterAccumulator {
    pub fn record(&mut self, parameter: ParameterRecord) {
        let key = ParameterKey {
            name: parameter.name.clone(),
            parameter_type: parameter.parameter_type,
            endpoint: parameter.endpoint.clone(),
            method: parameter.method,
            source: parameter.source,
        };
        match self.entries.get_mut(&key) {
            Some(existing) => {
                existing.occurrences = existing.occurrences.saturating_add(1);
                existing.sensitive |= parameter.sensitive;
                if parameter.confidence.score > existing.confidence.score {
                    existing.confidence = parameter.confidence;
                    existing.evidence_url = parameter.evidence_url;
                }
                existing.evidence_kind = match (existing.evidence_kind, parameter.evidence_kind) {
                    (crate::storage::models::EvidenceKind::Observed, _)
                    | (_, crate::storage::models::EvidenceKind::Observed) => {
                        crate::storage::models::EvidenceKind::Observed
                    }
                    (crate::storage::models::EvidenceKind::SchemaDerived, _)
                    | (_, crate::storage::models::EvidenceKind::SchemaDerived) => {
                        crate::storage::models::EvidenceKind::SchemaDerived
                    }
                    _ => crate::storage::models::EvidenceKind::Inferred,
                };
            }
            None => {
                let mut parameter = parameter;
                parameter.occurrences = parameter.occurrences.max(1);
                self.entries.insert(key, parameter);
            }
        }
    }

    pub fn finish(self) -> Vec<ParameterRecord> {
        self.entries.into_values().collect()
    }
}
