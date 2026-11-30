//! Aggregation of observations into endpoints and parameters.

pub mod endpoints;
pub mod parameters;

use crate::storage::models::{EndpointRecord, Observation, ParameterRecord};

/// Accumulates observations and parameters and produces the final report
/// sections. Aggregation is deterministic and bounded by the crawl limits.
#[derive(Debug, Default)]
pub struct AnalysisBuilder {
    endpoints: endpoints::EndpointAccumulator,
    parameters: parameters::ParameterAccumulator,
}

impl AnalysisBuilder {
    pub fn observe(&mut self, observation: &Observation) {
        self.endpoints.observe(observation);
    }

    pub fn record_parameter(&mut self, parameter: ParameterRecord) {
        self.parameters.record(parameter);
    }

    pub fn finish(mut self) -> (Vec<EndpointRecord>, Vec<ParameterRecord>) {
        let mut parameters = self.parameters.finish();
        self.endpoints.attach_parameters(&parameters);
        parameters.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.parameter_type.cmp(&b.parameter_type))
                .then_with(|| a.endpoint.cmp(&b.endpoint))
                .then_with(|| a.source.cmp(&b.source))
        });
        (self.endpoints.finish(), parameters)
    }
}
