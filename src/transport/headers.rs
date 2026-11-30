//! Explicit request-header and User-Agent mutation.
//!
//! The mutator works on the canonical request header map and returns a diff
//! between the original and mutated headers. Headers marked as *preserved* are
//! never modified: configuration that tries to change them is rejected before
//! a request is sent.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HeaderError {
    #[error("header name '{name}' is not a valid HTTP header name")]
    InvalidName { name: String },
    #[error("header '{name}' contains a line break")]
    LineBreak { name: String },
    #[error("header '{name}' has an empty value")]
    EmptyValue { name: String },
    #[error("preserved header '{name}' cannot be set or removed")]
    PreservedConflict { name: String },
    #[error("user agent #{index} is empty or invalid")]
    InvalidUserAgent { index: usize },
}

/// User-facing mutation configuration. Header names are matched
/// case-insensitively.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeaderMutationConfig {
    /// User-Agent values rotated across requests, in order.
    pub user_agents: Vec<String>,
    /// Headers set (or replaced) on every request.
    pub set: BTreeMap<String, String>,
    /// Headers removed from every request.
    pub remove: Vec<String>,
    /// Headers that must never be changed by the mutator.
    pub preserve: Vec<String>,
}

impl HeaderMutationConfig {
    /// Whether this configuration would change anything.
    pub fn is_active(&self) -> bool {
        !self.user_agents.is_empty()
            || !self.set.is_empty()
            || !self.remove.is_empty()
            || !self.preserve.is_empty()
    }

    /// Validate names, values and preserved-header conflicts.
    pub fn validate(&self) -> Result<(), HeaderError> {
        let preserve = self
            .preserve
            .iter()
            .map(|name| normalize_name(name))
            .collect::<Result<BTreeSet<_>, _>>()?;

        for (index, agent) in self.user_agents.iter().enumerate() {
            if agent.trim().is_empty() || agent.len() > 1024 || agent.contains(['\r', '\n']) {
                return Err(HeaderError::InvalidUserAgent { index });
            }
            if preserve.contains("user-agent") {
                return Err(HeaderError::PreservedConflict {
                    name: "user-agent".to_string(),
                });
            }
        }

        for (name, value) in &self.set {
            let name = normalize_name(name)?;
            if preserve.contains(&name) {
                return Err(HeaderError::PreservedConflict { name });
            }
            if value.is_empty() {
                return Err(HeaderError::EmptyValue { name });
            }
            if value.contains(['\r', '\n']) {
                return Err(HeaderError::LineBreak { name });
            }
        }

        for name in &self.remove {
            let name = normalize_name(name)?;
            if preserve.contains(&name) {
                return Err(HeaderError::PreservedConflict { name });
            }
        }

        Ok(())
    }
}

fn normalize_name(name: &str) -> Result<String, HeaderError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains(['\r', '\n'])
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(ch))
    {
        return Err(HeaderError::InvalidName {
            name: name.to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// One changed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderChange {
    pub name: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// The full before/after view of a header mutation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderDiff {
    pub before: BTreeMap<String, String>,
    pub after: BTreeMap<String, String>,
    pub changes: Vec<HeaderChange>,
    pub preserved: Vec<String>,
}

impl HeaderDiff {
    pub fn changed(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Render the diff as readable lines with sensitive values redacted.
    pub fn lines(&self) -> Vec<String> {
        self.changes
            .iter()
            .map(|change| {
                let before = change
                    .before
                    .as_deref()
                    .map(|value| render_value(&change.name, value))
                    .unwrap_or_else(|| "(absent)".to_string());
                let after = change
                    .after
                    .as_deref()
                    .map(|value| render_value(&change.name, value))
                    .unwrap_or_else(|| "(absent)".to_string());
                format!("{}: {} -> {}", change.name, before, after)
            })
            .collect()
    }
}

/// Applies one well-defined header policy.
pub trait HeaderMutator: Send + Sync {
    /// Mutate a canonical (lowercase-key) header map.
    fn mutate(&self, input: &BTreeMap<String, String>) -> Result<HeaderDiff, HeaderError>;

    /// Produce a representative diff without advancing rotation.
    fn preview(&self, input: &BTreeMap<String, String>) -> Result<HeaderDiff, HeaderError> {
        self.mutate(input)
    }

    /// Short labels describing the configured policy.
    fn describe(&self) -> Vec<String>;
}

/// Header mutator driven by [`HeaderMutationConfig`].
#[derive(Debug)]
pub struct ConfiguredHeaderMutator {
    user_agents: Vec<String>,
    set: BTreeMap<String, String>,
    remove: Vec<String>,
    preserve: Vec<String>,
    cursor: AtomicUsize,
}

impl ConfiguredHeaderMutator {
    pub fn new(config: &HeaderMutationConfig) -> Result<Self, HeaderError> {
        config.validate()?;
        let set = config
            .set
            .iter()
            .map(|(name, value)| Ok((normalize_name(name)?, value.clone())))
            .collect::<Result<BTreeMap<_, _>, HeaderError>>()?;
        let remove = config
            .remove
            .iter()
            .map(|name| normalize_name(name))
            .collect::<Result<Vec<_>, _>>()?;
        let preserve = config
            .preserve
            .iter()
            .map(|name| normalize_name(name))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            user_agents: config.user_agents.clone(),
            set,
            remove,
            preserve,
            cursor: AtomicUsize::new(0),
        })
    }
}

impl HeaderMutator for ConfiguredHeaderMutator {
    fn mutate(&self, input: &BTreeMap<String, String>) -> Result<HeaderDiff, HeaderError> {
        let index = if self.user_agents.is_empty() {
            None
        } else {
            let index = self.cursor.fetch_add(1, Ordering::Relaxed) % self.user_agents.len();
            Some(index)
        };
        self.apply(input, index)
    }

    fn preview(&self, input: &BTreeMap<String, String>) -> Result<HeaderDiff, HeaderError> {
        self.apply(input, (!self.user_agents.is_empty()).then_some(0))
    }

    fn describe(&self) -> Vec<String> {
        let mut labels = Vec::new();
        if !self.user_agents.is_empty() {
            labels.push(format!("{} user-agent value(s)", self.user_agents.len()));
        }
        for name in self.set.keys() {
            labels.push(format!("set {name}"));
        }
        for name in &self.remove {
            labels.push(format!("remove {name}"));
        }
        if !self.preserve.is_empty() {
            labels.push(format!("preserve {}", self.preserve.join(",")));
        }
        labels
    }
}

impl ConfiguredHeaderMutator {
    fn apply(
        &self,
        input: &BTreeMap<String, String>,
        user_agent: Option<usize>,
    ) -> Result<HeaderDiff, HeaderError> {
        let before = input.clone();
        let mut after = input.clone();

        for name in &self.remove {
            if self.preserve.contains(name) {
                return Err(HeaderError::PreservedConflict { name: name.clone() });
            }
            after.remove(name);
        }
        for (name, value) in &self.set {
            if self.preserve.contains(name) {
                return Err(HeaderError::PreservedConflict { name: name.clone() });
            }
            after.insert(name.clone(), value.clone());
        }
        if let Some(index) = user_agent {
            if self.preserve.iter().any(|name| name == "user-agent") {
                return Err(HeaderError::PreservedConflict {
                    name: "user-agent".to_string(),
                });
            }
            after.insert(
                "user-agent".to_string(),
                self.user_agents[index % self.user_agents.len()].clone(),
            );
        }

        let mut names = BTreeSet::new();
        names.extend(before.keys().cloned());
        names.extend(after.keys().cloned());
        let changes = names
            .into_iter()
            .filter_map(|name| {
                let previous = before.get(&name);
                let next = after.get(&name);
                (previous != next).then(|| HeaderChange {
                    name,
                    before: previous.cloned(),
                    after: next.cloned(),
                })
            })
            .collect();

        Ok(HeaderDiff {
            before,
            after,
            changes,
            preserved: self.preserve.clone(),
        })
    }
}

fn render_value(name: &str, value: &str) -> String {
    if is_sensitive(name) {
        "[REDACTED]".to_string()
    } else {
        value.to_string()
    }
}

fn is_sensitive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    ) || name.contains("api-key")
        || name.contains("apikey")
        || name.contains("access-token")
        || name.contains("auth-token")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("user-agent".to_string(), "artemis/1.0".to_string()),
            ("accept".to_string(), "*/*".to_string()),
            ("authorization".to_string(), "Bearer secret".to_string()),
        ])
    }

    #[test]
    fn mutates_and_reports_diff() {
        let mutator = ConfiguredHeaderMutator::new(&HeaderMutationConfig {
            user_agents: vec!["lab-a/1.0".to_string(), "lab-b/2.0".to_string()],
            set: BTreeMap::from([("x-lab".to_string(), "yes".to_string())]),
            remove: vec!["accept".to_string()],
            preserve: vec!["authorization".to_string()],
        })
        .unwrap();

        let diff = mutator.mutate(&base()).unwrap();
        assert_eq!(diff.after.get("user-agent").unwrap(), "lab-a/1.0");
        assert_eq!(diff.after.get("x-lab").unwrap(), "yes");
        assert!(!diff.after.contains_key("accept"));
        assert_eq!(diff.after.get("authorization").unwrap(), "Bearer secret");
        assert_eq!(diff.preserved, vec!["authorization"]);
        assert!(diff.changed());

        let rendered = diff.lines().join("\n");
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn rotates_user_agents() {
        let mutator = ConfiguredHeaderMutator::new(&HeaderMutationConfig {
            user_agents: vec!["lab-a".to_string(), "lab-b".to_string()],
            ..Default::default()
        })
        .unwrap();
        let first = mutator.mutate(&base()).unwrap();
        let second = mutator.mutate(&base()).unwrap();
        assert_ne!(
            first.after.get("user-agent"),
            second.after.get("user-agent")
        );
    }

    #[test]
    fn rejects_changes_to_preserved_headers() {
        let error = ConfiguredHeaderMutator::new(&HeaderMutationConfig {
            set: BTreeMap::from([("authorization".to_string(), "x".to_string())]),
            preserve: vec!["authorization".to_string()],
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(error, HeaderError::PreservedConflict { .. }));
    }

    #[test]
    fn rejects_invalid_names_and_values() {
        assert!(
            HeaderMutationConfig {
                set: BTreeMap::from([("bad header".to_string(), "x".to_string())]),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            HeaderMutationConfig {
                set: BTreeMap::from([("x-test".to_string(), "a\nb".to_string())]),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
