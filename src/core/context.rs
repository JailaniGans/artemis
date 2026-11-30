use std::collections::HashSet;
use std::sync::Arc;

use url::Url;

use crate::core::config::Settings;
use crate::crawler::scope::{Scope, ScopeSet};
use crate::fetcher::Fetcher;
use crate::storage::database::Database;
use crate::storage::models::{ScanErrorRecord, Severity};
use crate::transport::{TransportRuntime, TransportSummary};
use crate::utils::domain::host_from_url;
use crate::utils::domain::resolve_and_validate;
use crate::utils::error::{ArtemisError, Result};
use crate::utils::normalize::{normalize_url, parse_target};
use crate::utils::time::now_iso;

/// Shared immutable state for one scan.
pub struct ScanContext {
    pub settings: Arc<Settings>,
    pub scopes: Arc<ScopeSet>,
    pub fetcher: Arc<Fetcher>,
    pub database: Option<Arc<Database>>,
    pub targets: Vec<Url>,
    pub target_infos: Vec<crate::storage::models::TargetInfo>,
    pub transport: Option<Arc<TransportRuntime>>,
    pub transport_summary: TransportSummary,
}

impl ScanContext {
    pub async fn build(settings: Settings, raw_targets: &[String]) -> Result<Self> {
        settings.validate()?;
        if raw_targets.is_empty() {
            return Err(ArtemisError::Config(
                "at least one target is required".to_string(),
            ));
        }

        let mut urls = Vec::new();
        let mut seen = HashSet::new();
        for raw in raw_targets {
            let url = parse_target(raw, settings.max_url_length).map_err(ArtemisError::Target)?;
            let identity = normalize_url(&url).identity;
            if seen.insert(identity) {
                urls.push(url);
            }
        }
        if urls.is_empty() {
            return Err(ArtemisError::Config(
                "no usable targets were provided".to_string(),
            ));
        }

        for url in &urls {
            let host = host_from_url(url)
                .ok_or_else(|| ArtemisError::Target(format!("target has no host: {url}")))?;
            resolve_and_validate(&host, settings.allow_private_network)
                .await
                .map_err(ArtemisError::Safety)?;
        }

        let mut scopes = Vec::new();
        let mut target_infos = Vec::new();
        for url in &urls {
            let scope = Scope::new(
                url,
                settings.scope,
                settings.include_paths.clone(),
                settings.exclude_paths.clone(),
                settings.allow_private_network,
            )?;
            target_infos.push(scope.target.clone());
            scopes.push(scope);
        }
        let scopes = Arc::new(ScopeSet::new(scopes));

        let database = if settings.database_enabled {
            match settings.resolved_database_path() {
                Some(path) => Some(Database::open(&path)?),
                None => None,
            }
        } else {
            None
        };
        let cache = database.clone();
        let transport = TransportRuntime::from_settings(&settings.transport)
            .map_err(ArtemisError::Config)?
            .map(Arc::new);
        let fetcher = Arc::new(Fetcher::new(
            Arc::new(settings.clone()),
            scopes.clone(),
            cache,
            transport.clone(),
        )?);
        let transport_summary = fetcher.transport_summary(urls.first());

        Ok(Self {
            settings: Arc::new(settings),
            scopes,
            fetcher,
            database,
            targets: urls,
            target_infos,
            transport,
            transport_summary,
        })
    }
}

/// Build a persisted scan error record.
pub fn error_record(
    url: impl Into<String>,
    kind: crate::storage::models::ErrorKind,
    severity: Severity,
    message: impl Into<String>,
) -> ScanErrorRecord {
    ScanErrorRecord {
        url: url.into(),
        kind,
        severity,
        message: message.into(),
        occurred_at: now_iso(),
    }
}
