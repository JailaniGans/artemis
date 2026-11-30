use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::storage::models::ScanReport;
use crate::utils::error::{ArtemisError, Result};
use crate::utils::time::{epoch_ms, now_iso};

/// A response cached by the crawler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedResponse {
    pub final_url: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub fetched_at: i64,
}

/// A row in the scan history listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryEntry {
    pub id: String,
    pub target: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub interrupted: bool,
    pub endpoints: u64,
    pub observations: u64,
    pub requests: u64,
}

/// SQLite-backed report history and HTTP response cache.
///
/// The connection is guarded by a mutex. ARTEMIS performs a small number of
/// short writes per scan and one cache lookup per request, so a single
/// connection keeps the design simple and avoids unbounded connection pools.
pub struct Database {
    connection: Mutex<Connection>,
    #[allow(dead_code)]
    path: Option<String>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    ArtemisError::Storage(format!(
                        "failed to create database directory {}: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let connection = Connection::open(path).map_err(|error| {
            ArtemisError::Storage(format!(
                "failed to open database {}: {error}",
                path.display()
            ))
        })?;
        Self::initialize(connection, Some(path.display().to_string()))
    }

    pub fn open_in_memory() -> Result<Arc<Self>> {
        let connection = Connection::open_in_memory()
            .map_err(|error| ArtemisError::Storage(format!("failed to open database: {error}")))?;
        Self::initialize(connection, None)
    }

    fn initialize(connection: Connection, path: Option<String>) -> Result<Arc<Self>> {
        connection
            .execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;
                PRAGMA busy_timeout = 5000;

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    interrupted INTEGER NOT NULL,
                    request_count INTEGER NOT NULL,
                    endpoint_count INTEGER NOT NULL,
                    observation_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);

                CREATE TABLE IF NOT EXISTS endpoints (
                    scan_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    path_pattern TEXT NOT NULL,
                    methods TEXT NOT NULL,
                    sources TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    observed INTEGER NOT NULL,
                    inferred INTEGER NOT NULL,
                    schema_derived INTEGER NOT NULL,
                    occurrences INTEGER NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON endpoints(scan_id);
                CREATE INDEX IF NOT EXISTS idx_endpoints_endpoint ON endpoints(endpoint);

                CREATE TABLE IF NOT EXISTS cache_entries (
                    key TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    final_url TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    headers_json TEXT NOT NULL,
                    body BLOB NOT NULL,
                    fetched_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache_entries(expires_at);
                "#,
            )
            .map_err(|error| {
                ArtemisError::Storage(format!("failed to initialize database schema: {error}"))
            })?;

        Ok(Arc::new(Self {
            connection: Mutex::new(connection),
            path,
        }))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| ArtemisError::Storage("database lock was poisoned".to_string()))
    }

    /// Persist a complete scan report and return its generated identifier.
    pub fn save_report(&self, report: &ScanReport) -> Result<String> {
        let id = format!("scan-{}-{:08x}", epoch_ms(), rand::random::<u32>());
        let target = report
            .targets
            .first()
            .map(|target| target.host.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let metrics = &report.metrics;
        let report_json = serde_json::to_string(report).map_err(|error| {
            ArtemisError::Storage(format!("failed to serialize report: {error}"))
        })?;
        let created_at = now_iso();

        let mut connection = self.lock()?;
        let transaction = connection.transaction().map_err(|error| {
            ArtemisError::Storage(format!("failed to start transaction: {error}"))
        })?;

        transaction
            .execute(
                "INSERT INTO scans (id, target, started_at, finished_at, duration_ms, interrupted, request_count, endpoint_count, observation_count, report_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    id,
                    target,
                    report.started_at,
                    report.finished_at,
                    report.duration_ms as i64,
                    report.interrupted as i64,
                    metrics.requests as i64,
                    report.endpoints.len() as i64,
                    report.observations.len() as i64,
                    report_json,
                    created_at,
                ],
            )
            .map_err(|error| ArtemisError::Storage(format!("failed to save scan: {error}")))?;

        {
            let mut statement = transaction
                .prepare(
                    "INSERT INTO endpoints (scan_id, endpoint, path_pattern, methods, sources, confidence, observed, inferred, schema_derived, occurrences)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .map_err(|error| ArtemisError::Storage(format!("failed to prepare endpoint insert: {error}")))?;
            for endpoint in &report.endpoints {
                let methods = endpoint
                    .methods
                    .iter()
                    .map(|method| method.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                let sources = endpoint
                    .sources
                    .iter()
                    .map(|source| source.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                statement
                    .execute(params![
                        id,
                        endpoint.endpoint,
                        endpoint.path_pattern,
                        methods,
                        sources,
                        endpoint.confidence.score as f64,
                        endpoint.observed as i64,
                        endpoint.inferred as i64,
                        endpoint.schema_derived as i64,
                        endpoint.occurrences as i64,
                    ])
                    .map_err(|error| {
                        ArtemisError::Storage(format!("failed to save endpoint: {error}"))
                    })?;
            }
        }

        transaction
            .commit()
            .map_err(|error| ArtemisError::Storage(format!("failed to commit scan: {error}")))?;
        Ok(id)
    }

    pub fn list_scans(&self, limit: usize) -> Result<Vec<ScanHistoryEntry>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare(
                "SELECT id, target, started_at, finished_at, duration_ms, interrupted,
                        endpoint_count, observation_count, request_count
                 FROM scans ORDER BY started_at DESC LIMIT ?1",
            )
            .map_err(|error| {
                ArtemisError::Storage(format!("failed to prepare history query: {error}"))
            })?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok(ScanHistoryEntry {
                    id: row.get(0)?,
                    target: row.get(1)?,
                    started_at: row.get(2)?,
                    finished_at: row.get(3)?,
                    duration_ms: row.get::<_, i64>(4)? as u64,
                    interrupted: row.get::<_, i64>(5)? != 0,
                    endpoints: row.get::<_, i64>(6)? as u64,
                    observations: row.get::<_, i64>(7)? as u64,
                    requests: row.get::<_, i64>(8)? as u64,
                })
            })
            .map_err(|error| ArtemisError::Storage(format!("failed to query history: {error}")))?;

        let mut entries = Vec::new();
        for row in rows {
            entries.push(row.map_err(|error| {
                ArtemisError::Storage(format!("failed to read history row: {error}"))
            })?);
        }
        Ok(entries)
    }

    pub fn load_report(&self, id: &str) -> Result<Option<ScanReport>> {
        let connection = self.lock()?;
        let json: Option<String> = connection
            .query_row(
                "SELECT report_json FROM scans WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| ArtemisError::Storage(format!("failed to load scan: {error}")))?;
        match json {
            Some(json) => serde_json::from_str(&json).map(Some).map_err(|error| {
                ArtemisError::Storage(format!("failed to parse stored scan: {error}"))
            }),
            None => Ok(None),
        }
    }

    pub fn cache_get(&self, key: &str, now_ms: i64) -> Result<Option<CachedResponse>> {
        let connection = self.lock()?;
        let row: Option<(String, u16, String, Vec<u8>, i64)> = connection
            .query_row(
                "SELECT final_url, status, headers_json, body, fetched_at
                 FROM cache_entries WHERE key = ?1 AND expires_at > ?2",
                params![key, now_ms],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| ArtemisError::Storage(format!("failed to read cache: {error}")))?;

        let Some((final_url, status, headers_json, body, fetched_at)) = row else {
            return Ok(None);
        };
        let headers: BTreeMap<String, String> =
            serde_json::from_str(&headers_json).map_err(|error| {
                ArtemisError::Storage(format!("failed to parse cached headers: {error}"))
            })?;
        Ok(Some(CachedResponse {
            final_url,
            status,
            headers,
            body,
            fetched_at,
        }))
    }

    pub fn cache_put(
        &self,
        key: &str,
        url: &str,
        response: &CachedResponse,
        ttl_secs: u64,
    ) -> Result<()> {
        let now = epoch_ms() as i64;
        let expires = now.saturating_add((ttl_secs as i64).saturating_mul(1000));
        let headers_json = serde_json::to_string(&response.headers).map_err(|error| {
            ArtemisError::Storage(format!("failed to serialize cache headers: {error}"))
        })?;
        let connection = self.lock()?;
        connection
            .execute(
                "INSERT INTO cache_entries (key, url, final_url, status, headers_json, body, fetched_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(key) DO UPDATE SET
                    url = excluded.url,
                    final_url = excluded.final_url,
                    status = excluded.status,
                    headers_json = excluded.headers_json,
                    body = excluded.body,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at",
                params![
                    key,
                    url,
                    response.final_url,
                    response.status,
                    headers_json,
                    response.body,
                    response.fetched_at,
                    expires,
                ],
            )
            .map_err(|error| ArtemisError::Storage(format!("failed to write cache: {error}")))?;
        Ok(())
    }

    pub fn prune_cache(&self, now_ms: i64) -> Result<usize> {
        let connection = self.lock()?;
        let removed = connection
            .execute(
                "DELETE FROM cache_entries WHERE expires_at <= ?1",
                params![now_ms],
            )
            .map_err(|error| ArtemisError::Storage(format!("failed to prune cache: {error}")))?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reads_cache_entries() {
        let db = Database::open_in_memory().unwrap();
        let response = CachedResponse {
            final_url: "https://example.com/".to_string(),
            status: 200,
            headers: BTreeMap::new(),
            body: b"hello".to_vec(),
            fetched_at: 1,
        };
        db.cache_put("key", "https://example.com/", &response, 60)
            .unwrap();
        let loaded = db.cache_get("key", 2).unwrap().unwrap();
        assert_eq!(loaded.body, b"hello");
        assert!(db.cache_get("key", i64::MAX).unwrap().is_none());
    }
}
