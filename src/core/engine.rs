//! Scan orchestration: bounded crawling, active path probing, differential
//! parameter confirmation and report assembly.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use url::Url;

use crate::analysis::AnalysisBuilder;
use crate::core::config::Settings;
use crate::core::context::{ScanContext, error_record};
use crate::core::state::ScanState;
use crate::crawler::frontier::{Frontier, QueueItem};
use crate::crawler::robots::RobotsPolicy;
use crate::crawler::scheduler::Scheduler;
use crate::discovery::active::{
    Fingerprint, control_parameter_name, is_probeable_content_type, is_static_asset,
    load_path_wordlist, parameter_candidates, with_query_parameter, with_query_parameter_encoded,
};
use crate::discovery::html::analyze_html;
use crate::discovery::js::{JsAnalysis, analyze_javascript};
use crate::discovery::metadata::PageMetadata;
use crate::discovery::openapi::analyze_openapi;
use crate::discovery::sitemap::analyze_sitemap;
use crate::discovery::{DiscoveredParameter, DiscoveredUrl, FormAnalysis};
use crate::fetcher::{FetchFailure, FetchRequest, FetchResponse};
use crate::storage::models::{
    Confidence, DiscoverySource, ErrorKind, EvidenceKind, ExternalReference, FormRecord,
    HttpMethod, JavaScriptFileRecord, JavaScriptKind, Observation, OpenApiDocumentRecord,
    PageRecord, ParameterRecord, ParameterType, RedirectRecord, ResourceKind, ResponseRecord,
    RobotsRecord, SCHEMA_VERSION, ScanErrorRecord, ScanReport, Severity, SitemapRecord, TargetInfo,
    ToolInfo,
};
use crate::utils::domain::{host_from_url, origin_of};
use crate::utils::error::{ArtemisError, Result};
use crate::utils::normalize::{normalize_url, redacted_url};
use crate::utils::time::{duration_ms, now_iso};

/// Result of a completed scan.
pub struct ScanOutcome {
    pub report: ScanReport,
    pub saved_id: Option<String>,
}

/// A response that can be used as the baseline for parameter probes.
struct ProbeTarget {
    url: Url,
    baseline: Fingerprint,
    path_pattern: String,
}

/// Run a complete scan. Active requests are ordinary GET requests bounded by
/// the configured budgets and the per-host rate limiter.
pub async fn run(settings: Settings, raw_targets: &[String]) -> Result<ScanOutcome> {
    let started = Instant::now();
    let started_at = now_iso();
    let ctx = ScanContext::build(settings, raw_targets).await?;
    let interrupted = spawn_interrupt_flag();

    let mut engine = Engine::new(ctx)?;
    engine.prepare(&interrupted).await;
    engine.crawl(&interrupted).await;
    engine.probe_parameters(&interrupted).await;
    engine.finish(started_at, started, interrupted.load(Ordering::SeqCst))
}

struct Engine {
    ctx: ScanContext,
    frontier: Frontier,
    scheduler: Scheduler,
    state: ScanState,
    analysis: AnalysisBuilder,
    robots: HashMap<String, RobotsPolicy>,
    pages: Vec<PageRecord>,
    responses: Vec<ResponseRecord>,
    observations: Vec<Observation>,
    forms: Vec<FormRecord>,
    javascript_files: Vec<JavaScriptFileRecord>,
    sitemaps: Vec<SitemapRecord>,
    openapi_documents: Vec<OpenApiDocumentRecord>,
    robots_records: Vec<RobotsRecord>,
    redirects: Vec<RedirectRecord>,
    external_references: Vec<ExternalReference>,
    errors: Vec<ScanErrorRecord>,
    observation_keys: HashSet<String>,
    external_keys: HashSet<String>,
    redirect_keys: HashSet<String>,
    path_words: Vec<String>,
    path_probes_scheduled: usize,
    sitemaps_queued: usize,
    js_files_analyzed: usize,
    probe_targets: Vec<ProbeTarget>,
    probe_keys: HashSet<String>,
    saved_id: Option<String>,
}

impl Engine {
    fn new(ctx: ScanContext) -> Result<Self> {
        let settings = ctx.settings.clone();
        let path_words = if settings.active_paths {
            load_path_wordlist(
                settings.wordlist_path.as_deref(),
                settings.path_wordlist_limit,
            )?
        } else {
            Vec::new()
        };

        Ok(Self {
            frontier: Frontier::new(settings.max_urls),
            scheduler: Scheduler::new(settings.max_pages, settings.host_interval()),
            state: ScanState::new(),
            analysis: AnalysisBuilder::default(),
            robots: HashMap::new(),
            pages: Vec::new(),
            responses: Vec::new(),
            observations: Vec::new(),
            forms: Vec::new(),
            javascript_files: Vec::new(),
            sitemaps: Vec::new(),
            openapi_documents: Vec::new(),
            robots_records: Vec::new(),
            redirects: Vec::new(),
            external_references: Vec::new(),
            errors: Vec::new(),
            observation_keys: HashSet::new(),
            external_keys: HashSet::new(),
            redirect_keys: HashSet::new(),
            path_words,
            path_probes_scheduled: 0,
            sitemaps_queued: 0,
            js_files_analyzed: 0,
            probe_targets: Vec::new(),
            probe_keys: HashSet::new(),
            saved_id: None,
            ctx,
        })
    }

    /// Fetch robots.txt policies, then seed passive targets and active path
    /// candidates.
    async fn prepare(&mut self, interrupted: &AtomicBool) {
        let settings = self.ctx.settings.clone();
        let targets = self.ctx.targets.clone();

        if settings.respect_robots || settings.discovery.robots {
            for target in &targets {
                if interrupted.load(Ordering::SeqCst) {
                    return;
                }
                self.fetch_robots(target).await;
            }
        }

        for target in &targets {
            let normalized = normalize_url(target);
            let item = QueueItem::new(
                target.clone(),
                0,
                DiscoverySource::Seed,
                target.clone(),
                EvidenceKind::Observed,
                ResourceKind::Page,
                None,
                Confidence::high("scan target"),
            )
            .with_note("scan target");

            if self.frontier.push(item).is_added() {
                self.state
                    .note_queue(self.frontier.len(), self.frontier.peak());
            }
            let _ = normalized;

            if self.path_words.is_empty() {
                continue;
            }
            let origin = origin_of(target);
            let policy = self.robots.get(&origin).cloned();
            for word in &self.path_words {
                if self.path_probes_scheduled >= settings.max_path_probes {
                    break;
                }
                let Ok(url) = Url::parse(&format!("{origin}{word}")) else {
                    continue;
                };
                if self.ctx.scopes.check(&url).is_err() {
                    continue;
                }
                if settings.respect_robots {
                    if let Some(policy) = &policy {
                        if !policy.is_allowed(&url) {
                            self.state.record_robots_blocked();
                            continue;
                        }
                    }
                }
                let candidate = QueueItem::new(
                    url,
                    1,
                    DiscoverySource::Wordlist,
                    target.clone(),
                    EvidenceKind::Inferred,
                    ResourceKind::Page,
                    None,
                    Confidence::medium("path wordlist candidate; not yet verified"),
                )
                .with_note("active path wordlist candidate");

                if self.frontier.push(candidate).is_added() {
                    self.path_probes_scheduled = self.path_probes_scheduled.saturating_add(1);
                    self.state.note_path_probe();
                }
            }
        }

        self.state
            .note_queue(self.frontier.len(), self.frontier.peak());
    }

    async fn fetch_robots(&mut self, target: &Url) {
        let origin = origin_of(target);
        let Ok(robots_url) = Url::parse(&format!("{origin}/robots.txt")) else {
            return;
        };
        let settings = self.ctx.settings.clone();
        let result = self
            .ctx
            .fetcher
            .fetch(FetchRequest::new(robots_url.clone(), ResourceKind::Robots))
            .await;

        let (status, policy, sha256, error) = match result {
            Ok(response) => {
                self.state.record_response(
                    response.status,
                    response.body_bytes,
                    response.elapsed_ms,
                    response.from_cache,
                    response.truncated,
                    response.attempts.saturating_sub(1),
                    ResourceKind::Robots,
                );
                self.record_redirects(&response.redirects, &robots_url);
                let text = String::from_utf8_lossy(&response.body);
                let policy = RobotsPolicy::parse(&text, &settings.user_agent);
                let hash = Some(format!("{:x}", Sha256::digest(&response.body)));
                (Some(response.status), policy, hash, None)
            }
            Err(failure) => {
                self.state
                    .record_failure(failure.kind == ErrorKind::Blocked);
                (
                    None,
                    RobotsPolicy::allow_all(),
                    None,
                    Some(failure.message.clone()),
                )
            }
        };

        let (allow_count, disallow_count) = policy.rule_counts();
        self.robots_records.push(RobotsRecord {
            url: redacted_url(&robots_url),
            status,
            sitemaps: policy.sitemaps.iter().map(redacted_url).collect(),
            crawl_delay_seconds: policy.crawl_delay,
            group_count: policy.group_count(),
            allow_count,
            disallow_count,
            sha256,
            fetched_at: now_iso(),
            respected: settings.respect_robots,
            error,
        });

        if settings.discovery.sitemap {
            for sitemap in &policy.sitemaps {
                self.enqueue_url(
                    sitemap.clone(),
                    1,
                    DiscoverySource::Robots,
                    robots_url.clone(),
                    ResourceKind::Sitemap,
                    Confidence::high("advertised in robots.txt"),
                    "robots.txt Sitemap directive",
                );
            }
        }

        self.robots.insert(origin, policy);
    }

    async fn crawl(&mut self, interrupted: &AtomicBool) {
        let mut tasks: JoinSet<(QueueItem, std::result::Result<FetchResponse, FetchFailure>)> =
            JoinSet::new();

        loop {
            if interrupted.load(Ordering::SeqCst) {
                tasks.abort_all();
                break;
            }

            while tasks.len() < self.ctx.settings.concurrency {
                let Some(item) = self.next_item() else {
                    break;
                };
                let fetcher = self.ctx.fetcher.clone();
                let kind = item.resource_kind;
                tasks.spawn(async move {
                    let request = FetchRequest::new(item.url.clone(), kind);
                    let result = fetcher.fetch(request).await;
                    (item, result)
                });
            }

            if tasks.is_empty() {
                break;
            }

            let Some(joined) = tasks.join_next().await else {
                break;
            };
            match joined {
                Ok((item, Ok(response))) => {
                    self.state.record_response(
                        response.status,
                        response.body_bytes,
                        response.elapsed_ms,
                        response.from_cache,
                        response.truncated,
                        response.attempts.saturating_sub(1),
                        response.resource_kind,
                    );
                    if let Err(error) = self.process_response(item, response) {
                        self.record_error(
                            "scan",
                            ErrorKind::Internal,
                            Severity::Error,
                            format!("failed to process response: {error}"),
                        );
                    }
                }
                Ok((item, Err(failure))) => {
                    self.state
                        .record_failure(failure.kind == ErrorKind::Blocked);
                    self.record_redirects(&failure.redirects, &item.url);
                    self.record_error(
                        item.url.as_str(),
                        failure.kind,
                        severity_for(failure.kind),
                        failure.message,
                    );
                }
                Err(error) => {
                    if !error.is_cancelled() {
                        self.record_error(
                            "scan",
                            ErrorKind::Internal,
                            Severity::Error,
                            format!("fetch task failed: {error}"),
                        );
                    }
                }
            }
            self.state
                .note_queue(self.frontier.len(), self.frontier.peak());
        }
    }

    fn next_item(&mut self) -> Option<QueueItem> {
        loop {
            let item = self.frontier.pop()?;
            if self.ctx.settings.respect_robots {
                let origin = origin_of(&item.url);
                let denied = self
                    .robots
                    .get(&origin)
                    .is_some_and(|policy| !policy.is_allowed(&item.url));
                if denied {
                    self.state.record_robots_blocked();
                    continue;
                }
            }
            if !self.scheduler.may_fetch(item.resource_kind) {
                continue;
            }
            self.scheduler.note_fetch(item.resource_kind);
            return Some(item);
        }
    }

    fn process_response(&mut self, item: QueueItem, response: FetchResponse) -> Result<()> {
        self.record_redirects(&response.redirects, &item.url);

        if item.source == DiscoverySource::Wordlist && (200..400).contains(&response.status) {
            self.state.note_path_probe_hit();
        }

        let settings = self.ctx.settings.clone();
        let content_type = response.content_type.clone();
        let normalized = normalize_url(&response.final_url);
        let requested = normalize_url(&response.requested_url);
        let host = host_from_url(&response.final_url).unwrap_or_default();

        self.record_response_record(&item, &response);
        self.record_observation(Observation {
            url: requested.display.clone(),
            normalized_url: normalized.normalized_display.clone(),
            path_pattern: normalized.path_pattern.clone(),
            source: item.source,
            evidence_url: redacted_url(&item.evidence_url),
            method: Some(HttpMethod::Get),
            status: Some(response.status),
            content_type: content_type.clone(),
            confidence: item.confidence.clone(),
            depth: item.depth,
            evidence_kind: item.evidence_kind,
            origin_host: host.clone(),
            file: item.file.clone(),
            line: item.line,
            note: item.note.clone(),
        });
        self.record_query_parameters(&response.final_url, &normalized.path_pattern, item.source);

        if settings.active_parameters
            && self.probe_targets.len() < settings.parameter_probe_endpoints
            && (200..300).contains(&response.status)
            && is_probeable_content_type(content_type.as_deref())
            && !is_static_asset(&response.final_url)
            && !response.truncated
        {
            let key = normalize_url(&response.final_url).identity;
            if self.probe_keys.insert(key) {
                self.probe_targets.push(ProbeTarget {
                    url: response.final_url.clone(),
                    baseline: Fingerprint::from_parts(
                        response.status,
                        &response.body,
                        content_type.as_deref(),
                    ),
                    path_pattern: normalized.path_pattern.clone(),
                });
            }
        }

        if item.resource_kind == ResourceKind::Robots {
            self.process_robots_response(&item, &response);
            return Ok(());
        }

        if response_is_html(&response) {
            self.process_html(&item, &response);
        } else if item.resource_kind == ResourceKind::JavaScript || looks_like_javascript(&response)
        {
            self.process_javascript(&item, &response);
        } else if item.resource_kind == ResourceKind::Sitemap {
            self.process_sitemap(&item, &response);
        } else if item.resource_kind == ResourceKind::OpenApi || is_openapi_candidate(&item.url) {
            self.process_openapi(&item, &response);
        }

        Ok(())
    }

    fn process_html(&mut self, item: &QueueItem, response: &FetchResponse) {
        let body = String::from_utf8_lossy(&response.body);
        let analysis = analyze_html(
            &body,
            &response.final_url,
            &response.headers,
            &self.ctx.settings.discovery,
        );
        let link_count = analysis.links.len() as u32;
        let form_count = analysis.forms.len() as u32;
        let inline_count = analysis.inline_scripts.len() as u32;
        let external_count = analysis
            .links
            .iter()
            .filter(|link| link.resource_kind == ResourceKind::JavaScript)
            .count() as u32;

        self.pages.push(page_record(
            item,
            response,
            &analysis.metadata,
            link_count,
            inline_count,
            external_count,
            form_count,
        ));

        for link in analysis.links {
            self.add_discovered(link, item.depth.saturating_add(1));
        }
        for form in analysis.forms {
            self.record_form(form);
        }
        for script in analysis.inline_scripts {
            if self.js_files_analyzed >= self.ctx.settings.max_js_files {
                break;
            }
            let record_url = format!(
                "{}#inline-{}",
                redacted_url(&response.final_url),
                script.index
            );
            let js = analyze_javascript(
                &script.code,
                record_url,
                Some(response.final_url.clone()),
                response.final_url.clone(),
                JavaScriptKind::Inline,
                response.truncated,
                self.ctx.settings.max_js_findings,
            );
            self.add_js_analysis(js, item.depth.saturating_add(1));
            let _ = script.line;
        }
    }

    fn process_javascript(&mut self, item: &QueueItem, response: &FetchResponse) {
        if self.js_files_analyzed >= self.ctx.settings.max_js_files {
            return;
        }
        let body = String::from_utf8_lossy(&response.body);
        let page_url = match item.source {
            DiscoverySource::HtmlScript | DiscoverySource::InlineScript => {
                Some(item.evidence_url.clone())
            }
            _ => None,
        };
        let js = analyze_javascript(
            &body,
            redacted_url(&response.final_url),
            page_url,
            response.final_url.clone(),
            JavaScriptKind::External,
            response.truncated,
            self.ctx.settings.max_js_findings,
        );
        self.add_js_analysis(js, item.depth.saturating_add(1));
    }

    fn process_sitemap(&mut self, item: &QueueItem, response: &FetchResponse) {
        if self.sitemaps.len() >= self.ctx.settings.max_sitemaps {
            return;
        }
        let analysis = analyze_sitemap(
            &response.body,
            &response.final_url,
            Some(response.status),
            response.truncated,
            self.ctx.settings.max_urls,
        );
        self.sitemaps.push(analysis.record);
        for url in analysis.urls {
            self.add_discovered(url, item.depth.saturating_add(1));
        }
    }

    fn process_openapi(&mut self, item: &QueueItem, response: &FetchResponse) {
        if self.openapi_documents.len() >= self.ctx.settings.max_openapi_documents {
            return;
        }
        let Some(analysis) = analyze_openapi(&response.body, &response.final_url) else {
            return;
        };
        self.openapi_documents.push(analysis.record);
        for endpoint in analysis.endpoints {
            self.add_discovered(endpoint, item.depth.saturating_add(1));
        }
        for parameter in analysis.parameters {
            self.analysis.record_parameter(parameter_record(parameter));
        }
    }

    fn process_robots_response(&mut self, item: &QueueItem, response: &FetchResponse) {
        let text = String::from_utf8_lossy(&response.body);
        let policy = RobotsPolicy::parse(&text, &self.ctx.settings.user_agent);
        let origin = origin_of(&response.final_url);
        let (allow_count, disallow_count) = policy.rule_counts();
        let url = redacted_url(&response.final_url);
        if !self.robots_records.iter().any(|record| record.url == url) {
            self.robots_records.push(RobotsRecord {
                url,
                status: Some(response.status),
                sitemaps: policy.sitemaps.iter().map(redacted_url).collect(),
                crawl_delay_seconds: policy.crawl_delay,
                group_count: policy.group_count(),
                allow_count,
                disallow_count,
                sha256: Some(format!("{:x}", Sha256::digest(&response.body))),
                fetched_at: now_iso(),
                respected: self.ctx.settings.respect_robots,
                error: None,
            });
        }
        if self.ctx.settings.discovery.sitemap {
            for sitemap in &policy.sitemaps {
                self.enqueue_url(
                    sitemap.clone(),
                    item.depth.saturating_add(1),
                    DiscoverySource::Robots,
                    response.final_url.clone(),
                    ResourceKind::Sitemap,
                    Confidence::high("advertised in robots.txt"),
                    "robots.txt Sitemap directive",
                );
            }
        }
        self.robots.insert(origin, policy);
    }

    fn add_js_analysis(&mut self, analysis: JsAnalysis, depth: u16) {
        self.js_files_analyzed = self.js_files_analyzed.saturating_add(1);
        self.javascript_files.push(analysis.record);
        for endpoint in analysis.endpoints {
            self.add_discovered(endpoint, depth);
        }
        for parameter in analysis.parameters {
            self.analysis.record_parameter(parameter_record(parameter));
        }
    }

    fn record_form(&mut self, analysis: FormAnalysis) {
        self.forms.push(analysis.form);
        for parameter in analysis.parameters {
            self.analysis.record_parameter(parameter_record(parameter));
        }
    }

    fn add_discovered(&mut self, discovered: DiscoveredUrl, depth: u16) {
        let in_scope = self.ctx.scopes.check(&discovered.url).is_ok();
        if !in_scope {
            self.record_external_reference(&discovered);
            return;
        }

        if params_worth_reporting(&discovered) {
            self.record_observation(observation_from_discovered(&discovered, depth));
        }

        if !discovered.fetch || depth > self.ctx.settings.max_depth {
            return;
        }

        let mut item = QueueItem::new(
            discovered.url.clone(),
            depth,
            discovered.source,
            discovered.evidence_url.clone(),
            discovered.evidence_kind,
            discovered.resource_kind,
            discovered.method,
            discovered.confidence.clone(),
        )
        .with_location(discovered.file.clone(), discovered.line);
        if let Some(note) = discovered.note.clone() {
            item = item.with_note(note);
        }
        self.frontier.push(item);
    }

    fn enqueue_url(
        &mut self,
        url: Url,
        depth: u16,
        source: DiscoverySource,
        evidence_url: Url,
        kind: ResourceKind,
        confidence: Confidence,
        note: impl Into<String>,
    ) {
        if depth > self.ctx.settings.max_depth {
            return;
        }
        if self.ctx.scopes.check(&url).is_err() {
            self.record_external_reference(&DiscoveredUrl {
                url: url.clone(),
                source,
                evidence_kind: EvidenceKind::Observed,
                resource_kind: kind,
                method: None,
                confidence: confidence.clone(),
                evidence_url,
                file: None,
                line: None,
                note: Some(note.into()),
                fetch: false,
                template: None,
            });
            return;
        }
        if kind == ResourceKind::Sitemap {
            if self.sitemaps_queued >= self.ctx.settings.max_sitemaps {
                return;
            }
            self.sitemaps_queued = self.sitemaps_queued.saturating_add(1);
        }
        let item = QueueItem::new(
            url,
            depth,
            source,
            evidence_url,
            EvidenceKind::Observed,
            kind,
            None,
            confidence,
        )
        .with_note(note.into());
        self.frontier.push(item);
    }

    fn record_external_reference(&mut self, discovered: &DiscoveredUrl) {
        let Some(host) = host_from_url(&discovered.url) else {
            return;
        };
        let key = format!("{}|{}", discovered.url, discovered.source.as_str());
        if !self.external_keys.insert(key) {
            return;
        }
        if self.external_references.len() >= self.ctx.settings.max_urls.saturating_mul(4) {
            return;
        }
        self.external_references.push(ExternalReference {
            url: redacted_url(&discovered.url),
            host,
            source: discovered.source,
            evidence_url: redacted_url(&discovered.evidence_url),
            resource_kind: discovered.resource_kind,
        });
    }

    fn record_query_parameters(&mut self, url: &Url, path_pattern: &str, source: DiscoverySource) {
        let normalized = normalize_url(url);
        if normalized.query_params.is_empty() {
            return;
        }
        let endpoint = format!("{}{}", origin_of(url), path_pattern);
        for parameter in normalized.query_params {
            self.analysis.record_parameter(ParameterRecord {
                name: parameter.name,
                parameter_type: ParameterType::Query,
                endpoint: Some(endpoint.clone()),
                path_pattern: Some(path_pattern.to_string()),
                source,
                method: Some(HttpMethod::Get),
                evidence_url: redacted_url(url),
                confidence: Confidence::medium("query parameter observed in a request URL"),
                occurrences: 1,
                sensitive: parameter.sensitive,
                evidence_kind: EvidenceKind::Observed,
            });
        }
    }

    fn record_response_record(&mut self, item: &QueueItem, response: &FetchResponse) {
        if self.responses.len() >= self.ctx.settings.max_urls.saturating_mul(4) {
            return;
        }
        self.responses.push(ResponseRecord {
            url: redacted_url(&response.requested_url),
            final_url: redacted_url(&response.final_url),
            method: HttpMethod::Get,
            status: response.status,
            content_type: response.content_type.clone(),
            content_length: response.content_length,
            body_bytes: response.body_bytes,
            elapsed_ms: response.elapsed_ms,
            from_cache: response.from_cache,
            truncated: response.truncated,
            sha256: Some(format!("{:x}", Sha256::digest(&response.body))),
            resource_kind: response.resource_kind,
            request_headers: response.request_headers.clone(),
            response_headers: response.headers.clone(),
        });
        let _ = item;
    }

    fn record_observation(&mut self, observation: Observation) {
        let key = format!(
            "{}|{}|{:?}|{:?}",
            observation.normalized_url,
            observation.source.as_str(),
            observation.method,
            observation.status
        );
        if !self.observation_keys.insert(key) {
            return;
        }
        if self.observations.len() >= self.ctx.settings.max_urls.saturating_mul(8).max(1_000) {
            return;
        }
        self.analysis.observe(&observation);
        self.state.note_observation();
        self.observations.push(observation);
    }

    fn record_redirects(&mut self, traces: &[crate::fetcher::redirect::RedirectTrace], page: &Url) {
        for trace in traces {
            let key = format!("{}|{}|{}", trace.from, trace.to, trace.status);
            if !self.redirect_keys.insert(key) {
                continue;
            }
            if self.redirects.len() >= self.ctx.settings.max_urls.saturating_mul(4) {
                return;
            }
            self.redirects.push(RedirectRecord {
                from: redacted_url(&trace.from),
                to: redacted_url(&trace.to),
                status: trace.status,
                allowed: trace.allowed,
                reason: trace.reason.clone(),
                page_url: redacted_url(page),
            });
        }
    }

    fn record_error(
        &mut self,
        url: impl Into<String>,
        kind: ErrorKind,
        severity: Severity,
        message: impl Into<String>,
    ) {
        if !self.state.may_record_error(self.errors.len()) {
            return;
        }
        let url = url.into();
        let url = Url::parse(&url)
            .map(|url| redacted_url(&url))
            .unwrap_or(url);
        self.errors.push(error_record(url, kind, severity, message));
    }

    async fn probe_parameters(&mut self, interrupted: &AtomicBool) {
        let settings = self.ctx.settings.clone();
        if !settings.active_parameters || settings.max_parameter_probes == 0 {
            return;
        }
        let candidates = parameter_candidates(settings.parameter_probe_names);
        if candidates.is_empty() {
            return;
        }
        let probe_value = if settings.transport.payload_active() {
            match self.ctx.transport.as_ref() {
                Some(runtime) => match runtime.probe_value("1") {
                    Ok(value) => Some(value),
                    Err(error) => {
                        self.record_error(
                            "transport",
                            ErrorKind::Internal,
                            Severity::Error,
                            format!("payload pipeline failed; parameter probes skipped: {error}"),
                        );
                        return;
                    }
                },
                None => None,
            }
        } else {
            None
        };
        let targets = std::mem::take(&mut self.probe_targets);
        let mut probes = 0_usize;

        for target in targets {
            if interrupted.load(Ordering::SeqCst) || probes >= settings.max_parameter_probes {
                break;
            }

            let control_name = control_parameter_name();
            let control_url = with_query_parameter(&target.url, &control_name, "1");
            let Some(control) = self.fetch_probe(&control_url).await else {
                continue;
            };
            let control_fingerprint = Fingerprint::from_parts(
                control.status,
                &control.body,
                control.content_type.as_deref(),
            );
            if control_fingerprint.differs(&target.baseline) {
                // The endpoint changes for arbitrary query names; differential
                // probing would not produce trustworthy evidence.
                continue;
            }

            let existing = target
                .url
                .query_pairs()
                .map(|(name, _)| name.into_owned())
                .collect::<HashSet<_>>();

            for name in &candidates {
                if probes >= settings.max_parameter_probes || interrupted.load(Ordering::SeqCst) {
                    break;
                }
                if existing.contains(name) {
                    continue;
                }
                let probe_url = match &probe_value {
                    Some(value) => with_query_parameter_encoded(&target.url, name, value),
                    None => with_query_parameter(&target.url, name, "1"),
                };
                probes = probes.saturating_add(1);
                self.state.note_parameter_probe();
                let Some(response) = self.fetch_probe(&probe_url).await else {
                    continue;
                };
                let probe = Fingerprint::from_parts(
                    response.status,
                    &response.body,
                    response.content_type.as_deref(),
                );
                let Some(confidence) = classify_probe(&target.baseline, &probe) else {
                    continue;
                };

                self.state.note_parameter_confirmed();
                self.analysis.record_parameter(ParameterRecord {
                    name: name.clone(),
                    parameter_type: ParameterType::Query,
                    endpoint: Some(format!("{}{}", origin_of(&target.url), target.path_pattern)),
                    path_pattern: Some(target.path_pattern.clone()),
                    source: DiscoverySource::ParameterProbe,
                    method: Some(HttpMethod::Get),
                    evidence_url: redacted_url(&probe_url),
                    confidence: confidence.clone(),
                    occurrences: 1,
                    sensitive: crate::utils::normalize::is_sensitive_param(name),
                    evidence_kind: EvidenceKind::Observed,
                });

                let normalized_probe = normalize_url(&probe_url);
                self.record_observation(Observation {
                    url: normalized_probe.display.clone(),
                    normalized_url: normalized_probe.normalized_display.clone(),
                    path_pattern: target.path_pattern.clone(),
                    source: DiscoverySource::ParameterProbe,
                    evidence_url: redacted_url(&target.url),
                    method: Some(HttpMethod::Get),
                    status: Some(response.status),
                    content_type: response.content_type.clone(),
                    confidence,
                    depth: 1,
                    evidence_kind: EvidenceKind::Observed,
                    origin_host: host_from_url(&probe_url).unwrap_or_default(),
                    file: None,
                    line: None,
                    note: Some(format!("differential probe for parameter '{name}'")),
                });
            }
        }
    }

    async fn fetch_probe(&mut self, url: &Url) -> Option<FetchResponse> {
        let result = self
            .ctx
            .fetcher
            .fetch(FetchRequest::new(url.clone(), ResourceKind::Other))
            .await;
        match result {
            Ok(response) => {
                self.state.record_response(
                    response.status,
                    response.body_bytes,
                    response.elapsed_ms,
                    response.from_cache,
                    response.truncated,
                    response.attempts.saturating_sub(1),
                    ResourceKind::Other,
                );
                Some(response)
            }
            Err(failure) => {
                self.state
                    .record_failure(failure.kind == ErrorKind::Blocked);
                None
            }
        }
    }

    fn finish(
        mut self,
        started_at: String,
        started: Instant,
        interrupted: bool,
    ) -> Result<ScanOutcome> {
        self.state.finish();
        let (endpoints, parameters) = self.analysis.finish();
        self.state.metrics.endpoints = endpoints.len() as u64;
        self.state.metrics.unique_parameters = parameters.len() as u64;
        self.state.metrics.unique_paths = endpoints
            .iter()
            .map(|endpoint| endpoint.path_pattern.clone())
            .collect::<BTreeSet<_>>()
            .len() as u64;
        self.state.metrics.observations = self.observations.len() as u64;
        self.state.metrics.queue_peak = self.frontier.peak() as u64;
        self.state.metrics.queue_size_current = self.frontier.len() as u64;
        self.state.metrics.crawl_duration_ms = duration_ms(started.elapsed());

        let report = ScanReport {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: ToolInfo::default(),
            targets: self.ctx.target_infos.clone(),
            scopes: self.ctx.scopes.summaries(),
            started_at,
            finished_at: now_iso(),
            duration_ms: duration_ms(started.elapsed()),
            interrupted,
            pages: self.pages,
            responses: self.responses,
            observations: self.observations,
            endpoints,
            parameters,
            forms: self.forms,
            javascript_files: self.javascript_files,
            sitemaps: self.sitemaps,
            openapi_documents: self.openapi_documents,
            robots: self.robots_records,
            redirects: self.redirects,
            external_references: self.external_references,
            errors: self.errors,
            metrics: self.state.metrics.clone(),
            transport: self.ctx.transport_summary.clone(),
        };

        if let Some(database) = &self.ctx.database {
            match database.save_report(&report) {
                Ok(id) => {
                    tracing::info!(scan_id = %id, "saved scan history");
                    self.saved_id = Some(id);
                }
                Err(error) => {
                    tracing::warn!(%error, "failed to save scan history");
                }
            }
        }

        Ok(ScanOutcome {
            report,
            saved_id: self.saved_id,
        })
    }
}

impl crate::crawler::frontier::PushOutcome {
    fn is_added(self) -> bool {
        matches!(self, Self::Added)
    }
}

fn spawn_interrupt_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let handle = Arc::clone(&flag);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            handle.store(true, Ordering::SeqCst);
            tracing::warn!("interrupt received; stopping the scan");
        }
    });
    flag
}

fn severity_for(kind: ErrorKind) -> Severity {
    match kind {
        ErrorKind::Blocked | ErrorKind::Robots | ErrorKind::Redirect => Severity::Warning,
        ErrorKind::Interrupted => Severity::Info,
        ErrorKind::Storage | ErrorKind::Internal => Severity::Error,
        _ => Severity::Warning,
    }
}

fn response_is_html(response: &FetchResponse) -> bool {
    if let Some(content_type) = &response.content_type {
        let lower = content_type.to_ascii_lowercase();
        if lower.contains("text/html") || lower.contains("application/xhtml") {
            return true;
        }
    }
    if response.resource_kind == ResourceKind::Page {
        return response
            .body
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            .is_some_and(|byte| byte == b'<');
    }
    false
}

fn looks_like_javascript(response: &FetchResponse) -> bool {
    if let Some(content_type) = &response.content_type {
        let lower = content_type.to_ascii_lowercase();
        if lower.contains("javascript") || lower.contains("ecmascript") {
            return true;
        }
    }
    false
}

fn is_openapi_candidate(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    path.contains("openapi")
        || path.contains("swagger")
        || path.contains("api-docs")
        || path.ends_with("/api/docs")
}

fn page_record(
    item: &QueueItem,
    response: &FetchResponse,
    metadata: &PageMetadata,
    links_found: u32,
    inline_scripts: u32,
    external_scripts: u32,
    forms_found: u32,
) -> PageRecord {
    PageRecord {
        url: redacted_url(&response.requested_url),
        final_url: redacted_url(&response.final_url),
        status: response.status,
        depth: item.depth,
        content_type: response.content_type.clone(),
        content_length: response.content_length,
        body_bytes: response.body_bytes,
        sha256: Some(format!("{:x}", Sha256::digest(&response.body))),
        title: metadata.title.clone(),
        description: metadata.description.clone(),
        language: metadata.language.clone(),
        generator: metadata.generator.clone(),
        server: response.headers.get("server").cloned(),
        powered_by: response.headers.get("x-powered-by").cloned(),
        technologies: metadata.technologies.clone(),
        headers: response.headers.clone(),
        fetched_at: now_iso(),
        elapsed_ms: response.elapsed_ms,
        from_cache: response.from_cache,
        truncated: response.truncated,
        resource_kind: response.resource_kind,
        links_found,
        inline_scripts,
        external_scripts,
        forms_found,
    }
}

fn observation_from_discovered(discovered: &DiscoveredUrl, depth: u16) -> Observation {
    let normalized = normalize_url(&discovered.url);
    let (url, normalized_url, path_pattern) = match &discovered.template {
        Some(template) => (
            template.display.clone(),
            template.display.clone(),
            template.path_pattern.clone(),
        ),
        None => (
            normalized.display.clone(),
            normalized.normalized_display.clone(),
            normalized.path_pattern.clone(),
        ),
    };
    Observation {
        url,
        normalized_url,
        path_pattern,
        source: discovered.source,
        evidence_url: redacted_url(&discovered.evidence_url),
        method: discovered.method,
        status: None,
        content_type: None,
        confidence: discovered.confidence.clone(),
        depth,
        evidence_kind: discovered.evidence_kind,
        origin_host: host_from_url(&discovered.url).unwrap_or_default(),
        file: discovered.file.clone(),
        line: discovered.line,
        note: discovered.note.clone(),
    }
}

fn params_worth_reporting(discovered: &DiscoveredUrl) -> bool {
    matches!(
        discovered.resource_kind,
        ResourceKind::Page
            | ResourceKind::JavaScript
            | ResourceKind::Sitemap
            | ResourceKind::OpenApi
            | ResourceKind::Robots
    ) || matches!(
        discovered.source,
        DiscoverySource::JavascriptStatic
            | DiscoverySource::InlineScript
            | DiscoverySource::OpenApi
            | DiscoverySource::HtmlForm
            | DiscoverySource::Wordlist
            | DiscoverySource::ParameterProbe
    )
}

fn parameter_record(parameter: DiscoveredParameter) -> ParameterRecord {
    ParameterRecord {
        name: parameter.name,
        parameter_type: parameter.parameter_type,
        endpoint: parameter.endpoint.map(redact_endpoint),
        path_pattern: parameter.path_pattern,
        source: parameter.source,
        method: parameter.method,
        evidence_url: redacted_url(&parameter.evidence_url),
        confidence: parameter.confidence,
        occurrences: 1,
        sensitive: parameter.sensitive,
        evidence_kind: parameter.evidence_kind,
    }
}

fn redact_endpoint(value: String) -> String {
    Url::parse(&value)
        .map(|url| redacted_url(&url))
        .unwrap_or(value)
}

fn classify_probe(baseline: &Fingerprint, probe: &Fingerprint) -> Option<Confidence> {
    if !baseline.differs(probe) || probe.status == 404 || probe.status == 410 || probe.status >= 500
    {
        return None;
    }
    let status_changed = baseline.status != probe.status;
    let length_delta = baseline.length.abs_diff(probe.length);
    let threshold = (baseline.length / 100).max(16);

    if status_changed && (200..400).contains(&probe.status) {
        return Some(Confidence::high(format!(
            "probe changed status {} -> {}",
            baseline.status, probe.status
        )));
    }
    if status_changed {
        return Some(Confidence::medium(format!(
            "probe changed status {} -> {}",
            baseline.status, probe.status
        )));
    }
    if length_delta > threshold {
        return Some(Confidence::medium(format!(
            "probe changed response length by {length_delta} bytes"
        )));
    }
    if probe.hash != baseline.hash {
        return Some(Confidence::low("probe changed the response body"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_differential_responses() {
        let baseline = Fingerprint::from_parts(200, b"hello world", Some("text/html"));
        let identical = Fingerprint::from_parts(200, b"hello world", Some("text/html"));
        assert!(classify_probe(&baseline, &identical).is_none());

        let missing = Fingerprint::from_parts(404, b"not found", Some("text/html"));
        assert!(classify_probe(&baseline, &missing).is_none());

        let changed =
            Fingerprint::from_parts(200, b"hello world with extra content", Some("text/html"));
        assert!(classify_probe(&baseline, &changed).is_some());
    }

    #[test]
    fn recognizes_openapi_candidates() {
        assert!(is_openapi_candidate(
            &Url::parse("https://example.com/openapi.json").unwrap()
        ));
        assert!(!is_openapi_candidate(
            &Url::parse("https://example.com/blog/post").unwrap()
        ));
    }
}

fn _unused_target_hint(_target: &TargetInfo) {
    let _ = ArtemisError::Internal(String::new());
}
