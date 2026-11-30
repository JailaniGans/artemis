//! Human-readable terminal report.

use std::fmt::Write as _;

use crate::storage::models::{DiscoverySource, EndpointRecord, ScanReport, Severity};

const MAX_ENDPOINT_ROWS: usize = 30;
const MAX_PARAMETER_ROWS: usize = 30;
const MAX_ERROR_ROWS: usize = 10;

/// Print a complete report to stdout.
pub fn print(report: &ScanReport, color: bool) {
    print!("{}", render(report, color));
}

/// Render the terminal report, optionally with ANSI styling.
pub fn render(report: &ScanReport, color: bool) -> String {
    let paint = Paint::new(color);
    let mut out = String::new();

    let _ = writeln!(out, "{}", paint.bold("ARTEMIS scan report"));
    let _ = writeln!(out, "{}", paint.dim(&"=".repeat(60)));

    render_targets(&mut out, report, &paint);
    render_metrics(&mut out, report, &paint);
    render_active(&mut out, report, &paint);
    render_transport(&mut out, report, &paint);
    render_endpoints(&mut out, report, &paint);
    render_parameters(&mut out, report, &paint);
    render_artifacts(&mut out, report, &paint);
    render_errors(&mut out, report, &paint);

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        paint.dim(&format!(
            "{} {} | schema {} | finished {}",
            report.tool.name, report.tool.version, report.schema_version, report.finished_at
        ))
    );
    if report.interrupted {
        let _ = writeln!(
            out,
            "{}",
            paint.yellow("Scan was interrupted; results are partial.")
        );
    }
    out
}

fn render_targets(out: &mut String, report: &ScanReport, paint: &Paint) {
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint.cyan("Targets"));
    if report.targets.is_empty() {
        let _ = writeln!(out, "  (none)");
        return;
    }
    for target in &report.targets {
        let scope = report
            .scopes
            .iter()
            .find(|scope| scope.target == target.url)
            .map(|scope| format!("scope: {}", scope.mode))
            .unwrap_or_else(|| "scope: host".to_string());
        let _ = writeln!(out, "  {}  {}", paint.bold(&target.url), paint.dim(&scope));
    }
}

fn render_metrics(out: &mut String, report: &ScanReport, paint: &Paint) {
    let metrics = &report.metrics;
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint.cyan("Summary"));
    metric(out, "Started", &report.started_at);
    metric(out, "Finished", &report.finished_at);
    metric(out, "Duration", &format_duration(report.duration_ms));
    metric(
        out,
        "Requests",
        &format!(
            "{} ({} ok, {} failed, {} blocked)",
            metrics.requests,
            metrics.successful_requests,
            metrics.failed_requests,
            metrics.blocked_requests
        ),
    );
    metric(
        out,
        "Discovered",
        &format!(
            "{} endpoints | {} unique paths | {} parameters | {} observations",
            metrics.endpoints,
            metrics.unique_paths,
            metrics.unique_parameters,
            metrics.observations
        ),
    );
    metric(
        out,
        "Fetched",
        &format!(
            "{} pages | {} other resources | {} JS files | {} bytes",
            metrics.pages_fetched,
            metrics.resources_fetched,
            metrics.javascript_files,
            metrics.bytes_downloaded
        ),
    );
    metric(
        out,
        "Runtime",
        &format!(
            "{} cache hits | {} retries | {} robots blocks | {:.1} ms avg",
            metrics.cache_hits,
            metrics.retries,
            metrics.robots_blocked,
            metrics.average_response_ms
        ),
    );
    metric(
        out,
        "Queue",
        &format!(
            "{} current | {} peak",
            metrics.queue_size_current, metrics.queue_peak
        ),
    );
    let _ = writeln!(out, "{}", paint.dim(&"-".repeat(60)));
}

fn render_active(out: &mut String, report: &ScanReport, paint: &Paint) {
    let wordlist_endpoints = report
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.sources.contains(&DiscoverySource::Wordlist))
        .collect::<Vec<_>>();
    let wordlist_hits = wordlist_endpoints
        .iter()
        .filter(|endpoint| interesting_status(&endpoint.status_codes))
        .copied()
        .collect::<Vec<_>>();
    let probed_parameters = report
        .parameters
        .iter()
        .filter(|parameter| parameter.source == DiscoverySource::ParameterProbe)
        .count();

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint.cyan("Active discovery"));
    let path_requested = report
        .metrics
        .path_probes_requested
        .max(wordlist_endpoints.len() as u64);
    let path_responded = report
        .metrics
        .path_probes_responded
        .max(wordlist_hits.len() as u64);
    let parameter_requested = report.metrics.parameter_probes_requested;
    let parameter_confirmed = report
        .metrics
        .parameter_probes_confirmed
        .max(probed_parameters as u64);

    let _ = writeln!(
        out,
        "  Path probes:       {path_requested} requested, {path_responded} returned a non-error response"
    );
    let _ = writeln!(
        out,
        "  Parameter probes:  {parameter_requested} requested, {parameter_confirmed} confirmed by differential response"
    );

    if !wordlist_hits.is_empty() {
        let mut table = Table::new(
            vec!["PATH HIT", "STATUS", "CONFIDENCE", "SOURCES"],
            vec![78, 12, 12, 30],
        );
        for endpoint in wordlist_hits.iter().take(15) {
            table.push(vec![
                endpoint.endpoint.clone(),
                join_numbers(&endpoint.status_codes),
                endpoint.confidence.level.to_string(),
                join_sources(&endpoint.sources),
            ]);
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", paint.bold("  Path wordlist hits"));
        write_table(out, &table, paint, "  ");
        if wordlist_hits.len() > 15 {
            let _ = writeln!(
                out,
                "  {}",
                paint.dim(&format!(
                    "... {} more active path hits",
                    wordlist_hits.len() - 15
                ))
            );
        }
        let redirect_hits = wordlist_hits
            .iter()
            .filter(|endpoint| {
                endpoint
                    .status_codes
                    .iter()
                    .any(|status| (300..400).contains(status))
            })
            .count();
        if redirect_hits > 0 && redirect_hits * 2 >= wordlist_hits.len() {
            let _ = writeln!(
                out,
                "  {}",
                paint.dim(&format!(
                    "note: {redirect_hits} of these hits are redirects (3xx); confirm whether they share one target before treating them as distinct paths"
                ))
            );
        }
    }
    let _ = writeln!(out, "{}", paint.dim(&"-".repeat(60)));
}

fn render_transport(out: &mut String, report: &ScanReport, paint: &Paint) {
    let transport = &report.transport;
    if !transport.is_enabled() {
        return;
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint.cyan("Request transforms (lab)"));
    if !transport.proxies.is_empty() {
        let _ = writeln!(
            out,
            "  Proxies:      {} endpoint(s), rotation {}",
            transport.proxies.len(),
            transport.proxy_rotation
        );
        for proxy in &transport.proxies {
            let _ = writeln!(out, "    - {proxy}");
        }
    } else {
        let _ = writeln!(out, "  Proxies:      direct (no explicit endpoint)");
    }
    let _ = writeln!(
        out,
        "  TLS profile:  {}",
        paint.bold(&transport.tls_profile)
    );
    let _ = writeln!(out, "    {}", paint.dim(&transport.tls_description));
    let _ = writeln!(
        out,
        "    fingerprint: {}",
        paint.dim(&transport.tls_fingerprint)
    );

    if !transport.header_policy.is_empty() {
        let _ = writeln!(
            out,
            "  Headers:      {}",
            transport.header_policy.join(", ")
        );
        if !transport.preserved_headers.is_empty() {
            let _ = writeln!(
                out,
                "    preserved:  {}",
                transport.preserved_headers.join(", ")
            );
        }
        for line in &transport.header_changes {
            let _ = writeln!(out, "    {line}");
        }
    }

    if !transport.payload_stages.is_empty() {
        let _ = writeln!(
            out,
            "  Payload:      {}",
            transport.payload_stages.join(" -> ")
        );
        if let Some(preview) = &transport.payload_preview {
            let _ = writeln!(out, "    {preview}");
        }
    }

    if !transport.raw_ops.is_empty() {
        let _ = writeln!(out, "  Byte ops:     {}", transport.raw_ops.join(" -> "));
        if let Some(before) = &transport.raw_before {
            let _ = writeln!(out, "    before: {}", preview_line(before));
        }
        if let Some(after) = &transport.raw_after {
            let _ = writeln!(out, "    after:  {}", preview_line(after));
        }
    }
    let _ = writeln!(out, "{}", paint.dim(&"-".repeat(60)));
}

fn preview_line(preview: &crate::transport::bytes::BytePreview) -> String {
    let mut text = escape_control(&preview.text);
    if text.chars().count() > 160 {
        text = text.chars().take(157).collect::<String>();
        text.push_str("...");
    }
    format!(
        "{} ({} bytes{})",
        text,
        preview.bytes,
        if preview.truncated { ", truncated" } else { "" }
    )
}

fn escape_control(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{{{:x}}}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

fn render_endpoints(out: &mut String, report: &ScanReport, paint: &Paint) {
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{} ({})",
        paint.cyan("Endpoints"),
        report.endpoints.len()
    );
    if report.endpoints.is_empty() {
        let _ = writeln!(out, "  (none)");
        return;
    }

    let ordered = order_endpoints(&report.endpoints);
    let mut table = Table::new(
        vec!["ENDPOINT", "METHODS", "CONFIDENCE", "STATUS", "SOURCES"],
        vec![72, 16, 12, 12, 40],
    );
    for endpoint in ordered.iter().take(MAX_ENDPOINT_ROWS) {
        table.push(endpoint_row(endpoint));
    }
    write_table(out, &table, paint, "  ");
    if ordered.len() > MAX_ENDPOINT_ROWS {
        let _ = writeln!(
            out,
            "  {}",
            paint.dim(&format!(
                "... {} more endpoints (not shown in this terminal summary)",
                ordered.len() - MAX_ENDPOINT_ROWS
            ))
        );
    }
}

fn render_parameters(out: &mut String, report: &ScanReport, paint: &Paint) {
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{} ({})",
        paint.cyan("Parameters"),
        report.parameters.len()
    );
    if report.parameters.is_empty() {
        let _ = writeln!(out, "  (none)");
        return;
    }

    let mut table = Table::new(
        vec![
            "NAME",
            "TYPE",
            "ENDPOINT",
            "SOURCE",
            "CONFIDENCE",
            "SENSITIVE",
        ],
        vec![30, 12, 48, 18, 12, 10],
    );
    for parameter in report.parameters.iter().take(MAX_PARAMETER_ROWS) {
        let endpoint = parameter
            .endpoint
            .as_deref()
            .or(parameter.path_pattern.as_deref())
            .unwrap_or("-");
        table.push(vec![
            parameter.name.clone(),
            parameter.parameter_type.to_string(),
            endpoint.to_string(),
            parameter.source.to_string(),
            parameter.confidence.level.to_string(),
            if parameter.sensitive { "yes" } else { "-" }.to_string(),
        ]);
    }
    write_table(out, &table, paint, "  ");
    if report.parameters.len() > MAX_PARAMETER_ROWS {
        let _ = writeln!(
            out,
            "  {}",
            paint.dim(&format!(
                "... {} more parameters (not shown in this terminal summary)",
                report.parameters.len() - MAX_PARAMETER_ROWS
            ))
        );
    }
}

fn render_artifacts(out: &mut String, report: &ScanReport, paint: &Paint) {
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", paint.cyan("Artifacts"));
    let _ = writeln!(
        out,
        "  Pages: {} | Responses: {} | Observations: {} | Errors: {}",
        report.pages.len(),
        report.responses.len(),
        report.observations.len(),
        report.errors.len()
    );
    let _ = writeln!(
        out,
        "  Forms: {} | JavaScript: {} | Sitemaps: {} | OpenAPI: {}",
        report.forms.len(),
        report.javascript_files.len(),
        report.sitemaps.len(),
        report.openapi_documents.len()
    );
    let _ = writeln!(
        out,
        "  Robots: {} | Redirects: {} | External references: {}",
        report.robots.len(),
        report.redirects.len(),
        report.external_references.len()
    );
    let _ = writeln!(out, "{}", paint.dim(&"-".repeat(60)));
}

fn render_errors(out: &mut String, report: &ScanReport, paint: &Paint) {
    if report.errors.is_empty() {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{} ({})",
        paint.cyan("Diagnostics"),
        report.errors.len()
    );
    let mut table = Table::new(
        vec!["SEVERITY", "KIND", "URL", "MESSAGE"],
        vec![10, 14, 54, 60],
    );
    for error in report.errors.iter().take(MAX_ERROR_ROWS) {
        let severity = match error.severity {
            Severity::Info => "info".to_string(),
            Severity::Warning => "warning".to_string(),
            Severity::Error => "error".to_string(),
        };
        table.push(vec![
            severity,
            format!("{:?}", error.kind).to_lowercase(),
            error.url.clone(),
            error.message.clone(),
        ]);
    }
    write_table(out, &table, paint, "  ");
    if report.errors.len() > MAX_ERROR_ROWS {
        let _ = writeln!(
            out,
            "  {}",
            paint.dim(&format!(
                "... {} more diagnostics",
                report.errors.len() - MAX_ERROR_ROWS
            ))
        );
    }
}

fn order_endpoints(endpoints: &[EndpointRecord]) -> Vec<&EndpointRecord> {
    let mut ordered: Vec<&EndpointRecord> = endpoints.iter().collect();
    ordered.sort_by(|a, b| {
        let a_score = interest_score(a);
        let b_score = interest_score(b);
        b_score
            .cmp(&a_score)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    ordered
}

fn interest_score(endpoint: &EndpointRecord) -> u8 {
    let active = endpoint.sources.contains(&DiscoverySource::Wordlist);
    let success = endpoint
        .status_codes
        .iter()
        .any(|status| (200..400).contains(status) && *status != 404 && *status != 410);
    match (active, success) {
        (true, true) => 3,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 0,
    }
}

fn endpoint_row(endpoint: &EndpointRecord) -> Vec<String> {
    vec![
        endpoint.endpoint.clone(),
        join_methods(endpoint),
        endpoint.confidence.level.to_string(),
        join_numbers(&endpoint.status_codes),
        join_sources(&endpoint.sources),
    ]
}

fn join_methods(endpoint: &EndpointRecord) -> String {
    endpoint
        .methods
        .iter()
        .map(|method| method.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn join_sources(sources: &[DiscoverySource]) -> String {
    sources
        .iter()
        .map(|source| source.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn join_numbers(numbers: &[u16]) -> String {
    numbers
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn interesting_status(codes: &[u16]) -> bool {
    codes
        .iter()
        .any(|status| (200..400).contains(status) && *status != 404 && *status != 410)
}

fn metric(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "  {:<10} {}", label, value);
}

fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.2} s", ms as f64 / 1_000.0)
    } else {
        let minutes = ms / 60_000;
        let seconds = (ms % 60_000) as f64 / 1_000.0;
        format!("{minutes}m {seconds:.1}s")
    }
}

fn write_table(out: &mut String, table: &Table, paint: &Paint, indent: &str) {
    let widths = table.widths();
    let header = table
        .headers
        .iter()
        .enumerate()
        .map(|(index, value)| pad(value, widths[index]))
        .collect::<Vec<_>>()
        .join("  ");
    let _ = writeln!(out, "{indent}{}", paint.bold(header.trim_end()));
    let rule = widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>()
        .join("  ");
    let _ = writeln!(out, "{indent}{}", paint.dim(rule.trim_end()));
    for row in &table.rows {
        let line = row
            .iter()
            .enumerate()
            .map(|(index, value)| pad(&truncate(value, table.limits[index]), widths[index]))
            .collect::<Vec<_>>()
            .join("  ");
        let _ = writeln!(out, "{indent}{}", line.trim_end());
    }
}

struct Table {
    headers: Vec<&'static str>,
    rows: Vec<Vec<String>>,
    limits: Vec<usize>,
}

impl Table {
    fn new(headers: Vec<&'static str>, limits: Vec<usize>) -> Self {
        debug_assert_eq!(headers.len(), limits.len());
        Self {
            headers,
            rows: Vec::new(),
            limits,
        }
    }

    fn push(&mut self, row: Vec<String>) {
        debug_assert_eq!(row.len(), self.headers.len());
        self.rows.push(row);
    }

    fn widths(&self) -> Vec<usize> {
        let mut widths = self
            .headers
            .iter()
            .map(|header| header.chars().count().min(usize::MAX))
            .collect::<Vec<_>>();
        for row in &self.rows {
            for (index, cell) in row.iter().enumerate() {
                let cell = truncate(cell, self.limits[index]);
                widths[index] = widths[index].max(cell.chars().count());
            }
        }
        widths
    }
}

fn truncate(value: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    let length = value.chars().count();
    if length <= limit {
        return value.to_string();
    }
    if limit <= 3 {
        return value.chars().take(limit).collect();
    }
    let mut out = value.chars().take(limit - 3).collect::<String>();
    out.push_str("...");
    out
}

fn pad(value: &str, width: usize) -> String {
    let length = value.chars().count();
    if length >= width {
        value.to_string()
    } else {
        format!("{value}{}", " ".repeat(width - length))
    }
}

struct Paint {
    enabled: bool,
}

impl Paint {
    fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.wrap("2", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.wrap("36;1", text)
    }

    fn yellow(&self, text: &str) -> String {
        self.wrap("33;1", text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_by_characters() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdefgh", 6), "abc...");
        assert_eq!(truncate("abcdefgh", 2), "ab");
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(500), "500 ms");
        assert_eq!(format_duration(1_500), "1.50 s");
        assert_eq!(format_duration(61_000), "1m 1.0s");
    }
}
