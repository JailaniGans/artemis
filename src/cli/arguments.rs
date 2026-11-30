//! Command-line surface for ARTEMIS.
//!
//! The command tree is intentionally small: `scan`, `history` and `config`.
//! Every scan option is grouped under a help heading so `--help` stays readable
//! even on narrow terminals.

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

use crate::cli::validators;
use crate::core::config::{DiscoverySources, Settings, parse_header};
use crate::storage::models::ScopeMode;
use crate::transport::bytes::ByteOp;
use crate::transport::payload::{EncoderSpec, NormalizerSpec};
use crate::transport::proxy::RotationStrategy;

/// ASCII wordmark shown above help and at the start of an interactive scan.
pub const BANNER: &str = r#"
    _    ____  _____ _____ __  __ ___ ____
   / \  |  _ \|_   _| ____|  \/  |_ _/ ___|
  / _ \ | |_) | | | |  _| | |\/| || |\___ \
 / ___ \|  _ <  | | | |___| |  | || | ___) |
/_/   \_\_| \_\ |_| |_____|_|  |_|___|____/

       by JailaniGans  |  github.com/JailaniGans/artemis
"#;

const HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
{usage-heading} {usage}

{all-args}{after-help}
";

#[derive(Debug, Parser)]
#[command(
    name = "artemis",
    bin_name = "artemis",
    version,
    about = "Active web reconnaissance with hidden path and parameter discovery",
    long_about = "ARTEMIS crawls a target, parses HTML, JavaScript, sitemaps and OpenAPI \
documents, probes a bounded path wordlist, and confirms hidden query parameters with \
differential requests. All requests stay inside scope and respect the configured rate \
limit and robots policy.",
    before_help = BANNER,
    help_template = HELP_TEMPLATE,
    arg_required_else_help = true,
    subcommand_required = true,
    propagate_version = true,
    after_help = "Run 'artemis <COMMAND> --help' for command-specific options.\n\
Examples:\n  artemis scan https://example.com\n  artemis scan example.com --discover links,forms\n  artemis history list --limit 10\n  artemis config --format json"
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Commands,
}

/// Options accepted by every command.
#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    /// Load settings from a TOML configuration file.
    #[arg(long, global = true, value_name = "FILE", help_heading = "General")]
    pub config: Option<PathBuf>,

    /// Override the SQLite database location.
    #[arg(long, global = true, value_name = "PATH", help_heading = "General")]
    pub database: Option<PathBuf>,

    /// Do not read or write scan history.
    #[arg(
        long,
        global = true,
        action = ArgAction::SetTrue,
        help_heading = "General"
    )]
    pub no_database: bool,

    /// Increase log verbosity (-v, -vv, -vvv).
    #[arg(
        short = 'v',
        long,
        global = true,
        action = ArgAction::Count,
        help_heading = "General"
    )]
    pub verbose: u8,

    /// Suppress banners, progress and non-error logs.
    #[arg(
        short = 'q',
        long,
        global = true,
        action = ArgAction::SetTrue,
        help_heading = "General"
    )]
    pub quiet: bool,

    /// Disable ANSI colors in terminal output and logs.
    #[arg(
        long,
        global = true,
        action = ArgAction::SetTrue,
        help_heading = "General"
    )]
    pub no_color: bool,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan targets for endpoints, hidden paths and parameters.
    #[command(before_help = BANNER, help_template = HELP_TEMPLATE)]
    Scan(ScanArgs),

    /// Inspect previous scans stored in the local database.
    #[command(before_help = BANNER, help_template = HELP_TEMPLATE)]
    History(HistoryArgs),

    /// Print or export the effective configuration.
    #[command(before_help = BANNER, help_template = HELP_TEMPLATE)]
    Config(ConfigArgs),
}

/// Run a passive + active reconnaissance scan.
#[derive(Debug, Clone, Args)]
pub struct ScanArgs {
    /// Target URL or hostname. Repeat for a multi-target scan.
    #[arg(
        value_name = "TARGET",
        required = true,
        num_args = 1..,
        help_heading = "Target"
    )]
    pub targets: Vec<String>,

    // ------------------------------------------------------------------
    // Discovery
    // ------------------------------------------------------------------
    /// Discovery sources: html, links, forms, javascript, robots, sitemap,
    /// openapi, metadata, all or none.
    #[arg(
        long,
        value_name = "SOURCES",
        value_parser = validators::discovery,
        help_heading = "Discovery"
    )]
    pub discover: Option<DiscoverySources>,

    /// Custom path wordlist (one path per line; '#' starts a comment).
    #[arg(long, value_name = "FILE", help_heading = "Discovery")]
    pub wordlist: Option<PathBuf>,

    /// Maximum number of wordlist entries loaded.
    #[arg(long, value_name = "N", help_heading = "Discovery")]
    pub wordlist_limit: Option<usize>,

    /// Disable active path wordlist probing.
    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Discovery"
    )]
    pub no_active_paths: bool,

    /// Disable differential hidden-parameter probing.
    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Discovery"
    )]
    pub no_active_parameters: bool,

    /// Ignore robots.txt rules.
    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Discovery"
    )]
    pub no_robots: bool,

    /// Maximum active path requests across all targets.
    #[arg(long, value_name = "N", help_heading = "Active discovery")]
    pub max_path_probes: Option<usize>,

    /// Maximum active parameter requests across all targets.
    #[arg(long, value_name = "N", help_heading = "Active discovery")]
    pub max_parameter_probes: Option<usize>,

    /// Maximum number of endpoints considered for parameter probing.
    #[arg(long, value_name = "N", help_heading = "Active discovery")]
    pub parameter_endpoints: Option<usize>,

    /// Maximum parameter names tried per endpoint.
    #[arg(long, value_name = "N", help_heading = "Active discovery")]
    pub parameter_names: Option<usize>,

    // ------------------------------------------------------------------
    // Scope and safety
    // ------------------------------------------------------------------
    /// Scope mode: origin, host or domain.
    #[arg(
        long,
        value_name = "MODE",
        value_parser = validators::scope,
        help_heading = "Scope and safety"
    )]
    pub scope: Option<ScopeMode>,

    /// Only crawl paths under this prefix. Repeatable.
    #[arg(
        long = "include-path",
        value_name = "PATH",
        action = ArgAction::Append,
        help_heading = "Scope and safety"
    )]
    pub include_paths: Vec<String>,

    /// Skip paths under this prefix. Repeatable.
    #[arg(
        long = "exclude-path",
        value_name = "PATH",
        action = ArgAction::Append,
        help_heading = "Scope and safety"
    )]
    pub exclude_paths: Vec<String>,

    /// Permit localhost, private and special-use addresses (testing only).
    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Scope and safety"
    )]
    pub allow_private_network: bool,

    // ------------------------------------------------------------------
    // Network
    // ------------------------------------------------------------------
    /// Concurrent requests.
    #[arg(short = 'c', long, value_name = "N", help_heading = "Network")]
    pub concurrency: Option<usize>,

    /// Per-request timeout in seconds.
    #[arg(long = "timeout", value_name = "SECS", help_heading = "Network")]
    pub timeout_secs: Option<u64>,

    /// Connection timeout in seconds.
    #[arg(
        long = "connect-timeout",
        value_name = "SECS",
        help_heading = "Network"
    )]
    pub connect_timeout_secs: Option<u64>,

    /// Requests per second per host.
    #[arg(long = "rate", value_name = "RPS", help_heading = "Network")]
    pub requests_per_second: Option<f64>,

    /// Retries for transient failures.
    #[arg(long = "retries", value_name = "N", help_heading = "Network")]
    pub max_retries: Option<u32>,

    /// Maximum redirect hops per request.
    #[arg(long = "max-redirects", value_name = "N", help_heading = "Network")]
    pub max_redirects: Option<usize>,

    /// Maximum response body size in bytes.
    #[arg(
        long = "max-body-bytes",
        value_name = "BYTES",
        help_heading = "Network"
    )]
    pub max_body_bytes: Option<usize>,

    /// User-Agent sent with every request.
    #[arg(long = "user-agent", value_name = "UA", help_heading = "Network")]
    pub user_agent: Option<String>,

    /// Extra request header, for example "Accept-Language: en". Repeatable.
    #[arg(
        short = 'H',
        long = "header",
        value_name = "NAME: VALUE",
        action = ArgAction::Append,
        value_parser = validators::header,
        help_heading = "Network"
    )]
    pub headers: Vec<String>,

    // ------------------------------------------------------------------
    // Request transforms (lab)
    // ------------------------------------------------------------------
    /// Enable the configured transport layer (auto-enabled by any flag below).
    #[arg(long, action = ArgAction::SetTrue, help_heading = "Request transforms (lab)")]
    pub enable_transport: bool,

    /// Route requests through an explicit proxy. Repeatable.
    #[arg(
        long = "proxy",
        value_name = "URL",
        action = ArgAction::Append,
        value_parser = validators::proxy,
        help_heading = "Request transforms (lab)"
    )]
    pub proxies: Vec<String>,

    /// Proxy selection: sticky, round-robin or random.
    #[arg(
        long = "proxy-rotation",
        value_name = "MODE",
        value_parser = validators::proxy_rotation,
        help_heading = "Request transforms (lab)"
    )]
    pub proxy_rotation: Option<RotationStrategy>,

    /// User-Agent value used by header mutation. Repeatable for rotation.
    #[arg(
        long = "mutate-user-agent",
        value_name = "UA",
        action = ArgAction::Append,
        help_heading = "Request transforms (lab)"
    )]
    pub mutate_user_agents: Vec<String>,

    /// Header set by the mutator, for example "X-Lab: 1". Repeatable.
    #[arg(
        long = "mutate-header",
        value_name = "NAME: VALUE",
        action = ArgAction::Append,
        value_parser = validators::header,
        help_heading = "Request transforms (lab)"
    )]
    pub mutate_headers: Vec<String>,

    /// Header removed by the mutator. Repeatable.
    #[arg(
        long = "remove-header",
        value_name = "NAME",
        action = ArgAction::Append,
        help_heading = "Request transforms (lab)"
    )]
    pub remove_headers: Vec<String>,

    /// Header the mutator must never change. Repeatable.
    #[arg(
        long = "preserve-header",
        value_name = "NAME",
        action = ArgAction::Append,
        help_heading = "Request transforms (lab)"
    )]
    pub preserve_headers: Vec<String>,

    /// TLS profile: default, tls12, tls13 or http1.
    #[arg(
        long = "tls-profile",
        value_name = "PROFILE",
        value_parser = validators::tls_profile,
        help_heading = "Request transforms (lab)"
    )]
    pub tls_profile: Option<String>,

    /// Payload encoder stage. Repeatable.
    #[arg(
        long = "payload-encoder",
        value_name = "ENCODER",
        action = ArgAction::Append,
        value_parser = validators::payload_encoder,
        help_heading = "Request transforms (lab)"
    )]
    pub payload_encoders: Vec<EncoderSpec>,

    /// Payload normalizer stage. Repeatable.
    #[arg(
        long = "payload-normalizer",
        value_name = "NORMALIZER",
        action = ArgAction::Append,
        value_parser = validators::payload_normalizer,
        help_heading = "Request transforms (lab)"
    )]
    pub payload_normalizers: Vec<NormalizerSpec>,

    /// Base value transformed by the payload pipeline (default: 1).
    #[arg(
        long = "payload-value",
        value_name = "VALUE",
        help_heading = "Request transforms (lab)"
    )]
    pub payload_value: Option<String>,

    /// Raw byte operation applied to the serialized request preview. Repeatable.
    #[arg(
        long = "byte-op",
        value_name = "OP",
        action = ArgAction::Append,
        value_parser = validators::byte_op,
        help_heading = "Request transforms (lab)"
    )]
    pub byte_ops: Vec<ByteOp>,

    /// Omit transport before/after previews from the report.
    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Request transforms (lab)"
    )]
    pub no_transport_preview: bool,

    // ------------------------------------------------------------------
    // Crawl limits
    // ------------------------------------------------------------------
    /// Maximum crawl depth.
    #[arg(long = "max-depth", value_name = "N", help_heading = "Crawl limits")]
    pub max_depth: Option<u16>,

    /// Maximum HTML pages fetched.
    #[arg(long = "max-pages", value_name = "N", help_heading = "Crawl limits")]
    pub max_pages: Option<usize>,

    /// Maximum unique URLs tracked.
    #[arg(long = "max-urls", value_name = "N", help_heading = "Crawl limits")]
    pub max_urls: Option<usize>,

    // ------------------------------------------------------------------
    // Runtime
    // ------------------------------------------------------------------
    /// Disable the banner and progress messages on stderr.
    #[arg(long, action = ArgAction::SetTrue, help_heading = "Runtime")]
    pub no_progress: bool,

    /// Do not read or write the response cache.
    #[arg(long, action = ArgAction::SetTrue, help_heading = "Runtime")]
    pub no_cache: bool,
}

impl ScanArgs {
    /// Merge command-line values over a base configuration.
    pub fn apply(&self, settings: &mut Settings) -> std::result::Result<(), String> {
        if let Some(discover) = &self.discover {
            settings.discovery = discover.clone();
        }
        if let Some(wordlist) = &self.wordlist {
            settings.wordlist_path = Some(wordlist.clone());
        }
        if let Some(limit) = self.wordlist_limit {
            settings.path_wordlist_limit = limit;
        }
        if self.no_active_paths {
            settings.active_paths = false;
        }
        if self.no_active_parameters {
            settings.active_parameters = false;
        }
        if self.no_robots {
            settings.respect_robots = false;
        }
        if let Some(value) = self.max_path_probes {
            settings.max_path_probes = value;
        }
        if let Some(value) = self.max_parameter_probes {
            settings.max_parameter_probes = value;
        }
        if let Some(value) = self.parameter_endpoints {
            settings.parameter_probe_endpoints = value;
        }
        if let Some(value) = self.parameter_names {
            settings.parameter_probe_names = value;
        }

        if let Some(scope) = self.scope {
            settings.scope = scope;
        }
        for path in &self.include_paths {
            if !settings.include_paths.contains(path) {
                settings.include_paths.push(path.clone());
            }
        }
        for path in &self.exclude_paths {
            if !settings.exclude_paths.contains(path) {
                settings.exclude_paths.push(path.clone());
            }
        }
        if self.allow_private_network {
            settings.allow_private_network = true;
        }

        if let Some(value) = self.concurrency {
            settings.concurrency = value;
        }
        if let Some(value) = self.timeout_secs {
            settings.timeout_secs = value;
        }
        if let Some(value) = self.connect_timeout_secs {
            settings.connect_timeout_secs = value;
        }
        if let Some(value) = self.requests_per_second {
            settings.requests_per_second = value;
        }
        if let Some(value) = self.max_retries {
            settings.max_retries = value;
        }
        if let Some(value) = self.max_redirects {
            settings.max_redirects = value;
        }
        if let Some(value) = self.max_body_bytes {
            settings.max_body_bytes = value;
        }
        if let Some(value) = &self.user_agent {
            settings.user_agent = value.clone();
        }
        for raw in &self.headers {
            let (name, value) = parse_header(raw).map_err(|error| error.to_string())?;
            settings.headers.insert(name, value);
        }

        let mut touch_transport = self.enable_transport;
        if !self.proxies.is_empty() {
            settings
                .transport
                .proxies
                .extend(self.proxies.iter().cloned());
            touch_transport = true;
        }
        if let Some(rotation) = self.proxy_rotation {
            settings.transport.proxy_rotation = rotation;
            touch_transport = true;
        }
        if !self.mutate_user_agents.is_empty() {
            settings
                .transport
                .headers
                .user_agents
                .extend(self.mutate_user_agents.iter().cloned());
            touch_transport = true;
        }
        for raw in &self.mutate_headers {
            let (name, value) = parse_header(raw).map_err(|error| error.to_string())?;
            settings.transport.headers.set.insert(name, value);
            touch_transport = true;
        }
        if !self.remove_headers.is_empty() {
            settings
                .transport
                .headers
                .remove
                .extend(self.remove_headers.iter().cloned());
            touch_transport = true;
        }
        if !self.preserve_headers.is_empty() {
            settings
                .transport
                .headers
                .preserve
                .extend(self.preserve_headers.iter().cloned());
            touch_transport = true;
        }
        if let Some(profile) = &self.tls_profile {
            settings.transport.tls_profile = profile.clone();
            touch_transport = true;
        }
        if !self.payload_encoders.is_empty() {
            settings
                .transport
                .payload
                .encoders
                .extend(self.payload_encoders.iter().cloned());
            touch_transport = true;
        }
        if !self.payload_normalizers.is_empty() {
            settings
                .transport
                .payload
                .normalizers
                .extend(self.payload_normalizers.iter().cloned());
            touch_transport = true;
        }
        if let Some(value) = &self.payload_value {
            settings.transport.payload.value = value.clone();
            touch_transport = true;
        }
        if !self.byte_ops.is_empty() {
            settings
                .transport
                .raw
                .ops
                .extend(self.byte_ops.iter().cloned());
            touch_transport = true;
        }
        if self.no_transport_preview {
            settings.transport.show_preview = false;
        }
        if touch_transport {
            settings.transport.enabled = true;
        }

        if let Some(value) = self.max_depth {
            settings.max_depth = value;
        }
        if let Some(value) = self.max_pages {
            settings.max_pages = value;
        }
        if let Some(value) = self.max_urls {
            settings.max_urls = value;
        }

        if self.no_progress {
            settings.show_progress = false;
        }
        if self.no_cache {
            settings.cache_enabled = false;
        }

        settings.validate().map_err(|error| error.to_string())
    }
}

/// Browse the local scan history.
#[derive(Debug, Clone, Args)]
pub struct HistoryArgs {
    #[command(subcommand)]
    pub command: Option<HistoryCommand>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum HistoryCommand {
    /// List recent scans (the default when no subcommand is given).
    List(HistoryListArgs),

    /// Print or export a stored scan report.
    Show(HistoryShowArgs),
}

#[derive(Debug, Clone, Args)]
pub struct HistoryListArgs {
    /// Maximum number of rows to display.
    #[arg(short, long, value_name = "N", default_value_t = 20)]
    pub limit: usize,

    /// Emit the listing as a JSON array.
    #[arg(long, action = ArgAction::SetTrue)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct HistoryShowArgs {
    /// Scan identifier from the history listing.
    #[arg(value_name = "SCAN_ID")]
    pub id: String,
}

/// Print or persist the effective configuration.
#[derive(Debug, Clone, Args)]
pub struct ConfigArgs {
    /// Serialization format.
    #[arg(long, value_enum, default_value_t = ConfigFormat::Toml)]
    pub format: ConfigFormat,

    /// Show built-in defaults instead of a loaded configuration file.
    #[arg(long, action = ArgAction::SetTrue)]
    pub defaults: bool,

    /// Write the effective configuration to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    pub write: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfigFormat {
    Toml,
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_defaults_are_parsed() {
        let cli = Cli::try_parse_from(["artemis", "scan", "example.com"]).unwrap();
        match cli.command {
            Commands::Scan(scan) => {
                assert_eq!(scan.targets, vec!["example.com".to_string()]);
                assert!(!scan.no_active_paths);
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn headers_and_discovery_lists_are_accepted() {
        let cli = Cli::try_parse_from([
            "artemis",
            "scan",
            "example.com",
            "--header",
            "Accept-Language: en",
            "--discover",
            "links,forms",
        ])
        .unwrap();
        match cli.command {
            Commands::Scan(scan) => {
                assert_eq!(scan.headers.len(), 1);
                assert!(scan.discover.is_some());
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn history_without_subcommand_is_allowed() {
        let cli = Cli::try_parse_from(["artemis", "history"]).unwrap();
        match cli.command {
            Commands::History(history) => assert!(history.command.is_none()),
            _ => panic!("expected history command"),
        }
    }
}
