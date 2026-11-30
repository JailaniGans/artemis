//! ARTEMIS: active web reconnaissance with hidden path and parameter discovery.
//!
//! Created and maintained by Jailani (https://github.com/JailaniGans).
//! New contributors should start with CONTRIBUTING.md and the module docs in
//! [`transport`] and [`core::engine`].
//!
//! ARTEMIS combines passive crawling with bounded active discovery. It follows
//! links, parses HTML, JavaScript, sitemaps and OpenAPI documents, probes a
//! configurable path wordlist, and confirms hidden query parameters with
//! differential requests. It never injects exploit payloads, submits forms or
//! executes JavaScript. All active traffic stays inside the configured scope,
//! respects rate limits, and can be bounded by the caller.

pub mod analysis;
pub mod cli;
pub mod core;
pub mod crawler;
pub mod discovery;
pub mod fetcher;
pub mod output;
pub mod storage;
pub mod transport;
pub mod utils;

pub use crate::core::config::Settings;
pub use crate::storage::models::ScanReport;
