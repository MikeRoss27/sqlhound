//! sqlhound — differential SQLi detection, not data extraction.
//!
//! Design goal vs classic blind scanners: fewer false positives on modern
//! surfaces (dynamic identifiers, boolean oracles, type confusion) by
//! requiring a reproducible A/B/A/B differential before calling a finding.
//!
//! Module map:
//! - [`cli`]: subcommands, help, completions, argument parsing
//! - [`config`]: runtime configuration shared by every command
//! - [`target`]: URLs, parameters, bodies, GraphQL documents
//! - [`http`]: HTTP primitives and raw request import
//! - [`oracle`]: fingerprinting, clustering, adaptive context, timing
//! - [`scanner`]: transport plus probe families (classic, ORM,
//!   second-order, canary graph)
//! - [`discovery`]: crawler and API surface discovery
//! - [`report`]: findings, terminal UI, JSON/Markdown reports
//! - [`app`]: end-to-end orchestration

pub(crate) mod app;
pub(crate) mod cli;
pub(crate) mod config;
pub(crate) mod discovery;
pub(crate) mod http;
pub(crate) mod oracle;
pub(crate) mod report;
pub(crate) mod scanner;
pub(crate) mod target;

/// Crate-internal prelude: the shared vocabulary every module uses.
pub(crate) mod prelude {
    pub(crate) use crate::cli::*;
    pub(crate) use crate::config::*;
    pub(crate) use crate::discovery::*;
    pub(crate) use crate::http::*;
    pub(crate) use crate::oracle::*;
    pub(crate) use crate::report::*;
    pub(crate) use crate::scanner::*;
    pub(crate) use crate::target::*;
    pub(crate) use serde_json::Value;
    pub(crate) use std::collections::HashSet;
    pub(crate) use std::time::{Duration, Instant};
}

/// Run the CLI. Exit codes: 0 clean, 3 likely injectable,
/// 2 usage error, 1 runtime error.
pub fn run() {
    // Broken pipe (e.g. `sqlhound --help | head`) is not an error:
    // exit quietly instead of panicking on println!.
    let result = std::panic::catch_unwind(app::run);
    if let Err(payload) = result {
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        if msg.contains("Broken pipe") {
            std::process::exit(0);
        }
        std::panic::resume_unwind(payload);
    }
}
