//! Logging setup. Levels come from the configuration file only (no environment
//! lookups), output goes to stderr, and nothing here records personal data.

use crate::config::LogLevel;

/// Install the global subscriber. Safe to call once per process; later calls are ignored.
pub fn init(level: LogLevel) {
    let _ = tracing_subscriber::fmt()
        .with_max_level(level.as_tracing())
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}
