//! Burrow server: an mTLS-only photo sync target.

pub mod app;
pub mod cli;
pub mod config;
mod device_slots;
mod idle;
pub mod logging;
pub mod registry;
pub mod server;
pub mod tls;

/// Error type for start-up and command paths, where the message is all that matters.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
