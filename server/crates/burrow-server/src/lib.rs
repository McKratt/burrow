//! Burrow server: an mTLS-only photo sync target.

pub mod admin;
pub mod app;
pub mod cli;
pub mod config;
mod device_slots;
pub mod idle;
pub mod logging;
pub mod names;
mod photo_api;
pub mod photos;
pub mod registry;
pub mod server;
mod share_fs;
pub mod share_marker;
pub mod tls;

/// Error type for start-up and command paths, where the message is all that matters.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
