//! Strict TOML configuration. Unknown keys are errors and no secret is ever read
//! from the environment: the only secrets are key files referenced by path.

use std::{
    fmt, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

/// The whole server configuration, as read from the file given to `--config`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on. Default `127.0.0.1:8443` (loopback until the admin opts in).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// PEM file with the server certificate chain (EKU `serverAuth`).
    pub server_cert: PathBuf,
    /// PEM file with the server private key.
    pub server_key: PathBuf,
    /// PEM file with the CA certificate that signs device certificates. The only trust root.
    pub ca_cert: PathBuf,
    /// SQLite registry of users and devices.
    pub database: PathBuf,
    /// Default parent folder of per-user storage shares (used by the user commands).
    pub storage_root: PathBuf,
    /// Log verbosity. Default `info`; user names, fingerprints and file names are never logged.
    #[serde(default)]
    pub log_level: LogLevel,
    /// Resource limits; every key has a default.
    #[serde(default)]
    pub limits: Limits,
}

/// Resource limits, mostly protection against abuse before and after authentication.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest accepted photo, counted on streamed bytes. Default 512 MiB.
    pub max_photo_bytes: u64,
    /// Connections served at once, handshakes included; extra clients wait. Default 256.
    pub max_connections: usize,
    /// Seconds a TLS handshake may take before the connection is dropped. Default 10.
    pub handshake_timeout_secs: u64,
    /// Seconds a client may take to send the headers of a request. Default 10.
    pub header_read_timeout_secs: u64,
    /// Seconds a connection may go without any traffic (in either direction) before it is
    /// closed. Any bytes moved reset it, so long transfers are never cut. Default 60.
    pub idle_timeout_secs: u64,
    /// Most connections one device (certificate) may hold at once; extra ones are closed
    /// right after the handshake. Keep it well below `max_connections`. Default 8.
    pub max_connections_per_device: usize,
    /// Most hashes accepted in one `have` request. Default 1000.
    pub max_hashes_per_have: usize,
    /// Photo uploads one user may write at once; further uploads wait for a slot, then
    /// get a 503. Default 4.
    pub max_writes_per_user: usize,
    /// Seconds one blocking storage step (a write, an fsync, a folder listing) may take
    /// before the request is answered with 503. Must be below `idle_timeout_secs`,
    /// because a handler that stays silent for longer is cut. Default 30.
    pub io_timeout_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_photo_bytes: 512 * 1024 * 1024,
            max_connections: 256,
            handshake_timeout_secs: 10,
            header_read_timeout_secs: 10,
            idle_timeout_secs: 60,
            max_connections_per_device: 8,
            max_hashes_per_have: 1000,
            max_writes_per_user: 4,
            io_timeout_secs: 30,
        }
    }
}

impl Limits {
    #[must_use]
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }

    #[must_use]
    pub fn header_read_timeout(&self) -> Duration {
        Duration::from_secs(self.header_read_timeout_secs)
    }

    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    #[must_use]
    pub fn io_timeout(&self) -> Duration {
        Duration::from_secs(self.io_timeout_secs)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let checks = [
            ("max_photo_bytes", self.max_photo_bytes == 0),
            ("max_connections", self.max_connections == 0),
            ("handshake_timeout_secs", self.handshake_timeout_secs == 0),
            (
                "header_read_timeout_secs",
                self.header_read_timeout_secs == 0,
            ),
            ("idle_timeout_secs", self.idle_timeout_secs == 0),
            (
                "max_connections_per_device",
                self.max_connections_per_device == 0,
            ),
            ("max_hashes_per_have", self.max_hashes_per_have == 0),
            ("max_writes_per_user", self.max_writes_per_user == 0),
            ("io_timeout_secs", self.io_timeout_secs == 0),
        ];
        if let Some((key, _)) = checks.iter().find(|(_, zero)| *zero) {
            return Err(ConfigError::Invalid(format!(
                "limits.{key} must be greater than 0"
            )));
        }
        if self.io_timeout_secs >= self.idle_timeout_secs {
            return Err(ConfigError::Invalid(
                "limits.io_timeout_secs must be less than limits.idle_timeout_secs".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    #[must_use]
    pub fn as_tracing(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}

#[derive(Debug)]
pub enum ConfigError {
    Read(PathBuf, io::Error),
    Parse(toml::de::Error),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(path, err) => write!(f, "cannot read config {}: {err}", path.display()),
            Self::Parse(err) => write!(f, "invalid config: {err}"),
            Self::Invalid(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parse and validate configuration text.
    ///
    /// # Errors
    ///
    /// Fails on unknown keys, missing required keys, wrong types and zero limits.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text).map_err(ConfigError::Parse)?;
        config.limits.validate()?;
        Ok(config)
    }

    /// Read, parse and validate a configuration file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or its content is invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text =
            fs::read_to_string(path).map_err(|err| ConfigError::Read(path.to_path_buf(), err))?;
        Self::parse(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        server_cert = "/etc/burrow/server.pem"
        server_key = "/etc/burrow/server.key"
        ca_cert = "/etc/burrow/ca.pem"
        database = "/var/lib/burrow/registry.sqlite"
        storage_root = "/srv/burrow"
    "#;

    #[test]
    fn minimal_config_gets_documented_defaults() {
        let cfg = Config::parse(MINIMAL).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(cfg.log_level, LogLevel::Info);
        assert_eq!(cfg.limits.max_photo_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.limits.max_connections, 256);
        assert_eq!(cfg.limits.handshake_timeout_secs, 10);
        assert_eq!(cfg.limits.header_read_timeout_secs, 10);
        assert_eq!(cfg.limits.idle_timeout_secs, 60);
        assert_eq!(cfg.limits.max_connections_per_device, 8);
        assert_eq!(cfg.limits.max_hashes_per_have, 1000);
        assert_eq!(cfg.limits.max_writes_per_user, 4);
        assert_eq!(cfg.limits.io_timeout_secs, 30);
        assert_eq!(cfg.storage_root, std::path::PathBuf::from("/srv/burrow"));
    }

    #[test]
    fn every_key_can_be_set() {
        let text = format!(
            r#"{MINIMAL}
            listen = "0.0.0.0:9443"
            log_level = "debug"
            [limits]
            max_photo_bytes = 10
            max_connections = 2
            handshake_timeout_secs = 3
            header_read_timeout_secs = 4
            idle_timeout_secs = 6
            max_connections_per_device = 7
            max_hashes_per_have = 5
            max_writes_per_user = 3
            io_timeout_secs = 2
            "#
        );
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.listen.port(), 9443);
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.limits.max_photo_bytes, 10);
        assert_eq!(cfg.limits.max_connections, 2);
        assert_eq!(cfg.limits.handshake_timeout_secs, 3);
        assert_eq!(cfg.limits.header_read_timeout_secs, 4);
        assert_eq!(cfg.limits.idle_timeout_secs, 6);
        assert_eq!(cfg.limits.max_connections_per_device, 7);
        assert_eq!(cfg.limits.max_hashes_per_have, 5);
        assert_eq!(cfg.limits.max_writes_per_user, 3);
        assert_eq!(cfg.limits.io_timeout(), Duration::from_secs(2));
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let err = Config::parse(&format!("{MINIMAL}\nlisten_port = 1\n")).unwrap_err();
        assert!(err.to_string().contains("listen_port"), "{err}");
    }

    #[test]
    fn unknown_limits_key_is_rejected() {
        let err = Config::parse(&format!("{MINIMAL}\n[limits]\nmax_cats = 1\n")).unwrap_err();
        assert!(err.to_string().contains("max_cats"), "{err}");
    }

    #[test]
    fn missing_required_key_is_rejected() {
        let err = Config::parse("listen = \"127.0.0.1:1\"").unwrap_err();
        assert!(err.to_string().contains("server_cert"), "{err}");
    }

    #[test]
    fn unknown_log_level_is_rejected() {
        assert!(Config::parse(&format!("{MINIMAL}\nlog_level = \"loud\"\n")).is_err());
    }

    #[test]
    fn zero_limits_are_rejected() {
        for key in [
            "max_photo_bytes",
            "max_connections",
            "handshake_timeout_secs",
            "header_read_timeout_secs",
            "idle_timeout_secs",
            "max_connections_per_device",
            "max_hashes_per_have",
            "max_writes_per_user",
            "io_timeout_secs",
        ] {
            let err = Config::parse(&format!("{MINIMAL}\n[limits]\n{key} = 0\n")).unwrap_err();
            assert!(err.to_string().contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn the_io_timeout_must_stay_below_the_idle_timeout() {
        for (io, idle) in [(60, 60), (61, 60)] {
            let text = format!(
                "{MINIMAL}\n[limits]\nio_timeout_secs = {io}\nidle_timeout_secs = {idle}\n"
            );
            let err = Config::parse(&text).unwrap_err();
            assert!(err.to_string().contains("io_timeout_secs"), "{err}");
        }
        let ok = format!("{MINIMAL}\n[limits]\nio_timeout_secs = 59\nidle_timeout_secs = 60\n");
        assert!(Config::parse(&ok).is_ok());
    }

    #[test]
    fn load_reads_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("burrow.toml");
        std::fs::write(&path, MINIMAL).unwrap();
        assert_eq!(Config::load(&path).unwrap().limits.max_connections, 256);
    }

    #[test]
    fn load_reports_a_missing_file() {
        let err = Config::load(std::path::Path::new("/nonexistent/burrow.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read(..)), "{err}");
    }

    #[test]
    fn log_level_maps_to_tracing_levels() {
        assert_eq!(LogLevel::Error.as_tracing(), tracing::Level::ERROR);
        assert_eq!(LogLevel::Warn.as_tracing(), tracing::Level::WARN);
        assert_eq!(LogLevel::Info.as_tracing(), tracing::Level::INFO);
        assert_eq!(LogLevel::Debug.as_tracing(), tracing::Level::DEBUG);
        assert_eq!(LogLevel::Trace.as_tracing(), tracing::Level::TRACE);
    }
}
