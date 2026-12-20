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
    /// Seconds a client may take to send the headers of a request. Applies to HTTP/1
    /// connections only: HTTP/2 has no such timer here, and its idle connections are
    /// bounded by `idle_timeout_secs`. Default 10.
    pub header_read_timeout_secs: u64,
    /// Seconds a connection may go without any traffic (in either direction) before it is
    /// closed. Any bytes moved reset it, so long transfers are never cut. Default 60.
    pub idle_timeout_secs: u64,
    /// Most connections one device (certificate) may hold at once; extra ones are closed
    /// right after the handshake. Keep it well below `max_connections`. Default 8.
    pub max_connections_per_device: usize,
    /// Most hashes accepted in one `have` request. Default 1000.
    pub max_hashes_per_have: usize,
    /// Photo uploads one user may write at once. A further upload is refused at once with a
    /// 503, before its body is read, and the client must retry with backoff (an upload that
    /// waited would stall the other uploads of its HTTP/2 connection). Must be below
    /// `max_share_ops_per_user`. Default 4.
    pub max_writes_per_user: usize,
    /// Photo uploads written at once across all users. A writer holds a share slot for as
    /// long as its client keeps sending, so this keeps slow uploaders from taking every
    /// slot. Like the per-user cap, it refuses an extra upload at once with a 503 instead of
    /// making it wait. Must be below `max_share_ops`. Default 16.
    pub max_writes: usize,
    /// Seconds one phase of a storage request (waiting for a share slot, a read, a write, an
    /// fsync) may take before the request is answered with 503. An upload never waits for a
    /// slot, so for it only the I/O phases count. A client that stays silent
    /// this long while it sends the body is answered with 408 instead. A stalled share can
    /// hold an upload for three such phases in a row, so `3 * io_timeout_secs + 5` must be
    /// below `idle_timeout_secs`, or the client would see a reset instead of the 503. The
    /// blocking write itself is not cancelled by the 503 (see `Photos::put`). Default 10.
    pub io_timeout_secs: u64,
    /// Seconds an upload may take in total, from the moment it is admitted to the last byte
    /// received. `io_timeout_secs` only bounds the silence between two chunks, so without this
    /// a client sending one byte just before each timeout would keep its writer and share
    /// slots for ever. Past the deadline the upload is answered with a 408 and its temporary
    /// file is deleted. The default is long on purpose: a large photo on a slow link is a
    /// legitimate upload, and a short deadline would make it impossible to ever finish. Must
    /// be greater than `io_timeout_secs`. Default 3600.
    pub max_upload_secs: u64,
    /// Blocking operations on one user's share at once (reads and writes, hung ones included);
    /// extra reads wait up to `io_timeout_secs`, then get a 503, and extra uploads get a 503
    /// at once. At most `max_share_ops`. Default 8.
    pub max_share_ops_per_user: usize,
    /// Blocking operations on all shares at once, so a hung mount can never exhaust the
    /// thread pool the registry check also uses. At most 256 (half the pool). Default 64.
    pub max_share_ops: usize,
    /// Registry lookups (one SQLite connection, so one file descriptor, each) running at
    /// once, for requests and handshakes together. A request waits up to 250 ms for a free
    /// slot, then gets a 503. A handshake never waits: with no free slot its connection is
    /// refused at once, and the device retries. At most 128. Default 16.
    pub max_registry_lookups: usize,
    /// Registry lookups one device (certificate fingerprint) may have running at once, so a
    /// single device flooding requests or handshakes cannot take every `max_registry_lookups`
    /// slot and starve the others. A request over the cap queues behind its own device's
    /// lookups only, for up to 250 ms, then gets a 503. A handshake over the cap is refused at
    /// once, without waiting. Must be less than `max_registry_lookups`. Default 4.
    pub max_registry_lookups_per_device: usize,
}

/// Silence an upload can add up to, in units of `io_timeout_secs` (see that key).
const SILENT_IO_PHASES: u64 = 3;
/// Seconds of slack on top of the silent phases: scheduling and the registry check.
const IDLE_MARGIN_SECS: u64 = 5;
/// Size of the runtime's blocking thread pool. `main` builds the runtime with exactly this.
pub const MAX_BLOCKING_THREADS: usize = 512;
/// Share I/O may use at most half of the blocking pool.
const MAX_SHARE_OPS_LIMIT: usize = MAX_BLOCKING_THREADS / 2;
/// Registry lookups may use at most a quarter of the pool, so share I/O and lookups never
/// fill it together.
const MAX_REGISTRY_LOOKUPS_LIMIT: usize = MAX_BLOCKING_THREADS / 4;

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
            max_writes: 16,
            io_timeout_secs: 10,
            max_upload_secs: 3600,
            max_share_ops_per_user: 8,
            max_share_ops: 64,
            max_registry_lookups: 16,
            max_registry_lookups_per_device: 4,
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

    #[must_use]
    pub fn max_upload(&self) -> Duration {
        Duration::from_secs(self.max_upload_secs)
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
            ("max_share_ops_per_user", self.max_share_ops_per_user == 0),
            ("max_share_ops", self.max_share_ops == 0),
            ("max_writes", self.max_writes == 0),
            ("max_registry_lookups", self.max_registry_lookups == 0),
            ("max_upload_secs", self.max_upload_secs == 0),
            (
                "max_registry_lookups_per_device",
                self.max_registry_lookups_per_device == 0,
            ),
        ];
        if let Some((key, _)) = checks.iter().find(|(_, zero)| *zero) {
            return Err(ConfigError::Invalid(format!(
                "limits.{key} must be greater than 0"
            )));
        }
        if self
            .io_timeout_secs
            .saturating_mul(SILENT_IO_PHASES)
            .saturating_add(IDLE_MARGIN_SECS)
            >= self.idle_timeout_secs
        {
            return Err(ConfigError::Invalid(format!(
                "limits.io_timeout_secs: {SILENT_IO_PHASES} * io_timeout_secs + {IDLE_MARGIN_SECS} \
                 must be less than limits.idle_timeout_secs"
            )));
        }
        let bounds = [
            (
                "max_share_ops",
                self.max_share_ops > MAX_SHARE_OPS_LIMIT,
                format!("at most {MAX_SHARE_OPS_LIMIT}"),
            ),
            (
                "max_registry_lookups",
                self.max_registry_lookups > MAX_REGISTRY_LOOKUPS_LIMIT,
                format!("at most {MAX_REGISTRY_LOOKUPS_LIMIT}"),
            ),
            (
                "max_upload_secs",
                self.max_upload_secs <= self.io_timeout_secs,
                "greater than limits.io_timeout_secs".to_owned(),
            ),
            (
                "max_registry_lookups_per_device",
                self.max_registry_lookups_per_device >= self.max_registry_lookups,
                "less than limits.max_registry_lookups".to_owned(),
            ),
            (
                "max_share_ops_per_user",
                self.max_share_ops_per_user > self.max_share_ops,
                "at most limits.max_share_ops".to_owned(),
            ),
            (
                "max_writes_per_user",
                self.max_writes_per_user >= self.max_share_ops_per_user,
                "less than limits.max_share_ops_per_user".to_owned(),
            ),
            (
                "max_writes",
                self.max_writes >= self.max_share_ops,
                "less than limits.max_share_ops".to_owned(),
            ),
        ];
        if let Some((key, _, must)) = bounds.iter().find(|(_, broken, _)| *broken) {
            return Err(ConfigError::Invalid(format!("limits.{key} must be {must}")));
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
        assert_eq!(cfg.limits.io_timeout_secs, 10);
        assert_eq!(cfg.limits.max_share_ops_per_user, 8);
        assert_eq!(cfg.limits.max_share_ops, 64);
        assert_eq!(cfg.limits.max_writes, 16);
        assert_eq!(cfg.limits.max_registry_lookups, 16);
        assert_eq!(cfg.limits.max_registry_lookups_per_device, 4);
        assert_eq!(cfg.limits.max_upload_secs, 3600);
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
            idle_timeout_secs = 20
            max_connections_per_device = 7
            max_hashes_per_have = 5
            max_writes_per_user = 3
            io_timeout_secs = 2
            max_share_ops_per_user = 5
            max_share_ops = 9
            max_writes = 4
            max_registry_lookups = 3
            max_registry_lookups_per_device = 2
            max_upload_secs = 30
            "#
        );
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.listen.port(), 9443);
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.limits.max_photo_bytes, 10);
        assert_eq!(cfg.limits.max_connections, 2);
        assert_eq!(cfg.limits.handshake_timeout_secs, 3);
        assert_eq!(cfg.limits.header_read_timeout_secs, 4);
        assert_eq!(cfg.limits.idle_timeout_secs, 20);
        assert_eq!(cfg.limits.max_connections_per_device, 7);
        assert_eq!(cfg.limits.max_hashes_per_have, 5);
        assert_eq!(cfg.limits.max_writes_per_user, 3);
        assert_eq!(cfg.limits.io_timeout(), Duration::from_secs(2));
        assert_eq!(cfg.limits.max_share_ops_per_user, 5);
        assert_eq!(cfg.limits.max_share_ops, 9);
        assert_eq!(cfg.limits.max_writes, 4);
        assert_eq!(cfg.limits.max_registry_lookups, 3);
        assert_eq!(cfg.limits.max_registry_lookups_per_device, 2);
        assert_eq!(cfg.limits.max_upload(), Duration::from_secs(30));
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
            "max_share_ops_per_user",
            "max_share_ops",
            "max_writes",
            "max_registry_lookups",
            "max_registry_lookups_per_device",
            "max_upload_secs",
        ] {
            let err = Config::parse(&format!("{MINIMAL}\n[limits]\n{key} = 0\n")).unwrap_err();
            assert!(err.to_string().contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn the_idle_timeout_must_cover_three_io_timeouts_and_the_margin() {
        // An upload can stay silent for up to three io timeouts in a row (the pre-write
        // phase, the hand-over of the last chunk and the finish), plus scheduling slack.
        let parse = |io: u64, idle: u64| {
            Config::parse(&format!(
                "{MINIMAL}\n[limits]\nio_timeout_secs = {io}\nidle_timeout_secs = {idle}\n"
            ))
        };
        for (io, idle) in [(10, 35), (10, 30), (20, 60), (59, 60), (60, 60), (61, 60)] {
            let err = parse(io, idle).unwrap_err();
            assert!(err.to_string().contains("io_timeout_secs"), "{err}");
        }
        assert!(parse(10, 36).is_ok());
        assert!(parse(1, 9).is_ok());
        assert!(parse(1, 8).is_err());
    }

    #[test]
    fn the_global_share_cap_stays_well_below_the_blocking_pool() {
        let parse =
            |ops: u64| Config::parse(&format!("{MINIMAL}\n[limits]\nmax_share_ops = {ops}\n"));
        assert!(parse(256).is_ok());
        let err = parse(257).unwrap_err();
        assert!(err.to_string().contains("max_share_ops"), "{err}");
    }

    #[test]
    fn the_write_and_operation_caps_must_nest() {
        // max_writes_per_user < max_share_ops_per_user <= max_share_ops, and
        // max_writes < max_share_ops: some slots must stay free for reads whatever the writers do.
        let parse = |writes_user: u64, ops_user: u64, ops: u64, writes: u64| {
            Config::parse(&format!(
                "{MINIMAL}\n[limits]\nmax_writes_per_user = {writes_user}\n\
                 max_share_ops_per_user = {ops_user}\nmax_share_ops = {ops}\nmax_writes = {writes}\n"
            ))
        };
        assert!(parse(2, 3, 10, 9).is_ok());
        assert!(parse(2, 3, 3, 2).is_ok());
        for (case, writes_user, ops_user, ops, writes, key) in [
            (
                "per-user writes reach per-user ops",
                3,
                3,
                10,
                5,
                "max_writes_per_user",
            ),
            (
                "per-user writes above per-user ops",
                4,
                3,
                10,
                5,
                "max_writes_per_user",
            ),
            (
                "per-user ops above the global cap",
                2,
                11,
                10,
                5,
                "max_share_ops_per_user",
            ),
            (
                "global writes reach the global cap",
                2,
                3,
                10,
                10,
                "max_writes",
            ),
            (
                "global writes above the global cap",
                2,
                3,
                10,
                11,
                "max_writes",
            ),
        ] {
            let err = parse(writes_user, ops_user, ops, writes).unwrap_err();
            assert!(err.to_string().contains(key), "{case}: {err}");
        }
    }

    #[test]
    fn the_upload_deadline_must_exceed_the_io_timeout() {
        let parse = |io: u64, upload: u64| {
            Config::parse(&format!(
                "{MINIMAL}\n[limits]\nio_timeout_secs = {io}\nidle_timeout_secs = 600\n\
                 max_upload_secs = {upload}\n"
            ))
        };
        assert!(parse(10, 11).is_ok());
        for (io, upload) in [(10, 10), (10, 9), (10, 1)] {
            let err = parse(io, upload).unwrap_err();
            assert!(err.to_string().contains("max_upload_secs"), "{err}");
        }
    }

    #[test]
    fn the_per_device_lookup_cap_must_be_below_the_global_one() {
        let parse = |global: u64, per_device: u64| {
            Config::parse(&format!(
                "{MINIMAL}\n[limits]\nmax_registry_lookups = {global}\n\
                 max_registry_lookups_per_device = {per_device}\n"
            ))
        };
        assert!(parse(5, 4).is_ok());
        assert!(parse(2, 1).is_ok());
        for (global, per_device) in [(4, 4), (4, 5), (1, 1)] {
            let err = parse(global, per_device).unwrap_err();
            assert!(
                err.to_string().contains("max_registry_lookups_per_device"),
                "{err}"
            );
        }
    }

    #[test]
    fn the_registry_lookup_cap_is_bounded() {
        let parse = |n: u64| {
            Config::parse(&format!(
                "{MINIMAL}\n[limits]\nmax_registry_lookups = {n}\n"
            ))
        };
        assert!(parse(MAX_REGISTRY_LOOKUPS_LIMIT as u64).is_ok());
        let err = parse(MAX_REGISTRY_LOOKUPS_LIMIT as u64 + 1).unwrap_err();
        assert!(err.to_string().contains("max_registry_lookups"), "{err}");
    }

    #[test]
    fn share_operations_and_registry_lookups_always_fit_in_the_blocking_pool() {
        // `main` builds the runtime with MAX_BLOCKING_THREADS threads; the registry check and
        // the share I/O share that pool, so their worst cases together must stay below it.
        const { assert!(MAX_SHARE_OPS_LIMIT + MAX_REGISTRY_LOOKUPS_LIMIT < MAX_BLOCKING_THREADS) };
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
