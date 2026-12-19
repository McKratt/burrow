//! SQLite registry of users and devices: the only source of identity.
//!
//! A caller is identified by the SHA-256 fingerprint of its client certificate;
//! the registry maps that fingerprint to a device and the device to exactly one
//! user. Lookups open a fresh read-only connection, so no lock is shared with
//! the async runtime and every failure is a plain error the caller must treat
//! as a rejection.

use std::{
    fmt, fs, io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rusqlite_migration::{M, Migrations};

/// Longest a handshake-time lookup may wait for a busy database. The lookup
/// blocks a runtime worker, so this stays small; a timeout is a rejection.
const READ_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// Schema history. Timestamps are Unix seconds. Never reorder or edit a
/// released migration.
fn migrations() -> Migrations<'static> {
    Migrations::new(vec![
        M::up(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                share_path TEXT NOT NULL,
                disabled_at INTEGER
            ) STRICT;
            CREATE TABLE devices (
                fingerprint TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                label TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            ) STRICT;
            CREATE INDEX devices_by_user ON devices(user_id);",
        ),
        // Photo metadata. The photos themselves are plain files on the user's share.
        M::up(
            "CREATE TABLE photos (
                user_id INTEGER NOT NULL REFERENCES users(id),
                sha256 TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                size INTEGER NOT NULL,
                taken_at INTEGER,
                created_at INTEGER NOT NULL,
                UNIQUE (user_id, sha256)
            ) STRICT;",
        ),
    ])
}

#[derive(Debug)]
pub enum RegistryError {
    Io(io::Error),
    Sqlite(rusqlite::Error),
    Migration(rusqlite_migration::Error),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "registry file error: {err}"),
            Self::Sqlite(err) => write!(f, "registry database error: {err}"),
            Self::Migration(err) => write!(f, "registry migration error: {err}"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<io::Error> for RegistryError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rusqlite::Error> for RegistryError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

/// The verified caller: user and device, resolved from the registry.
///
/// There is no public constructor and no `Default`/`Deserialize`: the only way
/// to obtain one is [`Registry::lookup_device`], so no header, parameter or
/// handler can forge an identity.
#[derive(Clone)]
pub struct AuthenticatedUser {
    user_id: i64,
    user_name: String,
    device_fingerprint: String,
}

impl AuthenticatedUser {
    #[must_use]
    pub fn user_id(&self) -> i64 {
        self.user_id
    }

    #[must_use]
    pub fn user_name(&self) -> &str {
        &self.user_name
    }

    #[must_use]
    pub fn device_fingerprint(&self) -> &str {
        &self.device_fingerprint
    }
}

impl fmt::Debug for AuthenticatedUser {
    /// Deliberately opaque: user names and fingerprints must not reach logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticatedUser(..)")
    }
}

/// Seconds since the Unix epoch.
///
/// # Panics
///
/// Panics if the system clock is before 1970 (a misconfigured host).
#[must_use]
pub fn unix_now() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs();
    i64::try_from(secs).expect("timestamp fits in i64")
}

/// Handle on the registry file. Cheap to clone: it only holds the path.
#[derive(Debug, Clone)]
pub struct Registry {
    path: PathBuf,
}

impl Registry {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Create the file if needed (mode 0600), switch it to WAL and apply migrations.
    ///
    /// Everything about file permissions is settled before SQLite opens anything:
    /// SQLite gives the `-wal` and `-shm` files the mode of the main file. A registry
    /// directory writable by group or others is refused, since anyone who can write
    /// there can swap the registry (and so the whole trust decision) for their own.
    ///
    /// # Errors
    ///
    /// Fails when the directory is not private enough, or the file cannot be
    /// created, secured or migrated.
    pub fn migrate(&self) -> Result<(), RegistryError> {
        self.require_private_directory()?;
        let main = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        main.set_permissions(fs::Permissions::from_mode(0o600))?;
        for suffix in ["-wal", "-shm"] {
            let mut side = self.path.clone().into_os_string();
            side.push(suffix);
            match fs::set_permissions(&side, fs::Permissions::from_mode(0o600)) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
        let mut conn = self.writer()?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))?;
        migrations()
            .to_latest(&mut conn)
            .map_err(RegistryError::Migration)?;
        Ok(())
    }

    fn require_private_directory(&self) -> Result<(), RegistryError> {
        let directory = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if fs::metadata(directory)?.permissions().mode() & 0o022 != 0 {
            return Err(RegistryError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "directory {} is writable by group or others; refusing to keep the registry there",
                    directory.display()
                ),
            )));
        }
        Ok(())
    }

    fn writer(&self) -> Result<Connection, RegistryError> {
        let conn = Connection::open(&self.path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        Ok(conn)
    }

    /// Resolve a certificate fingerprint to its user, if and only if the device
    /// is currently allowed: known, not revoked, not expired at `now`, and its
    /// user not disabled. `Ok(None)` means denied; `Err` means the registry
    /// could not answer, which callers must also treat as denied.
    ///
    /// # Errors
    ///
    /// Fails when the database is missing, locked, malformed or unreadable.
    pub fn lookup_device(
        &self,
        fingerprint: &str,
        now: i64,
    ) -> Result<Option<AuthenticatedUser>, rusqlite::Error> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(READ_BUSY_TIMEOUT)?;
        // Every column is read as its exact type and the policy is applied in
        // Rust, so a malformed value is an error, never an accidental "allowed".
        let row = conn
            .query_row(
                "SELECT u.id, u.name, d.expires_at, d.revoked_at, u.disabled_at
                 FROM devices d JOIN users u ON u.id = d.user_id WHERE d.fingerprint = ?1",
                params![fingerprint],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.and_then(
            |(user_id, user_name, expires_at, revoked_at, disabled_at)| {
                (revoked_at.is_none() && disabled_at.is_none() && expires_at > now).then(|| {
                    AuthenticatedUser {
                        user_id,
                        user_name,
                        device_fingerprint: fingerprint.to_owned(),
                    }
                })
            },
        ))
    }

    /// Insert a user and return its id. Used by tests now and by the user commands later.
    ///
    /// # Errors
    ///
    /// Fails on a duplicate name or a database error.
    pub fn insert_user(&self, name: &str, share_path: &str) -> Result<i64, RegistryError> {
        let conn = self.writer()?;
        conn.execute(
            "INSERT INTO users(name, share_path) VALUES (?1, ?2)",
            params![name, share_path],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Register a device certificate for a user.
    ///
    /// # Errors
    ///
    /// Fails on an unknown user, a duplicate fingerprint or a database error.
    pub fn insert_device(
        &self,
        fingerprint: &str,
        user_id: i64,
        label: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<(), RegistryError> {
        self.writer()?.execute(
            "INSERT INTO devices(fingerprint, user_id, label, issued_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![fingerprint, user_id, label, issued_at, expires_at],
        )?;
        Ok(())
    }

    /// Revoke a device; takes effect on the next handshake and the next request.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn revoke_device(&self, fingerprint: &str, at: i64) -> Result<(), RegistryError> {
        self.writer()?.execute(
            "UPDATE devices SET revoked_at = ?2 WHERE fingerprint = ?1 AND revoked_at IS NULL",
            params![fingerprint, at],
        )?;
        Ok(())
    }

    /// Disable a user, which disables all of its devices at once.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn disable_user(&self, user_id: i64, at: i64) -> Result<(), RegistryError> {
        self.writer()?.execute(
            "UPDATE users SET disabled_at = ?2 WHERE id = ?1 AND disabled_at IS NULL",
            params![user_id, at],
        )?;
        Ok(())
    }
}

/// Photo bookkeeping. Every query takes the authenticated user's id, so no row of
/// another user can be read, probed or changed through it.
impl Registry {
    /// The share folder of a user, as stored when the user was created.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn share_path_of(&self, user_id: i64) -> Result<Option<String>, RegistryError> {
        Ok(self
            .reader()?
            .query_row(
                "SELECT share_path FROM users WHERE id = ?1",
                params![user_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Every user's id and share folder (used to sweep temporary files at start-up).
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn all_shares(&self) -> Result<Vec<(i64, String)>, RegistryError> {
        let conn = self.reader()?;
        let mut statement = conn.prepare("SELECT id, share_path FROM users ORDER BY id")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// For each hash, the path (relative to the user's share) recorded for it, if any.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn photo_paths(
        &self,
        user_id: i64,
        hashes: &[String],
    ) -> Result<Vec<Option<String>>, RegistryError> {
        let conn = self.reader()?;
        let mut statement =
            conn.prepare("SELECT rel_path FROM photos WHERE user_id = ?1 AND sha256 = ?2")?;
        hashes
            .iter()
            .map(|hash| {
                Ok(statement
                    .query_row(params![user_id, hash], |row| row.get(0))
                    .optional()?)
            })
            .collect()
    }

    /// Record a placed photo. `Ok(false)` means the user already has this photo
    /// (an identical upload won the race), and nothing was changed.
    ///
    /// # Errors
    ///
    /// Fails on an unknown user or a database error.
    pub fn insert_photo(
        &self,
        user_id: i64,
        sha256: &str,
        rel_path: &str,
        size: i64,
        taken_at: Option<i64>,
        created_at: i64,
    ) -> Result<bool, RegistryError> {
        let changed = self.writer()?.execute(
            "INSERT INTO photos(user_id, sha256, rel_path, size, taken_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(user_id, sha256) DO NOTHING",
            params![user_id, sha256, rel_path, size, taken_at, created_at],
        )?;
        Ok(changed == 1)
    }

    /// Drop the row of a photo whose file is gone. The path must match too, so a row
    /// that a concurrent upload just replaced is never removed.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn delete_photo(
        &self,
        user_id: i64,
        sha256: &str,
        rel_path: &str,
    ) -> Result<(), RegistryError> {
        self.writer()?.execute(
            "DELETE FROM photos WHERE user_id = ?1 AND sha256 = ?2 AND rel_path = ?3",
            params![user_id, sha256, rel_path],
        )?;
        Ok(())
    }

    fn reader(&self) -> Result<Connection, rusqlite::Error> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        Ok(conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NOW: i64 = 1_000_000;

    fn fresh() -> (tempfile::TempDir, Registry) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        registry.migrate().unwrap();
        (dir, registry)
    }

    fn with_device(registry: &Registry, fingerprint: &str) -> i64 {
        let user = registry.insert_user("alice", "/srv/alice").unwrap();
        registry
            .insert_device(fingerprint, user, "phone", NOW - 10, NOW + 100)
            .unwrap();
        user
    }

    #[test]
    fn migration_creates_schema_in_wal_mode_with_private_file() {
        let (dir, registry) = fresh();
        let conn = rusqlite::Connection::open(&registry.path).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tables, ["devices", "photos", "users"]);
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
        let perms = std::fs::metadata(dir.path().join("registry.sqlite"))
            .unwrap()
            .permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
    }

    #[test]
    fn wal_side_files_are_private_too() {
        let (dir, registry) = fresh();
        let open = rusqlite::Connection::open(&registry.path).unwrap();
        open.execute("INSERT INTO users(name, share_path) VALUES ('x', '/x')", [])
            .unwrap();
        for suffix in ["-wal", "-shm"] {
            let side = dir.path().join(format!("registry.sqlite{suffix}"));
            let mode = std::fs::metadata(&side).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "{suffix} must not be group or world accessible"
            );
        }
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_preexisting_wide_file_and_its_side_files_are_made_private_before_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        // An older, careless setup: a WAL database still open, everything mode 0644.
        let open = rusqlite::Connection::open(&path).unwrap();
        open.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
            .unwrap();
        open.execute_batch("CREATE TABLE leftover(x)").unwrap();
        let side_files: Vec<_> = ["", "-wal", "-shm"]
            .iter()
            .map(|suffix| dir.path().join(format!("registry.sqlite{suffix}")))
            .collect();
        for file in &side_files {
            std::fs::set_permissions(file, fs::Permissions::from_mode(0o644)).unwrap();
        }

        Registry::new(path).migrate().unwrap();

        for file in &side_files {
            assert_eq!(mode_of(file), 0o600, "{file:?}");
        }
        drop(open);
    }

    #[test]
    fn a_registry_directory_writable_by_group_or_others_is_refused() {
        for mode in [0o770, 0o707, 0o777, 0o720] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            let path = dir.path().join("registry.sqlite");
            let err = Registry::new(path.clone()).migrate().unwrap_err();
            assert!(err.to_string().contains("writable"), "{mode:o}: {err}");
            assert!(!path.exists(), "{mode:o}: nothing may be created");
        }
    }

    #[test]
    fn a_registry_directory_readable_by_others_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        Registry::new(dir.path().join("registry.sqlite"))
            .migrate()
            .unwrap();
    }

    #[test]
    fn migrating_twice_is_harmless() {
        let (_dir, registry) = fresh();
        registry.migrate().unwrap();
    }

    #[test]
    fn migrating_an_unwritable_location_fails() {
        let registry = Registry::new("/nonexistent-dir/registry.sqlite".into());
        assert!(registry.migrate().is_err());
    }

    #[test]
    fn active_device_resolves_to_its_user() {
        let (_dir, registry) = fresh();
        let user = with_device(&registry, "aa11");
        let who = registry
            .lookup_device("aa11", NOW)
            .unwrap()
            .expect("active device");
        assert_eq!(who.user_id(), user);
        assert_eq!(who.user_name(), "alice");
        assert_eq!(who.device_fingerprint(), "aa11");
    }

    #[test]
    fn unknown_fingerprint_is_denied() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        assert!(registry.lookup_device("bb22", NOW).unwrap().is_none());
    }

    #[test]
    fn revoked_device_is_denied() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        registry.revoke_device("aa11", NOW).unwrap();
        assert!(registry.lookup_device("aa11", NOW).unwrap().is_none());
    }

    #[test]
    fn device_of_disabled_user_is_denied() {
        let (_dir, registry) = fresh();
        let user = with_device(&registry, "aa11");
        registry.disable_user(user, NOW).unwrap();
        assert!(registry.lookup_device("aa11", NOW).unwrap().is_none());
    }

    #[test]
    fn device_expired_in_registry_is_denied_at_the_expiry_second() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        assert!(registry.lookup_device("aa11", NOW + 99).unwrap().is_some());
        assert!(registry.lookup_device("aa11", NOW + 100).unwrap().is_none());
        assert!(registry.lookup_device("aa11", NOW + 101).unwrap().is_none());
    }

    #[test]
    fn missing_database_is_an_error_and_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        assert!(registry.lookup_device("aa11", NOW).is_err());
        assert!(!dir.path().join("registry.sqlite").exists());
    }

    #[test]
    fn garbage_database_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        std::fs::write(&path, vec![0x42u8; 4096]).unwrap();
        assert!(Registry::new(path).lookup_device("aa11", NOW).is_err());
    }

    #[test]
    fn database_without_schema_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        rusqlite::Connection::open(&path).unwrap();
        assert!(Registry::new(path).lookup_device("aa11", NOW).is_err());
    }

    #[test]
    fn malformed_row_is_an_error() {
        // STRICT tables refuse such rows, so build a hand-edited, untyped schema.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, share_path TEXT, disabled_at INTEGER);
             CREATE TABLE devices (fingerprint TEXT, user_id INTEGER, label TEXT, issued_at INTEGER, expires_at, revoked_at INTEGER);
             INSERT INTO users(id, name, share_path) VALUES (1, 'alice', '/x');
             INSERT INTO devices VALUES ('aa11', 1, 'phone', 0, 'garbage', NULL);",
        )
        .unwrap();
        assert!(Registry::new(path).lookup_device("aa11", NOW).is_err());
    }

    #[test]
    fn locked_database_is_an_error_not_a_hang() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        let blocker = rusqlite::Connection::open(&registry.path).unwrap();
        blocker.execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN IMMEDIATE; INSERT INTO users(name, share_path) VALUES ('x','/x');").unwrap();
        let started = std::time::Instant::now();
        assert!(registry.lookup_device("aa11", NOW).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        drop(blocker);
        assert!(registry.lookup_device("aa11", NOW).unwrap().is_some());
    }

    #[test]
    fn device_needs_an_existing_user() {
        let (_dir, registry) = fresh();
        assert!(registry.insert_device("aa11", 99, "phone", 0, 10).is_err());
    }

    #[test]
    fn user_names_are_unique() {
        let (_dir, registry) = fresh();
        registry.insert_user("alice", "/srv/a").unwrap();
        assert!(registry.insert_user("alice", "/srv/b").is_err());
    }

    #[test]
    fn identity_debug_output_hides_personal_data() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        let who = registry.lookup_device("aa11", NOW).unwrap().unwrap();
        let shown = format!("{who:?}");
        assert!(
            !shown.contains("alice") && !shown.contains("aa11"),
            "{shown}"
        );
    }

    #[test]
    fn errors_describe_their_cause() {
        let io = RegistryError::from(io::Error::other("disk on fire")).to_string();
        assert!(
            io.contains("file error") && io.contains("disk on fire"),
            "{io}"
        );

        let (_dir, registry) = fresh();
        let sqlite = registry
            .insert_user("alice", "/a")
            .and_then(|_| registry.insert_user("alice", "/b"))
            .unwrap_err();
        assert!(sqlite.to_string().contains("database error"), "{sqlite}");
    }

    #[test]
    fn a_database_from_a_newer_server_is_refused() {
        let (_dir, registry) = fresh();
        rusqlite::Connection::open(&registry.path)
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
        let err = registry.migrate().unwrap_err();
        assert!(matches!(err, RegistryError::Migration(_)), "{err}");
        assert!(err.to_string().contains("migration error"), "{err}");
    }

    fn photo_registry() -> (tempfile::TempDir, Registry, i64, i64) {
        let (dir, registry) = fresh();
        let alice = registry.insert_user("alice", "/srv/alice").unwrap();
        let bob = registry.insert_user("bob", "/srv/bob").unwrap();
        (dir, registry, alice, bob)
    }

    const HASH_A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const HASH_B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

    #[test]
    fn photo_rows_are_unique_per_user_and_scoped_by_user() {
        let (_dir, registry, alice, bob) = photo_registry();
        assert!(
            registry
                .insert_photo(alice, HASH_A, "2024/05/a.jpg", 3, Some(5), NOW)
                .unwrap()
        );
        // The same photo for the same user is ignored, whatever its name.
        assert!(
            !registry
                .insert_photo(alice, HASH_A, "2024/05/other.jpg", 3, None, NOW)
                .unwrap()
        );
        // The same hash for another user is a different row.
        assert!(
            registry
                .insert_photo(bob, HASH_A, "2020/01/a.jpg", 3, None, NOW)
                .unwrap()
        );
        let found = registry
            .photo_paths(alice, &[HASH_A.into(), HASH_B.into()])
            .unwrap();
        assert_eq!(found, [Some("2024/05/a.jpg".to_owned()), None]);
        let found = registry.photo_paths(bob, &[HASH_A.into()]).unwrap();
        assert_eq!(found, [Some("2020/01/a.jpg".to_owned())]);
    }

    #[test]
    fn a_photo_row_needs_an_existing_user() {
        let (_dir, registry, _alice, _bob) = photo_registry();
        assert!(
            registry
                .insert_photo(99, HASH_A, "x/y/z", 1, None, NOW)
                .is_err()
        );
    }

    #[test]
    fn deleting_a_stale_photo_row_matches_the_path_too() {
        let (_dir, registry, alice, bob) = photo_registry();
        registry
            .insert_photo(alice, HASH_A, "2024/05/a.jpg", 3, None, NOW)
            .unwrap();
        registry
            .insert_photo(bob, HASH_A, "2024/05/a.jpg", 3, None, NOW)
            .unwrap();
        registry
            .delete_photo(alice, HASH_A, "2024/05/renamed.jpg")
            .unwrap();
        assert!(registry.photo_paths(alice, &[HASH_A.into()]).unwrap()[0].is_some());
        registry
            .delete_photo(alice, HASH_A, "2024/05/a.jpg")
            .unwrap();
        assert!(registry.photo_paths(alice, &[HASH_A.into()]).unwrap()[0].is_none());
        // Bob's row is untouched.
        assert!(registry.photo_paths(bob, &[HASH_A.into()]).unwrap()[0].is_some());
    }

    #[test]
    fn share_paths_are_looked_up_by_user_id() {
        let (_dir, registry, alice, bob) = photo_registry();
        assert_eq!(
            registry.share_path_of(alice).unwrap().as_deref(),
            Some("/srv/alice")
        );
        assert_eq!(
            registry.share_path_of(bob).unwrap().as_deref(),
            Some("/srv/bob")
        );
        assert_eq!(registry.share_path_of(99).unwrap(), None);
        let all = registry.all_shares().unwrap();
        assert_eq!(
            all,
            [
                (alice, "/srv/alice".to_owned()),
                (bob, "/srv/bob".to_owned())
            ]
        );
    }

    #[test]
    fn photo_queries_on_a_missing_database_fail() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("absent.sqlite"));
        assert!(registry.share_path_of(1).is_err());
        assert!(registry.all_shares().is_err());
        assert!(registry.photo_paths(1, &[HASH_A.into()]).is_err());
    }

    #[test]
    fn unix_now_is_after_2024() {
        assert!(unix_now() > 1_700_000_000);
    }
}
