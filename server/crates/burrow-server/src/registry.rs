//! SQLite registry of users and devices: the only source of identity.
//!
//! A caller is identified by the SHA-256 fingerprint of its client certificate;
//! the registry maps that fingerprint to a device and the device to exactly one
//! user. Lookups open a fresh read-only connection, so no lock is shared with
//! the async runtime and every failure is a plain error the caller must treat
//! as a rejection.

use std::{
    collections::HashMap,
    fmt, fs, io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use rusqlite_migration::{M, Migrations};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Longest a handshake-time lookup may wait for a busy database. The lookup
/// blocks a runtime worker, so this stays small; a timeout is a rejection.
const READ_BUSY_TIMEOUT: Duration = Duration::from_millis(100);

/// How long a gated lookup waits for a free slot before it fails closed. Short on purpose: a
/// request that waited longer is better refused (503) than left to pile up.
pub(crate) const LOOKUP_WAIT: Duration = Duration::from_millis(250);
/// Registry lookups in flight when nothing was configured (the server sets the real cap).
const DEFAULT_MAX_LOOKUPS: usize = 16;
/// The same for one device (the server sets the real cap).
const DEFAULT_MAX_LOOKUPS_PER_DEVICE: usize = 4;

/// Why a gated lookup produced no answer. Both mean "deny", but only the second is a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// No lookup slot became free in time.
    Busy,
    /// The registry could not answer.
    Failed,
}

/// Schema history. Timestamps are Unix seconds. Never reorder or edit a
/// released migration. A user id is never reused (`AUTOINCREMENT`), so a marker left behind
/// by a removed user can never match a later one.
fn migrations() -> Migrations<'static> {
    Migrations::new(vec![
        M::up(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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

/// A user as stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub id: i64,
    pub name: String,
    pub share_path: String,
    pub disabled_at: Option<i64>,
}

/// A device as stored in the registry, with the name of its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub fingerprint: String,
    pub user_name: String,
    pub label: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    /// When the device's user was disabled, if so: all their devices are refused.
    pub user_disabled_at: Option<i64>,
}

#[derive(Debug)]
pub enum AddUserError {
    /// The caller's check refused the new user.
    Rejected(String),
    /// The step that runs with the new id failed, so nothing was kept.
    Finish(io::Error),
    Registry(RegistryError),
}

impl fmt::Display for AddUserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(why) => f.write_str(why),
            Self::Finish(err) => write!(f, "cannot set up the share: {err}"),
            Self::Registry(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for AddUserError {}

impl<E: Into<RegistryError>> From<E> for AddUserError {
    fn from(err: E) -> Self {
        Self::Registry(err.into())
    }
}

fn users_in(conn: &Connection) -> Result<Vec<UserRecord>, RegistryError> {
    let mut statement =
        conn.prepare("SELECT id, name, share_path, disabled_at FROM users ORDER BY id")?;
    let rows = statement.query_map([], |row| {
        Ok(UserRecord {
            id: row.get(0)?,
            name: row.get(1)?,
            share_path: row.get(2)?,
            disabled_at: row.get(3)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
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

/// Refuse a directory that group or others can write to: anyone who can write there can swap
/// what is kept in it (the registry, or a CA key) for their own.
///
/// # Errors
///
/// Fails when the directory cannot be read or is writable by group or others.
pub(crate) fn require_private_directory(directory: &Path) -> io::Result<()> {
    if fs::metadata(directory)?.permissions().mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "directory {} is writable by group or others; refusing to keep secrets there",
                directory.display()
            ),
        ));
    }
    Ok(())
}

/// A slot count per device, so one device cannot take every lookup slot.
#[derive(Debug)]
struct DeviceCaps {
    max: usize,
    /// Only devices with a lookup running or waiting have an entry.
    slots: Mutex<HashMap<String, Arc<Semaphore>>>,
}

/// One in-flight lookup of one device; the slot goes back when this is dropped, panics included.
#[derive(Debug)]
struct DeviceSlot {
    caps: Arc<DeviceCaps>,
    fingerprint: String,
    permit: Option<OwnedSemaphorePermit>,
}

impl DeviceCaps {
    fn semaphore(&self, fingerprint: &str) -> Arc<Semaphore> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(fingerprint.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.max)))
            .clone()
    }

    fn slot(self: &Arc<Self>, fingerprint: &str, permit: OwnedSemaphorePermit) -> DeviceSlot {
        DeviceSlot {
            caps: self.clone(),
            fingerprint: fingerprint.to_owned(),
            permit: Some(permit),
        }
    }

    /// The device's slot if one is free right now.
    fn try_take(self: &Arc<Self>, fingerprint: &str) -> Result<DeviceSlot, LookupError> {
        match self.semaphore(fingerprint).try_acquire_owned() {
            Ok(permit) => Ok(self.slot(fingerprint, permit)),
            Err(_) => {
                self.forget_if_idle(fingerprint);
                Err(LookupError::Busy)
            }
        }
    }

    /// The device's slot, waiting for one. The caller bounds the wait.
    async fn take(self: &Arc<Self>, fingerprint: &str) -> Result<DeviceSlot, LookupError> {
        let semaphore = self.semaphore(fingerprint);
        let permit = semaphore.acquire_owned().await;
        match permit {
            Ok(permit) => Ok(self.slot(fingerprint, permit)),
            Err(_) => Err(LookupError::Failed),
        }
    }

    /// Drop the entry of a device nobody holds or waits on (only the map references it).
    fn forget_if_idle(&self, fingerprint: &str) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots
            .get(fingerprint)
            .is_some_and(|semaphore| Arc::strong_count(semaphore) == 1)
        {
            slots.remove(fingerprint);
        }
    }
}

impl Drop for DeviceSlot {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.caps.forget_if_idle(&self.fingerprint);
    }
}

/// What one lookup holds until it really ends: its device's slot, then a global one.
#[derive(Debug)]
pub(crate) struct LookupSlots {
    _device: DeviceSlot,
    _global: OwnedSemaphorePermit,
}

/// Handle on the registry file. Cheap to clone: it only holds the path.
#[derive(Debug, Clone)]
pub struct Registry {
    path: PathBuf,
    /// Slots for gated lookups, shared by every clone: each lookup opens its own SQLite
    /// connection, so this bounds the file descriptors the identity checks can use.
    pub(crate) lookups: Arc<Semaphore>,
    /// Per-device share of those slots, shared by every clone.
    per_device: Arc<DeviceCaps>,
}

impl Registry {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lookups: Arc::new(Semaphore::new(DEFAULT_MAX_LOOKUPS)),
            per_device: Self::device_caps(DEFAULT_MAX_LOOKUPS_PER_DEVICE),
        }
    }

    fn device_caps(max: usize) -> Arc<DeviceCaps> {
        Arc::new(DeviceCaps {
            max,
            slots: Mutex::new(HashMap::new()),
        })
    }

    /// The same registry where one device may have `max` gated lookups at once, shared by
    /// its clones. Keep it below the global cap, or one device can still take every slot.
    #[must_use]
    pub fn with_max_lookups_per_device(mut self, max: usize) -> Self {
        self.per_device = Self::device_caps(max);
        self
    }

    /// Without waiting: the device's slot, then a global one. Either missing is `Busy`.
    pub(crate) fn try_slots(&self, fingerprint: &str) -> Result<LookupSlots, LookupError> {
        let device = self.per_device.try_take(fingerprint)?;
        let global = self
            .lookups
            .clone()
            .try_acquire_owned()
            .map_err(|_| LookupError::Busy)?;
        Ok(LookupSlots {
            _device: device,
            _global: global,
        })
    }

    #[cfg(test)]
    fn devices_in_flight(&self) -> usize {
        self.per_device.slots.lock().unwrap().len()
    }

    /// The same registry with its own cap of `max` gated lookups at once, shared by its clones.
    #[must_use]
    pub fn with_max_lookups(mut self, max: usize) -> Self {
        self.lookups = Arc::new(Semaphore::new(max));
        self
    }

    /// [`lookup_device`](Self::lookup_device) under the shared lookup cap, off the async
    /// threads: wait briefly for a slot, hold it until the connection is closed again.
    ///
    /// # Errors
    ///
    /// `Busy` when no slot freed up in time, `Failed` when the registry could not answer.
    pub async fn lookup_device_limited(
        &self,
        fingerprint: &str,
        now: i64,
    ) -> Result<Option<AuthenticatedUser>, LookupError> {
        // The device's own slot first, then a global one, within one short wait. A device at
        // its cap queues behind its own lookups only: it holds no global slot while it waits.
        let slots = tokio::time::timeout(LOOKUP_WAIT, async {
            let device = self.per_device.take(fingerprint).await?;
            let global = self
                .lookups
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| LookupError::Failed)?;
            Ok(LookupSlots {
                _device: device,
                _global: global,
            })
        })
        .await;
        let slots = match slots {
            Ok(slots) => slots?,
            Err(_elapsed) => {
                // The abandoned wait may have been the last reference to the device's entry.
                self.per_device.forget_if_idle(fingerprint);
                return Err(LookupError::Busy);
            }
        };
        let (registry, fingerprint) = (self.clone(), fingerprint.to_owned());
        tokio::task::spawn_blocking(move || {
            let _slots = slots;
            registry.lookup_device(&fingerprint, now)
        })
        .await
        .map_err(|_| LookupError::Failed)?
        .map_err(|_| LookupError::Failed)
    }

    /// The same for the TLS verifier, which runs on an async worker and so must never wait:
    /// no free slot (the device's or a global one) is `Busy` at once, and the handshake fails.
    ///
    /// # Errors
    ///
    /// Like [`lookup_device_limited`](Self::lookup_device_limited).
    pub fn lookup_device_limited_blocking(
        &self,
        fingerprint: &str,
        now: i64,
    ) -> Result<Option<AuthenticatedUser>, LookupError> {
        let _slots = self.try_slots(fingerprint)?;
        self.lookup_device(fingerprint, now)
            .map_err(|_| LookupError::Failed)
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

    /// Create the registry for the first time: the file must not exist yet (it is created
    /// exclusively, so nothing, a symlink included, is ever followed or reused), then it is
    /// set up like `migrate` does. A failure after the file was created removes it again.
    ///
    /// # Errors
    ///
    /// Fails with an `AlreadyExists` error when anything is at the registry's path, and
    /// otherwise like `migrate`.
    pub fn create(&self) -> Result<(), RegistryError> {
        self.require_private_directory()?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.path)?;
        self.migrate().inspect_err(|_| {
            // The file is ours (created just above), so removing it cannot hurt anybody.
            let _ = fs::remove_file(&self.path);
        })
    }

    fn require_private_directory(&self) -> Result<(), RegistryError> {
        let directory = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Ok(require_private_directory(directory)?)
    }

    /// Fail unless the registry file exists: only `init` may create it.
    ///
    /// # Errors
    ///
    /// Fails, with a hint to run `init`, when the file is missing.
    pub fn require_existing(&self) -> Result<(), RegistryError> {
        match fs::metadata(&self.path) {
            Ok(meta) if meta.is_file() => Ok(()),
            Ok(_) => Err(RegistryError::Io(io::Error::other(format!(
                "{} is not a file",
                self.path.display()
            )))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                Err(RegistryError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "registry {} does not exist; run `burrow-server init --config <file>` first",
                        self.path.display()
                    ),
                )))
            }
            Err(err) => Err(err.into()),
        }
    }

    /// All users, oldest first.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn list_users(&self) -> Result<Vec<UserRecord>, RegistryError> {
        users_in(&self.writer()?)
    }

    /// All devices (or those of one user), oldest first.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn list_devices(&self, user_id: Option<i64>) -> Result<Vec<DeviceRecord>, RegistryError> {
        let conn = self.writer()?;
        let mut statement = conn.prepare(
            "SELECT d.fingerprint, u.name, d.label, d.issued_at, d.expires_at, d.revoked_at,
                    u.disabled_at
             FROM devices d JOIN users u ON u.id = d.user_id
             WHERE ?1 IS NULL OR d.user_id = ?1
             ORDER BY d.issued_at, d.fingerprint",
        )?;
        let rows = statement.query_map(params![user_id], |row| {
            Ok(DeviceRecord {
                fingerprint: row.get(0)?,
                user_name: row.get(1)?,
                label: row.get(2)?,
                issued_at: row.get(3)?,
                expires_at: row.get(4)?,
                revoked_at: row.get(5)?,
                user_disabled_at: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Add a user in one transaction. `check` sees the existing users and may refuse;
    /// `finish` runs once the row is inserted and receives the new id; the row is only
    /// committed if it succeeds. Nothing is left behind when either step fails.
    ///
    /// # Errors
    ///
    /// [`AddUserError::Rejected`] when `check` refuses, [`AddUserError::Finish`] when
    /// `finish` fails, and [`AddUserError::Registry`] on a database error.
    pub fn add_user(
        &self,
        name: &str,
        share_path: &str,
        check: impl FnOnce(&[UserRecord]) -> Result<(), String>,
        finish: impl FnOnce(i64) -> io::Result<()>,
    ) -> Result<i64, AddUserError> {
        let mut conn = self.writer()?;
        // Immediate: the check and the insert see the same users even with two admins at once.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check(&users_in(&tx)?).map_err(AddUserError::Rejected)?;
        tx.execute(
            "INSERT INTO users(name, share_path) VALUES (?1, ?2)",
            params![name, share_path],
        )?;
        let id = tx.last_insert_rowid();
        // Dropping the transaction on failure rolls the row back.
        finish(id).map_err(AddUserError::Finish)?;
        tx.commit()?;
        Ok(id)
    }

    /// Read-write connection to an existing registry; it never creates the file (see `migrate`).
    fn writer(&self) -> Result<Connection, RegistryError> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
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

    /// Insert a user and return its id, without any of the checks `add_user` lets its caller
    /// make. For tests only: production code adds users through `add_user`.
    ///
    /// # Errors
    ///
    /// Fails on a duplicate name or a database error.
    #[cfg(test)]
    pub(crate) fn insert_user(&self, name: &str, share_path: &str) -> Result<i64, RegistryError> {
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
    /// Returns whether the device exists (an already revoked one keeps its first revocation time).
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub fn revoke_device(&self, fingerprint: &str, at: i64) -> Result<bool, RegistryError> {
        let changed = self.writer()?.execute(
            "UPDATE devices SET revoked_at = COALESCE(revoked_at, ?2) WHERE fingerprint = ?1",
            params![fingerprint, at],
        )?;
        Ok(changed > 0)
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
    fn a_user_id_is_never_reused_after_its_row_is_gone() {
        let (dir, registry) = fresh();
        let first = registry.insert_user("alice", "/srv/alice").unwrap();
        let second = registry.insert_user("bob", "/srv/bob").unwrap();
        // The newest row is removed by hand: a plain rowid would hand its id out again, and
        // an old marker holding that id would then match a different user.
        rusqlite::Connection::open(dir.path().join("registry.sqlite"))
            .unwrap()
            .execute("DELETE FROM users WHERE id = ?1", [second])
            .unwrap();
        let third = registry.insert_user("carol", "/srv/carol").unwrap();
        assert!(first < second && second < third, "{first} {second} {third}");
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
    fn administration_never_creates_a_missing_registry() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        assert!(registry.require_existing().is_err());
        assert!(registry.list_users().is_err());
        assert!(registry.insert_user("alice", "/a").is_err());
        assert!(registry.revoke_device("aa11", NOW).is_err());
        assert!(!dir.path().join("registry.sqlite").exists());
        let message = registry.require_existing().unwrap_err().to_string();
        assert!(message.contains("init"), "{message}");
    }

    #[test]
    fn an_existing_registry_passes_the_existence_check() {
        let (_dir, registry) = fresh();
        registry.require_existing().unwrap();
    }

    #[test]
    fn users_and_devices_are_listed_in_order() {
        let (_dir, registry) = fresh();
        let alice = with_device(&registry, "aa11");
        let bob = registry.insert_user("bob", "/srv/bob").unwrap();
        registry
            .insert_device("bb22", bob, "tablet", NOW, NOW + 5)
            .unwrap();
        registry.disable_user(bob, NOW + 1).unwrap();
        registry.revoke_device("aa11", NOW + 2).unwrap();

        let users = registry.list_users().unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(
            (
                users[0].id,
                users[0].name.as_str(),
                users[0].share_path.as_str()
            ),
            (alice, "alice", "/srv/alice")
        );
        assert_eq!(users[0].disabled_at, None);
        assert_eq!(users[1].disabled_at, Some(NOW + 1));

        let all = registry.list_devices(None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].fingerprint, "aa11");
        assert_eq!(
            (all[0].user_name.as_str(), all[0].label.as_str()),
            ("alice", "phone")
        );
        assert_eq!(
            (all[0].issued_at, all[0].expires_at, all[0].revoked_at),
            (NOW - 10, NOW + 100, Some(NOW + 2))
        );
        let bobs = registry.list_devices(Some(bob)).unwrap();
        assert_eq!(bobs.len(), 1);
        assert_eq!(bobs[0].fingerprint, "bb22");
        assert_eq!(
            (all[0].user_disabled_at, bobs[0].user_disabled_at),
            (None, Some(NOW + 1))
        );
        assert!(registry.list_devices(Some(999)).unwrap().is_empty());
    }

    #[test]
    fn revoking_reports_whether_the_device_exists_and_keeps_the_first_revocation_time() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa11");
        assert!(!registry.revoke_device("zz99", NOW).unwrap());
        assert!(registry.revoke_device("aa11", NOW).unwrap());
        assert!(registry.revoke_device("aa11", NOW + 50).unwrap());
        assert_eq!(
            registry.list_devices(None).unwrap()[0].revoked_at,
            Some(NOW)
        );
    }

    #[test]
    fn add_user_inserts_after_the_check_and_the_finishing_step_succeed() {
        let (_dir, registry) = fresh();
        let id = registry
            .add_user(
                "alice",
                "/srv/alice",
                |existing| {
                    assert!(existing.is_empty());
                    Ok(())
                },
                |id| {
                    assert_eq!(id, 1);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(registry.list_users().unwrap()[0].id, id);
    }

    #[test]
    fn add_user_sees_existing_users_in_its_check() {
        let (_dir, registry) = fresh();
        registry.insert_user("alice", "/srv/alice").unwrap();
        let err = registry
            .add_user(
                "bob",
                "/srv/bob",
                |existing| {
                    assert_eq!(existing[0].name, "alice");
                    Err("overlap".to_owned())
                },
                |_| panic!("must not run"),
            )
            .unwrap_err();
        assert!(
            matches!(err, AddUserError::Rejected(ref why) if why == "overlap"),
            "{err}"
        );
        assert_eq!(registry.list_users().unwrap().len(), 1);
    }

    #[test]
    fn add_user_leaves_no_row_when_the_finishing_step_fails() {
        let (_dir, registry) = fresh();
        let err = registry
            .add_user(
                "alice",
                "/srv/alice",
                |_| Ok(()),
                |_| Err(io::Error::other("marker")),
            )
            .unwrap_err();
        assert!(matches!(err, AddUserError::Finish(_)), "{err}");
        assert!(err.to_string().contains("marker"));
        assert!(registry.list_users().unwrap().is_empty());
    }

    #[test]
    fn add_user_refuses_a_duplicate_exact_name_without_running_the_finishing_step() {
        let (_dir, registry) = fresh();
        registry.insert_user("alice", "/srv/alice").unwrap();
        let err = registry
            .add_user(
                "alice",
                "/srv/other",
                |_| Ok(()),
                |_| panic!("must not run"),
            )
            .unwrap_err();
        assert!(matches!(err, AddUserError::Registry(_)), "{err}");
    }

    #[test]
    fn add_user_errors_describe_their_cause() {
        let (_dir, registry) = fresh();
        registry.insert_user("alice", "/srv/a").unwrap();
        let rejected = AddUserError::Rejected("because".into()).to_string();
        assert!(rejected.contains("because"));
        let missing = Registry::new("/nonexistent-dir/x.sqlite".into())
            .add_user("a", "/a", |_| Ok(()), |_| Ok(()))
            .unwrap_err();
        assert!(matches!(missing, AddUserError::Registry(_)));
    }

    #[tokio::test]
    async fn a_lookup_waits_briefly_for_a_free_slot_then_fails_closed() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa");
        let registry = registry.with_max_lookups(1);
        let held = registry.lookups.clone().try_acquire_owned().unwrap();
        let started = std::time::Instant::now();
        let busy = registry.lookup_device_limited("aa", NOW).await;
        assert!(matches!(busy, Err(LookupError::Busy)));
        let waited = started.elapsed();
        assert!(
            waited >= LOOKUP_WAIT / 2 && waited < LOOKUP_WAIT * 8,
            "{waited:?}"
        );
        drop(held);
        let user = registry.lookup_device_limited("aa", NOW).await.unwrap();
        assert!(user.is_some());
    }

    #[test]
    fn the_blocking_lookup_never_waits_when_the_cap_is_saturated() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa");
        let registry = registry.with_max_lookups(1);
        let held = registry.lookups.clone().try_acquire_owned().unwrap();
        // A slot that frees up a moment later must not matter: the handshake never waits.
        let release = std::thread::spawn(move || {
            std::thread::sleep(LOOKUP_WAIT / 5);
            drop(held);
        });
        let started = std::time::Instant::now();
        let busy = registry.lookup_device_limited_blocking("aa", NOW);
        assert!(matches!(busy, Err(LookupError::Busy)));
        let waited = started.elapsed();
        assert!(waited < LOOKUP_WAIT / 10, "{waited:?}");
        release.join().unwrap();
        let user = registry.lookup_device_limited_blocking("aa", NOW).unwrap();
        assert!(user.is_some());
    }

    #[tokio::test]
    async fn lookups_that_cannot_run_are_failures_not_denials() {
        let missing = Registry::new("/nonexistent-dir/x.sqlite".into());
        assert!(matches!(
            missing.lookup_device_limited("aa", NOW).await,
            Err(LookupError::Failed)
        ));
        assert!(matches!(
            missing.lookup_device_limited_blocking("aa", NOW),
            Err(LookupError::Failed)
        ));
        let (_dir, registry) = fresh();
        assert!(matches!(
            registry.lookup_device_limited("unknown", NOW).await,
            Ok(None)
        ));
    }

    fn two_devices() -> (tempfile::TempDir, Registry) {
        let (dir, registry) = fresh();
        with_device(&registry, "aa");
        let bob = registry.insert_user("bob", "/srv/bob").unwrap();
        registry
            .insert_device("bb", bob, "phone", NOW - 10, NOW + 100)
            .unwrap();
        (dir, registry)
    }

    #[tokio::test]
    async fn a_device_cannot_run_more_lookups_than_its_own_cap_and_the_handshake_is_refused_at_once()
     {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(8).with_max_lookups_per_device(2);
        let held = [
            registry.try_slots("aa").unwrap(),
            registry.try_slots("aa").unwrap(),
        ];
        assert!(matches!(registry.try_slots("aa"), Err(LookupError::Busy)));
        // The handshake never waits.
        let started = std::time::Instant::now();
        assert!(matches!(
            registry.lookup_device_limited_blocking("aa", NOW),
            Err(LookupError::Busy)
        ));
        assert!(
            started.elapsed() < LOOKUP_WAIT / 10,
            "{:?}",
            started.elapsed()
        );
        // A request waits briefly for one of the device's own slots, then fails closed.
        let started = std::time::Instant::now();
        let busy = registry.lookup_device_limited("aa", NOW).await;
        assert!(matches!(busy, Err(LookupError::Busy)));
        assert!(
            started.elapsed() >= LOOKUP_WAIT / 2,
            "{:?}",
            started.elapsed()
        );
        drop(held);
        assert!(
            registry
                .lookup_device_limited("aa", NOW)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_request_waits_for_a_slot_of_its_own_device_that_frees_up_in_time() {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(1);
        let held = registry.try_slots("aa").unwrap();
        let waiting = tokio::spawn({
            let registry = registry.clone();
            async move { registry.lookup_device_limited("aa", NOW).await }
        });
        tokio::time::sleep(LOOKUP_WAIT / 5).await;
        // While it waits it holds no global slot, so other devices are not squeezed.
        assert_eq!(registry.lookups.available_permits(), 2);
        drop(held);
        assert!(waiting.await.unwrap().unwrap().is_some());
    }

    #[tokio::test]
    async fn a_device_at_its_cap_leaves_the_other_slots_to_other_devices() {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(2);
        let _flood = [
            registry.try_slots("aa").unwrap(),
            registry.try_slots("aa").unwrap(),
        ];
        assert_eq!(registry.lookups.available_permits(), 1);
        // Both the request path and the handshake path still serve the other device.
        assert!(
            registry
                .lookup_device_limited("bb", NOW)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            registry
                .lookup_device_limited_blocking("bb", NOW)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_refused_device_slot_does_not_hold_a_global_slot() {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(1);
        let _held = registry.try_slots("aa").unwrap();
        for _ in 0..5 {
            assert!(registry.try_slots("aa").is_err());
        }
        assert!(registry.lookup_device_limited("aa", NOW).await.is_err());
        assert_eq!(registry.lookups.available_permits(), 2);
        // Abandoned waiters leave nothing behind once the holder is gone.
        drop(_held);
        assert_eq!(registry.devices_in_flight(), 0);
    }

    #[tokio::test]
    async fn slots_come_back_when_a_lookup_ends_and_nothing_is_kept_for_idle_devices() {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(2);
        for fingerprint in ["aa", "bb", "unknown"] {
            registry
                .lookup_device_limited(fingerprint, NOW)
                .await
                .unwrap();
            registry
                .lookup_device_limited_blocking(fingerprint, NOW)
                .unwrap();
        }
        assert_eq!(registry.lookups.available_permits(), 3);
        assert_eq!(registry.devices_in_flight(), 0);
        // A lookup that cannot run (database gone) gives its slots back too.
        let missing = Registry::new("/nonexistent-dir/x.sqlite".into());
        assert!(missing.lookup_device_limited("aa", NOW).await.is_err());
        assert_eq!(missing.devices_in_flight(), 0);
    }

    #[test]
    fn a_device_slot_is_released_when_the_lookup_panics() {
        let (_dir, registry) = two_devices();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(1);
        let slots = registry.try_slots("aa").unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _slots = slots;
            panic!("lookup panicked");
        }));
        assert!(panicked.is_err());
        assert_eq!(registry.lookups.available_permits(), 3);
        assert!(registry.try_slots("aa").is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_device_flooding_lookups_cannot_starve_another() {
        let (_dir, registry) = fresh();
        with_device(&registry, "aa");
        let bob = registry.insert_user("bob", "/srv/bob").unwrap();
        registry
            .insert_device("bb", bob, "phone", NOW - 10, NOW + 100)
            .unwrap();
        // The most one device can have in flight: 8 connections of 16 HTTP/2 streams each.
        let registry = registry.with_max_lookups(16);
        let flood: Vec<_> = (0..8 * 16)
            .map(|_| {
                let registry = registry.clone();
                tokio::spawn(async move { registry.lookup_device_limited("aa", NOW).await })
            })
            .collect();
        // Let the flood queue up first; slots are handed out in order, so the other device
        // waits behind the lookups that are already queued and is then served.
        tokio::task::yield_now().await;
        let other = registry.lookup_device_limited("bb", NOW).await;
        assert!(other.unwrap().is_some(), "the other device was refused");
        for lookup in flood {
            // A flooder may be told to retry (Busy) but never gets a wrong answer.
            match lookup.await.unwrap() {
                Ok(Some(_)) | Err(LookupError::Busy) => {}
                other => panic!("unexpected: {other:?}"),
            }
        }
        // Every slot is back once the lookups are done.
        assert_eq!(registry.lookups.available_permits(), 16);
    }

    #[test]
    fn registry_clones_share_one_lookup_cap() {
        let (_dir, registry) = fresh();
        let registry = registry.with_max_lookups(3);
        let clone = registry.clone();
        let _held = registry.lookups.clone().try_acquire_owned().unwrap();
        assert_eq!(clone.lookups.available_permits(), 2);
    }

    #[test]
    fn unix_now_is_after_2024() {
        assert!(unix_now() > 1_700_000_000);
    }
}
