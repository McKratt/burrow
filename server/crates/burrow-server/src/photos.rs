//! Per-user photo storage: plain files on the user's share, metadata in the registry.
//!
//! Every operation takes the authenticated user's id and finds the share through
//! the registry, so nothing in a request can name another user's folder. The
//! share is verified (marker file, writable) before anything is written, and a
//! problem there fails the request with nothing written anywhere else.
//!
//! Every blocking access to a share, read or write, holds a slot of its user and a slot
//! of the whole server for as long as its thread runs. A hung mount can therefore keep
//! at most those threads busy: further requests get a 503 after the I/O timeout without
//! another thread being started, and the registry check on every request never queues
//! behind share I/O.

use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    os::fd::OwnedFd,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use aws_lc_rs::digest;
use axum::{
    body::{Body, Bytes},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use rustix::io::Errno;
use time::OffsetDateTime;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

use crate::{
    config::Limits,
    names::validate_file_name,
    registry::{Registry, unix_now},
    share_fs::{self, PlaceError, TempFile, hex},
    share_marker::verify_share_marker_at,
};

/// Folder for photos sent without a capture date.
const UNKNOWN_DATE_FOLDER: &str = "unknown-date";
/// Chunks buffered between the request and the blocking writer.
const CHUNKS_IN_FLIGHT: usize = 4;

/// Why a photo request failed. Each maps to one status code and an empty body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhotoError {
    /// Malformed hash, name, date or list; or the body does not match the hash.
    BadRequest,
    TooLarge,
    /// The user's share is missing, unmounted, read-only or not answering in time.
    Unavailable,
    /// The device was revoked or the user disabled while the upload was running.
    Revoked,
    /// The client stopped sending the body.
    SlowClient,
    DiskFull,
    /// Every ` (n)` name up to the limit is taken.
    NameTaken,
    /// A bug or a panicked worker; never a registry outage (that is `Unavailable`).
    Internal,
}

impl IntoResponse for PhotoError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Revoked => StatusCode::FORBIDDEN,
            Self::SlowClient => StatusCode::REQUEST_TIMEOUT,
            Self::DiskFull => StatusCode::INSUFFICIENT_STORAGE,
            Self::NameTaken => StatusCode::CONFLICT,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
        .into_response()
    }
}

impl fmt::Display for PhotoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "photo request failed: {self:?}")
    }
}

impl std::error::Error for PhotoError {}

fn io_error(err: &io::Error) -> PhotoError {
    let full = [Errno::NOSPC, Errno::DQUOT]
        .iter()
        .any(|errno| err.raw_os_error() == Some(errno.raw_os_error()));
    if full {
        PhotoError::DiskFull
    } else {
        // Kind only: never a path, a name or a hash.
        tracing::warn!(kind = ?err.kind(), "share I/O failed");
        PhotoError::Unavailable
    }
}

/// A registry that cannot answer or record is an outage, like in the request layer: 503
/// (the client retries later) and the request is still refused. No detail is logged, as a
/// database error can carry a path.
fn registry_unavailable() -> PhotoError {
    tracing::warn!("registry query failed");
    PhotoError::Unavailable
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    Existing,
}

/// `{sha256}` as a 64-character lowercase hex string.
///
/// # Errors
///
/// `BadRequest` for anything else.
pub fn check_hash(hash: &str) -> Result<(), PhotoError> {
    if hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(PhotoError::BadRequest)
    }
}

/// A validated upload request: the hash and name were checked and cannot be forged.
pub struct Upload {
    sha256: String,
    file_name: String,
    taken_at: Option<OffsetDateTime>,
    /// The device that sends it: checked again just before the photo is recorded.
    device: String,
}

impl Upload {
    /// `device` is the fingerprint of the authenticated device that sends the photo.
    ///
    /// # Errors
    ///
    /// `BadRequest` for a bad hash or an unsafe name.
    pub fn new(
        sha256: &str,
        file_name: String,
        taken_at: Option<OffsetDateTime>,
        device: &str,
    ) -> Result<Self, PhotoError> {
        check_hash(sha256)?;
        validate_file_name(&file_name).map_err(|_| PhotoError::BadRequest)?;
        Ok(Self {
            sha256: sha256.to_owned(),
            file_name,
            taken_at,
            device: device.to_owned(),
        })
    }

    /// `YYYY/MM` from the capture date as written by the client, else `unknown-date`.
    fn folders(&self) -> Vec<String> {
        match self.taken_at {
            Some(at) => vec![
                format!("{:04}", at.year()),
                format!("{:02}", u8::from(at.month())),
            ],
            None => vec![UNKNOWN_DATE_FOLDER.to_owned()],
        }
    }
}

/// Faults and pauses injected by the unit tests; nothing in production builds.
#[cfg(test)]
type Hooks = Arc<tests::Hooks>;
#[cfg(not(test))]
#[derive(Clone, Default)]
struct Hooks;

/// The slots of one user: concurrent uploads, and concurrent blocking share operations.
struct UserSlots {
    writes: Arc<Semaphore>,
    ops: Arc<Semaphore>,
}

/// Whether a request waits for a slot that is not free.
///
/// A request whose body has not been read must never wait: under HTTP/2 the streams of a
/// connection share one receive window, so a stream that waits without reading its body
/// stalls the uploads of the same connection that are really being written. Such requests
/// (uploads) are refused at once instead, and the client retries later.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotWait {
    /// Refuse at once with `Unavailable` when no slot is free.
    Never,
    /// Wait for a slot, until the deadline.
    Until(Instant),
}

/// What a blocking share operation holds until its thread really ends.
struct OpSlots {
    _user: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

/// The photo store: validation, per-user slots, timeouts and the storage steps.
pub struct Photos {
    registry: Registry,
    max_photo_bytes: u64,
    max_hashes: usize,
    max_writes_per_user: usize,
    max_share_ops_per_user: usize,
    io_timeout: Duration,
    max_upload: Duration,
    users: Mutex<HashMap<i64, Arc<UserSlots>>>,
    share_ops: Arc<Semaphore>,
    /// Uploads being written, all users together (see `Limits::max_writes`).
    writers: Arc<Semaphore>,
    hooks: Hooks,
}

/// A verified, open share: nothing is read or written without one.
struct Share {
    root: OwnedFd,
}

/// Open the share folder at `path` and check, through that same open handle, that it holds
/// the marker of `user_id`. The handle is the only way the folder is reached afterwards, so
/// a folder swapped in behind the path after this point can neither pass the check for the
/// wrong user nor receive a write.
fn open_verified(path: &Path, user_id: i64, hooks: &Hooks) -> Result<OwnedFd, PhotoError> {
    let root = share_fs::open_root(path).map_err(|err| io_error(&err))?;
    #[cfg(test)]
    hooks.pause(&hooks.after_open, user_id);
    #[cfg(not(test))]
    let _ = hooks;
    verify_share_marker_at(&root, user_id).map_err(|_| {
        tracing::warn!("a share failed its marker check");
        PhotoError::Unavailable
    })?;
    Ok(root)
}

impl Share {
    /// Look the share up for `user_id`, verify its marker and open it. Fails closed.
    fn open(registry: &Registry, user_id: i64, hooks: &Hooks) -> Result<Self, PhotoError> {
        let path = registry
            .share_path_of(user_id)
            .map_err(|_| registry_unavailable())?
            .ok_or(PhotoError::Unavailable)?;
        Ok(Self {
            root: open_verified(Path::new(&path), user_id, hooks)?,
        })
    }

    fn open_for_writing(
        registry: &Registry,
        user_id: i64,
        hooks: &Hooks,
    ) -> Result<Self, PhotoError> {
        let share = Self::open(registry, user_id, hooks)?;
        if share_fs::is_read_only(&share.root).map_err(|err| io_error(&err))? {
            tracing::warn!("a share is read-only");
            return Err(PhotoError::Unavailable);
        }
        Ok(share)
    }
}

enum Chunk {
    Data(Bytes),
    Done,
}

impl Photos {
    #[must_use]
    pub fn new(registry: Registry, limits: &Limits) -> Self {
        Self {
            registry,
            max_photo_bytes: limits.max_photo_bytes,
            max_hashes: limits.max_hashes_per_have,
            max_writes_per_user: limits.max_writes_per_user,
            max_share_ops_per_user: limits.max_share_ops_per_user,
            io_timeout: limits.io_timeout(),
            max_upload: limits.max_upload(),
            users: Mutex::new(HashMap::new()),
            share_ops: Arc::new(Semaphore::new(limits.max_share_ops)),
            writers: Arc::new(Semaphore::new(limits.max_writes)),
            hooks: Default::default(),
        }
    }

    #[must_use]
    pub fn max_hashes(&self) -> usize {
        self.max_hashes
    }

    fn slots(&self, user_id: i64) -> Arc<UserSlots> {
        self.users
            .lock()
            .expect("the slot map is never poisoned: nothing panics while holding it")
            .entry(user_id)
            .or_insert_with(|| {
                Arc::new(UserSlots {
                    writes: Arc::new(Semaphore::new(self.max_writes_per_user)),
                    ops: Arc::new(Semaphore::new(self.max_share_ops_per_user)),
                })
            })
            .clone()
    }

    /// One slot of the user and one of the server, for a blocking share operation.
    async fn op_slots(&self, user_id: i64, wait: SlotWait) -> Result<OpSlots, PhotoError> {
        Ok(OpSlots {
            _user: self.acquire(self.slots(user_id).ops.clone(), wait).await?,
            _global: self.acquire(self.share_ops.clone(), wait).await?,
        })
    }

    /// A permit of `slots`, or `Unavailable` when none is free (by the deadline, when waiting).
    async fn acquire(
        &self,
        slots: Arc<Semaphore>,
        wait: SlotWait,
    ) -> Result<OwnedSemaphorePermit, PhotoError> {
        match wait {
            SlotWait::Never => slots.try_acquire_owned().map_err(|error| match error {
                TryAcquireError::NoPermits => PhotoError::Unavailable,
                TryAcquireError::Closed => PhotoError::Internal,
            }),
            SlotWait::Until(deadline) => timeout_at(deadline, slots.acquire_owned())
                .await
                .map_err(|_| PhotoError::Unavailable)?
                .map_err(|_| PhotoError::Internal),
        }
    }

    /// Run blocking share work off the async threads, bounded by the I/O timeout, which
    /// covers the wait for the slots too. The thread itself cannot be cancelled, so a hung
    /// share keeps its thread, and with it the slots, until the system call returns.
    async fn blocking<T: Send + 'static>(
        &self,
        user_id: i64,
        work: impl FnOnce() -> Result<T, PhotoError> + Send + 'static,
    ) -> Result<T, PhotoError> {
        let deadline = Instant::now() + self.io_timeout;
        self.blocking_until(user_id, SlotWait::Until(deadline), deadline, work)
            .await
    }

    async fn blocking_until<T: Send + 'static>(
        &self,
        user_id: i64,
        wait: SlotWait,
        deadline: Instant,
        work: impl FnOnce() -> Result<T, PhotoError> + Send + 'static,
    ) -> Result<T, PhotoError> {
        let run = async {
            let slots = self.op_slots(user_id, wait).await?;
            let thread = tokio::task::spawn_blocking(move || {
                let _slots = slots;
                work()
            });
            thread.await.unwrap_or(Err(PhotoError::Internal))
        };
        timeout_at(deadline, run).await.unwrap_or_else(|_elapsed| {
            tracing::warn!("share I/O timed out");
            Err(PhotoError::Unavailable)
        })
    }

    /// Which of `hashes` the user does NOT have. A row whose file was deleted by
    /// hand is dropped and the photo reported missing. A share that cannot be
    /// verified is an error, never "missing", so a dropped mount cannot trigger
    /// a mass re-upload.
    ///
    /// # Errors
    ///
    /// `BadRequest` for a bad hash, `TooLarge` for too many hashes, `Unavailable`
    /// when the share is down.
    pub async fn missing(
        &self,
        user_id: i64,
        hashes: Vec<String>,
    ) -> Result<Vec<String>, PhotoError> {
        if hashes.len() > self.max_hashes {
            return Err(PhotoError::TooLarge);
        }
        hashes.iter().try_for_each(|hash| check_hash(hash))?;
        let registry = self.registry.clone();
        let hooks = self.hooks.clone();
        self.blocking(user_id, move || {
            #[cfg(test)]
            hooks.pause(&hooks.before_read, user_id);
            let share = Share::open(&registry, user_id, &hooks)?;
            let mut seen = HashSet::new();
            let unique: Vec<String> = hashes
                .into_iter()
                .filter(|hash| seen.insert(hash.clone()))
                .collect();
            let present = present_flags(&registry, user_id, &share, &unique)?;
            Ok(unique
                .into_iter()
                .zip(present)
                .filter_map(|(hash, here)| (!here).then_some(hash))
                .collect())
        })
        .await
    }

    /// Whether the user has this photo (and its file is really there).
    ///
    /// # Errors
    ///
    /// `BadRequest` for a bad hash; `Unavailable` when the share is down.
    pub async fn has(&self, user_id: i64, sha256: &str) -> Result<bool, PhotoError> {
        let deadline = Instant::now() + self.io_timeout;
        self.has_until(user_id, sha256, SlotWait::Until(deadline), deadline)
            .await
    }

    async fn has_until(
        &self,
        user_id: i64,
        sha256: &str,
        wait: SlotWait,
        deadline: Instant,
    ) -> Result<bool, PhotoError> {
        check_hash(sha256)?;
        let (registry, hash) = (self.registry.clone(), sha256.to_owned());
        let hooks = self.hooks.clone();
        self.blocking_until(user_id, wait, deadline, move || {
            #[cfg(test)]
            hooks.pause(&hooks.before_read, user_id);
            let share = Share::open(&registry, user_id, &hooks)?;
            Ok(present_flags(&registry, user_id, &share, &[hash])?[0])
        })
        .await
    }

    /// Store a photo for `user_id`, streaming `body` to the share.
    ///
    /// `declared_len` is only a shortcut for a refusal; the cap is enforced on the
    /// bytes actually streamed.
    ///
    /// Takes no part in any queue: when the user's write cap, the server-wide write cap or a
    /// share slot has no free place, the upload is refused at once with `Unavailable`, before
    /// `body` is read, so the data of a refused HTTP/2 stream is dropped immediately and
    /// cannot stall the other uploads of its connection. The client retries with backoff.
    ///
    /// # Errors
    ///
    /// See [`PhotoError`]. An error leaves nothing behind, with one exception: a share
    /// that stops answering makes the request time out with `Unavailable` while the blocking
    /// write is still stuck. The client has its 503 by then, but the write is not cancelled
    /// (a thread cannot be): when the share answers again it may still place the file and
    /// record the row, so a retry can find the photo present.
    pub async fn put(
        &self,
        user_id: i64,
        upload: Upload,
        declared_len: Option<u64>,
        mut body: Body,
    ) -> Result<PutOutcome, PhotoError> {
        if declared_len.is_some_and(|len| len > self.max_photo_bytes) {
            return Err(PhotoError::TooLarge);
        }
        // Nothing before the first byte is handled may wait for a slot: the body is still
        // unread, and under HTTP/2 an unread body that waits stalls the other uploads of the
        // connection (see `SlotWait`). So every slot is taken without waiting and a busy
        // server answers `Unavailable` at once; the client retries with backoff. One bound
        // remains, for the existence check itself (the I/O of one share operation).
        let before_writing = Instant::now() + self.io_timeout;
        if self
            .has_until(user_id, &upload.sha256, SlotWait::Never, before_writing)
            .await?
        {
            return Ok(PutOutcome::Existing);
        }
        // The user's own cap first, then the server-wide one.
        let write_slots = (
            self.acquire(self.slots(user_id).writes.clone(), SlotWait::Never)
                .await?,
            self.acquire(self.writers.clone(), SlotWait::Never).await?,
        );
        let op_slots = self.op_slots(user_id, SlotWait::Never).await?;
        let (tx, rx) = mpsc::channel(CHUNKS_IN_FLIGHT);
        let job = WriteJob {
            registry: self.registry.clone(),
            user_id,
            upload,
            hooks: self.hooks.clone(),
        };
        // The slots travel into the blocking thread: a write stuck on a hung mount keeps them.
        let writer = tokio::task::spawn_blocking(move || {
            let _slots = (write_slots, op_slots);
            write_photo(&job, rx)
        });

        // The per-frame timeout alone lets a client that sends one byte just before each
        // timeout keep its writer and share slots for ever, so the whole upload also has a
        // deadline. It is long by design (`max_upload_secs`): a large photo on a slow link must
        // be able to finish, and a minimum transfer rate would reject honest slow clients.
        let deadline = Instant::now() + self.max_upload;
        let mut received = 0u64;
        let streamed = loop {
            // A client that stops sending must not hold the writer's slots for ever: HTTP/2
            // has no idle timeout per stream, only per connection.
            let wait = (Instant::now() + self.io_timeout).min(deadline);
            let frame = match timeout_at(wait, body.frame()).await {
                Err(_elapsed) => break Err(PhotoError::SlowClient),
                Ok(None) => break Ok(()),
                Ok(Some(Ok(frame))) => frame,
                Ok(Some(Err(_))) => break Err(PhotoError::BadRequest),
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if Instant::now() >= deadline {
                break Err(PhotoError::SlowClient);
            }
            received += data.len() as u64;
            if received > self.max_photo_bytes {
                break Err(PhotoError::TooLarge);
            }
            match timeout(self.io_timeout, tx.send(Chunk::Data(data))).await {
                Ok(Ok(())) => {}
                // The writer stopped early; its own error is the answer.
                Ok(Err(_)) => break Ok(()),
                Err(_) => break Err(PhotoError::Unavailable),
            }
        };
        if let Err(error) = streamed {
            // Closing the channel without `Done` makes the writer discard the temporary file.
            drop(tx);
            // A stuck writer is not waited for again: that would double the silence the
            // connection's idle timeout sees. It cleans up once the share answers.
            if error != PhotoError::Unavailable {
                let _ = timeout(self.io_timeout, writer).await;
            }
            return Err(error);
        }
        // One bound for everything after the last byte: handing over the end of the data, fsync,
        // placement, folder syncs and the insert. The writer may have stopped early; its own
        // answer is the result.
        let finish = async {
            let _ = tx.send(Chunk::Done).await;
            drop(tx);
            writer.await
        };
        match timeout(self.io_timeout, finish).await {
            Ok(Ok(result)) => result,
            Ok(Err(_panicked)) => Err(PhotoError::Internal),
            Err(_elapsed) => Err(PhotoError::Unavailable),
        }
    }

    /// Delete the temporary files left by a crash, share by share. Only for start-up,
    /// before the first request. A share that fails its marker check is skipped, and
    /// the server still starts. Returns how many files were removed.
    pub async fn sweep_all(&self) -> usize {
        let registry = self.registry.clone();
        let listing = timeout(
            self.io_timeout,
            tokio::task::spawn_blocking(move || registry.all_shares()),
        )
        .await;
        let Ok(Ok(Ok(shares))) = listing else {
            tracing::warn!("cannot list shares; skipping the temporary file sweep");
            return 0;
        };
        // Waiting for a slot does not count against a share's own time, or healthy shares
        // would be skipped when there are more shares than slots. The wait is bounded all the
        // same, by one I/O timeout per round of shares, so a share stuck for good (it keeps
        // its slot) cannot hold the start-up back for ever.
        let rounds = shares
            .len()
            .div_ceil(self.share_ops.available_permits().max(1));
        let wait_until = Instant::now()
            + self
                .io_timeout
                .saturating_mul(u32::try_from(rounds + 1).unwrap_or(u32::MAX));
        let mut sweeps = JoinSet::new();
        for (user_id, path) in shares {
            // Like every share access: under the user's cap and the server-wide cap, and the
            // thread keeps its slots until it ends.
            let Ok(slots) = self.op_slots(user_id, SlotWait::Until(wait_until)).await else {
                tracing::warn!("a share could not be swept; skipping it");
                continue;
            };
            let (hooks, io_timeout) = (self.hooks.clone(), self.io_timeout);
            sweeps.spawn(async move {
                let sweep = tokio::task::spawn_blocking(move || {
                    let _slots = slots;
                    let root = open_verified(Path::new(&path), user_id, &hooks).ok()?;
                    share_fs::sweep_temp(&root).ok()
                });
                if let Ok(Ok(Some(removed))) = timeout(io_timeout, sweep).await {
                    removed
                } else {
                    tracing::warn!("a share could not be swept; skipping it");
                    0
                }
            });
        }
        let mut removed = 0;
        while let Some(done) = sweeps.join_next().await {
            removed += done.unwrap_or(0);
        }
        tracing::info!(removed, "swept temporary upload files");
        removed
    }
}

/// For each hash, whether its file is really on the share. A row without a file is dropped.
fn present_flags(
    registry: &Registry,
    user_id: i64,
    share: &Share,
    hashes: &[String],
) -> Result<Vec<bool>, PhotoError> {
    let paths = registry
        .photo_paths(user_id, hashes)
        .map_err(|_| registry_unavailable())?;
    hashes
        .iter()
        .zip(paths)
        .map(|(hash, path)| {
            let Some(path) = path else { return Ok(false) };
            if share_fs::is_regular_file(&share.root, &path).map_err(|err| io_error(&err))? {
                return Ok(true);
            }
            // Deleted by hand: forget it, so the client sends it again.
            registry
                .delete_photo(user_id, hash, &path)
                .map_err(|_| registry_unavailable())?;
            Ok(false)
        })
        .collect()
}

struct WriteJob {
    registry: Registry,
    user_id: i64,
    upload: Upload,
    hooks: Hooks,
}

/// Whether `device` still belongs to `user_id` and is allowed right now.
fn still_allowed(registry: &Registry, user_id: i64, device: &str) -> Result<(), PhotoError> {
    match registry.lookup_device(device, unix_now()) {
        Ok(Some(caller)) if caller.user_id() == user_id => Ok(()),
        Ok(_) => Err(PhotoError::Revoked),
        // No answer: do not record anything on a guess.
        Err(_) => Err(PhotoError::Unavailable),
    }
}

/// The blocking half of an upload: stream into a temporary file, check the hash, place the
/// file without replacing anything, then record it. The row comes last, so a row never
/// points at a file that was not placed.
fn write_photo(
    job: &WriteJob,
    mut chunks: mpsc::Receiver<Chunk>,
) -> Result<PutOutcome, PhotoError> {
    use std::io::Write;

    let (registry, user_id, upload) = (&job.registry, job.user_id, &job.upload);
    let share = Share::open_for_writing(registry, user_id, &job.hooks)?;
    let mut temp = TempFile::create(&share.root).map_err(|err| io_error(&err))?;
    let mut hasher = digest::Context::new(&digest::SHA256);
    let mut size = 0u64;
    loop {
        match chunks.blocking_recv() {
            Some(Chunk::Data(data)) => {
                #[cfg(test)]
                job.hooks.run(&job.hooks.before_write)?;
                hasher.update(&data);
                temp.file.write_all(&data).map_err(|err| io_error(&err))?;
                size += data.len() as u64;
            }
            Some(Chunk::Done) => break,
            // The client went away or was refused: the temporary file is dropped.
            None => return Err(PhotoError::BadRequest),
        }
    }
    if hex(hasher.finish().as_ref()) != upload.sha256 {
        return Err(PhotoError::BadRequest);
    }
    temp.file.sync_all().map_err(|err| io_error(&err))?;

    #[cfg(test)]
    job.hooks.run(&job.hooks.before_folders)?;
    // Every level is kept open so each can be synced: a new year folder must survive a crash too.
    let mut chain = vec![share.root.try_clone().map_err(|err| io_error(&err))?];
    let mut rel_path = String::new();
    for part in upload.folders() {
        let parent = chain.last().expect("the chain starts with the share root");
        let next = share_fs::ensure_dir(parent, &part).map_err(|err| io_error(&err))?;
        chain.push(next);
        rel_path.push_str(&part);
        rel_path.push('/');
    }
    let folder = chain.last().expect("the chain is never empty");
    let placed = temp
        .place(folder, &upload.file_name)
        .map_err(|err| match err {
            PlaceError::NameTaken => PhotoError::NameTaken,
            PlaceError::Io(err) => io_error(&err),
        })?;
    rel_path.push_str(&placed);
    if let Err(err) = chain.iter().rev().try_for_each(share_fs::sync_dir) {
        let _ = share_fs::remove_file(folder, &placed);
        return Err(io_error(&err));
    }

    #[cfg(test)]
    let forced = job.hooks.run(&job.hooks.before_insert);
    #[cfg(not(test))]
    let forced = Ok(());
    // The device may have been revoked, or the user disabled, while the body was coming in.
    // The request layer only checked at the start, so check again before anything is recorded.
    let inserted = forced
        .and_then(|()| still_allowed(registry, user_id, &upload.device))
        .and_then(|()| {
            registry
                .insert_photo(
                    user_id,
                    &upload.sha256,
                    &rel_path,
                    i64::try_from(size).map_err(|_| PhotoError::Internal)?,
                    upload.taken_at.map(OffsetDateTime::unix_timestamp),
                    unix_now(),
                )
                .map_err(|_| registry_unavailable())
        });
    match inserted {
        Ok(true) => Ok(PutOutcome::Created),
        // An identical upload won the race: keep its file, drop ours.
        Ok(false) => {
            let _ = share_fs::remove_file(folder, &placed);
            Ok(PutOutcome::Existing)
        }
        Err(err) => {
            let _ = share_fs::remove_file(folder, &placed);
            Err(err)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) type Hook = Arc<dyn Fn() -> Result<(), PhotoError> + Send + Sync>;
    /// A pause that learns which user's share it is about.
    pub(crate) type UserHook = Arc<dyn Fn(i64) + Send + Sync>;

    /// Faults and pauses that real storage cannot be made to produce on demand.
    #[derive(Default)]
    pub(crate) struct Hooks {
        /// Before each chunk is written (disk full, a hung share).
        pub(crate) before_write: Mutex<Option<Hook>>,
        /// After the hash is checked, before any folder is touched.
        pub(crate) before_folders: Mutex<Option<Hook>>,
        /// After the file is placed, before the row is inserted.
        pub(crate) before_insert: Mutex<Option<Hook>>,
        /// At the start of every blocking read of a share (a hung mount).
        pub(crate) before_read: Mutex<Option<UserHook>>,
        /// Between opening a share folder and checking its marker.
        pub(crate) after_open: Mutex<Option<UserHook>>,
    }

    impl Hooks {
        pub(crate) fn run(&self, hook: &Mutex<Option<Hook>>) -> Result<(), PhotoError> {
            // Cloned out of the lock: a hook may block for a long time (or wait for another upload).
            let hook = hook.lock().unwrap().clone();
            hook.map_or(Ok(()), |hook| hook())
        }

        pub(crate) fn set(
            hook: &Mutex<Option<Hook>>,
            action: impl Fn() -> Result<(), PhotoError> + Send + Sync + 'static,
        ) {
            *hook.lock().unwrap() = Some(Arc::new(action));
        }

        pub(crate) fn pause(&self, hook: &Mutex<Option<UserHook>>, user_id: i64) {
            let hook = hook.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook(user_id);
            }
        }

        fn set_for_user(
            hook: &Mutex<Option<UserHook>>,
            action: impl Fn(i64) + Send + Sync + 'static,
        ) {
            *hook.lock().unwrap() = Some(Arc::new(action));
        }
    }

    // ---- storage tests that need faults or pauses only the crate can inject ----

    use crate::{app::DeviceFingerprint, share_marker::write_share_marker};
    use axum::{Router, http::Request};
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::{Path, PathBuf},
        sync::{
            Barrier, Condvar,
            atomic::{AtomicUsize, Ordering},
        },
        time::Instant,
    };
    use tower::ServiceExt;

    /// A gate the test opens by hand: a hook waits on it instead of sleeping for a guessed time.
    #[derive(Clone, Default)]
    struct Latch(Arc<(Mutex<bool>, Condvar)>);

    impl Latch {
        fn wait(&self) {
            let (open, changed) = &*self.0;
            // The long limit only keeps a failed test from hanging for ever.
            let _ = changed
                .wait_timeout_while(open.lock().unwrap(), Duration::from_secs(60), |open| !*open)
                .unwrap();
        }

        fn open(&self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }

    /// Wait until `done` holds, polling; fail after a generous deadline instead of guessing a delay.
    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "gave up waiting for: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    struct Harness {
        _dir: tempfile::TempDir,
        registry: Registry,
        photos: Arc<Photos>,
        alice: i64,
        bob: i64,
        alice_share: PathBuf,
        bob_share: PathBuf,
    }

    fn harness_with(adjust: impl FnOnce(&mut Limits)) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        registry.migrate().unwrap();
        let share = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            let id = registry.insert_user(name, path.to_str().unwrap()).unwrap();
            write_share_marker(&path, id).unwrap();
            (id, path)
        };
        let (alice, alice_share) = share("alice");
        let (bob, bob_share) = share("bob");
        for (fingerprint, user) in [(ALICE_DEVICE, alice), (BOB_DEVICE, bob)] {
            registry
                .insert_device(fingerprint, user, "phone", 0, unix_now() + 1000)
                .unwrap();
        }
        // Generous, so a slow CI machine never turns a normal upload into a timeout; the
        // tests about timeouts shorten it themselves.
        let mut limits = Limits {
            io_timeout_secs: 10,
            ..Limits::default()
        };
        adjust(&mut limits);
        let photos = Arc::new(Photos::new(registry.clone(), &limits));
        Harness {
            _dir: dir,
            registry,
            photos,
            alice,
            bob,
            alice_share,
            bob_share,
        }
    }

    fn harness() -> Harness {
        harness_with(|_| {})
    }

    fn hash_of(bytes: &[u8]) -> String {
        hex(digest::digest(&digest::SHA256, bytes).as_ref())
    }

    /// The devices the harness registers: alice's and bob's phones.
    const ALICE_DEVICE: &str = "aa11";
    const BOB_DEVICE: &str = "bb22";

    fn upload_of(bytes: &[u8], name: &str, device: &str) -> Upload {
        let taken = OffsetDateTime::parse(
            "2024-05-17T10:00:00+02:00",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        Upload::new(&hash_of(bytes), name.to_owned(), Some(taken), device).unwrap()
    }

    async fn put(
        h: &Harness,
        user: i64,
        bytes: &[u8],
        name: &str,
    ) -> Result<PutOutcome, PhotoError> {
        let device = if user == h.bob {
            BOB_DEVICE
        } else {
            ALICE_DEVICE
        };
        h.photos
            .put(
                user,
                upload_of(bytes, name, device),
                None,
                Body::from(bytes.to_vec()),
            )
            .await
    }

    /// Every file and link below `root` (marker excluded), as relative paths.
    fn tree(root: &Path) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    walk(&path, root, out);
                } else {
                    out.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.retain(|p| p != ".burrow-share");
        out.sort();
        out
    }

    fn row_count(h: &Harness, user: i64) -> usize {
        let conn = rusqlite::Connection::open(h._dir.path().join("registry.sqlite")).unwrap();
        conn.query_row(
            "SELECT count(*) FROM photos WHERE user_id = ?1",
            [user],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        .try_into()
        .unwrap()
    }

    #[tokio::test]
    async fn an_upload_is_stored_under_year_and_month_with_its_name() {
        let h = harness();
        assert_eq!(
            put(&h, h.alice, b"one", "IMG 1.jpg").await,
            Ok(PutOutcome::Created)
        );
        assert_eq!(tree(&h.alice_share), ["2024/05/IMG 1.jpg"]);
        assert_eq!(
            std::fs::read(h.alice_share.join("2024/05/IMG 1.jpg")).unwrap(),
            b"one"
        );
        assert_eq!(
            put(&h, h.alice, b"one", "other.jpg").await,
            Ok(PutOutcome::Existing)
        );
        assert_eq!(tree(&h.alice_share), ["2024/05/IMG 1.jpg"]);
    }

    #[tokio::test]
    async fn the_date_folder_follows_the_capture_date_as_written() {
        let h = harness();
        // 23:30 on 31 December in UTC-05:00 is already the next year in UTC; the client's local date wins.
        let at = OffsetDateTime::parse(
            "2023-12-31T23:30:00-05:00",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let bytes = b"late";
        let up = Upload::new(&hash_of(bytes), "a.jpg".into(), Some(at), ALICE_DEVICE).unwrap();
        h.photos
            .put(h.alice, up, None, Body::from(bytes.to_vec()))
            .await
            .unwrap();
        let none = Upload::new(&hash_of(b"nodate"), "b.jpg".into(), None, ALICE_DEVICE).unwrap();
        h.photos
            .put(h.alice, none, None, Body::from(b"nodate".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            tree(&h.alice_share),
            ["2023/12/a.jpg", "unknown-date/b.jpg"]
        );
    }

    #[tokio::test]
    async fn the_same_photo_uploaded_at_the_same_moment_leaves_one_file_and_one_row() {
        let h = harness();
        // Both uploads are held after hashing until the other one arrives, so both place a
        // file before either inserts its row: the loser must remove its own file.
        let barrier = Arc::new(Barrier::new(2));
        let gate = barrier.clone();
        Hooks::set(&h.photos.hooks.before_folders, move || {
            gate.wait();
            Ok(())
        });
        let (a, b) = tokio::join!(
            put(&h, h.alice, b"same", "x.jpg"),
            put(&h, h.alice, b"same", "y.jpg"),
        );
        let mut outcomes = [a.unwrap(), b.unwrap()];
        outcomes.sort_by_key(|o| *o == PutOutcome::Existing);
        assert_eq!(outcomes, [PutOutcome::Created, PutOutcome::Existing]);
        assert_eq!(tree(&h.alice_share).len(), 1, "{:?}", tree(&h.alice_share));
        assert_eq!(row_count(&h, h.alice), 1);
        let kept = tree(&h.alice_share).remove(0);
        let recorded = h
            .registry
            .photo_paths(h.alice, &[hash_of(b"same")])
            .unwrap()[0]
            .clone()
            .unwrap();
        assert_eq!(
            recorded, kept,
            "the row must point at the file that is left"
        );
    }

    #[tokio::test]
    async fn different_photos_with_the_same_name_uploaded_together_both_survive() {
        let h = harness();
        let barrier = Arc::new(Barrier::new(2));
        let gate = barrier.clone();
        Hooks::set(&h.photos.hooks.before_folders, move || {
            gate.wait();
            Ok(())
        });
        let (a, b) = tokio::join!(
            put(&h, h.alice, b"first", "same.jpg"),
            put(&h, h.alice, b"second", "same.jpg"),
        );
        assert_eq!((a, b), (Ok(PutOutcome::Created), Ok(PutOutcome::Created)));
        assert_eq!(
            tree(&h.alice_share),
            ["2024/05/same (2).jpg", "2024/05/same.jpg"]
        );
        let mut contents: Vec<Vec<u8>> = tree(&h.alice_share)
            .iter()
            .map(|p| std::fs::read(h.alice_share.join(p)).unwrap())
            .collect();
        contents.sort();
        assert_eq!(contents, [b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(row_count(&h, h.alice), 2);
    }

    #[tokio::test]
    async fn a_failure_between_placing_and_recording_leaves_no_row_and_no_file() {
        let h = harness();
        Hooks::set(&h.photos.hooks.before_insert, || Err(PhotoError::Internal));
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Err(PhotoError::Internal)
        );
        assert_eq!(row_count(&h, h.alice), 0);
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
        // Once storage works again the retry succeeds under the original name.
        *h.photos.hooks.before_insert.lock().unwrap() = None;
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Ok(PutOutcome::Created)
        );
        assert_eq!(tree(&h.alice_share), ["2024/05/x.jpg"]);
    }

    #[tokio::test]
    async fn disk_full_is_507_and_leaves_no_temporary_file() {
        let h = harness();
        Hooks::set(&h.photos.hooks.before_write, || {
            Err(io_error(&io::Error::from_raw_os_error(
                Errno::NOSPC.raw_os_error(),
            )))
        });
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Err(PhotoError::DiskFull)
        );
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
        assert_eq!(row_count(&h, h.alice), 0);
    }

    #[test]
    fn out_of_space_errors_map_to_disk_full_and_everything_else_to_unavailable() {
        for errno in [Errno::NOSPC, Errno::DQUOT] {
            assert_eq!(
                io_error(&io::Error::from_raw_os_error(errno.raw_os_error())),
                PhotoError::DiskFull
            );
        }
        for errno in [
            Errno::ROFS,
            Errno::IO,
            Errno::XDEV,
            Errno::LOOP,
            Errno::ACCESS,
        ] {
            assert_eq!(
                io_error(&io::Error::from_raw_os_error(errno.raw_os_error())),
                PhotoError::Unavailable
            );
        }
    }

    #[tokio::test]
    async fn a_folder_swapped_for_a_link_between_hashing_and_placing_is_not_followed() {
        let h = harness();
        let outside = tempfile::tempdir().unwrap();
        let share = h.alice_share.clone();
        let target = outside.path().to_owned();
        // The year folder is a real one when the upload starts and a link by the time files are placed.
        std::fs::create_dir_all(share.join("2024/05")).unwrap();
        Hooks::set(&h.photos.hooks.before_folders, move || {
            std::fs::rename(share.join("2024"), share.join("moved")).unwrap();
            symlink(&target, share.join("2024")).unwrap();
            Ok(())
        });
        let result = put(&h, h.alice, b"data", "x.jpg").await;
        assert_eq!(result, Err(PhotoError::Unavailable));
        assert!(
            std::fs::read_dir(outside.path()).unwrap().next().is_none(),
            "a write went through the link"
        );
        assert_eq!(row_count(&h, h.alice), 0);
        assert!(!tree(&h.alice_share).iter().any(|p| p.ends_with("x.jpg")));
    }

    #[tokio::test]
    async fn a_folder_swapped_behind_the_path_after_the_share_is_opened_gets_nothing() {
        for swap in ["another users folder", "a link to a folder outside"] {
            let h = harness();
            let outside = tempfile::tempdir().unwrap();
            let (share, moved) = (h.alice_share.clone(), h._dir.path().join("moved"));
            let (target, bob) = (outside.path().to_owned(), h.bob);
            // By the time folders are touched, the path leads somewhere else: a folder that
            // carries another user's marker, or a link out of the share area.
            Hooks::set(&h.photos.hooks.before_folders, move || {
                std::fs::rename(&share, &moved).unwrap();
                if swap == "another users folder" {
                    std::fs::create_dir(&share).unwrap();
                    std::fs::write(share.join(".burrow-share"), bob.to_string()).unwrap();
                } else {
                    symlink(&target, &share).unwrap();
                }
                Ok(())
            });
            // The folder that was opened and verified is the one that receives the photo.
            assert_eq!(
                put(&h, h.alice, b"data", "x.jpg").await,
                Ok(PutOutcome::Created),
                "{swap}"
            );
            let kept = h._dir.path().join("moved/2024/05/x.jpg");
            assert_eq!(std::fs::read(kept).unwrap(), b"data", "{swap}");
            assert!(
                std::fs::read_dir(outside.path()).unwrap().next().is_none(),
                "{swap}: a write went to the folder behind the path"
            );
            if swap == "another users folder" {
                assert!(
                    tree(&h.alice_share).is_empty(),
                    "{:?}",
                    tree(&h.alice_share)
                );
            }
        }
    }

    #[tokio::test]
    async fn links_in_the_way_are_never_followed() {
        for link_at in ["2024", "2024/05", ".burrow-tmp"] {
            let h = harness();
            let outside = tempfile::tempdir().unwrap();
            let link = h.alice_share.join(link_at);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(outside.path(), &link).unwrap();
            assert_eq!(
                put(&h, h.alice, b"data", "x.jpg").await,
                Err(PhotoError::Unavailable),
                "{link_at}"
            );
            assert!(
                std::fs::read_dir(outside.path()).unwrap().next().is_none(),
                "{link_at}: write went through"
            );
            assert_eq!(row_count(&h, h.alice), 0);
        }
    }

    #[tokio::test]
    async fn a_link_with_the_photos_name_is_never_replaced_or_followed() {
        let h = harness();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        std::fs::create_dir_all(h.alice_share.join("2024/05")).unwrap();
        symlink(&victim, h.alice_share.join("2024/05/x.jpg")).unwrap();
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Ok(PutOutcome::Created)
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert_eq!(
            std::fs::read(h.alice_share.join("2024/05/x (2).jpg")).unwrap(),
            b"data"
        );
        // A link is not a photo: it does not count as the stored file.
        symlink(&victim, h.alice_share.join("2024/05/ghost.jpg")).unwrap();
        let ghost = hash_of(b"ghost");
        h.registry
            .insert_photo(h.alice, &ghost, "2024/05/ghost.jpg", 1, None, 0)
            .unwrap();
        assert!(!h.photos.has(h.alice, &ghost).await.unwrap());
    }

    #[tokio::test]
    async fn a_missing_wrong_or_unmounted_marker_fails_closed_and_writes_nothing() {
        for case in ["missing", "wrong", "unmounted"] {
            let h = harness();
            let marker = h.alice_share.join(".burrow-share");
            match case {
                "missing" => std::fs::remove_file(&marker).unwrap(),
                "wrong" => std::fs::write(&marker, h.bob.to_string()).unwrap(),
                _ => {
                    std::fs::remove_dir_all(&h.alice_share).unwrap();
                    std::fs::create_dir(&h.alice_share).unwrap(); // the empty mount point
                }
            }
            assert_eq!(
                put(&h, h.alice, b"data", "x.jpg").await,
                Err(PhotoError::Unavailable),
                "{case}"
            );
            assert_eq!(
                h.photos.has(h.alice, &hash_of(b"data")).await,
                Err(PhotoError::Unavailable)
            );
            assert_eq!(
                h.photos.missing(h.alice, vec![hash_of(b"data")]).await,
                Err(PhotoError::Unavailable)
            );
            let entries: Vec<_> = std::fs::read_dir(&h.alice_share)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert!(
                entries.iter().all(|n| n == ".burrow-share"),
                "{case}: {entries:?}"
            );
            // Another user is not affected.
            assert_eq!(
                put(&h, h.bob, b"data", "x.jpg").await,
                Ok(PutOutcome::Created)
            );
        }
    }

    #[tokio::test]
    async fn a_down_share_never_drops_rows_so_a_remount_loses_nothing() {
        let h = harness();
        put(&h, h.alice, b"data", "x.jpg").await.unwrap();
        let marker = h.alice_share.join(".burrow-share");
        let kept = std::fs::read(&marker).unwrap();
        std::fs::remove_file(&marker).unwrap();
        assert_eq!(
            h.photos.has(h.alice, &hash_of(b"data")).await,
            Err(PhotoError::Unavailable)
        );
        assert_eq!(row_count(&h, h.alice), 1);
        std::fs::write(&marker, kept).unwrap();
        assert_eq!(h.photos.has(h.alice, &hash_of(b"data")).await, Ok(true));
    }

    #[tokio::test]
    async fn a_missing_user_or_share_row_is_unavailable() {
        let h = harness();
        assert_eq!(
            h.photos.has(999, &hash_of(b"x")).await,
            Err(PhotoError::Unavailable)
        );
    }

    #[tokio::test]
    async fn a_read_only_share_is_unavailable_and_nothing_is_created() {
        if rustix::process::geteuid().is_root() {
            return; // root ignores permission bits
        }
        let h = harness();
        std::fs::set_permissions(&h.alice_share, std::fs::Permissions::from_mode(0o550)).unwrap();
        let result = put(&h, h.alice, b"data", "x.jpg").await;
        std::fs::set_permissions(&h.alice_share, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(result, Err(PhotoError::Unavailable));
        assert!(tree(&h.alice_share).is_empty());
        assert!(!h.alice_share.join(".burrow-tmp").exists());
    }

    #[tokio::test]
    async fn a_hash_mismatch_is_refused_and_cleaned_up() {
        let h = harness();
        let up = Upload::new(&hash_of(b"expected"), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        let result = h
            .photos
            .put(h.alice, up, None, Body::from(b"different".to_vec()))
            .await;
        assert_eq!(result, Err(PhotoError::BadRequest));
        assert!(tree(&h.alice_share).is_empty());
        assert_eq!(row_count(&h, h.alice), 0);
    }

    #[tokio::test]
    async fn an_oversize_stream_is_refused_whatever_it_declares_and_cleaned_up() {
        let h = harness_with(|l| l.max_photo_bytes = 10);
        let big = vec![7u8; 11];
        let up = Upload::new(&hash_of(&big), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        // Lying about the length: the streamed bytes are what counts.
        let result = h
            .photos
            .put(h.alice, up, Some(3), Body::from(big.clone()))
            .await;
        assert_eq!(result, Err(PhotoError::TooLarge));
        assert!(tree(&h.alice_share).is_empty());
        let up = Upload::new(&hash_of(&big), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        assert_eq!(
            h.photos.put(h.alice, up, Some(11), Body::empty()).await,
            Err(PhotoError::TooLarge)
        );
        // Exactly at the cap is fine.
        let exact = vec![7u8; 10];
        let up = Upload::new(&hash_of(&exact), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        assert_eq!(
            h.photos.put(h.alice, up, Some(10), Body::from(exact)).await,
            Ok(PutOutcome::Created)
        );
    }

    #[tokio::test]
    async fn a_body_that_fails_midway_leaves_nothing() {
        let h = harness();
        let stream = Body::new(BrokenBody(false));
        let up = Upload::new(&hash_of(b"abc"), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        let result = h.photos.put(h.alice, up, None, stream).await;
        assert_eq!(result, Err(PhotoError::BadRequest));
        assert!(tree(&h.alice_share).is_empty());
    }

    /// A body that yields some bytes and then a transport error.
    struct BrokenBody(bool);

    impl axum::body::HttpBody for BrokenBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, io::Error>>> {
            let reset = std::mem::replace(&mut self.0, true);
            std::task::Poll::Ready(Some(if reset {
                Err(io::Error::other("connection reset"))
            } else {
                Ok(hyper::body::Frame::data(Bytes::from_static(b"ab")))
            }))
        }
    }

    /// A body of `count` chunks of 1 KiB, to keep the writer busy across many messages.
    struct ManyChunks(usize);

    impl axum::body::HttpBody for ManyChunks {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, io::Error>>> {
            std::task::Poll::Ready((self.0 > 0).then(|| {
                self.0 -= 1;
                Ok(hyper::body::Frame::data(Bytes::from(vec![1u8; 1024])))
            }))
        }
    }

    #[tokio::test]
    async fn a_writer_that_fails_early_ends_a_long_upload_with_its_own_error() {
        let h = harness();
        Hooks::set(&h.photos.hooks.before_write, || {
            Err(io_error(&io::Error::from_raw_os_error(
                Errno::NOSPC.raw_os_error(),
            )))
        });
        let up = Upload::new(&hash_of(b"whatever"), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        let result = h
            .photos
            .put(h.alice, up, None, Body::new(ManyChunks(200)))
            .await;
        assert_eq!(result, Err(PhotoError::DiskFull));
        assert!(tree(&h.alice_share).is_empty());
    }

    #[tokio::test]
    async fn a_share_that_stops_accepting_data_makes_the_upload_time_out_and_clean_up() {
        let h = harness_with(|l| l.io_timeout_secs = 1);
        let latch = Latch::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let stuck = latch.clone();
        Hooks::set(&h.photos.hooks.before_write, move || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                stuck.wait();
            }
            Ok(())
        });
        let up = Upload::new(&hash_of(b"whatever"), "x.jpg".into(), None, ALICE_DEVICE).unwrap();
        // The answer comes while the write is still stuck: the upload does not wait for it.
        let result = h
            .photos
            .put(h.alice, up, None, Body::new(ManyChunks(200)))
            .await;
        assert_eq!(result, Err(PhotoError::Unavailable));
        assert!(
            !tree(&h.alice_share).is_empty(),
            "the temporary file is still there while the write is stuck"
        );
        // Once the stuck write returns, the writer sees the closed channel and drops its temporary file.
        latch.open();
        eventually("the temporary file is removed", || {
            tree(&h.alice_share).is_empty()
        })
        .await;
    }

    #[tokio::test]
    async fn running_out_of_numbered_names_is_a_conflict_and_leaves_nothing() {
        let h = harness();
        let folder = h.alice_share.join("2024/05");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("x.jpg"), b"").unwrap();
        for n in 2..=crate::names::MAX_SUFFIX {
            std::fs::write(folder.join(crate::names::with_suffix("x.jpg", n)), b"").unwrap();
        }
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Err(PhotoError::NameTaken)
        );
        assert_eq!(row_count(&h, h.alice), 0);
        assert_eq!(
            std::fs::read_dir(h.alice_share.join(".burrow-tmp"))
                .unwrap()
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn a_hung_share_times_out_and_keeps_the_users_write_slot_busy() {
        let h = harness_with(|l| {
            l.max_writes_per_user = 1;
            l.io_timeout_secs = 1;
        });
        let latch = Latch::default();
        let hang = Arc::new(AtomicUsize::new(0));
        let (counter, stuck) = (hang.clone(), latch.clone());
        Hooks::set(&h.photos.hooks.before_write, move || {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                stuck.wait();
            }
            Ok(())
        });
        // The first upload hangs inside the share: it is answered 503 after the I/O timeout,
        // while the write is still stuck.
        assert_eq!(
            put(&h, h.alice, b"one", "a.jpg").await,
            Err(PhotoError::Unavailable)
        );
        // Its thread still holds the only slot, so the same user's next upload is refused at once...
        assert_eq!(
            put(&h, h.alice, b"two", "b.jpg").await,
            Err(PhotoError::Unavailable)
        );
        // ...while another user is unaffected.
        assert_eq!(
            put(&h, h.bob, b"two", "b.jpg").await,
            Ok(PutOutcome::Created)
        );
        // When the stuck call returns it finishes the job (the client was told 503 and will
        // retry, which then finds the photo present) and the slot is released.
        latch.open();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match put(&h, h.alice, b"one", "a.jpg").await {
                Err(PhotoError::Unavailable) => {
                    assert!(Instant::now() < deadline, "the slot was never released");
                }
                other => {
                    assert_eq!(other, Ok(PutOutcome::Existing));
                    break;
                }
            }
        }
        assert_eq!(
            put(&h, h.alice, b"three", "c.jpg").await,
            Ok(PutOutcome::Created)
        );
        assert_eq!(tree(&h.alice_share), ["2024/05/a.jpg", "2024/05/c.jpg"]);
    }

    // ---- slow clients, writer caps and revocation during an upload ----

    /// A body the test feeds chunk by chunk through a channel: it ends when every sender is
    /// dropped and stalls (no data, no end) while a sender is alive and silent.
    struct Trickle(mpsc::Receiver<Bytes>);

    impl axum::body::HttpBody for Trickle {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, io::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|chunk| chunk.map(|bytes| Ok(hyper::body::Frame::data(bytes))))
        }
    }

    type UploadTask = tokio::task::JoinHandle<Result<PutOutcome, PhotoError>>;

    /// Start an upload of `bytes` whose body the test feeds through the returned sender.
    fn start_trickling_upload(
        h: &Harness,
        user: i64,
        bytes: &[u8],
        name: &str,
    ) -> (mpsc::Sender<Bytes>, UploadTask) {
        let (tx, rx) = mpsc::channel(4);
        let device = if user == h.bob {
            BOB_DEVICE
        } else {
            ALICE_DEVICE
        };
        let (photos, upload) = (h.photos.clone(), upload_of(bytes, name, device));
        let task =
            tokio::spawn(
                async move { photos.put(user, upload, None, Body::new(Trickle(rx))).await },
            );
        (tx, task)
    }

    /// Send `bytes` one byte at a time, `gap` apart, then end the body.
    fn feed_slowly(
        tx: mpsc::Sender<Bytes>,
        bytes: Vec<u8>,
        gap: Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            for byte in bytes {
                tx.send(Bytes::from(vec![byte])).await.unwrap();
                tokio::time::sleep(gap).await;
            }
        })
    }

    /// Count the chunks that reach a writer thread.
    fn count_written_chunks(h: &Harness) -> Arc<AtomicUsize> {
        let counter = Arc::new(AtomicUsize::new(0));
        let hook_counter = counter.clone();
        Hooks::set(&h.photos.hooks.before_write, move || {
            hook_counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        counter
    }

    #[tokio::test]
    async fn a_writer_waiting_for_its_client_holds_a_global_share_slot() {
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_share_ops = 1;
        });
        let (app, written) = (app_of(&h), count_written_chunks(&h));
        let bytes = b"0123456789".to_vec();
        let (tx, upload) = start_trickling_upload(&h, h.alice, &bytes, "a.jpg");
        // A byte every 200 ms: slower than a disk, faster than the I/O timeout.
        let feeder = feed_slowly(tx, bytes, Duration::from_millis(200));
        eventually("the writer got its first chunk", || {
            written.load(Ordering::SeqCst) >= 1
        })
        .await;

        // The writer thread sits waiting for the next chunk and keeps the only global slot, so
        // a read of another user is refused: this is what the separate writer cap protects.
        let uri = format!("/v1/photos/{}", hash_of(b"x"));
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 503);

        feeder.await.unwrap();
        assert_eq!(upload.await.unwrap(), Ok(PutOutcome::Created));
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 404);
    }

    #[tokio::test]
    async fn a_client_that_stops_sending_is_answered_408_and_gives_back_its_slots() {
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_writes_per_user = 1;
            l.max_writes = 1;
            l.max_share_ops = 2;
            l.max_share_ops_per_user = 2;
        });
        // The sender stays alive and silent: the stream is stalled, not finished.
        let (stalled, upload) = start_trickling_upload(&h, h.alice, b"never sent", "a.jpg");
        let started = Instant::now();
        assert_eq!(upload.await.unwrap(), Err(PhotoError::SlowClient));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
        // Every slot came back: the next upload goes through at once.
        assert_eq!(
            put(&h, h.alice, b"next", "n.jpg").await,
            Ok(PutOutcome::Created)
        );
        drop(stalled);
    }

    #[tokio::test]
    async fn a_client_trickling_bytes_is_cut_off_at_the_total_upload_deadline() {
        let h = harness_with(|l| {
            l.io_timeout_secs = 10;
            l.max_upload_secs = 1;
            l.max_writes_per_user = 1;
            l.max_writes = 1;
            l.max_share_ops = 2;
            l.max_share_ops_per_user = 2;
        });
        let written = count_written_chunks(&h);
        // A byte every 200 ms never trips the 10 s silence timeout, but never finishes either.
        let bytes = vec![b'x'; 1000];
        let (tx, upload) = start_trickling_upload(&h, h.alice, &bytes, "a.jpg");
        let feeder = feed_slowly(tx, bytes, Duration::from_millis(200));
        let started = Instant::now();
        assert_eq!(upload.await.unwrap(), Err(PhotoError::SlowClient));
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(1) && took < Duration::from_secs(5),
            "{took:?}"
        );
        assert!(
            written.load(Ordering::SeqCst) >= 1,
            "the upload really started"
        );
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
        // Every slot came back: the next upload goes through at once.
        assert_eq!(
            put(&h, h.alice, b"next", "n.jpg").await,
            Ok(PutOutcome::Created)
        );
        feeder.abort();
    }

    /// How long a refusal for lack of a slot may take. Far below `io_timeout_secs` (10 s in the
    /// harness), so a refusal that waited for a slot would fail the tests below.
    const REFUSED_AT_ONCE: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn the_global_write_cap_refuses_the_extra_uploader_at_once_while_reads_still_work() {
        let h = harness_with(|l| {
            l.max_writes = 1;
        });
        let (app, written) = (app_of(&h), count_written_chunks(&h));
        let bytes = b"0123456789".to_vec();
        let (tx, alice_upload) = start_trickling_upload(&h, h.alice, &bytes, "a.jpg");
        let feeder = feed_slowly(tx, bytes, Duration::from_millis(250));
        eventually("alice's writer is running", || {
            written.load(Ordering::SeqCst) >= 1
        })
        .await;

        // Bob has slots of his own, but the server-wide writer cap is taken: he is refused
        // without waiting for it, so his body is never left unread behind a wait.
        let started = Instant::now();
        assert_eq!(
            put(&h, h.bob, b"bobs photo", "b.jpg").await,
            Err(PhotoError::Unavailable)
        );
        assert!(
            started.elapsed() < REFUSED_AT_ONCE,
            "{:?}",
            started.elapsed()
        );
        // Reads are not affected by the writer cap.
        let uri = format!("/v1/photos/{}", hash_of(b"x"));
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 404);
        assert_eq!(call(&app, "aa11", "GET", "/v1/whoami").await, 200);

        feeder.await.unwrap();
        assert_eq!(alice_upload.await.unwrap(), Ok(PutOutcome::Created));
        assert_eq!(
            put(&h, h.bob, b"bobs photo", "b.jpg").await,
            Ok(PutOutcome::Created)
        );
    }

    #[tokio::test]
    async fn an_upload_over_the_users_write_cap_is_refused_at_once() {
        let h = harness_with(|l| {
            l.max_writes_per_user = 1;
        });
        let written = count_written_chunks(&h);
        let bytes = b"0123456789".to_vec();
        let (tx, first) = start_trickling_upload(&h, h.alice, &bytes, "a.jpg");
        let feeder = feed_slowly(tx, bytes, Duration::from_millis(250));
        eventually("alice's writer is running", || {
            written.load(Ordering::SeqCst) >= 1
        })
        .await;

        let started = Instant::now();
        assert_eq!(
            put(&h, h.alice, b"second", "b.jpg").await,
            Err(PhotoError::Unavailable)
        );
        assert!(
            started.elapsed() < REFUSED_AT_ONCE,
            "{:?}",
            started.elapsed()
        );

        feeder.await.unwrap();
        assert_eq!(first.await.unwrap(), Ok(PutOutcome::Created));
        // The refusal left nothing behind and the slot is free again.
        assert_eq!(
            put(&h, h.alice, b"second", "b.jpg").await,
            Ok(PutOutcome::Created)
        );
    }

    #[tokio::test]
    async fn an_upload_finding_no_share_slot_free_is_refused_at_once() {
        let h = harness_with(|l| {
            l.max_share_ops_per_user = 1;
        });
        let (app, latch) = (app_of(&h), Latch::default());
        let entered = hang_alices_reads(&h, &latch);
        let uri = format!("/v1/photos/{}", hash_of(b"x"));
        let hung = start_hung_heads(&app, &uri, 1);
        eventually("the read reached the share", || {
            entered.load(Ordering::SeqCst) == 1
        })
        .await;

        // The only share slot of alice is held by a hung read. Her upload must not wait for it
        // (its body would sit unread meanwhile): it is refused straight away.
        let started = Instant::now();
        assert_eq!(
            put(&h, h.alice, b"one", "a.jpg").await,
            Err(PhotoError::Unavailable)
        );
        assert!(
            started.elapsed() < REFUSED_AT_ONCE,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(entered.load(Ordering::SeqCst), 1, "the upload got through");

        latch.open();
        for request in hung {
            assert_eq!(request.await.unwrap(), 404);
        }
    }

    #[tokio::test]
    async fn a_device_revoked_or_a_user_disabled_during_an_upload_stores_nothing() {
        for case in ["device revoked", "user disabled"] {
            let h = harness();
            let written = count_written_chunks(&h);
            let (tx, upload) = start_trickling_upload(&h, h.alice, b"abcd", "a.jpg");
            tx.send(Bytes::from_static(b"ab")).await.unwrap();
            eventually("the writer got the first chunk", || {
                written.load(Ordering::SeqCst) >= 1
            })
            .await;
            // The access is withdrawn after the upload began and before its last byte.
            if case == "device revoked" {
                h.registry.revoke_device(ALICE_DEVICE, 1).unwrap();
            } else {
                h.registry.disable_user(h.alice, 1).unwrap();
            }
            tx.send(Bytes::from_static(b"cd")).await.unwrap();
            drop(tx);
            assert_eq!(upload.await.unwrap(), Err(PhotoError::Revoked), "{case}");
            assert!(
                tree(&h.alice_share).is_empty(),
                "{case}: {:?}",
                tree(&h.alice_share)
            );
            assert_eq!(row_count(&h, h.alice), 0, "{case}");
        }
    }

    #[tokio::test]
    async fn a_registry_that_cannot_answer_at_the_end_of_an_upload_stores_nothing() {
        let h = harness();
        // The check just before the insert cannot ask a registry that is gone.
        let registry_file = h._dir.path().join("registry.sqlite");
        Hooks::set(&h.photos.hooks.before_insert, move || {
            std::fs::rename(&registry_file, registry_file.with_extension("gone")).unwrap();
            Ok(())
        });
        let result = put(&h, h.alice, b"data", "x.jpg").await;
        assert_eq!(result, Err(PhotoError::Unavailable));
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
    }

    #[tokio::test]
    async fn a_registry_that_is_gone_is_unavailable_never_an_internal_error() {
        // The registry layer answers 503 for an outage, so the photo routes must too (still
        // refusing: fail closed). Each call below asks the registry for the user's share.
        let h = harness();
        let registry_file = h._dir.path().join("registry.sqlite");
        std::fs::rename(&registry_file, registry_file.with_extension("gone")).unwrap();
        assert_eq!(
            h.photos.has(h.alice, &hash_of(b"data")).await,
            Err(PhotoError::Unavailable)
        );
        assert_eq!(
            h.photos.missing(h.alice, vec![hash_of(b"data")]).await,
            Err(PhotoError::Unavailable)
        );
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Err(PhotoError::Unavailable)
        );
    }

    /// Make the registry readable but not writable, so lookups still work and writes fail.
    fn make_registry_read_only(h: &Harness) {
        use std::os::unix::fs::PermissionsExt;
        let file = h._dir.path().join("registry.sqlite");
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    #[tokio::test]
    async fn a_registry_that_refuses_writes_makes_a_recording_failure_unavailable() {
        let h = harness();
        let registry_file = h._dir.path().join("registry.sqlite");
        Hooks::set(&h.photos.hooks.before_insert, move || {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&registry_file, std::fs::Permissions::from_mode(0o400))
                .unwrap();
            Ok(())
        });
        assert_eq!(
            put(&h, h.alice, b"data", "x.jpg").await,
            Err(PhotoError::Unavailable)
        );
        assert_eq!(row_count(&h, h.alice), 0);
        assert!(
            tree(&h.alice_share).is_empty(),
            "{:?}",
            tree(&h.alice_share)
        );
    }

    #[tokio::test]
    async fn forgetting_a_vanished_photo_that_the_registry_cannot_record_is_unavailable() {
        let h = harness();
        put(&h, h.alice, b"data", "x.jpg").await.unwrap();
        std::fs::remove_file(h.alice_share.join("2024/05/x.jpg")).unwrap();
        make_registry_read_only(&h);
        assert_eq!(
            h.photos.has(h.alice, &hash_of(b"data")).await,
            Err(PhotoError::Unavailable)
        );
    }

    #[tokio::test]
    async fn an_upload_for_a_device_of_another_user_is_refused_as_revoked() {
        let h = harness();
        let upload = Upload::new(&hash_of(b"data"), "x.jpg".into(), None, BOB_DEVICE).unwrap();
        let result = h
            .photos
            .put(h.alice, upload, None, Body::from(b"data".to_vec()))
            .await;
        assert_eq!(result, Err(PhotoError::Revoked));
        assert!(tree(&h.alice_share).is_empty());
    }

    /// Stands in for a slow share open. The hook runs on a blocking thread, never on the runtime.
    fn slow_open() {
        std::thread::sleep(Duration::from_millis(700));
    }

    #[tokio::test]
    async fn the_startup_sweep_waits_for_a_slot_without_spending_the_shares_own_timeout() {
        // Two shares, one slot, and each share takes 700 ms to open: the second one only gets
        // the slot after 700 ms, which must not eat into its own 1 s.
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_share_ops = 1;
        });
        for share in [&h.alice_share, &h.bob_share] {
            let tmp = share.join(".burrow-tmp");
            std::fs::create_dir(&tmp).unwrap();
            std::fs::write(tmp.join("left-over"), b"x").unwrap();
        }
        Hooks::set_for_user(&h.photos.hooks.after_open, |_| slow_open());
        assert_eq!(h.photos.sweep_all().await, 2);
        assert!(tree(&h.alice_share).is_empty() && tree(&h.bob_share).is_empty());
    }

    // ---- bounds on blocking share access ----

    /// The whole application over `h`: alice's device is `aa11`, bob's is `bb22`.
    fn app_of(h: &Harness) -> Router {
        crate::app::router(h.registry.clone(), h.photos.clone())
    }

    async fn call(app: &Router, device: &str, method: &str, uri: &str) -> u16 {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(DeviceFingerprint(device.to_owned()));
        app.clone()
            .oneshot(request)
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// Make every read of alice's share hang until the latch opens; returns how many reached the share.
    fn hang_alices_reads(h: &Harness, latch: &Latch) -> Arc<AtomicUsize> {
        let (entered, stuck, alice) = (Arc::new(AtomicUsize::new(0)), latch.clone(), h.alice);
        let counter = entered.clone();
        Hooks::set_for_user(&h.photos.hooks.before_read, move |user| {
            if user == alice {
                counter.fetch_add(1, Ordering::SeqCst);
                stuck.wait();
            }
        });
        entered
    }

    fn start_hung_heads(
        app: &Router,
        uri: &str,
        count: usize,
    ) -> Vec<tokio::task::JoinHandle<u16>> {
        (0..count)
            .map(|_| {
                let (app, uri) = (app.clone(), uri.to_owned());
                tokio::spawn(async move { call(&app, "aa11", "HEAD", &uri).await })
            })
            .collect()
    }

    #[tokio::test]
    async fn hung_reads_fill_the_users_slots_and_the_next_request_never_reaches_the_share() {
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_share_ops_per_user = 2;
        });
        put(&h, h.bob, b"x", "x.jpg").await.unwrap();
        let (app, latch) = (app_of(&h), Latch::default());
        let entered = hang_alices_reads(&h, &latch);
        let uri = format!("/v1/photos/{}", hash_of(b"x"));

        let hung = start_hung_heads(&app, &uri, 2);
        eventually("both reads reached the share", || {
            entered.load(Ordering::SeqCst) == 2
        })
        .await;
        for request in hung {
            assert_eq!(request.await.unwrap(), 503);
        }

        // Both threads are still stuck in the share and keep both slots: one more request is
        // refused after the wait for a slot, without another thread being spawned.
        let started = Instant::now();
        assert_eq!(call(&app, "aa11", "HEAD", &uri).await, 503);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            entered.load(Ordering::SeqCst),
            2,
            "a third read got through"
        );

        // Another user is served, and so is the registry layer of the hung user. The fast
        // `whoami` bounds a hung read path only because the global cap (default 64) is far
        // below the blocking pool size, which `Config` enforces.
        let started = Instant::now();
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 200);
        assert_eq!(call(&app, "aa11", "GET", "/v1/whoami").await, 200);
        assert!(started.elapsed() < Duration::from_secs(1));

        // Once the share answers again the slots come back.
        latch.open();
        let alice_again = || call(&app, "aa11", "HEAD", &uri);
        let deadline = Instant::now() + Duration::from_secs(30);
        while alice_again().await != 404 {
            assert!(Instant::now() < deadline, "the slots were never released");
        }
    }

    #[tokio::test]
    async fn hung_reads_of_one_user_up_to_the_global_cap_stop_every_share_but_not_the_registry_layer()
     {
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_share_ops = 2;
        });
        put(&h, h.bob, b"x", "x.jpg").await.unwrap();
        let (app, latch) = (app_of(&h), Latch::default());
        let entered = hang_alices_reads(&h, &latch);
        let uri = format!("/v1/photos/{}", hash_of(b"x"));

        let hung = start_hung_heads(&app, &uri, 2);
        eventually("both reads reached the share", || {
            entered.load(Ordering::SeqCst) == 2
        })
        .await;
        for request in hung {
            assert_eq!(request.await.unwrap(), 503);
        }

        // Every blocking share thread is accounted for, so bob is refused too: a hung mount
        // cannot take more than the global cap of threads, whoever owns it.
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 503);
        // The registry check needs no share slot and answers at once. This only bounds a hung
        // read path because the global cap (2 here) is below the blocking pool: the check
        // always finds a free thread. `Config` guarantees that in production
        // (`max_share_ops` <= half of `MAX_BLOCKING_THREADS`).
        let started = Instant::now();
        assert_eq!(call(&app, "bb22", "GET", "/v1/whoami").await, 200);
        assert_eq!(call(&app, "aa11", "GET", "/v1/whoami").await, 200);
        assert!(started.elapsed() < Duration::from_secs(1));

        latch.open();
        let deadline = Instant::now() + Duration::from_secs(30);
        while call(&app, "bb22", "HEAD", &uri).await != 200 {
            assert!(
                Instant::now() < deadline,
                "the global slots were never released"
            );
        }
    }

    #[tokio::test]
    async fn a_hung_write_keeps_a_share_slot_so_reads_of_that_user_wait_too() {
        let h = harness_with(|l| {
            l.io_timeout_secs = 1;
            l.max_share_ops_per_user = 1;
        });
        let (app, latch) = (app_of(&h), Latch::default());
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = reads.clone();
        Hooks::set_for_user(&h.photos.hooks.before_read, move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let stuck = latch.clone();
        Hooks::set(&h.photos.hooks.before_write, move || {
            stuck.wait();
            Ok(())
        });
        assert_eq!(
            put(&h, h.alice, b"one", "a.jpg").await,
            Err(PhotoError::Unavailable)
        );
        let before = reads.load(Ordering::SeqCst);
        let uri = format!("/v1/photos/{}", hash_of(b"one"));
        assert_eq!(call(&app, "aa11", "HEAD", &uri).await, 503);
        assert_eq!(reads.load(Ordering::SeqCst), before, "the read got through");
        assert_eq!(call(&app, "bb22", "HEAD", &uri).await, 404);

        latch.open();
        let deadline = Instant::now() + Duration::from_secs(30);
        while call(&app, "aa11", "HEAD", &uri).await == 503 {
            assert!(Instant::now() < deadline, "the slot was never released");
        }
    }

    #[tokio::test]
    async fn the_marker_check_judges_the_folder_that_was_opened_not_the_one_behind_the_path() {
        // (case, operation, which open of alice's share the swap happens in). An upload first
        // asks whether the photo exists (open 1), then opens the share to write (open 2).
        let cases = [
            ("valid has", true, "has", 1),
            ("valid put", true, "put", 2),
            ("invalid has", false, "has", 1),
            ("invalid put", false, "put", 1),
        ];
        for (case, opened_is_valid, operation, swap_at) in cases {
            let h = harness();
            if !opened_is_valid {
                std::fs::remove_file(h.alice_share.join(".burrow-share")).unwrap();
            }
            let (share, moved) = (h.alice_share.clone(), h._dir.path().join("moved"));
            // The impostor that takes the path carries the opposite verdict: another user's
            // marker when the opened folder is fine, alice's own when it is not.
            let impostor_marker = if opened_is_valid { h.bob } else { h.alice };
            let opens = Arc::new(AtomicUsize::new(0));
            let alice = h.alice;
            let swap = (share.clone(), moved.clone());
            Hooks::set_for_user(&h.photos.hooks.after_open, move |user| {
                if user == alice && opens.fetch_add(1, Ordering::SeqCst) + 1 == swap_at {
                    std::fs::rename(&swap.0, &swap.1).unwrap();
                    std::fs::create_dir(&swap.0).unwrap();
                    std::fs::write(swap.0.join(".burrow-share"), impostor_marker.to_string())
                        .unwrap();
                }
            });
            let result = if operation == "has" {
                h.photos.has(h.alice, &hash_of(b"data")).await.map(|here| {
                    if here {
                        PutOutcome::Existing
                    } else {
                        PutOutcome::Created
                    }
                })
            } else {
                put(&h, h.alice, b"data", "x.jpg").await
            };
            let entries: Vec<_> = std::fs::read_dir(&share)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(
                entries,
                [".burrow-share"],
                "{case}: the impostor was touched"
            );
            if opened_is_valid {
                // `has` answers "not present" (Created stands for false here).
                assert_eq!(result, Ok(PutOutcome::Created), "{case}");
                let wrote = operation == "put";
                assert_eq!(
                    moved.join("2024/05/x.jpg").exists(),
                    wrote,
                    "{case}: the opened folder must receive the photo"
                );
            } else {
                assert_eq!(result, Err(PhotoError::Unavailable), "{case}");
                assert!(tree(&moved).is_empty(), "{case}: {:?}", tree(&moved));
            }
        }
    }

    #[tokio::test]
    async fn the_startup_sweep_removes_leftovers_only_from_verified_shares() {
        let h = harness();
        for share in [&h.alice_share, &h.bob_share] {
            let tmp = share.join(".burrow-tmp");
            std::fs::create_dir(&tmp).unwrap();
            std::fs::write(tmp.join("left-over"), b"x").unwrap();
            std::fs::create_dir(tmp.join("subdir")).unwrap();
            std::fs::write(tmp.join("subdir/kept"), b"x").unwrap();
        }
        std::fs::remove_file(h.bob_share.join(".burrow-share")).unwrap(); // bob's mount is down
        assert_eq!(h.photos.sweep_all().await, 1);
        assert_eq!(tree(&h.alice_share), [".burrow-tmp/subdir/kept"]);
        assert_eq!(
            tree(&h.bob_share),
            [".burrow-tmp/left-over", ".burrow-tmp/subdir/kept"]
        );
    }

    #[tokio::test]
    async fn the_sweep_survives_an_unreadable_registry() {
        let dir = tempfile::tempdir().unwrap();
        let photos = Photos::new(
            Registry::new(dir.path().join("absent.sqlite")),
            &Limits::default(),
        );
        assert_eq!(photos.sweep_all().await, 0);
    }

    #[tokio::test]
    async fn present_checks_are_scoped_to_the_user() {
        let h = harness();
        put(&h, h.alice, b"data", "x.jpg").await.unwrap();
        assert_eq!(h.photos.has(h.alice, &hash_of(b"data")).await, Ok(true));
        assert_eq!(h.photos.has(h.bob, &hash_of(b"data")).await, Ok(false));
        assert_eq!(
            h.photos.missing(h.bob, vec![hash_of(b"data")]).await,
            Ok(vec![hash_of(b"data")])
        );
    }

    #[tokio::test]
    async fn the_have_list_is_capped_validated_and_deduplicated() {
        let h = harness_with(|l| l.max_hashes_per_have = 2);
        let (a, b, c) = (hash_of(b"a"), hash_of(b"b"), hash_of(b"c"));
        assert_eq!(
            h.photos.missing(h.alice, vec![a.clone(), a.clone()]).await,
            Ok(vec![a.clone()])
        );
        assert_eq!(
            h.photos.missing(h.alice, vec![a, b, c]).await,
            Err(PhotoError::TooLarge)
        );
        assert_eq!(
            h.photos.missing(h.alice, vec!["nope".into()]).await,
            Err(PhotoError::BadRequest)
        );
        assert_eq!(h.photos.max_hashes(), 2);
    }

    #[test]
    fn errors_map_to_their_status_codes() {
        for (error, status) in [
            (PhotoError::BadRequest, 400),
            (PhotoError::TooLarge, 413),
            (PhotoError::Unavailable, 503),
            (PhotoError::DiskFull, 507),
            (PhotoError::NameTaken, 409),
            (PhotoError::Internal, 500),
            (PhotoError::Revoked, 403),
            (PhotoError::SlowClient, 408),
        ] {
            assert_eq!(error.into_response().status().as_u16(), status);
            assert!(error.to_string().contains("photo request failed"));
        }
    }

    #[test]
    fn hashes_must_be_64_lowercase_hex_digits() {
        assert!(check_hash(&"a".repeat(64)).is_ok());
        for bad in [
            "",
            "abc",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
            &format!("{}/", "a".repeat(63)),
        ] {
            assert_eq!(check_hash(bad), Err(PhotoError::BadRequest), "{bad:?}");
        }
    }
}
