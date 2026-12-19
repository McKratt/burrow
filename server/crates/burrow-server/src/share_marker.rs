//! The marker file that ties a share folder to its user.
//!
//! `users add` writes the user's id into `.burrow-share` at the share root, and
//! the server checks it before it touches the share. A dropped network mount
//! leaves an empty mount point without the marker, so nothing is ever written
//! to the local disk by mistake.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use rustix::{
    fs::{CWD, Mode, OFlags, openat},
    io::Errno,
};

pub const MARKER_FILE_NAME: &str = ".burrow-share";

/// Longest marker content read: a decimal `i64` fits in 20 bytes.
const MAX_MARKER_BYTES: u64 = 32;

#[derive(Debug)]
pub enum MarkerError {
    /// No marker (or no share folder): the share is not mounted or not set up.
    Missing,
    /// A marker that names another user, is not a plain file or has unexpected content.
    Mismatch,
    Io(io::Error),
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("share marker is missing"),
            Self::Mismatch => f.write_str("share marker does not match the user"),
            Self::Io(err) => write!(f, "share marker cannot be read: {err}"),
        }
    }
}

impl std::error::Error for MarkerError {}

/// Create the marker, exclusively (an existing marker is an error), mode 0640.
///
/// # Errors
///
/// Fails when the marker exists or cannot be written.
pub fn write_share_marker(share_root: &Path, user_id: i64) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(share_root.join(MARKER_FILE_NAME))?;
    file.write_all(user_id.to_string().as_bytes())?;
    file.sync_all()
}

/// Check that the share root holds this user's marker. A symlink in place of
/// the marker is never followed.
///
/// # Errors
///
/// `Missing` without a marker, `Mismatch` for any other content or a link, `Io` otherwise.
pub fn verify_share_marker(share_root: &Path, user_id: i64) -> Result<(), MarkerError> {
    let fd = openat(
        CWD,
        share_root.join(MARKER_FILE_NAME),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::NOENT | Errno::NOTDIR => MarkerError::Missing,
        Errno::LOOP => MarkerError::Mismatch,
        other => MarkerError::Io(other.into()),
    })?;
    let mut content = String::new();
    fs::File::from(fd)
        .take(MAX_MARKER_BYTES)
        .read_to_string(&mut content)
        .map_err(|_| MarkerError::Mismatch)?;
    if content == user_id.to_string() {
        Ok(())
    } else {
        Err(MarkerError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_written_marker_verifies_for_its_user_only() {
        let dir = tempfile::tempdir().unwrap();
        write_share_marker(dir.path(), 7).unwrap();
        assert!(verify_share_marker(dir.path(), 7).is_ok());
        assert!(matches!(
            verify_share_marker(dir.path(), 8),
            Err(MarkerError::Mismatch)
        ));
        let mode = fs::metadata(dir.path().join(MARKER_FILE_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[test]
    fn the_marker_is_created_exclusively() {
        let dir = tempfile::tempdir().unwrap();
        write_share_marker(dir.path(), 1).unwrap();
        let err = write_share_marker(dir.path(), 2).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(verify_share_marker(dir.path(), 1).is_ok());
    }

    #[test]
    fn a_missing_marker_or_share_is_reported_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            verify_share_marker(dir.path(), 1),
            Err(MarkerError::Missing)
        ));
        assert!(matches!(
            verify_share_marker(&dir.path().join("not-mounted"), 1),
            Err(MarkerError::Missing)
        ));
    }

    #[test]
    fn garbage_and_oversized_content_is_a_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(MARKER_FILE_NAME);
        for content in [&b""[..], b"x", b"1 ", b"1\n", &[0xff, 0xfe], &[b'1'; 4096]] {
            fs::write(&marker, content).unwrap();
            assert!(
                matches!(
                    verify_share_marker(dir.path(), 1),
                    Err(MarkerError::Mismatch)
                ),
                "{content:?}"
            );
        }
    }

    #[test]
    fn a_symlinked_marker_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write_share_marker(elsewhere.path(), 1).unwrap();
        symlink(
            elsewhere.path().join(MARKER_FILE_NAME),
            dir.path().join(MARKER_FILE_NAME),
        )
        .unwrap();
        assert!(matches!(
            verify_share_marker(dir.path(), 1),
            Err(MarkerError::Mismatch)
        ));
    }

    #[test]
    fn an_unreadable_marker_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        write_share_marker(dir.path(), 1).unwrap();
        let marker = dir.path().join(MARKER_FILE_NAME);
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
        let result = verify_share_marker(dir.path(), 1);
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(result, Err(MarkerError::Io(_))), "{result:?}");
    }

    #[test]
    fn errors_describe_themselves() {
        assert!(MarkerError::Missing.to_string().contains("missing"));
        assert!(MarkerError::Mismatch.to_string().contains("match"));
        let io = MarkerError::Io(io::Error::other("boom")).to_string();
        assert!(io.contains("boom"), "{io}");
    }
}
