//! The share marker: a small file in the root of a user's share that names the owner.
//!
//! The server checks it before writing, so a share that is not mounted (an empty folder on
//! the local disk) or that belongs to somebody else is never written to.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use rustix::{
    fs::{Mode, OFlags},
    io::Errno,
};

/// Name of the marker file in the share root.
pub const MARKER_FILE_NAME: &str = ".burrow-share";

/// The marker holds a decimal user id, so it is tiny; anything larger is not ours.
const MAX_MARKER_BYTES: u64 = 32;

#[derive(Debug)]
pub enum MarkerError {
    /// There is no marker: the share is not mounted, or was never set up for Burrow.
    Missing,
    /// The marker is not a plain file holding this user's id.
    Mismatch,
    Io(io::Error),
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("share marker is missing"),
            Self::Mismatch => f.write_str("share marker does not match the user"),
            Self::Io(err) => write!(f, "cannot read the share marker: {err}"),
        }
    }
}

impl std::error::Error for MarkerError {}

/// Create the marker for `user_id`. Never overwrites: an existing marker is an error.
///
/// # Errors
///
/// Fails with `AlreadyExists` when a marker (or anything else of that name) is there,
/// and with the underlying error when the file cannot be created or written.
pub fn write_share_marker(share_root: &Path, user_id: i64) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(share_root.join(MARKER_FILE_NAME))?;
    // The mode is set explicitly so the umask cannot make it narrower or wider than documented.
    let written = file
        .set_permissions(fs::Permissions::from_mode(0o640))
        .and_then(|()| file.write_all(user_id.to_string().as_bytes()))
        .and_then(|()| file.sync_all());
    if written.is_err() {
        // We created this file a moment ago, so removing it cannot touch anybody else's marker.
        let _ = fs::remove_file(share_root.join(MARKER_FILE_NAME));
    }
    written
}

/// Check that the share root holds the marker of `user_id`. The marker is never reached through a symlink.
///
/// # Errors
///
/// [`MarkerError::Missing`], [`MarkerError::Mismatch`] or an I/O error.
pub fn verify_share_marker(share_root: &Path, user_id: i64) -> Result<(), MarkerError> {
    let fd = rustix::fs::open(
        share_root.join(MARKER_FILE_NAME),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::NOENT => MarkerError::Missing,
        // The marker itself is a symlink: not something this server wrote.
        Errno::LOOP => MarkerError::Mismatch,
        other => MarkerError::Io(other.into()),
    })?;
    let file = fs::File::from(fd);
    if !file.metadata().map_err(MarkerError::Io)?.is_file() {
        return Err(MarkerError::Mismatch);
    }
    let mut content = Vec::new();
    file.take(MAX_MARKER_BYTES + 1)
        .read_to_end(&mut content)
        .map_err(MarkerError::Io)?;
    if content == user_id.to_string().as_bytes() {
        Ok(())
    } else {
        Err(MarkerError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn marker_is_written_with_the_user_id_and_mode_0640() {
        let share = dir();
        write_share_marker(share.path(), 7).unwrap();
        let marker = share.path().join(MARKER_FILE_NAME);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "7");
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(MARKER_FILE_NAME, ".burrow-share");
    }

    #[test]
    fn an_existing_marker_is_never_overwritten() {
        let share = dir();
        write_share_marker(share.path(), 7).unwrap();
        let err = write_share_marker(share.path(), 8).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read_to_string(share.path().join(MARKER_FILE_NAME)).unwrap(),
            "7"
        );
    }

    #[test]
    fn a_dangling_symlink_in_the_marker_place_is_not_followed_when_writing() {
        let share = dir();
        let elsewhere = dir();
        let target = elsewhere.path().join("target");
        symlink(&target, share.path().join(MARKER_FILE_NAME)).unwrap();
        assert!(write_share_marker(share.path(), 7).is_err());
        assert!(
            !target.exists(),
            "nothing may be created through the symlink"
        );
    }

    #[test]
    fn writing_into_a_missing_share_fails() {
        assert!(write_share_marker(Path::new("/nonexistent/share"), 7).is_err());
    }

    #[test]
    fn the_right_marker_verifies() {
        let share = dir();
        write_share_marker(share.path(), 7).unwrap();
        verify_share_marker(share.path(), 7).unwrap();
    }

    #[test]
    fn no_marker_is_reported_missing_also_for_an_absent_share() {
        let share = dir();
        assert!(matches!(
            verify_share_marker(share.path(), 7),
            Err(MarkerError::Missing)
        ));
        assert!(matches!(
            verify_share_marker(Path::new("/nonexistent/share"), 7),
            Err(MarkerError::Missing)
        ));
    }

    #[test]
    fn another_users_marker_is_a_mismatch() {
        let share = dir();
        write_share_marker(share.path(), 7).unwrap();
        assert!(matches!(
            verify_share_marker(share.path(), 8),
            Err(MarkerError::Mismatch)
        ));
        assert!(matches!(
            verify_share_marker(share.path(), 70),
            Err(MarkerError::Mismatch)
        ));
    }

    #[test]
    fn a_marker_with_other_content_is_a_mismatch() {
        let share = dir();
        let marker = share.path().join(MARKER_FILE_NAME);
        for content in ["", "garbage", "7 8", "-7", "+7", &"7".repeat(100)] {
            fs::write(&marker, content).unwrap();
            assert!(
                matches!(
                    verify_share_marker(share.path(), 7),
                    Err(MarkerError::Mismatch)
                ),
                "{content:?}"
            );
        }
    }

    #[test]
    fn a_marker_that_is_a_symlink_is_not_followed() {
        let share = dir();
        let elsewhere = dir();
        let real = elsewhere.path().join("real");
        fs::write(&real, "7").unwrap();
        symlink(&real, share.path().join(MARKER_FILE_NAME)).unwrap();
        assert!(matches!(
            verify_share_marker(share.path(), 7),
            Err(MarkerError::Mismatch)
        ));
    }

    #[test]
    fn a_marker_that_is_a_directory_is_a_mismatch() {
        let share = dir();
        fs::create_dir(share.path().join(MARKER_FILE_NAME)).unwrap();
        assert!(matches!(
            verify_share_marker(share.path(), 7),
            Err(MarkerError::Mismatch)
        ));
    }

    #[test]
    fn a_share_that_is_a_file_is_an_io_error() {
        let share = dir();
        let file = share.path().join("file");
        fs::write(&file, "x").unwrap();
        assert!(matches!(
            verify_share_marker(&file, 7),
            Err(MarkerError::Io(_))
        ));
    }

    #[test]
    fn errors_describe_their_cause() {
        assert!(MarkerError::Missing.to_string().contains("missing"));
        assert!(MarkerError::Mismatch.to_string().contains("does not match"));
        assert!(
            MarkerError::Io(io::Error::other("boom"))
                .to_string()
                .contains("boom")
        );
    }
}
