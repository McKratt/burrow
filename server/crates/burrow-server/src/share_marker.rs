//! The share marker: a small file in the root of a user's share that names the owner.
//!
//! The server checks it before writing, so a share that is not mounted (an empty folder on
//! the local disk) or that belongs to somebody else is never written to.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    os::fd::{AsFd, OwnedFd},
};

#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use crate::share_fs::open_root;

#[cfg(test)]
use rustix::fs::CWD;
use rustix::{
    fs::{AtFlags, Mode, OFlags, fchmod, openat, unlinkat},
    io::Errno,
};

/// Name of the marker file in the share root.
pub const MARKER_FILE_NAME: &str = ".burrow-share";

/// The marker holds a decimal user id, so it is tiny; anything larger is not ours.
const MAX_MARKER_BYTES: u64 = 32;

const MARKER_MODE: Mode = Mode::from_bits_truncate(0o640);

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

/// Create the marker for `user_id` in the share folder at `share_root`, which must be a
/// folder, not a link. Never overwrites: an existing marker is an error. See
/// [`write_share_marker_at`]. Tests only: production code never reaches a share by path
/// twice, so a path-based check cannot creep back in.
///
/// # Errors
///
/// Fails with `AlreadyExists` when a marker (or anything else of that name) is there,
/// and with the underlying error when the file cannot be created or written.
#[cfg(test)]
pub fn write_share_marker(share_root: &Path, user_id: i64) -> io::Result<()> {
    write_share_marker_at(&open_root(share_root)?, user_id)
}

/// Create the marker for `user_id` in the open share folder `root`, relative to that
/// handle and without following a link. Never overwrites. A marker that cannot be written
/// completely is removed again (it was created a moment ago, so it is ours).
///
/// # Errors
///
/// Fails with `AlreadyExists` when a marker (or anything else of that name) is there,
/// and with the underlying error when the file cannot be created or written.
pub fn write_share_marker_at(root: &impl AsFd, user_id: i64) -> io::Result<()> {
    let fd = openat(
        root,
        MARKER_FILE_NAME,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        MARKER_MODE,
    )?;
    let mut file = fs::File::from(fd);
    // The mode is set explicitly so the umask cannot make it narrower or wider than documented.
    let written = fchmod(&file, MARKER_MODE)
        .map_err(io::Error::from)
        .and_then(|()| file.write_all(user_id.to_string().as_bytes()))
        .and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = remove_share_marker_at(root);
    }
    written
}

/// Remove the marker from the open share folder `root`, relative to that handle.
///
/// Only for a marker this process created: it removes whatever has that name.
///
/// # Errors
///
/// Fails when there is nothing to remove or it cannot be removed.
pub fn remove_share_marker_at(root: &impl AsFd) -> io::Result<()> {
    Ok(unlinkat(root, MARKER_FILE_NAME, AtFlags::empty())?)
}

/// Check that the share root at `share_root` holds the marker of `user_id`. The marker is
/// never reached through a symlink. This follows the path, which is why it exists for tests
/// only: production code uses [`verify_share_marker_at`] on a folder it has already opened.
///
/// # Errors
///
/// [`MarkerError::Missing`], [`MarkerError::Mismatch`] or an I/O error.
#[cfg(test)]
pub fn verify_share_marker(share_root: &Path, user_id: i64) -> Result<(), MarkerError> {
    let fd = openat(
        CWD,
        share_root.join(MARKER_FILE_NAME),
        marker_flags(),
        Mode::empty(),
    );
    check_marker(fd, user_id)
}

/// Check that the open share folder `root` holds the marker of `user_id`, looking relative to
/// that handle. Whatever is swapped in behind the path afterwards cannot change the answer for
/// this folder, and the same handle is then used for every later operation.
///
/// # Errors
///
/// [`MarkerError::Missing`], [`MarkerError::Mismatch`] or an I/O error.
pub fn verify_share_marker_at(root: &impl AsFd, user_id: i64) -> Result<(), MarkerError> {
    check_marker(
        openat(root, MARKER_FILE_NAME, marker_flags(), Mode::empty()),
        user_id,
    )
}

fn marker_flags() -> OFlags {
    // NONBLOCK so a FIFO put in the marker's place cannot hang the open.
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
}

fn check_marker(opened: Result<OwnedFd, Errno>, user_id: i64) -> Result<(), MarkerError> {
    let fd = opened.map_err(|errno| match errno {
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
    use std::os::unix::fs::{PermissionsExt, symlink};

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
    fn the_check_relative_to_an_open_folder_judges_that_folder_whatever_is_swapped_in_behind_the_path()
     {
        let parent = dir();
        let path = parent.path().join("share");
        fs::create_dir(&path).unwrap();
        write_share_marker(&path, 7).unwrap();
        let root = open_root(&path).unwrap();
        // The mount drops and an impostor folder, with another user's marker, takes the path.
        fs::rename(&path, parent.path().join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        write_share_marker(&path, 8).unwrap();
        verify_share_marker_at(&root, 7).unwrap();
        assert!(matches!(
            verify_share_marker_at(&root, 8),
            Err(MarkerError::Mismatch)
        ));
        // The path-based check, by contrast, now sees the impostor.
        verify_share_marker(&path, 8).unwrap();
        // A link put in the path's place is never followed either.
        fs::remove_dir_all(&path).unwrap();
        symlink(parent.path().join("moved"), &path).unwrap();
        assert!(open_root(&path).is_err());
        verify_share_marker_at(&root, 7).unwrap();
    }

    #[test]
    fn the_check_relative_to_an_open_folder_reports_missing_and_refuses_links_and_other_files() {
        let share = dir();
        let root = open_root(share.path()).unwrap();
        assert!(matches!(
            verify_share_marker_at(&root, 7),
            Err(MarkerError::Missing)
        ));
        let marker = share.path().join(MARKER_FILE_NAME);
        fs::create_dir(&marker).unwrap();
        assert!(matches!(
            verify_share_marker_at(&root, 7),
            Err(MarkerError::Mismatch)
        ));
        fs::remove_dir(&marker).unwrap();
        let elsewhere = dir();
        fs::write(elsewhere.path().join("real"), "7").unwrap();
        symlink(elsewhere.path().join("real"), &marker).unwrap();
        assert!(matches!(
            verify_share_marker_at(&root, 7),
            Err(MarkerError::Mismatch)
        ));
    }

    #[test]
    fn writing_and_removing_through_an_open_folder_stay_in_that_folder() {
        let parent = dir();
        let path = parent.path().join("share");
        fs::create_dir(&path).unwrap();
        let root = open_root(&path).unwrap();
        // The path now leads to an impostor folder that already has a marker of its own.
        fs::rename(&path, parent.path().join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join(MARKER_FILE_NAME), "someone else").unwrap();
        write_share_marker_at(&root, 7).unwrap();
        assert_eq!(
            fs::read_to_string(parent.path().join("moved").join(MARKER_FILE_NAME)).unwrap(),
            "7"
        );
        remove_share_marker_at(&root).unwrap();
        assert!(!parent.path().join("moved").join(MARKER_FILE_NAME).exists());
        assert_eq!(
            fs::read_to_string(path.join(MARKER_FILE_NAME)).unwrap(),
            "someone else",
            "the impostor's marker must not be touched"
        );
        // Nothing left to remove, and an existing marker is never overwritten.
        assert!(remove_share_marker_at(&root).is_err());
        write_share_marker_at(&root, 7).unwrap();
        assert_eq!(
            write_share_marker_at(&root, 8).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn a_marker_in_a_share_that_is_a_link_is_refused() {
        let share = dir();
        let links = dir();
        let link = links.path().join("link");
        symlink(share.path(), &link).unwrap();
        assert!(write_share_marker(&link, 7).is_err());
        assert!(!share.path().join(MARKER_FILE_NAME).exists());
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
