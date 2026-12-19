//! File-system operations inside a user's share.
//!
//! A symlink is never followed below the share root: every path component is opened
//! with `openat` and `O_NOFOLLOW`, directories are created one component at a time,
//! and there is no check-then-use gap that a swapped-in link could exploit. Files
//! are placed with an atomic create-if-absent (`renameat2`/`renameatx_np` with
//! no-replace, or `linkat` then `unlinkat` where the file system lacks that), never
//! with a plain `rename`, so an existing photo is never replaced.

use std::{
    fs::File,
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
};

use aws_lc_rs::rand;
use rustix::{
    fs::{
        AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, StatVfsMountFlags, fchmod,
        fstatvfs, linkat, mkdirat, openat, renameat_with, statat, unlinkat,
    },
    io::Errno,
};

use crate::names::{MAX_SUFFIX, with_suffix};

/// Per-user folder for uploads in flight, inside the share so a rename never crosses file systems.
pub(crate) const TMP_DIR: &str = ".burrow-tmp";

const DIR_MODE: Mode = Mode::from_bits_truncate(0o750);
const FILE_MODE: Mode = Mode::from_bits_truncate(0o640);

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Open the share root itself. Only its last component is checked for a link: the
/// path is the canonical one stored when the user was created.
pub(crate) fn open_root(root: &Path) -> io::Result<OwnedFd> {
    Ok(openat(CWD, root, dir_flags(), Mode::empty())?)
}

/// Whether `root` (an open folder) is still the folder that `path` leads to right now.
/// A mount that dropped and came back, or a folder swapped for another, makes this false.
pub(crate) fn is_same_directory(root: &impl AsFd, path: &Path) -> io::Result<bool> {
    let opened = rustix::fs::fstat(root)?;
    let current = statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(opened.st_dev == current.st_dev && opened.st_ino == current.st_ino)
}

/// Whether the file system holding `dir` is mounted read-only.
pub(crate) fn is_read_only(dir: &impl AsFd) -> io::Result<bool> {
    Ok(fstatvfs(dir)?.f_flag.contains(StatVfsMountFlags::RDONLY))
}

pub(crate) fn open_dir(parent: &impl AsFd, name: &str) -> io::Result<OwnedFd> {
    Ok(openat(parent, name, dir_flags(), Mode::empty())?)
}

/// Open the folder `name` below `parent`, creating it (mode 0750, set explicitly
/// because `mkdir` honors the umask) when it does not exist. A link in its place is an error.
pub(crate) fn ensure_dir(parent: &impl AsFd, name: &str) -> io::Result<OwnedFd> {
    match mkdirat(parent, name, DIR_MODE) {
        Ok(()) => {
            let dir = open_dir(parent, name)?;
            fchmod(&dir, DIR_MODE)?;
            Ok(dir)
        }
        Err(Errno::EXIST) => open_dir(parent, name),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `rel_path` (as recorded by the server) is a regular file right now.
/// Links are not followed: a link in the way means the photo is not there.
pub(crate) fn is_regular_file(root: &impl AsFd, rel_path: &str) -> io::Result<bool> {
    let mut parts: Vec<&str> = rel_path.split('/').collect();
    let file = parts.pop().unwrap_or_default();
    if parts
        .iter()
        .chain([&file])
        .any(|p| matches!(*p, "" | "." | ".."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed relative path",
        ));
    }
    let mut dir = root.as_fd().try_clone_to_owned()?;
    for part in parts {
        dir = match open_dir(&dir, part) {
            Ok(next) => next,
            Err(err) if is_absent_or_link(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
    }
    match statat(&dir, file, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(false),
        Err(errno) => Err(errno.into()),
    }
}

fn is_absent_or_link(err: &io::Error) -> bool {
    [Errno::NOENT, Errno::NOTDIR, Errno::LOOP]
        .iter()
        .any(|errno| err.raw_os_error() == Some(errno.raw_os_error()))
}

/// A file being written in the share's temporary folder. It is removed when
/// dropped, so every early return cleans up after itself (a successful placement
/// already moved it, and the removal then finds nothing).
pub(crate) struct TempFile {
    dir: OwnedFd,
    name: String,
    pub(crate) file: File,
}

impl TempFile {
    /// Create a new, empty temporary file (mode 0640) with a random name.
    pub(crate) fn create(root: &impl AsFd) -> io::Result<Self> {
        let dir = ensure_dir(root, TMP_DIR)?;
        let mut random = [0u8; 16];
        rand::fill(&mut random).map_err(|_| io::Error::other("random number generator failed"))?;
        let name = hex(&random);
        let fd = openat(
            &dir,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FILE_MODE,
        )?;
        let file = File::from(fd);
        fchmod(&file, FILE_MODE)?;
        Ok(Self { dir, name, file })
    }

    /// Move the file to `folder` under the first free name: `name`, then `name (2)`, ...
    /// Taken names are detected only by the create failing, never by comparing strings
    /// (a share may fold case or normalize Unicode). Returns the name it ended up with.
    pub(crate) fn place(&self, folder: &impl AsFd, name: &str) -> Result<String, PlaceError> {
        self.place_with(folder, name, |from_dir, from, to_dir, to| {
            renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE)
        })
    }

    /// [`Self::place`] with the no-replace move injected, so tests can exercise the fallbacks.
    fn place_with(
        &self,
        folder: &impl AsFd,
        name: &str,
        no_replace_move: impl Fn(BorrowedFd<'_>, &str, BorrowedFd<'_>, &str) -> Result<(), Errno>,
    ) -> Result<String, PlaceError> {
        let (from_dir, to_dir) = (self.dir.as_fd(), folder.as_fd());
        let mut use_link = false;
        for n in 1..=MAX_SUFFIX {
            let candidate = if n == 1 {
                name.to_owned()
            } else {
                with_suffix(name, n)
            };
            let mut attempt = if use_link {
                link_then_unlink(from_dir, &self.name, to_dir, &candidate)
            } else {
                no_replace_move(from_dir, &self.name, to_dir, &candidate)
            };
            if !use_link && attempt.as_ref().is_err_and(|e| lacks_no_replace(*e)) {
                // This file system cannot move without replacing: create the new name
                // with a hard link (which also refuses to replace) and drop the old one.
                use_link = true;
                attempt = link_then_unlink(from_dir, &self.name, to_dir, &candidate);
            }
            match attempt {
                Ok(()) => return Ok(candidate),
                Err(Errno::EXIST) => {}
                // Anything else, including EXDEV, is an error: never a plain rename, never a copy.
                Err(errno) => return Err(PlaceError::Io(errno.into())),
            }
        }
        Err(PlaceError::NameTaken)
    }
}

fn lacks_no_replace(errno: Errno) -> bool {
    [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&errno)
}

fn link_then_unlink(
    from_dir: BorrowedFd<'_>,
    from: &str,
    to_dir: BorrowedFd<'_>,
    to: &str,
) -> Result<(), Errno> {
    linkat(from_dir, from, to_dir, to, AtFlags::empty())?;
    // The file is placed; a failure to drop the temporary name only leaves a file for the sweep.
    let _ = unlinkat(from_dir, from, AtFlags::empty());
    Ok(())
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = unlinkat(&self.dir, &self.name, AtFlags::empty());
    }
}

#[derive(Debug)]
pub(crate) enum PlaceError {
    /// Every candidate name up to the limit is taken.
    NameTaken,
    Io(io::Error),
}

/// Remove a file by name from a folder (a link is removed, never followed).
pub(crate) fn remove_file(folder: &impl AsFd, name: &str) -> io::Result<()> {
    Ok(unlinkat(folder, name, AtFlags::empty())?)
}

/// Flush a folder so a placed file survives a crash. File systems that cannot
/// sync a folder (some network shares) answer `EINVAL`: the file is placed, only
/// the durability is weaker, and that is documented.
pub(crate) fn sync_dir(folder: &impl AsFd) -> io::Result<()> {
    match rustix::fs::fsync(folder) {
        Ok(()) | Err(Errno::INVAL) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// Delete everything left in the share's temporary folder; returns how many files went.
/// Only for start-up, before any upload can be in flight. Folders are never entered.
pub(crate) fn sweep_temp(root: &Path) -> io::Result<usize> {
    let root = open_root(root)?;
    let tmp = match open_dir(&root, TMP_DIR) {
        Ok(tmp) => tmp,
        Err(err) if is_absent_or_link(&err) => return Ok(0),
        Err(err) => return Err(err),
    };
    let mut removed = 0;
    for entry in Dir::read_from(&tmp)? {
        let entry = entry?;
        if entry.file_type() == FileType::Directory
            || matches!(entry.file_name().to_bytes(), b"." | b"..")
        {
            continue;
        }
        // An entry that cannot be removed stays for the next start; it is not an error.
        if unlinkat(&tmp, entry.file_name(), AtFlags::empty()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        os::unix::fs::{PermissionsExt, symlink},
    };

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A share with a temporary file holding `content` and an open `2024` folder.
    struct Setup {
        dir: tempfile::TempDir,
        root: OwnedFd,
        folder: OwnedFd,
        temp: TempFile,
    }

    fn setup(content: &[u8]) -> Setup {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let root = open_root(dir.path()).unwrap();
        let folder = ensure_dir(&root, "2024").unwrap();
        let mut temp = TempFile::create(&root).unwrap();
        temp.file.write_all(content).unwrap();
        Setup {
            dir,
            root,
            folder,
            temp,
        }
    }

    #[test]
    fn the_real_no_replace_move_refuses_to_replace_an_existing_file() {
        // This is the property the whole design leans on; it is checked on whatever
        // platform the tests run on (macOS and Linux in CI).
        let s = setup(b"new");
        std::fs::write(s.dir.path().join("2024/a.jpg"), b"old").unwrap();
        let err = renameat_with(
            &s.temp.dir,
            &s.temp.name,
            &s.folder,
            "a.jpg",
            RenameFlags::NOREPLACE,
        )
        .unwrap_err();
        assert_eq!(err, Errno::EXIST);
        assert_eq!(
            std::fs::read(s.dir.path().join("2024/a.jpg")).unwrap(),
            b"old"
        );
        // And onto a free name it moves the file.
        renameat_with(
            &s.temp.dir,
            &s.temp.name,
            &s.folder,
            "b.jpg",
            RenameFlags::NOREPLACE,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(s.dir.path().join("2024/b.jpg")).unwrap(),
            b"new"
        );
    }

    #[test]
    fn placing_never_replaces_and_takes_the_next_free_name() {
        let s = setup(b"new");
        std::fs::write(s.dir.path().join("2024/a.jpg"), b"old").unwrap();
        std::fs::write(s.dir.path().join("2024/a (2).jpg"), b"old2").unwrap();
        assert_eq!(s.temp.place(&s.folder, "a.jpg").unwrap(), "a (3).jpg");
        assert_eq!(
            std::fs::read(s.dir.path().join("2024/a.jpg")).unwrap(),
            b"old"
        );
        assert_eq!(
            std::fs::read(s.dir.path().join("2024/a (2).jpg")).unwrap(),
            b"old2"
        );
        assert_eq!(
            std::fs::read(s.dir.path().join("2024/a (3).jpg")).unwrap(),
            b"new"
        );
        assert_eq!(
            std::fs::read_dir(s.dir.path().join(TMP_DIR))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn a_share_without_no_replace_moves_falls_back_to_link_and_unlink() {
        for unsupported in [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP] {
            let s = setup(b"new");
            std::fs::write(s.dir.path().join("2024/a.jpg"), b"old").unwrap();
            let moves = Cell::new(0);
            let placed = s
                .temp
                .place_with(&s.folder, "a.jpg", |_, _, _, _| {
                    moves.set(moves.get() + 1);
                    Err(unsupported)
                })
                .unwrap();
            assert_eq!(placed, "a (2).jpg", "{unsupported:?}");
            assert_eq!(
                moves.get(),
                1,
                "the move is not retried once it is known to be unsupported"
            );
            assert_eq!(
                std::fs::read(s.dir.path().join("2024/a.jpg")).unwrap(),
                b"old"
            );
            assert_eq!(
                std::fs::read(s.dir.path().join("2024/a (2).jpg")).unwrap(),
                b"new"
            );
            assert_eq!(
                std::fs::read_dir(s.dir.path().join(TMP_DIR))
                    .unwrap()
                    .count(),
                0,
                "temporary name is dropped"
            );
        }
    }

    #[test]
    fn other_move_errors_are_errors_never_a_plain_rename_or_copy() {
        for errno in [Errno::XDEV, Errno::ACCESS, Errno::IO] {
            let s = setup(b"new");
            let err = s
                .temp
                .place_with(&s.folder, "a.jpg", |_, _, _, _| Err(errno))
                .unwrap_err();
            assert!(
                matches!(err, PlaceError::Io(ref e) if e.raw_os_error() == Some(errno.raw_os_error())),
                "{errno:?}"
            );
            assert!(
                !s.dir.path().join("2024/a.jpg").exists(),
                "nothing may be placed"
            );
        }
    }

    #[test]
    fn when_neither_move_nor_link_works_nothing_is_placed() {
        if rustix::process::geteuid().is_root() {
            return; // root ignores permission bits
        }
        // No-replace moves are unsupported and the folder refuses new links.
        let s = setup(b"new");
        let folder_path = s.dir.path().join("2024");
        std::fs::set_permissions(&folder_path, std::fs::Permissions::from_mode(0o550)).unwrap();
        let result = s
            .temp
            .place_with(&s.folder, "a.jpg", |_, _, _, _| Err(Errno::INVAL));
        std::fs::set_permissions(&folder_path, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(result, Err(PlaceError::Io(_))), "{result:?}");
        assert!(!folder_path.join("a.jpg").exists());
    }

    #[test]
    fn running_out_of_names_is_reported_without_placing_anything() {
        let s = setup(b"new");
        let attempts = Cell::new(0u32);
        let err = s
            .temp
            .place_with(&s.folder, "a.jpg", |_, _, _, _| {
                attempts.set(attempts.get() + 1);
                Err(Errno::EXIST)
            })
            .unwrap_err();
        assert!(matches!(err, PlaceError::NameTaken));
        assert_eq!(attempts.get(), MAX_SUFFIX);
    }

    #[test]
    fn a_dropped_temp_file_is_removed_and_a_placed_one_is_not_disturbed() {
        let s = setup(b"new");
        let tmp = s.dir.path().join(TMP_DIR);
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 1);
        let Setup {
            dir, folder, temp, ..
        } = s;
        drop(temp);
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
        drop(folder);
        drop(dir);
    }

    #[test]
    fn folders_and_files_get_their_modes_regardless_of_the_umask() {
        let s = setup(b"x");
        assert_eq!(mode_of(&s.dir.path().join("2024")), 0o750);
        assert_eq!(mode_of(&s.dir.path().join(TMP_DIR)), 0o750);
        let entry = std::fs::read_dir(s.dir.path().join(TMP_DIR))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(mode_of(&entry.path()), 0o640);
        // An existing folder keeps its mode: only folders the server creates are set.
        std::fs::set_permissions(
            s.dir.path().join("2024"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        ensure_dir(&s.root, "2024").unwrap();
        assert_eq!(mode_of(&s.dir.path().join("2024")), 0o700);
    }

    #[test]
    fn a_link_is_never_entered_or_created_through() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join("2024")).unwrap();
        let root = open_root(dir.path()).unwrap();
        assert!(ensure_dir(&root, "2024").is_err());
        assert!(open_dir(&root, "2024").is_err());
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
        // The share root itself may not be a link either.
        let link = dir.path().join("root-link");
        symlink(outside.path(), &link).unwrap();
        assert!(open_root(&link).is_err());
        assert!(open_root(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn regular_file_checks_see_files_but_not_folders_links_or_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = open_root(dir.path()).unwrap();
        std::fs::create_dir_all(dir.path().join("2024/05")).unwrap();
        std::fs::write(dir.path().join("2024/05/a.jpg"), b"x").unwrap();
        std::fs::write(outside.path().join("real"), b"x").unwrap();
        symlink(
            outside.path().join("real"),
            dir.path().join("2024/05/link.jpg"),
        )
        .unwrap();
        symlink(outside.path(), dir.path().join("linked")).unwrap();
        assert!(is_regular_file(&root, "2024/05/a.jpg").unwrap());
        assert!(!is_regular_file(&root, "2024/05/gone.jpg").unwrap());
        assert!(!is_regular_file(&root, "2024/05/link.jpg").unwrap());
        assert!(!is_regular_file(&root, "2024/05").unwrap());
        assert!(!is_regular_file(&root, "nofolder/a.jpg").unwrap());
        assert!(!is_regular_file(&root, "linked/real").unwrap());
        assert!(!is_regular_file(&root, "2024/05/a.jpg/deeper").unwrap());
        for bad in ["", "/a", "a//b", "../a", "a/..", "./a", "a/."] {
            let err = is_regular_file(&root, bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        }
    }

    #[test]
    fn a_folder_swapped_after_opening_is_no_longer_the_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("share");
        std::fs::create_dir(&share).unwrap();
        let root = open_root(&share).unwrap();
        assert!(is_same_directory(&root, &share).unwrap());
        // The mount drops: the opened folder moves away and an empty mount point takes its place.
        std::fs::rename(&share, dir.path().join("moved")).unwrap();
        std::fs::create_dir(&share).unwrap();
        assert!(!is_same_directory(&root, &share).unwrap());
        // A link in the path is never treated as the folder either.
        std::fs::remove_dir(&share).unwrap();
        symlink(dir.path().join("moved"), &share).unwrap();
        assert!(!is_same_directory(&root, &share).unwrap());
        assert!(is_same_directory(&root, &dir.path().join("absent")).is_err());
    }

    #[test]
    fn read_only_detection_reports_a_writable_folder_as_writable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_read_only(&open_root(dir.path()).unwrap()).unwrap());
    }

    #[test]
    fn syncing_a_folder_works() {
        let dir = tempfile::tempdir().unwrap();
        sync_dir(&open_root(dir.path()).unwrap()).unwrap();
    }

    #[test]
    fn removing_a_file_removes_a_link_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("real"), b"x").unwrap();
        symlink(outside.path().join("real"), dir.path().join("l")).unwrap();
        let root = open_root(dir.path()).unwrap();
        remove_file(&root, "l").unwrap();
        assert!(!dir.path().join("l").exists());
        assert!(outside.path().join("real").exists());
        assert!(remove_file(&root, "l").is_err());
    }

    #[test]
    fn the_sweep_removes_files_and_links_but_never_enters_folders() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(TMP_DIR);
        std::fs::create_dir(&tmp).unwrap();
        std::fs::write(tmp.join("one"), b"x").unwrap();
        std::fs::write(tmp.join("two"), b"x").unwrap();
        std::fs::write(outside.path().join("real"), b"x").unwrap();
        symlink(outside.path().join("real"), tmp.join("link")).unwrap();
        std::fs::create_dir(tmp.join("sub")).unwrap();
        std::fs::write(tmp.join("sub/inner"), b"x").unwrap();
        assert_eq!(sweep_temp(dir.path()).unwrap(), 3);
        assert!(tmp.join("sub/inner").exists());
        assert!(outside.path().join("real").exists());
        assert_eq!(sweep_temp(dir.path()).unwrap(), 0);
    }

    #[test]
    fn the_sweep_treats_a_missing_or_linked_temp_folder_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(sweep_temp(dir.path()).unwrap(), 0);
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        symlink(outside.path(), dir.path().join(TMP_DIR)).unwrap();
        assert_eq!(sweep_temp(dir.path()).unwrap(), 0);
        assert!(outside.path().join("keep").exists());
        assert!(sweep_temp(&dir.path().join("absent")).is_err());
    }

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }
}
