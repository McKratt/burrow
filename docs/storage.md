# How photos are stored

This page explains where the Burrow server keeps photos, how it names them, and what the admin must do to protect them. The behaviour described here comes from `server/crates/burrow-server/src` (`photos.rs`, `share_fs.rs`, `share_marker.rs`, `names.rs`, `registry.rs`) and from the tests that exercise it.

Photos are plain files on the host's file system. Only their metadata lives in the registry database. The server never encrypts photos on disk: encryption is for the network only (TLS). Protecting the files on disk is the job of the host and of the admin.

## Shares and per-user isolation

A **share** is one folder that holds one user's photos. Each user has exactly one share, and the registry stores its canonical path.

- The admin creates a user with `burrow-server users add --config <file> --name <name> [--share <folder>]`. Without `--share`, the share is `<storage_root>/<name>`.
- The share must already exist and be a directory. The command refuses a share that is not usable and tells the admin to create or mount it first.
- A share may not contain another user's share, lie inside it, or be the same folder. The check compares folder identities, not path text, so symlinks, case differences and bind mounts do not hide an overlap.
- When the user is created, the command writes the share marker (see below) and inserts the user row in one transaction.

For every request, the server looks up the share by the authenticated user's id, never by anything the client sends. No request can name another user's folder, and the server never deduplicates photos across users.

Why: a user's photos are the user's business. Keeping each share separate, and keying every lookup by the authenticated id, means a bug in one request cannot read or overwrite another user's folder.

## Directory layout

```text
<share of alice>/                   the folder given to users add
  .burrow-share                     the marker: the decimal user id, mode 0640
  .burrow-tmp/                      uploads in flight, mode 0750
  2024/05/photo.jpg                 a photo whose capture date is 2024-05
  unknown-date/photo.heic           a photo sent without a capture date
```

The server creates the year, month, `unknown-date` and `.burrow-tmp` folders. The server at `serve` time never creates the share root or the marker; only `users add` writes the marker. The registry stores each photo's path relative to the share, for example `2024/05/photo.jpg`, next to its SHA-256, size, capture time and creation time.

The database has three tables, created by the first migration and the photo migration:

| Table | Columns | Holds |
| --- | --- | --- |
| `users` | `id`, `name`, `share_path`, `disabled_at` | One row per user and the canonical path of the share. |
| `devices` | `fingerprint`, `user_id`, `label`, `issued_at`, `expires_at`, `revoked_at` | One row per enrolled device. |
| `photos` | `user_id`, `sha256`, `rel_path`, `size`, `taken_at`, `created_at` | One row per user and photo. `(user_id, sha256)` is unique. |

The diagram below shows the share layout and the three registry tables.

![Share layout and database tables](img/storage-model.svg)

## Folders by date

- The folder is `YYYY/MM` from the capture date that the client sends in `X-Burrow-Taken-At`. The date is taken as the client wrote it, in the client's own offset. A photo taken at `2023-12-31T23:30:00-05:00` goes to `2023/12`.
- A photo sent without `X-Burrow-Taken-At` goes to `unknown-date/`.
- The year is written with four digits and the month with two.

## File naming rules

The server never rewrites a name. A name is either stored as sent or refused with `400`, and a refused upload writes nothing. The same rules apply to user names (which become share folder names), with a limit of 64 bytes instead of 240.

A file name is refused when it:

1. is empty;
2. is longer than **240 bytes** (counted in bytes of the decoded UTF-8, not characters);
3. contains `/` or `\`;
4. contains one of `:`, `*`, `?`, `"`, `<`, `>`, `|`;
5. contains a NUL byte or any control character;
6. contains a Unicode format character (category Cf, such as zero-width or direction-override characters);
7. is `.` or `..`;
8. starts with a dot (this refuses `.burrow-tmp`, `.burrow-share` and hidden files);
9. ends with a dot or a space;
10. is a reserved Windows device name: `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, or `LPT1` to `LPT9`, in any letter case, with or without an extension, and also with the superscript digits `¹`, `²`, `³`. Windows judges the text before the first dot, so `con.jpg` and `NUL.txt` are refused.

Why: the rules keep every name a single, plain path component on every file system Burrow may run on. They stop path traversal and dot tricks, and they stop invisible characters from making two names look the same. The rules do not depend on what the underlying file system allows.

The stored name is the decoded `X-Burrow-Filename` value, byte for byte. Photo names are not normalized to Unicode NFC (only user names are).

### The suffix rule

When the target name is already taken, the server tries the next name, up to `name (999)`:

- The first candidate is the name as sent, then `name (2)`, `name (3)` and so on up to `name (999)`. That is 999 names in total.
- The suffix goes before the last extension: `a.tar.gz` becomes `a.tar (2).gz`. A name without an extension gets the suffix at the end: `photo` becomes `photo (2)`.
- A name is "taken" only when the no-replace move fails because the name exists. The server never compares names as strings, because a file system may fold case or normalize Unicode.
- If all 999 names are taken, the upload gets `409 Conflict` and nothing is written.

The suffix is added when the name is taken by any file, including an orphan left by a crash (see the crash table below). The server does not compare file contents when placing a file. Whether a photo is already stored is decided by the registry row, see [Idempotency](api.md#idempotency-and-the-per-user-namespace).

## File and folder modes

| Object | Mode | Why |
| --- | --- | --- |
| Photo files | `0640` | The owner reads and writes, the group reads, others get nothing. |
| Temporary files | `0640` | As photo files, until they are placed. |
| Date folders and `.burrow-tmp` | `0750` | Others cannot list them. |
| `.burrow-share` marker | `0640` | As photo files. |
| Registry database (and its `-wal`, `-shm` files) | `0600` | Only the server account reads the registry. |

The server sets these modes explicitly after creating each file or folder, so the process umask cannot make them wider or narrower. The registry's directory must not be writable by group or others. The server refuses to start otherwise, because anyone who can write there could replace the registry.

The modes give the host's own users a boundary only on a local file system. See [SMB and NFS](#smb-and-nfs-caveats).

## The share marker

Each share root holds a file named `.burrow-share` that contains the decimal user id. The server checks it before every write and every read of a share.

- The check opens the marker relative to the share folder it already opened, without following symlinks. The marker must be a regular file of at most 32 bytes holding exactly this user's id.
- The check is done on the folder handle the request will use, so a folder swapped in behind the path after the check cannot receive the write.
- If the marker is missing, has the wrong id, or is not a regular file, the request gets `503 Service Unavailable`. Nothing is written, and nothing is written anywhere else.
- A share that is read-only also gets `503`.

Why: a network mount that drops leaves an empty folder at the same path. Without the marker check, uploads would silently land on the local disk instead of the share. With the check, the server fails closed, and the photos stay where they belong.

The marker is written only by `users add`. If it is removed by mistake, the user's share answers `503` until the marker is written again with the same bytes. The check compares the exact bytes, so there must be no trailing newline. The user id is the `ID` column of `users list`:

```shell
printf '%s' 2 > /srv/burrow/alice/.burrow-share
chmod 640 /srv/burrow/alice/.burrow-share
```

Replace `2` with the user's id and the path with the share. The `printf` form writes no newline, which `echo` would add.

## Temporary files and the startup sweep

- An upload is first streamed to a temporary file in the share's `.burrow-tmp/` folder. The name is 16 random bytes in hexadecimal. The file is created with `O_EXCL` and without following links.
- The temporary file is removed when the upload fails, is refused, or times out. The `.burrow-tmp` folder lives inside the share, so a placement never crosses file systems.
- Before the server accepts connections, it sweeps every share whose marker passes the check. It deletes the files in `.burrow-tmp/`, and it does not enter folders. A share that fails the check is skipped, and the server still starts.
- The sweep logs only how many files it removed.

Why: no upload can be in flight at startup, so every file in `.burrow-tmp/` is left over from a crash.

## Atomic placement

A finished upload moves into the share with a move that never replaces an existing file.

1. The data is hashed while it is written. If the SHA-256 differs from the path, the upload is refused with `400`.
2. The temporary file is synced to disk.
3. The file is moved to its name with a no-replace rename (`RENAME_NOREPLACE` on Linux). If the name exists, the move fails and the server tries the next suffix.
4. If the file system does not support a no-replace rename (the errors `EINVAL`, `ENOSYS`, `ENOTSUP` or `EOPNOTSUPP`), the server creates the new name with a hard link, which also refuses to replace, and then removes the temporary name.
5. Every folder from the share root down to the date folder is synced, so the new name survives a crash.
6. Only then is the registry row inserted.

The server never uses a plain rename, which would replace an existing file, and never copies the file. Any other error stops the upload. If the row cannot be recorded, the placed file is removed again.

Why: the row comes last, so a row never points at a file that was not placed. The no-replace move means two uploads can never overwrite each other's photos.

## What happens after a crash

| Crash point | State on disk | State in the registry | What happens next |
| --- | --- | --- | --- |
| While the body is being written | A file in `.burrow-tmp/` | No row | The startup sweep removes the file. The client never got a response and retries. |
| After placement, before the row is inserted | A file with a final name and no row | No row | The retry finds no row, uploads again and gets `201`. The leftover file is still there, so the new copy is placed as `name (2)`. The first file stays on disk as an orphan. |
| After the row is inserted | A file and its row | A row | The photo is stored. A retry gets `200`. |

The server does not remove orphan files that have no row, and the sweep only touches `.burrow-tmp/`. An admin who wants to clean up orphans must compare the share with the `photos` table by hand. Orphans never reach a client, because they have no row.

A failure that is reported, rather than a crash, is different: the server removes the placed file again, so no file and no row remain. The one exception is a write that outlives the I/O timeout after the body was received. The client gets `503`, but the write keeps running in the background and may still place the file and insert the row. A retry then gets `200`.

## Hand-deleted photos

The server checks each photo's file before it reports the photo as present.

- If the row exists but its file has gone, `HEAD` and `have` answer "missing" and remove the row. The client then uploads the photo again.
- A file replaced by a symlink counts as missing. Links are never followed inside a share.
- If the admin moves or renames a photo by hand, the row still points at the old path. The photo is reported missing, and a new copy is uploaded. The moved file stays where the admin put it.

## Encryption at rest is not provided

Burrow does not encrypt photos on disk, and this is a design decision. Photos can be read by anyone who can read the files on the host, including the admin, who sees all photos through the host.

The admin must protect the data on disk with the host's own tools:

- encrypt the disk or the volume that holds the shares (full-disk encryption, or an encrypted volume);
- run the server under its own account and keep the share folders readable only by that account and by the admins who need them;
- keep backups encrypted;
- keep the shares off any storage that other people can open (see the next section).

## Quotas are not provided

Burrow has no per-user quota. Use the file system's quotas instead, for example one quota per share folder (project quotas on XFS or ext4, or a dataset per share on ZFS). When the disk or the quota is full, the server answers `507 Insufficient Storage` and writes nothing.

## SMB and NFS caveats

Burrow works on any mounted file system that passes the marker check, but a network share changes the guarantees.

- An SMB/CIFS mount ignores the Unix modes, so `0640` and `0750` have no effect.
- Anyone with write access on the NAS, not only the Burrow server, can change or delete photos and bypasses the isolation between users. Restrict the NAS itself so only the server host can write.
- The folder sync may be weaker on network shares. A file system that refuses a folder sync (`EINVAL`) is accepted, so a placed file may be less durable after a crash.
- The no-replace rename is verified only through CI on Linux (the server workflow runs on `ubuntu-latest`). It has not been verified on NFS or SMB. The server workflow has no macOS job; the code comment says so too. If the file system lacks the no-replace rename, the link fallback is used.

Not verified: the exact behaviour of each NFS and SMB server version. Test the setup with a copy of your data before relying on it.

## Backups

Burrow has no backup command. Back up the registry and the shares together, from a consistent point in time.

- The registry is a SQLite database in WAL mode, so its `-wal` and `-shm` files belong to it. Copy it with SQLite's own backup mechanism, or while the server is stopped.
- If the shares are restored without the registry, the server has no rows for those files. A client re-uploads and gets `201` with a numbered name, so the restored files are duplicated. Restore the registry with the shares.
- Restore the marker files with the shares. Without them the server refuses to use the shares.

The backup advice here is general practice. It has not been tested with Burrow.
