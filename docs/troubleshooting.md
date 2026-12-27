# Troubleshooting

This page lists the symptoms an admin or a device owner is most likely to meet, with the cause and the fix. The messages quoted are the ones the code prints. Where the project does not test a case, the row says so.

For setup and day-to-day operation, see [operations.md](operations.md). For configuration keys, see [configuration.md](configuration.md).

Two notes before the tables:

- **TLS rejections appear on the first read, not at connect.** A TLS 1.3 client finishes its side of the handshake before the server has judged its certificate. A client therefore sees the rejection when it first reads or writes, as a fatal alert. The alert names in the tables below are the ones the project's tests assert.
- **The server's own log is the second source.** Run `serve` with `log_level = "debug"` to see why a handshake was refused. The debug lines do not name the device. Set the level back to `info` afterwards.

## TLS handshake failures

The client sees these alerts. The alert is sent by the server; the client's library prints it as `received fatal alert: <name>`.

| Symptom (what the client sees) | Cause | Fix |
|---|---|---|
| `received fatal alert: CertificateRequired` | The client did not send a client certificate. The device has no bundle installed, or the app does not attach its certificate and key. | Install the device bundle, and make the client present its certificate and key for this server. |
| `received fatal alert: UnknownCA` | The client certificate was issued by a CA other than the one in `ca_cert`. | Use a bundle signed by this CA. Compare the CA fingerprint printed by `ca init` with the one the device shows. |
| `received fatal alert: CertificateExpired` | The device certificate is past its 365-day life. | Re-enroll the device. See [operations.md](operations.md#re-enrolling-a-device). |
| `received fatal alert: AccessDenied`, the device was enrolled | The device is revoked, or its user is disabled, or its registry expiry has passed, or the registry is locked or missing. | Check with `devices list --user <name>` and `users list`. If the device is revoked or the user disabled, the cause is deliberate. If not, see the rows below for a registry problem. |
| `received fatal alert: AccessDenied`, the device is not in the registry | The certificate is from this CA, but its fingerprint is not in the registry. Typical causes: the bundle was made for another server, or the `enroll sign` run was against another registry (`--config`). | Check the device fingerprint with `devices list`. Enroll the device against the registry this server uses. |
| `received fatal alert: AccessDenied`, the registry is busy or failing | The handshake lookup found no free slot at that instant (it never waits, see [configuration.md](configuration.md#handshake-lookups-never-wait)), or the registry stayed locked for longer than the 100 ms read busy timeout, or it could not answer. Failing closed looks the same to the client as a revocation. | Check the server log at `warn` for `registry lookup gave no answer during handshake`. Check that the registry file exists and is readable, and the disk is not full. Retry after the cause is gone. A device that opens many handshakes at once may see some refused: retry them, and see `max_registry_lookups_per_device`. |
| `received fatal alert: HandshakeFailure` | Usually no key exchange group in common: the server accepts only `SecP384r1MLKEM1024`, `X25519MLKEM768` or `secp384r1`, not X25519 or P-256 alone. | Use a client whose TLS library offers one of these groups. |
| `received fatal alert: UnsupportedCertificate` | The client presented the server certificate (its EKU is `serverAuth`) as its client certificate. | Present the device bundle, not the server certificate. |
| Client error contains `ProtocolVersion` | The client supports TLS 1.2 only. The server speaks TLS 1.3 only, with no fallback. | Use a TLS 1.3 client. The server will not be changed to accept TLS 1.2. |
| Client error contains `extended key usage for server authentication` | The server certificate lacks the `serverAuth` extended key usage. This is a client-side check, and the test suite covers it. | Issue a new server certificate with `ca issue-server`, write it to a new folder, update `server_cert` and `server_key`, and restart. |
| The connection is closed with no alert, or the client sees a reset | The handshake did not finish in `handshake_timeout_secs` (10 by default), or the device has reached `max_connections_per_device` (8 by default) and the extra connection is closed right after the handshake. The server logs at `debug`: `TLS handshake timed out` or `device is over its connection cap`. | For a slow network, raise `handshake_timeout_secs`. For the connection cap, check the client for connections it does not close. |
| Plain HTTP gets no answer, or the connection is closed | The port only speaks TLS. There is no plaintext listener and no HTTP answer on it. | Use `https://` and the client certificate. |

## HTTP status codes

These are the answers of the photo API after the handshake succeeded. Each row names the status as the code sends it.

| Status | Cause | Fix |
|---|---|---|
| `200 OK` on `PUT /v1/photos/{sha256}` | The user already has this photo. Nothing was written. This is normal and is not an error. | None. |
| `201 Created` on `PUT` | The photo was stored. | None. |
| `200` on `HEAD`, `404` on `HEAD` | `200` means the user has the photo and its file is present. `404` means it is absent, which is the normal answer for a new photo. | None. |
| `400 Bad Request` | Any of: the hash is not 64 lowercase hex digits; the `X-Burrow-Filename` header is missing, repeated, not valid percent-encoded UTF-8; the file name is unsafe (see below); `X-Burrow-Taken-At` is not an RFC 3339 time, or is repeated; the body does not hash to the URL's hash; the `have` body is not a JSON array of strings. The server sends no body with the 400. | Fix the request. Check the client's hash, its header encoding and its date format. |
| `400` on `PUT`, file name unsafe | The name is empty, longer than 240 bytes, contains `/`, `\`, NUL, a control character, a Unicode format character, or any of `: * ? " < > \|`; it is `.` or `..`; starts with a dot; ends with a dot or a space; or is a reserved Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, including with an extension, in any case). | Rename the file on the device, or let the client send a safe display name. |
| `403 Forbidden` | The device was revoked, its user is disabled, or its registry expiry has passed. The response has `Connection: close` (HTTP/1.1), and the connection is then shut down. | See the TLS table above. Re-enroll if the device should work. |
| `401 Unauthorized` | The request has no connection identity. The accept loop always attaches one after a verified handshake, so this should not happen. It is in the code as a guard. | Report it as a bug with the steps, if you can reproduce it. |
| `404 Not Found` | The route does not exist, or it does not exist for the method. An authenticated request to an unknown path gets `404`. | Check the path against the API. |
| `405 Method Not Allowed` | The method is not allowed on this path. For example `POST /v1/whoami`. | Use `GET` on `/v1/whoami`. |
| `408 Request Timeout` | The upload body stopped for `io_timeout_secs` (10 by default) while the server was still reading it, or the whole upload took longer than `max_upload_secs` (3600 by default). The upload is discarded. | Check the client's network and retry. A client that pauses for long periods mid-upload hits the first case; a very slow link hits the second, so raise `max_upload_secs` if honest uploads need longer. |
| `409 Conflict` | Every name `name (2)` to `name (999)` is taken by a file already in the folder. | Very unlikely. Check the folder for many files with the same base name. Rename the photo on the device. |
| `413 Payload Too Large` | The declared `Content-Length` is over `max_photo_bytes` (512 MiB by default), or the streamed body is. A declared length over the limit is refused before the body is read; a body without a declared length, or one that grows past the limit while it streams, is cut as soon as it exceeds the limit. A `have` request with more than `max_hashes_per_have` (1000) hashes, or a JSON body larger than that list allows, also gets `413`. | Send smaller photos. Send `have` lists in batches. Raise `max_photo_bytes` or `max_hashes_per_have` only if the host can take it. |
| `500 Internal Server Error` | A worker thread of the server ended unexpectedly (a bug). A registry that cannot answer or record is a `503`, not a `500`. The response has no body. | Retry. If it repeats, report it as a bug. |
| `503 Service Unavailable` | Several causes (see the next table). The request is refused and nothing is written. | See the next table. |
| `507 Insufficient Storage` | The disk of the share is full (`ENOSPC`), or the filesystem quota for the share is exhausted (`EDQUOT`). The temporary file is removed. | Free space, or raise the quota. The client retries later. |

### What 503 means

`503` always means "try again later". It never means "you are revoked". The cases:

| Cause | Where it shows | Fix |
|---|---|---|
| The registry lookup for the request waited 250 ms for a free lookup slot (the device's own or a global one), or the registry could not answer. The connection is closed. | Any request. The server logs `registry lookup gave no answer; refusing the request` at `warn`. | Check the registry file, its disk, `max_registry_lookups` and `max_registry_lookups_per_device`. A burst of connections from many devices can fill the slots. |
| The registry could not answer or record while a photo request was being handled (finding the share, looking up or dropping photo rows, recording an uploaded photo). Nothing is recorded. | Photo requests. The server logs `registry query failed` at `warn`, with no detail. | Check the registry file and its disk (a full disk or a file that is not writable), then retry. |
| The share is unmounted, its marker is missing or does not match the user, or its file system is read-only. The server logs `a share failed its marker check` or `a share is read-only`. | Photo requests for that user. Other users are not affected. | See [operations.md](operations.md#a-share-becomes-unavailable). |
| A read waited `io_timeout_secs` for a share slot, or a share operation did not finish in time. An upload never waits: it gets `503` at once when its user's write cap, the server-wide write cap or a share slot is full. | Photo requests for that user, or all users when the server is saturated. The server logs `share I/O timed out`. | Check the share and its storage. Check `max_share_ops_per_user`, `max_writes_per_user` and `max_writes`. |
| An I/O error that is not a full disk (for example an I/O error on the storage). The server logs the error kind only. | Photo requests for that user. | Check the storage with the system's own tools. |

## Starting the server (`serve`)

`serve` checks everything before it binds the listener. Each message below is printed as `error: <message>` and the process exits with status 1.

| Symptom | Message or log | Cause | Fix |
|---|---|---|---|
| Refuses to start | `cannot read config <path>: <error>` | The file does not exist or cannot be read by the account running the server. | Check the path and the file's owner and mode. |
| Refuses to start | `invalid config:` followed by a message that names the key (an unknown key, for example) | A key that the server does not know. The configuration is strict. | Remove or correct the key. See [configuration.md](configuration.md). |
| Refuses to start | `invalid config:` followed by a message that names a missing key | A required key is missing (`server_cert`, `server_key`, `ca_cert`, `database` or `storage_root`). | Add the key. |
| Refuses to start | `invalid config: limits.<key> must be greater than 0` | A limit is set to 0. | Set a value above 0. |
| Refuses to start | `invalid config: limits.io_timeout_secs: 3 * io_timeout_secs + 5 must be less than limits.idle_timeout_secs` | The relation between the timeouts is broken. | Raise `idle_timeout_secs`, or lower `io_timeout_secs`. |
| Refuses to start | `invalid config: limits.<key> must be ...` | A bound between limits is broken (for example `max_writes` must be less than `max_share_ops`). | See the rules in [configuration.md](configuration.md). |
| Refuses to start | `registry <path> does not exist; run \`burrow-server init --config <file>\` first` | The registry was never created, or it is at another path. | Run `init` with the same configuration file. Never delete a registry you need. |
| Refuses to start | `registry <path> is not a file` | The `database` path is a directory or a special file. | Correct the path. |
| Refuses to start | `directory <dir> is writable by group or others; refusing to keep secrets there` | The folder that holds the registry is writable by group or others. Anyone who can write there could replace the registry. | Make the folder not writable by group or others, for example `chmod 750 <dir>`, and make sure the owner is the service account. |
| Refuses to start | `private key <path> is accessible by group or others (mode <mode>); run \`chmod 600 <path>\`` | `server_key` has a mode with any group or other bit set. | Run the `chmod 600` the message shows, and make sure the owner is the service account. |
| Refuses to start | `cannot read private key <path>: <error>` | The key file is missing, or the service account cannot read it (for example it is owned by root with mode 0600). | Make the service account the owner, with mode 0600. |
| Refuses to start | `cannot read certificates from <path>: ...`, `invalid certificate in <path>: ...` or `no certificate in <path>` | `server_cert`, or `ca_cert`, is missing, is not PEM, or is empty. | Check the file. `ca issue-server` writes a valid `server.pem`. |
| Refuses to start | `<path> must contain exactly one CA certificate` | `ca_cert` holds a chain or two certificates. The server trusts exactly one CA certificate. | Put only the CA certificate in `ca_cert`. |
| Refuses to start | `registry migration error: ...` | The registry was written by a newer server (its schema is newer), or it is not a valid Burrow registry. The server does not change it. | Use the server version that wrote it, or restore a backup. See [operations.md](operations.md#upgrades-and-migrations). |
| Refuses to start | `registry database error: ...` or `registry file error: ...` | SQLite cannot open or read the file (locked, corrupt, unreadable, or the disk is full). | Check the file, its owner, its mode and the disk. |
| Refuses to start | The OS error from the listener (for example "address already in use") | The listen address is taken, or not an address of this host. | Check `listen`, and stop the other process. |
| Starts, but a share is not swept | Warnings: `cannot list shares; skipping the temporary file sweep`, `a share could not be swept; skipping it` | The start-up sweep of leftover temporary files could not read a share. **The server still starts.** Shares are checked again on every request. | Fix the share. Leftover temporary files remain until the next successful start. |
| Starts, but the share is unusable | Photo requests get `503` | Share problems never stop `serve`. | See [What 503 means](#what-503-means). |

`serve` does **not** refuse to start because of a share problem. The comment on the start-up sweep says the server still starts, so one broken share does not stop the other users.

## `users add`

| Symptom | Message | Cause | Fix |
|---|---|---|---|
| Fails | `share <path> is not usable (<error>); create it, or mount it, first` | The folder does not exist, or it is not reachable (not mounted). `users add` never creates a share. | Create the folder, with owner `burrow` and mode 0750, or mount the share. Then run again. |
| Fails | `share <path> is not a directory` | The path exists but is a file. | Give the path of a folder. |
| Fails | `share <path> is not usable (<error>)` (at open) or `share <path> cannot be examined (<error>)` | The folder cannot be opened or examined by the admin account. | Check the owner and mode of the folder, and the mount. |
| Fails | `share <path> changed while it was opened` | The path was swapped while the command ran. | Run the command again. |
| Fails | `the share path is not valid UTF-8` | The path cannot be stored in the registry. | Use a path that is valid UTF-8. |
| Fails | `the share contains, or is inside, another user's share` | The new share overlaps the share of an existing user. Overlap is checked by folder identity, so symlinks and bind mounts do not hide it. | Give the user a separate folder. |
| Fails | `cannot set up the share: .burrow-share already exists in the share (another user or an earlier install); remove it first if it is stale` | The folder already has a marker from another user or an older install. The marker is never overwritten. | Check that the marker belongs to nobody who still needs the share. If it is stale, remove `.burrow-share` by hand and run again. The registry is unchanged. |
| Fails | `invalid user name: name is empty` | The name is empty. | Give a name. |
| Fails | `invalid user name: name is too long` | The name is more than 64 bytes in UTF-8. | Shorten it. |
| Fails | `invalid user name: name contains a forbidden character` | The name contains `/`, `\`, NUL, a control character, a Unicode format character, or one of `: * ? " < > \|`. | Use a plain name. |
| Fails | `invalid user name: name is a dot name` | The name is `.` or `..`. | Choose another name. |
| Fails | `invalid user name: name starts with a dot` | The name starts with `.`. | Choose another name. |
| Fails | `invalid user name: name ends with a dot or a space` | The name ends with `.` or a space. | Remove the ending. |
| Fails | `invalid user name: name is reserved` | The name is a reserved Windows device name, such as `CON`, `NUL` or `COM1`, with or without an extension. | Choose another name. |
| Fails | `a user with that name already exists (names are compared ignoring case and Unicode normalization)` | Names are compared with case folding and Unicode normalization. `Alice` and `alice` are the same user. | Use another name. `users list` shows the names in use. |

Names are stored in Unicode NFC form. Two spellings of the same name are the same user.

## `enroll sign`

| Symptom | Message | Cause | Fix |
|---|---|---|---|
| Fails with no prompt | `standard input is not a terminal: pass --confirm-key-fingerprint <hex> with the fingerprint shown on the device` | The command runs without a terminal, and `--confirm-key-fingerprint` was not given. | Read the fingerprint from the device and pass it with the flag. |
| Fails | `the confirmed fingerprint does not match the request key; nothing was signed` | The value passed with the flag is not the fingerprint of the request. The request may not be the one the device made. | Check that you have the right CSR, and the fingerprint shown on the device. Do not sign a request whose fingerprint you cannot match. |
| Fails at the prompt | `the typed fingerprint does not match the request key (it is <fp>); nothing was signed` | You typed a value that is not the request's fingerprint. The computed value is shown **only after** a typed mismatch. | Check the fingerprint on the device and type it again. Spaces, colons and upper case are ignored. |
| Fails | `the CA in --ca-dir is not the CA in the config's ca_cert: the server would not trust the certificate` | `--ca-dir` holds a different CA from the `ca_cert` of the configuration. | Use the CA that the configuration trusts, or update the configuration if you changed CA on purpose. |
| Fails | `unusable certificate authority: the private key does not belong to the certificate` | `ca.pem` and `ca.key` in `--ca-dir` are not a pair. | Restore the matching files. Do not mix files from two CAs. |
| Fails | `unusable certificate authority: the certificate is not a CA` | `ca.pem` is not a CA certificate. | Use the CA certificate from `ca init`. |
| Fails | `private key <dir>/ca.key is accessible by group or others (mode <mode>); run \`chmod 600 ...\`` | The CA key has a mode with group or other bits set. | Run the `chmod 600` the message shows. |
| Fails | `the request must be a P-256 key signed with ECDSA-SHA256 or a P-384 key signed with ECDSA-SHA384 (...): another key type was given` (or `another curve was given`) | The device key is not an ECDSA P-256 or P-384 key. | Create the device key as P-256 (`prime256v1`) or P-384 (`secp384r1`). |
| Fails | the same message, ending in `signature algorithm <oid>` | The request's digest does not match its curve. `openssl req` uses SHA-256 by default, also for a P-384 key. | Sign a P-256 request with SHA-256 and a P-384 request with SHA-384 (`openssl req ... -sha384`). |
| Fails | the same message, ending in `the public key point is not uncompressed` | The request holds a compressed point. | Write the public key uncompressed. |
| Fails | `unusable certificate authority: its key is not ECDSA P-384: ...` | The CA was created by an earlier build of Burrow. | See [replacing the CA](operations.md#replacing-the-ca). |
| Fails | `invalid certificate request: not a single PEM certificate request` | The file is not one PEM block labelled `CERTIFICATE REQUEST`, or it has text before or after it. | Send the request file as it was written, with nothing added. |
| Fails | `invalid certificate request: data after the certificate request` | There is extra data after the request block. | Send exactly one request. |
| Fails | `invalid certificate request: not a certificate request` | The block does not parse as a request. | Regenerate the request. |
| Fails | `certificate error: ...` | The request's signature does not verify, so the request was altered or damaged. | Regenerate the request. |
| Fails | `<path> is too large to be a certificate request` | The file is larger than 16 KiB. A device request is a few hundred bytes. | Check that you passed the request file, not another file. |
| Fails | `invalid name: the device label is empty` | The label is empty after removing control characters and spaces. | Give a label, for example `phone`. |
| Fails | `invalid name: the device label contains a format character` | The label contains a zero-width or direction-control character. These are refused, not removed. | Use plain characters. |
| Fails | `no such user` | The `--user` name is not in the registry. | Check `users list`. |
| Fails | `that user is disabled` | The user is disabled. Disabled users cannot receive new devices. | Only enroll for an active user. There is no re-enable command. |
| Fails | `<path> already exists; refusing to overwrite it` | The `--out` bundle already exists. | Use a new `--out` path. |
| Fails | `cannot read <path>: ...` | The request file cannot be read. | Check the path and the file's mode. |

A failed `enroll sign` after the bundle was written removes the bundle again, so the file you asked for is never left without a registry entry.

## Inspecting the state

Two commands show what the registry holds. Both print to standard output, and both are safe to run while the server runs.

```bash
sudo -u burrow burrow-server users list --config /etc/burrow/burrow.toml
sudo -u burrow burrow-server devices list --config /etc/burrow/burrow.toml
sudo -u burrow burrow-server devices list --config /etc/burrow/burrow.toml --user alice
```

`users list` prints `ID`, `NAME`, `STATUS` (`active` or `disabled`) and `SHARE`.

`devices list` prints `FINGERPRINT`, `USER`, `LABEL`, `STATUS` and `EXPIRES`. Its `STATUS` is `revoked` when the device is revoked, `expired` when its expiry has passed, `user disabled` when the device's user is disabled, and `active` otherwise.

A device of a disabled user shows `user disabled`, and the server refuses it. A device that is revoked or expired keeps that more specific status even if its user is also disabled.

To check the marker of a share by hand, as the account that owns the share:

```bash
cat /srv/burrow/shares/alice/.burrow-share; echo
```

The output must be the user's ID from `users list`, with nothing else. The `echo` only adds a line break for display.

## Photo symptoms

| Symptom | Cause | Fix |
|---|---|---|
| A photo arrives with ` (2)` in its name | A file with that name already exists in the same folder: a different photo with the same name, or a file placed there by hand. Names are not compared as text; the first free name is used. Also expected after a restore from an older registry (see [operations.md](operations.md#registry-backup-and-restore)). | Nothing to do. Check the folder if you expected the original name. |
| A photo is stored again for another user | Duplicates are detected per user, by design. Two users with the same photo each get their own copy. | Nothing to do. This is the isolation rule. |
| `HEAD` says `404` for a photo that is in the share | The row for that photo is missing, or it belongs to another user, or its file was removed and the row was dropped. | The client sends the photo again. |
| A photo is in a folder called `unknown-date` | The upload did not send `X-Burrow-Taken-At`. Photos without a date go into `unknown-date/` instead of `<YYYY>/<MM>/`. | Send the capture date, or accept the folder. |
| A photo was sent but is missing from the share | The upload was refused (`400`, `408`, `413`, `503`, `507`), or the connection was cut, or it was revoked during the upload. Only a `201` or `200` means the photo was stored. | Check the status the client got, and the server log. |

## burrow-admin: browser and certificate

The admin UI requires a client certificate in the TLS handshake, before any page. The UI writes no log, so these problems are visible only in the browser, and in the output of the commands. The messages quoted are the ones the code prints.

| Symptom | Cause | Fix |
|---|---|---|
| The browser shows a connection error such as `ERR_BAD_SSL_CLIENT_AUTH_CERT`, or the connection is reset, and no page appears (not a login page) | No certificate was chosen, the chosen one is not signed by the admin CA (for example a device bundle, or the certificate from an earlier `init`), or the identity is not in the keychain. | Import the current `admin-client.pem` and key (see [admin-ui.md](admin-ui.md#import-the-client-certificate-macos)), and choose **Burrow admin** when the browser asks. The UI shows no login page without a valid certificate. |
| Chrome keeps offering the old certificate after `init` was run again | The browser keeps its earlier choice. | Restart the browser. |
| A macOS keychain prompt ("wants to sign using key") appears, and the connection then fails | The prompt appears inside the TLS handshake. The key is non-extractable (`-x`), so macOS asks when it signs. The handshake gives up after 60 seconds. | Answer the prompt within 60 seconds. Whether to choose "Always Allow" is your decision. The project did not test this prompt. |
| `security find-identity` reports the identity as not trusted (`CSSMERR_TP_NOT_TRUSTED`), and the browser warns about the server certificate | `admin-ca.pem` is not trusted on the admin machine. | Compare its SHA-256 with the `admin CA sha256` line from `init`, then run `security add-trusted-cert -p ssl -k ~/Library/Keychains/login.keychain-db admin-ca.pem` (see [admin-ui.md](admin-ui.md#trust-the-admin-ca-recommended)). |
| `security import admin-client.key` fails with `Unknown format in import` | The key is not the SEC1 `EC PRIVATE KEY` that `init` writes. It was converted to PKCS#8, for example by another tool. | Use the `admin-client.key` that `init` wrote, or run `init` again (a renewal) to make a new key. |
| `init` fails with `already exists` and changes nothing | A fresh install found one of the files it would create. | Run `init` on an empty state directory, or renew: stop `serve`, delete `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem`, and run `init` again. The password is kept. |
| `init` refuses a renewal, or reports `is not a regular file; refusing to replace it` or `is not a directory`, and changes nothing | Only some of the three CA and server files are missing, or `client/admin-client.pem` or `client/admin-client.key` is a symlink or a directory. | Restore the missing files or remove the odd entry by hand, then run `init` again. `init` never follows a link. |
| `serve` fails with ``... is missing; run `burrow-admin init` first`` | `init` was not run for this state directory, or one of `admin-ca.pem`, `admin-cert.pem`, `admin-key.pem` or `admin-auth.json` is missing (for example after an interrupted renewal). | Run `init` for this state directory. |
| The browser refuses the connection after one year | The CA and both certificates are 365 days old. | Renew: stop `serve`, delete `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem`, run `init` again, and copy the new client files to the admin machine. |
| The sync server answers `received fatal alert: UnknownCA` to the admin certificate | Expected. The sync server trusts only the device CA, and the admin certificate is signed by the admin CA. The admin certificate cannot open the sync API. | Nothing to fix. Enroll a device for sync use (see [enrollment.md](enrollment.md)). |
| The login page answers HTTP 429 | Five wrong logins in a row locked the login for five minutes. | Wait five minutes. Restarting the UI also clears the lockout. |

## Where to look next

- [operations.md](operations.md) for the procedures named above.
- [configuration.md](configuration.md) for the keys and their bounds.
- The server log at `debug` for handshake reasons. Put the level back to `info` afterwards.
