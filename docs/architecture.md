# Architecture

This page is the big picture of the Burrow server for an admin or a new contributor: what the pieces are, how a request travels through them, where the data lives and where the trust boundaries are. The reasons behind the security choices are in [security.md](security.md).

The server runs on Unix hosts only (it uses Unix file APIs directly). Continuous integration runs on Linux.

## Components

The overview figure, which shows the server host, the single listening socket and the files the server uses, is in the [README](../README.md). The client is outside the host; the admin works on the host.

| Component | What it is |
|---|---|
| `burrow-server` binary | One executable with subcommands: `serve` runs the server; `init`, `ca`, `users`, `enroll` and `devices` are administration commands that run once and exit. See [cli.md](cli.md). |
| `burrow-pki` crate | The certificate helpers shared by the server and its commands: the one definition of a device fingerprint, random certificate serial numbers, the certificate authority (creation, loading, issuing server and device certificates), certificate request checks and device label cleaning. |
| `burrow-server` crate | Everything else: configuration, the registry, the TLS verifier, the accept loop, the HTTP routes, photo storage and the administration commands. It is both a library (`burrow_server`) and the binary. |
| Registry | One SQLite file (`database` in the configuration). It is the only source of identity: it maps a certificate fingerprint to a device and the device to exactly one user. It also holds photo metadata. |
| Shares | One folder per user on the host (a local disk or a mounted network share). Photos are plain files inside it. |
| Certificate authority (CA) | Two files, `ca.pem` and `ca.key`, created by `ca init`. The CA signs the server certificate and every device certificate. The server only needs the CA certificate (`ca.pem`, the `ca_cert` key); only the administration commands `ca issue-server` and `enroll sign` read `ca.key`. |
| Server certificate and key | `server.pem` and `server.key`, issued by `ca issue-server`. They identify the server to devices. |

There is a single process and a single listening socket. Administration commands are separate short-lived processes that read and write the same registry file. Because the running server looks the device up in the registry on every handshake and every request, a change made by a command (a revocation, a disabled user) takes effect without a restart.

The server does not need to know what kind of device is calling. Nothing in the protocol is specific to a platform (see [Future clients](#future-clients)).

## The admin web UI

`burrow-admin` (crate `server/crates/burrow-admin`) is a second program, optional, that runs the administration tasks from a browser. It calls the same `burrow_server::admin` functions as the `burrow-server` commands, so the rules are enforced once. It runs its own HTTPS listener, with a server certificate signed by a separate admin CA (`Burrow admin CA`, whose key is not kept after `init`). The listener requires a client certificate from that admin CA, and then a user name and password. It serves only peers on loopback, private or link-local addresses, and it has no JavaScript. The admin CA is separate from the device CA: a device certificate cannot open the UI, and the admin certificate cannot open the sync API. The server's `serve` listener is unchanged. The details are in [admin-ui.md](admin-ui.md).

## The path of a request

A connection goes through these stages, in this order. Each stage can refuse the connection, and a refusal never reaches the next stage.

1. **Start-up** (once). `serve` reads the configuration, raises the soft open-files limit to the hard limit, opens the registry (it must already exist; only `init` creates it) and applies pending migrations, builds the TLS configuration, builds the photo store, deletes leftover temporary upload files from every share that passes its marker check, and only then binds the listening socket.
2. **Accept loop.** A connection permit (`max_connections`) is taken before `accept()`. Over the cap, clients wait in the kernel backlog. Each accepted socket gets its own task.
3. **TLS handshake**, bounded by `handshake_timeout_secs`. TLS 1.3 only, with the key exchange group `SecP384r1MLKEM1024`, `X25519MLKEM768` or `secp384r1`, and a client certificate is required. The verifier checks the chain against the CA certificate (the only trust root), then looks the certificate's fingerprint up in the registry. Any failure is a TLS alert and the connection ends.
4. **Device connection cap.** The fingerprint is computed again from the certificate the handshake verified, and the connection is counted against `max_connections_per_device`. An excess connection is dropped before a byte is read from it.
5. **HTTP setup.** The connection is served with HTTP/1.1 or HTTP/2 (chosen by ALPN). The stream is wrapped so that a connection that moves no application bytes for `idle_timeout_secs` is closed. HTTP/1 gets a header read timeout; HTTP/2 gets at most 16 concurrent streams and a 16 KiB header list limit. The device fingerprint is attached to the connection as a request extension that handlers cannot construct.
6. **Registry layer.** A layer in front of every route, and in front of the fallback for unknown paths, looks the fingerprint up again for each request. If the device is allowed, the resulting `AuthenticatedUser` (user id, user name, device fingerprint) is attached to the request. Otherwise the request is answered `403` (the registry said no) or `503` (the registry gave no answer) and the connection is closed. There is no route that skips this layer.
7. **Routes.** `GET /v1/whoami`, `PUT` and `HEAD /v1/photos/{sha256}`, and `POST /v1/photos/have`. Handlers learn who is calling only from the `AuthenticatedUser` extractor. See [api.md](api.md).
8. **Photo storage.** Every access to a share is blocking file I/O, so it runs on the blocking thread pool, under a per-user slot and a global slot, with timeouts. The share folder is found through the registry from the authenticated user id, opened once, and its marker is checked through that open handle. See [storage.md](storage.md).

Shutdown is on `SIGTERM` or Ctrl-C: the server stops accepting, lets connections finish their in-flight requests and closes them, and gives up waiting after 10 seconds.

The blocking thread pool is fixed at 512 threads. The configuration limits are sized against that number: share I/O may use at most half of it (`max_share_ops` is at most 256) and registry lookups at most a quarter (`max_registry_lookups` is at most 128), so the two together can never fill the pool. See [configuration.md](configuration.md).

## Module map

Everything below is in `server/crates/burrow-server/src/` unless stated otherwise.

| Module | Role |
|---|---|
| `main.rs` | Builds the runtime with the fixed blocking pool and runs the parsed command line. |
| `cli.rs` | Command line definition (clap), output of the administration commands, the `enroll sign` key confirmation, and `serve` with its signal handling. |
| `admin.rs` | What the administration commands do: registry creation, CA and server certificate files, users, enrollment, devices. The only code that reads the CA private key. |
| `config.rs` | Strict TOML configuration, defaults and the validation of limits. |
| `server.rs` | The accept loop: connection permits, handshake and header timeouts, the per-device cap, HTTP/2 limits, graceful shutdown and the open-files limit. |
| `tls.rs` | TLS 1.3 server configuration, PEM loading (a private key readable by group or others is refused) and the verifier that adds the registry check to the standard client certificate verification. |
| `app.rs` | The router, the per-request registry layer and the `AuthenticatedUser` extractor. |
| `registry.rs` | The SQLite registry: schema migrations, device lookup, users, devices, photo rows and the cap on concurrent lookups. |
| `device_slots.rs` | Counts live connections per device fingerprint. |
| `idle.rs` | I/O wrapper that fails a connection after `idle_timeout_secs` without application bytes. |
| `photo_api.rs` | The photo routes: header parsing and mapping to the photo store. |
| `photos.rs` | Photo storage: validation, per-user and global slots, streaming upload to a temporary file, hash check, placement, recording, start-up sweep. |
| `share_fs.rs` | File system operations inside a share with `openat` and no-follow semantics, temporary files and no-replace placement. |
| `share_marker.rs` | The `.burrow-share` marker that ties a share folder to one user id. |
| `names.rs` | The safe-name rules shared by user names and photo file names, and the collision suffix. |
| `logging.rs` | Logging setup: level from the configuration only, output to standard error. |
| `burrow-pki/src/lib.rs` | The device fingerprint definition, random serial numbers and the list of format characters refused in names and labels. |
| `burrow-pki/src/authority.rs` | The CA: creation, loading, issuing the server certificate and device certificates, certificate request parsing and label cleaning. |

## Data model

The registry is one SQLite file in WAL mode, created with mode `0600` by `init` (the `-wal` and `-shm` side files get the same mode). Its directory must not be writable by group or others. The tables are `STRICT`, timestamps are Unix seconds, and the schema is versioned by two migrations (`PRAGMA user_version` is 2). User ids are never reused (`AUTOINCREMENT`).

[storage.md](storage.md) shows how the tables relate to the files on a share. The columns are:

**`users`**

| Column | Type | Meaning |
|---|---|---|
| `id` | integer, primary key, autoincrement | The user id. It is also written in the share marker. |
| `name` | text, not null, unique | Safe user name, stored in Unicode NFC form. Names are compared ignoring case and normalization. |
| `share_path` | text, not null | Canonical absolute path of the user's share folder, stored when the user was added. |
| `disabled_at` | integer, nullable | Time the user was disabled. Empty means active. |

**`devices`**

| Column | Type | Meaning |
|---|---|---|
| `fingerprint` | text, primary key | Lowercase hex SHA-256 of the device certificate in DER form. |
| `user_id` | integer, not null, references `users(id)` | The one user the device belongs to. |
| `label` | text, not null | The cleaned device label, also the certificate's common name. |
| `issued_at` | integer, not null | Issue time. |
| `expires_at` | integer, not null | The certificate's own end of validity, mirrored here. |
| `revoked_at` | integer, nullable | Time of revocation. Empty means not revoked. |

An index `devices_by_user` covers `user_id`.

**`photos`**

| Column | Type | Meaning |
|---|---|---|
| `user_id` | integer, not null, references `users(id)` | The owner. Every query on this table is scoped by it. |
| `sha256` | text, not null | Lowercase hex SHA-256 of the photo bytes, verified by the server during upload. |
| `rel_path` | text, not null | Path of the file relative to the user's share, for example `2024/05/IMG_0001.jpg`. |
| `size` | integer, not null | Size in bytes. |
| `taken_at` | integer, nullable | Capture time as sent by the client. |
| `created_at` | integer, not null | Time the server recorded the photo. |

`(user_id, sha256)` is unique. The file is the photo; the row is only an index of it. A row is written last, after the file is placed, so a row never points at a file that was not stored. If an admin deletes a file by hand, the next check for that photo notices, drops the row and reports the photo missing so the client sends it again.

A device is allowed when its row exists, `revoked_at` is empty, `expires_at` is in the future and its user's `disabled_at` is empty. Every column is read with its exact type and the decision is made in Rust, so a malformed value is an error, never an accidental "allowed".

## Trust boundaries

| Boundary | Who is on each side | What enforces it |
|---|---|---|
| The listening socket | Anyone who can reach the port, versus a device with a CA-signed, registered certificate. | The TLS handshake: TLS 1.3, client certificate required, chain and registry check. Nothing is parsed as HTTP before it. |
| Between users | One user's devices versus another user's devices and data. | The user id comes only from the registry lookup of the certificate fingerprint. Every query and every path is derived from it. There is no route that returns photo bytes. |
| Between the network and the host | All clients versus the admin. | There is no remote administration. Only commands run on the host can create users, sign certificates or revoke devices. |
| Between the server process and the CA key | The running server versus the signing key. | `serve` never reads `ca.key`. Keep the key on a separate, offline medium if you can (see [security.md](security.md)). |
| The admin web UI's listener | A browser on the local network, holding the admin client certificate and the password, versus the rest of the network. | The source address check (loopback, private and link-local peers only) before the TLS handshake, then TLS 1.3 with a client certificate from the admin CA, then the password login. It is not part of the device trust boundary: the admin CA is not the device CA, and it does not share the device listener's socket. See [admin-ui.md](admin-ui.md). |
| The host itself | The admin and anyone with access to the host versus everyone else. | The host is trusted: photos are plain files and the registry and keys are plain files. Protecting them is the host's job. |

## Future clients

The server is built so that an iOS app and a later Android app can use it unchanged:

- The transport is standard HTTPS: TLS 1.3 with a client certificate, HTTP/1.1 or HTTP/2.
- Enrollment exchanges plain PEM files. The device makes a P-256 key (or P-384) and a PEM certificate request (`CERTIFICATE REQUEST`, ECDSA with SHA-256, or SHA-384 for P-384), and gets back a PEM bundle: its certificate followed by the CA certificate. See [enrollment.md](enrollment.md).
- Photos are identified by the SHA-256 of their bytes, named by a percent-encoded UTF-8 header and dated by an RFC 3339 header. See [api.md](api.md).
- Nothing depends on an Apple service or an Apple-only format, and the server never learns which platform a client runs on.

Contact sync is planned but not implemented: the server has no contacts route and no contacts storage today.
