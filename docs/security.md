# Security model

This page describes what the Burrow server protects, against whom, how, and where its protection stops. It is written from the code and the tests, and it states the limits as plainly as the guarantees. Security and privacy take precedence over features, convenience and speed in this project: a change that conflicts with the rules below is a bug.

## Goals and non-goals

### Goals

- **Only registered devices get in.** Every connection and every request is tied to a device certificate issued by the admin's own CA and listed in the registry. There is no anonymous route, no password, no token and no second way in.
- **Everything on the network is encrypted.** TLS 1.3 only, with mutual authentication. There is no plaintext listener and no fallback.
- **Users are isolated.** A user can reach only their own data. Only the admin, working on the host, can see everything.
- **Revocation is immediate.** Revoking a device or disabling a user stops that device or user at its next request, including on connections that are already open.
- **The server collects nothing.** No telemetry, no analytics, no outbound network traffic, and no personal data in the logs.
- **Failure is closed.** When the server cannot decide (the registry is unreadable, a share is not mounted), it refuses and writes nothing.

### Non-goals

- **No encryption at rest, by design.** Photos are stored as plain files in each user's share, and the registry and keys are plain files too. Encryption in Burrow is for transport only. Reasons: the admin must be able to see, back up, browse and move the files with ordinary tools; the server is self-hosted, so the host is run by the same person who trusts the server with the data; and a key that the server needs in order to read photos at upload time would sit on the same host anyway, so it would add complexity without protecting against anyone who has the host. Protecting the data on disk (full-disk encryption, an encrypted volume, access control on the host and the NAS, backups) is the host's job.
- **No protection against a compromised or malicious host or admin.** The admin and the host are trusted. See the threat model below.
- **No end-to-end encryption.** The server sees the photo bytes (it must hash them and store them as files).
- **No remote administration of the sync server.** There is no admin API and no admin certificate role. Administration is done by commands on the host. The one exception is the separate, optional [admin tool](#the-admin-tool-burrow-admin), which is never part of `serve`.
- **No complete denial-of-service protection.** The server bounds what each connection, device and user can consume, but a determined attacker who can reach the port can still degrade it. See [Resource exhaustion](#resource-exhaustion).

### Assumptions

- The host, its operating system, its clock and the account that runs the server are trusted and kept up to date.
- The CA private key and the server private key are kept secret by the admin.
- Devices keep their own private keys safe. The server never sees a device private key, so this is outside its control.
- Whoever can write to a user's share folder, the registry or the key directories is as trusted as the admin.

## Threat model

| Actor | What they can do | What they cannot do |
|---|---|---|
| **Outsider without a certificate** (can reach the port) | Open TCP connections and start TLS handshakes. Fill the connection permits (`max_connections`) for up to the handshake timeout each, which can keep legitimate clients waiting. See the gaps below. | Reach any application code: a client without a certificate gets a TLS alert (`CertificateRequired`), and one with a certificate from another CA gets `UnknownCA`. Read, write or probe anything. Downgrade to TLS 1.2 or plaintext (both are refused). |
| **Holder of a valid device certificate and key** (before it is revoked) | Act as that one device of that one user: call `GET /v1/whoami` (learns its own user name and fingerprint), upload photos into that user's share (there is no disk quota), ask whether it has photos it already knows the hash of, use up shared limits. | Download, list, delete or overwrite any photo (there is no such route, and placement never replaces a file). Name another user, another path or another share. Claim a hash for different content (the body is hashed and must match). Keep working after revocation. |
| **Malicious or curious other user** (own valid devices) | The same as the row above, for their own account. Degrade availability for others by using shared global limits. | See, probe or overwrite another user's photos: queries and paths are derived from the certificate, there is no cross-user deduplication and no read route. |
| **Stolen device** | Everything the device holder can do, until the admin revokes the device (`devices revoke`) or its certificate expires (365 days). | Continue after revocation. Learn any other device's key. Read the stored photos over the network. |
| **Stolen server key** (`server.key`) | With control of the network path, impersonate the server to devices and read what they upload. | Authenticate as a device, or relay traffic to the real server (that needs a device private key). The server certificate cannot be revoked before it expires (730 days): devices trust the CA, not one certificate. The only early cutoff is a new CA and re-enrolling every device, unless a client pins the server key (a client decision). |
| **Stolen CA key** (`ca.key`) | Issue server certificates, which gives the same power as a stolen server key. Issue device certificates. | Get a forged device certificate accepted: the server also requires the certificate's fingerprint to be in the registry, so the attacker would also need write access to the registry. |
| **Compromised host or server process** | Everything: read every photo and the registry, read the keys, edit the registry to enrol their own certificate, replace the server binary. | Nothing is protected from this actor. This is the stated limit of the model (see "No encryption at rest"). |

How the pieces fit: a CA-signed certificate is necessary but not sufficient, because the registry has the last word. That is why a stolen CA key alone does not open the server, and why revoking a device cuts it off even though its certificate is still cryptographically valid.

## mTLS design

The figure shows the handshake, the second check on every request and the three kinds of refusal.

![mTLS handshake and per-request registry check](img/mtls-handshake.svg)

### Transport

- **TLS 1.3 only.** The server is built with the rustls library and the aws-lc-rs cryptography provider, with the provider chosen explicitly and never installed process-wide. TLS 1.2 and older are not offered, and a TLS 1.2 client is refused (tested). The only trust root is the one CA certificate named by `ca_cert`, and that file must hold exactly one certificate.
- **Client certificate required.** The server never accepts an anonymous client. The verifier is the standard WebPKI client verifier with the registry check added; every method of the verifier is delegated explicitly rather than left to defaults.
- **No session resumption.** Session storage is disabled and no tickets are sent, so every connection pays for a full handshake and a fresh registry check, and a revoked device cannot resume.
- **Key exchange.** Only `SecP384r1MLKEM1024`, `X25519MLKEM768` or `secp384r1` is accepted; X25519 or P-256 alone is refused (tested on both listeners). A client that offers one of these two hybrid groups gets it, even if it sent a classical key share first. See [elliptic curves and the post-quantum transition](#elliptic-curves-and-the-post-quantum-transition).
- **Certificates.** Burrow creates ECDSA P-384 keys and signs every certificate with SHA-384. Device keys may be P-256.
- **ALPN `h2` then `http/1.1`.** There is one listening socket. There is no plaintext listener, no anonymous route and no health check: even a monitoring probe needs a registered device certificate.
- **Certificate roles are separated.** A device certificate carries only the `clientAuth` usage, a server certificate only `serverAuth`. A server certificate used as a client certificate is refused by the server, and a device certificate used as a server certificate is refused by the client (both tested).
- **Key file hygiene.** The server refuses to start if the server key file is accessible by group or others, like `ssh` does. Key and certificate files are created with explicit modes (`0600` for keys, `0644` for certificates) and are never overwritten. The check and the read use the same open file, so there is no gap to exploit.
- **Where the secrets are.** The only secrets in the configuration are paths to key files. No secret is read from the environment.

### Three identity checks

The device is checked against the registry at three moments. Each is a lookup of the certificate fingerprint (lowercase hex SHA-256 of the certificate in DER form), and the device is allowed only if it exists, is not revoked, has not expired, and its user is not disabled.

1. **In the TLS handshake**, after the certificate chain has been validated. A device that is not allowed never completes a connection.
2. **On every request.** A layer in front of every route re-checks the registry, so a revocation also stops connections that were opened earlier. It also enforces expiry on long-lived connections: the certificate's end of validity is mirrored in the registry (`expires_at`) and compared with the current time on each request, whereas the TLS library checks certificate expiry only at handshake time.
3. **Just before a photo is recorded.** An upload can take a long time. After the file is written and placed, and before its database row is inserted, the writer checks again that the same device still belongs to the same user and is allowed. If not, the file is removed, nothing is recorded and the answer is `403`.

A request that has already passed check 2 and is only reading is not interrupted midway: revocation takes effect at the next request or handshake, and an upload in progress is stopped from being recorded by check 3.

### Fail closed, and why 403 differs from 503

Any error while consulting the registry is a refusal: a missing or locked or malformed database, a lookup that found no free slot (a request waits up to 250 ms for one, a handshake never waits and is refused at once), a value that does not parse. Nothing is ever allowed "by default".

At the HTTP layer the server distinguishes two cases, because they need different client behaviour:

| Status | Meaning | What a client should do |
|---|---|---|
| `403` | The registry answered and the device is not allowed (unknown, revoked, expired, or its user is disabled). | Stop. The identity is no longer valid. Tell the user, who must be enrolled again. |
| `503` | The registry gave no answer (unreadable, locked, or too busy), on the per-request check or while a photo request was being handled, or a share is unavailable. This is not a revocation. | Retry later and keep the identity. |

Both refusals of the per-request device check close the connection (HTTP/1.1 gets `Connection: close`, HTTP/2 gets a graceful shutdown after in-flight requests finish). A `503` that comes from a photo route (the registry or the share failed while the photo was being handled) does not close it.

During the TLS handshake this distinction does not exist. A denial, a registry outage and a saturated lookup cap all end the handshake with the same TLS alert (`AccessDenied`), because an alert cannot carry a status. A client that is refused in the handshake therefore cannot tell a revocation from an outage. In TLS 1.3 the client finishes its side of the handshake before the server has verified the client certificate, so the refusal usually reaches the client as a fatal alert on its first read or write rather than as a failed connect.

The handshake lookup is a synchronous call inside the TLS library. It is bounded: it never waits for a free lookup slot (with none free, the handshake is refused at once) and the database is opened with a 100 ms busy timeout. Only the per-request check waits, for up to 250 ms. It is reached only by a client whose certificate chain is already valid.

### Revocation

The figure shows what happens when the admin revokes a device or disables a user, on an open connection, on a new connection and while the registry is failing.

![Revoking a device or disabling a user](img/revocation.svg)

Revoking a device (`devices revoke`) or disabling a user (`users disable`, which covers all of the user's devices) writes the registry. Nothing else is needed and no restart. Revoking twice is harmless. A revocation or a disable does not delete any photo: the files and rows stay on the share.

## Elliptic curves and the post-quantum transition

The [ANSSI advisory of 18 December 2026](https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/) asks, as a precaution, for elliptic curves of at least 384 bits, as large as possible, for hybrid post-quantum key exchange as soon as possible, and for the ability to change algorithms. Burrow follows it in part. This is not a claim of conformity or of quantum resistance.

What Burrow does:

- Every key it creates (device CA, admin CA, both server certificates, the admin client) is ECDSA P-384, and every certificate it signs uses SHA-384. P-521 is not used, because Apple's TLS stack did not advertise it for signatures when this was checked (macOS 27.2.1).
- Both listeners accept only the key exchange groups `SecP384r1MLKEM1024`, `X25519MLKEM768` and `secp384r1`.

Where it deviates:

- **Device keys may be P-256.** Hardware protection against key extraction (the Secure Enclave, StrongBox) is chosen over the larger curve. A broken device key gives access to one user's account, until the certificate expires (one year) or the device is revoked. The public key is not secret: do not count on it being unknown.
- **Clients without post-quantum support are accepted on P-384.** A recorded session of such a client could be decrypted by a future quantum computer.
- **`X25519MLKEM768` is transitional.** The advisory's annex accepts it for now, but it does not fully meet the recommendation. It is what Apple's TLS stack offers: it did not offer `SecP384r1MLKEM1024` when checked, and an app cannot choose.
- **Authentication is not post-quantum.** The certificates are ECDSA only. ANSSI does not yet consider post-quantum certificates mature, and Apple's TLS stack advertised no ML-DSA.
- **Changing the CA means enrolling every device again**, because the server trusts exactly one CA.

## Identity and per-user isolation

### Identity comes only from the certificate

The chain is: verified client certificate, then its SHA-256 fingerprint, then the device row, then the user row in the registry. The result is an `AuthenticatedUser` that has no public constructor and no way to be built from request data. The accept loop attaches the fingerprint of the certificate it verified, in a type that handlers cannot construct; the request layer resolves it; handlers read the caller only from the `AuthenticatedUser` extractor. A handler mounted outside the request layer gets no identity and is refused.

Consequently no header, query parameter, path segment or body can carry or override a user id. Tests send `X-User`, `X-Burrow-User`, `Authorization: Bearer ...` and `?user=...` and check that files still land in the caller's own share. The only things a client chooses in a photo upload are the photo's hash, its display name and its capture date.

### Every query and path is scoped

- Every query on the `photos` table takes the authenticated user id. A row of another user cannot be read, probed or changed through it.
- The share folder is found through the registry from that user id, never from the request.
- Folders inside a share are named from digits (`YYYY/MM`, taken from the capture date) or the fixed name `unknown-date`. Only the file name comes from the client, and it must be a single safe path component (see [Filename safety](#filename-safety)).

### No cross-user deduplication, so no probing

A photo is "already present" only for the user who uploaded it. `HEAD /v1/photos/{sha256}` and `POST /v1/photos/have` look only at the caller's own rows. If Bob uploads bytes that Alice already has, the server stores them again in Bob's share and answers as for a new photo. Nothing in an answer or a status code depends on whether another user holds the same photo. The cost is some extra disk space, which is the price of not leaking that fact.

### No route returns photo bytes

The server has four routes: `GET /v1/whoami`, `PUT /v1/photos/{sha256}`, `HEAD /v1/photos/{sha256}` and `POST /v1/photos/have`. None of them returns the content of a stored photo, and none lists, deletes or replaces one. A stolen device or a malicious user therefore cannot exfiltrate photos over the network, only add to their own user's share. See [api.md](api.md).

### Admin visibility

The admin sees all photos through the host: the share folders are ordinary directories, and the CLI lists users and devices. There is no remote admin API and no admin certificate role on the sync server, so the ability to see everything cannot be reached over the sync network. The optional admin tool is a separate local-network listener with its own limits and shows no photo content (see [the admin tool](#the-admin-tool-burrow-admin)).

Isolation between users is enforced by the server process, not by the operating system. One service account owns every share, so a bug in the server, or any account that can read that account's files, can read every user's photos. This is why the host must be trusted and its access controlled.

When an admin adds a user, the share must already exist, its canonical path must not contain or sit inside another user's share (decided by folder identity, not by path text, so symlinks, bind mounts and case differences cannot hide an overlap), and a marker is written into it (see below). A user name that differs from another only by case or Unicode normalization is refused, because on a case-insensitive or normalizing file system the two would share a folder.

## Data at rest

Photos are plain files. There is no encryption, hashing of names or other obfuscation of the stored data.

| What | Mode | Notes |
|---|---|---|
| Registry file (and its `-wal`, `-shm` files) | `0600` | Its directory must not be writable by group or others, or the server and `init` refuse to use it. |
| Share folders created by the server (`YYYY/MM`, `unknown-date`, `.burrow-tmp`) | `0750` | Set explicitly with `chmod`, so the umask cannot make them wider or narrower. |
| Photo files and the marker | `0640` | Same reason. |
| `ca.key`, `server.key` | `0600` | Created exclusively; existing files are never overwritten. |
| `ca.pem`, `server.pem` | `0644` | Public. |
| Enrollment bundle | `0640` | Holds no secret. |
| Directory created for CA or server files | `0700` | An existing directory that group or others can write to is refused. |

The share folder itself is created and secured by the admin, not by the server. Its permissions are the admin's choice.

### The share marker

Each share root holds a small file, `.burrow-share`, that contains the owning user's id in decimal. It exists because a network share that is not mounted looks like an empty local folder, and a server that wrote into it would silently fill the local disk (and a later mount would hide the data). Before any access to a share, for writes and for reads, the server checks that the marker is present and holds the right id. If the marker is missing or wrong, the request fails with `503` and nothing is written anywhere. A share on a read-only file system is refused the same way for uploads. Reading is protected too: a `have` check on an unmounted share fails instead of answering "everything is missing", which would cause a mass re-upload.

The marker is verified relative to the folder handle that was just opened, not by path, and the same handle is used for everything afterwards. A folder swapped in behind the path later can neither pass the check for the wrong user nor receive a write. The marker is refused if it is a symlink, not a regular file, or larger than a few bytes. Marker creation never overwrites an existing file and never follows a link. User ids are never reused, so a marker left by a removed user cannot match a later one.

### Symlinks and races

Inside a share, a link is never followed:

- Every path component is opened relative to its parent with `openat` and `O_NOFOLLOW`. Folders are created one component at a time. There is no check-then-use gap on a path.
- Photos are written to a temporary file in `<share>/.burrow-tmp/` (random name, created exclusively) and then moved into place with an atomic no-replace rename (`renameat2` with `RENAME_NOREPLACE`, or its macOS equivalent), or with a hard link followed by an unlink on file systems that lack it. A plain rename or a copy is never used, so an existing file is never replaced. If a file or link already has the wanted name, the photo is stored under a numbered name instead and the existing entry is left untouched.
- Taken names are detected only by the create failing, never by comparing strings, because a share may fold case or normalize Unicode.
- The photo is hashed while it streams and the result must equal the hash in the URL, or the temporary file is deleted and the answer is `400`.
- If the hash matches a photo the user already has (an identical upload raced), the new file is removed and the answer is as for an existing photo.
- After the file is placed, the file and each folder level are flushed to disk before the row is written. The row comes last, so a row never points at a file that was not stored.
- Temporary files left by a crash are deleted at start-up, only in shares that pass their marker check.

One limit: the share root is opened by the canonical path stored when the user was added, and only its last component is checked for a link. Intermediate components are followed, because a mount point or a link above the share is the admin's own arrangement. A swap higher up is caught by the marker check unless the attacker can also create a folder with a matching marker, and that attacker already has write access to the host's storage.

## Filename safety

A name is never rewritten and never trusted. User names and photo file names follow the same rules. A name that breaks one is refused (`400` for a photo, an error for a user) and nothing is written. A safe name:

- is not empty and has at most 240 bytes for a photo (64 for a user), which leaves room for the collision suffix;
- contains no `/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`, no NUL or other control character, and no Unicode format character (zero-width and direction-override characters that make two names look alike);
- is not `.` or `..`, does not start with a dot (so an upload can never target `.burrow-share` or `.burrow-tmp`) and does not end with a dot or a space;
- is not a reserved Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, also with an extension and in any case).

The name arrives in the `X-Burrow-Filename` header, percent-encoded UTF-8. Bad escapes, invalid UTF-8, a repeated header or a missing one are refused before the name rules apply. If a different photo already uses the name, the new one gets ` (2)`, ` (3)` and so on before the extension, up to ` (999)`; after that the answer is `409`.

The year and month folders use the capture date as the client wrote it (an RFC 3339 value, with no conversion to UTC). A photo sent without a date goes to `unknown-date/`.

File names are never logged.

## Resource exhaustion

The limits below apply before or after authentication as shown. The defaults are from the code; see [configuration.md](configuration.md) for ranges and the rules that relate them.

| Defence | Default | Effect |
|---|---|---|
| Connection cap (`max_connections`) | 256 | A permit is taken before `accept()`. Over the cap, clients wait in the kernel backlog and cost one socket. Handshakes count. |
| Handshake timeout | 10 s | A handshake that does not finish is dropped. |
| Header read timeout | 10 s | The time a client has to send request headers. Applies to HTTP/1 only. |
| Idle timeout | 60 s | A connection that moves no application bytes in either direction is closed, whatever it is doing. Bytes reset it, so long transfers are not cut. It counts bytes above TLS, so TLS housekeeping cannot keep a connection alive. No HTTP/2 liveness pings are sent, on purpose. |
| Per-device connection cap | 8 | Counted by certificate fingerprint after the handshake. An excess connection is dropped before a byte is read. |
| HTTP/2 limits | 16 streams per connection, 16 KiB header list | With the per-device cap, a device has at most 8 x 16 requests in flight. |
| Upload size (`max_photo_bytes`) | 512 MiB | Counted on the bytes actually streamed, not on `Content-Length`. Over it: `413`. |
| Silent uploader | 10 s (`io_timeout_secs`) | A client that stops sending during an upload gets `408` and gives back its slots. |
| Total upload time | 3600 s (`max_upload_secs`) | A client that trickles one byte just before each silence timeout still gets `408` and loses its slots after this long. The default is long on purpose, so honest uploads of large photos on slow links can finish; there is no minimum transfer rate. |
| Share operation slots | 64 global, 8 per user | A blocking share operation holds its slots until its thread really ends, so a hung mount can hold only that many threads. Further reads get `503` after waiting up to the I/O timeout, and further uploads get `503` at once. |
| Writer slots | 16 global, 4 per user | Slow uploaders cannot take every share slot: some stay free for reads. An upload over a cap is refused at once, never queued, so a refused upload holds no slot and, under HTTP/2, cannot use the connection's shared receive window to stall the uploads that are being written. |
| Registry lookup cap | 16 global, 4 per device | Handshakes and requests share it. A request waits at most 250 ms for a slot, then is refused with `503`. A handshake never waits: with no free slot (the device's or a global one) it is refused at once. The per-device cap stops one device from taking every slot. |
| `have` list size | 1000 hashes | A larger list is refused, and the request body is limited to what that allows. |
| Blocking thread pool | 512 threads | Fixed. Share operations may use at most half and registry lookups at most a quarter, so they cannot fill it together. |
| Open files | raised to the hard limit | The soft limit is raised at start-up (to 10240 when the hard limit is unlimited), since every connection, lookup and share access uses a descriptor. |

Failures are answered with an empty body and a status code only, so the server does not describe its internals to a client.

### Remaining gaps

- **Colluding enrolled devices.** The caps are per device and per user, but some are shared. Enough enrolled devices acting together can exhaust the global connection permits (256 connections, 8 per device) or the global writer slots (16 writers, 4 per user) and slow other users. An enrolled device is trusted not to do this; revoke one that does.
- **No per-IP limit before authentication.** An outsider who can reach the port can open connections and hold them for the handshake timeout, up to `max_connections` of them, which delays legitimate clients. The server does not log peer addresses. Keep the listener on a private network, a VPN or behind a firewall that rate-limits, and use the firewall's logs to see who is knocking.
- **No disk quota.** A registered device can fill the share's file system. A full disk answers `507`. Use file system quotas per share.
- **Handshake lookups are blocking.** The registry check in the TLS handshake runs on an async runtime worker and does blocking SQLite I/O there, for at most the 100 ms read busy timeout. It never waits for a slot, so a burst of handshakes cannot queue up, but a device that opens more handshakes at once than its per-device cap sees some of them refused and has to retry. A locked registry can briefly occupy workers; the number of such lookups is bounded by the lookup caps.
- **Shared limits and fairness.** One user who uses their full per-user slots can slow other users who share the global slots.

## Privacy

- **No telemetry and no outbound traffic.** There is no analytics, crash reporting, update check or third-party SDK. The server code opens no outgoing connections (it only listens), does no DNS lookups and has no HTTP client. User data flows only between a user's devices and the server the admin runs.
- **Logs.** Logging goes to standard error, and its level comes only from `log_level` in the configuration (there are no environment lookups). At `info` and above the server logs: the listen address at start, the open-files limit, the number of temporary files swept at start-up, shutdown, and warnings that describe an event without naming anyone (a share failed its marker check, a share is read-only, share I/O failed with an error kind, a share I/O timeout, a registry lookup gave no answer, a registry query failed during a photo request, accept failed). `debug` adds events such as a failed or timed-out handshake or a rejected certificate, still without identity.
- **Nothing personal is logged.** User names, device labels, fingerprints, photo file names, hashes, paths and peer addresses are never logged at any level. Tests run the server at the most verbose level with users, devices and photos and check that none of these strings appears in the log. As a consequence a log line cannot tell you which user's share failed: the admin finds out by checking the shares.
- **What is stored.** The registry holds user names, device labels, fingerprints, photo hashes and relative paths. This is the data the server needs to work, and it stays on the host.
- **What commands print.** Administration commands print what the admin asked for (user names, fingerprints) to the admin's terminal. They log nothing.
- **What a device learns.** `GET /v1/whoami` returns the caller's own user name and device fingerprint, nothing else.

## The admin tool (`burrow-admin`)

`burrow-admin` is an optional web UI for the admin, a separate binary started by hand. It is a deliberate, narrow exception that the owner approved on 2026-12-20, recorded in `CLAUDE.md`. It has a password login and a network-reachable administration surface, which the server's rules do not allow. Its listener does require a client certificate, from a dedicated admin CA that is separate from the device CA. `burrow-server serve` and its mTLS listener are unchanged, and `burrow-server` does not depend on the tool. How to install and use it is in [admin-ui.md](admin-ui.md).

The UI has three layers, checked in this order: the source address (loopback, private and link-local peers only, before the handshake), an admin client certificate in the TLS handshake, and the password login. The password is a second factor and never replaces the certificate: if the admin machine is stolen, the certificate alone must not be enough.

### What it protects, and against whom

The UI runs the same administration functions as the CLI (users, devices, enrollment, CA), so the registry rules are enforced once. It shows no photo or contact content and cannot start or stop `serve` or edit its configuration. It does not change what the sync API accepts: the admin password and the admin certificate open nothing on the sync port, and a device certificate opens nothing in the UI, because the two CAs are separate.

| Actor | What they can do | What they cannot do |
|---|---|---|
| **Stranger on the internet** | Nothing: a connection from an address that is not loopback, private or link-local is dropped before the TLS handshake. | Reach a page, as long as the tool is not port-forwarded and the source address the server sees is the real one (see the limits below). |
| **Other host on the local network** | Open TCP connections and start TLS handshakes. | Get any page: without a certificate signed by the admin CA the handshake fails with a TLS alert, and no HTTP byte is read. |
| **Holder of the admin certificate, without the password** (for example a stolen admin machine) | Load the login page and guess the password within the throttle. | Get past login without the password. Do anything else without a session, a CSRF token and, for sensitive actions, the password again. |
| **Whoever learns the admin password and holds the admin certificate** | Everything the UI offers: add and disable users, revoke devices and, if started with `--ca-dir`, create the CA, issue a server certificate and sign a device certificate for any user. | Read photos through the tool (it has no such page). They can still enrol their own device, which then uploads into a user's share, and that is the main risk below. |
| **Compromised host** | Everything, as for the sync server (see the threat model above). | Nothing is protected from this actor. |

### The CA key risk

The sync server is built so that an attacker who breaks into it cannot mint device certificates: `serve` never reads the CA key, and enrollment is offline. The admin tool can weaken this on purpose. If it is started with `--ca-dir`, the device CA key is readable by a process that serves a page on the network, which needs the admin certificate and the password. Whoever gets into the UI in that mode can sign a certificate for a device they control, under any active user, and that device is then accepted by the sync server. Anyone who holds both the admin certificate and the password gets this power. Admin access to the UI is therefore equivalent to the ability to enrol devices, which is the ability to upload into every user's share (there is still no route that returns photo bytes, see [No route returns photo bytes](#no-route-returns-photo-bytes)).

Mitigations:

- **CA operations are off by default.** Without `--ca-dir`, the CA and enrollment pages only say how to enable them, and no operation reads the CA key. Start the tool with `--ca-dir` only while enrolling, and restart it without the flag afterwards. The best practice stays the offline CLI with the CA key on removable media.
- **The key is read per operation** and is not kept in the tool's memory between requests. The tool runs as the OS user that owns the registry and the `0600` key and adds no privilege.
- **Enrollment keeps its confirmation.** The admin types the key fingerprint shown on the device. The server compares it, the computed value is never sent to the browser, and a mismatch consumes the pending enrollment. The signed bundle holds no secret and is returned in the response, with no temporary file.
- **The password is asked again** for every sensitive action: signing an enrollment, creating the CA, issuing a server certificate, disabling a user and revoking a device.

### Mitigations built in

- **Password storage.** PBKDF2-HMAC-SHA256, 600 000 iterations, random 16-byte salt, from `aws-lc-rs` (already a dependency). The comparison is constant time. Only the hash is stored, in `admin-auth.json` with mode `0600`, written atomically and never overwritten by `init`.
- **Initial password.** Generated by `burrow-admin init` and printed once on the terminal. Until it is changed, every page except the change-password form redirects to it. A new password has at least 12 characters and must differ from the initial one. A change ends every session.
- **Login lockout.** Failed logins are delayed (1 s, doubling up to 8 s) and, after 5 in a row, locked for 5 minutes. The count is global, because there is one account. The answer does not say whether the user name or the password was wrong.
- **Per-session re-authentication limit.** Three wrong password confirmations in a row end the session. This counter is separate from the login lockout, so a host that fails logins on the network cannot lock out the admin who is already logged in.
- **CSRF.** Every state-changing action is a `POST` form with a per-session random token. When a request carries an `Origin` header, it must match the `Host`.
- **Session cookie.** `__Host-sid`, with `HttpOnly`, `Secure`, `SameSite=Strict` and `Path=/`, so a browser accepts it only over HTTPS and with no `Domain`. The id is random (256 bits). Sessions are kept in memory only (a restart logs everybody out), expire after 15 minutes idle and 8 hours in all.
- **Response headers.** `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` and `Strict-Transport-Security`. Every dynamic value is HTML-escaped by one function.
- **No JavaScript.** The pages are server-rendered HTML with one stylesheet from the binary, no script, no third-party font or other external resource. The policy above forbids scripts, so an injection bug would not run code in the browser.
- **Peer-address filter.** Only loopback, private (RFC 1918), link-local, unique-local IPv6 and `::1` peers get a handshake. The decision uses the TCP peer address only.
- **Admin client certificate.** The handshake requires a client certificate signed by the admin CA, the only trust root of this listener (`WebPkiClientVerifier`, no anonymous client). A certificate from the device CA is refused. The client certificate is ECDSA P-384, valid one year, with the `clientAuth` extended key usage, and it opens nothing on the sync port.
- **Admin CA without a key on disk.** `init` creates the admin CA in memory, signs the UI's server certificate and one client certificate, and drops the CA key when it ends. `init` cannot issue another certificate under this CA. The CA has no name constraints, though: whoever could compute its private key from its public key could issue certificates that a machine trusting `admin-ca.pem` would accept for any site. P-384 makes that harder, not impossible. Remove the trust when you stop using the UI. Revoking the admin certificate means running `init` again, which replaces the CA.
- **TLS 1.3 only**, with the same rustls and aws-lc-rs provider as the sync server, no session resumption, and the same connection cap, header and idle timeouts. The handshake timeout is a fixed 60 seconds, because browsers wait for the certificate picker or the keychain prompt in the handshake. The UI's server certificate is signed by the admin CA (ECDSA P-384, one year) and is created by `init`, which prints the CA fingerprint for the admin to compare with the copy of `admin-ca.pem`.
- **Bounded requests.** A request body is limited to 64 KiB and a form to 32 fields.
- **Nothing sensitive is logged.** As for the sync server: no user name, label, fingerprint, path or password in any log. The initial password goes to the terminal of `init` only.

### Known limits

- **The source-address check sees only the TCP peer.** Behind a reverse proxy, a port forward, NAT or a container network (Docker's bridge, for example), every client looks like the proxy's private address and passes the filter, so the filter then protects nothing. Do not put the tool behind any of these and do not expose it to the internet. Bind it to a specific local address (`--listen 192.168.1.10:8444`) rather than `0.0.0.0` where you can, and add a firewall rule.
- **One global login lockout.** Only a holder of the admin certificate can reach the login form, so only that holder can fail five logins and keep the admin locked out for five minutes, again and again. Restarting the tool clears the lockout. The tool does not log peer addresses, so use the firewall's logs to find the source.
- **A silent peer can hold a connection for 60 seconds.** The admin listener waits up to 60 s for a handshake to finish (a browser may sit on the certificate picker or the keychain prompt), instead of the 10 s of the sync listener. A host on the local network that opens connections and says nothing can therefore fill the connection permits (`max_connections`, 256 by default) for 60 s at a time and keep the admin out. The source-address filter limits who can try; there is no per-address limit. Restarting the tool clears the connections.
- **Files are not encrypted.** The UI's certificate key, the password hash, the client key (until it is deleted from the server) and the device CA key (when used) are plain files with mode `0600`. Anyone with the host account reads them. The admin CA key is not kept anywhere. The host's protection is the answer, as for the rest of the project.
- **The client key is generated on the server.** Until the admin copies `client/admin-client.key` to the admin machine and deletes it from the server, the server's disk holds the one key that, with the password, opens the UI. This is a residual risk of keeping the key generation inside `init`.
- **Browser warning until the CA is trusted.** The browser trusts the UI's certificate only if `admin-ca.pem` is trusted on the admin machine. Otherwise it warns on the first visit. Compare the `admin CA sha256` printed by `init` with the copy of `admin-ca.pem` before you trust it or accept the warning, and accept it only for this address. An admin who clicks through without comparing could be talking to someone else on the network. Trusting the CA is optional. Its key no longer exists, but it has no name constraints (see "Admin CA without a key on disk" above), so remove the trust when you stop using the UI.
- **Renewal and revocation are a re-init.** Stop `serve`, delete `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem`, and run `init` again. This replaces the CA, the certificates and the client key, and the old client certificate stops working. The account and its password stay.
- **The password and the certificate are both needed.** There is no third factor and no per-user admin account. A stolen certificate or key without the password does not open the UI past the login page. Choose a long, unique password.
- **Sessions end on restart.** The session store, the lockout and the pending enrollment live in memory.
- **One admin certificate, no revocation list.** There is one client certificate and no way to add another without `init`. There is no revocation list: a lost certificate is cut off by renewing the admin CA (see the bullet above).

## Supply chain

- **Dependency policy (`cargo-deny`).** Checked in CI and by `mise run server:audit`: every security advisory is an error, unmaintained and unsound crates are refused (no advisory is ignored), yanked releases are refused, only permissive licences are allowed, wildcard version requirements are refused, and crates may come only from crates.io (no git or other registries). The crates `openssl`, `openssl-sys`, `native-tls`, `rustls-pemfile` and `ring` are banned, so there is one TLS stack (rustls) and one crypto backend (aws-lc-rs). Duplicate versions of a crate are reported as warnings.
- **No `unsafe` code** in the workspace (`unsafe_code = "forbid"`). SQLite is compiled in (bundled), so the server does not depend on a system library version.
- **Builds use `--locked`**, so the versions in `Cargo.lock` are what is built and tested.
- **CI** runs the same checks as `mise run server:check`. Third-party GitHub Actions are pinned to full commit SHAs, the workflow has read-only repository permissions, and the checkout does not persist credentials. SonarCloud analysis runs on every build except pull requests from forks (the repository secret is not available to them, so the scan step is skipped there; the other checks still run), and a failing quality gate fails the build.
- **Tests** use synthetic data, and test certificates and keys are generated at test time; none is committed.

## Known limits

- Device certificates last 365 days and there is no renewal yet: a device is enrolled again. The server certificate lasts 730 days and the CA 3650 days. No certificate is issued that outlives the CA.
- There is no certificate revocation list or other revocation for server certificates, and no CA rotation procedure: replacing the CA means issuing a new server certificate and enrolling every device again.
- A stolen server key plus control of the network lets an attacker read uploads. Protect the server key (mode `0600`, a private directory). Keep the CA key off the serving host if you can: `serve` never reads it (tested), but `enroll sign` needs both the CA key and the registry. A realistic way is to keep the CA directory on removable media that is attached only while enrolling.
- Certificate and registry expiry are judged by the host clock.
- There is no per-user disk quota (use file system quotas; a full disk answers `507`) and no per-IP limit before authentication (use a firewall).
- On SMB/CIFS mounts the file modes are ignored, and anyone with write access to the NAS bypasses isolation. Syncing a folder to disk may be weaker on network shares: the file is placed, only its durability after a crash is weaker.
- CI runs on Linux with local file systems. The behaviour of the no-replace rename on NFS and SMB is not verified.
- HTTP/2 uploads are covered by a few integration tests (multi-megabyte bodies and the write caps) but not yet by real phone clients.
- The CLI has no command to re-enable a user or to delete a user or a device. Disabling and revoking are one-way; the data of a disabled user stays on the share.
- The share path of a user is fixed when the user is added. Moving a share means editing the registry by hand, which is outside what the tools support.

## Reporting a vulnerability

Report vulnerabilities privately. Use GitHub's private vulnerability reporting for this repository once the maintainer enables it. Until then, contact the maintainer directly, not through a public issue or pull request. Please include what you found, the version, and how to reproduce it, using synthetic data only.
