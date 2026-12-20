# Burrow server HTTP API

This page is the reference for the HTTP API that a Burrow client calls. It is written for client developers and for admins who want to test a server by hand. The behaviour described here is taken from the server code and its integration tests in `server/crates/burrow-server`.

The API has four routes:

| Method and path | Purpose |
| --- | --- |
| `GET /v1/whoami` | Report which user and device the client certificate maps to. |
| `PUT /v1/photos/{sha256}` | Upload one photo. |
| `HEAD /v1/photos/{sha256}` | Ask whether the caller already has a photo. |
| `POST /v1/photos/have` | Ask which of a list of photo hashes the caller does not have yet. |

Any other path returns 404 to a registered device, and no route exists without a client certificate.

## Transport and authentication

Every connection is TLS 1.3 with mutual authentication (mTLS).

- The server accepts TLS 1.3 only. Session resumption is disabled, so every connection performs a full handshake.
- The ALPN protocols are `h2` and `http/1.1`.
- The server listens on one socket and serves no plaintext HTTP, no anonymous route and no health check.
- The client must present a client certificate. The client must also verify the server certificate against the CA that the admin gave it.

A client certificate is accepted only when all of the following hold:

1. It was issued by the CA the server trusts (`ca_cert` in the configuration).
2. It is not expired.
3. Its SHA-256 fingerprint is registered as a device, the device is not revoked, its registry expiry has not passed, and its user is not disabled.

The fingerprint is the SHA-256 of the certificate's DER encoding, written as 64 lowercase hexadecimal characters. The server then maps the fingerprint to a device and the device to a user. The same check runs again on every request, so a revoked device or a disabled user is cut off at its next request even on a connection that was already open.

No header, path segment or body can name or change the user. A request with `X-User`, `Authorization` or similar headers gets the same identity as one without them.

### What a rejected client sees

A client that is refused is refused during the TLS handshake. It receives a TLS alert and never an HTTP status code. The tests pin the alert names below; a client library reports them as `received fatal alert: <name>`.

| Situation | TLS alert |
| --- | --- |
| No client certificate | `CertificateRequired` |
| Certificate issued by another CA | `UnknownCA` |
| Expired certificate | `CertificateExpired` |
| Certificate not registered, device revoked, user disabled, or device expired in the registry | `AccessDenied` |
| Registry locked or missing | `AccessDenied` |
| Server certificate presented as a client certificate | `UnsupportedCertificate` |

A plain HTTP request sent to the TLS port gets no HTTP answer at all.

Why it works this way: refusing in the handshake means an unauthenticated peer never reaches application code, and the alert tells the client which layer refused it without giving an attacker a readable error.

Two cases differ from the handshake:

- A device that is revoked or whose user is disabled while a connection is open gets `403` on its next request, and the server then closes that connection.
- If the registry cannot answer during a request, the request gets `503`. This is not treated as a revocation, so the client may retry later.

## Common rules

- Only `GET /v1/whoami` and a successful `POST /v1/photos/have` return a body. Every other response has an empty body. Error responses never carry text, so no file name, hash, path or parser message is sent back to the client.
- A `{sha256}` path segment must be exactly 64 lowercase hexadecimal characters (`0-9`, `a-f`). Any other value gets `400`.
- The server computes the SHA-256 of the uploaded bytes and compares it with the path. The client must therefore send the hash of exactly the bytes it sends.

## Endpoints

### GET /v1/whoami

Returns the identity the server attaches to the connection. Use it to check that a client certificate works.

Response `200`, content type JSON:

```json
{"user":"alice","device_fingerprint":"<64 lowercase hex characters>"}
```

The `user` value is the name the admin gave the user. The `device_fingerprint` value is the SHA-256 of the client certificate DER.

### PUT /v1/photos/{sha256}

Uploads one photo. The body is the raw bytes of the photo, not a multipart form. The server does not look at the request's `Content-Type`.

Request headers:

| Header | Required | Format |
| --- | --- | --- |
| `X-Burrow-Filename` | Yes, exactly once | The file name, percent-encoded UTF-8. Non-ASCII bytes must be percent-encoded, because a raw non-ASCII header value is refused with `400`. |
| `X-Burrow-Taken-At` | No, at most once | The capture date as RFC 3339 with an offset, for example `2024-05-17T10:00:00+02:00`. A value without an offset (`2024-05-17T10:00:00`) or a date only (`2024-05-17`) gets `400`. |
| `Content-Length` | No | If present and larger than the photo limit, the request is refused at once with `413`. |

The `X-Burrow-Filename` value is percent-decoded before anything else happens. The decoded name must be a safe file name, see [storage.md](storage.md#file-naming-rules). Bad escapes (`%zz`), a lone `%`, invalid UTF-8 after decoding, a missing header and a repeated header all get `400`.

The server checks the request in this order: the file name and date headers, the hash in the path, then the declared length. If the user already has the photo, the server answers `200` without reading the body. Otherwise it streams the body to a temporary file, checks the hash, places the file in the user's share and records it in the registry. The body is never buffered whole in memory.

Responses:

| Status | Meaning |
| --- | --- |
| `201 Created` | The photo was stored. |
| `200 OK` | The user already has this photo. Nothing was written. The name in this request is ignored, so the name of the first upload stays. |

Errors are listed in the [status code reference](#status-code-reference).

### HEAD /v1/photos/{sha256}

Checks whether the caller already has the photo. The request has no body and the response has no body.

| Status | Meaning |
| --- | --- |
| `200 OK` | The user has the photo, and its file is really on the share. |
| `404 Not Found` | The user does not have the photo. |
| `400 Bad Request` | The path segment is not a valid hash. |

If the registry has a row for the photo but the file has been deleted by hand, the server removes the row and answers `404`, so the client uploads the photo again. See [storage.md](storage.md#hand-deleted-photos).

### POST /v1/photos/have

Asks which hashes from a list the caller does not have yet. Send the list before uploading to avoid sending photos the server already has.

Request:

- Content type `application/json`. Any other content type, or a missing one, gets `400`.
- Body: a JSON array of hash strings, for example `["<64 hex>", "<64 hex>"]`. An empty array is valid.

Response `200`, content type JSON: an array with the hashes the caller does not have, in the order of their first appearance in the request, without duplicates. Example:

```json
["<64 hex of the missing photo>"]
```

A row whose file is missing is dropped during this call, and its hash is reported as missing.

If the share cannot be verified, the request fails with `503`. It is never answered with "missing", so a share that is not mounted cannot cause the client to upload everything again.

A malformed list (not JSON, not an array of strings, an invalid hash, or a list over the cap) gets `400` or `413` with an empty body. The parser's own message is never sent.

## Status code reference

The table covers every status the photo routes can return. The meanings come from the server's error mapping.

| Status | Routes | Meaning |
| --- | --- | --- |
| `200 OK` | PUT, HEAD, have | PUT: the user already has the photo. HEAD: the photo is present. have: the list was answered. |
| `201 Created` | PUT | The photo was stored. |
| `400 Bad Request` | all | Malformed hash, missing or repeated `X-Burrow-Filename`, a name that is not safe, bad percent-encoding or UTF-8, a bad `X-Burrow-Taken-At`, a body whose SHA-256 does not match the path, a body stream that breaks off, or a malformed `have` request. The temporary file is removed and nothing is recorded. |
| `401 Unauthorized` | all | The request reached the application without a verified client identity. The TLS handshake refuses such clients first, so a client does not see this in normal operation. |
| `403 Forbidden` | all | The device was revoked, or its user disabled. Before a request, the refusal also closes the connection. During an upload, nothing is recorded and the placed file is removed, but the connection is not closed by this error. |
| `404 Not Found` | HEAD, and any unknown path | HEAD: the user does not have the photo. Any other path: no such route. |
| `405 Method Not Allowed` | routes with a fixed method | The method is not supported on that path. Verified by the tests for `POST /v1/whoami`. |
| `408 Request Timeout` | PUT | The client sent no data for `io_timeout_secs` during an upload, or the whole upload took longer than `max_upload_secs`. Nothing is kept. |
| `409 Conflict` | PUT | Every name up to ` (999)` is taken in the target folder. Nothing is written. See [storage.md](storage.md#the-suffix-rule). |
| `413 Payload Too Large` | PUT, have | A declared `Content-Length`, or the streamed bytes, exceed `max_photo_bytes`. A `have` list longer than `max_hashes_per_have`, or a body larger than the cap for that list, is also refused. |
| `500 Internal Server Error` | PUT, HEAD, have | A worker task ended unexpectedly (a panic, which is a bug). Nothing is recorded for a PUT. A registry that cannot answer or record is not a `500`: it is a `503`. |
| `503 Service Unavailable` | all | The share is missing, not mounted, fails its marker check or is read-only. Or the registry gave no answer to the per-request device check (every route), to a lookup done while handling a photo (finding the share, listing or dropping photo rows), to the re-check at the end of an upload, or to the insert that records the photo (for example a read-only registry file or a full disk under it). Or a read (HEAD, have) waited longer than `io_timeout_secs` for a share slot, or an operation did not finish within `io_timeout_secs`. Or an upload found no free place: the user's write cap (`max_writes_per_user`), the server-wide write cap (`max_writes`) or a share slot was taken. An upload is never queued: it is refused at once, before its body is read, so a refused HTTP/2 stream cannot stall the other uploads of its connection. The client should retry later, with backoff. |
| `507 Insufficient Storage` | PUT | The file system is full (`ENOSPC`) or the quota is exhausted (`EDQUOT`). Nothing is kept. |

A PUT that is answered with a status from the table above leaves no file and no registry row behind, with one exception. If the body has been received in full but placing and recording the photo takes longer than `io_timeout_secs`, the server answers `503` while the write keeps running in the background. That write may still finish, so a retry can then get `200` for a photo the first request reported as failed. Retrying is safe in every case, see [storage.md](storage.md#what-happens-after-a-crash).

## Idempotency and the per-user namespace

- The hash is the identity of a photo, and each user has their own namespace. Uploading the same photo twice is safe: the first call returns `201`, every later call returns `200`, and only one file exists.
- The same photo under a different name also returns `200`. The server does not create a second copy.
- Two users can upload the same bytes. Each gets their own copy and their own registry row. There is no deduplication across users, so one user cannot learn from the server whether another user has a photo.
- Concurrent uploads of the same photo by one user produce exactly one `201` and one file. The others get `200`.
- Concurrent uploads of different photos with the same name all survive. Each gets a numbered name, see [storage.md](storage.md#the-suffix-rule).

A client can therefore retry any PUT after a timeout or a `503` without harm.

## Limits

Each limit is set in the `[limits]` table of the configuration. The defaults below are the ones in `config.rs`.

| Key | Default | Effect |
| --- | --- | --- |
| `max_photo_bytes` | 536870912 (512 MiB) | Largest photo. Counted on the bytes actually streamed, so a missing `Content-Length` does not bypass it. |
| `max_hashes_per_have` | 1000 | Hashes accepted in one `have` request. The body limit for `have` is this value multiplied by 80 bytes, plus 1024 bytes. |
| `io_timeout_secs` | 10 | Each phase of a storage request (a read waiting for a share slot, a read, a write, a sync) may take this long before `503`. An upload never waits for a slot. A silent upload client gets `408` after this long. |
| `max_upload_secs` | 3600 | Longest an upload may take in total. Past it the upload gets `408` and its temporary file is deleted. Must be greater than `io_timeout_secs`. |
| `idle_timeout_secs` | 60 | A connection with no traffic in either direction for this long is closed. |
| `max_connections` | 256 | Connections served at once, handshakes included. |
| `max_connections_per_device` | 8 | Connections one device may hold. Extra ones are closed right after the handshake. |
| `max_writes_per_user` | 4 | Uploads one user may write at once. A further upload gets `503` at once; retry with backoff. |
| `max_writes` | 16 | Uploads written at once by all users together. A further upload gets `503` at once; retry with backoff. |
| `max_share_ops_per_user` | 8 | Blocking share operations one user may run at once. |
| `max_share_ops` | 64 | Blocking share operations for all users together. |
| `max_registry_lookups` | 16 | Registry lookups at once, for requests and handshakes together. A request waits up to 250 ms for a slot, then fails closed with `503`. A handshake never waits and is refused at once. |
| `max_registry_lookups_per_device` | 4 | Registry lookups one device may have running at once. Over it, a request waits up to 250 ms then gets `503`, and a handshake is refused at once. Must be less than `max_registry_lookups`. |

Fixed values, not configurable:

- HTTP/2 allows at most 16 concurrent streams per connection. HTTP/2 uploads are covered by a few integration tests (multi-megabyte bodies and the write caps) but not yet by real phone clients.
- The blocking thread pool has 512 threads.
- The configuration must satisfy `3 * io_timeout_secs + 5 < idle_timeout_secs`, or the server refuses to start.

## Example: checking a device and uploading one photo

The examples use placeholders. Replace `photos.example.org`, the file names and the hash. The server certificate must name the host you connect to (see the `--san` option of `ca issue-server`).

Check the identity:

```shell
curl --silent --show-error \
  --cert device-cert.pem \
  --key device-key.pem \
  --cacert ca.pem \
  https://photos.example.org:8443/v1/whoami
```

Upload a photo. The hash is computed from the exact bytes sent, and `--data-binary` keeps them unchanged:

```shell
HASH=$(shasum -a 256 photo.jpg | cut -d ' ' -f 1)

curl --silent --show-error \
  --cert device-cert.pem \
  --key device-key.pem \
  --cacert ca.pem \
  --request PUT \
  --header "X-Burrow-Filename: photo.jpg" \
  --header "X-Burrow-Taken-At: 2024-05-17T10:00:00+02:00" \
  --data-binary @photo.jpg \
  --write-out "%{http_code}\n" \
  --output /dev/null \
  "https://photos.example.org:8443/v1/photos/${HASH}"
```

Ask whether the photo is already there:

```shell
curl --silent --show-error \
  --cert device-cert.pem \
  --key device-key.pem \
  --cacert ca.pem \
  --head \
  --write-out "%{http_code}\n" \
  --output /dev/null \
  "https://photos.example.org:8443/v1/photos/${HASH}"
```

The `device-key.pem` file must hold the device's private key. A real client never exports this key from the device. For a manual test, use a key that you generated for testing only. See [enrollment.md](enrollment.md).

## Upload flow

The diagram below shows the decision steps of one PUT, from the header checks to the final status.

![Photo upload flow](img/photo-upload.svg)
