# Server configuration reference

`burrow-server` reads exactly one TOML file, passed with `--config <file>` to `serve`, `init` and every administration command that needs it. The file is strict: an unknown key, a missing required key, a wrong type or a zero limit is an error and the command does not start. Nothing is read from the environment; the only secrets are key files, referenced by path. The file is read once, when the command starts.

The file has top-level keys and one table, `[limits]`. Every key of `[limits]` has a default, so the table may be omitted. Keys in the table below are written in the file as shown, with `limits.` meaning the key sits under the `[limits]` table.

## Keys

| Key | Type | Default | Valid range and meaning |
|---|---|---|---|
| `listen` | socket address (`IP:port`) | `127.0.0.1:8443` | Address the single listening socket binds to. The default is loopback, so the server is reachable from the network only after the admin sets a routable address. |
| `server_cert` | path | required | PEM file with the server certificate chain. The certificate must carry the `serverAuth` extended key usage. |
| `server_key` | path | required | PEM file with the server private key. Keep it readable by its owner only (mode `0600`). |
| `ca_cert` | path | required | PEM file with the CA certificate that signs device certificates. It is the only trust root: a client certificate from any other CA is refused. |
| `database` | path | required | SQLite registry of users and devices. It must already exist (created by `init`); `serve` refuses to start without it. Its parent directory must not be writable by group or others. |
| `storage_root` | path | required | Default parent folder of the per-user shares. `users add` uses `<storage_root>/<name>` when `--share` is not given. |
| `limits.max_connections` | integer, greater than 0 | `256` | Connections served at once, TLS handshakes included. Extra clients wait. |
| `limits.max_connections_per_device` | integer, greater than 0 | `8` | Connections one device (client certificate) may hold at once. Extra connections are closed right after the handshake. Keep it well below `max_connections`. |
| `limits.handshake_timeout_secs` | integer (seconds), greater than 0 | `10` | Time a TLS handshake may take before the connection is dropped. |
| `limits.header_read_timeout_secs` | integer (seconds), greater than 0 | `10` | Time a client may take to send the headers of a request. Applies to HTTP/1 connections only; an HTTP/2 connection has no such timer and is bounded by `idle_timeout_secs`. |
| `limits.idle_timeout_secs` | integer (seconds), greater than 0 | `60` | Time a connection may go without any traffic in either direction before it is closed. Bytes moved in either direction reset the timer, so a long transfer is not cut. Must be greater than `3 * io_timeout_secs + 5` (see [Relations between keys](#relations-between-keys)). |
| `limits.io_timeout_secs` | integer (seconds), greater than 0 | `10` | Time one phase of a storage request may take before it is answered with `503`. The phases are a read waiting for a share slot, a read, a write and an fsync. An upload never waits for a slot (see `max_writes_per_user`), so for it only the I/O phases count. Client silence while an upload body is being received is answered with `408` instead. |
| `limits.max_share_ops` | integer, greater than 0, at most `256` | `64` | Blocking share operations (reads and writes) at once, across all users. Hung mounts therefore cannot take the whole blocking thread pool. |
| `limits.max_share_ops_per_user` | integer, greater than 0, at most `max_share_ops` | `8` | Blocking share operations at once for one user, hung ones included. Extra requests wait, then get `503`. |
| `limits.max_writes` | integer, greater than 0, less than `max_share_ops` | `16` | Photo uploads writing at once across all users. A writer holds a share slot for as long as its client keeps sending, so this stops slow uploaders from taking every slot. An upload that finds no free place is refused at once with `503`, before its body is read; it does not wait. Clients must retry with backoff. |
| `limits.max_writes_per_user` | integer, greater than 0, less than `max_share_ops_per_user` | `4` | Photo uploads one user may write at once. A further upload is refused at once with `503`, before its body is read; it does not wait for a slot. Clients must retry with backoff. The reason: an HTTP/2 connection carries many uploads and they share one receive window, so an upload that waited without reading its body would stall the uploads of the same connection that are really being written. |
| `limits.max_registry_lookups` | integer, greater than 0, at most `128` | `16` | Registry lookups running at once, for requests and handshakes together. Each lookup uses one SQLite connection, so one file descriptor. A request waits up to 250 ms for a free slot, then gets `503`. A handshake never waits: with no free slot the connection is refused at once (see [Handshake lookups never wait](#handshake-lookups-never-wait)). |
| `limits.max_registry_lookups_per_device` | integer, greater than 0, less than `max_registry_lookups` | `4` | Registry lookups one device (client certificate) may have running at once, so one device that floods requests or handshakes cannot take every `max_registry_lookups` slot. A request over the cap queues behind its own device's lookups only, for up to 250 ms, then gets `503`. A handshake over the cap is refused at once. |
| `limits.max_upload_secs` | integer (seconds), greater than `io_timeout_secs` | `3600` | Longest an upload may take in total, from the moment it is admitted (it has its slots) to the last byte received. `io_timeout_secs` only bounds the silence between two chunks, so without this limit a client that sends one byte just before each timeout would hold its writer and share slots for ever. Past the deadline the upload is answered with `408` and its temporary file is deleted. The default is long on purpose: a large photo on a slow link is a legitimate upload, and the server sets no minimum transfer rate. |
| `limits.max_photo_bytes` | integer (u64), greater than 0 | `536870912` (512 MiB) | Largest accepted photo, counted on the bytes streamed by the client. |
| `limits.max_hashes_per_have` | integer, greater than 0 | `1000` | Most hashes accepted in one `have` request. |
| `log_level` | `error`, `warn`, `info`, `debug`, `trace` | `info` | Log verbosity. User names, device fingerprints and file names are never logged at any level. |

`log_level` and the `limits.*` keys are optional. `listen` is optional. `server_cert`, `server_key`, `ca_cert`, `database` and `storage_root` are required.

## Relations between keys

The file is checked when it is read. The checks run after the zero checks, and the first rule that fails is the one reported. They run in the order listed here, which is the order of the code. Each rule exists to keep one limit from being defeated by another.

1. **`3 * io_timeout_secs + 5 < idle_timeout_secs`.** An upload can stay silent for three storage phases in a row (the wait before the write, the hand-over of the last chunk, and the finish), and the answer for a silent phase is a `503` after `io_timeout_secs`. The `+ 5` is slack for scheduling and the registry check. If the idle timeout were shorter, the connection would be reset before the client could read the `503`. Defaults: `35 < 60`. Error message: `limits.io_timeout_secs: 3 * io_timeout_secs + 5 must be less than limits.idle_timeout_secs`.
2. **`max_share_ops <= 256`.** Half of the 512-thread blocking pool. Share I/O may use at most half of the pool.
3. **`max_registry_lookups <= 128`.** A quarter of the blocking pool. Share I/O and registry lookups together stay below the pool size, so neither can fill it alone.
4. **`max_upload_secs > io_timeout_secs`.** The total deadline of an upload must be longer than the silence allowed between two chunks, or it would cut every upload at the first pause. Defaults: `3600 > 10`. Error message: `limits.max_upload_secs must be greater than limits.io_timeout_secs`.
5. **`max_registry_lookups_per_device < max_registry_lookups`.** The per-device cap has to leave room for other devices. Defaults: `4 < 16`. Error message: `limits.max_registry_lookups_per_device must be less than limits.max_registry_lookups`.
6. **`max_share_ops_per_user <= max_share_ops`.** One user cannot hold more slots than exist in total. Defaults: `8 <= 64`.
7. **`max_writes_per_user < max_share_ops_per_user`.** Some of one user's share slots must stay free for reads, whatever that user's uploads do. Defaults: `4 < 8`.
8. **`max_writes < max_share_ops`.** Some of the global share slots must stay free for reads, whatever all the writers do. Defaults: `16 < 64`.

The 512-thread pool is fixed in the code (`MAX_BLOCKING_THREADS`) and is not a configuration key. The bounds in rules 2 and 3 are derived from it. The rule that the two bounds together stay below 512 is checked when the code is built, not when a file is read.

A rule that is not enforced: `max_connections_per_device` should be well below `max_connections`. The file is accepted either way; the comment in the code gives the advice only.

## Sizing guidance

**File descriptors.** Each open connection, each registry lookup (one SQLite connection each) and each share access uses a file descriptor. At start, `serve` raises the soft open-files limit to the hard limit. When the hard limit is unlimited, it asks for `10240`, unless the soft limit is already at least that. It never lowers the limit. If the raise fails, a warning is logged and the server runs with the limit it had. Nothing in the configuration checks that `max_connections` plus `max_registry_lookups` plus `max_share_ops` fits in that limit, so raise the system's hard open-files limit when you raise these keys a lot.

**Blocking pool.** The server uses a fixed pool of 512 blocking threads, shared by share I/O and registry lookups. The defaults (`max_share_ops` 64, `max_registry_lookups` 16) use a small part of it. Raise `max_share_ops` only when share access is the bottleneck and the storage can serve more parallel operations; the hard cap is 256. Raise `max_registry_lookups` only up to 128.

**Registry lookups and handshakes.** Every request and every handshake asks the registry whether the device is still allowed. The lookups are limited twice: `max_registry_lookups` for the whole server and `max_registry_lookups_per_device` for one device. See [Handshake lookups never wait](#handshake-lookups-never-wait) for what happens at the cap. If clients report refused handshakes during a burst, raise `max_registry_lookups` (up to 128) before raising the per-device cap, and keep the per-device cap below it (rule 5).

**Uploads and slow storage.** If clients see `503` on uploads while the storage is healthy, check `max_writes_per_user` and `max_writes` first: an upload that finds no free place there is refused at once with `503`, never queued, so a client that sends many uploads at the same time sees these refusals and must retry with backoff. Raising `io_timeout_secs` requires raising `idle_timeout_secs` as well (rule 1), otherwise the file is refused. An upload that keeps trickling data is not cut by `io_timeout_secs`, only by `max_upload_secs` (default one hour); lower it if you want slow clients to give up sooner, and keep it above the time your largest photo needs on your slowest link.

**Abuse before authentication.** There is no per-IP limit in the server. `max_connections` and `handshake_timeout_secs` are the only limits on connections before the client is identified. Use a firewall to limit who can reach `listen`.

**Disk space.** There is no per-user quota. A full disk is answered with `507`. Use filesystem quotas if you need per-user limits.

## Handshake lookups never wait

The TLS handshake asks the registry from a function that runs on an async runtime worker, so it must not wait for a free slot. It therefore does not queue: if the device's own slot (`max_registry_lookups_per_device`) or a server-wide slot (`max_registry_lookups`) is not free at that instant, the handshake is rejected at once and the device has to connect again. A device that opens many handshakes at the same time (more than `max_registry_lookups_per_device`) may therefore need to retry some of them. Requests on an existing connection behave differently: they wait up to 250 ms for a slot, then get `503`.

A handshake lookup that does get a slot still does blocking SQLite I/O on that runtime worker, for at most the read busy timeout of 100 ms (a fixed value, not a configuration key). A registry that is locked for longer than that rejects the handshake. This is a known cost of checking the registry inside the handshake: it is bounded, but it is not free.

## Example

A complete configuration with every key set to its default except `listen`, which is set to a routable address. The paths and the address are placeholders.

```toml
# /etc/burrow/burrow.toml (example)
listen = "192.0.2.10:8443"
server_cert = "/srv/burrow/pki/server.pem"
server_key = "/srv/burrow/pki/server.key"
ca_cert = "/srv/burrow/pki/ca.pem"
database = "/srv/burrow/registry/registry.sqlite"
storage_root = "/srv/burrow/shares"
log_level = "info"

[limits]
max_photo_bytes = 536870912
max_connections = 256
max_connections_per_device = 8
handshake_timeout_secs = 10
header_read_timeout_secs = 10
idle_timeout_secs = 60
io_timeout_secs = 10
max_upload_secs = 3600
max_share_ops = 64
max_share_ops_per_user = 8
max_writes = 16
max_writes_per_user = 4
max_registry_lookups = 16
max_registry_lookups_per_device = 4
max_hashes_per_have = 1000
```

Checked against the rules above: `3 * 10 + 5 = 35 < 60`; `4 < 8`; `8 <= 64`; `16 < 64`; `64 <= 256`; `16 <= 128`; `3600 > 10`; `4 < 16`.
