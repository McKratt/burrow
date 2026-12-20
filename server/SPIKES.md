# Step 1 spikes

Throwaway experiments run before writing the real code (a scratch crate wired into the
workspace with the final dependency set, deleted afterwards). Where a spike became a
permanent test, the test is named. Run on macOS arm64 (APFS), rustc 1.100.1.

| Spike | Result | Observable | Permanent test |
|---|---|---|---|
| S1 features | pass | `cargo tree -e normal,build,features -i rustls` shows only `std`, `aws_lc_rs`, `aws-lc-rs`, `prefer-post-quantum`: no `tls12`. `cargo tree -i ring` is empty for every edge kind, so `x509-parser` and `rcgen` do not pull in ring. The `tls12` feature appears only in test builds (the dev-dependency used by the TLS 1.2 negative test). | none (checked by `cargo tree`) |
| S2 TLS 1.2 refused | pass | A client restricted to TLS 1.2 fails the handshake with `received fatal alert: ProtocolVersion`. | `tls_1_2_only_client_is_refused` |
| S3 no resumption | pass | Two connections with the same client config (in-memory resumption store on) both report `handshake_kind() == Some(Full)`. Server side: `NoServerSessionStorage`, `send_tls13_tickets = 0`. Mutation check: switching to `ServerSessionMemoryCache` with 2 tickets makes the test fail. | `no_session_resumption`, `server_config_has_no_resumption_and_offers_h2_then_http11` |
| S4 no-replace rename | pass (macOS/APFS only) | `rustix::fs::renameat_with(.., RenameFlags::NOREPLACE)` onto an existing name returns `EEXIST` (`AlreadyExists`) and the target keeps its old content; onto a free name it succeeds. Linux (ext4, tmpfs) and SMB/NFS were not available here and are NOT verified: Step 2 must re-run this on Linux in CI and keep the `linkat` fallback. rustix 1.1.6 with the `fs` feature is enough. | `the_real_no_replace_move_refuses_to_replace_an_existing_file` (`share_fs`) |
| S5 header timeout | pass | After a completed handshake, half a request header and silence: the server closes after the configured timeout (2.0 s measured for a 2 s setting). A stalled handshake (no ClientHello) is closed after the handshake timeout (2.0 s for 2 s). An authenticated connection that never sends anything is also closed after the header timeout (1.0 s for 1 s). | `stalled_request_headers_are_dropped_after_the_timeout`, `stalled_handshake_is_dropped_after_the_timeout`, `an_authenticated_connection_that_never_sends_a_request_is_dropped` |
| S6 connection cap | pass | With a cap of 1 and one open connection, a second client's request does not complete for at least 700 ms; after the first closes, it completes (10 ms later in the spike). | `connections_beyond_the_cap_wait_until_a_slot_frees_up` |
| S7 supply chain | pass, with a surprise | `cargo deny check` (with the repository's `deny.toml`): advisories ok, bans ok, licenses ok, sources ok. **Surprise:** `rusqlite_migration 2.9.0` requires `rusqlite ^0.43`, so `rusqlite 0.44` (latest) conflicts on `links = "sqlite3"`; the workspace pins `rusqlite 0.43`. The `OpenSSL` license exception anticipated for `aws-lc-sys` turned out to be unnecessary (its current license passes the allow list), so `deny.toml` has none. | n/a |

## Findings that shaped the code

- TLS 1.3 clients finish their handshake before the server has judged their certificate, so a
  rejected client only sees the alert on its first read. The test client therefore completes the
  handshake and then waits for the verdict without sending a request (`Client::expect_tls_rejection`),
  which is deterministic (no RST race caused by unread request bytes).
- A registry row with a malformed value must not turn into "allowed": comparing `'garbage' > 1234`
  is true in SQLite. Lookups read every column with its exact type and apply the policy in Rust;
  the tables are also `STRICT`.
- A WAL-mode reader is never blocked by a normal writer; the "locked registry" test uses
  `PRAGMA locking_mode=EXCLUSIVE`, which does block readers.
