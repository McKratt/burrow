# Admin web UI: design

Status: revised after the owner's decisions of 2026-12-20 (WASM dropped, HTTPS with a self-signed certificate, login by user and password, reachable from the server's local network). Reviewed once by an Opus agent on the first draft; the review's points that still apply are kept.

## Intent

The admin runs every administration task through the `burrow-server` CLI on the host. They want the same operations from a browser UI, with documentation that shows screenshots.

## Owner decisions

- The UI is served over TLS (server certificate only, no client certificate), with a self-signed certificate. It is reachable from the server's local network only.
- Authentication is a user name and a password. The initial password is generated at install time and must be changed at the first login.
- The front end was first planned in WebAssembly (Leptos). It is plain server-rendered HTML instead, because WASM code cannot be measured by `cargo llvm-cov` and `CLAUDE.md` requires coverage. The UI therefore has no JavaScript at all.
- This is a deliberate exception to `CLAUDE.md` (no listener without a client certificate, no password path, no remote admin API). The exception is written into `CLAUDE.md`, `docs/security.md` and `docs/admin-ui.md` in the same change, and applies to `burrow-admin` only; `serve` and its mTLS listener are untouched.

## Goals

- Every administration command has a UI equivalent: `init`, `ca init`, `ca issue-server`, `users add|list|disable`, `enroll sign`, `devices list|revoke`. The UI calls the same `burrow_server::admin` functions as the CLI, so rules are enforced once.
- `docs/admin-ui.md` with screenshots taken by the Playwright run.
- Rust unit and integration tests with coverage, plus a Playwright end-to-end suite against the real binary.

## Non-goals and anti-goals

- No access to photo or contact contents. No starting or stopping of `serve`, no editing of the TOML configuration.
- No multi-admin accounts, roles, password reset by e-mail, "remember me", third-party scripts or fonts, telemetry.
- Anti-goal: the UI reachable from the internet. It must refuse to serve a client whose address is not a loopback, private or link-local address.

## The security cost, stated plainly

A password-protected web service that can sign device certificates is weaker than the offline enrollment `CLAUDE.md` describes: whoever gets into the UI and has the CA key available can mint a device certificate and read every user's photos. Mitigations built in:

- **CA operations are off by default.** `ca init`, `ca issue-server` and `enroll sign` need the CA private key. The UI offers them only if the admin started it with `--ca-dir`; without it the pages say "start burrow-admin with --ca-dir to enable". The key is read per operation and never kept in memory between requests. *(My call, so the safe state is the default; the owner can make `--ca-dir` part of the install.)*
- Enrollment keeps its confirmation: the request key's fingerprint is never sent to the browser. The admin types the value shown on the device; the server compares it. A mismatch consumes the pending enrollment and the reply never contains the computed fingerprint. The signed bundle (device certificate and CA certificate, no secret) is returned in the response, with no temporary file.
- Re-entering the password is required to confirm the sensitive actions (sign an enrollment, issue a server certificate, revoke a device, disable a user).
- The password hash is PBKDF2-HMAC-SHA256, 600 000 iterations, random 16-byte salt, from `aws-lc-rs` (already a dependency; no new crate). Comparison is constant time. Minimum new-password length is 12 and it must differ from the initial one.
- Login throttling: failed attempts are delayed progressively and, after 5 in a row, locked for a few minutes, counted globally (there is one account). The reply does not say whether the user name or the password was wrong.
- Sessions: random 256-bit id in a cookie `HttpOnly; Secure; SameSite=Strict; Path=/`, in memory only (a restart logs everybody out), 15 minutes idle and 8 hours absolute. Every state-changing form carries a per-session CSRF token and is a `POST`; `Origin`, when present, must match the `Host`.
- Responses: `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, HSTS. All dynamic text is HTML-escaped by one function.
- The TLS server accepts TLS 1.3 only, with the same `rustls` provider as the main server. The self-signed certificate (ECDSA P-256, one year, SANs given at install) is created by `burrow-admin init` and its fingerprint is printed so the admin can check it in the browser's warning page.
- Nothing about users, labels, fingerprints, paths or the password is logged (same as the CLI). Request bodies are size-limited. Timeouts on handshake and headers as in the main server.
- The initial password is printed once, to the terminal of `burrow-admin init`, and only its hash is stored, in `<state dir>/admin-auth.json` (mode 0600, written atomically, refuses to overwrite). Until it is changed, every page but the change-password form redirects to it.
- The account name is fixed to `admin` *(my call: one account, as the owner described a single admin)*.
- The tool runs as the OS user that owns the registry and, when enabled, the 0600 CA key. It adds no privilege.

## Approaches considered

1. Leptos / WASM front end. First choice, dropped: not coverable, large dependency tree, needs `trunk` and the wasm target.
2. **Server-rendered HTML, no JavaScript.** Chosen. Everything is Rust on the server, covered by `cargo llvm-cov`, almost no new dependency, nothing to build for the browser.
3. HTML plus a little JavaScript. Rejected: JavaScript is not needed for these forms and would weaken the CSP.

## Design

One new crate, `burrow-admin`, in the `server/` workspace (library plus binary), depending on `burrow-server` and `burrow-pki`. New dependencies: none expected beyond what the workspace has (`axum`, `hyper`, `tokio-rustls`, `rustls`, `rcgen`, `aws-lc-rs`, `serde`, `serde_json`); the form decoder and cookie parsing are small hand-written functions (a form body is `application/x-www-form-urlencoded`; `percent-encoding` is already in the workspace). Anything more is reviewed before it is added.

Commands: `burrow-admin init --config --state-dir --san ...` (creates the self-signed certificate and the account, prints the initial password and the certificate fingerprint once) and `burrow-admin serve --config --state-dir --listen <addr:port> [--ca-dir <dir>]`. A wildcard `--listen` is allowed (the source-address check is the guard); a public source address is refused per connection.

Pages: `/login`, `/password` (forced at first login), `/` (status: registry, CA, counts), `/users` (list, add, disable), `/devices` (list, filter by user, revoke), `/enroll` (paste a CSR, choose user and label, type the device's fingerprint, download the bundle), `/ca` (init CA, issue server certificate), `/logout`. A shared layout, one small CSS file served from the binary.

Build and CI: no new toolchain. `server:check` covers the new crate (fmt, clippy, coverage, deny). The Playwright suite lives in `server/crates/burrow-admin/e2e/` (`@playwright/test`, Chromium, `ignoreHTTPSErrors`, `package-lock.json` committed, `npm ci` and `npm audit` in CI), with mise tasks `admin:e2e` and `admin:docs` (regenerate screenshots by hand: fingerprints and dates are random, so CI does not diff them). The server workflow gets a job step for Node and the Playwright browsers.

Tests:

- Rust integration tests over a real TLS socket: no session redirects to login; wrong user, wrong password, throttling and lockout; forced password change (every page redirected until done, weak and equal passwords refused); session expiry; CSRF token missing or wrong; foreign `Origin`; connection from a public address refused (address check unit-tested as a pure function); every operation against a temporary registry and a CA generated at test time; two-step enrollment with wrong and right fingerprint, expiry and reuse; CA pages disabled without `--ca-dir`; escaping of hostile names (`<script>` as a user name); password file mode and no overwrite.
- Playwright end to end: start the real binary with synthetic data, log in with the printed password, change it, then walk every page and write the PNG screenshots into `docs/img/admin/`. The test CSR is generated with `openssl req`, as the quickstart does.

Documentation: new `docs/admin-ui.md` (install, first login, a tour with screenshots, security model and limits: never port-forward it, protect the host), and updates to `docs/README.md`, `cli.md` (and `docs.rs` is extended to check the `burrow-admin` usage lines), `security.md`, `architecture.md`, `operations.md`, `development.md`, `CLAUDE.md`.

## Process

Branch `feat/admin-ui`. Haiku agents do the mechanical parts (documentation pages, CI and mise edits, e2e boilerplate); the core code is written by the main agent. An Opus agent reviews each stage (back end, tests, docs), then `ponytail:ponytail-review` runs over the whole change. All commits are squashed into one Conventional Commit before the push; only the branch is pushed.

## Left to the builder

Exact page markup and wording, the PBKDF2 and form-parsing helper layout, the status page contents, and the screenshot list.

## Amendment 2026-12-20: mutual TLS in addition to the password

Decision by the owner, on 2026-12-20, after the first version of this spec. It changes the "Owner decisions" and the "Security cost" sections above; the text above is kept as it was written.

The UI listener now requires a client certificate in the TLS handshake, in addition to the password. The password is a second factor: it never replaces the certificate. The reason is that if the admin machine is stolen, the certificate alone must not be enough to reach the UI. The three layers are, in order: the source address filter (unchanged), the admin client certificate (new), and the password login with its throttle, lockout, CSRF tokens and re-authentication limit (unchanged).

Design:

- **A dedicated admin CA**, named `Burrow admin CA`, ECDSA P-256, valid 365 days. It is separate from the device CA (`Burrow CA`) of the sync server: a device certificate cannot open the UI, and the admin certificate cannot open the sync API, which trusts only the device CA and also needs the fingerprint in its registry.
- **`burrow-admin init`** creates the CA in memory, signs the UI's server certificate (serverAuth, the `--san` names, 365 days) and one client certificate (clientAuth, CN `Burrow admin`, a new P-256 key made by `init`, 365 days). The CA private key is never written and is dropped when `init` ends. Nothing can issue more certificates under this CA later. Replacing the admin certificate means running `init` again, which also invalidates the old client certificate. One admin certificate only: a second admin machine means running `init` again.
- **Files** in the state directory: `admin-ca.pem` (0644), `admin-cert.pem` (0644) and `admin-key.pem` (0600) for the UI's server certificate, `admin-auth.json` (0600) as before, and `client/` (0700 when `init` creates it) with `admin-client.pem` (0644) and `admin-client.key` (0600). The client key is a SEC1 PEM labelled `EC PRIVATE KEY`, because macOS `security import` refuses PKCS#8 keys.
- **Renewal.** When `admin-auth.json` is valid and `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem` are all missing, `init` regenerates everything, keeps the password, prints no password, and replaces stale regular files in `client/` (it refuses a symlink or a directory). A fresh install refuses, changing nothing, if any file already exists.
- **Handshake timeout.** The admin listener uses a fixed 60-second handshake timeout, not `limits.handshake_timeout_secs`, because browsers wait for the certificate picker or the keychain prompt during the handshake. The connection cap, header and idle timeouts still come from the configuration.
- **Install on macOS** imports the key and the certificate into the login keychain (`security import`, with `-x` for a non-extractable key), and optionally trusts `admin-ca.pem`. Trusting it is safe because the CA key no longer exists. A PKCS#12 file is the fallback for other systems.

Consequences accepted:

- The client private key is generated on the server and sits on its disk until the admin moves it to the admin machine and deletes it. This is a residual risk.
- The login lockout can now be triggered only by a holder of the admin certificate, which reduces the earlier residual risk of a lockout from anyone on the local network.
- The CA and the certificates expire after 365 days. After that nothing connects until the admin renews.
- Browser behaviour (the certificate picker, the keychain prompt in Chrome and Safari) is not covered by the automated tests. The owner checks it by hand.

Tests: the Rust tests cover the handshake with no certificate, a certificate from another CA, a certificate from the device CA, and the right certificate with a wrong password, over a real TLS socket. The Playwright suite sends the client certificate with `clientCertificates`, keeps `ignoreHTTPSErrors` (Chromium does not trust the admin CA), and has the matching specs.

Documentation updated in the same change: `docs/admin-ui.md`, `docs/cli.md`, `docs/security.md`, `docs/architecture.md`, `docs/operations.md`, `docs/development.md`, `docs/troubleshooting.md` and `docs/README.md`.
