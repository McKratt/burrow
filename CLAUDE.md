# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Burrow is an application that synchronizes photos and contacts from iOS devices to a self-hosted server.

Status: the Rust server (mTLS, offline enrollment, per-user photo storage, CLI, documentation) exists in `server/`, together with `burrow-admin`, an optional local-network web UI for the admin (see the exception below). The iOS and Android apps do not exist yet, and contacts sync is not implemented.

## Repository layout

Monorepo with these components:

- iOS app, written in Swift (the sync client). Current focus.
- Server, written in Rust (the self-hosted sync target). Current focus. It includes `burrow-admin`, a separate administration web UI (server-rendered HTML, no JavaScript) in `server/crates/burrow-admin/`, with its Playwright end-to-end tests in `server/crates/burrow-admin/e2e/`.
- Android app, written in Kotlin (a second sync client). Planned for later, not started.

Android is not being built now, but it must stay possible: design the server API, the sync protocol, the mTLS setup and the data formats to be platform-neutral, so the iOS and Android clients can interoperate with the same server. Avoid iOS-only assumptions in anything shared (for example, certificate enrollment that depends on Apple-only services, or formats only Apple frameworks can read or write). The server must never need to know which platform a client runs on.

Sources are hosted on GitHub and built with GitHub Actions (workflows live in `.github/workflows/`). CI is the reference build: local commands should match what the workflows run.

The build commands are the mise tasks described below. `server/` is real; `ios/` is still only a working assumption of the tasks until the app lands.

## Local builds with mise

Tool versions and local build tasks are managed with [mise](https://mise.jdx.dev) in `mise.toml`. Always use mise tasks for building, linting and testing locally instead of calling `cargo` or `xcodebuild` directly. Run `mise tasks` to list them. Extra arguments are forwarded to the underlying command, so a single server test runs with `mise run server:test <test_name>`.

The tasks assume the Rust server is in `server/` and the Swift app in `ios/`. If a tool a task needs is missing, do not install it yourself: tell the user so they can add it to `mise.toml`.

Server tasks: `mise run server:check` runs fmt, clippy, tests, coverage and cargo-deny in sequence and is what CI runs; the individual tasks are `server:fmt|lint|test|coverage|audit|build`. The aggregate `build`, `lint`, `test` and `check` tasks also need `ios/`, so use the `server:*` ones until the app exists. Admin UI tasks: `admin:e2e` builds both binaries and runs the Playwright end-to-end suite (needs node and the Playwright Chromium, see `docs/development.md`); `admin:docs` runs the same suite and rewrites the screenshots in `docs/img/admin/` (by hand only: they contain random fingerprints and dates, so CI does not diff them). Documentation tasks: `docs:diagrams` (render the PlantUML sources), `docs:links`, `docs:check` (stale diagrams, local only because CI has no PlantUML) and `docs:quickstart` (runs `scripts/quickstart.sh`, a hand-kept mirror of the README Quickstart).

## Security and privacy (top priority)

Security and privacy take precedence over features, convenience and speed. These are hard requirements, not preferences:

- Zero data collection: no analytics, telemetry, crash reporting, tracking, or third-party SDKs that phone home, in either the app or the server. User data (photos, contacts) only ever flows between a user's own devices and the self-hosted server run by its admin.
- Per-user isolation: the server may host several users, run by an admin. Each user can only access their own data; only the admin, through the host (filesystem and CLI), can see everything. There is no remote admin API and no admin certificate role. A user's identity comes only from the verified client certificate (certificate fingerprint, then device, then user in the registry): no endpoint, header or parameter may carry or override a user id. Lookups and filesystem paths are always scoped by the authenticated user, with no cross-user deduplication.
- Encryption is for transport only: photos are stored as plain files on the server, with no encryption at rest by design. Protecting them on disk is the host's job, and the docs must say so.
- Zero known security vulnerabilities: do not introduce any, and treat any suspected one as a blocker. Prefer minimal dependencies and review new ones before adding them.
- Secure protocols only: all network traffic is encrypted in transit (TLS). Never add plaintext fallbacks, disabled certificate validation, or App Transport Security exceptions.
- Authentication is mutual TLS (mTLS): the server requires and verifies a client certificate, and the client verifies the server certificate. Authentication is enforced during the TLS handshake, so an unauthenticated peer never reaches any application code. Do not add a second, weaker authentication path (no password, API key or token-only fallback) and do not add any listener that does not require a client certificate.
- No unauthenticated connections, ever: every endpoint and every connection on the server requires a valid client certificate, with no anonymous or "public" routes (health checks included).
- Do not log, print, or persist secrets or personal data (photo/contact contents, user names, file names, device labels, fingerprints, hashes, credentials) at info level or above, including in debug builds and in test fixtures.

If a requested change would conflict with any of these rules, stop and flag it to the user instead of working around it.

### Exception: `burrow-admin` (approved by the owner on 2026-12-20)

The owner deliberately accepted a narrow exception for the separate tool `burrow-admin` and for nothing else. It bends five of the rules above, each for a stated reason:

- **A password path, as a second factor only.** The UI authenticates the single account `admin` with a password (PBKDF2-HMAC-SHA256, 600 000 iterations), generated at `init` and changed at the first login, with throttling, a lockout, a per-session re-authentication limit, CSRF tokens and a `__Host-` session cookie. Accepted because the owner wants the certificate alone not to be enough if the admin machine is stolen. The password is always asked on top of the client certificate, never instead of it, so it is not a fallback path. It never gives access to the sync API.
- **An admin certificate role.** The rule above says there is no admin certificate role. For `burrow-admin` there is one: `init` creates a dedicated admin CA (`Burrow admin CA`, separate from the device CA) and signs the UI's server certificate and a single client certificate for the admin. Accepted because the admin wants a browser UI that is protected by mutual TLS. The sync API trusts only the device CA and also needs the device in its registry, so an admin certificate never opens it and a device certificate never opens the UI. The admin CA key is never written to disk: `init` keeps it in memory, signs, and drops it, so nothing can issue more admin certificates later and "revoke" means running `init` again.
- **A remote admin surface.** The UI is reachable over the local network, which is a remote administration surface (the rule above says there is no remote admin API). Accepted because it is a separate binary started by hand by the admin, never part of `serve`, off unless the admin runs it, protected by the client certificate and the password, limited to loopback, private and link-local peers (anything else is dropped before the TLS handshake), and not meant to be exposed to the internet or port-forwarded.
- **Printing of credentials and key files.** `burrow-admin init` prints the initial password once, on the admin's terminal, and writes the admin's client key to `client/admin-client.key` (mode 0600) for the admin to copy to the admin machine and delete from the server. Accepted because the admin has no other way to learn the password or to get the key; only the password's hash is stored, the password is never logged, and the first login forces a change.
- **Playwright with `ignoreHTTPSErrors`.** The end-to-end suite runs Chromium with `ignoreHTTPSErrors` because Chromium does not trust the admin CA that signed the UI's server certificate. The suite sends the admin client certificate explicitly. This applies to tests only, against a server the suite starts itself on loopback; no product code disables certificate validation.

What stays true: the admin listener requires a verified client certificate in the TLS 1.3 handshake (from its own CA), so no connection to it is anonymous: `/login` and `/style.css` are served without a session but only behind that handshake. `serve` and its mTLS listener are unchanged, and the sync API still has no password, token or anonymous path. `burrow-admin` adds no endpoint to `burrow-server`. The device CA key is read only when the admin starts `burrow-admin serve` with `--ca-dir` (the CA and enrollment pages are off otherwise), and only for the duration of one operation. Photo and contact contents are never reachable from the admin UI. Every other rule (zero data collection, no secrets or personal data in logs, no encryption at rest, zero known vulnerabilities, tests for all code) applies to `burrow-admin` unchanged. The details and the residual risks are in `docs/security.md`; the owner's decision is in `docs/superpowers/specs/2026-12-20-admin-ui-design.md` (see its amendment for the client certificate). Do not extend this exception to any other component without a new decision from the owner.

## Testing and code quality

- All code must be covered by tests at all times. A change is not complete until its tests are written and passing; never leave code untested or defer tests to a later change.
- Every component needs unit tests and integration tests. For the server, integration tests must exercise the real mTLS handshake, including the rejection of missing, invalid and untrusted client certificates.
- The mobile apps (Swift now, Kotlin later) additionally need UI tests. The admin UI needs Playwright end-to-end tests (`mise run admin:e2e`, run in CI). The admin UI is kept covered by `cargo llvm-cov` like the rest of the server, except the binary entry point `main.rs` (as in `burrow-server`); Playwright checks the real binary in a real browser on top of that.
- SonarQube analysis runs on every build in GitHub Actions. Coverage reports from each component must be fed to it. A failing quality gate fails the build, and fixing it is part of the change, not something to bypass or silence.
- Test data must be synthetic. Never use real photos, contacts or credentials in fixtures, and generate test certificates and keys at test time instead of committing them.

## Conventions

- All commit messages follow Conventional Commits 1.0.0: `type(scope)!: description` with a lowercase type, no trailing period, a blank line after the header, and a header of at most 72 characters. Use the default type set (feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert).
- Everything written in this repository must be in English: code, comments, identifiers, commit messages, documentation, and this file. This applies even when the user converses in French.

- Dependabot (`.github/dependabot.yml`) keeps versions up to date. The change that adds a technology (a new manifest, ecosystem or project folder) adds its entry in the same change, with the commit prefix `build` (`ci` for workflows). `mise run deps:check`, run in CI, fails otherwise; teach `scripts/dependabot-check.sh` any manifest it does not detect yet. Dependabot cannot read `mise.toml`: those tool versions are updated by hand.
- Documentation lives in the root `README.md` (what it does, install, Quickstart) and `docs/*.md`. Diagrams are PlantUML sources in `docs/diagrams/` rendered to `docs/img/*.svg` (committed) with `mise run docs:diagrams`; each diagram is embedded on one page only. Documentation must describe what the code actually does: `server/crates/burrow-server/tests/docs.rs` fails when a configuration key or a CLI usage line is missing from the docs, and `docs:quickstart` runs `scripts/quickstart.sh` for real, which is a hand-kept mirror of the README Quickstart: change both together. Update the docs in the same change as the behavior.

## Server architecture in brief

Details are in `docs/architecture.md` and `docs/security.md`; read those before changing the server.

- Three crates in `server/`: `burrow-pki` (CA, certificate issuance from CSRs, the single `fingerprint()` definition), `burrow-server` (library plus the `burrow-server` binary with the `serve`, `init`, `ca`, `users`, `enroll` and `devices` commands) and `burrow-admin` (the optional admin web UI, a separate binary with `init` and `serve`; it depends on `burrow-server` and calls the same `burrow_server::admin` functions as the CLI, so the rules are enforced once; `burrow-server` never depends on it).
- Identity chain: client certificate, then its SHA-256 fingerprint (lowercase hex of the DER), then the device, then the user, all in the SQLite registry. It is checked inside the TLS handshake and again on every request, always failing closed. Handlers only learn the caller from the `AuthenticatedUser` extractor; routes live in one private `routes()` function wrapped by the registry layer so none can bypass it.
- Photos are plain files in each user's own share (`<share>/YYYY/MM/<original name>`), reached only through `openat` with `O_NOFOLLOW` from an open directory handle whose `.burrow-share` marker was verified; a missing or wrong marker answers 503 and nothing is written elsewhere. Enrollment is offline (CSR file in, PEM bundle out); `serve` never reads the CA key.
- `burrow-admin` is the documented exception above. Its own TLS listener (TLS 1.3, a mandatory client certificate from its own admin CA, peer-address filter) serves server-rendered pages: every route sits behind one session gate that only opens `/login` and `/style.css` (after the handshake), state-changing requests are `POST` forms with a CSRF token, and the sensitive ones ask for the password again. See `docs/admin-ui.md` and `docs/security.md`.
- Resource limits (connection, per-device, share-slot, writer, lookup and upload caps and timeouts) are config keys with validated relations; see `docs/configuration.md` before changing any of them.

## Still to do

- The Swift app and the Kotlin app, and the sync protocol details clients need (contacts sync is not designed yet).
- Certificate renewal and rotation, per-user quotas, tool version pinning and a `mise.lock`.
- Client-side enrollment checks (pinning the CA, checking the returned certificate holds the device's own key) belong to the apps and are not implemented anywhere yet.
