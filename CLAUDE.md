# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Burrow is an application that synchronizes photos and contacts from iOS devices to a self-hosted server.

The repository was empty when this file was created (no code, no README, no build tooling yet).

## Repository layout

Monorepo with these components:

- iOS app, written in Swift (the sync client). Current focus.
- Server, written in Rust (the self-hosted sync target). Current focus.
- Android app, written in Kotlin (a second sync client). Planned for later, not started.

Android is not being built now, but it must stay possible: design the server API, the sync protocol, the mTLS setup and the data formats to be platform-neutral, so the iOS and Android clients can interoperate with the same server. Avoid iOS-only assumptions in anything shared (for example, certificate enrollment that depends on Apple-only services, or formats only Apple frameworks can read or write). The server must never need to know which platform a client runs on.

Sources are hosted on GitHub and built with GitHub Actions (workflows live in `.github/workflows/`). CI is the reference build: local commands should match what the workflows run.

The build commands are the mise tasks described below. The directory layout (`server/`, `ios/`) is a working assumption until the first code lands.

## Local builds with mise

Tool versions and local build tasks are managed with [mise](https://mise.jdx.dev) in `mise.toml`. Always use mise tasks for building, linting and testing locally instead of calling `cargo` or `xcodebuild` directly. Run `mise tasks` to list them. Extra arguments are forwarded to the underlying command, so a single server test runs with `mise run server:test <test_name>`.

The tasks assume the Rust server is in `server/` and the Swift app in `ios/`. If a tool a task needs is missing, do not install it yourself: tell the user so they can add it to `mise.toml`.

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

## Testing and code quality

- All code must be covered by tests at all times. A change is not complete until its tests are written and passing; never leave code untested or defer tests to a later change.
- Every component needs unit tests and integration tests. For the server, integration tests must exercise the real mTLS handshake, including the rejection of missing, invalid and untrusted client certificates.
- The mobile apps (Swift now, Kotlin later) additionally need UI tests.
- SonarQube analysis runs on every build in GitHub Actions. Coverage reports from each component must be fed to it. A failing quality gate fails the build, and fixing it is part of the change, not something to bypass or silence.
- Test data must be synthetic. Never use real photos, contacts or credentials in fixtures, and generate test certificates and keys at test time instead of committing them.

## Conventions

- All commit messages follow Conventional Commits 1.0.0: `type(scope)!: description` with a lowercase type, no trailing period, a blank line after the header, and a header of at most 72 characters. Use the default type set (feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert).
- Everything written in this repository must be in English: code, comments, identifiers, commit messages, documentation, and this file. This applies even when the user converses in French.

## To fill in as the project takes shape

Once a stack and structure exist, add here only what cannot be discovered by reading a single file:

- The Kotlin app's mise tasks, and a check that the GitHub Actions workflows run the same commands as the mise tasks.
- How coverage is produced per component and sent to SonarQube, and the quality gate thresholds once defined.
- The big-picture architecture, in particular the sync protocol between the iOS client and the server.
- The mTLS lifecycle once decided: who acts as the certificate authority, how client certificates are enrolled, where private keys are stored on each platform, and how certificates are revoked or rotated.
