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

Android is not being built now, but it must stay possible: design the server API, the sync protocol, the authentication scheme and the data formats to be platform-neutral, so the iOS and Android clients can interoperate with the same server. Avoid iOS-only assumptions in anything shared (for example, authentication that depends on Apple-only services, or formats only Apple frameworks can read or write). The server must never need to know which platform a client runs on.

Sources are hosted on GitHub and built with GitHub Actions (workflows live in `.github/workflows/`). CI is the reference build: local commands should match what the workflows run.

Directory names, build tooling and commands are not decided yet.

## Security and privacy (top priority)

Security and privacy take precedence over features, convenience and speed. These are hard requirements, not preferences:

- Zero data collection: no analytics, telemetry, crash reporting, tracking, or third-party SDKs that phone home, in either the app or the server. User data (photos, contacts) only ever flows between the user's own iOS device and the user's own server.
- Zero known security vulnerabilities: do not introduce any, and treat any suspected one as a blocker. Prefer minimal dependencies and review new ones before adding them.
- Secure protocols only: all network traffic is encrypted in transit (TLS). Never add plaintext fallbacks, disabled certificate validation, or App Transport Security exceptions.
- No unauthenticated connections, ever: every endpoint and every connection on the server requires authentication, with no anonymous or "public" routes (health checks included, unless explicitly approved). The app must authenticate the server as well as the reverse.
- Do not log, print, or persist secrets or personal data (photo/contact contents, tokens, credentials), including in debug builds and in test fixtures.

If a requested change would conflict with any of these rules, stop and flag it to the user instead of working around it.

## Conventions

- Everything written in this repository must be in English: code, comments, identifiers, commit messages, documentation, and this file. This applies even when the user converses in French.

## To fill in as the project takes shape

Once a stack and structure exist, add here only what cannot be discovered by reading a single file:

- Build, lint, and test commands (including how to run a single test) for each component (Swift app, Rust server, later the Kotlin app), kept in line with the GitHub Actions workflows.
- The big-picture architecture, in particular the sync protocol between the iOS client and the server.
