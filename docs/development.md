# Development

This page is for contributors. It explains how the repository is laid out, how to set up the tools, which tasks exist, how the tests are organised, how coverage and SonarCloud are wired, how CI runs, and the conventions a change must follow.

For running the server as an admin, see [operations.md](operations.md). For the configuration keys, see [configuration.md](configuration.md).

## Repository layout

```text
burrow/
├── CLAUDE.md                  rules for contributors and for Claude Code (read them first)
├── README.md                  what the product is, install and quickstart
├── mise.toml                  tool versions and every local task
├── sonar-project.properties   SonarCloud project key, sources, coverage report path
├── .github/workflows/
│   └── server.yml             the server CI workflow
├── scripts/
│   ├── quickstart.sh          a hand-kept copy of the README Quickstart, run end to end
│   ├── docs-links.sh          checks links, image links and the .puml/.svg pairing
│   └── docs-check.sh          docs-links.sh, PlantUML syntax and freshness of docs/img
├── docs/                      these pages, the diagrams and their SVG renderings
│   ├── diagrams/*.puml        PlantUML sources
│   └── img/*.svg              rendered diagrams, embedded in the pages
│                              (tests/docs.rs in the server checks configuration.md and cli.md)
└── server/                    Rust Cargo workspace (the server)
    ├── Cargo.toml             workspace manifest, shared dependencies and lints
    ├── Cargo.lock             committed: the server is a binary
    ├── deny.toml              cargo-deny policy (advisories and licences)
    └── crates/
        ├── burrow-pki/        CA, server and device certificates, certificate requests
        └── burrow-server/     the server library and the burrow-server binary
            ├── src/           modules: config, tls, server, app, photos, registry, admin, cli, ...
            └── tests/         integration tests and shared fixtures (common/)
```

The iOS app is planned in `ios/` and the Android app in Kotlin later. `ios/` is not in the repository yet. The iOS tasks in `mise.toml` assume it, so they fail until it exists.

The two crates:

- `burrow-pki` creates the CA, issues server and device certificates, reads certificate requests and computes SHA-256 fingerprints. It has no network code.
- `burrow-server` holds the TLS listener, the HTTP routes, the registry (SQLite), the per-user share storage and the administration commands. Its binary is `burrow-server`.

The workspace sets `unsafe_code = "forbid"` for both crates.

## Tool setup with mise

[mise](https://mise.jdx.dev) installs the tools and runs the tasks. The tools are listed in `[tools]` of `mise.toml`.

For the server, you need:

| Tool | Why |
|---|---|
| `rust` (latest stable, with the `llvm-tools` component) | Compiler, `clippy`, `rustfmt`, and the coverage instrumentation. The workspace uses edition 2024, so use a current toolchain. |
| `aqua:taiki-e/cargo-llvm-cov` | Coverage reports for `server:coverage`. |
| `cargo-deny` | Dependency audit for `server:audit`. |
| `openssl` (command line, not installed by mise) | Some `burrow-pki` tests use it to make certificate requests that the Rust library cannot. |
| `cmake` | Listed in `mise.toml` without a comment. The reason was not verified here. |

For the documentation diagrams you need PlantUML. `mise.toml` installs the native PlantUML binary (version 1.2026.10) for macOS on arm64 and Linux on x86-64, so Java is not needed. The command it puts on the path is `plantuml`, which the `docs:*` tasks use. `docs:diagrams` and `docs:check` also need `plantroute` (arrow re-routing, from the mk-plantuml plugin), which mise does not install: put it on the path yourself, for instance in `~/.cargo/bin`.

The iOS tools (`swift`, `swiftlint`, `swiftformat`, `xcbeautify`) are for the app and are not needed for the server.

Install everything:

```bash
mise install
```

Install only what the server needs, as CI does:

```bash
MISE_DISABLE_TOOLS=swift,swiftlint,swiftformat,xcbeautify,github:plantuml/plantuml mise install
```

`mise install` does not install the SonarQube command line tool. The task `sonar:secrets` calls `sonar`, which is not in `mise.toml`, so that task fails until you install the tool yourself.

## Tasks

`mise tasks` is the source of truth. It lists every task, including any added after this page was written. Arguments after a task name are passed to the underlying command. For example, `mise run server:test client_without_certificate` runs the tests whose names contain that text.

The tasks below exist in `mise.toml` at the time of writing.

### Server

| Task | What it runs | Notes |
|---|---|---|
| `server:build` | `cargo build --locked` in `server/` | Builds the debug binary at `server/target/debug/burrow-server`. |
| `server:fmt` | `cargo fmt --all --check` | Formatting check. It does not change files. |
| `server:lint` | `cargo clippy --locked --all-targets --all-features -- -D warnings` | Warnings are errors. |
| `server:test` | `cargo test --locked` | Unit and integration tests. Accepts a test name filter. |
| `server:coverage` | `cargo llvm-cov --locked --all-features --lcov --output-path lcov.info` | Writes `server/lcov.info` for SonarCloud. |
| `server:audit` | `cargo deny check` | Known vulnerabilities and licence rules, from `server/deny.toml`. |
| `server:check` | `server:fmt`, `server:lint`, `server:test`, `server:coverage`, `server:audit`, in order | Everything CI runs for the server. Use it before you push. |

### Documentation

| Task | What it runs | Notes |
|---|---|---|
| `docs:diagrams` | `scripts/docs-render.sh docs/img` | Renders every diagram to `docs/img/*.svg`. Needs PlantUML and plantroute. Commit the SVG files with the sources. |
| `docs:links` | `scripts/docs-links.sh` | Every Markdown link between pages and every image link resolves, every `docs/img/*.svg` is used by a page, and every `docs/diagrams/*.puml` has its SVG. It does not need PlantUML, so CI runs it. Anchors (`#section`) are not checked. |
| `docs:check` | `scripts/docs-check.sh` | Runs `docs:links`, checks the PlantUML syntax of every source, re-renders into a temporary folder and compares each SVG byte for byte with `docs/img`. Fails and lists the stale diagrams. Needs PlantUML and plantroute, so CI does not run it. |
| `deps:check` | `scripts/dependabot-check.test.sh`, then `scripts/dependabot-check.sh` | Fails when a technology of the repository has no entry in `.github/dependabot.yml`. CI runs it. |
| `docs:quickstart` | `scripts/quickstart.sh` with `BURROW_BIN=server/target/debug/burrow-server`, after `server:build` | Runs `scripts/quickstart.sh`, which mirrors the README Quickstart, in a temporary directory. It needs `openssl`, `curl` and `python3`. CI runs it. The script is a hand-kept copy of the README commands, not generated from them: any change to the README Quickstart must be mirrored in `scripts/quickstart.sh` by hand, and the other way round, or the task stops testing what the README tells readers to type. The two differ on purpose in a few places: the script uses a temporary directory and a free port instead of `$HOME/burrow-demo` and port 8443, waits for the server to answer instead of sleeping one second, merges some README steps (so it has fewer numbered steps) and checks every result instead of printing it. |

`mise tasks` is the source of truth for this list. The server tests in `server/crates/burrow-server/tests/docs.rs` (run by `server:test`) also fail when a configuration key is missing from [configuration.md](configuration.md) or the usage line of a command is missing from [cli.md](cli.md).

### Other tasks in `mise.toml`

| Task | Purpose | Status |
|---|---|---|
| `ios:build`, `ios:test`, `ios:fmt`, `ios:lint` | The iOS app in `ios/`. | Need `ios/`, which is not in the repository yet. |
| `sonar:secrets` | Secret scan with the SonarQube CLI. | Needs the `sonar` command, which mise does not install. |
| `sonar:gate` | Quality gate status of the linked project, with the SonarQube CLI. | Same requirement as `sonar:secrets`. |
| `build`, `lint`, `test`, `check` | Aggregates over the server and the iOS app. | `lint`, `test` and `check` also depend on the iOS tasks, so they fail today. Use `server:check` for the server. |

## Running one test

Pass a name to `server:test`. Cargo runs every test whose full path contains the text:

```bash
mise run server:test revoking_a_device_stops
```

To see the output of a test, add `--nocapture` after the name:

```bash
mise run server:test revoking_a_device_stops -- --nocapture
```

## Test strategy

The server is tested at three levels. Every change needs tests at the level it touches (see the rules in `CLAUDE.md`).

**Unit tests** sit in the modules they test (`#[cfg(test)] mod tests`). They cover parsing, validation, the name rules, the limit relations, the file-mode logic, and the registry queries against a temporary database.

**Integration tests** are in `server/crates/burrow-server/tests/`:

| File | What it covers |
|---|---|
| `mtls.rs` | Real TLS 1.3 handshakes: missing, foreign, expired, revoked and unregistered certificates, the TLS 1.2 refusal, session resumption, the connection limits, timeouts, revocation and disabling on open connections, and shutdown. |
| `photos.rs` | The photo API over real mTLS connections, with two users and their share folders: uploads, duplicates, name rules, size limits, status codes, markers and read-only shares. |
| `admin.rs` | The administration commands, through the same code path as the binary. |
| `cli.rs` | The real `burrow-server` binary: arguments and output. |
| `e2e.rs` | The whole life of a server in one test: setup, two users, enrollment, real traffic, revocation and disabling. |
| `logging.rs` | That no personal data reaches the log, at debug level too. |
| `tls_config.rs` | The TLS configuration in isolation: no resumption, the ALPN list, the key-file mode check, the one-CA rule. |
| `docs.rs` | Anti-drift checks: every configuration key (read from the structure itself) is in `docs/configuration.md`, and every command's usage line from clap is in `docs/cli.md`. |
| `common/` | Shared fixtures: a CA, certificates and keys generated per test, and a blocking TLS client. |

The unit tests in `burrow-pki` sit in `authority.rs`. They check the certificate extensions, the random serials, the key type of certificate requests and the label rules.

**Integration tests use real TLS.** The mTLS tests open real connections and check the alert the server sends, so the rejection of each kind of bad certificate is proven at the handshake, not assumed. A test that only calls the verifier is not enough for a change to the handshake.

**Certificates are made at test time.** `tests/common/mod.rs` generates every CA, certificate and key when a test runs, with explicit random serials. Test data is synthetic: photos are bytes the test makes up. Nothing is committed. Keep it that way: the `.gitignore` excludes `*.pem`, `*.key` and `*.sqlite`, but the safe place for a key is a temporary directory created by a test.

**The end-to-end test** (`e2e.rs`) covers the path an admin follows, so a change in the commands shows up there too.

## Coverage and SonarCloud

- `server:coverage` runs the tests with `cargo llvm-cov` and writes `server/lcov.info`. The file is ignored by git.
- `sonar-project.properties` points SonarCloud at it with `sonar.rust.lcov.reportPaths=server/lcov.info`. The comment in that file says this property still needs confirmation against a real SonarCloud run. That has not been verified here.
- The project key is `McKratt_burrow` and the organisation is `mckratt`. Both are in `sonar-project.properties`.
- Sources are `server/crates`. Test files under `server/crates/*/tests/` are marked as tests and excluded from coverage. `server/target/**` is excluded from analysis.
- `sonar.qualitygate.wait=true` makes the scan step wait for the quality gate. A red gate fails the build. Fixing it is part of the change. Do not silence or bypass it.
- The scan step reads the token from the GitHub secret `SONARCLOUDKEY`, which is passed as `SONAR_TOKEN`. The secret is never echoed.
- **Automatic Analysis must be off** in the SonarCloud project. Otherwise SonarCloud analyses the project twice: once automatically and once from the workflow.

## CI

The workflow is `.github/workflows/server.yml`. It runs on pushes to `main` and on every pull request. It has these properties:

- `permissions: contents: read`, so the workflow token can only read the repository.
- A concurrency group per branch, with `cancel-in-progress: true`, so a new push cancels the run before it.
- Checkout with `fetch-depth: 0`, which SonarCloud needs for blame and new-code detection, and `persist-credentials: false`.
- `jdx/mise-action` installs the tools from `mise.toml`, with the iOS tools and the PlantUML binary disabled through `MISE_DISABLE_TOOLS`.
- `mise run server:check` runs the same checks as you run locally. CI is the reference: local commands must match it.
- `mise run deps:check` fails when Dependabot does not watch a technology of the repository.
- `mise run docs:links` and `mise run docs:quickstart` run after the server checks. The quickstart task depends on `server:build`, so it builds the debug binary first, and it needs `openssl` and `python3`, which the runner has.
- The SonarCloud scan runs after the checks. It is skipped for pull requests from forks, because forks do not receive the secret. The checks still run for those pull requests.

Every third-party action is pinned to a full commit SHA, with the tag in a comment. When you upgrade an action, change the SHA and the comment together. Do not replace a SHA with a tag.

## Dependency updates

Dependabot reads `.github/dependabot.yml` and opens pull requests every week for Cargo (`server/`), npm (the admin UI tests) and the GitHub Actions, including the commit SHA and its tag comment.

- A change that adds a technology adds its entry in the same change. `mise run deps:check` detects the usual manifests; add any other one to `scripts/dependabot-check.sh`.
- Dependabot cannot read `mise.toml`. Update those tool versions by hand.
- Dependabot pull requests do not receive the GitHub Actions secrets. The token for the SonarCloud scan must also be stored as a Dependabot secret, or the scan fails on those pull requests: `gh secret set SONARCLOUDKEY --app dependabot`.

## Conventions

### Language

Everything in the repository is in English: code, comments, identifiers, commit messages, documentation and `CLAUDE.md`. This applies even when the conversation is in another language.

### Admin UI

`server/crates/burrow-admin` is the admin web UI crate: a library and the `burrow-admin` binary. It is a workspace member, so `server:build`, `server:test`, `server:lint` and `server:coverage` cover it. Its Rust tests are unit tests in `src/` and TLS tests in `tests/`. Its Playwright suite is in `server/crates/burrow-admin/e2e/`, with its own `package.json` and lockfile.

| Task | What it runs | Notes |
|---|---|---|
| `admin:e2e` | `cargo build --locked -p burrow-server -p burrow-admin`, `npm ci`, `npx playwright test` | Needs Node and the Playwright Chromium. Starts the real binaries on loopback with synthetic data and walks every page. |
| `admin:docs` | The same, with `SCREENSHOTS=1` | Writes the PNG files of [admin-ui.md](admin-ui.md) to `docs/img/admin/`. The run uses a fixed demo directory, so the paths shown in the screenshots are the demo ones. |

The Playwright suite sends the admin client certificate with Playwright's `clientCertificates` option (PEM, for the exact origin including the port), set per test in `e2e/tests/fixtures.ts`. It keeps `ignoreHTTPSErrors`, because Chromium does not trust the admin CA in the test run, and it has specs for a request without a certificate, a certificate from another CA, and the right certificate with a wrong password. The certificates are generated at test time, as the Rust tests do. A refused client certificate reaches the browser either as a failed navigation or as a 503 page that Playwright's own client-certificate proxy writes (the text starts with `Playwright client-certificate error`), depending on timing; the specs accept both, and the exact TLS behaviour is pinned by the Rust tests in `tests/tls.rs`.

The screenshots are regenerated by hand, with `mise run admin:docs`, and are not compared in CI. Fingerprints, serial numbers and dates change on every run, so a byte comparison would fail on every build. The screenshots are therefore a snapshot from the last run; after a visible change to a page, run the task again and commit the new PNG files with the change. `admin:e2e` checks the behaviour on every run, but it does not check the images.

### Commits

Commit messages follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
type(scope)!: description

optional body, after a blank line
```

- The type is lowercase. Use one of the default types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- The header is at most **72 characters**.
- No full stop at the end of the header.
- A blank line separates the header from the body.
- The scope names the component, for example `server`. Recent commits use `feat(server)`, `fix(server)` and `ci`.
- Add `!` after the scope for a breaking change.

### Code

- The workspace forbids `unsafe` code.
- Build, lint and test through the mise tasks. Do not call `cargo` or `xcodebuild` directly for routine work, so that local runs match CI.
- Keep dependencies few. Review a new dependency before you add it, because the project's rule is zero known vulnerabilities.

### Security rules (summary of `CLAUDE.md`)

These rules take precedence over features, convenience and speed. If a change would break one, stop and flag it instead of working around it.

- **No data collection.** No analytics, telemetry, crash reporting, tracking or third-party SDK that phones home.
- **Per-user isolation.** A user reaches only their own data. Only the admin, on the host, sees everything. There is no remote admin API and no admin certificate role.
- **Identity from the certificate only.** The identity is the verified client certificate's fingerprint, then the device, then the user in the registry. No endpoint, header, path or parameter may carry or override a user id.
- **Transport encryption only.** Photos are plain files on the server, with no encryption at rest by design.
- **Secure protocols only.** TLS with no plaintext fallback, no disabled certificate validation and no exceptions.
- **Mutual TLS.** The server requires and checks a client certificate during the handshake. No password, API key or token fallback. No listener without a client certificate. The one exception, `burrow-admin`, also requires a client certificate, from its own admin CA, and adds a password login.
- **No unauthenticated routes.** Every endpoint and every connection needs a valid client certificate. Health checks included. `burrow-admin` keeps its `/login` and `/style.css` routes without a session (see [admin-ui.md](admin-ui.md#relation-to-the-servers-rules)).
- **No personal data in logs.** Do not log, print or persist photo or contact contents, user names, file names, device labels, fingerprints, hashes or credentials at info level or above, in debug builds, or in test fixtures.
- **Synthetic test data.** Never use real photos, contacts or credentials. Generate certificates and keys at test time.

## Regenerating the diagrams

The diagram sources are in `docs/diagrams/*.puml`. Their rendered SVG files are in `docs/img/*.svg`, and the pages embed the SVG files. PlantUML, installed by mise, renders the sources, then `plantroute` redraws the arrows of `overview`, `deployment` and `storage-model` (it does not handle sequence or activity diagrams; the list is in `scripts/docs-render.sh`):

```bash
mise run docs:diagrams   # render every source to docs/img
mise run docs:check      # links, syntax and "is docs/img up to date?"
```

When you change a `.puml` file, render it again and commit the SVG in the same change, so that the pages and the diagrams agree. `docs:check` fails when they differ. The rendering is deterministic with the pinned PlantUML version (two renders of every diagram were byte-identical), which is why a byte comparison is enough. After a PlantUML or plantroute version bump, render again and commit the result.

If a diagram and a page state different facts, the code decides. Fix the diagram or the page in the same change.
