# Burrow

[![Quality gate](https://sonarcloud.io/api/project_badges/measure?project=McKratt_burrow&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=McKratt_burrow)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=McKratt_burrow&metric=coverage)](https://sonarcloud.io/summary/new_code?id=McKratt_burrow)
[![Reliability rating](https://sonarcloud.io/api/project_badges/measure?project=McKratt_burrow&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=McKratt_burrow)

Burrow synchronizes the photos of your phones to a server you run yourself. Your photos travel only between your own devices and your own server: there is no cloud service, no account with a third party, and no telemetry. One server can host several users, and each user can only reach their own photos.

This repository currently contains the server (Rust). The iOS app (Swift) is in progress and an Android app (Kotlin) is planned; neither is usable yet. Contacts sync is planned too.

The diagram below shows the components and the trust boundaries: devices talk to the server over mutual TLS, and the server writes photos into one folder per user.

![Burrow components and trust boundaries](docs/img/overview.svg)

## Security and privacy

- Mutual TLS only (TLS 1.3, client certificate required). There is no plaintext port, no password, no token and no anonymous route, health checks included. An unauthenticated peer is rejected in the handshake and never reaches application code.
- Every key Burrow creates is ECDSA P-384. Key exchange is hybrid post-quantum with clients that support one of the two accepted hybrid groups, and P-384 otherwise; authentication is not post-quantum yet. See [what is and is not covered](docs/security.md#elliptic-curves-and-the-post-quantum-transition).
- Identity comes only from the verified client certificate (certificate, then device, then user in the registry). No header, path or body can name or change the user.
- Per-user isolation: each user has their own share folder. Only the admin, on the server host (filesystem and CLI), can see everything. There is no remote admin API.
- No telemetry, analytics or crash reporting. User names, file names, device labels and fingerprints are not logged at info level or above.
- No encryption at rest, by design. Photos are plain files in the user's share so that the admin can read, back up and move them with ordinary tools. Encryption is for transport only; protecting the disk (full-disk encryption, an encrypted share) is the host's job.

## Requirements

- A Unix host (the server was developed on macOS and is tested in CI on Linux) with the folders that will hold the photos (local disk, or a mounted network share).
- [mise](https://mise.jdx.dev), which installs the tools listed in `mise.toml` (the Rust toolchain and the other build tools; their versions are not pinned yet).
- OpenSSL, `curl` and `python3` for the Quickstart (OpenSSL plays the role of a device, `python3` picks a free port in the script).

## Install

There are no release binaries or packages yet: you build the server from source.

```bash
git clone https://github.com/McKratt/burrow.git
cd burrow
mise install            # installs the tools listed in mise.toml (Rust, and tools for the other components); versions are not pinned yet
mise run server:build   # runs `cargo build --locked` in server/
```

On Linux a plain `mise install` also tries to install Apple-only tools (the iOS tools, which the server does not need). Skip them with:

```bash
MISE_DISABLE_TOOLS=swift,swiftlint,swiftformat,xcbeautify mise install
```

The binary is `server/target/debug/burrow-server`. Run `server/target/debug/burrow-server --help` to list the commands (`serve`, `init`, `ca`, `users`, `enroll`, `devices`).

## Quickstart

This walks through a complete setup in a throwaway directory: a certificate authority, a server certificate, two users, one enrolled device for each of them, an upload by each, a check that neither can see the other's photos, and a check that a client without a certificate is refused. Run it from the repository root, in one terminal, after [Install](#install). Nothing is written outside `$HOME/burrow-demo`, and every step prints what it did. [`scripts/quickstart.sh`](scripts/quickstart.sh) (run it with `mise run docs:quickstart`) is a hand-kept copy of these commands that checks the results automatically; it uses a temporary directory and a free port instead of `$HOME/burrow-demo` and port 8443.

The steps create files and refuse to overwrite them, so to start again run the cleanup commands at the end first.

**1. Set the variables** (the demo directory, the server binary, a port):

```bash
DEMO="$HOME/burrow-demo"
BURROW="$PWD/server/target/debug/burrow-server"
PORT=8443
```

**2. Create the directories** (the registry and every directory that holds a key are private, mode 700, so a key is never readable by others, even for a moment):

```bash
mkdir -p "$DEMO/storage/alice" "$DEMO/storage/bob"
mkdir -m 700 -p "$DEMO/data" "$DEMO/ca" "$DEMO/pki" "$DEMO/device-alice" "$DEMO/device-bob"
```

**3. Write the configuration** (five of these keys are required: `server_cert`, `server_key`, `ca_cert`, `database` and `storage_root`; `listen` is optional and defaults to `127.0.0.1:8443`, so without it the server stays on loopback):

```bash
cat > "$DEMO/burrow.toml" <<TOML
listen = "127.0.0.1:$PORT"
server_cert = "$DEMO/pki/server.pem"
server_key = "$DEMO/pki/server.key"
ca_cert = "$DEMO/ca/ca.pem"
database = "$DEMO/data/registry.sqlite"
storage_root = "$DEMO/storage"
TOML
```

**4. Create the registry** (a SQLite file, mode 600; `serve` refuses to start without it):

```bash
"$BURROW" init --config "$DEMO/burrow.toml"
```

**5. Create the certificate authority** (the only trust root; it prints the CA fingerprint a device would compare):

```bash
"$BURROW" ca init --dir "$DEMO/ca"
```

**6. Issue the server certificate** for the names clients connect to:

```bash
"$BURROW" ca issue-server --ca-dir "$DEMO/ca" --san localhost --san 127.0.0.1 --out "$DEMO/pki"
```

**7. Add two users.** Each share folder must already exist (step 2); the command writes a marker file in it and records it in the registry:

```bash
"$BURROW" users add --config "$DEMO/burrow.toml" --name alice
"$BURROW" users add --config "$DEMO/burrow.toml" --name bob
```

**8. Play alice's device: create its key and a certificate request.** The private key never leaves the device; only the request is handed to the admin. The key is created inside `(umask 077; ...)`, in a private directory, so it is never readable by others. The server accepts a PEM request with a P-256 key signed with ECDSA-SHA256, which is what a phone's secure hardware offers and what this demo makes, or with a P-384 key signed with ECDSA-SHA384 (`openssl req` then needs `-sha384`).

```bash
(umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO/device-alice/device.key")
openssl req -new -key "$DEMO/device-alice/device.key" -subj "/CN=alice-phone" -out "$DEMO/device-alice/device.csr"
```

**9. Compute the fingerprint of the request's public key** (the SHA-256 of its SubjectPublicKeyInfo DER). A real device shows this value on its screen; the admin reads it there and types it in, which proves the request on the admin's disk is the one the device made. The command does not show the value before it is typed, so the confirmation cannot be copied from its own output:

```bash
ALICE_FP="$(openssl req -in "$DEMO/device-alice/device.csr" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
echo "$ALICE_FP"
```

**10. Sign the request for alice.** The command refuses to sign unless the confirmed fingerprint matches the request's key (here it is passed with a flag, because a script has no terminal; on a terminal the command asks you to type it). After a successful signature it prints the fingerprint it computed, which must equal the value from step 9, and it writes a bundle with the device certificate followed by the CA certificate:

```bash
"$BURROW" enroll sign --config "$DEMO/burrow.toml" --ca-dir "$DEMO/ca" \
  --csr "$DEMO/device-alice/device.csr" --user alice --label alice-phone \
  --out "$DEMO/device-alice/bundle.pem" --confirm-key-fingerprint "$ALICE_FP"
```

**11. Enroll a second device, for bob.** It has its own key and its own certificate, so the server can tell the two users apart by certificate alone. Then list the devices:

```bash
(umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO/device-bob/device.key")
openssl req -new -key "$DEMO/device-bob/device.key" -subj "/CN=bob-phone" -out "$DEMO/device-bob/device.csr"
BOB_FP="$(openssl req -in "$DEMO/device-bob/device.csr" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
"$BURROW" enroll sign --config "$DEMO/burrow.toml" --ca-dir "$DEMO/ca" \
  --csr "$DEMO/device-bob/device.csr" --user bob --label bob-phone \
  --out "$DEMO/device-bob/bundle.pem" --confirm-key-fingerprint "$BOB_FP"
"$BURROW" devices list --config "$DEMO/burrow.toml"
```

**12. Start the server in the background** and keep its process id for the cleanup. Also define `as`, a small shell function that makes a request with the certificate of alice's or bob's device (curl with the CA, the device bundle and the device key):

```bash
"$BURROW" serve --config "$DEMO/burrow.toml" > "$DEMO/server.log" 2>&1 &
echo $! > "$DEMO/server.pid"
sleep 1
as() {  # usage: as alice|bob <curl arguments>
  local who="$1"; shift
  curl --silent --show-error --http1.1 --cacert "$DEMO/ca/ca.pem" \
    --cert "$DEMO/device-$who/bundle.pem" --key "$DEMO/device-$who/device.key" "$@"
}
```

**13. Ask the server who each device is.** The answer comes from the certificate alone:

```bash
as alice --write-out '\n' "https://localhost:$PORT/v1/whoami"
as bob --write-out '\n' "https://localhost:$PORT/v1/whoami"
```

Expected: `{"user":"alice","device_fingerprint":"..."}`, then the same for bob with his own fingerprint.

**14. Upload a synthetic photo as alice** (random bytes, not a real photo). The URL carries the file's SHA-256 in lowercase hexadecimal, `X-Burrow-Filename` its name (percent-encoded) and `X-Burrow-Taken-At` its capture time (RFC 3339, optional; it picks the year and month folder). `201` means created:

```bash
head -c 20000 /dev/urandom > "$DEMO/IMG_0001.jpg"
HASH="$(openssl dgst -sha256 -r "$DEMO/IMG_0001.jpg" | cut -d' ' -f1)"
as alice -T "$DEMO/IMG_0001.jpg" -H "X-Burrow-Filename: IMG_0001.jpg" -H "X-Burrow-Taken-At: 2026-07-14T10:30:00Z" \
  --output /dev/null --write-out 'PUT -> %{http_code}\n' "https://localhost:$PORT/v1/photos/$HASH"
```

**15. Check that the server has it** with `HEAD` (`200` means yes, `404` no):

```bash
as alice --head --output /dev/null --write-out 'HEAD -> %{http_code}\n' "https://localhost:$PORT/v1/photos/$HASH"
```

**16. Prove isolation with bob's certificate.** Bob asks for alice's photo by its hash: the answer is `404`, as if it did not exist, and a `have` request lists it as missing. Bob then uploads his own photo (`201`), and alice cannot see it either:

```bash
as bob --head --output /dev/null --write-out 'bob HEAD on alice photo -> %{http_code}\n' "https://localhost:$PORT/v1/photos/$HASH"
as bob -X POST -H 'Content-Type: application/json' --data "[\"$HASH\"]" --write-out '\n' "https://localhost:$PORT/v1/photos/have"
head -c 20000 /dev/urandom > "$DEMO/IMG_0002.jpg"
BOB_HASH="$(openssl dgst -sha256 -r "$DEMO/IMG_0002.jpg" | cut -d' ' -f1)"
as bob -T "$DEMO/IMG_0002.jpg" -H "X-Burrow-Filename: IMG_0002.jpg" -H "X-Burrow-Taken-At: 2026-07-15T08:00:00Z" \
  --output /dev/null --write-out 'bob PUT -> %{http_code}\n' "https://localhost:$PORT/v1/photos/$BOB_HASH"
as alice --head --output /dev/null --write-out 'alice HEAD on bob photo -> %{http_code}\n' "https://localhost:$PORT/v1/photos/$BOB_HASH"
```

Expected: `404`, a list holding alice's hash, `201`, `404`. The identity of each caller comes from the certificate alone: no request carries a user name, so there is nothing for bob to change in his request to reach alice's folder.

**17. Look at the shares as the admin.** Each photo is in its owner's share under its original name, in a year and month folder, and the admin sees both:

```bash
find "$DEMO/storage" -type f -not -name '.burrow-share'
```

Expected: two files, `$DEMO/storage/alice/2026/07/IMG_0001.jpg` and `$DEMO/storage/bob/2026/07/IMG_0002.jpg`.

**18. Connect without a client certificate.** This must fail at the TLS level, before any HTTP answer; curl reports a TLS error and prints no response:

```bash
curl -sS --http1.1 --cacert "$DEMO/ca/ca.pem" "https://localhost:$PORT/v1/whoami" \
  || echo "refused as expected (curl exit code $?)"
```

**19. Cleanup:** stop the server and delete the demo directory (the `:?` guards stop `rm` if a variable is empty):

```bash
kill "$(cat "${DEMO:?}/server.pid")"
rm -rf "${DEMO:?}"
```

Things to know about this demo: it keeps the CA key on the same host and in the same tree as the server, which is fine for a throwaway; for real use keep the CA key on removable media or an admin machine and copy it onto the host only while you enroll a device (`enroll sign` needs the CA key and the registry on the same machine), and protect `server.key` (mode 600, created that way). The demo does not use `sudo` and binds only to loopback.

## What is not done yet

- The iOS app is in progress and the Android app is not started. Until a client exists, the only way to exercise the server is by hand with `curl`, as above.
- Contacts sync: only photos are synchronized by the server today.
- Certificate renewal: device certificates last 365 days and server certificates 730 days, and there is no renewal flow yet. To replace a device certificate you enroll the device again.
- No certificate revocation list for server certificates, no per-user disk quota (use filesystem quotas) and no per-IP limit before authentication (use a firewall).
- There are no release binaries, packages or container images.

## License

Burrow is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). You may use, study, modify and share the code, but any work that includes it, including one offered to users over a network, must be released under the same license with its source code. It cannot go into a closed-source product.

External code contributions are not accepted; see [CONTRIBUTING](CONTRIBUTING.md).

## Documentation

The [documentation index](docs/README.md) lists every page. In short:

| Page | What it covers |
|---|---|
| [architecture](docs/architecture.md) | Components, the path of a request, trust boundaries. |
| [security](docs/security.md) | The security model, the threat model and the known limits. |
| [configuration](docs/configuration.md) | Every configuration key, its default and the rules between keys. |
| [cli](docs/cli.md) | Every command and option of `burrow-server`. |
| [enrollment](docs/enrollment.md) | How a device gets its certificate, offline, and how certificates expire. |
| [storage](docs/storage.md) | Share layout, file names, the share marker and the registry tables. |
| [api](docs/api.md) | The HTTP routes, headers and status codes. |
| [operations](docs/operations.md) | Running the server: deployment, backups, revocation, monitoring. |
| [troubleshooting](docs/troubleshooting.md) | Symptoms, causes and fixes. |
| [development](docs/development.md) | Building, testing, CI, and how the diagrams are produced. |

For contributors, `mise tasks` is the source of truth for the build tasks. `mise run server:check` runs the formatter, linter, tests, coverage and dependency audit that CI runs. The documentation has its own tasks:

| Task | What it does |
|---|---|
| `mise run docs:diagrams` | Renders the PlantUML sources in `docs/diagrams` to `docs/img` (needs PlantUML, installed by mise, and plantroute). |
| `mise run deps:check` | Fails when Dependabot does not watch a technology of the repository. |
| `mise run docs:links` | Checks the links between pages, the image links, and that every diagram source has its SVG. |
| `mise run docs:check` | Runs `docs:links`, checks the PlantUML syntax and fails when `docs/img` is stale. |
| `mise run docs:quickstart` | Builds the debug server and runs the Quickstart above for real. |
