# Command line reference

`burrow-server` has one server command, `serve`, and administration commands that the admin runs on the server host. Administration commands print what was asked for to standard output, print errors to standard error, and log nothing. Every command that needs settings takes `--config <file>`, a file described in [configuration.md](configuration.md).

## Global behaviour

| Item | Behaviour |
|---|---|
| Exit code `0` | The command succeeded. `serve` exits `0` after a clean shutdown. |
| Exit code `1` | Any failure. The message is printed to standard error as `error: <message>`. |
| Exit code `2` | A usage error (unknown command, missing or unknown flag). Printed by the argument parser. |
| `-h`, `--help` | Print help and exit `0`. Available on every command. |
| `-V`, `--version` | Prints `burrow-server 0.1.0` and exits `0`. |
| `help` | Built-in subcommand that prints the help of a command. |

Synopsis of the root command, from `burrow-server --help`:

```text
Usage: burrow-server <COMMAND>
```

Commands at the top level:

| Command | Purpose |
|---|---|
| `serve` | Run the server. |
| `init` | Create the registry database and nothing else. |
| `ca` | Certificate authority management (`init`, `issue-server`). |
| `users` | User management (`add`, `list`, `disable`). |
| `enroll` | Device enrollment (`sign`). |
| `devices` | Device management (`list`, `revoke`). |

Every administration command runs on the server host, with read access to the configuration file, the CA directory and the registry. There is no remote administration interface on the sync server. The separate, optional `burrow-admin` tool described at the end of this page serves the same operations in a browser on the local network.

## serve

Run the server. The registry must exist: run `init` first.

Synopsis:

```text
Usage: burrow-server serve --config <CONFIG>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |

Behaviour, from the code:

- Reads and validates the configuration. Any error exits `1` before the server starts.
- Sets the log level from `log_level`.
- Raises the open-files soft limit (see [configuration.md](configuration.md#sizing-guidance)). A failure to raise it is logged as a warning, not an error.
- Requires the registry file to exist (`serve` never creates it) and runs the registry's schema migration before accepting connections.
- Listens on `listen` and serves until Ctrl-C or SIGTERM. Open connections get 10 seconds to finish after the signal.

Output: nothing on standard output; the server logs through its logger. Exit `0` after a clean shutdown, `1` when it cannot start (configuration, missing registry, certificate or key, or the address cannot be bound).

Files created: none. The registry's `-wal` and `-shm` side files may appear while the server runs (SQLite WAL mode); they are set to mode `0600`.

Example:

```shell
burrow-server serve --config /etc/burrow/burrow.toml
```

## init

Create the registry database and nothing else.

Synopsis:

```text
Usage: burrow-server init --config <CONFIG>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Its `database` key gives the file to create. |

Behaviour:

- Creates the file named by `database`, exclusively. If anything already exists at that path (a file or a symbolic link), the command refuses and touches nothing.
- The parent directory must exist and must not be writable by group or others.
- Creates the tables `users`, `devices` and `photos`.

Output on success: `registry created`. On failure, for example when the registry exists: `error: registry <path> already exists; refusing to touch it`, exit `1`.

Files created:

| Path | Mode | Content |
|---|---|---|
| the file named by `database` | `0600` | SQLite registry. |
| `<database>-wal`, `<database>-shm` | `0600` | SQLite side files, if SQLite creates them. |

Example:

```shell
burrow-server init --config /etc/burrow/burrow.toml
```

## ca

Certificate authority management. The group has two subcommands, `init` and `issue-server`.

Synopsis:

```text
Usage: burrow-server ca <COMMAND>
```

### ca init

Create the certificate authority (never overwrites) and print its fingerprint.

Synopsis:

```text
Usage: burrow-server ca init --dir <DIR>
```

| Flag | Meaning |
|---|---|
| `--dir <DIR>` | Directory that receives `ca.pem` and the private key `ca.key`. Required. |

Behaviour:

- If `--dir` is missing it is created with mode `0700`. If it exists it must be a directory that group and others cannot write to.
- Refuses to run if `ca.key` or `ca.pem` already exists in that directory.
- The CA key is ECDSA P-384, so everything it issues is signed with SHA-384. A CA with another key, such as the P-256 CA of an earlier build, is refused by the commands that read it.
- The CA certificate is valid for 3650 days. The key is written first, then the certificate; a failure leaves neither file behind.

Output:

```text
CA created in <DIR>
CA certificate fingerprint (SHA-256): <hex>
Compare it with the fingerprint shown on each device before trusting it.
```

Exit `1` on failure (directory not private, a CA already there, or a write error).

Files created:

| Path | Mode | Content |
|---|---|---|
| `<DIR>/ca.key` | `0600` | CA private key. |
| `<DIR>/ca.pem` | `0644` | CA certificate. |

The CA key is read only by `ca issue-server`, `enroll sign` and the other administration commands. `serve` never reads it. Keep `ca.key` on removable media or an admin machine when you can, and copy it onto the host only while you run `enroll sign` or `ca issue-server` (`enroll sign` needs the CA key and the registry on the same machine).

Example:

```shell
burrow-server ca init --dir /srv/burrow/ca
```

### ca issue-server

Issue the server's TLS certificate.

Synopsis:

```text
Usage: burrow-server ca issue-server --ca-dir <CA_DIR> --san <SAN>... --out <OUT>
```

| Flag | Meaning |
|---|---|
| `--ca-dir <CA_DIR>` | Directory holding `ca.pem` and `ca.key`. Required. |
| `--san <SAN>...` | DNS name or IP address that clients connect to. Required, at least one. Repeat the flag, or give several values after one flag. |
| `--out <OUT>` | Directory that receives `server.pem` and `server.key`. Required. |

Behaviour:

- Refuses to run if `ca.key` is readable by group or others; the error tells you to run `chmod 600` on it.
- If `--out` is missing it is created with mode `0700`. It must not be writable by group or others when it exists.
- Refuses to overwrite `server.key` or `server.pem`.
- The server certificate is valid for 730 days and has the `serverAuth` extended key usage.

Output: `server certificate and key written to <OUT>`. Exit `1` on failure.

Files created:

| Path | Mode | Content |
|---|---|---|
| `<OUT>/server.key` | `0600` | Server private key. |
| `<OUT>/server.pem` | `0644` | Server certificate. |

Example:

```shell
burrow-server ca issue-server --ca-dir /srv/burrow/ca --san 192.0.2.10 --san burrow.example.org --out /srv/burrow/pki
```

## users

User management. The group has three subcommands, `add`, `list` and `disable`.

Synopsis:

```text
Usage: burrow-server users <COMMAND>
```

### users add

Create a user and set up their share.

Synopsis:

```text
Usage: burrow-server users add [OPTIONS] --config <CONFIG> --name <NAME>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |
| `--name <NAME>` | User name. Required. Also the default share folder name. |
| `--share <SHARE>` | Existing folder for the user's photos. Default `<storage_root>/<name>`. |

Behaviour:

- The name is normalized to Unicode NFC, then must satisfy the safe-name rules and be at most 64 bytes. Names are compared ignoring case and normalization, so `Alice` and `alice` cannot both exist.
- The share must already exist as a directory. The command does not create it; create or mount it first. The share is stored by its canonical path (symbolic links resolved).
- A share may not contain, or be inside, another user's share. The check uses folder identity, not the path text.
- Writes the marker file `.burrow-share` into the root of the share, with mode `0640`, and inserts the user in the same transaction. If the marker already exists the command fails; remove a stale marker first.
- The server treats a share without a correct marker as unavailable (`503`), so a network mount that disappears never makes uploads land on the local disk.

Output: `user <name> added; share <canonical path>`. Exit `1` on failure (name taken, share missing or overlapping, marker present).

Files created in the share: `.burrow-share`, mode `0640`. Nothing else.

Example:

```shell
burrow-server users add --config /etc/burrow/burrow.toml --name alice
burrow-server users add --config /etc/burrow/burrow.toml --name bob --share /srv/burrow/shares/bob
```

### users list

List users, oldest first.

Synopsis:

```text
Usage: burrow-server users list --config <CONFIG>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |

Output is a tab-separated table with a header line:

```text
ID	NAME	STATUS	SHARE
```

`STATUS` is `active` or `disabled`. `SHARE` is the stored canonical path. Exit `1` if the registry is missing or unreadable. No files are created.

Example:

```shell
burrow-server users list --config /etc/burrow/burrow.toml
```

### users disable

Disable a user and all of their devices, at once.

Synopsis:

```text
Usage: burrow-server users disable --config <CONFIG> --name <NAME>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |
| `--name <NAME>` | User name. Required. Matched ignoring case and normalization. |

Behaviour: the server checks the registry on every request, so a disabled user's connections are refused from then on. The command is idempotent.

Output:

- `user disabled`: the user was active and is now disabled.
- `user was already disabled`: nothing changed.

Exit `1` with `error: no such user` when the name is unknown. No files are created.

Example:

```shell
burrow-server users disable --config /etc/burrow/burrow.toml --name alice
```

## enroll

Device enrollment. The group has one subcommand, `sign`. Enrollment is offline: the device generates its key and certificate request, the admin signs it on the host, and the device receives a bundle. The server never sees a device private key, and there is no enrollment endpoint on the network.

Synopsis:

```text
Usage: burrow-server enroll <COMMAND>
```

### enroll sign

Sign a device's certificate request after confirming its key.

Synopsis:

```text
Usage: burrow-server enroll sign [OPTIONS] --config <CONFIG> --ca-dir <CA_DIR> --csr <CSR> --user <USER> --label <LABEL> --out <OUT>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. The CA in `--ca-dir` must be the CA named by its `ca_cert`. |
| `--ca-dir <CA_DIR>` | Directory holding `ca.pem` and `ca.key`. Required. |
| `--csr <CSR>` | The device's PEM certificate request. Required. At most 16 KiB. |
| `--user <USER>` | The user the device belongs to. Required. Must exist and be active. |
| `--label <LABEL>` | A name for the device, used as the certificate's common name. Required. Control characters are removed, surrounding spaces trimmed, the result is cut to 64 characters, and the label is refused if it is empty or contains a Unicode format character. |
| `--out <OUT>` | Where to write the PEM bundle. Required. Must not exist yet. |
| `--confirm-key-fingerprint <CONFIRM_KEY_FINGERPRINT>` | The request key fingerprint shown on the device. Required when standard input is not a terminal. On a terminal the command asks for it instead. |

Checks before anything is signed: the request is a P-256 key signed with SHA-256, or a P-384 key signed with SHA-384; the user exists and is active; the label is usable; the CA in `--ca-dir` is the CA trusted by the server.

#### How the key is confirmed

The point of the confirmation is that the admin proves the request key is the one on the device, by reading the value shown on the device and typing it, not by copying a value this program printed. Two ways are offered:

- **On a terminal, without the flag.** The command prints `Type the fingerprint shown on the device to confirm:` on standard error and reads one line. The fingerprint is not printed before the admin types. If the typed value matches, signing continues. If it does not, the command fails with `the typed fingerprint does not match the request key (it is <fingerprint>); nothing was signed`. The computed fingerprint is shown only in this failure case, so it cannot be copied into the prompt. A bare `yes` or an empty line does not confirm.
- **Without a terminal, with the flag.** Standard input is not a terminal (for example a script). The command refuses unless `--confirm-key-fingerprint <hex>` is given with the value read on the device. A mismatch fails with `the confirmed fingerprint does not match the request key; nothing was signed`, and this message does not reveal the computed value. Without a terminal and without the flag the command fails with `standard input is not a terminal: pass --confirm-key-fingerprint <hex> with the fingerprint shown on the device`.

Spaces, colons and letter case in the typed or flagged value are ignored when comparing.

#### Why there is no `--yes`

There is no flag that skips the confirmation. Each signature needs a value that the admin has read from the device for that request. A `--yes` flag would let a certificate be issued without anyone comparing the key, which is exactly the check that stops a swapped or forged request from being enrolled. The argument parser rejects `--yes` as an unknown flag, and the tests check that.

Output, in order, on standard output (the prompt is on standard error):

```text
request key fingerprint (SHA-256): <hex>
bundle written to <OUT>
device certificate fingerprint (SHA-256): <hex>
valid until <RFC 3339 time, UTC>
```

The request key fingerprint is printed only after the confirmation succeeded. The device certificate is valid for 365 days and the registry records the same expiry time. Exit `1` on any failure; a failure before signing leaves no bundle and no device.

Files created:

| Path | Mode | Content |
|---|---|---|
| `<OUT>` | `0640` | PEM bundle: the device certificate, then the CA certificate. It holds no secret. |

A device row is added to the registry. If that insert fails, the bundle is removed again.

Example, on a terminal:

```shell
burrow-server enroll sign --config /etc/burrow/burrow.toml --ca-dir /srv/burrow/ca --csr /tmp/alice-phone.csr --user alice --label "alice phone" --out /tmp/alice-phone.bundle.pem
```

Example, from a script with the value read on the device:

```shell
burrow-server enroll sign --config /etc/burrow/burrow.toml --ca-dir /srv/burrow/ca --csr /tmp/alice-phone.csr --user alice --label "alice phone" --out /tmp/alice-phone.bundle.pem --confirm-key-fingerprint <fingerprint-shown-on-device>
```

The value must be the full SHA-256 fingerprint, as read on the device.

## devices

Device management. The group has two subcommands, `list` and `revoke`.

Synopsis:

```text
Usage: burrow-server devices <COMMAND>
```

### devices list

List devices.

Synopsis:

```text
Usage: burrow-server devices list [OPTIONS] --config <CONFIG>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |
| `--user <USER>` | Only the devices of this user (name, ignoring case and normalization). |

Output is a tab-separated table with a header line:

```text
FINGERPRINT	USER	LABEL	STATUS	EXPIRES
```

`STATUS` is `revoked` when the device was revoked, otherwise `expired` when its expiry time has passed, otherwise `user disabled` when its user is disabled (the server refuses the device), otherwise `active`. `EXPIRES` is an RFC 3339 time in UTC. Exit `1` for an unknown user or an unreadable registry. No files are created.

Example:

```shell
burrow-server devices list --config /etc/burrow/burrow.toml --user alice
```

### devices revoke

Revoke a device, at once.

Synopsis:

```text
Usage: burrow-server devices revoke --config <CONFIG> --fingerprint <FINGERPRINT>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file. Required. |
| `--fingerprint <FINGERPRINT>` | Device certificate fingerprint (SHA-256, hexadecimal). Required. Must be 64 hexadecimal characters; case and surrounding spaces are ignored. |

Behaviour: the server checks the registry on every request, so the device's connections are refused from then on. Revoking a device twice is harmless: the first revocation time is kept.

Output: `device revoked`. Exit `1` with `error: no such device` for an unknown fingerprint, or with a message when the fingerprint is not 64 hexadecimal characters. No files are created.

Example, with the fingerprint shown by `enroll sign` or `devices list`:

```shell
burrow-server devices revoke --config /etc/burrow/burrow.toml --fingerprint <64-hex-fingerprint>
```

## burrow-admin

`burrow-admin` is a second binary, built from the `burrow-admin` crate. It is the web UI for the same administration tasks, started by hand and never part of `serve`. It has two commands, `init` and `serve`. The behaviour of the pages, the first login and the screenshots are in [admin-ui.md](admin-ui.md); the security model and its limits are in [security.md](security.md#the-admin-tool-burrow-admin). It reads the same configuration file as `burrow-server` and takes its settings from it.

The exit codes and the `-h`, `--help` and `-V`, `--version` flags behave as for `burrow-server`; the version line is `burrow-admin 0.1.0`.

Synopsis of the root command, from `burrow-admin --help`:

```text
Usage: burrow-admin <COMMAND>
```

| Command | Purpose |
|---|---|
| `init` | Create the admin CA, the UI's certificate, the client certificate for the admin machine and the admin account. |
| `serve` | Run the admin UI. |

### burrow-admin init

Create the admin CA, the UI's server certificate and key, the client certificate and key for the admin machine, and the admin account; print the initial password and the CA fingerprint once.

Synopsis:

```text
Usage: burrow-admin init --config <CONFIG> --state-dir <STATE_DIR> --san <SAN>...
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file of the Burrow server. Required. It is validated, nothing in it is changed. |
| `--state-dir <STATE_DIR>` | Directory that receives `admin-ca.pem`, `admin-cert.pem`, `admin-key.pem`, `admin-auth.json` and the folder `client/`. Required. |
| `--san <SAN>...` | DNS name or IP address the admin browses to. Required, at least one. Repeat the flag, or give several values after one flag. |

Behaviour:

- Creates `--state-dir` with mode `0700` if it is missing. It must not be writable by group or others when it exists.
- Refuses, and changes nothing, if any file it would create already exists. The exception is a renewal: if `admin-auth.json` exists (and is valid) and `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem` are all missing, everything is created again. The account file is not touched, so the password stays, and no password is printed. Stale regular files `client/admin-client.pem` and `client/admin-client.key` are replaced; a symlink or a directory in their place is refused. If only some of the three files are missing, it refuses and changes nothing.
- Creates the admin CA `Burrow admin CA` (ECDSA P-384, valid for 365 days) in memory. Its private key is never written and is dropped when `init` ends, so `init` cannot issue another certificate under this CA (see [admin-ui.md](admin-ui.md#trust-the-admin-ca-recommended) for what that does not protect against). The CA signs the UI's server certificate (`serverAuth`, the `--san` names, 365 days) and one client certificate (`clientAuth`, subject `CN=Burrow admin`, a new P-384 key made by `init`, 365 days). The admin CA is separate from the device CA of the sync server.
- On a fresh install, creates a random initial password for the single account `admin`. Only a salted hash of the password is stored.
- On failure, removes the files it created. On a renewal, the stale `client/admin-client.pem` and `client/admin-client.key` it replaces are deleted before anything is written, and a failure afterwards does not bring them back (the old CA is already gone, so they would no longer work).

Output on a fresh install, on standard output, one line each:

```text
user: admin
initial password: <password>
admin CA sha256: <hex>
client files: <STATE_DIR>/client
Copy admin-ca.pem and the client files to the admin machine, then delete admin-client.key from this server.
This is the only time the password is shown. It must be changed at the first login.
```

The password is shown once and cannot be shown again. Compare `admin CA sha256` with the CA certificate on the admin machine before you trust it (see [admin-ui.md](admin-ui.md#install)). Exit `1` on failure.

On a renewal the output is instead the CA line, the client files line and the copy line, then:

```text
The certificates were renewed. The existing password is unchanged and no password is printed.
```

Files created:

| Path | Mode | Content |
|---|---|---|
| `<STATE_DIR>/admin-ca.pem` | `0644` | Admin CA certificate. Public. The only trust root of the UI listener. Its key is not written. |
| `<STATE_DIR>/admin-cert.pem` | `0644` | UI server certificate, signed by the admin CA. |
| `<STATE_DIR>/admin-key.pem` | `0600` | Private key of the UI server certificate. |
| `<STATE_DIR>/admin-auth.json` | `0600` | PBKDF2 password hash and the first-login flag. |
| `<STATE_DIR>/client/` | `0700` when `init` creates it | The folder to copy to the admin machine. An existing folder that group and others cannot write to is accepted as it is. |
| `<STATE_DIR>/client/admin-client.pem` | `0644` | Client certificate (`clientAuth`), signed by the admin CA. |
| `<STATE_DIR>/client/admin-client.key` | `0600` | Client private key, as a SEC1 PEM (`EC PRIVATE KEY`). Delete it from the server after copying it. |

Example:

```shell
burrow-admin init --config /etc/burrow/burrow.toml --state-dir /srv/burrow/admin --san 192.0.2.10 --san burrow.local
```

### burrow-admin serve

Run the admin UI (`init` must have run). Only local-network peers that present a client certificate from the admin CA are served, and they then log in with the password.

Synopsis:

```text
Usage: burrow-admin serve [OPTIONS] --config <CONFIG> --state-dir <STATE_DIR> --listen <LISTEN>
```

| Flag | Meaning |
|---|---|
| `--config <CONFIG>` | Path to the TOML configuration file of the Burrow server. Required. Its `[limits]` values apply here, except the handshake timeout (see below). |
| `--state-dir <STATE_DIR>` | Directory holding what `init` created. Required. |
| `--listen <LISTEN>` | Address to listen on, for example `192.168.1.10:8444` or `0.0.0.0:8444`. Required. |
| `--ca-dir <CA_DIR>` | Directory holding `ca.pem` and `ca.key`. Optional: it enables the CA and enrollment pages. Without it those pages are disabled and the CA key is never read. |

Behaviour:

- Refuses to start if `init` was not run (the CA certificate, the server certificate, its key or the account is missing), or if the key file is accessible by group or others.
- Serves HTTPS with TLS 1.3 only. It requires a client certificate signed by the admin CA during the handshake; a client without one, or with one from another CA, gets no page. A connection from an address that is not loopback, private or link-local is dropped before the TLS handshake.
- The handshake timeout is a fixed 60 seconds, not `limits.handshake_timeout_secs`, because browsers wait for the certificate picker or the keychain prompt during the handshake. The other `[limits]` values still apply.
- Serves until Ctrl-C or SIGTERM. Open connections get 10 seconds to finish after the signal. Sessions live in memory, so a restart logs everybody out.

Output, on standard output, once the socket is bound: `listening https://<address>`. Nothing else is printed and nothing is logged. Exit `0` after a clean shutdown, `1` when it cannot start.

Files created: none. The state directory is only read, except that the password hash file is rewritten when the admin changes the password.

Example:

```shell
burrow-admin serve --config /etc/burrow/burrow.toml --state-dir /srv/burrow/admin --listen 192.0.2.10:8444
```

To enable the CA and enrollment pages for the time of an enrollment:

```shell
burrow-admin serve --config /etc/burrow/burrow.toml --state-dir /srv/burrow/admin --listen 192.0.2.10:8444 --ca-dir /srv/burrow/ca
```
