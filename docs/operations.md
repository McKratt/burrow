# Operating the Burrow server

This page is for the admin who runs `burrow-server` on a host. It covers the first setup, running the server as a service, where files and secrets live, logging, users and devices, certificates, backup, upgrades and the failure modes you will meet in production.

The configuration keys are described in [configuration.md](configuration.md). When something fails, start with [troubleshooting.md](troubleshooting.md).

Every behaviour described here is taken from the code and its tests. Where the project has no answer yet, the page says so.

## Overview

`burrow-server` is one process with one listening socket. Clients connect over TLS 1.3 and must present a client certificate issued by your certificate authority (CA). The server keeps three kinds of state:

- the **registry**, a SQLite file with the users, devices and photo rows;
- the **shares**, one folder per user, holding the photos as plain files;
- the **key files**: the CA key (used only by administration commands), the server certificate and its key.

The server never exposes an administration API. Every administration task is a command run on the host. The diagram below shows the host, the shares and where each key lives, and the sections that follow give the same facts in text.

![Deployment: host, shares and where each key lives](img/deployment.svg)

## First-time setup

Run the setup in this order. The same sequence is what `scripts/quickstart.sh` runs, and the script is the reference if the two ever differ.

| Step | Command | What it does |
|---|---|---|
| 1 | write `burrow.toml` | Set the paths and the listen address. See [configuration.md](configuration.md). |
| 2 | `burrow-server init --config burrow.toml` | Creates the registry file (mode 0600) and its tables. Nothing else. |
| 3 | `burrow-server ca init --dir <ca-dir>` | Creates `ca.pem` (0644) and `ca.key` (0600) in a new folder, and prints the CA fingerprint. |
| 4 | `burrow-server ca issue-server --ca-dir <ca-dir> --san <name> --out <pki-dir>` | Issues `server.pem` (0644) and `server.key` (0600). Repeat `--san` for each DNS name or IP address clients use. |
| 5 | `burrow-server users add --config burrow.toml --name <user>` | Creates the user and checks the share. See below. |
| 6 | enrollment (device creates a key and a request, admin runs `enroll sign`) | Issues the device certificate. See [Enrolling a device](#enrolling-a-device). |
| 7 | `burrow-server serve --config burrow.toml` | Starts the server. It migrates the registry if needed and then listens. |

Commands in steps 2 to 6 are run as the service account (see [File ownership and modes](#file-ownership-and-modes)). Commands in the examples use `sudo -u burrow` for that reason.

```bash
sudo -u burrow burrow-server init --config /etc/burrow/burrow.toml
sudo -u burrow burrow-server ca init --dir /srv/burrow/ca
sudo -u burrow burrow-server ca issue-server --ca-dir /srv/burrow/ca \
  --san burrow.example.org --san 192.0.2.10 --out /srv/burrow/pki
sudo -u burrow burrow-server users add --config /etc/burrow/burrow.toml --name alice
sudo -u burrow burrow-server serve --config /etc/burrow/burrow.toml
```

The example keeps the CA in `/srv/burrow/ca` on the serving host because that is the simplest layout, not the recommended one. The CA key does not need to be on the serving host: see [Where each secret lives](#where-each-secret-lives).

Notes on the steps:

- `users add` does **not** create the share folder. The folder must already exist, be writable by the service account, and be reachable (mounted if it is a network share). Without `--share`, the folder is `<storage_root>/<name>`.
- `ca init` never overwrites: if `ca.pem` or `ca.key` exists in the folder, the command fails.
- `ca issue-server` never overwrites either. To renew the server certificate, write to a new `--out` folder (see [Certificate expiry and re-enrollment](#certificate-expiry-and-re-enrollment)).
- `serve` refuses to start if the registry does not exist. The error tells you to run `init`.

### Enrolling a device

Enrollment is offline. The server never sees a device private key, and there is no anonymous enrollment endpoint.

1. The device creates a P-256 (or P-384) key and a PEM certificate request (CSR). It shows a SHA-256 fingerprint of the request's public key.
2. The admin receives the CSR and runs:

   ```bash
   sudo -u burrow burrow-server enroll sign --config /etc/burrow/burrow.toml \
     --ca-dir /srv/burrow/ca --csr phone.csr --user alice --label phone \
     --out phone-bundle.pem
   ```

3. `enroll sign` asks the admin to type the fingerprint shown on the device. It refuses to sign on a mismatch, and it does not show the computed fingerprint until a typed value has been rejected. Without a terminal, pass the value with `--confirm-key-fingerprint <hex>`. There is no option that skips the check.
4. On success the command prints the request key fingerprint, writes the bundle (device certificate, then CA certificate, no secret), prints the device certificate fingerprint and the `valid until` date, and registers the device.
5. The device imports the bundle. The device key never leaves the device.

Two fingerprints are printed, and they are different things:

- the **request key fingerprint** is the hash of the CSR's public key. The admin confirms it in step 3.
- the **device certificate fingerprint** identifies the device in the registry. `devices list` and `devices revoke` use this one.

## Running as a service

The example below is a systemd unit. **It is an example and is not tested by the project.** Check it on your host before relying on it.

The unit runs the server as an unprivileged `burrow` account, with the system read-only except for the registry directory and the shares.

```ini
# /etc/systemd/system/burrow-server.service
# Example only. Not tested by the Burrow project.
[Unit]
Description=Burrow photo sync server
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/srv/burrow/shares

[Service]
Type=simple
User=burrow
Group=burrow
ExecStart=/usr/local/bin/burrow-server serve --config /etc/burrow/burrow.toml
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# The registry directory must be writable: SQLite creates -wal and -shm files next to the database.
ReadWritePaths=/srv/burrow/registry /srv/burrow/shares
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

What each setting is for:

- `User=burrow` and `Group=burrow`: the server runs without root. Create the account with no login shell and no home directory.
- `NoNewPrivileges=yes`: a process started by the server cannot gain privileges through setuid binaries.
- `ProtectSystem=strict`: the file system is read-only for the service, except the paths listed in `ReadWritePaths`.
- `ReadWritePaths`: the registry **directory** (not only the file), because SQLite writes `-wal` and `-shm` files beside it, and each share folder that receives photos.
- `LimitNOFILE`: the server raises its own soft limit to the hard limit at start, so this line only matters if the hard limit is low. See [Capacity sizing](#capacity-sizing).
- `TimeoutStopSec` is not set in the example. The systemd default (90 seconds) is longer than the server's 10-second shutdown grace.

The configuration file and key files must be readable by the `burrow` account:

- `server.key` must be owned by `burrow` (or readable by it) and have mode 0600. The server refuses any key that group or others can read.
- The configuration file holds no secret and can be readable by `burrow`.
- The CA key does not need to be on this host at all (see [Where each secret lives](#where-each-secret-lives)).

## File ownership and modes

The server sets the modes of the files it creates explicitly, so the umask does not change them. The table lists what the code does.

| Path | Created by | Mode | Notes |
|---|---|---|---|
| Secret folders (`ca` folder, `pki` folder) | `ca init`, `ca issue-server` | 0700 when created | An existing folder must not be writable by group or others. |
| `ca.key` | `ca init` | 0600 | Read only by `ca issue-server` and `enroll sign`. |
| `ca.pem` | `ca init` | 0644 | Public trust root. |
| `server.key` | `ca issue-server` | 0600 | Refused by `serve` if group or others can read it. |
| `server.pem` | `ca issue-server` | 0644 | Public. |
| `registry.sqlite` | `init` | 0600 | Refused if its parent directory is writable by group or others. |
| `registry.sqlite-wal`, `registry.sqlite-shm` | SQLite | 0600 | Set by the server at start-up. |
| Enrollment bundle | `enroll sign` | 0640 | Device and CA certificates, no secret. |
| `.burrow-share` (marker) | `users add` | 0640 | Content: the user's numeric id, as text. |
| `.burrow-tmp/` in a share | the server, on the first upload | 0750 | Temporary files for uploads. |
| Temporary files in `.burrow-tmp/` | the server | 0640 | Removed on failure, and at start-up if left behind. |
| Share folders (per year and month) | the server | 0750 | Created on the first photo of that period. |
| Photos | the server | 0640 | Plain files. No encryption at rest. |

Who reads what:

- **The server** runs as `burrow`. It reads the configuration, the certificate and key, the registry, and the shares.
- **The admin** reads the registry through the administration commands, which must run as `burrow` (or as root). The registry is 0600, so any other account gets a permission error.
- **The admin reads photos** as root, or through an account in the group that owns the photo files. Photos are 0640. Which group a new file gets depends on the platform and on the directory: Linux gives it the primary group of the creating process unless the directory is setgid, while BSD and macOS give it the group of the directory. This was not checked on every platform or file system. Run `ls -l` on one uploaded photo to see the owner and group on your host.
- **Other accounts on the host** cannot read the photos, the registry or `server.key`, as long as the modes above are kept.

Run the administration commands as the service account, not as root. A file created by root is owned by root. A marker written by root is then 0640 and owned by root, so the server may fail to read it, and its share returns 503. The project did not test this case, but the modes make it likely.

Shares on SMB or CIFS mounts ignore Unix modes. Anyone with write access on the NAS can then bypass the per-user isolation, which is only as strong as the mount. Prefer a local disk or an NFS export that you control. Folder syncs on network shares may be weaker than on local disks (see [Threat assumptions](#threat-assumptions)).

## Where each secret lives

| Secret or sensitive data | Where | Who needs it | Keep it |
|---|---|---|---|
| CA private key `ca.key` | the folder you chose with `ca init` | `ca issue-server`, `enroll sign` | Off the serving host if possible (see below). |
| Server private key `server.key` | `--out` folder of `ca issue-server`, then the path in `server_key` | `serve`, at start | On the serving host, owner `burrow`, mode 0600. |
| Device private key | the device only | the device | Never on the server. |
| Registry `registry.sqlite` | `database` path | `serve`, admin commands | On the serving host, private directory, mode 0600. It holds user names and device fingerprints. |
| Photos | the shares | `serve`, the admin on the host | On the serving host. Photos are not encrypted at rest. |

The CA key is the most sensitive file in the system. Anyone who has it can issue a device certificate for any user, and the server will accept it as long as the registry also has the device.

The server reads `ca.pem` but never `ca.key`. Only `ca issue-server` and `enroll sign` read the CA key. So the key can be kept off the serving host, and brought in only when you need one of those two commands. The project does not provide a way to sign off-host. `enroll sign` needs the CA key and the registry at the same time: it signs and records the device in one step, and both files must be on the machine where the command runs. The practical pattern is:

1. Keep `ca.key` on offline storage (an encrypted volume or removable media, not on the serving host).
2. When you need to sign or issue, copy it to a private temporary folder on the serving host, run the command, then delete the copy.

The `deployment.svg` diagram shows the CA key on removable media or an admin machine, apart from the host. That is the intended separation. It is only a storage place: `enroll sign` still needs the key and the registry on the same machine, so you copy the key onto the host for the enrollment and delete the copy afterwards. There is no separate signing service.

## Logging

Logs go to standard error. The level is set by `log_level` in the configuration (`error`, `warn`, `info`, `debug`, `trace`). The default is `info`. Nothing reads a log level from the environment.

What is logged, by level:

| Level | Messages (examples) | Personal data |
|---|---|---|
| info | `open files limit` (the limit), `listening` (the bind address), `swept temporary upload files` (a count), `shutting down` | none |
| warn | the open-files limit could not be raised; accepting a connection failed; a registry lookup gave no answer (the request or handshake is refused); a share failed its marker check; a share is read-only; a share I/O failed (the error kind only); a share I/O timed out; a share was skipped by the start-up sweep; connections did not finish during shutdown | none |
| debug | a TLS handshake timed out or failed (with the TLS error); a device is over its connection cap; a client certificate was rejected because the device is not allowed; a connection ended with an error | none by design |
| error | the handshake completed without a client certificate (this should never happen; the connection is dropped) | none |

What is **not** logged, at any level: user names, device labels, device and certificate fingerprints, file names, photo hashes, photo contents and share paths. The test suite checks that nothing personal reaches the log, including at debug level.

Administration commands print their results to standard output and log nothing. The output of `enroll sign` and `devices list` contains fingerprints and names. Treat it as sensitive.

To diagnose a client that cannot connect, raise `log_level` to `debug`, reproduce the problem, then set it back to `info`. The debug lines show why a handshake failed, but not who the device is.

## Graceful shutdown

The server stops on `SIGTERM` or on Ctrl-C.

1. It stops accepting new connections.
2. It asks every open connection to finish. A connection finishes its current request and then closes. HTTP/2 connections receive a graceful shutdown.
3. It waits up to 10 seconds for open connections. Any still open are then dropped when the process exits.

Uploads that were still running when the process stopped are not recorded in the registry: a row is written only after the file is placed. Their temporary files stay in `.burrow-tmp/` until the next start, when `serve` removes them before accepting any connection.

## Users and devices

### Adding a user

```bash
sudo -u burrow burrow-server users add --config /etc/burrow/burrow.toml \
  --name alice --share /srv/burrow/shares/alice
```

`users add` does the following in one step:

- checks the name (see the naming rules in [troubleshooting.md](troubleshooting.md));
- checks that the share exists, is a directory, and does not contain or sit inside another user's share;
- writes the marker file `.burrow-share`, whose content is the user's numeric id;
- inserts the user into the registry.

If any step fails, the marker is removed and the registry is left unchanged.

`users list` prints the id, name, status and share path of every user. The id is the number in the marker file.

### Revoking a device

```bash
sudo -u burrow burrow-server devices list --config /etc/burrow/burrow.toml --user alice
sudo -u burrow burrow-server devices revoke --config /etc/burrow/burrow.toml \
  --fingerprint <64-hex-characters>
```

`devices revoke` takes the **device certificate fingerprint**: exactly 64 hexadecimal characters (SHA-256). Surrounding spaces are trimmed and upper case is lowercased. Colons are not accepted, so copy the value without them. Revoking a device that is already revoked is harmless, and the first revocation time is kept. An unknown fingerprint gives `no such device`.

### Disabling a user

```bash
sudo -u burrow burrow-server users disable --config /etc/burrow/burrow.toml --name alice
```

Disabling a user disables every device of that user at once. Running it again prints `user was already disabled`.

### What revocation and disabling do

The server checks the registry on every handshake and on every request, so there is no cache to wait for.

The diagram of the two paths, for an open connection and for a new one, is in [Revocation](security.md#revocation) in the security guide. The table below gives the same facts in text.

| Situation | What happens | When |
|---|---|---|
| New connection (handshake) | The handshake is rejected with a TLS alert (`AccessDenied`). | Immediately, from the next connection attempt. |
| Open connection, next request | The request gets `403 Forbidden`. For HTTP/1.1 the response has `Connection: close`. The connection is then shut down. | At the next request. |
| Upload in progress | The registry is checked again just before the photo is recorded. The request gets `403`, and the photo file that was placed is removed. | When the upload reaches its end. |
| Open connection, idle | Nothing is served, because any request is checked first. The connection is closed by the idle timeout. | After `idle_timeout_secs` (60 by default) without traffic. |

Other points:

- The registry is read by every request through a fresh read-only connection. A change made by an administration command is seen by the running server at once. No restart is needed.
- A device also stops working at the second its certificate expires in the registry. See [Certificate expiry and re-enrollment](#certificate-expiry-and-re-enrollment).
- A registry that cannot answer is not a revocation. A request then gets `503` and the connection is closed. A handshake is refused, and the client sees the same `AccessDenied` alert as for a revoked device. The client should retry later.

There is no command to re-enable a user or a device, and no command to delete one. The project does not document editing the SQLite file by hand. To give a person access again, enroll a new device for that user.

## The admin web UI

`burrow-admin` is an optional web page for the same administration tasks: users, devices, enrollment and, with `--ca-dir`, the CA. Everything it does is also possible with `burrow-server`. It is a separate program with its own HTTPS listener. That listener requires a client certificate from a separate admin CA, and then a password login: the password never replaces the certificate. The UI is an exception to the server's rules in the points listed in [admin-ui.md](admin-ui.md#relation-to-the-servers-rules). The full guide is [admin-ui.md](admin-ui.md). The points that matter day to day:

- **Run it only while you need it.** Start `burrow-admin serve` in a terminal for the task and stop it with Ctrl-C afterwards. A stopped UI cannot be reached, and nothing about it runs in the background. The `burrow-server serve` process does not depend on it. If you run it as a service, that is your own setup: the project does not test a unit for it.
- **Keep it on the local network.** Never forward its port through a router or put it behind a proxy or a Docker port mapping. The source address check only sees the peer address (see [admin-ui.md](admin-ui.md#security-model-and-limits)).
- **Start with `--ca-dir` only when you sign or create the CA.** The process then reads `ca.key` while it runs. Restart it without `--ca-dir` when you are done.
- **Its files** are in the `--state-dir` you chose at `init`: `admin-ca.pem`, `admin-cert.pem` (`0644`), `admin-key.pem` and `admin-auth.json` (`0600`), and the folder `client/` with the admin client certificate (`0644`) and its key (`0600`). The client key should be gone from the server once it is on the admin machine. Back them up with the registry if you want the same password after a restore; they are not encrypted. There is no CA key to back up: `init` never writes it, so no copy of the admin CA can sign anything.
- **Password and certificates.** Changing the password ends every session. The admin CA, the UI's server certificate and the client certificate are all valid for 365 days. After that nothing connects until you renew. To renew, or to replace a lost admin machine's certificate, stop the UI, delete `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem`, and run `init` again with the same `--config` and `--state-dir`. The password stays. If the admin machine trusts the old CA, [remove that trust](admin-ui.md#trust-the-admin-ca-recommended) first. Copy the new files to the admin machine again; the old client certificate stops working. Losing the password means deleting every file `init` created (including `client/admin-client.pem` and `client/admin-client.key`) and running `init` again, which prints a new password and a new CA. See [admin-ui.md](admin-ui.md#security-model-and-limits).

## Certificate expiry and re-enrollment

| Certificate | Lifetime set by the code | What happens at expiry |
|---|---|---|
| Device certificate | 365 days from signing | The registry denies the device at the expiry second. A handshake with an expired certificate fails with `CertificateExpired`. |
| Server certificate | 730 days | Clients refuse the server certificate. Renew it before then. |
| CA certificate | 3650 days | Every device certificate chains to it, so every device stops working. |

The limits are fixed in the code and are not configuration keys. The date of a device's expiry is printed by `enroll sign` as `valid until`. `devices list` shows the expiry of every device.

### Re-enrolling a device

There is no renewal. Before a device expires, or when it is lost, enroll it again:

1. On the device, create a new key and a new request. Do not reuse the old key.
2. Run `enroll sign` for the same user with a new `--label`, as in [Enrolling a device](#enrolling-a-device).
3. Install the new bundle on the device.
4. Revoke the old device, for example with `devices revoke --fingerprint <old>`. Otherwise it keeps working until its own expiry.

### Renewing the server certificate

`ca issue-server` never overwrites files. Issue to a new folder, then point the configuration at it:

```bash
sudo -u burrow burrow-server ca issue-server --ca-dir /srv/burrow/ca \
  --san burrow.example.org --out /srv/burrow/pki-2026
```

Update `server_cert` and `server_key` in the configuration, and restart the service. The server loads its certificate and key once, at start. Clients trust the server certificate through the CA, so no device needs a new bundle.

Server certificates have no revocation list. If `server.key` is stolen, the only remedy is to issue a new certificate and restart. Until the old certificate expires, a copy of its key can still impersonate the server.

### Replacing the CA

The server accepts exactly one CA certificate. Replacing the CA therefore means enrolling every device again under the new CA. Plan the replacement before the 3650-day limit, not at the end of it.

A CA created by an earlier build of Burrow has a P-256 key, and `enroll sign` and `ca issue-server` refuse it. `serve` does not check the algorithms of the files it is configured with, so replace it: create a new CA in an empty directory with `ca init`, point `ca_cert` at it, issue a new server certificate and enroll every device again.

## Registry backup and restore

The registry is one SQLite database in WAL mode. Its files are:

- `registry.sqlite`, the database;
- `registry.sqlite-wal`, the write-ahead log, which can hold changes not yet written to the main file;
- `registry.sqlite-shm`, a shared-memory index that SQLite can rebuild.

Two ways to take a consistent backup:

1. **Stop the server and every administration command**, then copy all three files. Copying only `registry.sqlite` while the server is running can miss changes that are still in the `-wal` file.
2. **Use SQLite's backup function while the server runs**, for example the `.backup` command of the `sqlite3` tool:

   ```bash
   sqlite3 /srv/burrow/registry/registry.sqlite ".backup '/srv/backup/registry-2026-12-20.sqlite'"
   ```

   The `sqlite3` tool is not part of this project. Any tool that uses SQLite's online backup API gives the same result.

Keep the backup private: it holds user names and device fingerprints. Give it the same mode (0600) and owner as the live file.

Photos are plain files. Back them up with ordinary file tools (`rsync -a`, a snapshot of the file system, or your usual backup agent). Keep the owner, group and modes.

Back up the registry and the shares at the same time. If they come from different moments:

- **Registry older than the files.** Photos uploaded after the registry backup have no row. Clients send them again, and because the name is already taken on disk, they are stored under a numbered name (`IMG_0001 (2).jpg`). The originals stay in place. Remove the duplicates by hand if you need to.
- **Files older than the registry.** Rows whose file is missing are dropped the next time the server checks that photo, and the client sends it again.

To restore:

1. Stop the server and every administration command.
2. Put the three registry files back in the `database` folder, owner `burrow`, mode 0600.
3. Restore the shares with their modes.
4. Start the server with `serve`. It applies any pending migrations.
5. Check the result with `users list` and `devices list`.

## Upgrades and migrations

The registry is migrated when `serve` starts. There is no separate migration command.

- A newer binary upgrades an older registry in place at start. Back up the registry before upgrading.
- An older binary refuses a registry written by a newer version. `serve` fails with a migration error and does not start. The registry is not changed. Go back to the newer binary, or restore the backup taken before the upgrade.
- Administration commands do not run migrations. Use the same binary version for `serve` and for every administration command on the same registry.
- The configuration is strict: an unknown key is an error. Check the configuration against [configuration.md](configuration.md) after an upgrade.

Upgrade procedure:

1. Back up the registry and the shares.
2. Stop the service.
3. Install the new binary.
4. Start the service, and check the log for `listening`.

## A share becomes unavailable

A share is unavailable when its folder cannot be opened, its marker is missing or wrong, the file system is read-only, or its I/O does not finish within `io_timeout_secs`. The owner's photo requests then get `503 Service Unavailable`. Their devices stay valid: the registry check still passes, and the answer is 503 for storage, not 403.

Other users are not affected. Each user has its own limit on blocking share operations (`max_share_ops_per_user`, default 8) and on uploads (`max_writes_per_user`, default 4), and the global limits leave room for them. A hung share can hold at most its own user's slots.

What to check:

- Is the mount still there? For a network share, a dropped mount usually leaves an empty mount point behind. The marker is then missing, which is what keeps uploads off the local disk.
- Does `.burrow-share` exist in the share root, and does it contain the user's numeric id (the id column of `users list`, with no newline)?
- Is the file system read-only?

Recovery:

1. Remount the share, or fix the file system.
2. Check the marker. If it was removed by accident, write the user's id back into `.burrow-share`, with mode 0640 and owner `burrow`, and no trailing newline. Do this only for the share it belongs to.
3. No restart is needed. Each request opens the share again.

A photo whose upload got a 503 is normally not recorded, and the client sends it again. The exception is a write that was stuck on the share when the request timed out: the server cannot cancel it, so once the share answers again it may still place the file and record the photo, and the client's retry then gets `200`. Either way the retry is safe.

If a share hangs in the kernel and never answers, a thread stays blocked and keeps its slots until the call returns. The server cannot stop it. Fix the mount, and restart the service if the slots do not come back.

## Disk full

When the disk that holds a share is full (`ENOSPC`), or the user's quota is exhausted (`EDQUOT`), an upload gets `507 Insufficient Storage`. The temporary file is removed, and no row is recorded. The client can retry once space is available.

Other disk problems have other answers:

- If the disk holding the registry is full, the photo insert fails and the request gets `503` (the photo file is removed again and nothing is recorded). `serve` also fails to start if it cannot write its files.
- There is no per-user quota in the server. Use filesystem quotas if you need one. The quota error reaches the server as `EDQUOT` and gets the same `507`.

Watch the free space of the share file systems and of the registry's folder. SQLite needs room for its write-ahead log.

## Capacity sizing

The defaults are in [configuration.md](configuration.md). The values that matter most for a host:

- **File descriptors.** A connection uses one. A registry lookup uses one while it runs, and each lookup opens its own SQLite connection. A share operation uses one or more. The server raises its soft limit to the hard limit at start, or to 10240 when the hard limit is unlimited. Check the hard limit on the host with `ulimit -Hn`, as the service account (for systemd, the `LimitNOFILE` value).

  As a rough check, the default caps add up to 256 connections, 16 registry lookups and 64 share operations, which is 336 descriptors before counting files, logs and the certificate reads. A hard limit of 1024 covers the defaults with margin. Raising `max_connections`, `max_registry_lookups` or `max_share_ops` raises the need in step. This arithmetic is derived from the caps and was not measured.
- **Blocking pool.** The server has a fixed pool of 512 threads, shared by share I/O and registry lookups. It is not a configuration key.
- **Connections per device.** `max_connections_per_device` (default 8) stops one device from using all connections. It is not checked against `max_connections`.
- **Uploads.** `max_writes` (default 16) and `max_writes_per_user` (default 4) decide how many uploads run at once. An upload over either cap is not queued: it gets `503` at once and the client retries with backoff, so a phone that sends many uploads over one connection may see some refusals. A client that uploads slowly holds a slot for as long as it keeps sending, up to `max_upload_secs` (default 3600, one hour) in total: then its upload is answered `408` and the slots are freed. Keep `max_upload_secs` above the time your largest photo needs on your slowest link, and keep it greater than `io_timeout_secs`.
- **Registry lookups.** `max_registry_lookups` (default 16) is shared by requests and handshakes, and `max_registry_lookups_per_device` (default 4, must stay below the global cap) stops one device from taking every slot. A handshake never waits for a slot: when the device's slot or a global one is not free, the connection is refused at once, so a device that opens many handshakes at the same moment may have to retry. A request waits up to 250 ms, then gets `503`. The handshake lookup still does blocking SQLite I/O on a runtime worker, for at most the 100 ms read busy timeout (not configurable). See [configuration.md](configuration.md#handshake-lookups-never-wait).

Measure before you change the limits. The project did not run load tests, so there is no published throughput figure.

## Network exposure

- The default `listen` is `127.0.0.1:8443`, which is reachable only from the host itself. Set a routable address to let clients connect.
- The server has no limit per IP address before authentication. Its only defences against unauthenticated connections are `max_connections` (default 256), `handshake_timeout_secs` (10) and `header_read_timeout_secs` (10). A flood of TCP connections that never finish the handshake uses slots until the timeouts close them.
- Use a host firewall, or a firewall in front of the host, to let in only the networks your clients use, and to rate-limit new connections on the port.
- Do not terminate TLS in front of the server with a reverse proxy. The device identity is the client certificate that the server verifies in the TLS handshake. A proxy that terminates TLS would hide that certificate, and the server would have no identity to check.
- The listening port is the only port the server opens. There is no plaintext port, no health-check route and no anonymous route. A request to a path that does not exist, without a valid certificate, is refused at the handshake.

## Threat assumptions

The design protects photos in transit and keeps users apart on the server. It does not protect a host that is compromised.

Trusted:

- the host operating system, and everyone with root or with the `burrow` account on it;
- the admin, who can read every photo and the registry;
- the CA key holder.

What the design protects:

- **Transport.** TLS 1.3 only, with a mandatory client certificate on every connection, checked against the CA and the registry. No session resumption.
- **Identity.** The user comes only from the verified certificate, through its fingerprint, the device and the user in the registry. No header, path or body can name a user.
- **Isolation between users.** Each request is scoped to the authenticated user's share and rows. Two users cannot see each other's photos through the API.
- **Integrity of uploads.** The server computes the SHA-256 of the body and refuses an upload whose hash does not match the URL.

What the design does not protect:

- **Photos at rest.** They are plain files, by design. Protect them with file modes, disk encryption and backups under your control.
- **The registry at rest.** It is a plain SQLite file.
- **A stolen server key.** An attacker who has `server.key` and can reach a device (for example by redirecting its traffic) can impersonate the server. The device accepts the server's certificate, and the uploads go to the attacker. The server certificate has no revocation list, so the fix is to issue a new one and restart.
- **A stolen CA key.** An attacker can issue device certificates, but the server still refuses a device certificate that the registry does not list, so the attacker would also need write access to the registry. The key can also mint server certificates, which gives the same power as a stolen server key (see [Threat assumptions](security.md#threat-model) in the security guide). The fix is a new CA and enrolling every device again.
- **A stolen device key.** The device's certificate is valid until it is revoked or expires. Revoke it as soon as the loss is known.
- **Shares on mounts that ignore modes.** SMB and CIFS mounts ignore Unix modes, and anyone with write access on the NAS bypasses the isolation. Folder syncs on network shares may be weaker than on a local disk. The no-replace rename that prevents overwriting files was checked in CI on Linux only. It has not been verified on NFS or SMB.
- **Abuse before authentication.** See [Network exposure](#network-exposure).
- **Denial of service by a legitimate user.** Each user has limits on slots, but there is no storage quota in the server.

The project's security rules are in `CLAUDE.md`. The main rules are: no unauthenticated endpoint, no plaintext fallback, no second authentication path, and no personal data in the logs.
