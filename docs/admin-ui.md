# Admin web UI

`burrow-admin` is a web page for the administration tasks that `burrow-server` otherwise runs from the command line: create users, look at devices, revoke a device, enroll a new device, and (optionally) create the certificate authority. This page explains what the tool is, how to install and start it, what each page does, and what its security model and limits are. The screenshots were taken from a demo installation with synthetic data.

## What it is, and why it is a separate tool

`burrow-admin` is a second executable, built from the crate `server/crates/burrow-admin`. It is not a subcommand of `burrow-server`, and `burrow-server serve` does not change: its listener still requires a client certificate on every connection.

The UI needs a different kind of access. The server's rules (mutual TLS on every connection, no password, no anonymous route) are the reason the server is safe to put on the network. An administrator who wants to click instead of type needs a login page, which those rules do not allow on the server. So the UI is a separate program, with its own listener, its own certificate authority and its own account:

- It is served over HTTPS. Its server certificate is signed by a private admin CA that `init` creates. This CA is separate from the device CA of the sync server: a device certificate cannot open the UI, and the admin certificate cannot open the sync API.
- It requires a client certificate in the TLS handshake, issued by the same admin CA. A connection without one, or with one from another CA, gets no page. This is the first layer. The certificate is installed on the admin machine only (see [Install](#install)).
- It then asks for a password (user name `admin`). The password is the second factor: it never replaces the certificate. If the admin machine is stolen, the certificate on its own is not enough.
- It only answers clients on the local network. A connection from any other address is closed before the TLS handshake.
- It calls the same functions as the `burrow-server` commands, so the rules (name checks, the registry, the certificate rules) are enforced in one place.

The password login and the other points listed in [Relation to the server's rules](#relation-to-the-servers-rules) are deliberate exceptions to the server's general rules, which [security.md](security.md) and `CLAUDE.md` describe. They apply to `burrow-admin` only. Read [Security model and limits](#security-model-and-limits) before you run it.

The tool does not read or show photos or contacts. It does not start or stop `burrow-server serve`, and it does not edit the TOML configuration.

## Before you start

You need:

- A working `burrow-server` configuration file (the same file `burrow-server serve` uses). The UI reads the registry named in it.
- The `burrow-admin` binary, built from this repository with `mise run server:build`. It is written to `server/target/debug/burrow-admin`.
- A web browser on the admin machine, and a way to install the client certificate there: the macOS keychain (see [Import the client certificate](#import-the-client-certificate-macos)), or a browser that takes a PKCS#12 file (see [Other systems](#other-systems-pkcs12)). The UI uses no JavaScript and no fonts from other sites. The automated tests use Chromium; the behaviour of other browsers with the certificate is checked by hand only.
- Optionally, the CA directory (`ca.pem` and `ca.key`) if you want the CA and enrollment pages. See [CA operations](#ca-operations).

## Install

Run `init` once on the server host, as the operating system user that owns the registry:

```shell
burrow-admin init \
  --config /etc/burrow/burrow.toml \
  --state-dir /etc/burrow/admin \
  --san 192.0.2.10 \
  --san burrow.example.org
```

- `--config` is the server's TOML configuration file.
- `--state-dir` is the directory that receives the files `init` creates: `admin-ca.pem` (the admin CA certificate), `admin-cert.pem` and `admin-key.pem` (the UI's server certificate and its key), `admin-auth.json` (the account), and the folder `client/` with `admin-client.pem` (the client certificate) and `admin-client.key` (its key). The full list, with modes, is in [What is stored, and where](#what-is-stored-and-where). `init` creates the directory if it is missing. An existing one is refused if it is writable by group or others. A fresh install refuses to run if any of these files is already there, and it changes nothing in that case. A renewal is the exception, see [Transport and the certificate](#transport-and-the-certificate).
- `--san` is repeatable and is required. Give every name and address you will type in the browser, as a DNS name or an IP address. The server certificate is valid only for these names.

`init` prints the following on a fresh install. This is the only time the password is shown:

```text
user: admin
initial password: <20 random letters and digits>
admin CA sha256: <64 lowercase hexadecimal characters>
client files: /etc/burrow/admin/client
Copy admin-ca.pem and the client files to the admin machine, then delete admin-client.key from this server.
This is the only time the password is shown. It must be changed at the first login.
```

Write the password down or keep it in a password manager. Only its salted hash is stored, so the tool cannot show it again.

The `admin CA sha256` line is the fingerprint of the CA certificate. You use it to check the copy of `admin-ca.pem` on the admin machine (see [Trust the admin CA](#trust-the-admin-ca-recommended)).

### Copy the files to the admin machine

Copy `admin-ca.pem`, `client/admin-client.pem` and `client/admin-client.key` to the admin machine, for example with `scp`. Then delete `admin-client.key` from the server and from the copy folder. The client key is the only secret among these files. The CA private key is never written to disk, so nothing on the server can issue another certificate under this CA.

The server keeps `admin-client.key` on its disk until you delete it, so delete it as soon as it is on the admin machine.

### Import the client certificate (macOS)

On the admin machine, import the key and the certificate into your login keychain:

```shell
security import admin-client.key -k ~/Library/Keychains/login.keychain-db -t priv -f openssl -x
security import admin-client.pem -k ~/Library/Keychains/login.keychain-db -t cert
```

The two imports make one identity named `Burrow admin`. `-x` makes the key non-extractable. The key must be the traditional `EC PRIVATE KEY` (SEC1) PEM that `init` writes: macOS refuses a PKCS#8 key with `Unknown format in import`. The flags were checked on a throwaway keychain.

When both imports are done, delete `admin-client.key` from the copy folder.

### Trust the admin CA (recommended)

Compare the `admin CA sha256` line that `init` printed with the copy of `admin-ca.pem` on the admin machine, with the SHA-256 of its DER (lowercase hex, 64 characters, the same format as the printed line):

```shell
openssl x509 -in admin-ca.pem -outform der | shasum -a 256
```

If the two values match, trust the CA:

```shell
security add-trusted-cert -p ssl -k ~/Library/Keychains/login.keychain-db admin-ca.pem
```

macOS asks for your password. Without this step, `security find-identity` reports the identity as not trusted (`CSSMERR_TP_NOT_TRUSTED`), and the browser warns about the server certificate. Know what you accept. The private key of this CA is dropped by `init`, so `init` cannot issue anything more under it. But the CA has no name constraints: whoever could compute its private key from its public key could issue certificates that this Mac would trust for any site. P-384 makes that harder, not impossible. When you stop using the UI, remove the trust and the certificate. After a renewal, do it **before** you copy the new files, while `admin-ca.pem` on this machine is still the old one: both CAs have the same name, and the commands below need the old file.

Run them in the folder that holds that file:

```shell
security remove-trusted-cert admin-ca.pem
security delete-certificate -c "Burrow admin CA" ~/Library/Keychains/login.keychain-db
```

Chrome and Safari behaviour (the certificate picker and the keychain prompt) is not covered by the automated tests (they drive Chromium with a certificate given by Playwright, not through the macOS keychain). Check it by hand the first time: import the files, open the address, pick `Burrow admin` in the certificate picker, answer the keychain prompt, then log in.

### Other systems: PKCS#12

On systems without the macOS keychain, make a PKCS#12 file from the two PEM files, on the server or on the admin machine, before you delete the key:

```shell
openssl pkcs12 -export -inkey admin-client.key -in admin-client.pem -certfile admin-ca.pem -out admin-client.p12
```

Add `-legacy` for macOS 14 and older, whose keychain cannot import the default OpenSSL 3 PKCS#12 encryption. Then import `admin-client.p12` in the browser (Firefox, or the certificate store of Windows or Linux browsers). The `.p12` file holds the client key: give it a strong export password and delete it once it is imported. This path is not tested by the project.

## Start

```shell
burrow-admin serve \
  --config /etc/burrow/burrow.toml \
  --state-dir /etc/burrow/admin \
  --listen 192.0.2.10:8444
```

Add `--ca-dir /srv/burrow/ca` to enable the CA and enrollment pages. See [CA operations](#ca-operations).

- `--listen` is required. Use the server's address on the local network (for example `192.0.2.10:8444`) or `0.0.0.0:8444` to listen on every address. A wildcard address is allowed because the source address check, described below, decides who is served.
- When the listener is ready, the command prints one line and keeps running:

  ```text
  listening https://192.0.2.10:8444
  ```

- The command runs in the foreground. Ctrl-C or SIGTERM stops it: it stops accepting connections and gives open ones up to 10 seconds to finish.
- If `init` has not been run for this state directory, `serve` refuses to start and names the missing file (for example `admin-ca.pem`).

Then open `https://192.0.2.10:8444/` in the browser (use the name you gave to `--san` if you prefer it). The browser asks which certificate to present: choose **Burrow admin**. The login page appears only after a valid certificate is presented. If no certificate is chosen, or the wrong one, the connection fails before any page is shown. See [Troubleshooting](troubleshooting.md#burrow-admin-browser-and-certificate).

The UI reads and writes the same registry file as the server. `serve` on the server does not need to be running for the UI to work, and the UI does not restart it: changes made in the UI are picked up by the running server on its next handshake or request, as they are for the command-line tools (see [architecture.md](architecture.md#components)). Not verified: a live check with `burrow-server serve` running at the same time.

## First login and the forced password change

1. Open the page, choose the certificate **Burrow admin**, and log in with user name `admin` and the initial password.
2. You are taken to **Change password**. Until the password is changed, every other page redirects here. Only this page and logout are reachable.
3. Enter the initial password as the current password, then the new password twice.

The new password must:

- have at least **12 characters** (counted as characters, not bytes);
- differ from the initial password.

There are no other rules (no required symbols, no maximum length other than the 64 KiB request limit). Changing the password does not require logging in again: it ends every other session, gives the current browser a fresh session and redirects to the Status page. The new password is stored as a PBKDF2-HMAC-SHA256 hash with 600 000 iterations and a random salt.

![Login page](img/admin/01-login.png)

![Change password page](img/admin/02-change-password.png)

## A tour of the pages

Every page except the login page has the navigation bar: **Status**, **Users**, **Devices**, **Enroll**, **CA**, **Password**, and a **Log out** button at the bottom.

### Status

The first page after login. It shows whether the registry can be read, whether CA operations are enabled, and how many users and devices the registry holds. If the registry cannot be read, the row shows the error message instead of the counts.

![Status page](img/admin/03-status.png)

### Users

Lists every user with the folder of the user's photos (the share) and whether the account is active or disabled. Under **Add a user**, type a name and press **Add user**. The UI creates the share folder under the server's `storage_root`, named after the user, with mode `0700`, and then registers the user. `storage_root` must already exist; the UI does not create it. A name that is already used, ignoring case and Unicode normalization, is refused.

Each active user has a **Disable** button that asks for your password. A disabled user's devices are refused by the server on their next connection. Disabling a user only sets the user's disabled flag in the registry; the UI never touches the user's share folder.

![Users page](img/admin/04-users.png)

### Devices

Lists the registered devices: the user, the device label, the fingerprint of the device's certificate, when it was issued and when it expires (device certificates are valid for 365 days), and the status (active, revoked, or user disabled). The **User** list at the top filters the table to one user or shows all users.

**Revoke** asks for your password and then revokes the device. A revoked device is refused on its next connection. The fingerprint shown here is the SHA-256 of the device's certificate, which the server uses to identify the device. It is not the key fingerprint that enrollment checks.

![Devices page](img/admin/05-devices.png)

### Enroll

Enrolls a new device. The page needs an existing user, a device label (for example `alice-phone`), and the device's certificate request (a PEM block that starts with `-----BEGIN CERTIFICATE REQUEST-----`). The device creates the request, and you copy it to the admin. See [Enrollment flow](#enrollment-flow).

Enrolling needs the CA: without `--ca-dir` the page says so and does nothing.

![Enroll page](img/admin/06-enroll.png)

After **Check the request**, the page shows the user and the label and asks for the key fingerprint and your password. The fingerprint is not shown on the page. Continue with [Enrollment flow](#enrollment-flow).

![Enroll confirmation page](img/admin/07-enroll-confirm.png)

### CA

Lists the CA operations. With `--ca-dir` you can:

- **Create the CA**: writes `ca.pem` and `ca.key` into the CA directory and shows the CA fingerprint. It fails if a CA already exists there, and writes nothing in that case.
- **Issue the server certificate**: takes the server names and addresses (one per line or comma separated) and writes `server.pem` and `server.key` to the output folder, which is the folder that holds `server_cert` in the configuration. It fails if a certificate already exists there. Restart `burrow-server serve` to use it.

Both need your password. The page does not change the configuration file. The UI does not check that the CA in `--ca-dir` is the one named by the configuration's `ca_cert` when you create the CA or issue a server certificate; only enrollment checks it, and refuses the request if they differ. Check that `ca_cert` names the CA you created before you serve clients.

Issuing the server certificate is refused unless `server_cert` is `<dir>/server.pem` and `server_key` is `<dir>/server.key` in the same directory, the file names the page writes. Change the configuration or use the command line otherwise.

![CA page](img/admin/08-ca.png)

### CA page without `--ca-dir`

Without `--ca-dir`, the CA and enrollment pages show this message and change nothing, whatever you post to them. The Status page says `CA operations: disabled`.

![CA page without a CA directory](img/admin/09-ca-disabled.png)

### Password

The change-password form from [First login](#first-login-and-the-forced-password-change). Use it to change the password later; it asks for the current password.

## What asks for your password again

Routine navigation does not ask again. The following actions ask for your password in the form itself, even though you are logged in, because they change something that matters:

| Action | Where |
|---|---|
| Disable a user | Users |
| Revoke a device | Devices |
| Sign an enrollment (download the device bundle) | Enroll |
| Create the CA | CA |
| Issue the server certificate | CA |
| Change the password (the current password) | Password |

Adding a user does not ask for a password. Neither the UI nor the command line can re-enable a disabled user or a revoked device; see [operations.md](operations.md#users-and-devices).

A wrong password in one of these forms changes nothing and shows "The password is wrong". Re-authentication has its own counter per session: the third wrong password in a row ends the session and sends you to the login page. A right one resets the counter. The login lockout (below) does not apply here.

## Enrollment flow

Enrollment gives a device its first certificate. The device's private key stays on the device. The admin's part is to check that the request on the server is the one the device made. The UI does not show the device's fingerprint, on purpose: the admin reads it off the device and types it in, so a request that someone swapped on the way cannot match.

1. **On the device**: create a P-256 (or P-384) key and a certificate request (CSR). The device shows the SHA-256 fingerprint of the request's public key. How the device does this is up to the client app; no client exists in this repository yet.
2. **Admin, Enroll page**: enter the user name, the device label and the request. Press **Check the request**. The UI validates the request and the user name. A request that fails validation is refused and nothing is stored.
3. **Admin, confirmation page**: read the fingerprint shown on the device and type it into **Key fingerprint shown on the device** (case and spaces around it are ignored). Type your password and press **Sign and download**.
4. **Result**: if the fingerprint matches and the password is right, the device's certificate is issued, registered for the user, and returned as a download named `burrow-device.pem`. The file holds the device certificate followed by the CA certificate. It holds no private key.

Rules that follow from the code:

- The pending enrollment expires **5 minutes** after **Check the request**. After that, signing is refused and you start again.
- A new **Check the request** replaces the pending one.
- A wrong **password** changes nothing: the pending enrollment stays, and you can try again within the 5 minutes.
- A wrong **fingerprint** consumes the pending enrollment. The page does not say what the right fingerprint was. To try again, start from the Enroll page with the same request, or a new one.
- A successful signing consumes the enrollment; a second attempt fails.
- The message for a wrong fingerprint and for an expired enrollment is the same ("The fingerprint does not match, or the enrollment expired. Nothing was signed.").

The fingerprint check protects against a device being swapped or a request being changed in transit. It does not protect against someone who holds the admin password: such a person can make a request with a key they hold and type its fingerprint themselves. See [Security model and limits](#security-model-and-limits).

## CA operations

The CA pages need the CA private key (`ca.key`). The UI reads it from the CA directory only when an operation runs, and it does not keep it in memory between requests. You enable the pages by starting `serve` with `--ca-dir`:

```shell
burrow-admin serve --config /etc/burrow/burrow.toml --state-dir /etc/burrow/admin \
  --listen 192.0.2.10:8444 --ca-dir /srv/burrow/ca
```

What this risks, in plain words: the `burrow-admin` process can read `ca.key` while it runs. Anyone who controls the UI, by holding the admin certificate and knowing the admin password, can use the enrollment page to sign a device certificate that the server accepts. The server still needs the device to be registered, but the UI registers it. The CA key itself is not reachable through the UI, and the UI never shows it.

The safe default is to run without `--ca-dir`. Only the CA and enrollment pages need the CA; the other pages work without it. Start with `--ca-dir` only while you sign enrollments or create the CA, and restart without it afterwards. [enrollment.md](enrollment.md) describes copying the CA directory onto the host for one signing session and removing the copy afterwards; the UI can be used the same way, since it reads the key only from `--ca-dir`.

## Security model and limits

### Who can reach the UI

Three layers apply, in this order, and each one is checked before the next:

- **Source address.** Only connections from loopback (`127.0.0.0/8`, `::1`), private IPv4 (`10/8`, `172.16/12`, `192.168/16`), link-local IPv4 (`169.254/16`), unique-local IPv6 (`fc00::/7`) and link-local IPv6 (`fe80::/10`) get a TLS handshake. IPv4-mapped IPv6 addresses are judged by the IPv4 address they carry. Any other source is closed before a single byte is read.
- **Client certificate.** The handshake requires a client certificate signed by the admin CA, the only trust root of this listener, with the client-authentication usage. A connection without one gets a TLS alert and no HTTP byte. A certificate from the device CA of the sync server, or from any other CA, is refused the same way.
- **Password.** Only after the handshake does the login page appear. The login needs the user name `admin` and the password, and it is throttled (see [Login, sessions and lockout](#login-sessions-and-lockout)).

Further points:

- **Do not port-forward it, and do not put it behind a proxy.** The address check looks only at the address of the TCP peer. Behind a reverse proxy, behind a Docker port mapping, or behind any forwarder on the same host, the peer is the proxy or a gateway, which is usually a private address, so the address check passes for every client. Do not expose the port through your router or a load balancer. The UI is for the local network only.
- The address check is a guard, not a firewall. Also keep the port closed to the internet on the host or the router.

### Transport and the certificate

- TLS 1.3 only, with the same `rustls` provider as the server, so the same key exchange groups (`SecP384r1MLKEM1024`, `X25519MLKEM768` or `secp384r1`; a browser without one of them cannot connect). The client certificate is required (see [Who can reach the UI](#who-can-reach-the-ui)).
- **The admin CA** is named `Burrow admin CA`, is ECDSA P-384 and is valid for **365 days** from `init`. Its private key is created in memory by `init`, is never written to disk, and is dropped when `init` ends. So `init` cannot issue another certificate under this CA later (the CA has no name constraints: see [Trust the admin CA](#trust-the-admin-ca-recommended)). Replacing a certificate therefore means running `init` again (see below).
- **The UI server certificate** (`admin-cert.pem`) is ECDSA P-384, signed by the admin CA, and valid for **365 days** (never longer than the CA). Its names are the `--san` values. It is not renewed automatically.
- **The client certificate** (`client/admin-client.pem`) is ECDSA P-384, with the subject `CN=Burrow admin`, with the clientAuth extended key usage, and valid for **365 days**. `init` generates its key in `client/admin-client.key`.
- **One admin certificate only.** There is no way to add a second one later. A second admin machine also means running `init` again, which replaces the CA and invalidates the certificate on the first machine.
- **Expiry.** After 365 days the CA, and so both certificates, expire, and nothing connects until you renew.
- **Renewal and revocation.** To renew the certificates (after expiry, after a name change, or after losing the admin machine), stop `serve`, delete `admin-ca.pem`, `admin-cert.pem` and `admin-key.pem` from the state directory, and run `init` again with the same `--config` and `--state-dir` and the names you need. `init` sees that `admin-auth.json` is valid and the three files are missing, so it creates everything again: a new CA, a new server certificate, and a new client certificate and key. **The password stays the same**: no password is printed, and `admin-auth.json` is not touched. Stale `client/admin-client.pem` and `client/admin-client.key` files are replaced; `init` refuses if either is a symlink or a directory. If only some of the three files are missing, `init` refuses and changes nothing. Then copy the new files to the admin machine (see [Copy the files to the admin machine](#copy-the-files-to-the-admin-machine)), and remove the old identity from the keychain before you import the new one. If you trusted the old CA, remove that trust **before** you copy the new `admin-ca.pem` over the old one (see [Trust the admin CA](#trust-the-admin-ca-recommended)). Start `serve` and compare the new `admin CA sha256` line that `init` printed.
- **Handshake timeout.** The listener gives a client 60 seconds to finish the TLS handshake. This is a fixed value, not `limits.handshake_timeout_secs`, because browsers wait for the certificate picker or the keychain prompt inside the handshake. The connection cap, the header timeout and the idle timeout still come from the `[limits]` section of the configuration.
- HTTP/2 and HTTP/1.1 are negotiated with ALPN as on the server.
- The response header `Strict-Transport-Security: max-age=31536000` is sent on every page. Browsers may remember it for the host name for a year, so after the first visit they may refuse plain HTTP for that name. The browser's behaviour: not verified.

### Login, sessions and lockout

- The login checks the user name and the password together, and the reply is the same for a wrong user name and a wrong password.
- Wrong logins are delayed: 1 s, then 2 s, 4 s and 8 s, and then 8 s each time.
- After **5 failed logins in a row**, the next login attempt is refused with HTTP 429 for **5 minutes**. The lockout is global: the account has one user name. Only a holder of the admin certificate can reach the login form, so only that holder can trigger the lockout. A successful login resets the count.
- A session has a random 256-bit id in the cookie `__Host-sid` (`HttpOnly; Secure; SameSite=Strict; Path=/`). The `__Host-` prefix makes the browser accept the cookie only with `Secure`, `Path=/` and no `Domain`.
- A session ends after **15 minutes without a request** or **8 hours** after it started, whichever comes first. Sessions are kept in memory only: restarting `serve` logs everybody out.
- Every form after login carries a CSRF token. A form without a valid token changes nothing. The login form has no token; it relies on the `Origin` check and `SameSite=Strict`. A request whose `Origin` header names another host is refused.

### Responses and the browser

- Every response carries `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and `Cache-Control: no-store`.
- The UI has **no JavaScript**. The only stylesheet is served by the UI itself. No third-party script, font or image is loaded.
- Every dynamic value (user names, labels, paths, messages) is HTML-escaped.
- Request bodies are limited to 64 KiB.

### What is stored, and where

| File | Mode | Content |
|---|---|---|
| `admin-ca.pem` | `0644` | The admin CA certificate. Public. It is the only trust root of the listener. |
| `admin-cert.pem` | `0644` | The UI's server certificate, signed by the admin CA. |
| `admin-key.pem` | `0600` | The UI's TLS private key. |
| `admin-auth.json` | `0600` | The salt and hash of the password, and the flag that the password must still be changed. |
| `client/` | `0700` when `init` creates it | The folder for the admin machine. An existing folder that group and others cannot write to is accepted as it is. |
| `client/admin-client.pem` | `0644` | The client certificate. Public. |
| `client/admin-client.key` | `0600` | The client's private key, as a SEC1 PEM (`EC PRIVATE KEY`). It stays on the server until you copy it to the admin machine and delete it. |

- The CA private key is not stored anywhere. `init` drops it when it ends.
- `admin-auth.json` is written atomically. The initial password is never stored.
- None of these files is encrypted. Protect the state directory with file modes, disk encryption and backups of your own, as for the registry.
- The UI writes no log of its own, so user names, labels, fingerprints, paths and passwords do not appear in any log.

### What the UI does not protect against

- **Anyone holding both the admin certificate and the password.** They can do everything the UI does, including signing enrollments (they can make the request and type its fingerprint themselves) and, with `--ca-dir`, issuing server certificates.
- **A stolen admin machine.** The certificate alone is not enough: every login still needs the password, and wrong passwords are delayed and then locked out. The thief still needs the password. If the machine also holds a PKCS#12 file (see [Other systems](#other-systems-pkcs12)), that file holds the key, so protect it with a strong export password and delete it after import. To cut off a lost machine, renew the certificates (see [Transport and the certificate](#transport-and-the-certificate)).
- **The client key left on the server.** The key is generated on the server, so it sits on the server's disk until you copy it to the admin machine and delete it. Until then, anyone with the host account can read it. This is a residual risk.
- **A silent peer on the local network.** The handshake may take up to 60 seconds, because a browser can sit on the certificate picker or the keychain prompt. A host that opens connections and says nothing can fill the connection permits for that long and keep the admin out. The source-address filter limits who can try; restarting the tool clears the connections.
- **A compromised host.** The UI runs as the operating system user that owns the registry. It adds no privilege, but it does not protect anything from the host's own user.
- **A lost password.** There is no reset by e-mail or by page. Stop `serve`, delete the files listed in [What is stored, and where](#what-is-stored-and-where), and run `init` again. This creates a new CA, new certificates, a new client certificate and a new initial password. The old client certificate then stops working.
- **Network attacks on the server certificate.** A browser trusts the server certificate only if you have trusted `admin-ca.pem` (see [Trust the admin CA](#trust-the-admin-ca-recommended)). If you have not, the browser warns, and the warning is the only check: compare the fingerprint of the CA with the `admin CA sha256` line before you accept it. If you skip this, a machine on the local network can pretend to be the UI and collect the password you type.
- **Guessing from the local network.** Guessing needs the admin certificate first. The lockout slows guessing but does not stop it: each lockout lasts 5 minutes, and a new one starts after five more failures. Use a long password.
- **Several admins.** There is one account, one certificate and no roles. The UI writes no log of its own: its only output is the `init` report and the `listening` line. A failure prints `error: ...` on standard error and exits with a non-zero status.

### Relation to the server's rules

The UI listener requires a client certificate, as the server does, but from its own admin CA, which is separate from the device CA. The exceptions for `burrow-admin` that remain are the ones recorded in `CLAUDE.md`, and this page is where they are explained: the password login, the login page and style sheet that are served without a session, the reachability over the local network (a remote administration surface), and the initial password printed once by `init`. `burrow-server serve` and its mTLS listener are unchanged, and the server's own rules still apply to every device connection.

## Command reference

| Command | Options | Effect |
|---|---|---|
| `burrow-admin init` | `--config <file>`, `--state-dir <dir>`, `--san <name-or-address>` (at least one, repeatable) | Creates the admin CA (its key is not written), `admin-ca.pem`, `admin-cert.pem`, `admin-key.pem`, `admin-auth.json` and `client/` with the client certificate and key. Prints the initial password and the `admin CA sha256` once on a fresh install. Refuses if any of these files exists, except a renewal: when `admin-auth.json` is valid and the three CA and server files are missing, it creates everything again and prints no password. |
| `burrow-admin serve` | `--config <file>`, `--state-dir <dir>`, `--listen <addr:port>`, optional `--ca-dir <dir>` | Runs the UI in the foreground. It requires a client certificate from the admin CA, then serves the login page. Prints `listening https://<address>`. Stops on Ctrl-C or SIGTERM. |

`burrow-admin --help` and `burrow-admin <command> --help` list the same options.

## Related pages

- [architecture.md](architecture.md): where the UI sits among the server's components and trust boundaries.
- [operations.md](operations.md): running the UI day to day, and stopping it.
- [enrollment.md](enrollment.md): the offline enrollment that the Enroll page performs.
- [security.md](security.md): the server's security model, which this tool departs from for its own listener.
- [development.md](development.md): building the crate, its tests and the screenshot task.
