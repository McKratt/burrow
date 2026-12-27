# Offline device enrollment

This guide explains how a device gets the client certificate it needs to talk to a Burrow server. It covers the trust model, the steps for the admin and for the device, the exact fingerprints, what the certificate contains, how an attacker could interfere and why the fingerprint check stops it, and what a client app developer must implement. It is based on `server/crates/burrow-server/src/admin.rs`, `cli.rs`, `server/crates/burrow-pki/src/authority.rs` and the enrollment tests in `server/crates/burrow-server/tests/admin.rs`.

## The trust model in plain words

- The server trusts a client only if the client certificate was issued by the server's own certificate authority (CA), and only if the certificate's device is registered and active.
- Registration is done by the admin, on the server host, by hand. There is no enrollment endpoint on the network, so nobody can enroll a device by connecting to the server.
- The device's private key never leaves the device. The server receives only a certificate request, which contains the public key and a signature proving that the device holds the private key.
- The admin checks that the request came from the device in front of them by comparing a fingerprint: the device shows the fingerprint of its own key, and the admin types it into the server command. A file that was changed on its way cannot match the fingerprint the device shows.
- The client app must trust only the CA whose fingerprint it was given, and must check that the certificate it gets back holds its own key. No client exists in this repository yet, so the server code keeps none of this: these are requirements on the client app, see [what a client app must implement](#what-a-client-app-developer-must-implement).

Why: nothing an attacker can reach from the network can add a device. The only way in is through the admin's hands and the device's own screen.

## What the server stores and signs

| Item | Created by | Where | Mode |
| --- | --- | --- | --- |
| CA certificate `ca.pem` | `ca init` | the CA directory | `0644` |
| CA private key `ca.key` | `ca init` | the CA directory | `0600` |
| Server certificate `server.pem` | `ca issue-server` | the output directory | `0644` |
| Server private key `server.key` | `ca issue-server` | the output directory | `0600` |
| Device bundle | `enroll sign` | the path given to `--out` | `0640` |

The CA directory is created with mode `0700` when it does not exist. An existing directory must not be writable by group or others. A key file that group or others can read is refused, with a message that suggests `chmod 600`.

The only commands that read the CA private key are the administration commands. `serve` never reads it. The configuration's `ca_cert` must hold the same CA certificate as the CA directory. `enroll sign` refuses to sign when they differ, because the server would not trust the new certificate.

## Step by step

### Admin: create the CA

```shell
burrow-server ca init --dir /secure/burrow-ca
```

The command writes `ca.pem` and `ca.key`, and prints the CA fingerprint: the SHA-256 of the CA certificate's DER, in lowercase hexadecimal. Write it down or keep it on screen. You need it to check the CA on each device.

The CA key is needed only by `enroll sign` and by `ca issue-server`, and `serve` never reads it. Signing also needs the registry, which is on the serving host, and `enroll sign` loads both in one process. So the CA key does not have to live on the host. Keep the CA directory elsewhere, and copy it onto the host on removable media only for a signing session, then remove the copy. Anyone who gets a copy of the CA key can issue device certificates.

### Admin: issue the server certificate

```shell
burrow-server ca issue-server \
  --ca-dir /secure/burrow-ca \
  --san photos.example.org \
  --san 192.0.2.10 \
  --out /etc/burrow/tls
```

`--san` is repeatable. Each value is either a DNS name or an IP address that clients will connect to. The certificate has the common name `Burrow server`, the `serverAuth` extended key usage and a 730-day validity, capped at the CA's own expiry. The output is `server.pem` and `server.key`. Point `server_cert`, `server_key` and `ca_cert` in the configuration at these files.

### Admin: create the registry and the user

```shell
burrow-server init --config /etc/burrow/config.toml
burrow-server users add --config /etc/burrow/config.toml --name alice
```

`init` creates the registry and nothing else. `users add` needs the share folder to exist already. Without `--share` it uses `<storage_root>/alice`. See [storage.md](storage.md#shares-and-per-user-isolation).

### Device: make the key and the request

The device generates a P-256 key pair (or P-384, where its secure hardware offers it), keeps the private key in its key store, and builds a PKCS#10 certificate request signed with that key. Then it shows the admin the SHA-256 of the request's public key, see [the fingerprints](#the-fingerprints) below.

The client app needs the CA fingerprint from the admin, which is how it must check the CA later. See [what a client app must implement](#what-a-client-app-developer-must-implement).

The request is sent to the admin in any way the admin can receive a file. It contains no private key, only the public key and the signature. Where you can, use a channel others cannot read: a public key is what an attack on the elliptic-curve discrete logarithm would start from (see [security.md](security.md#elliptic-curves-and-the-post-quantum-transition)).

### Admin: sign the request

```shell
burrow-server enroll sign \
  --config /etc/burrow/config.toml \
  --ca-dir /secure/burrow-ca \
  --csr alice-phone.csr.pem \
  --user alice \
  --label "Alice's phone" \
  --out alice-phone-bundle.pem
```

The command does the following, in this order:

1. Looks up the user. A disabled user or an unknown user is refused.
2. Cleans the label (see [the certificate](#what-the-certificate-contains)).
3. Reads the request, checks that it is a single PEM block, checks that the key is P-256 signed with SHA-256 or P-384 signed with SHA-384, and verifies its signature.
4. Loads the CA from `--ca-dir` and checks that it is the CA in `ca_cert`.
5. Asks the admin to confirm the key. On a terminal the command prompts for the fingerprint shown on the device. Without a terminal, the `--confirm-key-fingerprint <hex>` option is required. Nothing is signed without a correct confirmation.
6. Prints the request key fingerprint, issues the certificate, writes the bundle and registers the device.

The admin must type the fingerprint that the device shows on its own screen. Do not copy it from a message that came through the same channel as the request file. The command reveals the computed fingerprint only after a typed answer that does not match. A wrong value given with the flag reveals nothing, so the admin cannot simply copy it from the output.

The command prints the device certificate fingerprint and the expiry date. It never writes a private key. An existing bundle file is never overwritten.

### Admin: return the bundle

The bundle is a PEM file with two certificates: the device certificate first, then the CA certificate. Send it back to the device by any file channel. It contains no private key, but it does hold the device's public key, so prefer a channel others cannot read. Its integrity matters, and the client app must check it (a requirement, not implemented in this repository yet), see below.

### Device: install and verify the bundle

The client app must check the bundle before it stores anything, and only then use it for client authentication. This is a requirement on the client app, not implemented in this repository yet. The checks are listed in [what a client app must implement](#what-a-client-app-developer-must-implement).

## The fingerprints

All three fingerprints are SHA-256 digests written as 64 lowercase hexadecimal characters. They are different values, and the difference matters.

| Name | What is hashed | Shown by | Used for |
| --- | --- | --- | --- |
| Request key fingerprint | The SubjectPublicKeyInfo DER of the request's public key | the device, and `enroll sign` after confirmation | The admin confirms the request. |
| Device identity | The DER of the device's leaf certificate | `enroll sign`, `devices list`, `whoami` | The server's registry key for the device. |
| CA fingerprint | The DER of the CA certificate | `ca init` | The client app must pin the CA with it. |

When the admin types a confirmation, spaces, colons and letter case are ignored. A grouped or uppercase value is accepted.

## What the certificate contains

The server builds every device certificate from scratch. It takes only the public key from the request. It never copies the subject, the extensions or anything else the request asks for.

| Field | Value |
| --- | --- |
| Subject common name | The device label, cleaned. Control characters are removed, the ends are trimmed, and the result is capped at 64 characters. A label that is empty after cleaning is refused. A label with a Unicode format character is refused rather than cleaned, because such characters can make two labels look alike. |
| Issuer | `Burrow CA` |
| Public key | The request's P-256 or P-384 key |
| Signature | ECDSA with SHA-384, by the P-384 CA key |
| Serial number | 16 random bytes, positive, with a non-zero first byte |
| Not before | The issue time minus 5 minutes, so a device with a slow clock still accepts it |
| Not after | The issue time plus 365 days, and never later than the CA's own expiry |
| Basic constraints | `CA:FALSE` |
| Key usage | `digitalSignature` only |
| Extended key usage | `clientAuth` only |
| Authority key identifier | Present, equal to the CA's subject key identifier |
| Subject key identifier | Present |
| Subject alternative names | None |

The certificate has exactly these five extensions. The server's own test fails if any other extension appears.

The server checks the issued certificate before it returns it. The certificate must verify against the CA, and its public key must equal the request's key.

The registry stores the issue time and the expiry. The expiry is the certificate's own not-after value. A device whose registry expiry has passed is refused with `AccessDenied` at the handshake, even if the certificate itself is still valid.

Why the server builds everything itself: a request must not be able to ask for the CA flag, extra usages or a different name. Taking only the key means the admin's approval covers exactly what the certificate will be used for.

## What can go wrong, and how an attacker could interfere

The enrollment exchange uses ordinary files, so anyone who can touch the files in transit can interfere. The table lists what they can do and what stops them.

| Attack | Result | Why it fails or what the admin notices |
| --- | --- | --- |
| Replace the request file with one for the attacker's key | The signing command computes a fingerprint that the device does not show. | The admin types the fingerprint from the device's screen, which is the device's real key. The values differ, and nothing is signed. |
| Change the request so its signature no longer matches | The request is refused. | The server verifies the request's self-signature. |
| Replace the bundle's device certificate on the way back | The device gets a certificate for a key it does not hold. | Requirement on the client app, not implemented in this repository yet: it must check that the certificate holds its own public key. |
| Replace the bundle's CA certificate, or the whole bundle | The device gets a CA it did not pin. | Requirement on the client app, not implemented in this repository yet: it must compare the CA fingerprint with the value the admin gave it, and accept only a bundle signed by that pinned CA. |
| Stop or delete the files | Enrollment fails. | No device is registered, or the bundle is missing. The admin retries. |
| Read the request or the bundle | The attacker learns the device's public key. | Neither holds a private key, so this gives no access today. A future attack on the elliptic-curve discrete logarithm would start from the public key: see [security.md](security.md#elliptic-curves-and-the-post-quantum-transition). |

The fingerprint check is what closes the gap. The attacker can change the files, but the value that must match is shown on the device's own screen, and the attacker cannot change that screen. A changed request then produces a different fingerprint, and the admin refuses to sign.

The check works only if three things hold:

- The admin reads the fingerprint from the device's screen, not from a message or a file.
- The admin checks the user and the label before signing.
- The CA fingerprint printed by `ca init` reaches the device through a channel the attacker does not control, for example typed on the device or shown on the admin's screen while the admin watches the device.

Not implemented or tested in this repository: the client-side checks, which are requirements on each client app (see below). The server only refuses a request whose self-signature is wrong and signs only what the admin confirmed.

An attacker who controls the server host can do anything the server can do, including replacing the CA. Protecting the host and the CA key is outside what the enrollment protocol can protect.

## Revocation

- `burrow-server devices revoke --config <file> --fingerprint <64 hex>` revokes a device at once. The next request on an open connection gets `403`, and the handshake refuses the device.
- `burrow-server users disable --config <file> --name alice` disables a user and all of the user's devices at once.
- `burrow-server devices list --config <file> [--user alice]` prints one tab-separated line per device: fingerprint, user, label, status (`active`, `revoked`, `expired` or `user disabled`) and expiry time. `user disabled` means the device itself is neither revoked nor expired, but its user is disabled, so the server refuses it.

There is no certificate revocation list. Revocation is a registry operation, which is why it takes effect immediately.

## Renewal

There is no renewal yet. A device certificate lasts 365 days. Before it expires, enroll the device again:

1. The device generates a new key pair and a new certificate request.
2. The admin signs the new request with `enroll sign`, with the same user and label.
3. The registry gets a new device row with a new fingerprint. The old row stays, and the old certificate stays valid until its own expiry.
4. Once the device works with the new certificate, revoke the old fingerprint with `devices revoke`.

After the old certificate expires, the handshake refuses it with a `CertificateExpired` alert. The tests pin this alert for an expired certificate.

Server certificates also have no renewal or revocation list. The server certificate lasts 730 days, and replacing it means issuing a new one with `ca issue-server` and restarting the server. The server loads the certificate once, in `Server::bind`, so a new server certificate takes effect only after a restart.

## What a client app developer must implement

Keep the private key on the device, and verify the bundle before use. Each point below is a requirement on the client, because the server cannot check any of it.

1. **Generate the key on the device.** Create the key pair in the platform's secure hardware and mark it as non-exportable: P-256 in the Secure Enclave or StrongBox. Use P-384 only where the hardware offers it: a non-exportable P-256 key is preferred over a P-384 key held in software.
2. **Never export or transmit the private key.** Do not write it to a file, do not log it, and do not send it to any server, including the Burrow server.
3. **Build the request.** Create a PKCS#10 request containing the public key in uncompressed form (starting with `0x04`) and signed with `ecdsa-with-SHA256` for a P-256 key (65 bytes) or `ecdsa-with-SHA384` for a P-384 key (97 bytes). Any other combination is refused: `openssl req` signs with SHA-256 by default, so pass `-sha384` for a P-384 key. Encode it as one PEM block with the label `CERTIFICATE REQUEST`, with nothing after it. The server ignores the subject and the extensions in the request.
4. **Show the request key fingerprint.** Display the SHA-256 of the request's SubjectPublicKeyInfo DER, in lowercase hexadecimal, so the admin can type it. Show it on the device screen only, not in a message.
5. **Hold the CA fingerprint.** Obtain the CA fingerprint from the admin, and keep it for the verification in step 6.
6. **Verify the bundle before storing it.**
   - It must contain exactly two certificates: the device certificate first, then the CA certificate.
   - The device certificate's public key must equal the device's own key.
   - The CA certificate's SHA-256 must equal the CA fingerprint from step 5.
   - The device certificate must verify against that CA.
   - Its extended key usage must be `clientAuth`, and the current time must be inside its validity period.
   Discard the bundle if any check fails.
7. **Pin the CA.** Use only the verified CA to check the server certificate. Check that the server certificate's names include the host the app connects to.
8. **Use the device key for client authentication.** Present the device certificate and its key in the TLS handshake. Use TLS 1.3, as the server requires, with a TLS library that offers `SecP384r1MLKEM1024`, `X25519MLKEM768` or `secp384r1`.
9. **Handle refusals.** A `CertificateRequired`, `UnknownCA`, `CertificateExpired` or `AccessDenied` alert means the device cannot connect with this certificate. Show the user a message. Retry only with a backoff (for example doubling the delay, up to some minutes), never in a tight loop. The first four alerts will not go away by retrying. An `AccessDenied` has several causes that the client cannot tell apart: the device was revoked, its user was disabled, the registry expired it, the registry was locked or missing, or a lookup cap was full at that instant. The last two are temporary, so a client that gets `AccessDenied` keeps its identity and retries later with a backoff, and asks the user to contact the admin if it keeps happening.
10. **Warn before expiry.** Tell the user to enroll again before the 365 days run out, see [renewal](#renewal).

The client must not add a plaintext fallback, skip certificate verification, or accept a bundle that fails a check. These rules are part of the project's security requirements.

## Commands at a glance

```shell
burrow-server ca init --dir <ca-dir>
burrow-server ca issue-server --ca-dir <ca-dir> --san <name-or-ip> [--san ...] --out <tls-dir>
burrow-server init --config <config>
burrow-server users add --config <config> --name <user> [--share <folder>]
burrow-server enroll sign --config <config> --ca-dir <ca-dir> --csr <request.pem> \
  --user <user> --label "<label>" --out <bundle.pem> [--confirm-key-fingerprint <hex>]
burrow-server devices list --config <config> [--user <user>]
burrow-server devices revoke --config <config> --fingerprint <64 hex>
burrow-server users disable --config <config> --name <user>
```

Admin commands print their results to standard output and log nothing. The enrollment bundle, the request file and the CA directory are the files to protect in transit and at rest.

The diagram below shows who performs each step, including the two out-of-band fingerprint and bundle transfers.

![Offline enrollment](img/enrollment.svg)
