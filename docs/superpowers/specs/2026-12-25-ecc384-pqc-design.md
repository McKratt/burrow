# Larger curves and post-quantum key exchange: design

Date: 2026-12-25. Status: approved by the owner on 2026-12-27.

## Intent

On 18 December 2026 ANSSI published [an advisory on elliptic curves and the post-quantum transition](https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/), with an annex on communication protocols. It asks, as a precaution against progress on the elliptic-curve discrete logarithm, for curves of at least 384 bits, "the largest possible", for hybrid post-quantum key exchange as soon as possible, and for crypto-agility.

Burrow is still being built: no device is enrolled and no installation has to keep working. This is the cheapest time to follow the advisory.

## Goals

- Every key that Burrow generates is ECDSA P-384, and every certificate Burrow signs uses SHA-384.
- Both listeners (sync and admin) accept only the key exchange groups listed below.
- The documentation states where Burrow deviates from the advisory, and why.

## Non-goals

- No migration path and no compatibility with existing P-256 CAs: there is nothing to migrate. A developer's old test CA is recreated: Burrow refuses it (see below).
- No ML-DSA certificates yet.
- No configurable algorithms, no overlap of two CAs.
- No change to cipher suites, fingerprints (SHA-256) or password hashing: the advisory is about elliptic curves and RSA.
- No name constraints on the admin CA (possible follow-up, see "Risks").

## Anti-goals

- A client that cannot enroll or connect because Burrow requires something no iOS or Android key store or TLS stack offers.
- Documentation that claims ANSSI conformity or quantum resistance that Burrow does not have.

## Constraints

From `CLAUDE.md`: TLS only, mutual TLS, no second authentication path, platform-neutral formats, tests for all code, no new dependency without review.

Platform facts, checked on 2026-12-25:

| Fact | How it was checked |
|---|---|
| Apple's TLS stack offers `X25519MLKEM768`, X25519, P-256, P-384 and P-521, in that order. It does not offer `SecP384r1MLKEM1024`. | ClientHello captured from Network.framework on macOS 27.2.1, with the default options and three cipher suite groups. Not captured on an iOS device. |
| Apple's TLS stack advertises no ML-DSA and no P-521 signature algorithm. | Same capture. |
| An app cannot choose the key exchange groups: the API only takes cipher suites and cipher suite groups. | Headers and Swift interfaces of the iOS 27.3 SDK. |
| The Secure Enclave holds P-256, ML-DSA-65/87 and ML-KEM-768/1024 keys. It holds no P-384 key. | CryptoKit interface of the iOS 27.3 SDK. |
| Android StrongBox lists P-256 as its only elliptic curve. | [Android Keystore documentation](https://developer.android.com/privacy-and-security/keystore). |
| The rustls server picks post-quantum groups before classical ones, whatever the order of its own list. Among the client's post-quantum groups, the client's order decides. | Source of rustls 0.23.49 (`server/hs.rs`, `msgs/enums.rs`). |

Apple's published documentation on quantum-secure TLS still describes iOS 26.

## Approaches

| | What | Trade-off |
|---|---|---|
| **A. Chosen** | P-384 for everything Burrow generates; device keys may stay P-256 in hardware; hybrid key exchange with a P-384 classical fallback. | Follows the advisory except for device keys and clients without post-quantum support. |
| B. Strict | P-384 software keys on devices, post-quantum key exchange only. | Device keys leave the Secure Enclave and StrongBox. `curl` on macOS (LibreSSL) can no longer connect, which breaks the Quickstart. |
| C. Key exchange only | Restrict the groups, keep P-256 signatures until ML-DSA certificates are usable. | Smallest change. Ignores the advisory's "migrate now" for signatures, at the one moment it costs nothing. |

The owner chose A.

P-521 is not used although the advisory asks for the largest possible size: Apple's TLS stack does not advertise it for signatures, so P-384 is the largest size an iOS client is known to verify.

## Design

### Certificates and keys (`burrow-pki`)

- New keys (device CA, admin CA, sync server, admin UI server, admin client) are ECDSA P-384, signed with `ecdsa-with-SHA384`.
- The SEC1 export of the admin client key follows (P-384).
- A certificate request is accepted in exactly two forms: a P-256 key signed with `ecdsa-with-SHA256`, or a P-384 key signed with `ecdsa-with-SHA384`. The point must be uncompressed. Any other key, curve, or mix of the two forms is refused. The error message names both accepted forms. Check the key type, curve, point and signature algorithm before verifying the signature: rcgen fails on P-521 or SHA-512 with an "invalid signature" error, which the docs explain as a damaged request. An accepted request is still signature-verified.
- `openssl req` signs with SHA-256 by default, also with a P-384 key, which is a refused mix. The enrollment and troubleshooting docs and the error message say to pass `-sha384`.
- Loading a CA whose key is not P-384 fails, with a message telling the admin to run `ca init` again. Without this, an old P-256 CA would keep signing with SHA-256. `serve` does not check the algorithms of the configured `ca_cert` and `server_cert`.
- Certificate lifetimes and fingerprints do not change.

### Key exchange (both listeners)

One provider function in `burrow-server`, used by the sync listener and by `burrow-admin`, accepts, in no order of preference:

- `SecP384r1MLKEM1024`
- `X25519MLKEM768`
- `secp384r1`

X25519 and P-256 alone are no longer accepted.

- An Apple client gets `X25519MLKEM768`. The annex accepts it transitionally: it does not fully meet the recommendation.
- `SecP384r1MLKEM1024` is the one TLS 1.3 hybrid the annex accepts without reservation. No Apple client uses it today.
- `secp384r1` is for clients without post-quantum support, such as `curl` with LibreSSL. Drop it once every client in use supports a hybrid: review this before the first app release.

### Client requirements (`docs/enrollment.md`)

- Prefer a non-exportable hardware key: P-256 in the Secure Enclave or StrongBox. P-384 is welcome where the hardware offers it.
- Send the request and the bundle over a channel others cannot read, where possible: both expose the device's public key, which is what an attack on the discrete logarithm needs. This corrects `docs/enrollment.md`, which says the request "is not secret", the bundle "may be read by anyone", and reading them gives "Nothing useful".

### Documentation

Update `README.md`, `docs/{architecture,cli,enrollment,operations,security,troubleshooting,admin-ui}.md` and the enrollment diagram.

`docs/security.md` gets a section on the ANSSI advisory that states the deviations:

- **Device keys may be P-256.** Hardware protection against key extraction is chosen over the larger curve. A broken device key gives access to one user's account, until the certificate expires (one year) or the device is revoked. The public key must not be assumed secret.
- **Clients without post-quantum support are accepted on P-384.** A recorded session of such a client can be decrypted by a future quantum computer.
- **`X25519MLKEM768` is transitional.**
- **Authentication is not post-quantum.** ANSSI considers post-quantum certificates not mature enough, and Apple's TLS stack advertises no ML-DSA.
- **A CA change means enrolling every device again**, because the server trusts exactly one CA.

`docs/admin-ui.md` and `docs/security.md` (in two places) say that trusting the admin CA in the macOS keychain is safe, or adds no power to anyone, because its private key no longer exists. Rewrite all three: the CA has no name constraints, so whoever could compute its private key from the public key could issue certificates this Mac would trust for any site. P-384 makes that harder, not impossible. Tell the admin to remove the trust when the UI is no longer used. Qualify the related sentences that no further certificate can be issued (`docs/admin-ui.md`, `docs/cli.md`) the same way.

## Tests

- On both listeners: a client offering only X25519 or only P-256 is refused; only `secp384r1` or only `SecP384r1MLKEM1024` succeeds; a client that offers `X25519MLKEM768` but sends only an X25519 key share ends up on `X25519MLKEM768`. These tests go through the real `Server` and `burrow-admin` listeners, not through a server built by the test.
- The key share test needs a client `kx_selector` that sends only the X25519 share, and asserts a HelloRetryRequest: the default client also sends the hybrid share, so the test would pass without testing anything. Tests compare named groups: rustls' `post_quantum_secure()` does not include `SecP384r1MLKEM1024`.
- Every certificate Burrow creates has a P-384 or, for a P-256 device, a P-256 subject key, and an `ecdsa-with-SHA384` signature.
- The two accepted request forms are issued; the mixed forms, P-521, Ed25519 and RSA are refused with the message naming the accepted forms. rcgen cannot produce the mixed forms: the tests create them with the `openssl` CLI.
- A P-256 CA is refused at load.
- The existing tests that expect P-384 to be refused, or the P-256 SEC1 layout, change (`burrow-pki/src/authority.rs`, `burrow-server/tests/admin.rs`).
- Devices with a P-256 and with a P-384 key both complete the mutual TLS handshake against a P-384 CA.
- `mise run server:check`, `mise run admin:e2e` and `mise run docs:quickstart` pass. The quickstart keeps its P-256 device keys and, on macOS, exercises the classical fallback.
- By hand, once: import the P-384 admin client key into a macOS keychain with the documented commands. `docs/admin-ui.md` says the flags were checked with the current P-256 key, and Playwright does not use the keychain.

## Risks

- The behaviour of an iOS device is inferred from macOS. The iOS app must confirm it.
- Android's TLS groups and signature algorithms were not checked. The `secp384r1` fallback is expected to cover an Android client without a hybrid.
- Whether a Secure Enclave key works as a TLS client identity with this setup is for the iOS app's design; it was not tested here.
- Name constraints on the admin CA would limit what a recovered key could sign. Whether macOS enforces them for a user-added root was not checked.

## Left to the builder

Names, test helpers, and how the request check is structured.
