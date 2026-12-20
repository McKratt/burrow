//! The TLS building blocks in isolation: server configuration and the verifier wrapper.

mod common;

use burrow_server::{
    registry::Registry,
    tls::{RegistryVerifier, load_ca_cert, load_certs, load_private_key, server_config},
};
use std::sync::Arc;

use common::{Fixture, FixtureOptions};
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme,
    client::ResolvesClientCert,
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::ClientCertVerifier,
    sign::{CertifiedKey, Signer, SigningKey},
};

fn verifier(fixture: &Fixture) -> RegistryVerifier {
    RegistryVerifier::new(fixture.ca.cert.clone(), fixture.registry.clone()).unwrap()
}

fn check(fixture: &Fixture, cert: &CertificateDer<'static>) -> Result<(), rustls::Error> {
    verifier(fixture)
        .verify_client_cert(cert, &[], UnixTime::now())
        .map(|_| ())
}

#[test]
fn server_config_has_no_resumption_and_offers_h2_then_http11() {
    let fixture = Fixture::new(FixtureOptions::default());
    let config = server_config(&fixture.config, fixture.registry.clone()).unwrap();
    assert_eq!(
        config.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(config.send_tls13_tickets, 0);
    assert!(!config.session_storage.can_cache());
    assert!(!config.ticketer.enabled());
    assert_eq!(config.max_early_data_size, 0);
}

#[test]
fn server_config_fails_when_a_file_is_missing() {
    let mut fixture = Fixture::new(FixtureOptions::default());
    fixture.config.server_key = fixture.dir.path().join("nope.key");
    assert!(server_config(&fixture.config, fixture.registry.clone()).is_err());
}

#[test]
fn loaders_reject_missing_empty_and_malformed_files() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let junk = dir.path().join("junk.pem");
    std::fs::write(
        &junk,
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let missing = dir.path().join("missing.pem");

    for path in [&missing, &empty, &junk] {
        assert!(load_certs(path).is_err(), "{path:?}");
        assert!(load_ca_cert(path).is_err(), "{path:?}");
        assert!(load_private_key(path).is_err(), "{path:?}");
    }
}

#[test]
fn a_private_key_readable_by_group_or_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new(FixtureOptions::default());
    let key = &fixture.config.server_key;
    let body = std::fs::read_to_string(key)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .to_owned();
    for mode in [0o640, 0o604, 0o644, 0o660, 0o666] {
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = load_private_key(key).unwrap_err().to_string();
        assert!(err.contains("group or others"), "{mode:o}: {err}");
        assert!(err.contains("chmod 600"), "{mode:o}: {err}");
        assert!(!err.contains(&body), "key material must not leak: {err}");
        assert!(
            server_config(&fixture.config, fixture.registry.clone()).is_err(),
            "{mode:o}: the server must not start with that key"
        );
    }
    for mode in [0o600, 0o400] {
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(mode)).unwrap();
        load_private_key(key).unwrap();
        server_config(&fixture.config, fixture.registry.clone()).unwrap();
    }
}

#[test]
fn ca_file_must_hold_exactly_one_certificate() {
    let fixture = Fixture::new(FixtureOptions::default());
    let two = fixture.dir.path().join("two.pem");
    std::fs::write(
        &two,
        format!("{}{}", fixture.ca.cert_pem, fixture.ca.cert_pem),
    )
    .unwrap();
    assert!(load_ca_cert(&two).is_err());
    assert_eq!(
        load_ca_cert(&fixture.config.ca_cert).unwrap(),
        fixture.ca.cert
    );
    assert_eq!(load_certs(&two).unwrap().len(), 2);
}

#[test]
fn registered_device_passes_the_verifier() {
    let fixture = Fixture::new(FixtureOptions::default());
    check(&fixture, &fixture.alice.cert).unwrap();
}

#[test]
fn verifier_rejects_every_device_the_registry_does_not_allow() {
    let fixture = Fixture::new(FixtureOptions::default());
    for (label, identity) in [
        ("unregistered", &fixture.unregistered),
        ("revoked", &fixture.revoked),
        ("disabled user", &fixture.disabled_user),
        ("expired in registry", &fixture.expired_in_registry),
        ("foreign CA", &fixture.foreign),
        ("expired certificate", &fixture.expired),
    ] {
        assert!(
            check(&fixture, &identity.cert).is_err(),
            "{label} must be rejected"
        );
    }
}

#[test]
fn verifier_rejects_everyone_when_the_registry_cannot_answer() {
    let fixture = Fixture::new(FixtureOptions::default());
    let broken = RegistryVerifier::new(
        fixture.ca.cert.clone(),
        Registry::new(fixture.dir.path().join("absent.sqlite")),
    )
    .unwrap();
    assert!(
        broken
            .verify_client_cert(&fixture.alice.cert, &[], UnixTime::now())
            .is_err()
    );
}

#[test]
fn verifier_rejection_does_not_leak_identity_into_the_error() {
    let fixture = Fixture::new(FixtureOptions::default());
    let err = check(&fixture, &fixture.revoked.cert)
        .unwrap_err()
        .to_string();
    assert!(!err.contains(&fixture.revoked.fingerprint), "{err}");
    assert!(!err.contains("alice"), "{err}");
}

#[test]
fn verifier_requires_client_authentication_and_delegates_its_settings() {
    let fixture = Fixture::new(FixtureOptions::default());
    let verifier = verifier(&fixture);
    assert!(verifier.offer_client_auth());
    assert!(
        verifier.client_auth_mandatory(),
        "anonymous clients must never be allowed"
    );
    assert!(!verifier.requires_raw_public_keys());
    assert_eq!(verifier.root_hint_subjects().len(), 1);
    let schemes = verifier.supported_verify_schemes();
    assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
    assert!(schemes.contains(&SignatureScheme::ED25519));
}

/// A client key that signs correctly, or (when `corrupt`) with one flipped bit.
#[derive(Debug)]
struct ClientKey {
    inner: Arc<dyn SigningKey>,
    corrupt: bool,
}

#[derive(Debug)]
struct ClientSigner {
    inner: Box<dyn Signer>,
    corrupt: bool,
}

impl SigningKey for ClientKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner.choose_scheme(offered).map(|inner| {
            Box::new(ClientSigner {
                inner,
                corrupt: self.corrupt,
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

impl Signer for ClientSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut signature = self.inner.sign(message)?;
        if self.corrupt {
            *signature.last_mut().unwrap() ^= 1;
        }
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Run a TLS handshake between `fixture`'s alice and a server built from the real
/// [`RegistryVerifier`], entirely in memory, speaking exactly `version`.
/// Returns the first error either side hit.
fn handshake(
    fixture: &Fixture,
    version: &'static rustls::SupportedProtocolVersion,
    corrupt_signature: bool,
) -> Result<(), rustls::Error> {
    let provider = common::provider();
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(Arc::new(verifier(fixture)))
        .with_single_cert(
            load_certs(&fixture.config.server_cert).unwrap(),
            load_private_key(&fixture.config.server_key).unwrap(),
        )
        .unwrap();
    let key = provider
        .key_provider
        .load_private_key(fixture.alice.key_der())
        .unwrap();
    let certified = CertifiedKey::new(
        vec![fixture.alice.cert.clone()],
        Arc::new(ClientKey {
            inner: key,
            corrupt: corrupt_signature,
        }),
    );
    let mut roots = RootCertStore::empty();
    roots.add(fixture.ca.cert.clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(FixedCert(Arc::new(certified))));

    let mut client: Connection =
        ClientConnection::new(Arc::new(client), ServerName::try_from("localhost").unwrap())
            .unwrap()
            .into();
    let mut server: Connection = ServerConnection::new(Arc::new(server)).unwrap().into();
    for _ in 0..16 {
        pump(&mut client, &mut server)?;
        pump(&mut server, &mut client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            assert_eq!(client.protocol_version(), Some(version.version));
            return Ok(());
        }
    }
    panic!("the handshake neither finished nor failed");
}

/// Move everything `from` wants to send into `to`.
fn pump(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut unread = wire.as_slice();
    while !unread.is_empty() {
        to.read_tls(&mut unread).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

const VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS12, &rustls::version::TLS13];

#[test]
fn verifier_accepts_a_correct_signature_in_tls_1_2_and_1_3() {
    let fixture = Fixture::new(FixtureOptions::default());
    for version in VERSIONS {
        handshake(&fixture, version, false)
            .unwrap_or_else(|err| panic!("{:?}: {err}", version.version));
    }
}

#[test]
fn verifier_rejects_a_corrupted_signature_in_tls_1_2_and_1_3() {
    let fixture = Fixture::new(FixtureOptions::default());
    for version in VERSIONS {
        assert!(
            handshake(&fixture, version, true).is_err(),
            "{:?}: a corrupted client signature must fail the handshake",
            version.version
        );
    }
}
