//! The TLS building blocks in isolation: server configuration and the verifier wrapper.

mod common;

use burrow_server::{
    registry::Registry,
    tls::{RegistryVerifier, load_ca_cert, load_certs, load_private_key, server_config},
};
use common::{Fixture, FixtureOptions};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    internal::msgs::codec::{Codec, Reader},
    pki_types::{CertificateDer, UnixTime},
    server::danger::ClientCertVerifier,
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

#[test]
fn verifier_delegates_signature_checks() {
    let fixture = Fixture::new(FixtureOptions::default());
    let verifier = verifier(&fixture);
    // Wire format: scheme 0x0403 (ecdsa_secp256r1_sha256), 16-bit length, 70 junk bytes.
    let mut wire = vec![0x04, 0x03, 0x00, 70];
    wire.extend([0u8; 70]);
    let garbage = DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap();
    assert!(
        verifier
            .verify_tls13_signature(b"message", &fixture.alice.cert, &garbage)
            .is_err()
    );
    assert!(
        verifier
            .verify_tls12_signature(b"message", &fixture.alice.cert, &garbage)
            .is_err()
    );
}
