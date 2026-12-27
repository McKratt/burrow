//! TLS 1.3 server configuration and the registry-aware client certificate verifier.

use std::{fs::File, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
    crypto::{CryptoProvider, aws_lc_rs, aws_lc_rs::kx_group},
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{
        NoServerSessionStorage, WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};

use crate::{BoxError, config::Config, registry::Registry};

/// The cryptography of both listeners (this one and the admin UI's): an explicit provider, never
/// installed process-wide, that accepts these key exchange groups only. The order is not a
/// preference: rustls takes a post-quantum group first, in the client's order. P-384 alone is for
/// clients without post-quantum support; see `docs/security.md`.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            kx_group::SECP384R1MLKEM1024,
            kx_group::X25519MLKEM768,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// Load every certificate of a PEM file; an empty file is an error.
///
/// # Errors
///
/// Fails when the file cannot be read, is not valid PEM, or holds no certificate.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, BoxError> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|err| format!("cannot read certificates from {}: {err}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("invalid certificate in {}: {err}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", path.display()).into());
    }
    Ok(certs)
}

/// Load the CA certificate: the file must hold exactly one, the only trust root.
///
/// # Errors
///
/// Fails like [`load_certs`], and when the file holds more than one certificate.
pub fn load_ca_cert(path: &Path) -> Result<CertificateDer<'static>, BoxError> {
    let mut certs = load_certs(path)?;
    match (certs.pop(), certs.is_empty()) {
        (Some(ca), true) => Ok(ca),
        _ => Err(format!("{} must contain exactly one CA certificate", path.display()).into()),
    }
}

/// Load a PEM private key (PKCS#8, PKCS#1 or SEC1).
///
/// Like ssh, refuse a key file that group or others can access: a key anyone on
/// the host can read is not a secret. The check and the read use the same open file.
///
/// # Errors
///
/// Fails when the file cannot be read, is accessible by group or others, or holds no usable key.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, BoxError> {
    let shown = path.display();
    let (mut file, mode) = File::open(path)
        .and_then(|file| {
            let mode = file.metadata()?.permissions().mode();
            Ok((file, mode))
        })
        .map_err(|err| format!("cannot read private key {shown}: {err}"))?;
    if mode & 0o077 != 0 {
        return Err(format!(
            "private key {shown} is accessible by group or others (mode {:03o}); run `chmod 600 {shown}`",
            mode & 0o777
        )
        .into());
    }
    PrivateKeyDer::from_pem_reader(&mut file)
        .map_err(|err| format!("cannot read private key {shown}: {err}").into())
}

/// Whether the registry allows the device behind this certificate right now. Fail closed: a
/// denial, a registry that cannot answer and a saturated lookup cap all reject the handshake.
fn registry_allows(
    registry: &Registry,
    end_entity: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<(), Error> {
    let denied = || Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
    let now = i64::try_from(now.as_secs()).map_err(|_| denied())?;
    match registry.lookup_device_limited_blocking(&burrow_pki::fingerprint(end_entity), now) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            tracing::debug!("client certificate rejected: device not allowed by the registry");
            Err(denied())
        }
        Err(error) => {
            tracing::warn!(
                ?error,
                "registry lookup gave no answer during handshake; rejecting the client"
            );
            Err(denied())
        }
    }
}

/// Wraps the standard `WebPki` client verifier and, once the certificate chain
/// is valid, additionally requires the device to be allowed by the registry.
///
/// Fail closed: a registry error of any kind (missing, locked, malformed) is a
/// rejection. Every trait method is overridden and delegated explicitly rather
/// than relying on trait defaults.
#[derive(Debug)]
pub struct RegistryVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    registry: Registry,
}

impl RegistryVerifier {
    /// Build a verifier whose only trust root is `ca_cert`; anonymous clients are never allowed.
    ///
    /// # Errors
    ///
    /// Fails when the CA certificate cannot be used as a trust anchor.
    pub fn new(ca_cert: CertificateDer<'static>, registry: Registry) -> Result<Self, BoxError> {
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert)?;
        let inner =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()).build()?;
        Ok(Self { inner, registry })
    }
}

impl ClientCertVerifier for RegistryVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        registry_allows(&self.registry, end_entity, now)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Build the server's TLS configuration: TLS 1.3 only, a client certificate is
/// mandatory and checked against the registry, no session resumption, ALPN `h2` then `http/1.1`.
///
/// # Errors
///
/// Fails when a certificate or key file is unusable.
pub fn server_config(config: &Config, registry: Registry) -> Result<Arc<ServerConfig>, BoxError> {
    let verifier = RegistryVerifier::new(load_ca_cert(&config.ca_cert)?, registry)?;
    let mut tls = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(
            load_certs(&config.server_cert)?,
            load_private_key(&config.server_key)?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // No resumption: every connection pays for a full handshake and a fresh registry check.
    tls.session_storage = Arc::new(NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    Ok(Arc::new(tls))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_with_device(cert: &CertificateDer<'_>) -> (tempfile::TempDir, Registry) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        registry.migrate().unwrap();
        let user = registry.insert_user("alice", "/srv/alice").unwrap();
        registry
            .insert_device(
                &burrow_pki::fingerprint(cert),
                user,
                "phone",
                0,
                crate::registry::unix_now() + 1000,
            )
            .unwrap();
        (dir, registry)
    }

    #[test]
    fn a_handshake_is_rejected_while_the_lookup_cap_is_saturated_and_accepted_after() {
        // Stands for a client certificate: only its fingerprint matters to the registry check.
        let cert = CertificateDer::from(vec![1u8, 2, 3]);
        let (_dir, registry) = registry_with_device(&cert);
        let registry = registry.with_max_lookups(1);
        let held = registry.lookups.clone().try_acquire_owned().unwrap();
        assert!(registry_allows(&registry, &cert, UnixTime::now()).is_err());
        drop(held);
        assert!(registry_allows(&registry, &cert, UnixTime::now()).is_ok());
    }

    #[test]
    fn the_verifier_answers_at_once_when_the_lookup_cap_is_saturated() {
        let cert = CertificateDer::from(vec![1u8, 2, 3]);
        let (_dir, registry) = registry_with_device(&cert);
        let registry = registry.with_max_lookups(1);
        let held = registry.lookups.clone().try_acquire_owned().unwrap();
        // It runs on an async worker: it must neither sleep nor poll for a slot.
        let started = std::time::Instant::now();
        assert!(registry_allows(&registry, &cert, UnixTime::now()).is_err());
        assert!(
            started.elapsed() < crate::registry::LOOKUP_WAIT / 10,
            "{:?}",
            started.elapsed()
        );
        drop(held);
    }

    #[test]
    fn a_device_at_its_lookup_cap_cannot_make_another_handshake_fail() {
        let flooder = CertificateDer::from(vec![1u8, 2, 3]);
        let other = CertificateDer::from(vec![4u8, 5, 6]);
        let (_dir, registry) = registry_with_device(&flooder);
        let bob = registry.insert_user("bob", "/srv/bob").unwrap();
        registry
            .insert_device(
                &burrow_pki::fingerprint(&other),
                bob,
                "phone",
                0,
                crate::registry::unix_now() + 1000,
            )
            .unwrap();
        let registry = registry.with_max_lookups(3).with_max_lookups_per_device(2);
        let flooder_print = burrow_pki::fingerprint(&flooder);
        let _in_flight = [
            registry.try_slots(&flooder_print).unwrap(),
            registry.try_slots(&flooder_print).unwrap(),
        ];
        assert!(registry_allows(&registry, &flooder, UnixTime::now()).is_err());
        assert!(registry_allows(&registry, &other, UnixTime::now()).is_ok());
    }

    #[test]
    fn an_unknown_device_is_rejected() {
        let (_dir, registry) = registry_with_device(&CertificateDer::from(vec![1u8, 2, 3]));
        let stranger = CertificateDer::from(vec![9u8, 9, 9]);
        assert!(registry_allows(&registry, &stranger, UnixTime::now()).is_err());
    }
}
