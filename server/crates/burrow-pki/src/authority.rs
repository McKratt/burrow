//! The private certificate authority: CA creation, server certificates and device
//! certificates issued from certificate signing requests.
//!
//! Every certificate gets an explicit random serial. Device certificates are built
//! from scratch: only the public key is taken from the request, never its subject or
//! any extension it asks for.

use std::{fmt, net::IpAddr};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PublicKey, PublicKeyData, SanType, SerialNumber,
};
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256},
    prelude::{FromDer, X509Certificate},
};

use crate::{fingerprint, random_serial};

/// Device certificates are valid for a year. Renewal is not supported: the device is enrolled again.
const CLIENT_VALIDITY_DAYS: i64 = 365;
const SERVER_VALIDITY_DAYS: i64 = 730;
const CA_VALIDITY_DAYS: i64 = 3650;
/// Certificates start slightly in the past so a device with a slow clock still accepts them.
const BACKDATE: Duration = Duration::minutes(5);
const MAX_LABEL_CHARS: usize = 64;
const CSR_PEM_LABEL: &str = "CERTIFICATE REQUEST";

/// Everything that can go wrong while creating or issuing certificates.
#[derive(Debug)]
pub enum PkiError {
    Rcgen(rcgen::Error),
    InvalidCsr(String),
    UnsupportedKey(String),
    InvalidName(String),
    InvalidCa(String),
}

impl fmt::Display for PkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rcgen(err) => write!(f, "certificate error: {err}"),
            Self::InvalidCsr(why) => write!(f, "invalid certificate request: {why}"),
            Self::UnsupportedKey(why) => write!(f, "the request key must be P-256: {why}"),
            Self::InvalidName(why) => write!(f, "invalid name: {why}"),
            Self::InvalidCa(why) => write!(f, "unusable certificate authority: {why}"),
        }
    }
}

impl std::error::Error for PkiError {}

impl From<rcgen::Error> for PkiError {
    fn from(err: rcgen::Error) -> Self {
        Self::Rcgen(err)
    }
}

/// A freshly created certificate authority, as PEM text ready to be written to files.
pub struct NewCa {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A freshly issued server certificate with its private key.
pub struct NewServerCert {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A device certificate. It holds no secret: the private key never left the device.
#[derive(Debug)]
pub struct IssuedClient {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    /// Unix seconds: when the certificate was issued.
    pub issued_at: i64,
    /// Unix seconds: the certificate's own notAfter, which the registry mirrors.
    pub expires_at: i64,
}

/// A certificate request whose self-signature and key type have been checked.
struct ParsedCsr {
    public_key: PublicKey,
    spki_der: Vec<u8>,
}

/// rcgen's own default key is P-384, so P-256 is always asked for explicitly.
fn new_key() -> Result<KeyPair, rcgen::Error> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
}

fn base_params(common_name: &str, now: OffsetDateTime, valid_days: i64) -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.serial_number = Some(SerialNumber::from_slice(&random_serial()));
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(valid_days);
    params
}

impl NewCa {
    /// Create a P-256 certificate authority that can only sign end-entity certificates.
    ///
    /// # Errors
    ///
    /// Fails if key generation or signing fails.
    pub fn create() -> Result<Self, PkiError> {
        let key = new_key()?;
        let mut params = base_params("Burrow CA", now(), CA_VALIDITY_DAYS);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }
}

/// A loaded certificate authority: its certificate and its signing key.
pub struct Authority {
    cert_pem: String,
    cert_der: Vec<u8>,
    /// No certificate it issues may outlive this.
    not_after: OffsetDateTime,
    issuer: Issuer<'static, KeyPair>,
}

impl Authority {
    /// Load a CA from its PEM files, checking it really is a CA and that the key matches.
    ///
    /// # Errors
    ///
    /// Fails when either file is not valid, the certificate is not a CA, or the key is not its key.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, PkiError> {
        let invalid = |why: &str| PkiError::InvalidCa(why.to_owned());
        let cert_der = single_pem_contents(cert_pem, "CERTIFICATE")
            .ok_or_else(|| invalid("not a PEM certificate"))?;
        let key = KeyPair::from_pem(key_pem).map_err(|_| invalid("not a PEM private key"))?;
        let (_, cert) =
            X509Certificate::from_der(&cert_der).map_err(|_| invalid("not a certificate"))?;
        if !cert
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|bc| bc.value.ca)
        {
            return Err(invalid("the certificate is not a CA"));
        }
        if cert.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(invalid(
                "the private key does not belong to the certificate",
            ));
        }
        let not_after = cert.validity().not_after.to_datetime();
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key)?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            cert_der,
            not_after,
            issuer,
        })
    }

    /// SHA-256 of the CA certificate's DER: what the admin compares on the device.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.cert_der)
    }

    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Issue a TLS server certificate (EKU `serverAuth`) for the given DNS names and IP addresses.
    ///
    /// # Errors
    ///
    /// Fails when no name is given or a name is not a valid DNS name or IP address.
    pub fn issue_server(&self, names: &[String]) -> Result<NewServerCert, PkiError> {
        if names.is_empty() {
            return Err(PkiError::InvalidName(
                "at least one server name is required".into(),
            ));
        }
        let sans = names
            .iter()
            .map(|name| match name.parse::<IpAddr>() {
                Ok(ip) => Ok(SanType::IpAddress(ip)),
                Err(_) => <_>::try_from(name.as_str())
                    .ok()
                    .filter(|_| is_dns_name(name))
                    .map(SanType::DnsName)
                    .ok_or_else(|| {
                        PkiError::InvalidName(format!("{name:?} is not a DNS name or IP address"))
                    }),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let key = new_key()?;
        let mut params = self.leaf_params("Burrow server", now(), SERVER_VALIDITY_DAYS)?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = sans;
        let cert = params.signed_by(&key, &self.issuer)?;
        self.check_signed(cert.der())?;
        Ok(NewServerCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    /// Issue a device certificate for the public key of a certificate request.
    ///
    /// Only the public key comes from the request. The subject is the (cleaned) `label`, the
    /// usages are exactly `clientAuth` and `digitalSignature`, and the certificate is not a CA.
    ///
    /// # Errors
    ///
    /// Fails when the request is invalid, tampered with or not P-256, or the label is unusable.
    pub fn issue_client(&self, csr_pem: &str, label: &str) -> Result<IssuedClient, PkiError> {
        let label = sanitize_label(label)?;
        let csr = parse_csr(csr_pem)?;
        let now = now();
        let mut params = self.leaf_params(&label, now, CLIENT_VALIDITY_DAYS)?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        let (_, parsed) = X509Certificate::from_der(cert.der())
            .map_err(|_| PkiError::InvalidCsr("the issued certificate does not parse".into()))?;
        if parsed.public_key().raw != csr.spki_der.as_slice() {
            return Err(PkiError::InvalidCsr(
                "the key in the issued certificate differs from the request".into(),
            ));
        }
        self.check_signed(cert.der())?;
        Ok(IssuedClient {
            cert_pem: cert.pem(),
            cert_der: cert.der().to_vec(),
            issued_at: now.unix_timestamp(),
            expires_at: parsed.validity().not_after.timestamp(),
        })
    }

    /// The parameters every issued certificate starts from: its validity ends no later than
    /// the CA's own, and nothing is issued by a CA that has expired.
    fn leaf_params(
        &self,
        common_name: &str,
        now: OffsetDateTime,
        valid_days: i64,
    ) -> Result<CertificateParams, PkiError> {
        if self.not_after <= now {
            return Err(PkiError::InvalidCa(
                "the CA certificate has expired".to_owned(),
            ));
        }
        let mut params = base_params(common_name, now, valid_days);
        params.not_after = params.not_after.min(self.not_after);
        Ok(params)
    }

    /// Sanity check on every issued certificate: it must verify against this CA.
    fn check_signed(&self, cert_der: &[u8]) -> Result<(), PkiError> {
        let fail =
            || PkiError::InvalidCa("an issued certificate does not verify against the CA".into());
        let (_, ca) = X509Certificate::from_der(&self.cert_der).map_err(|_| fail())?;
        let (_, cert) = X509Certificate::from_der(cert_der).map_err(|_| fail())?;
        cert.verify_signature(Some(ca.public_key()))
            .map_err(|_| fail())
    }
}

/// The DER inside a text that is exactly one PEM block with the expected label: another
/// label, or anything but whitespace after the block, is refused.
fn single_pem_contents(text: &str, label: &str) -> Option<Vec<u8>> {
    let (rest, block) = x509_parser::pem::parse_x509_pem(text.as_bytes()).ok()?;
    (block.label == label && rest.iter().all(u8::is_ascii_whitespace)).then_some(block.contents)
}

fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Parse a request, verify its self-signature and require a P-256 key. The request is decoded
/// once: the DER is taken from the PEM (one block, the right label, nothing after it), and
/// every check below is made on that same DER.
fn parse_csr(csr_pem: &str) -> Result<ParsedCsr, PkiError> {
    let invalid = |why: &str| PkiError::InvalidCsr(why.to_owned());
    let der = single_pem_contents(csr_pem, CSR_PEM_LABEL)
        .ok_or_else(|| invalid("not a single PEM certificate request"))?;
    // Verifies the request's signature: a request that does not prove possession of its key is refused.
    let params = CertificateSigningRequestParams::from_der(&der.as_slice().into())?;
    let (rest, request) = X509CertificationRequest::from_der(&der)
        .map_err(|_| invalid("not a certificate request"))?;
    if !rest.is_empty() {
        return Err(invalid("data after the certificate request"));
    }
    if request.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256 {
        return Err(PkiError::UnsupportedKey(format!(
            "signature algorithm {}",
            request.signature_algorithm.algorithm
        )));
    }
    let spki = &request.certification_request_info.subject_pki;
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    let point = &spki.subject_public_key.data;
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY
        || curve != Some(OID_EC_P256)
        || point.len() != 65
        || point.first() != Some(&4)
    {
        return Err(PkiError::UnsupportedKey(
            "another key type or curve was given".into(),
        ));
    }
    Ok(ParsedCsr {
        public_key: params.public_key,
        spki_der: spki.raw.to_vec(),
    })
}

/// SHA-256 (lowercase hex) of the request's SubjectPublicKeyInfo DER: the value the device
/// shows, and the admin confirms, before a certificate is issued.
///
/// # Errors
///
/// Fails like [`Authority::issue_client`] on the request itself.
pub fn csr_key_fingerprint(csr_pem: &str) -> Result<String, PkiError> {
    Ok(fingerprint(&parse_csr(csr_pem)?.spki_der))
}

/// Clean a device label for use as the certificate's common name: control characters are
/// removed, the ends are trimmed and the length is capped. A label must not end up empty, and
/// must not hold Unicode format characters (zero-width or direction-override characters would
/// make two labels look alike): those are refused, not silently dropped.
///
/// # Errors
///
/// Fails when a format character is present or nothing is left of the label.
pub fn sanitize_label(label: &str) -> Result<String, PkiError> {
    if label.chars().any(crate::is_format_character) {
        return Err(PkiError::InvalidName(
            "the device label contains a format character".into(),
        ));
    }
    let cleaned: String = label.chars().filter(|c| !c.is_control()).collect();
    let cleaned: String = cleaned.trim().chars().take(MAX_LABEL_CHARS).collect();
    if cleaned.is_empty() {
        return Err(PkiError::InvalidName("the device label is empty".into()));
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PublicKeyData, SanType,
    };
    use x509_parser::{
        extensions::ParsedExtension,
        oid_registry::{
            OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER,
            OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_EXTENDED_KEY_USAGE,
            OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
        },
        prelude::*,
        x509::SubjectPublicKeyInfo,
    };

    fn p256_key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
    }

    fn assert_p256(spki: &SubjectPublicKeyInfo<'_>) {
        assert_eq!(spki.algorithm.algorithm, OID_KEY_TYPE_EC_PUBLIC_KEY);
        assert_eq!(
            spki.algorithm
                .parameters
                .as_ref()
                .unwrap()
                .as_oid()
                .unwrap(),
            OID_EC_P256
        );
    }

    fn authority() -> Authority {
        let ca = NewCa::create().unwrap();
        Authority::from_pem(&ca.cert_pem, &ca.key_pem).unwrap()
    }

    fn csr_for(key: &KeyPair, params: CertificateParams) -> String {
        params.serialize_request(key).unwrap().pem().unwrap()
    }

    fn plain_csr(key: &KeyPair) -> String {
        csr_for(key, CertificateParams::new(Vec::<String>::new()).unwrap())
    }

    fn der_of(pem_text: &str) -> Vec<u8> {
        ::pem::parse(pem_text).unwrap().into_contents()
    }

    #[test]
    fn ca_is_constrained_to_signing_end_entities_and_has_a_random_serial() {
        let ca = NewCa::create().unwrap();
        let der = der_of(&ca.cert_pem);
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        let bc = cert.basic_constraints().unwrap().unwrap().value;
        assert!(bc.ca);
        assert_eq!(bc.path_len_constraint, Some(0), "pathLen must be 0");
        let ku = cert.key_usage().unwrap().unwrap().value;
        assert!(ku.key_cert_sign() && ku.crl_sign());
        assert!(!ku.digital_signature());
        assert_p256(cert.public_key());
        assert_eq!(cert.tbs_certificate.raw_serial().len(), 16);
        let years = (cert.validity().not_after.timestamp()
            - cert.validity().not_before.timestamp())
            / 86_400
            / 365;
        assert!(years >= 10, "CA validity is {years} years");
        cert.verify_signature(None).expect("self-signed");
        assert_ne!(
            ca.cert_pem,
            NewCa::create().unwrap().cert_pem,
            "two CAs are never alike"
        );
    }

    #[test]
    fn ca_fingerprint_is_the_sha256_of_its_der() {
        let ca = NewCa::create().unwrap();
        let authority = Authority::from_pem(&ca.cert_pem, &ca.key_pem).unwrap();
        assert_eq!(
            authority.fingerprint(),
            crate::fingerprint(&der_of(&ca.cert_pem))
        );
        assert_eq!(authority.cert_pem(), ca.cert_pem);
    }

    #[test]
    fn a_key_that_does_not_belong_to_the_ca_certificate_is_refused() {
        let ca = NewCa::create().unwrap();
        let other = NewCa::create().unwrap();
        let err = Authority::from_pem(&ca.cert_pem, &other.key_pem)
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::InvalidCa(_)), "{err}");
    }

    #[test]
    fn a_certificate_that_is_not_a_ca_is_refused_as_authority() {
        let authority = authority();
        let server = authority.issue_server(&["localhost".into()]).unwrap();
        let err = Authority::from_pem(&server.cert_pem, &server.key_pem)
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::InvalidCa(_)), "{err}");
    }

    #[test]
    fn garbage_is_not_an_authority() {
        assert!(Authority::from_pem("nope", "nope").is_err());
        let ca = NewCa::create().unwrap();
        assert!(Authority::from_pem(&ca.cert_pem, "nope").is_err());
        assert!(Authority::from_pem("nope", &ca.key_pem).is_err());
    }

    #[test]
    fn leaf_has_exactly_the_intended_extensions() {
        let authority = authority();
        let key = p256_key();
        let issued = authority
            .issue_client(&plain_csr(&key), "Alice's phone")
            .unwrap();
        let (_, leaf) = X509Certificate::from_der(&issued.cert_der).unwrap();

        assert_eq!(leaf.subject().to_string(), "CN=Alice's phone");
        // The set of extensions is closed: anything new shows up here.
        assert_p256(leaf.public_key());
        let mut oids: Vec<_> = leaf
            .extensions()
            .iter()
            .map(|e| e.oid.to_string())
            .collect();
        oids.sort();
        let mut expected: Vec<_> = [
            OID_X509_EXT_BASIC_CONSTRAINTS,
            OID_X509_EXT_KEY_USAGE,
            OID_X509_EXT_EXTENDED_KEY_USAGE,
            OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER,
            OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        expected.sort();
        assert_eq!(oids, expected);

        let bc = leaf.basic_constraints().unwrap().unwrap().value;
        assert!(!bc.ca, "a device certificate must not be a CA");
        let eku = leaf.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth);
        assert!(!eku.server_auth && !eku.any && !eku.code_signing && !eku.email_protection);
        assert!(!eku.time_stamping && !eku.ocsp_signing && eku.other.is_empty());
        let ku = leaf.key_usage().unwrap().unwrap().value;
        assert!(ku.digital_signature());
        assert!(!ku.key_cert_sign() && !ku.crl_sign() && !ku.key_encipherment());
        assert!(leaf.subject_alternative_name().unwrap().is_none());

        // The registry's expiry is the certificate's own notAfter, 365 days after issuing.
        assert_eq!(issued.expires_at, leaf.validity().not_after.timestamp());
        assert_eq!(issued.expires_at - issued.issued_at, 365 * 86_400);
        assert!(leaf.validity().not_before.timestamp() <= issued.issued_at);
        assert!(leaf.validity().not_before.timestamp() > issued.issued_at - 3600);

        // It carries the device's own key and is signed by the CA.
        assert_eq!(
            leaf.public_key().raw,
            key.subject_public_key_info().as_slice()
        );
        let ca_der = der_of(authority.cert_pem());
        let (_, ca) = X509Certificate::from_der(&ca_der).unwrap();
        leaf.verify_signature(Some(ca.public_key())).unwrap();
        // The authority key identifier points at the CA's own key identifier.
        let ca_ski = ca
            .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .unwrap()
            .unwrap();
        let leaf_aki = leaf
            .get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .unwrap()
            .unwrap();
        match (ca_ski.parsed_extension(), leaf_aki.parsed_extension()) {
            (
                ParsedExtension::SubjectKeyIdentifier(ski),
                ParsedExtension::AuthorityKeyIdentifier(aki),
            ) => {
                assert_eq!(aki.key_identifier.as_ref().map(|k| k.0), Some(ski.0));
            }
            other => panic!("unexpected extensions {other:?}"),
        }
        assert_eq!(
            crate::fingerprint(&issued.cert_der),
            crate::fingerprint(&der_of(&issued.cert_pem))
        );
    }

    #[test]
    fn leaf_serials_are_random_16_bytes_and_differ() {
        let authority = authority();
        let key = p256_key();
        let csr = plain_csr(&key);
        let a = authority.issue_client(&csr, "phone").unwrap();
        let b = authority.issue_client(&csr, "phone").unwrap();
        let serial = |issued: &IssuedClient| {
            let (_, cert) = X509Certificate::from_der(&issued.cert_der).unwrap();
            cert.tbs_certificate.raw_serial().to_vec()
        };
        assert_eq!(serial(&a).len(), 16);
        assert_ne!(serial(&a), serial(&b));
        assert_ne!(a.cert_der, b.cert_der);
    }

    #[test]
    fn extensions_requested_in_the_csr_are_never_copied() {
        let authority = authority();
        let key = p256_key();
        let mut params = CertificateParams::new(vec!["evil.example".to_owned()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
            .subject_alt_names
            .push(SanType::DnsName("also-evil.example".try_into().unwrap()));
        params
            .distinguished_name
            .push(DnType::CommonName, "i am the ca");
        let csr = csr_for(&key, params);
        // The request really does ask for all of it, or the assertions on the leaf below would
        // pass for the wrong reason.
        let csr_der = der_of(&csr);
        let (_, request) = X509CertificationRequest::from_der(&csr_der).unwrap();
        let asked: Vec<_> = request.requested_extensions().unwrap().collect();
        assert!(
            asked
                .iter()
                .any(|ext| matches!(ext, ParsedExtension::BasicConstraints(bc) if bc.ca)),
            "the request must ask to be a CA: {asked:?}"
        );
        assert!(
            asked.iter().any(
                |ext| matches!(ext, ParsedExtension::ExtendedKeyUsage(eku) if eku.server_auth)
            ),
            "the request must ask for serverAuth: {asked:?}"
        );
        assert!(
            asked
                .iter()
                .any(|ext| matches!(ext, ParsedExtension::SubjectAlternativeName(_))),
            "the request must ask for names: {asked:?}"
        );
        let issued = authority.issue_client(&csr, "phone").unwrap();
        let (_, leaf) = X509Certificate::from_der(&issued.cert_der).unwrap();
        assert!(!leaf.basic_constraints().unwrap().unwrap().value.ca);
        let eku = leaf.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(leaf.subject_alternative_name().unwrap().is_none());
        assert_eq!(
            leaf.subject().to_string(),
            "CN=phone",
            "the subject comes from the admin, not the CSR"
        );
    }

    #[test]
    fn a_csr_key_that_is_not_p256_is_refused() {
        let authority = authority();
        for alg in [&PKCS_ECDSA_P384_SHA384, &PKCS_ED25519] {
            let key = KeyPair::generate_for(alg).unwrap();
            let csr = plain_csr(&key);
            let err = authority.issue_client(&csr, "phone").unwrap_err();
            assert!(matches!(err, PkiError::UnsupportedKey(_)), "{err}");
            let err = csr_key_fingerprint(&csr).unwrap_err();
            assert!(matches!(err, PkiError::UnsupportedKey(_)), "{err}");
        }
    }

    #[test]
    fn a_tampered_csr_is_refused_because_of_its_signature() {
        let authority = authority();
        let key = p256_key();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "aaaaaaaa");
        let mut der = der_of(&csr_for(&key, params));
        let at = der.windows(8).position(|w| w == b"aaaaaaaa").unwrap();
        der[at] = b'b'; // still valid DER, but the signed content changed
        let tampered = ::pem::encode(&::pem::Pem::new("CERTIFICATE REQUEST", der));
        let err = authority.issue_client(&tampered, "phone").unwrap_err();
        assert!(
            matches!(
                err,
                PkiError::Rcgen(rcgen::Error::InvalidCertificationRequestSignature)
            ),
            "{err:?}"
        );
        assert!(csr_key_fingerprint(&tampered).is_err());
    }

    #[test]
    fn garbage_and_wrong_pem_kinds_are_not_a_csr() {
        let authority = authority();
        assert!(authority.issue_client("not pem", "phone").is_err());
        let key = p256_key();
        let mut der = der_of(&plain_csr(&key));
        der.truncate(10);
        let cut = ::pem::encode(&::pem::Pem::new("CERTIFICATE REQUEST", der));
        assert!(authority.issue_client(&cut, "phone").is_err());
        // A certificate is not a request.
        assert!(
            authority
                .issue_client(authority.cert_pem(), "phone")
                .is_err()
        );
    }

    #[test]
    fn a_request_must_be_exactly_one_pem_block_with_nothing_after_it() {
        let authority = authority();
        let key = p256_key();
        let csr = plain_csr(&key);
        let other = plain_csr(&p256_key());
        for text in [
            format!("{csr}{other}"),
            format!("{csr}trailing text"),
            format!("{csr}\n\n  \n"),
        ] {
            let result = authority.issue_client(&text, "phone");
            if text.trim_end() == csr.trim_end() {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(PkiError::InvalidCsr(_))), "{text:?}");
                assert!(csr_key_fingerprint(&text).is_err());
            }
        }
        // A well-formed block of another kind is refused by its label, before any parsing.
        let wrong_label = ::pem::encode(&::pem::Pem::new("CERTIFICATE", der_of(&csr)));
        assert!(matches!(
            authority.issue_client(&wrong_label, "phone"),
            Err(PkiError::InvalidCsr(_))
        ));
        // Bytes after the DER structure, inside the block, are refused too.
        let mut padded = der_of(&csr);
        padded.extend_from_slice(&[0, 0, 0]);
        let padded = ::pem::encode(&::pem::Pem::new("CERTIFICATE REQUEST", padded));
        assert!(authority.issue_client(&padded, "phone").is_err());
        assert!(csr_key_fingerprint(&padded).is_err());
    }

    /// A CA that is valid for `days` only.
    fn short_lived_authority(days: i64) -> Authority {
        let key = new_key().unwrap();
        let mut params = base_params("Short CA", now(), days);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Authority::from_pem(&cert.pem(), &key.serialize_pem()).unwrap()
    }

    fn not_after_of(der: &[u8]) -> i64 {
        X509Certificate::from_der(der)
            .unwrap()
            .1
            .validity()
            .not_after
            .timestamp()
    }

    #[test]
    fn no_certificate_outlives_the_ca_that_issued_it() {
        let authority = short_lived_authority(30);
        let ca_end = not_after_of(&der_of(authority.cert_pem()));
        let client = authority
            .issue_client(&plain_csr(&p256_key()), "phone")
            .unwrap();
        assert_eq!(client.expires_at, ca_end, "the registry mirrors the clamp");
        assert_eq!(not_after_of(&client.cert_der), ca_end);
        let server = authority.issue_server(&["localhost".into()]).unwrap();
        assert_eq!(not_after_of(&der_of(&server.cert_pem)), ca_end);
        // With a long-lived CA the usual validity applies.
        let long = self::authority();
        let issued = long.issue_client(&plain_csr(&p256_key()), "phone").unwrap();
        assert_eq!(issued.expires_at - issued.issued_at, 365 * 86_400);
    }

    #[test]
    fn an_expired_ca_issues_nothing() {
        let authority = short_lived_authority(-1);
        let err = authority
            .issue_client(&plain_csr(&p256_key()), "phone")
            .unwrap_err();
        assert!(matches!(err, PkiError::InvalidCa(_)), "{err}");
        let err = authority.issue_server(&["localhost".into()]).err().unwrap();
        assert!(matches!(err, PkiError::InvalidCa(_)), "{err}");
    }

    #[test]
    fn a_certificate_pem_with_anything_after_it_is_not_a_ca() {
        let ca = NewCa::create().unwrap();
        let other = NewCa::create().unwrap();
        for text in [
            format!("{}{}", ca.cert_pem, other.cert_pem),
            format!("{}garbage", ca.cert_pem),
        ] {
            assert!(Authority::from_pem(&text, &ca.key_pem).is_err(), "{text:?}");
        }
    }

    #[test]
    fn labels_with_format_characters_are_refused_not_cleaned() {
        for label in [
            "a\u{200b}b",
            "\u{202e}phone",
            "phone\u{feff}",
            "ph\u{ad}one",
            "a\u{2066}b",
        ] {
            assert!(
                matches!(sanitize_label(label), Err(PkiError::InvalidName(_))),
                "{label:?}"
            );
            let authority = authority();
            assert!(
                authority
                    .issue_client(&plain_csr(&p256_key()), label)
                    .is_err()
            );
        }
        assert_eq!(
            sanitize_label("Téléphone de 李雷").unwrap(),
            "Téléphone de 李雷"
        );
    }

    #[test]
    fn csr_fingerprint_is_the_sha256_of_the_public_key_info_the_device_shows() {
        let key = p256_key();
        let expected = crate::fingerprint(&key.subject_public_key_info());
        assert_eq!(csr_key_fingerprint(&plain_csr(&key)).unwrap(), expected);
        assert_eq!(expected.len(), 64);
    }

    #[test]
    fn labels_are_cleaned_and_must_not_end_up_empty() {
        assert_eq!(
            sanitize_label("  Alice's phone \n").unwrap(),
            "Alice's phone"
        );
        assert_eq!(sanitize_label("a\u{0}b\tc\u{7f}").unwrap(), "abc");
        assert_eq!(
            sanitize_label(&"x".repeat(200)).unwrap().chars().count(),
            64
        );
        assert!(matches!(
            sanitize_label(" \n "),
            Err(PkiError::InvalidName(_))
        ));
        assert!(matches!(sanitize_label(""), Err(PkiError::InvalidName(_))));
    }

    #[test]
    fn a_hostile_label_cannot_change_the_subject_structure() {
        let authority = authority();
        let key = p256_key();
        let issued = authority
            .issue_client(&plain_csr(&key), "x,CN=admin\u{0}")
            .unwrap();
        let (_, leaf) = X509Certificate::from_der(&issued.cert_der).unwrap();
        assert_eq!(leaf.subject().iter_common_name().count(), 1);
    }

    #[test]
    fn server_certificate_has_server_auth_and_the_requested_names() {
        let authority = authority();
        let issued = authority
            .issue_server(&["burrow.example".into(), "127.0.0.1".into(), "::1".into()])
            .unwrap();
        let der = der_of(&issued.cert_pem);
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && !eku.client_auth && !eku.any);
        assert!(!cert.basic_constraints().unwrap().unwrap().value.ca);
        assert!(
            cert.get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
                .unwrap()
                .is_some()
        );
        assert!(cert.key_usage().unwrap().unwrap().value.digital_signature());
        assert_eq!(cert.tbs_certificate.raw_serial().len(), 16);
        let san = cert.subject_alternative_name().unwrap().unwrap().value;
        let names: Vec<_> = san
            .general_names
            .iter()
            .map(|n| match n {
                GeneralName::DNSName(d) => (*d).to_owned(),
                GeneralName::IPAddress(ip) => format!("{ip:?}"),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(names.len(), 3);
        assert_eq!(names[0], "burrow.example");
        assert_eq!(names[1], format!("{:?}", [127u8, 0, 0, 1].as_slice()));
        let ca_der = der_of(authority.cert_pem());
        let (_, ca) = X509Certificate::from_der(&ca_der).unwrap();
        cert.verify_signature(Some(ca.public_key())).unwrap();
        // The key file is loadable and matches the certificate.
        assert_p256(cert.public_key());
        let key = KeyPair::from_pem(&issued.key_pem).unwrap();
        assert_eq!(
            cert.public_key().raw,
            key.subject_public_key_info().as_slice()
        );
    }

    #[test]
    fn server_certificate_needs_valid_names() {
        let authority = authority();
        for bad in [
            vec![],
            vec![String::new()],
            vec!["bad name".to_owned()],
            vec!["a\u{0}b".to_owned()],
        ] {
            let err = authority.issue_server(&bad).err().unwrap();
            assert!(matches!(err, PkiError::InvalidName(_)), "{bad:?}: {err}");
        }
    }

    #[test]
    fn errors_describe_their_cause() {
        for (err, word) in [
            (PkiError::InvalidCsr("x".into()), "certificate request"),
            (PkiError::UnsupportedKey("x".into()), "P-256"),
            (PkiError::InvalidName("x".into()), "invalid"),
            (PkiError::InvalidCa("x".into()), "authority"),
            (
                PkiError::Rcgen(rcgen::Error::CouldNotParseCertificate),
                "certificate",
            ),
        ] {
            assert!(err.to_string().contains(word), "{err}");
        }
        let from: PkiError = rcgen::Error::CouldNotParseCertificate.into();
        assert!(matches!(from, PkiError::Rcgen(_)));
    }
}
