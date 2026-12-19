//! Shared certificate helpers: the one device fingerprint definition and serial numbers.

mod authority;

pub use authority::{
    Authority, IssuedClient, NewCa, NewServerCert, PkiError, csr_key_fingerprint, sanitize_label,
};

use aws_lc_rs::{digest, rand};

/// Device fingerprint: lowercase hex SHA-256 of the certificate's DER encoding.
///
/// This is the single definition used by the registry, the TLS verifier and
/// the CLI, so they can never disagree about what identifies a device.
#[must_use]
pub fn fingerprint(leaf_der: &[u8]) -> String {
    use std::fmt::Write;
    digest::digest(&digest::SHA256, leaf_der)
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// A random 128-bit certificate serial number with the top bit cleared, so the
/// DER INTEGER stays positive and exactly 16 bytes long.
///
/// # Panics
///
/// Panics if the system random number generator fails: issuing a certificate
/// with a weak serial is worse than stopping.
#[must_use]
pub fn random_serial() -> [u8; 16] {
    let mut serial = [0u8; 16];
    rand::fill(&mut serial).expect("system random number generator failed");
    serial[0] &= 0x7f;
    serial
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_lowercase_hex_sha256_of_der() {
        // SHA-256 of the empty input.
        assert_eq!(
            fingerprint(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // SHA-256 of "abc".
        assert_eq!(
            fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn serial_is_16_bytes_with_top_bit_cleared() {
        for _ in 0..256 {
            let serial = random_serial();
            assert_eq!(serial.len(), 16);
            assert_eq!(serial[0] & 0x80, 0, "top bit must be clear");
        }
    }

    #[test]
    fn serials_differ() {
        assert_ne!(random_serial(), random_serial());
    }
}
