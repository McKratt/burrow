//! Shared certificate helpers: the one device fingerprint definition and serial numbers.

mod authority;

pub use authority::{
    Authority, IssuedClient, NewCa, NewServerCert, PkiError, csr_key_fingerprint, sanitize_label,
};

use aws_lc_rs::{digest, rand};

/// Unicode general category Cf, from the Unicode Character Database (the standard library has
/// no category lookup, and a crate for one table is not worth the dependency). Zero-width,
/// direction-override and similar characters make two different names look alike, so names
/// and device labels refuse them.
#[must_use]
pub fn is_format_character(c: char) -> bool {
    matches!(u32::from(c),
        0x00AD
        | 0x0600..=0x0605
        | 0x061C
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x180E
        | 0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2064
        | 0x2066..=0x206F
        | 0xFEFF
        | 0xFFF9..=0xFFFB
        | 0x110BD
        | 0x110CD
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0001
        | 0xE0020..=0xE007F)
}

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
/// DER INTEGER stays positive, and a non-zero first byte, so the DER encoding
/// does not strip it and the serial stays exactly 16 bytes long.
///
/// # Panics
///
/// Panics if the system random number generator fails: issuing a certificate
/// with a weak serial is worse than stopping.
#[must_use]
pub fn random_serial() -> [u8; 16] {
    loop {
        let mut serial = [0u8; 16];
        rand::fill(&mut serial).expect("system random number generator failed");
        if let Some(shaped) = shape_serial(serial) {
            return shaped;
        }
    }
}

/// Clears the top bit and rejects a zero first byte (1 draw in 128), which DER
/// would encode as a 15-byte INTEGER.
fn shape_serial(mut serial: [u8; 16]) -> Option<[u8; 16]> {
    serial[0] &= 0x7f;
    (serial[0] != 0).then_some(serial)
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
    fn serial_first_byte_is_never_zero() {
        // A zero first byte would be stripped by DER and give a 15-byte serial
        // (1 draw in 128 before the fix), so many draws must never produce it.
        for _ in 0..20_000 {
            assert_ne!(random_serial()[0], 0, "DER would shorten this serial");
        }
    }

    #[test]
    fn shape_serial_clears_the_top_bit_and_rejects_a_zero_first_byte() {
        let mut high = [0xffu8; 16];
        assert_eq!(shape_serial(high).map(|s| s[0]), Some(0x7f));
        high[0] = 0x80; // becomes 0x00 once the top bit is cleared
        assert_eq!(shape_serial(high), None);
        assert_eq!(shape_serial([0u8; 16]), None);
    }

    #[test]
    fn format_characters_are_found_at_the_edge_of_every_range() {
        for (first, last) in [
            (0xAD, 0xAD),
            (0x600, 0x605),
            (0x61C, 0x61C),
            (0x6DD, 0x6DD),
            (0x70F, 0x70F),
            (0x890, 0x891),
            (0x8E2, 0x8E2),
            (0x180E, 0x180E),
            (0x200B, 0x200F),
            (0x202A, 0x202E),
            (0x2060, 0x2064),
            (0x2066, 0x206F),
            (0xFEFF, 0xFEFF),
            (0xFFF9, 0xFFFB),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0001, 0xE0001),
            (0xE0020, 0xE007F),
        ] {
            for code in [first, last] {
                assert!(
                    is_format_character(char::from_u32(code).unwrap()),
                    "{code:x}"
                );
            }
        }
        for plain in [
            'a',
            ' ',
            'é',
            '李',
            '\u{200a}',
            '\u{2065}',
            '\u{fefe}',
            '\u{e0000}',
        ] {
            assert!(!is_format_character(plain), "{plain:?}");
        }
    }

    #[test]
    fn serials_differ() {
        assert_ne!(random_serial(), random_serial());
    }
}
