//! Safe names. User names become folder names, so they follow the same rules as file names
//! (the photo storage applies the identical rules to file names, with a larger length limit).

use std::fmt;

use unicode_normalization::UnicodeNormalization;

/// Longest user name, in bytes.
pub const MAX_USER_NAME_BYTES: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub struct NameError(&'static str);

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid user name: {}", self.0)
    }
}

impl std::error::Error for NameError {}

const WINDOWS_UNSAFE: [char; 7] = [':', '*', '?', '"', '<', '>', '|'];
const RESERVED_BASE_NAMES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Check that `name` is safe as a single path component on any filesystem a share may live on.
///
/// The rules: not empty; at most 64 bytes; no `/`, `\`, NUL or control characters; none of
/// `: * ? " < > |`; not `.` or `..`; no leading dot; no trailing dot or space; and not a
/// reserved Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`),
/// with or without an extension, in any case.
///
/// # Errors
///
/// Returns the first rule the name breaks.
pub fn validate_user_name(name: &str) -> Result<(), NameError> {
    let fail = |why| Err(NameError(why));
    if name.is_empty() {
        return fail("it is empty");
    }
    if name.len() > MAX_USER_NAME_BYTES {
        return fail("it is longer than 64 bytes");
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c.is_control())
    {
        return fail("it contains a slash, a backslash or a control character");
    }
    if name.contains(WINDOWS_UNSAFE) {
        return fail("it contains one of : * ? \" < > |");
    }
    if name.starts_with('.') {
        return fail("it starts with a dot");
    }
    if name.ends_with(['.', ' ']) {
        return fail("it ends with a dot or a space");
    }
    if is_reserved_windows_name(name) {
        return fail("it is a reserved Windows device name");
    }
    Ok(())
}

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_uppercase();
    let numbered = |prefix: &str| {
        upper
            .strip_prefix(prefix)
            .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
    };
    RESERVED_BASE_NAMES.contains(&upper.as_str()) || numbered("COM") || numbered("LPT")
}

/// The stored form of a user name: Unicode NFC, so the same name typed two ways is stored once.
#[must_use]
pub fn normalize_name(name: &str) -> String {
    name.nfc().collect()
}

/// The form of a name used to decide whether two names are "the same user": normalized to NFC
/// and case-folded, so `Alice` and `alice`, or `é` written two ways, cannot both exist (they
/// would share a folder on case-insensitive or normalizing filesystems).
#[must_use]
pub fn fold_name(name: &str) -> String {
    // Upper then lower approximates full case folding (`ß` matches `SS`).
    name.nfc()
        .collect::<String>()
        .to_uppercase()
        .to_lowercase()
        .nfc()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(name: &str) -> bool {
        validate_user_name(name).is_err()
    }

    #[test]
    fn ordinary_names_pass() {
        for name in [
            "alice",
            "Bob Smith",
            "marie-claire",
            "user_1",
            "éloïse",
            "李雷",
            "a.b",
            "x",
        ] {
            assert!(validate_user_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn empty_and_dot_names_are_rejected() {
        for name in ["", ".", "..", ".hidden", "trailing.", "trailing ", "..."] {
            assert!(rejected(name), "{name:?}");
        }
    }

    #[test]
    fn separators_nul_and_control_characters_are_rejected() {
        for name in [
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\tb",
            "a\u{7f}b",
            "a\u{85}b",
            "\u{1b}[0m",
        ] {
            assert!(rejected(name), "{name:?}");
        }
    }

    #[test]
    fn windows_unsafe_characters_are_rejected() {
        for c in [':', '*', '?', '"', '<', '>', '|'] {
            assert!(rejected(&format!("a{c}b")), "{c}");
        }
    }

    #[test]
    fn reserved_windows_names_are_rejected_with_or_without_extension_and_in_any_case() {
        let mut reserved = vec!["CON".to_owned(), "PRN".into(), "AUX".into(), "NUL".into()];
        for n in 1..=9 {
            reserved.push(format!("COM{n}"));
            reserved.push(format!("LPT{n}"));
        }
        for name in reserved {
            for form in [
                name.clone(),
                name.to_lowercase(),
                format!("{name}.txt"),
                format!("{}.tar.gz", name.to_lowercase()),
            ] {
                assert!(rejected(&form), "{form}");
            }
        }
        for name in ["COM0", "COM10", "CONSOLE", "nully", "aux1", "LPT"] {
            assert!(!rejected(name), "{name}");
        }
    }

    #[test]
    fn length_is_limited_in_bytes() {
        assert!(!rejected(&"a".repeat(MAX_USER_NAME_BYTES)));
        assert!(rejected(&"a".repeat(MAX_USER_NAME_BYTES + 1)));
        // 33 two-byte characters are 66 bytes.
        assert!(rejected(&"é".repeat(33)));
        assert!(!rejected(&"é".repeat(32)));
    }

    #[test]
    fn names_are_stored_in_nfc() {
        assert_eq!(normalize_name("cafe\u{301}"), "caf\u{e9}");
        assert_eq!(normalize_name("Alice"), "Alice");
    }

    #[test]
    fn folding_ignores_case_and_unicode_normalization() {
        assert_eq!(fold_name("Alice"), fold_name("aLICE"));
        // "é" as one code point or as "e" plus a combining accent.
        assert_eq!(fold_name("Caf\u{e9}"), fold_name("cafe\u{301}"));
        assert_eq!(fold_name("STRASSE"), fold_name("Stra\u{df}e"));
        assert_ne!(fold_name("alice"), fold_name("alicf"));
        assert_ne!(fold_name("alice"), fold_name("alice "));
    }
}
