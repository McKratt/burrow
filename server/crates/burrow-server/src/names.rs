//! Safe names. A name is never rewritten: one that is not a safe single path component is
//! refused. User names (which become folder names) and photo file names follow the very same
//! rules, checked by one function, and differ only in their length limit. The rules never
//! depend on what the underlying file system allows.

use std::fmt;

use unicode_normalization::UnicodeNormalization;

/// Longest user name, in bytes.
pub const MAX_USER_NAME_BYTES: usize = 64;

/// Longest accepted file name, in bytes. Leaves room under the usual 255-byte
/// limit for the ` (n)` suffix added on a collision.
pub const MAX_FILE_NAME_BYTES: usize = 240;

/// Largest collision counter: ` (999)` adds six bytes, so a name stays below 255 bytes.
pub const MAX_SUFFIX: u32 = 999;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong,
    ForbiddenCharacter,
    DotName,
    LeadingDot,
    TrailingDotOrSpace,
    Reserved,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "name is empty",
            Self::TooLong => "name is too long",
            Self::ForbiddenCharacter => "name contains a forbidden character",
            Self::DotName => "name is a dot name",
            Self::LeadingDot => "name starts with a dot",
            Self::TrailingDotOrSpace => "name ends with a dot or a space",
            Self::Reserved => "name is reserved",
        })
    }
}

impl std::error::Error for NameError {}

/// Check a user name (at most [`MAX_USER_NAME_BYTES`] bytes) against the safe-name rules.
///
/// # Errors
///
/// Fails with the first rule the name breaks.
pub fn validate_user_name(name: &str) -> Result<(), NameError> {
    validate_name(name, MAX_USER_NAME_BYTES)
}

/// Check a file name (at most [`MAX_FILE_NAME_BYTES`] bytes) against the safe-name rules.
///
/// # Errors
///
/// Fails with the first rule the name breaks.
pub fn validate_file_name(name: &str) -> Result<(), NameError> {
    validate_name(name, MAX_FILE_NAME_BYTES)
}

/// The shared safe-name rules with a caller-chosen length limit in bytes: not empty; no `/`,
/// `\`, NUL, control character or Unicode format character (category Cf: zero-width and
/// direction-override characters that make two names look alike); not `.` or `..`; no leading
/// dot; no trailing dot or space; none of `: * ? " < > |`; and not a reserved Windows device
/// name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, also with the superscript
/// digits `¹ ² ³`), judged on the text before the first dot, in any case.
///
/// # Errors
///
/// Fails with the first rule the name breaks.
pub fn validate_name(name: &str, max_bytes: usize) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > max_bytes {
        return Err(NameError::TooLong);
    }
    if name.chars().any(|c| {
        c.is_control()
            || burrow_pki::is_format_character(c)
            || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        return Err(NameError::ForbiddenCharacter);
    }
    if name == "." || name == ".." {
        return Err(NameError::DotName);
    }
    if name.starts_with('.') {
        return Err(NameError::LeadingDot);
    }
    if name.ends_with(['.', ' ']) {
        return Err(NameError::TrailingDotOrSpace);
    }
    if is_reserved_device_name(name) {
        return Err(NameError::Reserved);
    }
    Ok(())
}

/// Windows treats everything before the first dot (minus trailing spaces) as the device name,
/// so `con`, `NUL.txt`, `COM1.tar.gz` and `COM².txt` are all reserved.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|rest| {
                let mut chars = rest.chars();
                matches!(
                    (chars.next(), chars.next()),
                    (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
                )
            })
}

/// The name with ` (n)` inserted before the last extension, or appended when
/// there is none: `a.tar.gz` becomes `a.tar (2).gz` and `photo` becomes `photo (2)`.
#[must_use]
pub fn with_suffix(name: &str, n: u32) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        _ => format!("{name} ({n})"),
    }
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

    fn reason(name: &str) -> Option<NameError> {
        validate_file_name(name).err()
    }

    #[test]
    fn ordinary_names_are_accepted() {
        for name in [
            "IMG_0001.jpg",
            "a",
            "photo (2).heic",
            "été 2024.png",
            "日本語.jpg",
            "李雷",
            "Bob Smith",
            "marie-claire",
            "with space.jpg",
            "CONSOLE.txt",
            "COM10.jpg",
            "COM0.jpg",
            "LPT.txt",
            "aux1",
            "nully",
            "a..b",
            "a.b",
            "100%.jpg",
        ] {
            assert_eq!(validate_file_name(name), Ok(()), "{name:?}");
            assert_eq!(validate_user_name(name), Ok(()), "{name:?}");
        }
    }

    #[test]
    fn empty_and_dot_names_are_refused() {
        assert_eq!(reason(""), Some(NameError::Empty));
        assert_eq!(reason("."), Some(NameError::DotName));
        assert_eq!(reason(".."), Some(NameError::DotName));
        assert_eq!(reason("..."), Some(NameError::LeadingDot));
    }

    #[test]
    fn separators_nul_and_control_characters_are_refused() {
        for name in [
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\tb",
            "a\x1bb",
            "\u{1b}[0m",
            "a\x7fb",
            "a\u{85}b",
            "/",
            "..\\x",
            "../x",
        ] {
            assert_eq!(
                reason(name),
                Some(NameError::ForbiddenCharacter),
                "{name:?}"
            );
        }
    }

    #[test]
    fn windows_unsafe_characters_are_refused() {
        for c in [':', '*', '?', '"', '<', '>', '|'] {
            let name = format!("a{c}b.jpg");
            assert_eq!(
                reason(&name),
                Some(NameError::ForbiddenCharacter),
                "{name:?}"
            );
        }
    }

    #[test]
    fn unicode_format_characters_are_refused_anywhere_in_a_name() {
        for c in [
            '\u{ad}',    // soft hyphen
            '\u{200b}',  // zero-width space
            '\u{200c}',  // zero-width non-joiner
            '\u{200d}',  // zero-width joiner
            '\u{200e}',  // left-to-right mark
            '\u{202e}',  // right-to-left override
            '\u{2060}',  // word joiner
            '\u{2066}',  // left-to-right isolate
            '\u{feff}',  // byte order mark
            '\u{61c}',   // Arabic letter mark
            '\u{110bd}', // Kaithi number sign
            '\u{e0001}', // language tag
            '\u{e0041}', // tag latin capital letter a
        ] {
            for name in [format!("a{c}b"), format!("{c}ab"), format!("ab{c}")] {
                assert_eq!(
                    reason(&name),
                    Some(NameError::ForbiddenCharacter),
                    "{name:?}"
                );
                assert!(validate_user_name(&name).is_err(), "{name:?}");
            }
        }
        // Neighbouring characters that are not format characters stay fine.
        for c in [
            '\u{ac}', '\u{ae}', '\u{200a}', '\u{2065}', '\u{2070}', '\u{fefe}',
        ] {
            assert_eq!(validate_file_name(&format!("a{c}b")), Ok(()), "{c:?}");
        }
    }

    #[test]
    fn leading_dots_and_trailing_dots_or_spaces_are_refused() {
        assert_eq!(reason(".hidden"), Some(NameError::LeadingDot));
        assert_eq!(reason(".burrow-tmp"), Some(NameError::LeadingDot));
        assert_eq!(reason(".burrow-share"), Some(NameError::LeadingDot));
        assert_eq!(reason("a."), Some(NameError::TrailingDotOrSpace));
        assert_eq!(reason("a "), Some(NameError::TrailingDotOrSpace));
        assert_eq!(reason("a.jpg "), Some(NameError::TrailingDotOrSpace));
    }

    #[test]
    fn reserved_windows_names_are_refused_with_or_without_extension_and_in_any_case() {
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
                format!("{name} "),
                format!("{name} .txt"),
            ] {
                assert!(validate_user_name(&form).is_err(), "{form:?}");
                assert!(validate_file_name(&form).is_err(), "{form:?}");
            }
        }
        assert_eq!(reason("Com3.jpg"), Some(NameError::Reserved));
    }

    #[test]
    fn superscript_digits_make_a_device_name_too() {
        for name in [
            "COM\u{b9}",
            "COM\u{b2}",
            "COM\u{b3}",
            "LPT\u{b9}",
            "LPT\u{b2}",
            "LPT\u{b3}",
            "com\u{b2}.txt",
            "lpt\u{b3}.tar.gz",
            "COM\u{b9} .txt",
        ] {
            assert_eq!(reason(name), Some(NameError::Reserved), "{name:?}");
            assert!(validate_user_name(name).is_err(), "{name:?}");
        }
        // Other superscripts and longer names are not device names.
        for name in ["COM\u{2074}", "COM\u{b9}\u{b9}", "COM\u{b2}x", "LPT\u{b9}0"] {
            assert_eq!(validate_file_name(name), Ok(()), "{name:?}");
        }
    }

    #[test]
    fn user_names_and_file_names_differ_only_in_their_length_limit() {
        let longest_user = "a".repeat(MAX_USER_NAME_BYTES);
        assert_eq!(validate_user_name(&longest_user), Ok(()));
        assert_eq!(
            validate_user_name(&format!("{longest_user}a")),
            Err(NameError::TooLong)
        );
        // 33 two-byte characters are 66 bytes.
        assert_eq!(validate_user_name(&"é".repeat(33)), Err(NameError::TooLong));
        assert_eq!(validate_user_name(&"é".repeat(32)), Ok(()));
        // The same 65 bytes are fine as a file name.
        assert_eq!(validate_file_name(&format!("{longest_user}a")), Ok(()));
    }

    #[test]
    fn the_file_name_limit_counts_bytes() {
        let longest = format!("{}.jpg", "a".repeat(MAX_FILE_NAME_BYTES - 4));
        assert_eq!(longest.len(), MAX_FILE_NAME_BYTES);
        assert_eq!(validate_file_name(&longest), Ok(()));
        assert_eq!(
            validate_file_name(&format!("a{longest}")),
            Err(NameError::TooLong)
        );
        // 121 two-byte characters are 242 bytes although only 121 characters.
        assert_eq!(
            validate_file_name(&"é".repeat(121)),
            Err(NameError::TooLong)
        );
        assert_eq!(validate_name("abcd", 3), Err(NameError::TooLong));
        assert_eq!(validate_name("abc", 3), Ok(()));
    }

    #[test]
    fn suffix_goes_before_the_last_extension() {
        assert_eq!(with_suffix("a.jpg", 2), "a (2).jpg");
        assert_eq!(with_suffix("a.tar.gz", 3), "a.tar (3).gz");
        assert_eq!(with_suffix("photo", 2), "photo (2)");
        assert_eq!(with_suffix("a b.HEIC", 12), "a b (12).HEIC");
    }

    #[test]
    fn a_suffixed_name_is_still_a_valid_name_within_filesystem_limits() {
        let longest = "a".repeat(MAX_FILE_NAME_BYTES);
        let suffixed = with_suffix(&longest, MAX_SUFFIX);
        assert!(suffixed.len() <= 255, "{}", suffixed.len());
        assert_eq!(validate_name(&suffixed, 255), Ok(()));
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

    #[test]
    fn errors_describe_themselves() {
        for error in [
            NameError::Empty,
            NameError::TooLong,
            NameError::ForbiddenCharacter,
            NameError::DotName,
            NameError::LeadingDot,
            NameError::TrailingDotOrSpace,
            NameError::Reserved,
        ] {
            assert!(error.to_string().starts_with("name "), "{error:?}");
        }
    }
}
