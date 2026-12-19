//! The rules a name must follow to be kept exactly as given.
//!
//! Names are never rewritten: a name that is not a safe single path component is
//! refused. The rules are the same on every share, so behavior never depends on
//! what the underlying file system allows.

use std::fmt;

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

/// Check a file name against the safe-name rules.
///
/// # Errors
///
/// Fails with the first rule the name breaks.
pub fn validate_file_name(name: &str) -> Result<(), NameError> {
    validate_name(name, MAX_FILE_NAME_BYTES)
}

/// The shared safe-name rules with a caller-chosen length limit in bytes:
/// not empty; no `/`, `\`, NUL or control character; not `.` or `..`; no leading
/// dot; no trailing dot or space; none of `: * ? " < > |`; not a reserved Windows
/// device name (with or without an extension).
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
        c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        return Err(NameError::ForbiddenCharacter);
    }
    if name == "." || name == ".." {
        return Err(NameError::DotName);
    }
    if name.starts_with('.') {
        return Err(NameError::LeadingDot);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(NameError::TrailingDotOrSpace);
    }
    if is_reserved_device_name(name) {
        return Err(NameError::Reserved);
    }
    Ok(())
}

/// Windows treats everything before the first dot as the device name, so
/// `con`, `NUL.txt` and `COM1.tar.gz` are all reserved.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|digit| matches!(digit.as_bytes(), [b'1'..=b'9']))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_are_accepted() {
        for name in [
            "IMG_0001.jpg",
            "a",
            "photo (2).heic",
            "été 2024.png",
            "日本語.jpg",
            "with space.jpg",
            "CONSOLE.txt",
            "COM10.jpg",
            "COM0.jpg",
            "LPT.txt",
            "a..b",
            "100%.jpg",
        ] {
            assert_eq!(validate_file_name(name), Ok(()), "{name:?}");
        }
    }

    #[test]
    fn empty_and_dot_names_are_refused() {
        assert_eq!(validate_file_name(""), Err(NameError::Empty));
        assert_eq!(validate_file_name("."), Err(NameError::DotName));
        assert_eq!(validate_file_name(".."), Err(NameError::DotName));
    }

    #[test]
    fn separators_nul_and_control_characters_are_refused() {
        for name in [
            "a/b", "a\\b", "a\0b", "a\nb", "a\tb", "a\x1bb", "a\x7fb", "a\u{85}b", "/", "..\\x",
            "../x",
        ] {
            assert_eq!(
                validate_file_name(name),
                Err(NameError::ForbiddenCharacter),
                "{name:?}"
            );
        }
    }

    #[test]
    fn windows_unsafe_characters_are_refused() {
        for c in [':', '*', '?', '"', '<', '>', '|'] {
            let name = format!("a{c}b.jpg");
            assert_eq!(
                validate_file_name(&name),
                Err(NameError::ForbiddenCharacter),
                "{name:?}"
            );
        }
    }

    #[test]
    fn leading_dots_and_trailing_dots_or_spaces_are_refused() {
        assert_eq!(validate_file_name(".hidden"), Err(NameError::LeadingDot));
        assert_eq!(
            validate_file_name(".burrow-tmp"),
            Err(NameError::LeadingDot)
        );
        assert_eq!(
            validate_file_name(".burrow-share"),
            Err(NameError::LeadingDot)
        );
        assert_eq!(validate_file_name("a."), Err(NameError::TrailingDotOrSpace));
        assert_eq!(validate_file_name("a "), Err(NameError::TrailingDotOrSpace));
        assert_eq!(
            validate_file_name("a.jpg "),
            Err(NameError::TrailingDotOrSpace)
        );
    }

    #[test]
    fn reserved_windows_names_are_refused_with_or_without_extension() {
        for name in [
            "CON",
            "con",
            "Prn",
            "AUX",
            "nul",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "CON.txt",
            "nul.tar.gz",
            "Com3.jpg",
        ] {
            assert_eq!(
                validate_file_name(name),
                Err(NameError::Reserved),
                "{name:?}"
            );
        }
    }

    #[test]
    fn the_length_limit_counts_bytes() {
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
