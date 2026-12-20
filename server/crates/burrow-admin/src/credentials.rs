//! The single admin account: PBKDF2-HMAC-SHA256 password hash in `admin-auth.json` (mode 0600).
//!
//! The initial password is printed once by `create` and never stored; only its salted hash is. While
//! `must_change` is set, the stored hash is that of the initial password, which is how `change`
//! refuses to keep it.

use std::{
    fmt, fs,
    io::{self, Read, Write},
    num::NonZeroU32,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use aws_lc_rs::{pbkdf2, rand};
use burrow_server::BoxError;
use serde::{Deserialize, Serialize};

/// The only account name.
pub const ADMIN_USER: &str = "admin";
const MIN_PASSWORD_CHARS: usize = 12;
const INITIAL_PASSWORD_CHARS: usize = 20;
const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
const FILE_MODE: u32 = 0o600;
/// The state file is a few hundred bytes; refuse anything absurd before parsing.
const MAX_FILE_BYTES: u64 = 4096;
// shortcut: the iteration count is a constant, not stored; raising it later needs a stored value.
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();

#[derive(Debug, PartialEq, Eq)]
pub enum PasswordError {
    TooShort,
    SameAsInitial,
    /// The new hash could not be saved; nothing changed.
    Storage(String),
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(
                f,
                "the password must have at least {MIN_PASSWORD_CHARS} characters"
            ),
            Self::SameAsInitial => write!(f, "the new password must differ from the initial one"),
            Self::Storage(err) => write!(f, "cannot save the password: {err}"),
        }
    }
}

impl std::error::Error for PasswordError {}

#[derive(Debug, Serialize, Deserialize)]
struct State {
    must_change: bool,
    salt: String,
    hash: String,
}

/// Small and cheap to clone: callers copy it out of their lock before running the slow hash.
#[derive(Clone, Debug)]
pub struct Credentials {
    must_change: bool,
    salt: [u8; SALT_LEN],
    hash: [u8; HASH_LEN],
}

impl Credentials {
    /// Write a fresh state file (never overwrites one) and return the initial password.
    pub fn create(path: &Path) -> Result<String, BoxError> {
        let password = random_password()?;
        let creds = Self::hashed(&password, true)?;
        write_state(path, &creds, false)?;
        Ok(password)
    }

    /// Read the state file; one that group or others can access is refused.
    pub fn load(path: &Path) -> Result<Self, BoxError> {
        let display = path.display();
        let file = fs::File::open(path).map_err(|err| format!("cannot open {display}: {err}"))?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 {
            return Err(
                format!("{display} must be a regular file with no group or other access").into(),
            );
        }
        let mut text = String::new();
        (&file)
            .take(MAX_FILE_BYTES)
            .read_to_string(&mut text)
            .map_err(|err| format!("cannot read {display}: {err}"))?;
        let state: State =
            serde_json::from_str(&text).map_err(|_| format!("{display} is not valid"))?;
        Ok(Self {
            must_change: state.must_change,
            salt: from_hex(&state.salt).ok_or("the salt in the credentials file is not valid")?,
            hash: from_hex(&state.hash).ok_or("the hash in the credentials file is not valid")?,
        })
    }

    /// The hash always runs, so the time does not tell a wrong user name from a wrong password.
    pub fn verify(&self, user: &str, password: &str) -> bool {
        let password_ok = self.password_matches(password);
        let user_ok = user.as_bytes() == ADMIN_USER.as_bytes();
        password_ok & user_ok
    }

    pub fn must_change(&self) -> bool {
        self.must_change
    }

    /// Replace the password and save it; on failure the current password stays in force.
    pub fn change(&mut self, path: &Path, new: &str) -> Result<(), PasswordError> {
        let updated = self.changed(new)?;
        updated.save(path)?;
        *self = updated;
        Ok(())
    }

    /// The credentials after a password change, checked and hashed but neither saved nor applied.
    /// Takes `&self` so a caller can run it on a copy, outside any lock.
    pub fn changed(&self, new: &str) -> Result<Self, PasswordError> {
        if new.chars().count() < MIN_PASSWORD_CHARS {
            return Err(PasswordError::TooShort);
        }
        if self.must_change && self.password_matches(new) {
            return Err(PasswordError::SameAsInitial);
        }
        Self::hashed(new, false).map_err(|err| PasswordError::Storage(err.to_string()))
    }

    /// Atomically replace the state file with these credentials.
    pub fn save(&self, path: &Path) -> Result<(), PasswordError> {
        write_state(path, self, true).map_err(|err| PasswordError::Storage(err.to_string()))
    }

    fn hashed(password: &str, must_change: bool) -> Result<Self, BoxError> {
        let mut salt = [0u8; SALT_LEN];
        rand::fill(&mut salt).map_err(|_| "the system random generator failed")?;
        let mut hash = [0u8; HASH_LEN];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &salt,
            password.as_bytes(),
            &mut hash,
        );
        Ok(Self {
            must_change,
            salt,
            hash,
        })
    }

    /// `pbkdf2::verify` compares in constant time.
    fn password_matches(&self, password: &str) -> bool {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &self.salt,
            password.as_bytes(),
            &self.hash,
        )
        .is_ok()
    }
}

/// 20 characters of `[A-Za-z0-9]`; bytes of 248 or more are skipped so every character is equally likely.
fn random_password() -> Result<String, BoxError> {
    let mut password = String::with_capacity(INITIAL_PASSWORD_CHARS);
    while password.len() < INITIAL_PASSWORD_CHARS {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes).map_err(|_| "the system random generator failed")?;
        for byte in bytes.into_iter().filter(|byte| *byte < 248) {
            if password.len() < INITIAL_PASSWORD_CHARS {
                password.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
            }
        }
    }
    Ok(password)
}

/// Write the state to a private temporary file next to `path`, then put it in place atomically:
/// `rename` when replacing, `hard_link` (which fails if `path` exists) when creating.
fn write_state(path: &Path, creds: &Credentials, replace: bool) -> Result<(), BoxError> {
    let state = State {
        must_change: creds.must_change,
        salt: to_hex(&creds.salt),
        hash: to_hex(&creds.hash),
    };
    let mut tmp: PathBuf = path.as_os_str().to_owned().into();
    tmp.as_mut_os_string().push(".tmp");
    match fs::remove_file(&tmp) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            return Err(format!("cannot remove {}: {err}", tmp.display()).into());
        }
        _ => {}
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&tmp)
        .map_err(|err| format!("cannot create {}: {err}", tmp.display()))?;
    let placed = file
        .set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .and_then(|()| file.write_all(serde_json::to_string(&state)?.as_bytes()))
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            if replace {
                fs::rename(&tmp, path)
            } else {
                fs::hard_link(&tmp, path).and_then(|()| fs::remove_file(&tmp))
            }
        });
    if let Err(err) = placed {
        // The temporary file is ours (created just above), so removing it cannot hurt anybody.
        let _ = fs::remove_file(&tmp);
        return Err(match err.kind() {
            io::ErrorKind::AlreadyExists => {
                format!(
                    "{} already exists; refusing to overwrite it",
                    path.display()
                )
            }
            _ => format!("cannot write {}: {err}", path.display()),
        }
        .into());
    }
    Ok(())
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_and_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin-auth.json");
        (dir, path)
    }

    #[test]
    fn initial_password_is_20_alphanumeric_characters() {
        let password = random_password().unwrap();
        assert_eq!(password.len(), 20);
        assert!(password.bytes().all(|byte| ALPHABET.contains(&byte)));
        assert_ne!(password, random_password().unwrap());
    }

    #[test]
    fn create_verify_and_never_overwrite() {
        let (_dir, path) = dir_and_path();
        let password = Credentials::create(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!fs::read_to_string(&path).unwrap().contains(&password));
        assert!(!path.with_extension("json.tmp").exists());

        let creds = Credentials::load(&path).unwrap();
        assert!(creds.must_change());
        assert!(creds.verify("admin", &password));
        assert!(!creds.verify("admin", "not the password"));
        assert!(!creds.verify("root", &password));

        let before = fs::read(&path).unwrap();
        let err = Credentials::create(&path).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn load_refuses_loose_modes_and_bad_content() {
        let (_dir, path) = dir_and_path();
        Credentials::create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Credentials::load(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Credentials::load(&path).is_ok());

        for bad in [
            "not json",
            r#"{"must_change":true,"salt":"zz","hash":"zz"}"#,
        ] {
            fs::write(&path, bad).unwrap();
            assert!(Credentials::load(&path).is_err(), "{bad}");
        }
        assert!(Credentials::load(&path.with_extension("missing")).is_err());
    }

    #[test]
    fn change_enforces_the_rules_and_persists() {
        let (_dir, path) = dir_and_path();
        let initial = Credentials::create(&path).unwrap();
        let mut creds = Credentials::load(&path).unwrap();

        assert_eq!(
            creds.change(&path, "elevenchars"),
            Err(PasswordError::TooShort)
        );
        assert_eq!(
            creds.change(&path, &initial),
            Err(PasswordError::SameAsInitial)
        );
        assert!(creds.must_change() && creds.verify("admin", &initial));

        creds.change(&path, "twelve chars").unwrap();
        assert!(!creds.must_change());
        assert!(creds.verify("admin", "twelve chars"));
        assert!(!creds.verify("admin", &initial));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(!path.with_extension("json.tmp").exists());

        let reloaded = Credentials::load(&path).unwrap();
        assert!(!reloaded.must_change());
        assert!(reloaded.verify("admin", "twelve chars"));
        assert!(!reloaded.verify("admin", &initial));
    }

    #[test]
    fn changed_leaves_the_original_alone_and_a_clone_verifies() {
        let (_dir, path) = dir_and_path();
        let initial = Credentials::create(&path).unwrap();
        let creds = Credentials::load(&path).unwrap();
        let copy = creds.clone();
        let updated = creds.changed("twelve chars").unwrap();
        assert!(creds.must_change() && creds.verify("admin", &initial));
        assert!(copy.verify("admin", &initial));
        assert!(!updated.must_change() && updated.verify("admin", "twelve chars"));
        assert_eq!(creds.changed("short").unwrap_err(), PasswordError::TooShort);
        assert_eq!(
            creds.changed(&initial).unwrap_err(),
            PasswordError::SameAsInitial
        );
        // Nothing is on disk until `save`.
        assert!(Credentials::load(&path).unwrap().must_change());
        updated.save(&path).unwrap();
        assert!(!Credentials::load(&path).unwrap().must_change());
    }

    #[test]
    fn a_failed_save_keeps_the_current_password() {
        let (dir, path) = dir_and_path();
        let initial = Credentials::create(&path).unwrap();
        let mut creds = Credentials::load(&path).unwrap();
        let missing = dir.path().join("missing").join("admin-auth.json");
        let err = creds.change(&missing, "twelve chars").unwrap_err();
        assert!(matches!(err, PasswordError::Storage(_)));
        assert!(err.to_string().contains("cannot save"));
        assert!(creds.must_change() && creds.verify("admin", &initial));
    }

    #[test]
    fn error_messages_and_hex_round_trip() {
        assert!(PasswordError::TooShort.to_string().contains("12"));
        assert!(PasswordError::SameAsInitial.to_string().contains("differ"));
        assert_eq!(from_hex::<2>(&to_hex(&[0xab, 0x01])), Some([0xab, 0x01]));
        assert_eq!(from_hex::<2>("abc"), None);
        assert_eq!(from_hex::<2>("é1"), None);
    }
}
