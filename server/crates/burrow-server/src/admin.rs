//! What the administration commands do. The command line (`cli`) parses arguments and prints;
//! everything that touches the registry, the CA or a share lives here.
//!
//! Only these commands ever read the CA private key; `serve` never does.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use burrow_pki::{Authority, NewCa, csr_key_fingerprint, fingerprint, sanitize_label};

use crate::{
    BoxError,
    config::Config,
    names::{fold_name, normalize_name, validate_user_name},
    registry::{DeviceRecord, Registry, UserRecord, unix_now},
    share_marker::{MARKER_FILE_NAME, write_share_marker},
    tls::load_ca_cert,
};

const CA_CERT_FILE: &str = "ca.pem";
const CA_KEY_FILE: &str = "ca.key";
const SERVER_CERT_FILE: &str = "server.pem";
const SERVER_KEY_FILE: &str = "server.key";

const PRIVATE_FILE_MODE: u32 = 0o600;
const PUBLIC_FILE_MODE: u32 = 0o644;
/// The enrollment bundle holds no secret; the group may read it so an admin account can hand it out.
const BUNDLE_MODE: u32 = 0o640;

/// A request file is a few hundred bytes; refuse anything absurd before parsing.
const MAX_CSR_BYTES: u64 = 16 * 1024;

fn registry(config: &Config) -> Result<Registry, BoxError> {
    let registry = Registry::new(config.database.clone());
    registry.require_existing()?;
    Ok(registry)
}

// ------------------------------------------------------------------ files

/// Create a new file with exactly `mode` (the umask cannot widen or narrow it). Never overwrites.
fn write_new(path: &Path, content: &str, mode: u32) -> Result<(), BoxError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => {
                format!(
                    "{} already exists; refusing to overwrite it",
                    path.display()
                )
            }
            _ => format!("cannot create {}: {err}", path.display()),
        })?;
    let written = file
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(content.as_bytes()));
    if let Err(err) = written {
        // The file is ours (created just above), so removing it cannot hurt anybody.
        let _ = fs::remove_file(path);
        return Err(format!("cannot write {}: {err}", path.display()).into());
    }
    Ok(())
}

/// A directory for secrets: created private when missing, used as it is otherwise.
fn ensure_dir(dir: &Path) -> Result<(), BoxError> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(format!("{} is not a directory", dir.display()).into());
        }
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|err| format!("cannot create {}: {err}", dir.display()).into())
}

/// Refuse to start writing when any of the files is already there.
fn require_absent(paths: &[&Path]) -> Result<(), BoxError> {
    match paths.iter().find(|path| fs::symlink_metadata(path).is_ok()) {
        Some(path) => Err(format!(
            "{} already exists; refusing to overwrite it",
            path.display()
        )
        .into()),
        None => Ok(()),
    }
}

/// Write a key then its certificate; a failure leaves neither behind.
fn write_key_and_cert(dir: &Path, key: (&str, &str), cert: (&str, &str)) -> Result<(), BoxError> {
    let (key_name, key_pem) = key;
    let (cert_name, cert_pem) = cert;
    let key_path = dir.join(key_name);
    let cert_path = dir.join(cert_name);
    require_absent(&[&key_path, &cert_path])?;
    write_new(&key_path, key_pem, PRIVATE_FILE_MODE)?;
    write_new(&cert_path, cert_pem, PUBLIC_FILE_MODE).inspect_err(|_| {
        let _ = fs::remove_file(&key_path);
    })
}

/// Read a PEM private key file, refusing one that group or others can access.
fn read_private_text(path: &Path) -> Result<String, BoxError> {
    let shown = path.display();
    let mut file =
        fs::File::open(path).map_err(|err| format!("cannot read private key {shown}: {err}"))?;
    let mode = file
        .metadata()
        .map_err(|err| format!("cannot read private key {shown}: {err}"))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "private key {shown} is accessible by group or others (mode {:03o}); run `chmod 600 {shown}`",
            mode & 0o777
        )
        .into());
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|err| format!("cannot read private key {shown}: {err}"))?;
    Ok(text)
}

fn load_authority(ca_dir: &Path) -> Result<Authority, BoxError> {
    let cert = fs::read_to_string(ca_dir.join(CA_CERT_FILE))
        .map_err(|err| format!("cannot read {}: {err}", ca_dir.join(CA_CERT_FILE).display()))?;
    let key = read_private_text(&ca_dir.join(CA_KEY_FILE))?;
    Ok(Authority::from_pem(&cert, &key)?)
}

// ------------------------------------------------------------------ init and CA

/// Create the registry database. This is the only thing `init` does.
///
/// # Errors
///
/// Fails when the registry already exists or cannot be created safely.
pub fn init(config: &Config) -> Result<(), BoxError> {
    if fs::symlink_metadata(&config.database).is_ok() {
        return Err(format!(
            "registry {} already exists; refusing to touch it",
            config.database.display()
        )
        .into());
    }
    Registry::new(config.database.clone()).migrate()?;
    Ok(())
}

/// Create the certificate authority in `dir`; returns its certificate fingerprint.
///
/// # Errors
///
/// Fails when a CA is already there or the files cannot be written.
pub fn ca_init(dir: &Path) -> Result<String, BoxError> {
    ensure_dir(dir)?;
    let ca = NewCa::create()?;
    write_key_and_cert(
        dir,
        (CA_KEY_FILE, &ca.key_pem),
        (CA_CERT_FILE, &ca.cert_pem),
    )?;
    Ok(Authority::from_pem(&ca.cert_pem, &ca.key_pem)?.fingerprint())
}

/// Issue the server certificate for `names` into `out`.
///
/// # Errors
///
/// Fails when the CA cannot be loaded, a name is invalid or the files already exist.
pub fn issue_server(ca_dir: &Path, names: &[String], out: &Path) -> Result<(), BoxError> {
    let authority = load_authority(ca_dir)?;
    let server = authority.issue_server(names)?;
    ensure_dir(out)?;
    write_key_and_cert(
        out,
        (SERVER_KEY_FILE, &server.key_pem),
        (SERVER_CERT_FILE, &server.cert_pem),
    )
}

// ------------------------------------------------------------------ users

fn find_user(registry: &Registry, name: &str) -> Result<UserRecord, BoxError> {
    let wanted = fold_name(name);
    registry
        .list_users()?
        .into_iter()
        .find(|user| fold_name(&user.name) == wanted)
        .ok_or_else(|| "no such user".into())
}

fn is_inside(path: &Path, other: &Path) -> bool {
    path.starts_with(other) || other.starts_with(path)
}

/// Create a user and set up their share. Returns the stored name and canonical share path.
///
/// The share must exist and be a directory; its canonical path (symlinks resolved) must not
/// contain or sit inside another user's share. The marker is written and the user inserted in
/// one transaction, so a failure of either leaves neither behind.
///
/// # Errors
///
/// Fails on an unsafe or taken name, an unusable or overlapping share, or a write failure.
pub fn users_add(
    config: &Config,
    name: &str,
    share: Option<&Path>,
) -> Result<(String, PathBuf), BoxError> {
    let name = normalize_name(name);
    validate_user_name(&name)?;
    let registry = registry(config)?;
    let requested = share.map_or_else(|| config.storage_root.join(&name), Path::to_path_buf);
    let share = fs::canonicalize(&requested).map_err(|err| {
        format!(
            "share {} is not usable ({err}); create it, or mount it, first",
            requested.display()
        )
    })?;
    if !share.is_dir() {
        return Err(format!("share {} is not a directory", share.display()).into());
    }
    let share_text = share
        .to_str()
        .ok_or("the share path is not valid UTF-8")?
        .to_owned();

    let wanted = fold_name(&name);
    let mut marker_written = false;
    let added = registry.add_user(
        &name,
        &share_text,
        |existing| {
            if existing.iter().any(|user| fold_name(&user.name) == wanted) {
                return Err("a user with that name already exists (names are compared ignoring case and Unicode normalization)".to_owned());
            }
            if existing
                .iter()
                .any(|user| is_inside(&share, Path::new(&user.share_path)))
            {
                return Err("the share contains, or is inside, another user's share".to_owned());
            }
            Ok(())
        },
        |id| {
            write_share_marker(&share, id).map_err(|err| match err.kind() {
                io::ErrorKind::AlreadyExists => io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{MARKER_FILE_NAME} already exists in the share (another user or an earlier install); remove it first if it is stale"
                    ),
                ),
                _ => err,
            })?;
            marker_written = true;
            Ok(())
        },
    );
    match added {
        Ok(_) => Ok((name, share)),
        Err(err) => {
            // Only a marker this call wrote may be removed.
            if marker_written {
                let _ = fs::remove_file(share.join(MARKER_FILE_NAME));
            }
            Err(Box::new(err))
        }
    }
}

/// All users, oldest first.
///
/// # Errors
///
/// Fails when the registry is missing or unreadable.
pub fn users_list(config: &Config) -> Result<Vec<UserRecord>, BoxError> {
    Ok(registry(config)?.list_users()?)
}

/// Disable a user and so all of their devices, effective at once. Returns false if already disabled.
///
/// # Errors
///
/// Fails when the user does not exist or the registry cannot be written.
pub fn users_disable(config: &Config, name: &str) -> Result<bool, BoxError> {
    let registry = registry(config)?;
    let user = find_user(&registry, name)?;
    if user.disabled_at.is_some() {
        return Ok(false);
    }
    registry.disable_user(user.id, unix_now())?;
    Ok(true)
}

// ------------------------------------------------------------------ enrollment

/// A validated enrollment, ready to sign once the admin has confirmed the key.
pub struct Enrollment {
    registry: Registry,
    authority: Authority,
    csr_pem: String,
    user: UserRecord,
    label: String,
    key_fingerprint: String,
}

/// What a successful enrollment produced.
pub struct Enrolled {
    pub device_fingerprint: String,
    pub expires_at: i64,
}

impl Enrollment {
    /// Check everything that can be checked before the admin is asked to confirm the key.
    ///
    /// # Errors
    ///
    /// Fails on an unreadable or invalid request, a non-P-256 key, an unknown or disabled user,
    /// an unusable label, or a CA that is not the one the server trusts.
    pub fn prepare(
        config: &Config,
        ca_dir: &Path,
        csr_file: &Path,
        user: &str,
        label: &str,
    ) -> Result<Self, BoxError> {
        let registry = registry(config)?;
        let user = find_user(&registry, user)?;
        if user.disabled_at.is_some() {
            return Err("that user is disabled".into());
        }
        let label = sanitize_label(label)?;
        let csr_pem = read_csr(csr_file)?;
        let key_fingerprint = csr_key_fingerprint(&csr_pem)?;
        let authority = load_authority(ca_dir)?;
        if fingerprint(&load_ca_cert(&config.ca_cert)?) != authority.fingerprint() {
            return Err(
                "the CA in --ca-dir is not the CA in the config's ca_cert: the server would not trust the certificate"
                    .into(),
            );
        }
        Ok(Self {
            registry,
            authority,
            csr_pem,
            user,
            label,
            key_fingerprint,
        })
    }

    /// SHA-256 of the request's public key: what the device shows and the admin must confirm.
    #[must_use]
    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Issue the certificate, write the bundle (leaf then CA, no secret) and register the device.
    ///
    /// The bundle is written first: a registered device without a certificate in anyone's hands
    /// would be useless, while a certificate that is not registered is refused by the server anyway.
    ///
    /// # Errors
    ///
    /// Fails when the bundle already exists or cannot be written, or the registry rejects the device.
    pub fn sign(&self, out: &Path) -> Result<Enrolled, BoxError> {
        let issued = self.authority.issue_client(&self.csr_pem, &self.label)?;
        let bundle = format!("{}{}", issued.cert_pem, self.authority.cert_pem());
        write_new(out, &bundle, BUNDLE_MODE)?;
        let device_fingerprint = fingerprint(&issued.cert_der);
        if let Err(err) = self.registry.insert_device(
            &device_fingerprint,
            self.user.id,
            &self.label,
            issued.issued_at,
            issued.expires_at,
        ) {
            let _ = fs::remove_file(out);
            return Err(err.into());
        }
        Ok(Enrolled {
            device_fingerprint,
            expires_at: issued.expires_at,
        })
    }
}

fn read_csr(path: &Path) -> Result<String, BoxError> {
    let file =
        fs::File::open(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let mut text = String::new();
    file.take(MAX_CSR_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    if text.len() as u64 > MAX_CSR_BYTES {
        return Err(format!(
            "{} is too large to be a certificate request",
            path.display()
        )
        .into());
    }
    Ok(text)
}

// ------------------------------------------------------------------ devices

/// Devices of one user (by name) or of everybody.
///
/// # Errors
///
/// Fails when the user does not exist or the registry is unreadable.
pub fn devices_list(config: &Config, user: Option<&str>) -> Result<Vec<DeviceRecord>, BoxError> {
    let registry = registry(config)?;
    let user_id = user
        .map(|name| find_user(&registry, name))
        .transpose()?
        .map(|u| u.id);
    Ok(registry.list_devices(user_id)?)
}

/// Revoke a device, effective at once. Revoking twice is harmless.
///
/// # Errors
///
/// Fails on a malformed fingerprint or an unknown device.
pub fn devices_revoke(config: &Config, fingerprint: &str) -> Result<(), BoxError> {
    let fingerprint = fingerprint.trim().to_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the fingerprint must be 64 hexadecimal characters (SHA-256)".into());
    }
    if !registry(config)?.revoke_device(&fingerprint, unix_now())? {
        return Err("no such device".into());
    }
    Ok(())
}
