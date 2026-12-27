//! An admin's environment, driven only through the command line code path: a config file,
//! a state directory, a storage root and a CA directory, all inside a temporary directory.

use std::{
    io::Cursor,
    path::{Path, PathBuf},
};

use burrow_pki::fingerprint;
use burrow_server::{
    cli::{Cli, execute},
    config::Config,
};
use clap::Parser;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SignatureAlgorithm};
use rustls::pki_types::{CertificateDer, pem::PemObject};

use super::Identity;

pub struct AdminEnv {
    pub dir: tempfile::TempDir,
    pub config_path: PathBuf,
    pub ca_dir: PathBuf,
    pub pki_dir: PathBuf,
    pub storage_root: PathBuf,
    pub registry_path: PathBuf,
}

impl AdminEnv {
    pub fn new() -> Self {
        // Every mode the commands set must be explicit, not an accident of the usual umask.
        super::strict_umask();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let state = root.join("state");
        let pki_dir = root.join("pki");
        let storage_root = root.join("storage");
        for path in [&state, &pki_dir, &storage_root] {
            std::fs::create_dir(path).unwrap();
        }
        let ca_dir = root.join("ca");
        let registry_path = state.join("registry.sqlite");
        let text = format!(
            "listen = \"127.0.0.1:0\"\nserver_cert = {:?}\nserver_key = {:?}\nca_cert = {:?}\ndatabase = {:?}\nstorage_root = {:?}\n",
            pki_dir.join("server.pem"),
            pki_dir.join("server.key"),
            ca_dir.join("ca.pem"),
            registry_path,
            storage_root
        );
        let config_path = root.join("burrow.toml");
        std::fs::write(&config_path, text).unwrap();
        Self {
            dir,
            config_path,
            ca_dir,
            pki_dir,
            storage_root,
            registry_path,
        }
    }

    pub fn config(&self) -> Config {
        Config::load(&self.config_path).unwrap()
    }

    /// Run a command as the binary would, with `{config}`, `{ca}` and `{pki}` replaced by this
    /// environment's paths. Standard input is never a terminal here, so no prompt can hang.
    /// Returns what the command printed, or its error message.
    pub fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut argv = vec!["burrow-server".to_owned()];
        for arg in args {
            argv.push(
                arg.replace("{config}", self.config_path.to_str().unwrap())
                    .replace("{ca}", self.ca_dir.to_str().unwrap())
                    .replace("{pki}", self.pki_dir.to_str().unwrap()),
            );
        }
        let cli = Cli::try_parse_from(argv).map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        execute(cli.command, &mut out, &mut Cursor::new(Vec::new()), false)
            .map_err(|err| err.to_string())?;
        Ok(String::from_utf8(out).unwrap())
    }

    pub fn run_ok(&self, args: &[&str]) -> String {
        self.run(args)
            .unwrap_or_else(|err| panic!("{args:?} failed: {err}"))
    }

    /// `init`, `ca init` and `ca issue-server` for `localhost` and `127.0.0.1`.
    pub fn bootstrap(&self) {
        self.run_ok(&["init", "--config", "{config}"]);
        self.run_ok(&["ca", "init", "--dir", "{ca}"]);
        self.run_ok(&[
            "ca",
            "issue-server",
            "--ca-dir",
            "{ca}",
            "--san",
            "localhost",
            "--san",
            "127.0.0.1",
            "--out",
            "{pki}",
        ]);
    }

    /// Create a user whose share is a fresh folder `<storage_root>/<name>`.
    pub fn add_user(&self, name: &str) -> PathBuf {
        let share = self.storage_root.join(name);
        std::fs::create_dir(&share).unwrap();
        self.run_ok(&["users", "add", "--config", "{config}", "--name", name]);
        share
    }

    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(self.ca_dir.join("ca.pem")).unwrap()
    }

    /// A device's key and CSR, as an app would make them: the key never leaves the "device".
    pub fn new_device_key() -> (KeyPair, String, String) {
        Self::new_device_key_for(&PKCS_ECDSA_P256_SHA256)
    }

    pub fn new_device_key_for(alg: &'static SignatureAlgorithm) -> (KeyPair, String, String) {
        let key = KeyPair::generate_for(alg).unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let shown = burrow_pki::csr_key_fingerprint(&csr).unwrap();
        (key, csr, shown)
    }

    pub fn write_csr(&self, name: &str, csr: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, csr).unwrap();
        path
    }

    /// Enroll a new device for `user` through `enroll sign`, and return what the device holds.
    pub fn enroll(&self, user: &str, label: &str) -> Identity {
        self.enroll_with(user, label, Self::new_device_key())
    }

    pub fn enroll_with(
        &self,
        user: &str,
        label: &str,
        (key, csr, shown): (KeyPair, String, String),
    ) -> Identity {
        let csr_path = self.write_csr(&format!("{label}.csr"), &csr);
        let bundle = self.dir.path().join(format!("{label}.pem"));
        self.run_ok(&[
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            "{ca}",
            "--csr",
            csr_path.to_str().unwrap(),
            "--user",
            user,
            "--label",
            label,
            "--out",
            bundle.to_str().unwrap(),
            "--confirm-key-fingerprint",
            &shown,
        ]);
        identity_from_bundle(&bundle, &key)
    }
}

pub fn identity_from_bundle(bundle: &Path, key: &KeyPair) -> Identity {
    let leaf = CertificateDer::pem_file_iter(bundle)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    Identity {
        fingerprint: fingerprint(&leaf),
        cert_pem: std::fs::read_to_string(bundle).unwrap(),
        cert: leaf,
        key: key.serialize_der(),
        key_pem: key.serialize_pem(),
    }
}
