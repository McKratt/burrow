//! The admin commands, run through the same code path as the binary.

mod common;

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

use burrow_pki::fingerprint;
use burrow_server::{
    admin::Enrollment as PreparedEnrollment,
    registry::Registry,
    share_marker::MARKER_FILE_NAME,
    tls::{load_certs, load_private_key},
};
use common::admin_env::AdminEnv;
use common::{Client, blocking, client_config, start_server};
use rustls::pki_types::{CertificateDer, pem::PemObject};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The first 64-character lowercase hex word of some output.
fn hex64(text: &str) -> String {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .find(|word| word.len() == 64 && word.chars().all(|c| !c.is_ascii_uppercase()))
        .unwrap_or_else(|| panic!("no fingerprint in {text:?}"))
        .to_owned()
}

fn ready() -> AdminEnv {
    let env = AdminEnv::new();
    env.bootstrap();
    env
}

// ---------------------------------------------------------------- init

#[test]
fn init_creates_the_registry_and_nothing_else() {
    let env = AdminEnv::new();
    env.run_ok(&["init", "--config", "{config}"]);
    assert_eq!(mode(&env.registry_path), 0o600);
    let state: Vec<_> = fs::read_dir(env.registry_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        state.iter().all(|name| name.starts_with("registry.sqlite")),
        "{state:?}"
    );
    for untouched in [&env.pki_dir, &env.storage_root] {
        assert_eq!(fs::read_dir(untouched).unwrap().count(), 0);
    }
    assert!(!env.ca_dir.exists());
    assert!(
        Registry::new(env.registry_path.clone())
            .list_users()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn init_refuses_an_existing_registry_and_leaves_it_alone() {
    let env = ready();
    env.add_user("alice");
    let err = env.run(&["init", "--config", "{config}"]).unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(
        Registry::new(env.registry_path.clone())
            .list_users()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn init_refuses_a_directory_that_others_can_write_to() {
    let env = AdminEnv::new();
    let state = env.registry_path.parent().unwrap();
    fs::set_permissions(state, fs::Permissions::from_mode(0o777)).unwrap();
    let err = env.run(&["init", "--config", "{config}"]).unwrap_err();
    assert!(err.contains("writable"), "{err}");
    assert!(!env.registry_path.exists());
}

#[test]
fn every_admin_command_needs_init_first_and_never_creates_the_registry() {
    let env = AdminEnv::new();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    let csr = env.write_csr("x.csr", &AdminEnv::new_device_key().1);
    let csr = csr.to_str().unwrap();
    let never = env.dir.path().join("never-written");
    let never_text = never.to_str().unwrap();
    for args in [
        vec!["users", "add", "--config", "{config}", "--name", "alice"],
        vec!["users", "list", "--config", "{config}"],
        vec![
            "users", "disable", "--config", "{config}", "--name", "alice",
        ],
        vec!["devices", "list", "--config", "{config}"],
        vec![
            "devices",
            "revoke",
            "--config",
            "{config}",
            "--fingerprint",
            &"a".repeat(64),
        ],
        vec![
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            "{ca}",
            "--csr",
            csr,
            "--user",
            "alice",
            "--label",
            "p",
            "--out",
            never_text,
            "--confirm-key-fingerprint",
            "ab",
        ],
    ] {
        let err = env.run(&args).unwrap_err();
        assert!(err.contains("init"), "{args:?}: {err}");
    }
    assert!(!env.registry_path.exists());
    assert!(!never.exists());
}

// ---------------------------------------------------------------- certificate authority

#[test]
fn ca_init_writes_a_private_key_and_prints_the_certificate_fingerprint() {
    let env = AdminEnv::new();
    let out = env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    assert_eq!(mode(&env.ca_dir.join("ca.key")), 0o600);
    let cert = CertificateDer::from_pem_file(env.ca_dir.join("ca.pem")).unwrap();
    assert_eq!(hex64(&out), fingerprint(&cert));
    assert_eq!(
        mode(&env.ca_dir),
        0o700,
        "a directory made for the CA is private"
    );
    load_private_key(&env.ca_dir.join("ca.key")).unwrap();
}

#[test]
fn ca_init_never_overwrites_an_existing_ca() {
    let env = AdminEnv::new();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    let before = (
        fs::read(env.ca_dir.join("ca.pem")).unwrap(),
        fs::read(env.ca_dir.join("ca.key")).unwrap(),
    );
    let err = env.run(&["ca", "init", "--dir", "{ca}"]).unwrap_err();
    assert!(err.contains("already"), "{err}");
    assert_eq!(
        before,
        (
            fs::read(env.ca_dir.join("ca.pem")).unwrap(),
            fs::read(env.ca_dir.join("ca.key")).unwrap()
        )
    );

    // Either file alone is enough to refuse, and nothing is written.
    for existing in ["ca.pem", "ca.key"] {
        let other = if existing == "ca.pem" {
            "ca.key"
        } else {
            "ca.pem"
        };
        fs::remove_file(env.ca_dir.join(other)).unwrap();
        assert!(env.run(&["ca", "init", "--dir", "{ca}"]).is_err());
        assert!(
            !env.ca_dir.join(other).exists(),
            "{other} must not be created"
        );
        fs::remove_file(env.ca_dir.join(existing)).unwrap();
        env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    }
}

#[test]
fn a_secrets_directory_that_group_or_others_can_write_is_refused() {
    let env = AdminEnv::new();
    for unsafe_mode in [0o770, 0o707, 0o777] {
        fs::create_dir(&env.ca_dir).unwrap();
        fs::set_permissions(&env.ca_dir, fs::Permissions::from_mode(unsafe_mode)).unwrap();
        let err = env.run(&["ca", "init", "--dir", "{ca}"]).unwrap_err();
        assert!(err.contains("writable by group or others"), "{err}");
        assert_eq!(fs::read_dir(&env.ca_dir).unwrap().count(), 0);
        fs::remove_dir(&env.ca_dir).unwrap();
    }
    // A private directory that already exists is used as it is, and never made wider.
    fs::create_dir(&env.ca_dir).unwrap();
    fs::set_permissions(&env.ca_dir, fs::Permissions::from_mode(0o750)).unwrap();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    assert_eq!(mode(&env.ca_dir), 0o750);
    // The same rule protects the folder that receives the server's private key.
    fs::set_permissions(&env.pki_dir, fs::Permissions::from_mode(0o775)).unwrap();
    let err = env
        .run(&[
            "ca",
            "issue-server",
            "--ca-dir",
            "{ca}",
            "--san",
            "localhost",
            "--out",
            "{pki}",
        ])
        .unwrap_err();
    assert!(err.contains("writable by group or others"), "{err}");
    assert!(!env.pki_dir.join("server.key").exists());
}

#[test]
fn init_never_follows_a_link_left_where_the_registry_goes() {
    let env = AdminEnv::new();
    let elsewhere = env.dir.path().join("elsewhere.sqlite");
    symlink(&elsewhere, &env.registry_path).unwrap();
    let err = env.run(&["init", "--config", "{config}"]).unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    assert!(!elsewhere.exists(), "nothing may be created through a link");
}

#[test]
fn issue_server_writes_a_loadable_certificate_and_a_private_key() {
    let env = ready();
    assert_eq!(mode(&env.pki_dir.join("server.key")), 0o600);
    load_private_key(&env.pki_dir.join("server.key")).unwrap();
    assert_eq!(
        load_certs(&env.pki_dir.join("server.pem")).unwrap().len(),
        1
    );
}

#[test]
fn issue_server_needs_a_name_valid_names_and_never_overwrites() {
    let env = AdminEnv::new();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    let issue = |extra: &[&str]| {
        let mut args = vec!["ca", "issue-server", "--ca-dir", "{ca}", "--out", "{pki}"];
        args.extend_from_slice(extra);
        env.run(&args)
    };
    assert!(issue(&[]).is_err(), "at least one --san is required");
    assert!(issue(&["--san", "not a name"]).is_err());
    assert!(
        fs::read_dir(&env.pki_dir).unwrap().next().is_none(),
        "failures write nothing"
    );
    issue(&["--san", "burrow.example", "--san", "10.0.0.5"]).unwrap();
    let before = fs::read(env.pki_dir.join("server.key")).unwrap();
    let err = issue(&["--san", "burrow.example"]).unwrap_err();
    assert!(err.contains("already"), "{err}");
    assert_eq!(before, fs::read(env.pki_dir.join("server.key")).unwrap());
}

#[test]
fn the_ca_key_must_be_private_to_be_used() {
    let env = AdminEnv::new();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    fs::set_permissions(env.ca_dir.join("ca.key"), fs::Permissions::from_mode(0o644)).unwrap();
    let err = env
        .run(&[
            "ca",
            "issue-server",
            "--ca-dir",
            "{ca}",
            "--san",
            "localhost",
            "--out",
            "{pki}",
        ])
        .unwrap_err();
    assert!(err.contains("accessible by group or others"), "{err}");
    assert!(!env.pki_dir.join("server.key").exists());
}

// ---------------------------------------------------------------- users

fn registry_of(env: &AdminEnv) -> Registry {
    Registry::new(env.registry_path.clone())
}

#[test]
fn a_user_gets_the_default_share_and_a_marker_with_their_id() {
    let env = ready();
    let share = env.add_user("alice");
    let users = registry_of(&env).list_users().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(
        Path::new(&users[0].share_path),
        fs::canonicalize(&share).unwrap()
    );
    common::verify_marker(&share, users[0].id).unwrap();
    assert_eq!(mode(&share.join(MARKER_FILE_NAME)), 0o640);
}

#[test]
fn an_explicit_share_is_resolved_through_symlinks_and_stored_canonical() {
    let env = ready();
    let real = env.dir.path().join("nas-disk");
    fs::create_dir(&real).unwrap();
    let link = env.dir.path().join("link-to-nas");
    symlink(&real, &link).unwrap();
    env.run_ok(&[
        "users",
        "add",
        "--config",
        "{config}",
        "--name",
        "alice",
        "--share",
        link.to_str().unwrap(),
    ]);
    let user = &registry_of(&env).list_users().unwrap()[0];
    assert_eq!(
        Path::new(&user.share_path),
        fs::canonicalize(&real).unwrap()
    );
    common::verify_marker(&real, user.id).unwrap();
}

#[test]
fn a_share_must_exist_and_be_a_directory() {
    let env = ready();
    let err = env
        .run(&["users", "add", "--config", "{config}", "--name", "alice"])
        .unwrap_err();
    assert!(err.contains("share"), "{err}");
    let file = env.dir.path().join("a-file");
    fs::write(&file, "x").unwrap();
    let err = env
        .run(&[
            "users",
            "add",
            "--config",
            "{config}",
            "--name",
            "alice",
            "--share",
            file.to_str().unwrap(),
        ])
        .unwrap_err();
    assert!(err.contains("not a directory"), "{err}");
    assert!(registry_of(&env).list_users().unwrap().is_empty());
}

#[test]
fn unsafe_user_names_are_refused_before_any_path_is_built() {
    let env = ready();
    for name in [
        "",
        "..",
        "../escape",
        "a/b",
        ".hidden",
        "trailing.",
        "CON",
        "a:b",
        &"x".repeat(65),
    ] {
        let err = env
            .run(&["users", "add", "--config", "{config}", "--name", name])
            .unwrap_err();
        assert!(
            err.contains("invalid user name") || err.contains("required"),
            "{name:?}: {err}"
        );
    }
    assert!(registry_of(&env).list_users().unwrap().is_empty());
    assert_eq!(fs::read_dir(&env.storage_root).unwrap().count(), 0);
}

#[test]
fn user_names_are_unique_ignoring_case_and_unicode_normalization() {
    let env = ready();
    env.add_user("Alice");
    env.add_user("Caf\u{e9}");
    for (clash, share) in [
        ("alice", "s1"),
        ("ALICE", "s2"),
        ("cafe\u{301}", "s3"),
        ("CAF\u{c9}", "s4"),
    ] {
        let dir = env.dir.path().join(share);
        fs::create_dir(&dir).unwrap();
        let err = env
            .run(&[
                "users",
                "add",
                "--config",
                "{config}",
                "--name",
                clash,
                "--share",
                dir.to_str().unwrap(),
            ])
            .unwrap_err();
        assert!(err.contains("already exists"), "{clash:?}: {err}");
        assert!(
            !dir.join(MARKER_FILE_NAME).exists(),
            "no marker for a refused user"
        );
    }
    assert_eq!(registry_of(&env).list_users().unwrap().len(), 2);
}

#[test]
fn shares_that_contain_or_sit_inside_another_share_are_refused() {
    let env = ready();
    let outer = env.dir.path().join("outer");
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let add = |name: &str, share: &Path| {
        env.run(&[
            "users",
            "add",
            "--config",
            "{config}",
            "--name",
            name,
            "--share",
            share.to_str().unwrap(),
        ])
    };
    add("outer-user", &outer).unwrap();
    // The inner folder has no marker of its own: the nesting rule is what refuses.
    let err = add("inner-user", &inner).unwrap_err();
    assert!(err.contains("another user's share"), "{err}");
    assert!(!inner.join(MARKER_FILE_NAME).exists());
    // The same folder twice, and a folder reached through a symlink, are the same share.
    assert!(
        add("same", &outer)
            .unwrap_err()
            .contains("another user's share")
    );
    let alias = env.dir.path().join("alias");
    symlink(&outer, &alias).unwrap();
    assert!(
        add("aliased", &alias)
            .unwrap_err()
            .contains("another user's share")
    );

    // The other direction: an existing inner share, then a new share around it.
    let wide = env.dir.path().join("wide");
    let narrow = wide.join("narrow");
    fs::create_dir_all(&narrow).unwrap();
    add("narrow-user", &narrow).unwrap();
    assert!(
        add("wide-user", &wide)
            .unwrap_err()
            .contains("another user's share")
    );
    assert!(!wide.join(MARKER_FILE_NAME).exists());
    // Sibling folders whose names merely share a prefix are fine.
    let sibling = env.dir.path().join("outer2");
    fs::create_dir(&sibling).unwrap();
    add("sibling-user", &sibling).unwrap();
    assert_eq!(registry_of(&env).list_users().unwrap().len(), 3);
}

#[test]
fn a_share_that_cannot_be_opened_is_refused_and_no_user_is_left_behind() {
    if rustix::process::geteuid().is_root() {
        return; // root ignores permission bits
    }
    let env = ready();
    let share = env.storage_root.join("alice");
    fs::create_dir(&share).unwrap();
    fs::set_permissions(&share, fs::Permissions::from_mode(0o000)).unwrap();
    let err = env
        .run(&["users", "add", "--config", "{config}", "--name", "alice"])
        .unwrap_err();
    fs::set_permissions(&share, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(err.contains("not usable"), "{err}");
    assert!(registry_of(&env).list_users().unwrap().is_empty());
    assert!(!share.join(MARKER_FILE_NAME).exists());
}

#[test]
fn nesting_is_decided_by_folder_identity_not_by_the_text_of_the_stored_path() {
    let env = ready();
    let real = env.dir.path().join("real");
    let inner = real.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let alias = env.dir.path().join("alias");
    symlink(&real, &alias).unwrap();
    // A registry row whose path is not the canonical one (written by hand, or on a mount that
    // keeps the case it was typed with): its text shares nothing with the real folders.
    let legacy = |name: &str, path: &Path| {
        rusqlite::Connection::open(&env.registry_path)
            .unwrap()
            .execute(
                "INSERT INTO users(name, share_path) VALUES (?1, ?2)",
                (name, path.to_str().unwrap()),
            )
            .unwrap();
    };
    let add = |name: &str, share: &Path| {
        env.run(&[
            "users",
            "add",
            "--config",
            "{config}",
            "--name",
            name,
            "--share",
            share.to_str().unwrap(),
        ])
    };
    legacy("legacy", &alias);
    let err = add("inside", &inner).unwrap_err();
    assert!(err.contains("another user's share"), "{err}");
    assert!(!inner.join(MARKER_FILE_NAME).exists());

    // The other direction: the stored path leads into a folder that a new share would contain.
    let around = env.dir.path().join("around");
    let within = around.join("within");
    fs::create_dir_all(&within).unwrap();
    let within_alias = env.dir.path().join("within-alias");
    symlink(&within, &within_alias).unwrap();
    legacy("legacy-two", &within_alias);
    let err = add("outside", &around).unwrap_err();
    assert!(err.contains("another user's share"), "{err}");
    assert!(!around.join(MARKER_FILE_NAME).exists());
    assert_eq!(registry_of(&env).list_users().unwrap().len(), 2);
}

#[test]
fn a_marker_that_cannot_be_written_leaves_no_user_behind_and_the_name_stays_free() {
    let env = ready();
    let share = env.storage_root.join("alice");
    fs::create_dir(&share).unwrap();
    fs::write(share.join(MARKER_FILE_NAME), "someone else").unwrap();
    let err = env
        .run(&["users", "add", "--config", "{config}", "--name", "alice"])
        .unwrap_err();
    assert!(err.contains("share"), "{err}");
    assert!(registry_of(&env).list_users().unwrap().is_empty());
    assert_eq!(
        fs::read_to_string(share.join(MARKER_FILE_NAME)).unwrap(),
        "someone else",
        "foreign marker untouched"
    );

    fs::remove_file(share.join(MARKER_FILE_NAME)).unwrap();
    env.run_ok(&["users", "add", "--config", "{config}", "--name", "alice"]);
    assert_eq!(registry_of(&env).list_users().unwrap().len(), 1);
}

#[test]
fn users_list_and_disable() {
    let env = ready();
    env.add_user("alice");
    env.add_user("bob");
    let list = env.run_ok(&["users", "list", "--config", "{config}"]);
    assert!(
        list.contains("alice") && list.contains("bob") && list.contains("active"),
        "{list}"
    );

    let out = env.run_ok(&["users", "disable", "--config", "{config}", "--name", "BOB"]);
    assert!(out.contains("disabled"), "{out}");
    let again = env.run_ok(&["users", "disable", "--config", "{config}", "--name", "bob"]);
    assert!(again.contains("already"), "{again}");
    let list = env.run_ok(&["users", "list", "--config", "{config}"]);
    assert_eq!(
        list.lines().filter(|l| l.contains("disabled")).count(),
        1,
        "{list}"
    );

    let err = env
        .run(&[
            "users", "disable", "--config", "{config}", "--name", "nobody",
        ])
        .unwrap_err();
    assert!(err.contains("no such user"), "{err}");
}

// ---------------------------------------------------------------- enrollment

struct Enrollment<'a> {
    env: &'a AdminEnv,
    csr: String,
    bundle: String,
}

impl<'a> Enrollment<'a> {
    fn new(env: &'a AdminEnv, csr: &str) -> Self {
        Self {
            env,
            csr: env
                .write_csr("device.csr", csr)
                .to_str()
                .unwrap()
                .to_owned(),
            bundle: env
                .dir
                .path()
                .join("bundle.pem")
                .to_str()
                .unwrap()
                .to_owned(),
        }
    }

    fn sign(&self, user: &str, label: &str, confirm: &[&str]) -> Result<String, String> {
        let mut args = vec![
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            "{ca}",
            "--csr",
            &self.csr,
            "--user",
            user,
            "--label",
            label,
            "--out",
            &self.bundle,
        ];
        args.extend_from_slice(confirm);
        self.env.run(&args)
    }
}

#[test]
fn enroll_sign_registers_the_device_and_writes_a_bundle_without_any_private_key() {
    let env = ready();
    env.add_user("alice");
    let (key, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    let out = enrollment
        .sign(
            "alice",
            "Alice's phone",
            &["--confirm-key-fingerprint", &shown.to_uppercase()],
        )
        .unwrap();
    assert!(out.contains(&shown), "the key fingerprint is shown: {out}");

    let text = fs::read_to_string(&enrollment.bundle).unwrap();
    assert!(!text.contains("PRIVATE KEY"), "a bundle holds no secret");
    assert_eq!(mode(Path::new(&enrollment.bundle)), 0o640);
    let certs: Vec<_> = CertificateDer::pem_file_iter(&enrollment.bundle)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(certs.len(), 2, "leaf then CA");
    assert_eq!(certs[1], env.ca_cert_der());
    assert_eq!(hex64(&shown), shown);

    let device_fp = fingerprint(&certs[0]);
    let devices = registry_of(&env).list_devices(None).unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].fingerprint, device_fp);
    assert_eq!(devices[0].user_name, "alice");
    assert_eq!(devices[0].label, "Alice's phone");
    assert_eq!(devices[0].expires_at - devices[0].issued_at, 365 * 86_400);
    // The device holds its own private key and the bundle is for that key.
    let leaf = common::admin_env::identity_from_bundle(Path::new(&enrollment.bundle), &key);
    assert_eq!(leaf.fingerprint, device_fp);
    assert!(out.contains(&device_fp), "{out}");
}

#[test]
fn a_wrong_confirmation_signs_nothing() {
    let env = ready();
    env.add_user("alice");
    let (_, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    for confirm in [
        vec![],
        vec!["--confirm-key-fingerprint", "deadbeef"],
        vec!["--confirm-key-fingerprint", ""],
        vec!["--confirm-key-fingerprint", &shown[..63]],
    ] {
        let err = enrollment.sign("alice", "phone", &confirm).unwrap_err();
        assert!(err.contains("confirm"), "{confirm:?}: {err}");
        assert!(
            !err.contains(&shown),
            "a refused confirmation must not reveal the fingerprint to copy: {err}"
        );
        assert!(!Path::new(&enrollment.bundle).exists());
        assert!(registry_of(&env).list_devices(None).unwrap().is_empty());
    }
}

#[test]
fn enroll_sign_refuses_unknown_and_disabled_users() {
    let env = ready();
    env.add_user("alice");
    env.run_ok(&[
        "users", "disable", "--config", "{config}", "--name", "alice",
    ]);
    let (_, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    let confirm = ["--confirm-key-fingerprint", shown.as_str()];
    assert!(
        enrollment
            .sign("nobody", "phone", &confirm)
            .unwrap_err()
            .contains("no such user")
    );
    assert!(
        enrollment
            .sign("alice", "phone", &confirm)
            .unwrap_err()
            .contains("disabled")
    );
    assert!(!Path::new(&enrollment.bundle).exists());
}

#[test]
fn enroll_sign_refuses_bad_requests_and_labels() {
    let env = ready();
    env.add_user("alice");
    let ed25519 = {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap()
    };
    let enrollment = Enrollment::new(&env, &ed25519);
    let err = enrollment
        .sign("alice", "phone", &["--confirm-key-fingerprint", "ab"])
        .unwrap_err();
    assert!(err.contains("P-256") && err.contains("P-384"), "{err}");

    let enrollment = Enrollment::new(&env, "not a csr");
    assert!(
        enrollment
            .sign("alice", "phone", &["--confirm-key-fingerprint", "ab"])
            .is_err()
    );

    let (_, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    let err = enrollment
        .sign("alice", " \n ", &["--confirm-key-fingerprint", &shown])
        .unwrap_err();
    assert!(err.contains("label"), "{err}");

    let never = env.dir.path().join("never-written");
    let never_text = never.to_str().unwrap();
    let missing = env
        .run(&[
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            "{ca}",
            "--csr",
            "/nonexistent/x.csr",
            "--user",
            "alice",
            "--label",
            "p",
            "--out",
            never_text,
            "--confirm-key-fingerprint",
            "ab",
        ])
        .unwrap_err();
    assert!(missing.contains("cannot read"), "{missing}");
    assert!(!never.exists());
    assert!(registry_of(&env).list_devices(None).unwrap().is_empty());
}

#[test]
fn enroll_sign_never_overwrites_an_existing_bundle() {
    let env = ready();
    env.add_user("alice");
    let (_, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    fs::write(&enrollment.bundle, "precious").unwrap();
    let err = enrollment
        .sign("alice", "phone", &["--confirm-key-fingerprint", &shown])
        .unwrap_err();
    assert!(err.contains("already"), "{err}");
    assert_eq!(fs::read_to_string(&enrollment.bundle).unwrap(), "precious");
    assert!(
        registry_of(&env).list_devices(None).unwrap().is_empty(),
        "no device without a bundle"
    );
}

#[test]
fn enroll_sign_refuses_a_ca_that_the_server_would_not_trust() {
    let env = ready();
    env.add_user("alice");
    let other = env.dir.path().join("other-ca");
    env.run_ok(&["ca", "init", "--dir", other.to_str().unwrap()]);
    let (_, csr, shown) = AdminEnv::new_device_key();
    let enrollment = Enrollment::new(&env, &csr);
    let err = env
        .run(&[
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            other.to_str().unwrap(),
            "--csr",
            &enrollment.csr,
            "--user",
            "alice",
            "--label",
            "p",
            "--out",
            &enrollment.bundle,
            "--confirm-key-fingerprint",
            &shown,
        ])
        .unwrap_err();
    assert!(err.contains("ca_cert"), "{err}");
    assert!(!Path::new(&enrollment.bundle).exists());
}

// ---------------------------------------------------------------- enrollment without files

fn prepared(env: &AdminEnv, csr: &str) -> Result<PreparedEnrollment, String> {
    PreparedEnrollment::prepare_pem(&env.config(), &env.ca_dir, csr, "alice", "phone")
        .map_err(|err| err.to_string())
}

#[test]
fn prepare_pem_shows_the_same_key_fingerprint_as_prepare_on_a_file() {
    let env = ready();
    env.add_user("alice");
    let (_, csr, shown) = AdminEnv::new_device_key();
    let file = env.write_csr("device.csr", &csr);
    let from_file =
        PreparedEnrollment::prepare(&env.config(), &env.ca_dir, &file, "alice", "phone").unwrap();
    let from_text = prepared(&env, &csr).unwrap();
    assert_eq!(from_text.key_fingerprint(), from_file.key_fingerprint());
    assert_eq!(from_text.key_fingerprint(), shown);
}

#[test]
fn sign_bundle_registers_the_device_and_returns_leaf_then_ca() {
    let env = ready();
    env.add_user("alice");
    let (key, csr, _) = AdminEnv::new_device_key();
    let (bundle, enrolled) = prepared(&env, &csr).unwrap().sign_bundle().unwrap();
    assert!(!bundle.contains("PRIVATE KEY"));
    let certs: Vec<_> = CertificateDer::pem_slice_iter(bundle.as_bytes())
        .map(Result::unwrap)
        .collect();
    assert_eq!(certs.len(), 2, "leaf then CA");
    assert_eq!(certs[1], env.ca_cert_der());
    assert_eq!(fingerprint(&certs[0]), enrolled.device_fingerprint);
    let devices = registry_of(&env).list_devices(None).unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].fingerprint, enrolled.device_fingerprint);
    assert_eq!(devices[0].expires_at, enrolled.expires_at);
    assert_eq!(devices[0].label, "phone");
    drop(key);
}

#[test]
fn an_oversize_request_text_is_refused() {
    let env = ready();
    env.add_user("alice");
    let err = prepared(&env, &"A".repeat(20_000)).err().unwrap();
    assert!(err.contains("too large"), "{err}");
    assert!(registry_of(&env).list_devices(None).unwrap().is_empty());
}

// ---------------------------------------------------------------- devices

#[test]
fn devices_list_and_revoke() {
    let env = ready();
    env.add_user("alice");
    env.add_user("bob");
    let a = env.enroll("alice", "alice phone");
    let b = env.enroll("bob", "bob phone");

    let all = env.run_ok(&["devices", "list", "--config", "{config}"]);
    assert!(
        all.contains(&a.fingerprint) && all.contains(&b.fingerprint),
        "{all}"
    );
    let only_bob = env.run_ok(&["devices", "list", "--config", "{config}", "--user", "Bob"]);
    assert!(
        only_bob.contains(&b.fingerprint) && !only_bob.contains(&a.fingerprint),
        "{only_bob}"
    );
    assert!(
        env.run(&[
            "devices", "list", "--config", "{config}", "--user", "nobody"
        ])
        .unwrap_err()
        .contains("no such user")
    );

    let out = env.run_ok(&[
        "devices",
        "revoke",
        "--config",
        "{config}",
        "--fingerprint",
        &a.fingerprint.to_uppercase(),
    ]);
    assert!(out.contains("revoked"), "{out}");
    let all = env.run_ok(&["devices", "list", "--config", "{config}"]);
    assert_eq!(
        all.lines().filter(|l| l.contains("revoked")).count(),
        1,
        "{all}"
    );

    let err = env
        .run(&[
            "devices",
            "revoke",
            "--config",
            "{config}",
            "--fingerprint",
            &"0".repeat(64),
        ])
        .unwrap_err();
    assert!(err.contains("no such device"), "{err}");
    let err = env
        .run(&[
            "devices",
            "revoke",
            "--config",
            "{config}",
            "--fingerprint",
            "xyz",
        ])
        .unwrap_err();
    assert!(err.contains("fingerprint"), "{err}");
}

// ---------------------------------------------------------------- end to end

async fn whoami(
    addr: std::net::SocketAddr,
    env: &AdminEnv,
    id: &common::Identity,
) -> Result<(u16, String), String> {
    let config = client_config(&env.ca_cert_der(), Some(id), &[&rustls::version::TLS13]);
    blocking(move || {
        let mut client = Client::open(addr, config);
        client
            .get("/v1/whoami")
            .map(|r| (r.status, r.body))
            .map_err(|e| e.to_string())
    })
    .await
}

#[tokio::test]
async fn a_device_enrolled_through_the_cli_connects_and_is_identified() {
    let env = AdminEnv::new();
    env.bootstrap();
    env.add_user("alice");
    // Both accepted device key types, against the P-384 CA of `ca init`.
    let p384 = AdminEnv::new_device_key_for(&rcgen::PKCS_ECDSA_P384_SHA384);
    let devices = [
        env.enroll("alice", "phone"),
        env.enroll_with("alice", "tablet", p384),
    ];
    let mut server = start_server(&env.config()).await;

    for device in &devices {
        let (status, body) = whoami(server.addr, &env, device).await.unwrap();
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"user\":\"alice\""), "{body}");
        assert!(body.contains(&device.fingerprint), "{body}");
    }
    server.stop();
}

#[tokio::test]
async fn revoking_a_device_and_disabling_a_user_take_effect_on_a_running_server() {
    let env = AdminEnv::new();
    env.bootstrap();
    env.add_user("alice");
    env.add_user("bob");
    let phone = env.enroll("alice", "phone");
    let tablet = env.enroll("alice", "tablet");
    let bobs = env.enroll("bob", "bob phone");
    let server = start_server(&env.config()).await;
    let addr = server.addr;

    for device in [&phone, &tablet, &bobs] {
        assert_eq!(whoami(addr, &env, device).await.unwrap().0, 200);
    }

    // A connection opened before the revocation stops at its next request.
    let open_config = client_config(&env.ca_cert_der(), Some(&phone), &[&rustls::version::TLS13]);
    let mut open = blocking(move || {
        let mut client = Client::open(addr, open_config);
        assert_eq!(client.get("/v1/whoami").unwrap().status, 200);
        client
    })
    .await;

    env.run_ok(&[
        "devices",
        "revoke",
        "--config",
        "{config}",
        "--fingerprint",
        &phone.fingerprint,
    ]);

    let status_after = blocking(move || open.get("/v1/whoami").map(|r| r.status)).await;
    assert_eq!(
        status_after.unwrap(),
        403,
        "the open connection must be refused"
    );
    let config = client_config(&env.ca_cert_der(), Some(&phone), &[&rustls::version::TLS13]);
    let rejected = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert!(rejected.contains("AccessDenied"), "{rejected}");
    assert_eq!(
        whoami(addr, &env, &tablet).await.unwrap().0,
        200,
        "other devices keep working"
    );

    // A connection opened before the user is disabled stops at its next request too.
    let tablet_config = client_config(
        &env.ca_cert_der(),
        Some(&tablet),
        &[&rustls::version::TLS13],
    );
    let mut open_tablet = blocking(move || {
        let mut client = Client::open(addr, tablet_config);
        assert_eq!(client.get("/v1/whoami").unwrap().status, 200);
        client
    })
    .await;
    env.run_ok(&[
        "users", "disable", "--config", "{config}", "--name", "alice",
    ]);
    let status_after = blocking(move || open_tablet.get("/v1/whoami").map(|r| r.status)).await;
    assert_eq!(
        status_after.unwrap(),
        403,
        "the open connection must be refused"
    );
    let config = client_config(
        &env.ca_cert_der(),
        Some(&tablet),
        &[&rustls::version::TLS13],
    );
    let rejected = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert!(rejected.contains("AccessDenied"), "{rejected}");
    assert_eq!(
        whoami(addr, &env, &bobs).await.unwrap().0,
        200,
        "other users keep working"
    );
}

#[tokio::test]
async fn full_setup_through_the_command_line_ends_in_a_working_mtls_connection() {
    let env = AdminEnv::new();
    // init, ca init, ca issue-server, users add: exactly what the README tells an admin to do.
    env.bootstrap();
    env.add_user("alice");

    // The device: a key and a CSR made on its own.
    let (key, csr, shown) = AdminEnv::new_device_key();
    let csr_file = env.write_csr("alice-phone.csr", &csr);
    let bundle = env.dir.path().join("alice-phone.pem");
    let out = env.run_ok(&[
        "enroll",
        "sign",
        "--config",
        "{config}",
        "--ca-dir",
        "{ca}",
        "--csr",
        csr_file.to_str().unwrap(),
        "--user",
        "alice",
        "--label",
        "phone",
        "--out",
        bundle.to_str().unwrap(),
        "--confirm-key-fingerprint",
        &shown,
    ]);
    assert!(out.contains(&shown));

    let device = common::admin_env::identity_from_bundle(&bundle, &key);
    let server = start_server(&env.config()).await;
    let (status, body) = whoami(server.addr, &env, &device).await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("alice"));
}

// ---------------------------------------------------------------- unusable paths

#[test]
fn unusable_directories_and_files_are_reported() {
    let env = AdminEnv::new();
    let file = env.dir.path().join("a-file");
    fs::write(&file, "x").unwrap();
    let under_file = file.join("sub");
    for dir in [&file, &under_file] {
        let err = env
            .run(&["ca", "init", "--dir", dir.to_str().unwrap()])
            .unwrap_err();
        assert!(
            err.contains("not a directory") || err.contains("cannot create"),
            "{err}"
        );
    }
    // A CA directory that holds no CA, then one with only a certificate.
    fs::create_dir(&env.ca_dir).unwrap();
    let issue = |out: &str| {
        env.run(&[
            "ca",
            "issue-server",
            "--ca-dir",
            "{ca}",
            "--san",
            "x",
            "--out",
            out,
        ])
    };
    assert!(issue("{pki}").unwrap_err().contains("ca.pem"));
    fs::write(env.ca_dir.join("ca.pem"), "x").unwrap();
    assert!(issue("{pki}").unwrap_err().contains("ca.key"));
}

#[test]
fn an_oversized_request_file_is_refused_without_being_parsed() {
    let env = ready();
    env.add_user("alice");
    let csr = env.write_csr("huge.csr", &"A".repeat(20_000));
    let never = env.dir.path().join("never-written");
    let never_text = never.to_str().unwrap();
    let err = env
        .run(&[
            "enroll",
            "sign",
            "--config",
            "{config}",
            "--ca-dir",
            "{ca}",
            "--csr",
            csr.to_str().unwrap(),
            "--user",
            "alice",
            "--label",
            "p",
            "--out",
            never_text,
            "--confirm-key-fingerprint",
            "ab",
        ])
        .unwrap_err();
    assert!(err.contains("too large"), "{err}");
    assert!(!never.exists());
}

#[test]
fn a_commit_that_fails_after_the_marker_was_written_removes_the_marker() {
    let env = ready();
    let share = env.storage_root.join("alice");
    fs::create_dir(&share).unwrap();
    // A deferred foreign key violation makes the final COMMIT fail, after the marker is written.
    rusqlite::Connection::open(&env.registry_path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE t(x INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER tr AFTER INSERT ON users BEGIN INSERT INTO t VALUES (999999); END;",
        )
        .unwrap();
    let err = env
        .run(&["users", "add", "--config", "{config}", "--name", "alice"])
        .unwrap_err();
    assert!(err.contains("FOREIGN KEY"), "{err}");
    assert!(registry_of(&env).list_users().unwrap().is_empty());
    assert!(
        !share.join(MARKER_FILE_NAME).exists(),
        "the marker must not outlive the failed user"
    );
}
