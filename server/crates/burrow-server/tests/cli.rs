//! The real `burrow-server` binary.

mod common;

use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use std::{os::unix::fs::PermissionsExt, path::Path};

use common::{Client, Fixture, FixtureOptions, admin_env::AdminEnv};

const BIN: &str = env!("CARGO_BIN_EXE_burrow-server");

fn run(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(BIN).args(args).output().unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn serve_requires_a_config_path() {
    let (code, stderr) = run(&["serve"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("--config"), "{stderr}");
}

#[test]
fn serve_refuses_a_missing_or_invalid_config() {
    let (code, stderr) = run(&["serve", "--config", "/nonexistent/burrow.toml"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("cannot read config"), "{stderr}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.toml");
    std::fs::write(&path, "surprise = true\n").unwrap();
    let (code, stderr) = run(&["serve", "--config", path.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("surprise"), "{stderr}");
}

#[test]
fn serve_refuses_to_start_with_unusable_certificates() {
    let fixture = Fixture::new(FixtureOptions::default());
    std::fs::write(&fixture.config.server_key, "not a key").unwrap();
    let path = fixture.write_config_file(SocketAddr::from(([127, 0, 0, 1], 0)));
    let (code, stderr) = run(&["serve", "--config", path.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("private key"), "{stderr}");
}

#[test]
fn serve_runs_authenticates_and_stops_cleanly_on_sigterm_without_logging_personal_data() {
    let fixture = Fixture::new(FixtureOptions::default());
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let path = fixture.write_config_file(addr);
    let child = Command::new(BIN)
        .args(["serve", "--config", path.to_str().unwrap()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(addr).is_err() {
        assert!(Instant::now() < deadline, "server did not start");
        sleep(Duration::from_millis(50));
    }
    let response = Client::open(addr, fixture.client_config(Some(&fixture.alice)))
        .get("/v1/whoami")
        .unwrap();
    assert_eq!(response.status, 200);
    let rejected =
        Client::open(addr, fixture.client_config(Some(&fixture.revoked))).expect_tls_rejection();
    assert!(rejected.contains("alert"), "{rejected}");

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("listening"), "{log}");
    for secret in [
        "alice",
        "bob",
        &fixture.alice.fingerprint,
        &fixture.revoked.fingerprint,
    ] {
        assert!(!log.contains(secret), "log leaks {secret}: {log}");
    }
}

fn free_addr() -> SocketAddr {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn wait_for(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(addr).is_err() {
        assert!(Instant::now() < deadline, "server did not start");
        sleep(Duration::from_millis(50));
    }
}

/// A child process that is killed when dropped, so a failing test never leaves a server behind.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Rewrite the environment's config so the server listens on `addr`.
fn listen_on(env: &AdminEnv, addr: SocketAddr) {
    let text = std::fs::read_to_string(&env.config_path).unwrap();
    std::fs::write(
        &env.config_path,
        text.replace("127.0.0.1:0", &addr.to_string()),
    )
    .unwrap();
}

#[test]
fn serve_refuses_to_start_without_a_registry_and_does_not_create_one() {
    let env = AdminEnv::new();
    env.run_ok(&["ca", "init", "--dir", "{ca}"]);
    env.run_ok(&[
        "ca",
        "issue-server",
        "--ca-dir",
        "{ca}",
        "--san",
        "localhost",
        "--out",
        "{pki}",
    ]);
    let mut child = Child(
        Command::new(BIN)
            .args(["serve", "--config", env.config_path.to_str().unwrap()])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // If the server wrongly started it would run for ever: give up after a few seconds.
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "serve did not refuse to start");
        sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.0.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("init"), "{stderr}");
    assert!(!env.registry_path.exists());
}

#[test]
fn init_creates_the_registry_with_a_private_mode() {
    let env = AdminEnv::new();
    let (code, stderr) = run(&["init", "--config", env.config_path.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    let mode = std::fs::metadata(&env.registry_path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn serve_never_reads_the_ca_private_key() {
    let env = AdminEnv::new();
    env.bootstrap();
    env.add_user("alice");
    let device = env.enroll("alice", "phone");
    let addr = free_addr();
    listen_on(&env, addr);
    let ca_key = env.ca_dir.join("ca.key");

    // Present but unreadable, then gone altogether (the key may live on another machine).
    for hide in [
        (|path: &Path| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap()
        }) as fn(&Path),
        |path: &Path| std::fs::remove_file(path).unwrap(),
    ] {
        hide(&ca_key);
        let _child = Child(
            Command::new(BIN)
                .args(["serve", "--config", env.config_path.to_str().unwrap()])
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for(addr);
        let config = common::client_config(
            &env.ca_cert_der(),
            Some(&device),
            &[&rustls::version::TLS13],
        );
        let response = Client::open(addr, config).get("/v1/whoami").unwrap();
        assert_eq!(response.status, 200);
    }
}

#[test]
fn enroll_sign_without_a_terminal_and_without_the_flag_fails() {
    let env = AdminEnv::new();
    env.bootstrap();
    env.add_user("alice");
    let (_, csr, _) = AdminEnv::new_device_key();
    let csr = env.write_csr("d.csr", &csr);
    let bundle = env.dir.path().join("bundle.pem");
    let output = Command::new(BIN)
        .args([
            "enroll",
            "sign",
            "--config",
            env.config_path.to_str().unwrap(),
            "--ca-dir",
            env.ca_dir.to_str().unwrap(),
            "--csr",
            csr.to_str().unwrap(),
            "--user",
            "alice",
            "--label",
            "phone",
            "--out",
            bundle.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--confirm-key-fingerprint"));
    assert!(!bundle.exists());
}

#[test]
fn the_binary_runs_the_whole_setup_and_prints_fingerprints() {
    let env = AdminEnv::new();
    let config = env.config_path.to_str().unwrap();
    let run_ok = |args: &[&str]| {
        let output = Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    run_ok(&["init", "--config", config]);
    let out = run_ok(&["ca", "init", "--dir", env.ca_dir.to_str().unwrap()]);
    assert!(out.contains("fingerprint"), "{out}");
    let key_mode = std::fs::metadata(env.ca_dir.join("ca.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(key_mode & 0o777, 0o600);
    run_ok(&[
        "ca",
        "issue-server",
        "--ca-dir",
        env.ca_dir.to_str().unwrap(),
        "--san",
        "localhost",
        "--out",
        env.pki_dir.to_str().unwrap(),
    ]);
    let key_mode = std::fs::metadata(env.pki_dir.join("server.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(key_mode & 0o777, 0o600);
    std::fs::create_dir(env.storage_root.join("alice")).unwrap();
    run_ok(&["users", "add", "--config", config, "--name", "alice"]);
    assert!(run_ok(&["users", "list", "--config", config]).contains("alice"));
    assert!(run_ok(&["devices", "list", "--config", config]).contains("FINGERPRINT"));
    assert!(
        run_ok(&["users", "disable", "--config", config, "--name", "alice"]).contains("disabled")
    );
}
