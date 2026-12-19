//! The real `burrow-server` binary.

mod common;

use std::{
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use common::{Client, Fixture, FixtureOptions};

const BIN: &str = env!("CARGO_BIN_EXE_burrow-server");

fn run(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(BIN).args(args).output().unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn later_subcommands_exist_but_say_they_are_not_implemented() {
    for args in [
        &["ca", "init"][..],
        &["users", "add", "--name", "alice"],
        &["users", "list"],
        &["users", "disable", "alice"],
        &["enroll", "sign", "--user", "alice"],
        &["devices", "list"],
        &["devices", "revoke", "abc"],
    ] {
        let (code, stderr) = run(args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("not implemented yet"), "{args:?}: {stderr}");
    }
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
