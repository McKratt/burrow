//! Real TLS handshakes over real sockets on 127.0.0.1.
//!
//! Rejected clients are judged at the TLS level: they never get an HTTP status.

mod common;

use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use burrow_server::config::Limits;
use common::{Client, Fixture, FixtureOptions, Validity, blocking, client_config};

async fn fixture() -> (Fixture, common::RunningServer) {
    let fixture = Fixture::new(FixtureOptions::default());
    let server = fixture.start().await;
    (fixture, server)
}

fn json_field(body: &str, key: &str) -> String {
    let value: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|err| panic!("not JSON ({err}): {body}"));
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("no string {key} in {body}"))
        .to_owned()
}

#[tokio::test]
async fn registered_clients_get_their_own_identity() {
    let (fixture, server) = fixture().await;
    for (identity, name) in [(&fixture.alice, "alice"), (&fixture.bob, "bob")] {
        let config = fixture.client_config(Some(identity));
        let addr = server.addr;
        let response =
            blocking(move || Client::open(addr, config).get("/v1/whoami").unwrap()).await;
        assert_eq!(response.status, 200, "{response:?}");
        assert_eq!(json_field(&response.body, "user"), name);
        assert_eq!(
            json_field(&response.body, "device_fingerprint"),
            identity.fingerprint
        );
    }
}

#[tokio::test]
async fn client_without_certificate_is_rejected_at_handshake() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(None);
    let addr = server.addr;
    let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert!(err == "received fatal alert: CertificateRequired", "{err}");
}

/// Chain validation (webpki) rejects with its own alerts; every registry denial maps to
/// `AccessDenied`. Pinning the exact alert proves which layer refused the client.
macro_rules! rejected_client_test {
    ($name:ident, $field:ident, $alert:literal) => {
        #[tokio::test]
        async fn $name() {
            let (fixture, server) = fixture().await;
            let config = fixture.client_config(Some(&fixture.$field));
            let addr = server.addr;
            let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
            assert_eq!(err, concat!("received fatal alert: ", $alert));
        }
    };
}

rejected_client_test!(
    client_from_another_ca_is_rejected_at_handshake,
    foreign,
    "UnknownCA"
);
rejected_client_test!(
    unregistered_client_from_another_ca_fails_chain_validation_first,
    foreign_unregistered,
    "UnknownCA"
);
rejected_client_test!(
    expired_certificate_is_rejected_at_handshake,
    expired,
    "CertificateExpired"
);
rejected_client_test!(
    unregistered_device_is_rejected_at_handshake,
    unregistered,
    "AccessDenied"
);
rejected_client_test!(
    revoked_device_is_rejected_at_handshake,
    revoked,
    "AccessDenied"
);
rejected_client_test!(
    device_of_disabled_user_is_rejected_at_handshake,
    disabled_user,
    "AccessDenied"
);
rejected_client_test!(
    device_expired_in_registry_is_rejected_at_handshake,
    expired_in_registry,
    "AccessDenied"
);

#[tokio::test]
async fn device_certificate_cannot_authenticate_as_a_server_and_vice_versa() {
    // A server certificate (EKU serverAuth) used as a client certificate is refused by the server.
    let (fixture, server) = fixture().await;
    let as_client = fixture.ca.server();
    fixture
        .registry
        .insert_device(&as_client.fingerprint, fixture.alice_id, "x", 0, i64::MAX)
        .unwrap();
    let config = fixture.client_config(Some(&as_client));
    let addr = server.addr;
    let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert_eq!(err, "received fatal alert: UnsupportedCertificate");

    // A device certificate (EKU clientAuth) used as the server certificate is refused by the client.
    let swapped = Fixture::new(FixtureOptions {
        server_identity: Some(|ca| ca.client(Validity::Valid)),
        ..FixtureOptions::default()
    });
    let server = swapped.start().await;
    let config = swapped.client_config(Some(&swapped.alice));
    let addr = server.addr;
    let err = blocking(move || {
        Client::open(addr, config)
            .handshake()
            .unwrap_err()
            .to_string()
    })
    .await;
    assert!(
        err.contains("extended key usage for server authentication"),
        "{err}"
    );
}

#[tokio::test]
async fn tls_1_2_only_client_is_refused() {
    let (fixture, server) = fixture().await;
    let config = client_config(
        &fixture.ca.cert,
        Some(&fixture.alice),
        &[&rustls::version::TLS12],
    );
    let addr = server.addr;
    let err = blocking(move || {
        Client::open(addr, config)
            .handshake()
            .unwrap_err()
            .to_string()
    })
    .await;
    assert!(err.contains("ProtocolVersion"), "{err}");
}

#[tokio::test]
async fn plaintext_http_gets_no_http_answer() {
    let (_fixture, server) = fixture().await;
    let addr = server.addr;
    let received = blocking(move || {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.write_all(b"GET /v1/whoami HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut out = Vec::new();
        let _ = tcp.read_to_end(&mut out); // a reset is as good as an alert
        out
    })
    .await;
    let text = String::from_utf8_lossy(&received);
    assert!(
        !text.contains("HTTP/1.1"),
        "plaintext got an HTTP answer: {text}"
    );
    assert!(!text.contains("alice"), "{text}");
}

#[tokio::test]
async fn no_session_resumption() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let kinds = blocking(move || {
        (0..3)
            .map(|_| {
                let mut client = Client::open(addr, config.clone());
                assert_eq!(client.get("/v1/whoami").unwrap().status, 200);
                client.handshake_kind()
            })
            .collect::<Vec<_>>()
    })
    .await;
    assert!(
        kinds
            .iter()
            .all(|kind| *kind == Some(rustls::HandshakeKind::Full)),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn revoking_a_device_stops_an_already_open_connection_at_its_next_request() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let mut client = Client::open(addr, config);
    let (client, first) = blocking(move || {
        let first = client.get("/v1/whoami").unwrap();
        (client, first)
    })
    .await;
    assert_eq!(first.status, 200);

    fixture
        .registry
        .revoke_device(
            &fixture.alice.fingerprint,
            burrow_server::registry::unix_now(),
        )
        .unwrap();

    let mut client = client;
    let second = blocking(move || client.get("/v1/whoami").unwrap()).await;
    assert_eq!(second.status, 403, "{}", second.body);
    assert!(!second.body.contains("alice"), "{}", second.body);
}

#[tokio::test]
async fn disabling_a_user_stops_an_open_connection_even_for_unknown_routes() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.bob));
    let addr = server.addr;
    let mut client = Client::open(addr, config);
    let (mut client, first) = blocking(move || {
        let first = client.get("/v1/does-not-exist").unwrap();
        (client, first)
    })
    .await;
    assert_eq!(first.status, 404);
    let bob_id = 2; // inserted second by the fixture
    fixture
        .registry
        .disable_user(bob_id, burrow_server::registry::unix_now())
        .unwrap();
    let second = blocking(move || client.get("/v1/does-not-exist").unwrap().status).await;
    assert_eq!(second, 403);
}

#[tokio::test]
async fn only_whoami_exists_and_it_only_answers_get() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let (post, health, root) = blocking(move || {
        let mut client = Client::open(addr, config);
        (
            client.request("POST", "/v1/whoami").unwrap().status,
            client.get("/health").unwrap().status,
            client.get("/").unwrap().status,
        )
    })
    .await;
    assert_eq!((post, health, root), (405, 404, 404));
}

#[tokio::test]
async fn a_locked_registry_rejects_everyone() {
    let (fixture, server) = fixture().await;
    // WAL readers are normally never blocked, so the blocker takes an exclusive lock.
    let blocker = rusqlite::Connection::open(&fixture.config.database).unwrap();
    blocker
        .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN IMMEDIATE; INSERT INTO users(name, share_path) VALUES ('locker', '/x');")
        .unwrap();
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let started = Instant::now();
    let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert_eq!(err, "received fatal alert: AccessDenied");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "rejection must be quick"
    );
    drop(blocker);

    // Once the registry is readable again the same device is accepted.
    let config = fixture.client_config(Some(&fixture.alice));
    let response = blocking(move || Client::open(addr, config).get("/v1/whoami").unwrap()).await;
    assert_eq!(response.status, 200);
}

#[tokio::test]
async fn a_missing_registry_rejects_everyone() {
    let (fixture, server) = fixture().await;
    std::fs::remove_file(&fixture.config.database).unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", fixture.config.database.display()));
    }
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert_eq!(err, "received fatal alert: AccessDenied");
}

#[tokio::test]
async fn stalled_handshake_is_dropped_after_the_timeout() {
    let fixture = Fixture::new(FixtureOptions {
        limits: Limits {
            handshake_timeout_secs: 1,
            ..Limits::default()
        },
        ..FixtureOptions::default()
    });
    let server = fixture.start().await;
    let addr = server.addr;
    let (elapsed, closed) = blocking(move || {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 8];
        let closed = matches!(tcp.read(&mut buf), Ok(0) | Err(_));
        (started.elapsed(), closed)
    })
    .await;
    assert!(
        closed,
        "server must close a connection that never handshakes"
    );
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn stalled_request_headers_are_dropped_after_the_timeout() {
    let fixture = Fixture::new(FixtureOptions {
        limits: Limits {
            header_read_timeout_secs: 1,
            ..Limits::default()
        },
        ..FixtureOptions::default()
    });
    let server = fixture.start().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let elapsed = blocking(move || {
        let mut client = Client::open(addr, config);
        client.handshake().unwrap();
        client
            .send_raw(b"GET /v1/whoami HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap(); // never finishes
        let started = Instant::now();
        let _ = client.read_to_end(); // ends when the server gives up; an error is fine too
        started.elapsed()
    })
    .await;
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn connections_beyond_the_cap_wait_until_a_slot_frees_up() {
    let fixture = Fixture::new(FixtureOptions {
        limits: Limits {
            max_connections: 1,
            header_read_timeout_secs: 60,
            ..Limits::default()
        },
        ..FixtureOptions::default()
    });
    let server = fixture.start().await;
    let addr = server.addr;

    let first_config = fixture.client_config(Some(&fixture.alice));
    let mut first = Client::open(addr, first_config);
    let first = blocking(move || {
        assert_eq!(first.get("/v1/whoami").unwrap().status, 200);
        first
    })
    .await;

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let second_config = fixture.client_config(Some(&fixture.bob));
    let second = tokio::task::spawn_blocking(move || {
        let mut second = Client::open(addr, second_config);
        started_tx.send(()).unwrap();
        let began = Instant::now();
        let status = second.get("/v1/whoami").unwrap().status;
        (status, began.elapsed())
    });
    started_rx.recv().unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !second.is_finished(),
        "second connection must wait while the first holds the only slot"
    );

    drop(first);
    let (status, waited) = second.await.unwrap();
    assert_eq!(status, 200);
    assert!(waited >= Duration::from_millis(500), "{waited:?}");
}

#[tokio::test]
async fn http2_is_negotiated_and_served() {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let (fixture, server) = fixture().await;
    let mut config = fixture.client_config(Some(&fixture.alice));
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(server.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::get("https://localhost/v1/whoami")
        .body(Empty::<hyper::body::Bytes>::new())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(json_field(&String::from_utf8_lossy(&body), "user"), "alice");
}

#[tokio::test]
async fn server_stops_accepting_after_the_shutdown_signal() {
    let (fixture, mut server) = fixture().await;
    let addr = server.addr;
    server.stop();
    tokio::time::timeout(Duration::from_secs(5), &mut server.task)
        .await
        .expect("server stops in time")
        .unwrap();
    assert!(
        std::net::TcpStream::connect(addr).is_err(),
        "listener must be closed"
    );
    drop(fixture);
}

#[tokio::test]
async fn shutdown_closes_idle_connections_promptly() {
    let (fixture, mut server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let idle = blocking(move || {
        let mut client = Client::open(addr, config);
        assert_eq!(client.get("/v1/whoami").unwrap().status, 200);
        client
    })
    .await;
    server.stop();
    tokio::time::timeout(Duration::from_secs(5), &mut server.task)
        .await
        .expect("graceful shutdown must not wait for idle keep-alive connections")
        .unwrap();
    drop(idle);
}

#[tokio::test]
async fn an_authenticated_connection_that_never_sends_a_request_is_dropped() {
    let fixture = Fixture::new(FixtureOptions {
        limits: Limits {
            header_read_timeout_secs: 1,
            ..Limits::default()
        },
        ..FixtureOptions::default()
    });
    let server = fixture.start().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let elapsed = blocking(move || {
        let mut client = Client::open(addr, config);
        client.handshake().unwrap();
        let started = Instant::now();
        let _ = client.read_to_end();
        started.elapsed()
    })
    .await;
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
}
