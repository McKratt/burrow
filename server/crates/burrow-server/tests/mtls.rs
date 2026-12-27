//! Real TLS handshakes over real sockets on 127.0.0.1.
//!
//! Rejected clients are judged at the TLS level: they never get an HTTP status.

mod common;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use burrow_server::config::Limits;
use common::{
    Client, Fixture, FixtureOptions, Response, Validity, blocking, client_config,
    client_config_offering,
};
use rustls::{
    ClientConfig, HandshakeKind, NamedGroup,
    client::{KeyShareSelection, KeyShareSelector},
    crypto::{SupportedKxGroup, aws_lc_rs::kx_group},
};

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

type H2Sender = hyper::client::conn::http2::SendRequest<http_body_util::Empty<hyper::body::Bytes>>;

/// An HTTP/2 client over mTLS; the returned task ends when the connection does.
async fn h2_client(
    fixture: &Fixture,
    addr: std::net::SocketAddr,
    identity: &common::Identity,
) -> (H2Sender, tokio::task::JoinHandle<()>) {
    common::h2_connect(fixture, addr, identity).await
}

async fn h2_whoami(sender: &mut H2Sender) -> (u16, String) {
    use http_body_util::{BodyExt, Empty};

    let request = hyper::Request::get("https://localhost/v1/whoami")
        .body(Empty::<hyper::body::Bytes>::new())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn http2_is_negotiated_and_served() {
    let (fixture, server) = fixture().await;
    let (mut sender, _connection) = h2_client(&fixture, server.addr, &fixture.alice).await;
    let (status, body) = h2_whoami(&mut sender).await;
    assert_eq!(status, 200);
    assert_eq!(json_field(&body, "user"), "alice");
}

/// The `SETTINGS_MAX_CONCURRENT_STREAMS` value the server announces to an HTTP/2 client.
fn announced_max_concurrent_streams(
    addr: std::net::SocketAddr,
    mut config: rustls::ClientConfig,
) -> u32 {
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client = Client::open(addr, config);
    // The connection preface, then an empty SETTINGS frame of our own.
    client
        .send_raw(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .unwrap();
    loop {
        let mut head = [0u8; 9];
        client.read_exact(&mut head).unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0u8; length];
        client.read_exact(&mut payload).unwrap();
        let (kind, flags) = (head[3], head[4]);
        if kind != 4 || flags & 1 != 0 {
            continue; // not the server's own SETTINGS (a SETTINGS ack, window updates, ...)
        }
        for setting in payload.as_chunks::<6>().0.iter() {
            if u16::from_be_bytes([setting[0], setting[1]]) == 3 {
                return u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
            }
        }
        panic!("the server announced no stream limit");
    }
}

#[tokio::test]
async fn http2_connections_are_limited_to_sixteen_concurrent_streams() {
    let (fixture, server) = fixture().await;
    let (addr, config) = (server.addr, fixture.client_config(Some(&fixture.alice)));
    let limit = blocking(move || announced_max_concurrent_streams(addr, config)).await;
    assert_eq!(limit, 16);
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
    let (elapsed, outcome) = blocking(move || {
        let mut client = Client::open(addr, config);
        client.handshake().unwrap();
        let started = Instant::now();
        let outcome = client.read_to_end();
        (started.elapsed(), outcome)
    })
    .await;
    // Dropped by the header timeout, not refused at once: a rejected alice would also be
    // "quick", so check the wait and that no TLS alert came back.
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
        "{elapsed:?}"
    );
    match outcome {
        Ok(bytes) => assert!(bytes.is_empty(), "the server sent data to a silent client"),
        Err(err) => assert!(!err.to_string().contains("alert"), "TLS alert: {err}"),
    }
}

fn limits(f: impl FnOnce(&mut Limits)) -> FixtureOptions {
    let mut limits = Limits {
        // Keep the header timeout out of the way of the timeouts under test.
        header_read_timeout_secs: 60,
        ..Limits::default()
    };
    f(&mut limits);
    FixtureOptions {
        limits,
        ..FixtureOptions::default()
    }
}

#[tokio::test]
async fn a_silent_authenticated_http1_connection_is_closed_after_the_idle_timeout() {
    let fixture = Fixture::new(limits(|l| l.idle_timeout_secs = 1));
    let server = fixture.start().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let (elapsed, outcome) = blocking(move || {
        let mut client = Client::open(addr, config);
        client.handshake().unwrap();
        let started = Instant::now();
        let outcome = client.read_to_end();
        (started.elapsed(), outcome)
    })
    .await;
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
        "{elapsed:?}"
    );
    let ended_by_close = match outcome {
        Ok(bytes) => bytes.is_empty(),
        Err(err) => !err.to_string().contains("alert"),
    };
    assert!(ended_by_close, "must be a plain close, not a TLS alert");
}

#[tokio::test]
async fn a_silent_authenticated_http2_connection_is_closed_after_the_idle_timeout() {
    let fixture = Fixture::new(limits(|l| l.idle_timeout_secs = 1));
    let server = fixture.start().await;
    let (mut sender, connection) = h2_client(&fixture, server.addr, &fixture.alice).await;
    // Prove the connection works, then go silent.
    assert_eq!(h2_whoami(&mut sender).await.0, 200);
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(4), connection)
        .await
        .expect("the server must close the silent connection")
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(900));
}

/// Sends a `whoami` request one byte at a time. Plain blocking code, run on a blocking thread.
fn trickle_whoami(addr: SocketAddr, config: ClientConfig) -> (Duration, Response) {
    let mut client = Client::open(addr, config);
    client.handshake().unwrap();
    let started = Instant::now();
    let request = b"GET /v1/whoami HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (slow, rest) = request.split_at(6);
    for byte in slow {
        client.send_raw(&[*byte]).unwrap();
        std::thread::sleep(Duration::from_millis(400)); // 2.4 s in total, gaps under 1 s
    }
    client.send_raw(rest).unwrap();
    (started.elapsed(), client.read_response().unwrap())
}

/// Retries `whoami` on fresh connections until one is served. Plain blocking code.
fn whoami_status_once_served(addr: SocketAddr, config: ClientConfig) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(response) = Client::open(addr, config.clone()).get("/v1/whoami") {
            break response.status;
        }
        assert!(Instant::now() < deadline, "the freed slot never came back");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn a_connection_that_keeps_trickling_data_is_not_cut_by_the_idle_timeout() {
    let fixture = Fixture::new(limits(|l| l.idle_timeout_secs = 1));
    let server = fixture.start().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let (elapsed, response) = blocking(move || trickle_whoami(addr, config)).await;
    assert!(elapsed > Duration::from_secs(2), "{elapsed:?}");
    assert_eq!(response.status, 200);
}

/// Open `count` connections for `identity` that each completed one request and stay open.
async fn open_connections(
    fixture: &Fixture,
    addr: std::net::SocketAddr,
    identity: &common::Identity,
    count: usize,
) -> Vec<Client> {
    let config = fixture.client_config(Some(identity));
    blocking(move || {
        (0..count)
            .map(|_| {
                let mut client = Client::open(addr, config.clone());
                assert_eq!(client.get("/v1/whoami").unwrap().status, 200);
                client
            })
            .collect()
    })
    .await
}

#[tokio::test]
async fn a_device_cannot_exceed_its_connection_cap_but_another_device_can_connect() {
    let fixture = Fixture::new(limits(|l| l.max_connections_per_device = 2));
    let server = fixture.start().await;
    let addr = server.addr;
    let mut held = open_connections(&fixture, addr, &fixture.alice, 2).await;

    // The excess connection is closed without being served.
    let config = fixture.client_config(Some(&fixture.alice));
    let third = blocking(move || Client::open(addr, config).get("/v1/whoami")).await;
    assert!(
        third.is_err(),
        "third connection must not be served: {third:?}"
    );

    // Another device is unaffected.
    let bob = open_connections(&fixture, addr, &fixture.bob, 1).await;
    assert_eq!(bob.len(), 1);

    // Closing one of alice's connections frees a slot for a new one.
    drop(held.pop());
    let config = fixture.client_config(Some(&fixture.alice));
    let retried = blocking(move || whoami_status_once_served(addr, config)).await;
    assert_eq!(retried, 200);
}

#[tokio::test]
async fn an_excess_connection_gives_its_global_slot_back_at_once() {
    let fixture = Fixture::new(limits(|l| {
        l.max_connections = 2;
        l.max_connections_per_device = 1;
    }));
    let server = fixture.start().await;
    let addr = server.addr;
    let _alice = open_connections(&fixture, addr, &fixture.alice, 1).await;
    let config = fixture.client_config(Some(&fixture.alice));
    assert!(
        blocking(move || Client::open(addr, config).get("/v1/whoami"))
            .await
            .is_err()
    );
    // Were the refused connection's slot kept, bob would wait behind the global cap.
    let bob = open_connections(&fixture, addr, &fixture.bob, 1).await;
    assert_eq!(bob.len(), 1);
}

#[tokio::test]
async fn a_denied_http1_request_ends_the_connection() {
    let (fixture, server) = fixture().await;
    let config = fixture.client_config(Some(&fixture.alice));
    let addr = server.addr;
    let mut client = Client::open(addr, config);
    let (mut client, first) = blocking(move || {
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

    let (second, ended_in, rest) = blocking(move || {
        let second = client.get("/v1/whoami").unwrap();
        let started = Instant::now();
        let rest = client.read_to_end();
        (second, started.elapsed(), rest)
    })
    .await;
    assert_eq!(second.status, 403);
    assert!(second.head.contains("connection: close"), "{}", second.head);
    assert!(
        ended_in < Duration::from_secs(3),
        "the server kept the connection open"
    );
    assert!(rest.map_or(true, |bytes| bytes.is_empty()));
}

#[tokio::test]
async fn a_denied_http2_request_shuts_the_connection_down() {
    let (fixture, server) = fixture().await;
    let (mut sender, connection) = h2_client(&fixture, server.addr, &fixture.alice).await;
    assert_eq!(h2_whoami(&mut sender).await.0, 200);

    fixture
        .registry
        .revoke_device(
            &fixture.alice.fingerprint,
            burrow_server::registry::unix_now(),
        )
        .unwrap();

    assert_eq!(h2_whoami(&mut sender).await.0, 403);
    tokio::time::timeout(Duration::from_secs(3), connection)
        .await
        .expect("the server must end the connection after the denial")
        .unwrap();
}

#[tokio::test]
async fn classical_key_exchange_below_384_bits_is_refused() {
    let (fixture, server) = fixture().await;
    for group in [kx_group::X25519, kx_group::SECP256R1] {
        let config = client_config_offering(&fixture.ca.cert, Some(&fixture.alice), &[group]);
        let addr = server.addr;
        let err = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
        assert_eq!(err, "received fatal alert: HandshakeFailure");
    }
}

#[tokio::test]
async fn each_listed_key_exchange_group_is_accepted_on_its_own() {
    let (fixture, server) = fixture().await;
    for group in [
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519MLKEM768,
        kx_group::SECP384R1,
    ] {
        let config = client_config_offering(&fixture.ca.cert, Some(&fixture.alice), &[group]);
        let addr = server.addr;
        let (status, negotiated) = blocking(move || {
            let mut client = Client::open(addr, config);
            let status = client.get("/v1/whoami").unwrap().status;
            (status, client.group())
        })
        .await;
        assert_eq!(status, 200, "{:?}", group.name());
        assert_eq!(negotiated, Some(group.name()));
    }
}

/// Sends a key share for the second group of the list only.
#[derive(Debug)]
struct SecondShareOnly;

impl KeyShareSelector for SecondShareOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new().with(1)
    }
}

#[tokio::test]
async fn a_client_that_sends_only_an_x25519_share_is_asked_for_the_hybrid() {
    let (fixture, server) = fixture().await;
    let mut config = client_config_offering(
        &fixture.ca.cert,
        Some(&fixture.alice),
        &[kx_group::X25519MLKEM768, kx_group::X25519],
    );
    config.kx_selector = &SecondShareOnly;
    let addr = server.addr;
    let (kind, negotiated) = blocking(move || {
        let mut client = Client::open(addr, config);
        client.get("/v1/whoami").unwrap();
        (client.handshake_kind(), client.group())
    })
    .await;
    assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
    assert_eq!(negotiated, Some(NamedGroup::X25519MLKEM768));
}
