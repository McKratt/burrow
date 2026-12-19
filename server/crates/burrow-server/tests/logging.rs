//! Nothing personal may reach the logs, even at debug level.

mod common;

use std::{
    io,
    sync::{Arc, Mutex},
};

use common::{Client, Fixture, FixtureOptions, blocking};

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_never_contain_user_names_fingerprints_or_labels() {
    let sink = Sink::default();
    let writer = sink.clone();
    // Process-wide (this file holds the only test), so the storage threads are captured too.
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .unwrap();

    let fixture = Fixture::new(FixtureOptions::default());
    let mut server = fixture.start().await;
    let addr = server.addr;
    let clients = [
        &fixture.alice,
        &fixture.bob,
        &fixture.revoked,
        &fixture.unregistered,
        &fixture.disabled_user,
        &fixture.foreign,
    ];
    for identity in clients {
        let config = fixture.client_config(Some(identity));
        blocking(move || {
            let mut client = Client::open(addr, config);
            let _ = client
                .handshake()
                .and_then(|()| client.get("/v1/whoami").map(|_| ()));
        })
        .await;
    }
    // Photo traffic: a stored photo, one refused for its name and one refused because
    // the share is down. None of it may leave a name or a hash in the log.
    let photo = b"synthetic bytes for the log test".to_vec();
    let hash = burrow_pki::fingerprint(&photo);
    let mut statuses = Vec::new();
    for (user, marker_present, name) in [
        (&fixture.alice, true, "holiday-secret-name.jpg"),
        (&fixture.alice, true, "..%2Fholiday-secret-name.jpg"),
        (&fixture.bob, false, "holiday-secret-name.jpg"),
    ] {
        if !marker_present {
            std::fs::remove_file(fixture.share("bob").join(".burrow-share")).unwrap();
        }
        let config = fixture.client_config(Some(user));
        let (photo, hash) = (photo.clone(), hash.clone());
        statuses.push(
            blocking(move || {
                let headers = [
                    ("X-Burrow-Filename", name),
                    ("X-Burrow-Taken-At", "2024-05-17T10:00:00Z"),
                ];
                Client::open(addr, config)
                    .send("PUT", &format!("/v1/photos/{hash}"), &headers, &photo)
                    .unwrap()
                    .status
            })
            .await,
        );
    }
    assert_eq!(
        statuses,
        [201, 400, 503],
        "the success, name and share-down paths all ran"
    );
    server.stop();
    let _ = (&mut server.task).await;

    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("listening"),
        "the sink must capture the server's logs: {log:?}"
    );
    assert!(
        log.contains("rejected"),
        "rejections are logged (without identity): {log:?}"
    );
    assert!(
        log.contains("marker check") && log.contains("swept temporary"),
        "storage events are logged (without names or hashes): {log:?}"
    );
    let mut secrets = vec![
        "alice",
        "bob",
        "carol",
        "test device",
        "locker",
        "holiday-secret-name",
        hash.as_str(),
    ];
    let fingerprints: Vec<String> = clients
        .iter()
        .map(|identity| identity.fingerprint.clone())
        .collect();
    secrets.extend(fingerprints.iter().map(String::as_str));
    for secret in secrets {
        assert!(!log.contains(secret), "log contains {secret:?}: {log}");
    }
}
