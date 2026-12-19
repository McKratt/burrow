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

#[tokio::test] // current-thread runtime: the thread-local subscriber sees the server's tasks
async fn logs_never_contain_user_names_fingerprints_or_labels() {
    let sink = Sink::default();
    let writer = sink.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );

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
    let mut secrets = vec!["alice", "bob", "carol", "test device", "locker"];
    let fingerprints: Vec<String> = clients
        .iter()
        .map(|identity| identity.fingerprint.clone())
        .collect();
    secrets.extend(fingerprints.iter().map(String::as_str));
    for secret in secrets {
        assert!(!log.contains(secret), "log contains {secret:?}: {log}");
    }
}
