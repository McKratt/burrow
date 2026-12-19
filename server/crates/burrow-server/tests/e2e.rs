//! The whole life of a server, end to end and through the admin code paths the CLI uses:
//! bootstrap, two users with their own shares, one enrolled device each, real mTLS photo
//! traffic, then revocation and disabling. Nothing personal may reach the log meanwhile.

mod common;

use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use common::{
    Client, Identity, Response, admin_env::AdminEnv, blocking, client_config, start_server,
};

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

const TAKEN: &str = "2024-05-17T10:00:00+02:00";
// Distinctive on purpose: none of these may be a substring of any ordinary log word.
const ANNA: &str = "annabelle-e2e";
const BART: &str = "bartholomew-e2e";
const ANNA_NAME: &str = "IMG_4242-annabelle-secret.jpg";
const BART_NAME: &str = "IMG_7777-bartholomew-secret.jpg";
const SAME_NAME: &str = "shared-bytes-secret.jpg";

/// A keep-alive client connection that survives across `await` points.
struct Conn(Option<Client>);

impl Conn {
    fn open(env: &AdminEnv, who: &Identity, addr: std::net::SocketAddr) -> Self {
        Self(Some(Client::open(addr, config_of(env, who))))
    }

    async fn request(&mut self, method: &'static str, path: String) -> Response {
        let mut client = self.0.take().expect("the connection is in use");
        let (client, response) = blocking(move || {
            let response = client.request(method, &path).expect("the server answers");
            (client, response)
        })
        .await;
        self.0 = Some(client);
        response
    }
}

fn config_of(env: &AdminEnv, who: &Identity) -> rustls::ClientConfig {
    client_config(&env.ca_cert_der(), Some(who), &[&rustls::version::TLS13])
}

/// One request on a fresh connection.
async fn send(
    env: &AdminEnv,
    who: &Identity,
    addr: std::net::SocketAddr,
    method: &'static str,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
) -> Response {
    let config = config_of(env, who);
    blocking(move || {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        Client::open(addr, config)
            .send(method, &path, &headers, &body)
            .expect("the server answers")
    })
    .await
}

async fn put(
    env: &AdminEnv,
    who: &Identity,
    addr: std::net::SocketAddr,
    bytes: &[u8],
    name: &str,
) -> u16 {
    send(
        env,
        who,
        addr,
        "PUT",
        format!("/v1/photos/{}", burrow_pki::fingerprint(bytes)),
        vec![
            ("X-Burrow-Filename", name.to_owned()),
            ("X-Burrow-Taken-At", TAKEN.to_owned()),
        ],
        bytes.to_vec(),
    )
    .await
    .status
}

async fn head(env: &AdminEnv, who: &Identity, addr: std::net::SocketAddr, bytes: &[u8]) -> u16 {
    let path = format!("/v1/photos/{}", burrow_pki::fingerprint(bytes));
    send(env, who, addr, "HEAD", path, vec![], vec![])
        .await
        .status
}

async fn missing(
    env: &AdminEnv,
    who: &Identity,
    addr: std::net::SocketAddr,
    hashes: &[String],
) -> Vec<String> {
    let response = send(
        env,
        who,
        addr,
        "POST",
        "/v1/photos/have".into(),
        vec![("Content-Type", "application/json".into())],
        serde_json::to_vec(hashes).unwrap(),
    )
    .await;
    assert_eq!(response.status, 200, "{response:?}");
    serde_json::from_str(&response.body).unwrap()
}

/// A new connection must fail in the TLS layer, before any request is answered.
async fn assert_refused_at_tls(env: &AdminEnv, who: &Identity, addr: std::net::SocketAddr) {
    let config = config_of(env, who);
    let alert = blocking(move || Client::open(addr, config).expect_tls_rejection()).await;
    assert!(!alert.is_empty());
}

fn add_user_with_own_share(env: &AdminEnv, name: &str, disk: &str) -> PathBuf {
    let share = env.dir.path().join(disk).join(name);
    std::fs::create_dir_all(&share).unwrap();
    env.run_ok(&[
        "users",
        "add",
        "--config",
        "{config}",
        "--name",
        name,
        "--share",
        share.to_str().unwrap(),
    ]);
    std::fs::canonicalize(share).unwrap()
}

fn files_below(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, out);
            } else {
                out.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.retain(|file| file != ".burrow-share");
    out.sort();
    out
}

#[tokio::test]
async fn two_users_sync_into_their_own_shares_and_lose_access_when_revoked_or_disabled() {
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

    // The admin sets everything up, only through the commands.
    let env = AdminEnv::new();
    env.bootstrap();
    let share_a = add_user_with_own_share(&env, ANNA, "disk-one");
    let share_b = add_user_with_own_share(&env, BART, "disk-two");
    let anna = env.enroll(ANNA, "annabelle-e2e-phone");
    let bart = env.enroll(BART, "bartholomew-e2e-tablet");
    let mut server = start_server(&env.config()).await;
    let addr = server.addr;

    // Each user's photo lands in their own share, under its original name and date folder.
    let photo_a = b"synthetic photo of annabelle".to_vec();
    let photo_b = b"synthetic photo of bartholomew".to_vec();
    let (hash_a, hash_b) = (
        burrow_pki::fingerprint(&photo_a),
        burrow_pki::fingerprint(&photo_b),
    );
    assert_eq!(put(&env, &anna, addr, &photo_a, ANNA_NAME).await, 201);
    assert_eq!(put(&env, &bart, addr, &photo_b, BART_NAME).await, 201);
    assert_eq!(
        std::fs::read(share_a.join("2024/05").join(ANNA_NAME)).unwrap(),
        photo_a
    );
    assert_eq!(
        std::fs::read(share_b.join("2024/05").join(BART_NAME)).unwrap(),
        photo_b
    );
    // The same hash again is recognised, not stored twice.
    assert_eq!(put(&env, &anna, addr, &photo_a, ANNA_NAME).await, 200);
    assert_eq!(files_below(&share_a), [format!("2024/05/{ANNA_NAME}")]);

    // Isolation: neither can see or find the other's photo.
    assert_eq!(head(&env, &anna, addr, &photo_a).await, 200);
    assert_eq!(head(&env, &bart, addr, &photo_a).await, 404);
    assert_eq!(head(&env, &anna, addr, &photo_b).await, 404);
    let both = [hash_a.clone(), hash_b.clone()];
    assert_eq!(missing(&env, &bart, addr, &both).await, [hash_a.as_str()]);
    assert_eq!(missing(&env, &anna, addr, &both).await, [hash_b.as_str()]);

    // The very same bytes from the other user are new for them and land in a separate share.
    assert_eq!(put(&env, &bart, addr, &photo_a, SAME_NAME).await, 201);
    assert_eq!(
        std::fs::read(share_b.join("2024/05").join(SAME_NAME)).unwrap(),
        photo_a
    );
    assert_eq!(files_below(&share_a), [format!("2024/05/{ANNA_NAME}")]);
    assert_eq!(
        files_below(&share_b),
        [
            format!("2024/05/{BART_NAME}"),
            format!("2024/05/{SAME_NAME}")
        ]
    );
    assert_eq!(head(&env, &bart, addr, &photo_a).await, 200);

    // Revoking anna's device: her open connection is refused at its next request, and a new
    // one never gets past the handshake. Bart is not affected.
    let mut anna_open = Conn::open(&env, &anna, addr);
    let mut bart_open = Conn::open(&env, &bart, addr);
    assert_eq!(
        anna_open.request("GET", "/v1/whoami".into()).await.status,
        200
    );
    assert_eq!(
        bart_open.request("GET", "/v1/whoami".into()).await.status,
        200
    );
    env.run_ok(&[
        "devices",
        "revoke",
        "--config",
        "{config}",
        "--fingerprint",
        &anna.fingerprint,
    ]);
    let refused = anna_open
        .request("HEAD", format!("/v1/photos/{hash_a}"))
        .await;
    assert_eq!(refused.status, 403);
    assert!(refused.body.is_empty(), "{}", refused.body);
    assert_refused_at_tls(&env, &anna, addr).await;
    assert_eq!(
        bart_open.request("GET", "/v1/whoami".into()).await.status,
        200
    );

    // Disabling bart: the same two refusals, whatever the route.
    env.run_ok(&["users", "disable", "--config", "{config}", "--name", BART]);
    let refused = bart_open
        .request("HEAD", format!("/v1/photos/{hash_b}"))
        .await;
    assert_eq!(refused.status, 403);
    assert_refused_at_tls(&env, &bart, addr).await;

    server.stop();
    let _ = (&mut server.task).await;

    // Nothing the admin or the users chose may appear in the log.
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("listening"),
        "the sink must capture the server's logs: {log:?}"
    );
    let secrets = [
        ANNA,
        BART,
        "annabelle",
        "bartholomew",
        ANNA_NAME,
        BART_NAME,
        SAME_NAME,
        "secret.jpg",
        &hash_a,
        &hash_b,
        &anna.fingerprint,
        &bart.fingerprint,
    ];
    for secret in secrets {
        assert!(!log.contains(secret), "log contains {secret:?}: {log}");
    }
}
