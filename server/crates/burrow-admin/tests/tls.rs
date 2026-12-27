//! The admin tool over real sockets: a rustls client that trusts the generated certificate.

use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use burrow_admin::{
    cli::{Cli, run},
    server::{
        ADMIN_HANDSHAKE_TIMEOUT, AUTH_FILE, CA_FILE, CERT_FILE, CLIENT_CERT_FILE, CLIENT_DIR,
        CLIENT_KEY_FILE, InitReport, KEY_FILE, PeerFilter, Server, init,
    },
};
use burrow_pki::{Authority, NewCa};
use burrow_server::config::Config;
use clap::{CommandFactory, Parser};
use rustls::{
    ClientConfig, HandshakeKind, NamedGroup, RootCertStore,
    client::{KeyShareSelection, KeyShareSelector},
    crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs, aws_lc_rs::kx_group},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};

struct Env {
    dir: tempfile::TempDir,
    config_path: PathBuf,
    state_dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config_path = root.join("burrow.toml");
        fs::write(
            &config_path,
            format!(
                "server_cert = \"{r}/server.pem\"\nserver_key = \"{r}/server.key\"\nca_cert = \"{r}/ca.pem\"\ndatabase = \"{r}/burrow.db\"\nstorage_root = \"{r}/storage\"\n",
                r = root.display()
            ),
        )
        .unwrap();
        Self {
            config_path,
            state_dir: root.join("admin"),
            dir,
        }
    }

    /// Set `limits.handshake_timeout_secs`, the shared key the admin listener must ignore.
    fn set_shared_handshake_timeout(&self, secs: u64) {
        let mut text = fs::read_to_string(&self.config_path).unwrap();
        text.push_str(&format!("[limits]\nhandshake_timeout_secs = {secs}\n"));
        fs::write(&self.config_path, text).unwrap();
    }

    fn init(&self) -> InitReport {
        init(
            &self.config_path,
            &self.state_dir,
            &["localhost".to_owned()],
        )
        .unwrap()
    }

    fn config(&self) -> Config {
        Config::load(&self.config_path).unwrap()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    fn client_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(CLIENT_DIR).join(name)
    }

    /// The client certificate and key `init` wrote for the admin machine.
    fn identity(&self) -> Identity {
        identity_from_pem(
            &fs::read_to_string(self.client_file(CLIENT_CERT_FILE)).unwrap(),
            &fs::read_to_string(self.client_file(CLIENT_KEY_FILE)).unwrap(),
        )
    }

    /// A client that trusts `admin-ca.pem` (not the server certificate: a leaf is no trust root)
    /// and presents the client certificate.
    fn client_config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<ClientConfig> {
        client_config_with(
            &fs::read_to_string(self.file(CA_FILE)).unwrap(),
            Some(self.identity()),
            versions,
        )
    }

    /// Replace `admin-ca.pem` (all the server trusts) with the certificate of `authority`.
    fn trust_instead(&self, authority: &Authority) {
        fs::write(self.file(CA_FILE), authority.cert_pem()).unwrap();
    }

    async fn bind_default(&self) -> Result<Server, burrow_server::BoxError> {
        Server::bind(
            self.config(),
            &self.state_dir,
            "127.0.0.1:0".parse().unwrap(),
            None,
        )
        .await
    }

    async fn bind(&self, filter: PeerFilter) -> Server {
        Server::bind_with_filter(
            self.config(),
            &self.state_dir,
            "127.0.0.1:0".parse().unwrap(),
            None,
            filter,
        )
        .await
        .unwrap()
        .with_failure_delay(Duration::ZERO)
    }
}

fn allow_all() -> PeerFilter {
    Arc::new(|_| true)
}

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

fn start(server: Server) -> Running {
    let addr = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = stopped.await;
    }));
    Running { addr, stop, task }
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// A certificate and its key as PEM text; the key may be PKCS#8 or SEC1 (`EC PRIVATE KEY`).
fn identity_from_pem(cert_pem: &str, key_pem: &str) -> Identity {
    (
        vec![CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()],
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
    )
}

fn client_config_with(
    ca_pem: &str,
    identity: Option<Identity>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    Arc::new(client_config_from(
        aws_lc_rs::default_provider(),
        ca_pem,
        identity,
        versions,
    ))
}

fn client_config_from(
    provider: CryptoProvider,
    ca_pem: &str,
    identity: Option<Identity>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    match identity {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
        None => builder.with_no_client_auth(),
    }
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

/// What a client that was refused can observe: the handshake or the first read fails or ends,
/// and not one byte of an HTTP response ever arrives (TLS 1.3 reports a missing or bad client
/// certificate only after the client considers the handshake done).
async fn assert_refused(config: Arc<ClientConfig>, addr: SocketAddr) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let Ok(mut tls) = tokio_rustls::TlsConnector::from(config)
        .connect(localhost(), tcp)
        .await
    else {
        return;
    };
    let _ = tls.write_all(get("/login").as_bytes()).await;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => out.extend_from_slice(&chunk[..read]),
            Ok(_) => break,
            Err(_) => panic!("a refused client must be closed, not left waiting"),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(out.is_empty(), "{text}");
}

/// The control of every refusal: the right identity gets the login page from the same server.
async fn assert_served(env: &Env, addr: SocketAddr) {
    let page = https(env, addr, &get("/login")).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                out.insert(path.clone(), None);
                walk(&path, out);
            } else if meta.is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.insert(
                    path,
                    Some(target.to_string_lossy().into_owned().into_bytes()),
                );
            } else {
                out.insert(path.clone(), Some(fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, &mut out);
    out
}

/// One HTTP/1.1 request over TLS 1.3; returns the whole response text.
async fn https(env: &Env, addr: SocketAddr, request: &str) -> String {
    https_with(env.client_config(&[&rustls::version::TLS13]), addr, request).await
}

async fn https_with(config: Arc<ClientConfig>, addr: SocketAddr, request: &str) -> String {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(config)
        .connect(localhost(), tcp)
        .await
        .unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    // The server closes after the response; an abrupt close is as good as a clean one.
    while let Ok(read) = tls.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Like `https` for a request built on the spot, so several can be joined.
async fn send(env: &Env, addr: SocketAddr, request: String) -> String {
    https(env, addr, &request).await
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

fn login(password: &str) -> String {
    let body = format!("user=admin&password={password}");
    format!(
        "POST /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A `POST` of a form with a session cookie; `extra` are more header lines (each ending in CRLF).
fn post(path: &str, cookie: Option<&str>, extra: &str, body: &str) -> String {
    let cookie = cookie.map_or_else(String::new, |c| format!("Cookie: {c}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{cookie}{extra}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn get_with(path: &str, cookie: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: {cookie}\r\n\r\n"
    )
}

fn status(response: &str) -> &str {
    response.lines().next().unwrap_or_default()
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response.lines().find_map(|line| {
        let (key, value) = line.split_once(": ")?;
        key.eq_ignore_ascii_case(name).then_some(value)
    })
}

/// `name=value` of the `Set-Cookie` header.
fn session_cookie(response: &str) -> String {
    header(response, "set-cookie")
        .expect("a session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn csrf_of(page: &str) -> String {
    let rest = page
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .expect("a csrf field");
    rest.split('"').next().unwrap().to_owned()
}

const NEW_PASSWORD: &str = "a-new-long-password";

/// Log in with the initial password, change it, and return the session cookie and CSRF token of
/// the session the change started.
async fn first_session(env: &Env, addr: SocketAddr, initial: &str) -> (String, String) {
    let cookie = session_cookie(&https(env, addr, &login(initial)).await);
    let csrf = csrf_of(&https(env, addr, &get_with("/password", &cookie)).await);
    let body = format!(
        "csrf={csrf}&current_password={initial}&new_password={NEW_PASSWORD}&repeat_password={NEW_PASSWORD}"
    );
    let changed = https(env, addr, &post("/password", Some(&cookie), "", &body)).await;
    assert!(status(&changed).contains("303"), "{changed}");
    let cookie = session_cookie(&changed);
    let csrf = csrf_of(&https(env, addr, &get_with("/users", &cookie)).await);
    (cookie, csrf)
}

/// A second logged-in session, after the password was changed.
async fn another_session(env: &Env, addr: SocketAddr) -> (String, String) {
    let answer = https(env, addr, &login(NEW_PASSWORD)).await;
    assert!(status(&answer).contains("303"), "{answer}");
    let cookie = session_cookie(&answer);
    let csrf = csrf_of(&https(env, addr, &get_with("/users", &cookie)).await);
    (cookie, csrf)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o777
}

#[tokio::test]
async fn tls_1_2_only_client_is_refused() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let config = env.client_config(&[&rustls::version::TLS12]);
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let err = tokio_rustls::TlsConnector::from(config)
        .connect(localhost(), tcp)
        .await
        .map(drop)
        .expect_err("the handshake must fail")
        .to_string();
    assert!(err.contains("ProtocolVersion"), "{err}");
}

#[tokio::test]
async fn plain_http_gets_no_page() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let mut tcp = TcpStream::connect(running.addr).await.unwrap();
    tcp.write_all(get("/login").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(!text.starts_with("HTTP/"), "{text}");
    assert!(!text.contains("<form"), "{text}");
}

#[tokio::test]
async fn first_login_over_tls_sets_a_secure_cookie() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);

    let page = https(&env, running.addr, &get("/login")).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(
        page.to_lowercase().contains("content-security-policy"),
        "{page}"
    );

    let answer = https(
        &env,
        running.addr,
        &login(report.password.as_deref().unwrap()),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 303"), "{answer}");
    let lowered = answer.to_lowercase();
    assert!(lowered.contains("location: /password"), "{answer}");
    assert!(
        session_cookie(&answer).starts_with("__Host-sid="),
        "{answer}"
    );
    let cookie = lowered
        .lines()
        .find(|line| line.starts_with("set-cookie:"))
        .expect("a session cookie");
    assert!(cookie.contains("; secure"), "{cookie}");
    assert!(cookie.contains("; httponly"), "{cookie}");
}

const ALL_FILES: [&str; 4] = [CA_FILE, CERT_FILE, KEY_FILE, AUTH_FILE];

#[test]
fn init_creates_private_files_prints_the_ca_fingerprint_and_never_overwrites() {
    let env = Env::new();
    let report = env.init();
    assert_eq!(report.password.as_deref().unwrap().len(), 20);
    assert_eq!(report.ca_fingerprint.len(), 64);
    assert_eq!(report.client_dir, env.state_dir.join(CLIENT_DIR));
    let ca = CertificateDer::from_pem_file(env.file(CA_FILE)).unwrap();
    assert_eq!(burrow_pki::fingerprint(&ca), report.ca_fingerprint);

    // Modes: the state directory and `client/` are private; only keys and the account are 0600.
    assert_eq!(mode(&env.state_dir), 0o700);
    assert_eq!(mode(&report.client_dir), 0o700);
    for (path, expected) in [
        (env.file(CA_FILE), 0o644),
        (env.file(CERT_FILE), 0o644),
        (env.file(KEY_FILE), 0o600),
        (env.file(AUTH_FILE), 0o600),
        (env.client_file(CLIENT_CERT_FILE), 0o644),
        (env.client_file(CLIENT_KEY_FILE), 0o600),
    ] {
        assert_eq!(mode(&path), expected, "{}", path.display());
    }
    // Exactly these files, nothing else (no CA key, no leftover).
    let names: Vec<_> = snapshot(&env.state_dir)
        .keys()
        .map(|path| {
            path.strip_prefix(&env.state_dir)
                .unwrap()
                .display()
                .to_string()
        })
        .collect();
    assert_eq!(
        names,
        [
            AUTH_FILE,
            CA_FILE,
            CERT_FILE,
            KEY_FILE,
            CLIENT_DIR,
            "client/admin-client.key",
            "client/admin-client.pem",
        ]
    );

    let before = snapshot(&env.state_dir);
    let err = init(&env.config_path, &env.state_dir, &["localhost".to_owned()])
        .unwrap_err()
        .to_string();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(before, snapshot(&env.state_dir));
}

#[test]
fn only_the_two_leaf_keys_exist_on_disk_and_the_ca_key_never_does() {
    let env = Env::new();
    env.init();
    let key_holders: Vec<_> = snapshot(&env.state_dir)
        .into_iter()
        .filter_map(|(path, content)| {
            let text = String::from_utf8_lossy(&content?).into_owned();
            text.contains("PRIVATE KEY").then_some(path)
        })
        .collect();
    assert_eq!(
        key_holders,
        [env.file(KEY_FILE), env.client_file(CLIENT_KEY_FILE)]
    );
    // The client key is SEC1 (what macOS imports); the server key is PKCS#8.
    assert!(
        fs::read_to_string(env.client_file(CLIENT_KEY_FILE))
            .unwrap()
            .starts_with("-----BEGIN EC PRIVATE KEY-----")
    );
    // The certificate files hold certificates only.
    for name in [CA_FILE, CERT_FILE] {
        let text = fs::read_to_string(env.file(name)).unwrap();
        assert!(text.starts_with("-----BEGIN CERTIFICATE-----"), "{name}");
        assert_eq!(text.matches("-----BEGIN").count(), 1, "{name}");
    }
}

#[test]
fn init_with_one_file_left_over_creates_nothing_else() {
    let env = Env::new();
    fs::create_dir_all(&env.state_dir).unwrap();
    fs::set_permissions(&env.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(env.file(AUTH_FILE), "keep").unwrap();
    assert!(init(&env.config_path, &env.state_dir, &["localhost".to_owned()]).is_err());
    assert_eq!(
        snapshot(&env.state_dir).keys().collect::<Vec<_>>(),
        [&env.file(AUTH_FILE)]
    );
    assert_eq!(fs::read_to_string(env.file(AUTH_FILE)).unwrap(), "keep");
}

/// Delete the three files the renewal procedure says to delete.
fn delete_server_files(env: &Env) {
    for name in [CA_FILE, CERT_FILE, KEY_FILE] {
        fs::remove_file(env.file(name)).unwrap();
    }
}

#[tokio::test]
async fn renewal_keeps_the_account_replaces_every_certificate_and_kills_the_old_client() {
    let env = Env::new();
    let first = env.init();
    let auth_before = fs::read(env.file(AUTH_FILE)).unwrap();
    let old_files: Vec<_> = [
        env.file(CA_FILE),
        env.file(CERT_FILE),
        env.file(KEY_FILE),
        env.client_file(CLIENT_CERT_FILE),
        env.client_file(CLIENT_KEY_FILE),
    ]
    .iter()
    .map(|path| fs::read(path).unwrap())
    .collect();
    let old_client = ClientHolder::new(&env);
    fs::set_permissions(env.file(AUTH_FILE), fs::Permissions::from_mode(0o400)).unwrap();
    delete_server_files(&env);
    // The admin deleted the client key from the server, as the instructions say.
    fs::remove_file(env.client_file(CLIENT_KEY_FILE)).unwrap();

    let renewed = env.init();
    assert!(renewed.password.is_none());
    assert_eq!(renewed.ca_fingerprint.len(), 64);
    assert_ne!(renewed.ca_fingerprint, first.ca_fingerprint);
    assert_eq!(renewed.client_dir, first.client_dir);
    let ca = CertificateDer::from_pem_file(env.file(CA_FILE)).unwrap();
    assert_eq!(burrow_pki::fingerprint(&ca), renewed.ca_fingerprint);
    for (path, old) in [
        env.file(CA_FILE),
        env.file(CERT_FILE),
        env.file(KEY_FILE),
        env.client_file(CLIENT_CERT_FILE),
        env.client_file(CLIENT_KEY_FILE),
    ]
    .iter()
    .zip(&old_files)
    {
        assert_ne!(&fs::read(path).unwrap(), old, "{}", path.display());
    }
    assert_eq!(fs::read(env.file(AUTH_FILE)).unwrap(), auth_before);
    assert_eq!(mode(&env.file(AUTH_FILE)), 0o400);
    assert_eq!(mode(&env.file(KEY_FILE)), 0o600);
    assert_eq!(mode(&env.client_file(CLIENT_KEY_FILE)), 0o600);

    // The server on the renewed state takes the new client certificate, not the old one, and
    // the password printed by the first `init` still works.
    fs::set_permissions(env.file(AUTH_FILE), fs::Permissions::from_mode(0o600)).unwrap();
    let running = start(env.bind(allow_all()).await);
    assert_refused(old_client.config_for(&env), running.addr).await;
    let answer = https(
        &env,
        running.addr,
        &login(first.password.as_deref().unwrap()),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 303"), "{answer}");
}

/// The identity of a previous `init`, kept to prove the next one refuses it.
struct ClientHolder {
    cert: String,
    key: String,
}

impl ClientHolder {
    fn new(env: &Env) -> Self {
        Self {
            cert: fs::read_to_string(env.client_file(CLIENT_CERT_FILE)).unwrap(),
            key: fs::read_to_string(env.client_file(CLIENT_KEY_FILE)).unwrap(),
        }
    }

    /// Trusts the server's current CA, presents the old certificate.
    fn config_for(&self, env: &Env) -> Arc<ClientConfig> {
        client_config_with(
            &fs::read_to_string(env.file(CA_FILE)).unwrap(),
            Some(identity_from_pem(&self.cert, &self.key)),
            &[&rustls::version::TLS13],
        )
    }
}

#[test]
fn renewal_recreates_a_missing_client_directory() {
    let env = Env::new();
    env.init();
    delete_server_files(&env);
    fs::remove_dir_all(env.state_dir.join(CLIENT_DIR)).unwrap();
    let renewed = env.init();
    assert!(renewed.password.is_none());
    assert_eq!(mode(&renewed.client_dir), 0o700);
    assert!(env.client_file(CLIENT_KEY_FILE).exists());
}

#[test]
fn renewal_refuses_a_partial_set_and_an_invalid_account_and_changes_nothing() {
    for kept in [CA_FILE, CERT_FILE, KEY_FILE] {
        let env = Env::new();
        env.init();
        for name in [CA_FILE, CERT_FILE, KEY_FILE] {
            if name != kept {
                fs::remove_file(env.file(name)).unwrap();
            }
        }
        let before = snapshot(&env.state_dir);
        let err = init(&env.config_path, &env.state_dir, &["localhost".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{kept}: {err}");
        assert_eq!(before, snapshot(&env.state_dir));
    }

    // A loose account file is not renewed under: nothing is created.
    let env = Env::new();
    env.init();
    delete_server_files(&env);
    fs::set_permissions(env.file(AUTH_FILE), fs::Permissions::from_mode(0o644)).unwrap();
    let before = snapshot(&env.state_dir);
    assert!(init(&env.config_path, &env.state_dir, &["localhost".to_owned()]).is_err());
    assert_eq!(before, snapshot(&env.state_dir));
}

#[test]
fn a_fresh_install_refuses_any_leftover_and_changes_nothing() {
    let leftovers = [
        CA_FILE,
        CERT_FILE,
        KEY_FILE,
        "client/admin-client.pem",
        "client/admin-client.key",
    ];
    for leftover in leftovers {
        let env = Env::new();
        fs::create_dir_all(env.state_dir.join(CLIENT_DIR)).unwrap();
        fs::set_permissions(&env.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            env.state_dir.join(CLIENT_DIR),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::write(env.state_dir.join(leftover), "mine").unwrap();
        let before = snapshot(&env.state_dir);
        let err = init(&env.config_path, &env.state_dir, &["localhost".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{leftover}: {err}");
        assert_eq!(before, snapshot(&env.state_dir), "{leftover}");
    }
}

#[test]
fn a_renewal_never_follows_or_replaces_a_link_or_a_directory_in_client() {
    for (name, make) in [
        ("a symlinked certificate", 0),
        ("a symlinked key", 1),
        ("a directory instead of the key", 2),
        ("a symlinked client directory", 3),
    ] {
        let env = Env::new();
        env.init();
        delete_server_files(&env);
        let outside = env.dir.path().join("outside");
        fs::write(&outside, "precious").unwrap();
        let client = env.state_dir.join(CLIENT_DIR);
        match make {
            0 => {
                fs::remove_file(env.client_file(CLIENT_CERT_FILE)).unwrap();
                std::os::unix::fs::symlink(&outside, env.client_file(CLIENT_CERT_FILE)).unwrap();
            }
            1 => {
                fs::remove_file(env.client_file(CLIENT_KEY_FILE)).unwrap();
                std::os::unix::fs::symlink(&outside, env.client_file(CLIENT_KEY_FILE)).unwrap();
            }
            2 => {
                fs::remove_file(env.client_file(CLIENT_KEY_FILE)).unwrap();
                fs::create_dir(env.client_file(CLIENT_KEY_FILE)).unwrap();
            }
            _ => {
                let moved = env.dir.path().join("moved-client");
                fs::rename(&client, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &client).unwrap();
            }
        }
        let before = snapshot(&env.state_dir);
        assert!(
            init(&env.config_path, &env.state_dir, &["localhost".to_owned()]).is_err(),
            "{name}"
        );
        assert_eq!(before, snapshot(&env.state_dir), "{name}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "precious", "{name}");
    }
}

#[test]
fn a_renewal_that_cannot_replace_the_old_client_files_changes_nothing() {
    let env = Env::new();
    env.init();
    delete_server_files(&env);
    let client = env.state_dir.join(CLIENT_DIR);
    fs::set_permissions(&client, fs::Permissions::from_mode(0o500)).unwrap();
    let before = snapshot(&env.state_dir);
    let result = init(&env.config_path, &env.state_dir, &["localhost".to_owned()]);
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err());
    assert_eq!(before, snapshot(&env.state_dir));
}

#[test]
fn init_refuses_a_bad_name_and_a_bad_config_and_leaves_nothing() {
    let env = Env::new();
    assert!(
        init(
            &env.config_path,
            &env.state_dir,
            &["not a name!".to_owned()]
        )
        .is_err()
    );
    // Nothing but the (empty, private) state directory exists.
    assert!(snapshot(&env.state_dir).is_empty());
    assert!(
        init(
            &env.dir.path().join("missing.toml"),
            &env.state_dir,
            &["a".to_owned()]
        )
        .is_err()
    );
}

#[tokio::test]
async fn serve_refuses_to_start_without_init_or_with_a_loose_key() {
    let env = Env::new();
    let err = env
        .bind_default()
        .await
        .map(drop)
        .expect_err("no init")
        .to_string();
    assert!(err.contains("burrow-admin init"), "{err}");

    env.init();
    for name in ALL_FILES {
        let path = env.file(name);
        let content = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let err = env
            .bind_default()
            .await
            .map(drop)
            .expect_err("missing file")
            .to_string();
        assert!(err.contains("burrow-admin init"), "{name}: {err}");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fs::set_permissions(env.file(KEY_FILE), fs::Permissions::from_mode(0o640)).unwrap();
    let err = env
        .bind_default()
        .await
        .map(drop)
        .expect_err("loose key")
        .to_string();
    assert!(err.contains("group or others"), "{err}");
    fs::set_permissions(env.file(KEY_FILE), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(env.bind_default().await.is_ok());
}

#[tokio::test]
async fn a_rejected_peer_is_closed_without_a_handshake() {
    let env = Env::new();
    let report = env.init();
    let allow = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicUsize::new(0));
    let filter: PeerFilter = {
        let (allow, seen) = (allow.clone(), seen.clone());
        Arc::new(move |ip: IpAddr| {
            assert!(ip.is_loopback());
            seen.fetch_add(1, Ordering::SeqCst);
            allow.load(Ordering::SeqCst)
        })
    };
    let running = start(env.bind(filter).await);

    // Dropped at once: the read ends (EOF or reset) instead of waiting for a ClientHello.
    let mut tcp = TcpStream::connect(running.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .expect("a rejected peer must be closed, not left waiting");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // Control: an allowed peer is left waiting for its ClientHello, then served.
    allow.store(true, Ordering::SeqCst);
    let mut waiting = TcpStream::connect(running.addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), waiting.read(&mut buf))
            .await
            .is_err()
    );
    let answer = https(
        &env,
        running.addr,
        &login(report.password.as_deref().unwrap()),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 303"), "{answer}");
}

#[tokio::test]
async fn run_stops_on_shutdown() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let page = https(&env, running.addr, &get("/login")).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    running.stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), running.task)
        .await
        .expect("run must return after the shutdown signal")
        .unwrap();
    assert!(TcpStream::connect(running.addr).await.is_err());
}

/// A writer that accepts `ok` writes and then fails every one after.
struct FailingWriter {
    ok: usize,
}

impl std::io::Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.ok == 0 {
            return Err(std::io::Error::other("closed"));
        }
        self.ok -= 1;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn init_reports_a_failing_output_at_every_line() {
    // `init` prints six lines in twelve writes (a line with a value is written in pieces); the
    // error of each one must reach the caller.
    for ok in 0..12 {
        let env = Env::new();
        let cli = Cli::try_parse_from([
            "burrow-admin",
            "init",
            "--config",
            env.config_path.to_str().unwrap(),
            "--state-dir",
            env.state_dir.to_str().unwrap(),
            "--san",
            "localhost",
        ])
        .unwrap();
        let mut out = FailingWriter { ok };
        assert!(
            run(cli, &mut out, async {}).await.is_err(),
            "after {ok} writes"
        );
    }
}

#[tokio::test]
async fn renewal_reports_a_failing_output_at_every_line() {
    // The renewal report is four lines in eight writes.
    for ok in 0..8 {
        let env = Env::new();
        env.init();
        delete_server_files(&env);
        let cli = Cli::try_parse_from([
            "burrow-admin",
            "init",
            "--config",
            env.config_path.to_str().unwrap(),
            "--state-dir",
            env.state_dir.to_str().unwrap(),
            "--san",
            "localhost",
        ])
        .unwrap();
        let mut out = FailingWriter { ok };
        assert!(
            run(cli, &mut out, async {}).await.is_err(),
            "after {ok} writes"
        );
    }
}

/// The account is written through `admin-auth.json.tmp`; a non-empty directory of that name
/// cannot be removed, so the account step (the last one) fails after every other file exists.
fn block_the_account(env: &Env) {
    let blocker = env.state_dir.join(format!("{AUTH_FILE}.tmp"));
    fs::create_dir(&blocker).unwrap();
    fs::write(blocker.join("keep"), "x").unwrap();
}

#[test]
fn init_that_fails_after_the_client_key_removes_every_file_and_the_client_directory() {
    let env = Env::new();
    fs::create_dir_all(&env.state_dir).unwrap();
    fs::set_permissions(&env.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    block_the_account(&env);
    let before = snapshot(&env.state_dir);
    assert!(init(&env.config_path, &env.state_dir, &["localhost".to_owned()]).is_err());
    assert_eq!(before, snapshot(&env.state_dir));
    assert!(!env.state_dir.join(CLIENT_DIR).exists());
}

#[test]
fn init_that_fails_keeps_a_client_directory_it_did_not_create() {
    let env = Env::new();
    fs::create_dir_all(env.state_dir.join(CLIENT_DIR)).unwrap();
    fs::set_permissions(&env.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        env.state_dir.join(CLIENT_DIR),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    block_the_account(&env);
    let before = snapshot(&env.state_dir);
    assert!(init(&env.config_path, &env.state_dir, &["localhost".to_owned()]).is_err());
    assert_eq!(before, snapshot(&env.state_dir));
    assert!(env.state_dir.join(CLIENT_DIR).is_dir());
}

#[tokio::test]
async fn shutdown_closes_an_idle_keep_alive_connection_without_waiting() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let config = env.client_config(&[&rustls::version::TLS13]);
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(config)
        .connect(localhost(), tcp)
        .await
        .unwrap();
    // No `Connection: close`: the connection stays open and idle after the response.
    tls.write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut chunk = [0u8; 8192];
    let read = tls.read(&mut chunk).await.unwrap();
    assert!(chunk[..read].starts_with(b"HTTP/1.1 200"));
    running.stop.send(()).unwrap();
    // Far below the ten-second grace period: the open connection is told to wind down.
    tokio::time::timeout(Duration::from_secs(5), running.task)
        .await
        .expect("an idle connection must not hold the shutdown")
        .unwrap();
}

#[test]
fn usage_lines_parse() {
    Cli::command().debug_assert();
    let init = Cli::try_parse_from([
        "burrow-admin",
        "init",
        "--config",
        "c.toml",
        "--state-dir",
        "s",
        "--san",
        "a.lan",
        "--san",
        "10.0.0.2",
    ])
    .unwrap();
    assert!(format!("{init:?}").contains("a.lan"));
    Cli::try_parse_from([
        "burrow-admin",
        "serve",
        "--config",
        "c.toml",
        "--state-dir",
        "s",
        "--listen",
        "0.0.0.0:8444",
        "--ca-dir",
        "ca",
    ])
    .unwrap();
    Cli::try_parse_from([
        "burrow-admin",
        "serve",
        "--config",
        "c.toml",
        "--state-dir",
        "s",
        "--listen",
        "[::]:8444",
    ])
    .unwrap();
    // `--san` is required, and so is `--listen`.
    assert!(
        Cli::try_parse_from(["burrow-admin", "init", "--config", "c", "--state-dir", "s"]).is_err()
    );
    assert!(
        Cli::try_parse_from(["burrow-admin", "serve", "--config", "c", "--state-dir", "s"])
            .is_err()
    );
}

#[tokio::test]
async fn the_commands_print_the_secrets_once_and_one_start_line() {
    let env = Env::new();
    let args = |extra: &[&str]| {
        let mut all = vec![
            "burrow-admin".to_owned(),
            extra[0].to_owned(),
            "--config".to_owned(),
            env.config_path.display().to_string(),
            "--state-dir".to_owned(),
            env.state_dir.display().to_string(),
        ];
        all.extend(extra[1..].iter().map(|arg| (*arg).to_owned()));
        Cli::try_parse_from(all).unwrap()
    };

    let mut out = Vec::new();
    run(args(&["init", "--san", "localhost"]), &mut out, async {})
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    let password = text
        .lines()
        .find_map(|line| line.strip_prefix("initial password: "))
        .expect("the password line");
    assert_eq!(password.len(), 20);
    let ca = CertificateDer::from_pem_file(env.file(CA_FILE)).unwrap();
    let client_dir = env.state_dir.join(CLIENT_DIR);
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            "user: admin".to_owned(),
            format!("initial password: {password}"),
            format!("admin CA sha256: {}", burrow_pki::fingerprint(&ca)),
            format!("client files: {}", client_dir.display()),
            "Copy admin-ca.pem and the client files to the admin machine, then delete admin-client.key from this server.".to_owned(),
            "This is the only time the password is shown. It must be changed at the first login.".to_owned(),
        ]
    );
    assert!(
        !fs::read_to_string(env.file(AUTH_FILE))
            .unwrap()
            .contains(password)
    );

    // Renewal prints the new CA fingerprint and no password.
    delete_server_files(&env);
    let mut out = Vec::new();
    run(args(&["init", "--san", "localhost"]), &mut out, async {})
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    let ca = CertificateDer::from_pem_file(env.file(CA_FILE)).unwrap();
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            format!("admin CA sha256: {}", burrow_pki::fingerprint(&ca)),
            format!("client files: {}", client_dir.display()),
            "Copy admin-ca.pem and the client files to the admin machine, then delete admin-client.key from this server.".to_owned(),
            "The certificates were renewed. The existing password is unchanged and no password is printed.".to_owned(),
        ]
    );

    let mut out = Vec::new();
    run(
        args(&["serve", "--listen", "127.0.0.1:0"]),
        &mut out,
        tokio::time::sleep(Duration::from_millis(50)),
    )
    .await
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("listening https://127.0.0.1:"), "{text}");

    // Without `init` the command fails and prints nothing.
    let other = Env::new();
    let mut out = Vec::new();
    let cli = Cli::try_parse_from([
        "burrow-admin",
        "serve",
        "--config",
        other.config_path.to_str().unwrap(),
        "--state-dir",
        other.state_dir.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
    ])
    .unwrap();
    assert!(run(cli, &mut out, async {}).await.is_err());
    assert!(out.is_empty());
}

#[tokio::test]
async fn a_foreign_origin_on_a_post_is_refused_and_changes_nothing() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    let cookie = session_cookie(
        &https(
            &env,
            running.addr,
            &login(report.password.as_deref().unwrap()),
        )
        .await,
    );
    let csrf = csrf_of(&https(&env, running.addr, &get_with("/password", &cookie)).await);
    let body = format!(
        "csrf={csrf}&current_password={}&new_password={NEW_PASSWORD}&repeat_password={NEW_PASSWORD}",
        report.password.as_deref().unwrap()
    );
    for origin in ["https://evil.example", "http://localhost", "null"] {
        let extra = format!("Origin: {origin}\r\n");
        let answer = https(
            &env,
            running.addr,
            &post("/password", Some(&cookie), &extra, &body),
        )
        .await;
        assert!(status(&answer).contains("403"), "{origin}: {answer}");
    }
    // The same request from this very origin goes through, which proves the body was fine.
    let extra = "Origin: https://localhost\r\n";
    let answer = https(
        &env,
        running.addr,
        &post("/password", Some(&cookie), extra, &body),
    )
    .await;
    assert!(status(&answer).contains("303"), "{answer}");
}

#[tokio::test]
async fn five_wrong_logins_lock_the_sixth_even_with_the_right_password() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    for _ in 0..5 {
        let answer = https(&env, running.addr, &login("wrong-password")).await;
        assert!(status(&answer).contains("200"), "{answer}");
    }
    let locked = https(
        &env,
        running.addr,
        &login(report.password.as_deref().unwrap()),
    )
    .await;
    assert!(status(&locked).contains("429"), "{locked}");
    assert!(header(&locked, "set-cookie").is_none(), "{locked}");
}

#[tokio::test]
async fn the_forced_password_change_confines_every_page_until_it_is_done() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    let cookie = session_cookie(
        &https(
            &env,
            running.addr,
            &login(report.password.as_deref().unwrap()),
        )
        .await,
    );
    let pages = ["/", "/users", "/devices", "/enroll", "/ca", "/nothing"];
    for path in pages {
        let answer = https(&env, running.addr, &get_with(path, &cookie)).await;
        assert!(status(&answer).contains("303"), "{path}: {answer}");
        assert_eq!(header(&answer, "location"), Some("/password"), "{path}");
    }
    let form = https(&env, running.addr, &get_with("/password", &cookie)).await;
    assert!(status(&form).contains("200"), "{form}");

    let (fresh, _) = first_session(&env, running.addr, report.password.as_deref().unwrap()).await;
    for path in ["/", "/users", "/devices", "/enroll", "/ca"] {
        let answer = https(&env, running.addr, &get_with(path, &fresh)).await;
        assert!(status(&answer).contains("200"), "{path}: {answer}");
    }
}

#[tokio::test]
async fn a_post_without_the_csrf_token_changes_nothing() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    let cookie = session_cookie(
        &https(
            &env,
            running.addr,
            &login(report.password.as_deref().unwrap()),
        )
        .await,
    );
    let body = format!(
        "current_password={}&new_password={NEW_PASSWORD}&repeat_password={NEW_PASSWORD}",
        report.password.as_deref().unwrap()
    );
    let answer = https(
        &env,
        running.addr,
        &post("/password", Some(&cookie), "", &body),
    )
    .await;
    assert!(status(&answer).contains("403"), "{answer}");
    // The initial password still works and still has to be changed.
    let again = https(
        &env,
        running.addr,
        &login(report.password.as_deref().unwrap()),
    )
    .await;
    assert_eq!(header(&again, "location"), Some("/password"), "{again}");
    let new = https(&env, running.addr, &login(NEW_PASSWORD)).await;
    assert!(status(&new).contains("200"), "{new}");
}

#[tokio::test]
async fn concurrent_wrong_reauthentications_end_only_their_own_session() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    let (a, a_csrf) = first_session(&env, running.addr, report.password.as_deref().unwrap()).await;
    let (b, b_csrf) = another_session(&env, running.addr).await;
    let (c, _) = another_session(&env, running.addr).await;
    let wrong = |cookie: &str, csrf: &str| {
        let body = format!("csrf={csrf}&name=nobody&confirm_password=wrong-password");
        post("/users/disable", Some(cookie), "", &body)
    };
    let alive =
        |answer: &str| status(answer).contains("403") && answer.contains("password is wrong");
    let ended = |answer: &str| {
        status(answer).contains("303")
            && header(answer, "location") == Some("/login")
            && header(answer, "set-cookie").is_some_and(|c| c.contains("Max-Age=0"))
    };

    for _ in 0..2 {
        let (one, two) = tokio::join!(
            send(&env, running.addr, wrong(&a, &a_csrf)),
            send(&env, running.addr, wrong(&b, &b_csrf)),
        );
        assert!(alive(&one) && alive(&two), "{one}\n{two}");
    }
    // The third wrong answer ends session A; B has one failure left and C was never involved.
    let (one, two) = tokio::join!(
        send(&env, running.addr, wrong(&a, &a_csrf)),
        send(&env, running.addr, get_with("/users", &b)),
    );
    assert!(ended(&one), "{one}");
    assert!(status(&two).contains("200"), "{two}");
    let gone = https(&env, running.addr, &get_with("/users", &a)).await;
    assert_eq!(header(&gone, "location"), Some("/login"), "{gone}");
    let mine = https(&env, running.addr, &wrong(&b, &b_csrf)).await;
    assert!(ended(&mine), "{mine}");
    let other = https(&env, running.addr, &get_with("/users", &c)).await;
    assert!(status(&other).contains("200"), "{other}");
    // Re-authentication never fed the login lockout.
    let login_again = https(&env, running.addr, &login(NEW_PASSWORD)).await;
    assert!(status(&login_again).contains("303"), "{login_again}");
}

#[tokio::test]
async fn a_client_without_a_certificate_gets_no_http_byte() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let anonymous = client_config_with(
        &fs::read_to_string(env.file(CA_FILE)).unwrap(),
        None,
        &[&rustls::version::TLS13],
    );
    assert_refused(anonymous, running.addr).await;
    assert_served(&env, running.addr).await;
}

#[tokio::test]
async fn a_certificate_from_another_admin_ca_is_refused() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    // What a second `init` (in another directory) would give the admin of another server.
    let other = Env::new();
    other.init();
    let ca = fs::read_to_string(env.file(CA_FILE)).unwrap();
    let foreign = client_config_with(&ca, Some(other.identity()), &[&rustls::version::TLS13]);
    assert_refused(foreign, running.addr).await;
    assert_served(&env, running.addr).await;
}

#[tokio::test]
async fn a_certificate_from_the_device_ca_is_refused() {
    let env = Env::new();
    env.init();
    let running = start(env.bind(allow_all()).await);
    let device_ca = NewCa::create().unwrap();
    let issued = Authority::from_pem(&device_ca.cert_pem, &device_ca.key_pem)
        .unwrap()
        .issue_admin_client("Burrow admin")
        .unwrap();
    let config = client_config_with(
        &fs::read_to_string(env.file(CA_FILE)).unwrap(),
        Some(identity_from_pem(&issued.cert_pem, &issued.key_pem)),
        &[&rustls::version::TLS13],
    );
    assert_refused(config, running.addr).await;
    assert_served(&env, running.addr).await;
}

#[tokio::test]
async fn only_a_client_auth_certificate_from_the_trusted_ca_is_accepted() {
    // The CA key is never stored, so the test swaps in a CA it holds: the server then trusts it
    // (the client still trusts the original CA to verify the server certificate).
    let env = Env::new();
    env.init();
    let server_ca = fs::read_to_string(env.file(CA_FILE)).unwrap();
    let authority = Authority::generate("Burrow admin CA", 30).unwrap();
    env.trust_instead(&authority);
    let running = start(env.bind(allow_all()).await);
    let versions: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    // Control: a clientAuth certificate from that CA gets in, so the next refusal is about the
    // certificate's usage and nothing else.
    let good = authority.issue_admin_client("Burrow admin").unwrap();
    let config = client_config_with(
        &server_ca,
        Some(identity_from_pem(&good.cert_pem, &good.key_pem)),
        versions,
    );
    let page = https_with(config, running.addr, &get("/login")).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");

    // A serverAuth-only certificate from the same CA is not a client certificate.
    let server_only = authority.issue_server(&["localhost".to_owned()]).unwrap();
    let config = client_config_with(
        &server_ca,
        Some(identity_from_pem(
            &server_only.cert_pem,
            &server_only.key_pem,
        )),
        versions,
    );
    assert_refused(config, running.addr).await;
}

#[tokio::test]
async fn the_right_certificate_and_a_wrong_password_is_still_refused() {
    let env = Env::new();
    let report = env.init();
    let running = start(env.bind(allow_all()).await);
    // Certificate alone: no session.
    let wrong = https(&env, running.addr, &login("wrong-password")).await;
    assert!(status(&wrong).contains("200"), "{wrong}");
    assert!(header(&wrong, "set-cookie").is_none(), "{wrong}");
    let page = https(&env, running.addr, &get("/")).await;
    assert_eq!(header(&page, "location"), Some("/login"), "{page}");
    // Both factors: in.
    let right = https(
        &env,
        running.addr,
        &login(report.password.as_deref().unwrap()),
    )
    .await;
    assert!(status(&right).contains("303"), "{right}");
}

#[tokio::test]
async fn serve_refuses_a_ca_file_that_is_not_one_certificate() {
    let env = Env::new();
    env.init();
    let ca = fs::read_to_string(env.file(CA_FILE)).unwrap();
    fs::write(env.file(CA_FILE), format!("{ca}{ca}")).unwrap();
    let err = env
        .bind_default()
        .await
        .map(drop)
        .expect_err("two CA certificates")
        .to_string();
    assert!(err.contains("exactly one"), "{err}");
}

#[tokio::test]
async fn a_client_that_never_finishes_the_handshake_is_closed() {
    // A browser waits for the keychain prompt inside the handshake, so the real limit must be
    // long; the old shared default of ten seconds must not come back.
    assert!(ADMIN_HANDSHAKE_TIMEOUT >= Duration::from_secs(30));
    let env = Env::new();
    env.init();
    let running = start(
        env.bind(allow_all())
            .await
            .with_handshake_timeout(Duration::from_millis(200)),
    );
    let mut tcp = TcpStream::connect(running.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .expect("the handshake timeout must close a silent client");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert_served(&env, running.addr).await;
}

#[tokio::test]
async fn the_listener_ignores_the_shared_handshake_timeout_of_the_config() {
    let env = Env::new();
    env.set_shared_handshake_timeout(1);
    env.init();
    assert_eq!(
        env.config().limits.handshake_timeout(),
        Duration::from_secs(1)
    );
    let running = start(env.bind(allow_all()).await);
    let mut tcp = TcpStream::connect(running.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // Past the configured second the socket must still be open: a read stays pending.
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_millis(300), tcp.read(&mut buf)).await;
    assert!(
        read.is_err(),
        "the listener closed the client early: {read:?}"
    );
    drop(tcp);
    assert_served(&env, running.addr).await;
}

/// The admin's own client, offering only these key exchange groups.
fn offering(env: &Env, groups: &[&'static dyn SupportedKxGroup]) -> ClientConfig {
    client_config_from(
        CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        },
        &fs::read_to_string(env.file(CA_FILE)).unwrap(),
        Some(env.identity()),
        &[&rustls::version::TLS13],
    )
}

/// How the handshake went and which group it used, or why it failed.
async fn key_exchange(
    config: ClientConfig,
    addr: SocketAddr,
) -> std::io::Result<(Option<HandshakeKind>, Option<NamedGroup>)> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(localhost(), tcp)
        .await?;
    let connection = tls.get_ref().1;
    Ok((
        connection.handshake_kind(),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
    ))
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
async fn the_admin_listener_accepts_only_the_listed_key_exchange_groups() {
    let env = Env::new();
    env.init();
    let server = start(env.bind(allow_all()).await);
    for group in [kx_group::X25519, kx_group::SECP256R1] {
        let err = key_exchange(offering(&env, &[group]), server.addr)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HandshakeFailure"), "{err}");
    }
    for group in [
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519MLKEM768,
        kx_group::SECP384R1,
    ] {
        let (_, negotiated) = key_exchange(offering(&env, &[group]), server.addr)
            .await
            .unwrap();
        assert_eq!(negotiated, Some(group.name()));
    }
    let mut config = offering(&env, &[kx_group::X25519MLKEM768, kx_group::X25519]);
    config.kx_selector = &SecondShareOnly;
    let (kind, negotiated) = key_exchange(config, server.addr).await.unwrap();
    assert_eq!(kind, Some(HandshakeKind::FullWithHelloRetryRequest));
    assert_eq!(negotiated, Some(NamedGroup::X25519MLKEM768));
    server.stop.send(()).unwrap();
    server.task.await.unwrap();
}
