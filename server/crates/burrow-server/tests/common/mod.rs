//! Test fixtures. Every certificate and key is generated here, at test time:
//! nothing is committed, and every certificate gets an explicit random serial.
#![allow(dead_code)] // each test binary uses a different subset

use std::{
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use burrow_pki::{fingerprint, random_serial};
use burrow_server::{
    config::{Config, Limits, LogLevel},
    registry::{Registry, unix_now},
    server::Server,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{sync::oneshot, task::JoinHandle};

pub mod admin_env;

pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Write a secret file the way an admin must: readable by its owner only.
pub fn write_private(path: &std::path::Path, content: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(content.as_bytes()).unwrap();
}

/// Make every file and folder the server creates prove it sets its modes explicitly: with
/// this umask, anything that leaned on the default would come out unreadable for the group.
pub fn strict_umask() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o077));
    });
}

pub fn share_path(base: &std::path::Path, user: &str) -> PathBuf {
    base.join("shares").join(user)
}

/// A user whose share is a real folder holding its marker, as `users add` leaves it.
pub fn add_user_with_share(registry: &Registry, base: &std::path::Path, name: &str) -> i64 {
    let path = share_path(base, name);
    std::fs::create_dir_all(&path).unwrap();
    registry
        .add_user(
            name,
            path.to_str().unwrap(),
            |_| Ok(()),
            |id| burrow_server::share_marker::write_share_marker_at(&File::open(&path)?, id),
        )
        .unwrap()
}

/// Check the marker of the share folder at `path` through an open handle to it.
pub fn verify_marker(
    path: &std::path::Path,
    user_id: i64,
) -> Result<(), burrow_server::share_marker::MarkerError> {
    let folder = File::open(path).map_err(burrow_server::share_marker::MarkerError::Io)?;
    burrow_server::share_marker::verify_share_marker_at(&folder, user_id)
}

/// A certificate with its private key, as a device or the server would hold it.
#[derive(Clone)]
pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

impl Identity {
    pub fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }
}

#[derive(Clone, Copy)]
pub enum Validity {
    Valid,
    Expired,
}

pub struct Ca {
    pub cert: CertificateDer<'static>,
    pub cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn base_params(common_name: &str, validity: Validity) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.serial_number = Some(SerialNumber::from_slice(&random_serial()));
    let now = time::OffsetDateTime::now_utc();
    match validity {
        Validity::Valid => {
            params.not_before = now - time::Duration::hours(1);
            params.not_after = now + time::Duration::days(30);
        }
        Validity::Expired => {
            params.not_before = now - time::Duration::days(30);
            params.not_after = now - time::Duration::days(1);
        }
    }
    params
}

impl Ca {
    pub fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = base_params(name, Validity::Valid);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Self {
            cert: cert.der().clone(),
            cert_pem: cert.pem(),
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(
        &self,
        cn: &str,
        validity: Validity,
        eku: ExtendedKeyUsagePurpose,
        sans: Vec<SanType>,
    ) -> Identity {
        let key = KeyPair::generate().unwrap();
        let mut params = base_params(cn, validity);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        params.subject_alt_names = sans;
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Identity {
            cert: cert.der().clone(),
            key: key.serialize_der(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            fingerprint: fingerprint(cert.der()),
        }
    }

    /// A server certificate (EKU `serverAuth`) valid for `localhost` and `127.0.0.1`.
    pub fn server(&self) -> Identity {
        self.leaf(
            "burrow test server",
            Validity::Valid,
            ExtendedKeyUsagePurpose::ServerAuth,
            vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
            ],
        )
    }

    /// A device certificate (EKU `clientAuth`).
    pub fn client(&self, validity: Validity) -> Identity {
        self.leaf(
            "burrow test device",
            validity,
            ExtendedKeyUsagePurpose::ClientAuth,
            Vec::new(),
        )
    }
}

/// Everything a server test needs: a running server plus one client per scenario.
pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub ca: Ca,
    pub registry: Registry,
    pub config: Config,
    pub alice: Identity,
    pub bob: Identity,
    /// Valid certificate from the right CA that was never registered.
    pub unregistered: Identity,
    /// Registered in the registry, but signed by a different CA.
    pub foreign: Identity,
    /// Signed by a different CA and not registered: only the chain check can explain the alert.
    pub foreign_unregistered: Identity,
    /// Registered, but the certificate itself has expired.
    pub expired: Identity,
    /// Registered then revoked.
    pub revoked: Identity,
    /// Registered for a user who is then disabled.
    pub disabled_user: Identity,
    /// Valid certificate whose registry entry has expired.
    pub expired_in_registry: Identity,
    pub alice_id: i64,
    pub bob_id: i64,
}

#[derive(Default)]
pub struct FixtureOptions {
    pub limits: Limits,
    /// Replace the server certificate (to test certificate purposes).
    pub server_identity: Option<fn(&Ca) -> Identity>,
}

impl Fixture {
    pub fn new(options: FixtureOptions) -> Self {
        strict_umask();
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("burrow test ca");
        let other_ca = Ca::new("some other ca");
        let server = options
            .server_identity
            .map_or_else(|| ca.server(), |make| make(&ca));
        let path = |name: &str| -> PathBuf { dir.path().join(name) };
        std::fs::write(path("ca.pem"), &ca.cert_pem).unwrap();
        std::fs::write(path("server.pem"), &server.cert_pem).unwrap();
        write_private(&path("server.key"), &server.key_pem);

        let registry = Registry::new(path("registry.sqlite"));
        registry.migrate().unwrap();
        let now = unix_now();
        let alice_id = add_user_with_share(&registry, dir.path(), "alice");
        let bob_id = add_user_with_share(&registry, dir.path(), "bob");
        let carol_id = add_user_with_share(&registry, dir.path(), "carol");
        let register = |identity: &Identity, user: i64, expires_at: i64| {
            registry
                .insert_device(&identity.fingerprint, user, "test device", now, expires_at)
                .unwrap();
        };
        let week = now + 7 * 24 * 3600;

        let alice = ca.client(Validity::Valid);
        register(&alice, alice_id, week);
        let bob = ca.client(Validity::Valid);
        register(&bob, bob_id, week);
        let foreign = other_ca.client(Validity::Valid);
        register(&foreign, alice_id, week);
        let foreign_unregistered = other_ca.client(Validity::Valid);
        let expired = ca.client(Validity::Expired);
        register(&expired, alice_id, week);
        let revoked = ca.client(Validity::Valid);
        register(&revoked, alice_id, week);
        registry.revoke_device(&revoked.fingerprint, now).unwrap();
        let disabled_user = ca.client(Validity::Valid);
        register(&disabled_user, carol_id, week);
        registry.disable_user(carol_id, now).unwrap();
        let expired_in_registry = ca.client(Validity::Valid);
        register(&expired_in_registry, alice_id, now - 10);
        let unregistered = ca.client(Validity::Valid);

        let config = Config {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            server_cert: path("server.pem"),
            server_key: path("server.key"),
            ca_cert: path("ca.pem"),
            database: path("registry.sqlite"),
            storage_root: path("storage"),
            log_level: LogLevel::Info,
            limits: options.limits,
        };
        Self {
            dir,
            ca,
            registry,
            config,
            alice,
            bob,
            unregistered,
            foreign,
            foreign_unregistered,
            expired,
            revoked,
            disabled_user,
            expired_in_registry,
            alice_id,
            bob_id,
        }
    }

    /// The share folder of a fixture user (`alice`, `bob` or `carol`).
    pub fn share(&self, user: &str) -> PathBuf {
        share_path(self.dir.path(), user)
    }

    /// Add a user with a real share folder (and its marker) and one registered device.
    pub fn add_user_with_device(&self, name: &str) -> (i64, Identity) {
        let id = add_user_with_share(&self.registry, self.dir.path(), name);
        let device = self.ca.client(Validity::Valid);
        self.registry
            .insert_device(
                &device.fingerprint,
                id,
                "test device",
                unix_now(),
                unix_now() + 7 * 24 * 3600,
            )
            .unwrap();
        (id, device)
    }

    pub async fn start(&self) -> RunningServer {
        start_server(&self.config).await
    }

    /// Write the fixture's configuration as a TOML file listening on `listen`, as an admin would.
    pub fn write_config_file(&self, listen: SocketAddr) -> PathBuf {
        let c = &self.config;
        let text = format!(
            "listen = \"{listen}\"\nserver_cert = {:?}\nserver_key = {:?}\nca_cert = {:?}\ndatabase = {:?}\nstorage_root = {:?}\nlog_level = \"info\"\n",
            c.server_cert, c.server_key, c.ca_cert, c.database, c.storage_root
        );
        let path = self.dir.path().join("burrow.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    /// A client configuration that trusts this fixture's CA, TLS 1.3 only.
    pub fn client_config(&self, identity: Option<&Identity>) -> ClientConfig {
        client_config(&self.ca.cert, identity, &[&rustls::version::TLS13])
    }
}

/// Start a server on the given configuration, as `serve` does, and keep it running in the background.
pub async fn start_server(config: &Config) -> RunningServer {
    let server = Server::bind(config).await.expect("server starts");
    let addr = server.local_addr();
    let (shutdown, stop) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = stop.await;
    }));
    RunningServer {
        addr,
        shutdown: Some(shutdown),
        task,
    }
}

pub struct RunningServer {
    pub addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    pub task: JoinHandle<()>,
}

impl RunningServer {
    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn client_config(
    trusted_ca: &CertificateDer<'static>,
    identity: Option<&Identity>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ClientConfig {
    client_config_with(provider(), trusted_ca, identity, versions)
}

/// A TLS 1.3 client that offers only these key exchange groups.
pub fn client_config_offering(
    trusted_ca: &CertificateDer<'static>,
    identity: Option<&Identity>,
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> ClientConfig {
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    client_config_with(
        Arc::new(provider),
        trusted_ca,
        identity,
        &[&rustls::version::TLS13],
    )
}

fn client_config_with(
    provider: Arc<rustls::crypto::CryptoProvider>,
    trusted_ca: &CertificateDer<'static>,
    identity: Option<&Identity>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(trusted_ca.clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some(id) => builder
            .with_client_auth_cert(vec![id.cert.clone()], id.key_der())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// An HTTP/2 client over mTLS, for tests that need several requests in flight on one
/// connection. The returned task ends when the connection does.
pub async fn h2_connect<B>(
    fixture: &Fixture,
    addr: SocketAddr,
    identity: &Identity,
) -> (hyper::client::conn::http2::SendRequest<B>, JoinHandle<()>)
where
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let mut config = fixture.client_config(Some(identity));
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    (
        sender,
        tokio::spawn(async move {
            let _ = connection.await;
        }),
    )
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// The raw status line and headers, lower-cased.
    pub head: String,
    pub body: String,
}

/// A blocking TLS client. Blocking keeps the semantics of a real peer simple:
/// TLS 1.3 clients finish their handshake before the server has judged their
/// certificate, so rejections only show up on the first read.
pub struct Client {
    stream: StreamOwned<ClientConnection, TcpStream>,
}

impl Client {
    pub fn open(addr: SocketAddr, config: ClientConfig) -> Self {
        let tcp = TcpStream::connect(addr).expect("tcp connect");
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn =
            ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
                .unwrap();
        Self {
            stream: StreamOwned::new(conn, tcp),
        }
    }

    /// Finish the TLS handshake (as the client sees it).
    pub fn handshake(&mut self) -> io::Result<()> {
        let (conn, tcp) = (&mut self.stream.conn, &mut self.stream.sock);
        while conn.is_handshaking() {
            conn.complete_io(tcp)?;
        }
        Ok(())
    }

    pub fn handshake_kind(&self) -> Option<rustls::HandshakeKind> {
        self.stream.conn.handshake_kind()
    }

    /// The key exchange group of this connection.
    pub fn group(&self) -> Option<rustls::NamedGroup> {
        self.stream
            .conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    pub fn alpn(&self) -> Option<Vec<u8>> {
        self.stream.conn.alpn_protocol().map(<[u8]>::to_vec)
    }

    /// Send a keep-alive `GET` and read one response, or fail at the TLS or socket level.
    pub fn get(&mut self, path: &str) -> io::Result<Response> {
        self.request("GET", path)
    }

    pub fn request(&mut self, method: &str, path: &str) -> io::Result<Response> {
        write!(
            self.stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
        )?;
        self.stream.flush()?;
        self.read_response()
    }

    /// Send one request with a `Content-Length` body and read the response.
    pub fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> io::Result<Response> {
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        self.stream.write_all(head.as_bytes())?;
        self.stream.write_all(body)?;
        self.stream.flush()?;
        self.read_response()
    }

    /// Send one request with a chunked body (no `Content-Length`) and read the response.
    pub fn send_chunked(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        chunks: &[&[u8]],
    ) -> io::Result<Response> {
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n"
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        for chunk in chunks {
            bytes.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            bytes.extend_from_slice(chunk);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\n\r\n");
        self.stream.write_all(&bytes)?;
        self.stream.flush()?;
        self.read_response()
    }

    pub fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.stream.read_exact(buf)
    }

    pub fn send_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes)?;
        self.stream.flush()
    }

    pub fn read_response(&mut self) -> io::Result<Response> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if self.stream.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "closed before response headers",
                ));
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).to_string();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status line");
        let length = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        self.stream.read_exact(&mut body)?;
        Ok(Response {
            status,
            head: head.to_ascii_lowercase(),
            body: String::from_utf8_lossy(&body).to_string(),
        })
    }

    /// Read until the connection ends; returns what came back (headers included).
    pub fn read_to_end(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.stream.read_to_end(&mut out)?;
        Ok(out)
    }

    /// For clients that must be refused: complete the client side of the handshake, then
    /// wait for the server's verdict without sending any request. Panics if the server
    /// accepts the connection; returns the TLS-level error otherwise.
    pub fn expect_tls_rejection(mut self) -> String {
        if let Err(err) = self.handshake() {
            return err.to_string();
        }
        let mut byte = [0u8; 1];
        match self.stream.read(&mut byte) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                panic!("server accepted the client: no TLS error within the timeout")
            }
            Err(err) => err.to_string(),
            Ok(0) => panic!("connection closed without any TLS alert"),
            Ok(_) => panic!("server sent application data to a client that must be rejected"),
        }
    }
}

/// Run blocking client code without stalling the async runtime that hosts the server.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("client task")
}
