//! `init` (admin CA, server and client certificates, account) and the TLS accept loop in front of
//! the admin pages: TLS 1.3 only, a client certificate from the admin CA is mandatory, and no
//! peer outside the local network gets a handshake.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::Router;
use burrow_pki::Authority;
use burrow_server::{
    BoxError,
    admin::{ensure_dir, require_absent, write_new},
    config::Config,
    idle::IdleTimeout,
    tls::{load_ca_cert, load_certs, load_private_key},
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use rustls::{
    RootCertStore, ServerConfig,
    server::{NoServerSessionStorage, WebPkiClientVerifier},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    credentials::Credentials,
    pages::{AppState, router},
    web::allowed_peer,
};

pub const CA_FILE: &str = "admin-ca.pem";
pub const CERT_FILE: &str = "admin-cert.pem";
pub const KEY_FILE: &str = "admin-key.pem";
pub const AUTH_FILE: &str = "admin-auth.json";
/// The directory of `init`'s output meant for the admin machine (the CA certificate is
/// `admin-ca.pem` next to it).
pub const CLIENT_DIR: &str = "client";
pub const CLIENT_CERT_FILE: &str = "admin-client.pem";
pub const CLIENT_KEY_FILE: &str = "admin-client.key";

/// Browsers wait for the keychain prompt or the certificate picker inside the TLS handshake, so
/// the shared `handshake_timeout_secs` (10 s by default) is far too short for this listener.
pub const ADMIN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

const KEY_MODE: u32 = 0o600;
const CERT_MODE: u32 = 0o644;
const H2_MAX_CONCURRENT_STREAMS: u32 = 16;
const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
const CA_COMMON_NAME: &str = "Burrow admin CA";
const CLIENT_COMMON_NAME: &str = "Burrow admin";
/// The CA, and so the certificates it signs (they are clamped to its end), last a year.
const CA_VALIDITY_DAYS: i64 = 365;
/// How long open connections get to finish after the shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Decides, from the peer address alone, whether a connection gets a TLS handshake.
pub type PeerFilter = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// What `init` created. The password and the client files are shown to the admin once; there is
/// no password when only the certificates were renewed.
#[derive(Debug)]
pub struct InitReport {
    pub password: Option<String>,
    pub ca_fingerprint: String,
    pub client_dir: PathBuf,
}

/// Create the admin CA (in memory only: its key is never written anywhere), the server
/// certificate and key, a client certificate and key for the admin machine (in `client/`) and
/// the account in `state_dir`. Refuses, changing nothing, when any of these files already exists,
/// except for a renewal: when only the account exists (and is valid), the certificates are all
/// made again and the account file is left untouched, so the password stays. A failure removes
/// exactly what this call created.
///
/// # Errors
///
/// Fails when the configuration is invalid, a file exists, or a file cannot be written.
pub fn init(config_path: &Path, state_dir: &Path, sans: &[String]) -> Result<InitReport, BoxError> {
    Config::load(config_path)?;
    ensure_dir(state_dir)?;
    let files = Files::new(state_dir);
    let exists = |path: &Path| std::fs::symlink_metadata(path).is_ok();
    let renew =
        exists(&files.auth) && !exists(&files.ca) && !exists(&files.cert) && !exists(&files.key);
    // Never follow a link: `client/` and what is in it must be ours.
    let client_dir_is_new = !exists(&files.client_dir);
    if !client_dir_is_new && !is_real_dir(&files.client_dir) {
        return Err(format!("{} is not a directory", files.client_dir.display()).into());
    }
    let stale_client_files = if renew {
        Credentials::load(&files.auth)?;
        let stale: Vec<&Path> = [&files.client_cert, &files.client_key]
            .into_iter()
            .map(PathBuf::as_path)
            .filter(|path| exists(path))
            .collect();
        if let Some(path) = stale.iter().find(|path| !is_regular_file(path)) {
            return Err(format!(
                "{} is not a regular file; refusing to replace it",
                path.display()
            )
            .into());
        }
        stale
    } else {
        require_absent(&[
            &files.auth,
            &files.ca,
            &files.cert,
            &files.key,
            &files.client_cert,
            &files.client_key,
        ])?;
        Vec::new()
    };

    let authority = Authority::generate(CA_COMMON_NAME, CA_VALIDITY_DAYS)?;
    let server = authority.issue_server(sans)?;
    let client = authority.issue_admin_client(CLIENT_COMMON_NAME)?;
    // The authority, with the CA key, is dropped here: nothing below can write it.
    let ca_fingerprint = authority.fingerprint();
    let ca_pem = authority.cert_pem().to_owned();
    drop(authority);

    for path in stale_client_files {
        std::fs::remove_file(path)
            .map_err(|err| format!("cannot replace {}: {err}", path.display()))?;
    }
    let mut created = Vec::new();
    let written = (|| -> Result<Option<String>, BoxError> {
        let mut put = |path: &PathBuf, content: &str, mode: u32| -> Result<(), BoxError> {
            write_new(path, content, mode)?;
            created.push(path.clone());
            Ok(())
        };
        put(&files.ca, &ca_pem, CERT_MODE)?;
        put(&files.key, &server.key_pem, KEY_MODE)?;
        put(&files.cert, &server.cert_pem, CERT_MODE)?;
        ensure_dir(&files.client_dir)?;
        put(&files.client_cert, &client.cert_pem, CERT_MODE)?;
        put(&files.client_key, &client.key_pem, KEY_MODE)?;
        if renew {
            return Ok(None);
        }
        // Last: it is the one file whose own failure leaves nothing behind to remove.
        Credentials::create(&files.auth).map(Some)
    })();
    match written {
        Ok(password) => Ok(InitReport {
            password,
            ca_fingerprint,
            client_dir: files.client_dir,
        }),
        Err(err) => {
            // Everything in `created` is ours (made above), so removing it cannot hurt anybody.
            for path in created {
                let _ = std::fs::remove_file(path);
            }
            if client_dir_is_new {
                let _ = std::fs::remove_dir(&files.client_dir);
            }
            Err(err)
        }
    }
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

struct Files {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    auth: PathBuf,
    client_dir: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

impl Files {
    fn new(state_dir: &Path) -> Self {
        let client_dir = state_dir.join(CLIENT_DIR);
        Self {
            ca: state_dir.join(CA_FILE),
            cert: state_dir.join(CERT_FILE),
            key: state_dir.join(KEY_FILE),
            auth: state_dir.join(AUTH_FILE),
            client_cert: client_dir.join(CLIENT_CERT_FILE),
            client_key: client_dir.join(CLIENT_KEY_FILE),
            client_dir,
        }
    }
}

pub struct Server {
    state: Arc<AppState>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    filter: PeerFilter,
    max_connections: usize,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
}

impl Server {
    /// Load what `init` created and bind the listener. Peers outside the local network are dropped.
    ///
    /// # Errors
    ///
    /// Fails when `init` was not run (the CA certificate, the server certificate, its key or
    /// the account is missing), the key file is accessible by group or others, or the listen
    /// address is unusable.
    pub async fn bind(
        config: Config,
        state_dir: &Path,
        listen: SocketAddr,
        ca_dir: Option<PathBuf>,
    ) -> Result<Self, BoxError> {
        Self::bind_with_filter(config, state_dir, listen, ca_dir, Arc::new(allowed_peer)).await
    }

    /// Like [`Server::bind`], with the peer filter replaced (tests prove a rejected peer gets
    /// no handshake).
    ///
    /// # Errors
    ///
    /// The same as [`Server::bind`].
    pub async fn bind_with_filter(
        config: Config,
        state_dir: &Path,
        listen: SocketAddr,
        ca_dir: Option<PathBuf>,
        filter: PeerFilter,
    ) -> Result<Self, BoxError> {
        let files = Files::new(state_dir);
        for path in [&files.auth, &files.ca, &files.cert, &files.key] {
            if !path.exists() {
                return Err(format!(
                    "{} is missing; run `burrow-admin init` first",
                    path.display()
                )
                .into());
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        // The admin CA is the only trust root: no device certificate, no anonymous client.
        let mut roots = RootCertStore::empty();
        roots.add(load_ca_cert(&files.ca)?)?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(load_certs(&files.cert)?, load_private_key(&files.key)?)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.session_storage = Arc::new(NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
        let limits = &config.limits;
        let (max_connections, header_read_timeout, idle_timeout) = (
            limits.max_connections,
            limits.header_read_timeout(),
            limits.idle_timeout(),
        );
        let state = AppState::new(config, ca_dir, Credentials::load(&files.auth)?, files.auth);
        let listener = TcpListener::bind(listen).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            router: router(state.clone()),
            state,
            filter,
            max_connections,
            handshake_timeout: ADMIN_HANDSHAKE_TIMEOUT,
            header_read_timeout,
            idle_timeout,
        })
    }

    /// Replace the pause after the first wrong login (1 s, doubling up to 8 s). A hook for tests,
    /// which cannot wait for the real delays; the commands never call it.
    #[must_use]
    pub fn with_failure_delay(self, delay: Duration) -> Self {
        self.state.throttle.lock().unwrap().delay = delay;
        self
    }

    /// Replace the time a client gets to finish the TLS handshake ([`ADMIN_HANDSHAKE_TIMEOUT`]).
    /// A hook for tests, which cannot wait a minute; the commands never call it.
    #[must_use]
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// The address actually bound (useful with port 0).
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot report the bound address of a live listener.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .expect("a bound listener has an address")
    }

    /// Serve until `shutdown` completes, then stop accepting and let open connections finish.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let connections = Arc::new(Semaphore::new(self.max_connections));
        // Connections each hold a receiver; `closed()` below completes once they are all gone.
        let (stop_connections, _) = watch::channel(());
        let context = Arc::new(Context {
            acceptor: self.acceptor,
            router: self.router,
            handshake_timeout: self.handshake_timeout,
            header_read_timeout: self.header_read_timeout,
            idle_timeout: self.idle_timeout,
        });
        tokio::pin!(shutdown);
        loop {
            // The permit is taken before accept(): over the cap, clients wait in the kernel backlog.
            let permit = tokio::select! {
                () = &mut shutdown => break,
                permit = connections.clone().acquire_owned() => permit.expect("the semaphore is never closed"),
            };
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => accepted,
            };
            match accepted {
                // A peer outside the local network is dropped before a single byte is read.
                Ok((tcp, peer)) if (self.filter)(peer.ip()) => {
                    tokio::spawn(serve_connection(
                        context.clone(),
                        tcp,
                        permit,
                        stop_connections.subscribe(),
                    ));
                }
                Ok(_) => {}
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        drop(self.listener);
        let _ = stop_connections.send(());
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, stop_connections.closed()).await;
    }
}

struct Context {
    acceptor: TlsAcceptor,
    router: Router,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
}

async fn serve_connection(
    context: Arc<Context>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
    mut stop: watch::Receiver<()>,
) {
    let _permit = permit; // held until the connection ends, whatever the outcome
    let Ok(Ok(tls)) =
        tokio::time::timeout(context.handshake_timeout, context.acceptor.accept(tcp)).await
    else {
        return;
    };
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(context.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    let io = TokioIo::new(IdleTimeout::new(tls, context.idle_timeout));
    let connection = builder.serve_connection(io, TowerToHyperService::new(context.router.clone()));
    tokio::pin!(connection);
    // Finish in-flight requests, then close, when the server shuts down.
    let mut closing = false;
    loop {
        tokio::select! {
            _ = connection.as_mut() => break,
            _ = stop.changed(), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}
