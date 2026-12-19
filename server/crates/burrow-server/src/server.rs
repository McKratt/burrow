//! The accept loop: TLS 1.3 with a mandatory registered client certificate in front
//! of the HTTP application, with limits that apply before authentication.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto::Builder, graceful::GracefulShutdown},
    service::TowerToHyperService,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    BoxError,
    app::{DeviceFingerprint, router},
    config::Config,
    registry::Registry,
    tls::server_config,
};

/// Most requests one HTTP/2 connection may have in flight.
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;
/// Largest HTTP/2 header list (bytes) a client may send.
const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
/// HTTP/2 liveness pings, so a vanished peer does not hold a connection slot forever.
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long open connections get to finish after the shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

pub struct Server {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    max_connections: usize,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
}

impl Server {
    /// Open the registry (applying migrations), load the certificates and bind the listener.
    ///
    /// # Errors
    ///
    /// Fails when the registry, a certificate or key, or the listen address is unusable.
    pub async fn bind(config: &Config) -> Result<Self, BoxError> {
        let registry = Registry::new(config.database.clone());
        registry.migrate()?;
        let tls = server_config(config, registry.clone())?;
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(tls),
            router: router(registry),
            max_connections: config.limits.max_connections,
            handshake_timeout: config.limits.handshake_timeout(),
            header_read_timeout: config.limits.header_read_timeout(),
        })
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
        let graceful = GracefulShutdown::new();
        let this = Arc::new(Context {
            acceptor: self.acceptor,
            router: self.router,
            handshake_timeout: self.handshake_timeout,
            header_read_timeout: self.header_read_timeout,
        });
        tokio::pin!(shutdown);
        tracing::info!(address = %self.listener.local_addr().map_or_else(|_| "?".into(), |a| a.to_string()), "listening");

        loop {
            // The permit is taken before accept(): over the cap, clients wait in the
            // kernel backlog and cost nothing but a socket until a slot frees up.
            let permit = tokio::select! {
                () = &mut shutdown => break,
                permit = connections.clone().acquire_owned() => permit.expect("the semaphore is never closed"),
            };
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => accepted,
            };
            match accepted {
                Ok((tcp, _peer)) => {
                    tokio::spawn(serve_connection(
                        this.clone(),
                        tcp,
                        permit,
                        graceful.watcher(),
                    ));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }

        drop(self.listener);
        tracing::info!("shutting down");
        if tokio::time::timeout(SHUTDOWN_GRACE, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("open connections did not finish in time");
        }
    }
}

struct Context {
    acceptor: TlsAcceptor,
    router: Router,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
}

async fn serve_connection(
    context: Arc<Context>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
    watcher: hyper_util::server::graceful::Watcher,
) {
    let _permit = permit; // held until the connection ends, whatever the outcome
    let Ok(handshake) =
        tokio::time::timeout(context.handshake_timeout, context.acceptor.accept(tcp)).await
    else {
        tracing::debug!("TLS handshake timed out");
        return;
    };
    let tls = match handshake {
        Ok(tls) => tls,
        Err(err) => {
            tracing::debug!(error = %err, "TLS handshake failed");
            return;
        }
    };
    // The verifier already required a certificate; no certificate here is a bug, so refuse.
    let Some(leaf) = tls.get_ref().1.peer_certificates().and_then(<[_]>::first) else {
        tracing::error!(
            "handshake completed without a client certificate; dropping the connection"
        );
        return;
    };
    let fingerprint = DeviceFingerprint(burrow_pki::fingerprint(leaf));
    let app = context.router.clone().layer(Extension(fingerprint));

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(context.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .keep_alive_interval(H2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT);
    let connection = builder.serve_connection(TokioIo::new(tls), TowerToHyperService::new(app));
    if let Err(err) = watcher.watch(connection).await {
        tracing::debug!(error = %err, "connection ended with an error");
    }
}
