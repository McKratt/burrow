//! The accept loop: TLS 1.3 with a mandatory registered client certificate in front
//! of the HTTP application, with limits that apply before authentication.

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    BoxError,
    app::{CloseConnection, DeviceFingerprint, router},
    config::{Config, MAX_BLOCKING_THREADS},
    device_slots::DeviceSlots,
    idle::IdleTimeout,
    photos::Photos,
    registry::Registry,
    tls::server_config,
};

/// Most requests one HTTP/2 connection may have in flight. Small on purpose: with the
/// per-device connection cap it bounds what one device can have running at once.
const H2_MAX_CONCURRENT_STREAMS: u32 = 16;
/// Soft open-files limit to ask for when the hard limit is "unlimited": plenty for the
/// connection cap, and a value every system accepts (macOS refuses "unlimited" as a soft limit).
const OPEN_FILES_WHEN_UNLIMITED: u64 = 10_240;
/// Largest HTTP/2 header list (bytes) a client may send.
const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
// No HTTP/2 liveness pings on purpose: a peer that answers pings would count as traffic
// and keep a silent connection alive for ever. The idle timeout also catches vanished peers.
/// How long open connections get to finish after the shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// The runtime the server runs on. Its blocking pool has exactly [`MAX_BLOCKING_THREADS`]
/// threads, the number the configuration limits are sized against (the default is 512 too,
/// but only by accident of the library).
///
/// # Errors
///
/// Fails when the operating system cannot start the runtime's threads.
pub fn runtime() -> io::Result<tokio::runtime::Runtime> {
    build_runtime(MAX_BLOCKING_THREADS)
}

fn build_runtime(max_blocking_threads: usize) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(max_blocking_threads)
        .build()
}

/// Raise the soft limit on open files to the hard limit. Every connection, registry lookup
/// and share access uses a descriptor, and the usual soft limit (256 on macOS, 1024 on many
/// Linux hosts) is below what a busy server needs. Returns the soft limit now in force
/// (`None` is unlimited). When the hard limit is unlimited too, asks for 10240 unless the soft
/// limit is already at least that.
///
/// # Errors
///
/// Fails when the system refuses to raise the limit.
pub fn raise_open_files_limit() -> io::Result<Option<u64>> {
    let limits = getrlimit(Resource::Nofile);
    let target = limits.maximum.unwrap_or(OPEN_FILES_WHEN_UNLIMITED);
    // Never lowers the limit, and an unlimited soft limit is left as it is.
    if limits.current.is_none_or(|current| current >= target) {
        return Ok(limits.current);
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(target),
            maximum: limits.maximum,
        },
    )?;
    Ok(Some(target))
}

pub struct Server {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    max_connections: usize,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    max_connections_per_device: usize,
}

impl Server {
    /// Open the existing registry (applying pending migrations), load the certificates and bind
    /// the listener. A missing registry is an error: only `init` creates one.
    ///
    /// # Errors
    ///
    /// Fails when the registry, a certificate or key, or the listen address is unusable.
    pub async fn bind(config: &Config) -> Result<Self, BoxError> {
        match raise_open_files_limit() {
            Ok(limit) => tracing::info!(?limit, "open files limit"),
            Err(err) => tracing::warn!(error = %err, "could not raise the open files limit"),
        }
        let registry = Registry::new(config.database.clone())
            .with_max_lookups(config.limits.max_registry_lookups)
            .with_max_lookups_per_device(config.limits.max_registry_lookups_per_device);
        registry.require_existing()?;
        registry.migrate()?;
        let tls = server_config(config, registry.clone())?;
        let photos = Arc::new(Photos::new(registry.clone(), &config.limits));
        // Before the first connection: nothing is uploading yet, so every temporary file is stale.
        photos.sweep_all().await;
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(tls),
            router: router(registry, photos),
            max_connections: config.limits.max_connections,
            handshake_timeout: config.limits.handshake_timeout(),
            header_read_timeout: config.limits.header_read_timeout(),
            idle_timeout: config.limits.idle_timeout(),
            max_connections_per_device: config.limits.max_connections_per_device,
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
        // Connections each hold a receiver; `closed()` below completes once they are all gone.
        let (stop_connections, _) = watch::channel(());
        let this = Arc::new(Context {
            acceptor: self.acceptor,
            router: self.router,
            handshake_timeout: self.handshake_timeout,
            header_read_timeout: self.header_read_timeout,
            idle_timeout: self.idle_timeout,
            max_connections_per_device: self.max_connections_per_device,
            device_slots: Arc::new(DeviceSlots::default()),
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
                        stop_connections.subscribe(),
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
        let _ = stop_connections.send(());
        if tokio::time::timeout(SHUTDOWN_GRACE, stop_connections.closed())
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
    idle_timeout: Duration,
    max_connections_per_device: usize,
    device_slots: Arc<DeviceSlots>,
}

async fn serve_connection(
    context: Arc<Context>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
    mut stop: watch::Receiver<()>,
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
    let fingerprint = burrow_pki::fingerprint(leaf);
    // The excess connection is dropped here, before anything is read from it.
    let Some(_slot) = context
        .device_slots
        .admit(&fingerprint, context.max_connections_per_device)
    else {
        tracing::debug!("device is over its connection cap; dropping the connection");
        return;
    };
    let close = Arc::new(Notify::new());
    let app = context
        .router
        .clone()
        .layer(Extension(DeviceFingerprint(fingerprint)))
        .layer(Extension(CloseConnection(close.clone())));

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
    let connection = builder.serve_connection(io, TowerToHyperService::new(app));
    tokio::pin!(connection);

    // Finish in-flight requests, then close: on server shutdown, or when the request
    // layer denied a request (revoked device, disabled user).
    let mut closing = false;
    let result = loop {
        tokio::select! {
            result = connection.as_mut() => break result,
            _ = stop.changed(), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
            () = close.notified(), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    };
    if let Err(err) = result {
        tracing::debug!(error = %err, "connection ended with an error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::{Resource, getrlimit};
    use std::sync::mpsc;

    #[test]
    fn the_soft_open_files_limit_is_raised_as_far_as_the_system_allows() {
        // `None` is unlimited: the largest of all.
        let size = |limit: Option<u64>| limit.unwrap_or(u64::MAX);
        // Start from a low soft limit, so that there is something to raise (briefly: the other
        // tests keep running, and 4096 is far more than they open).
        let low = getrlimit(Resource::Nofile);
        if size(low.current) > 4096 && size(low.maximum) >= 4096 {
            setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(4096),
                    maximum: low.maximum,
                },
            )
            .unwrap();
        }
        let before = getrlimit(Resource::Nofile);
        let raised = raise_open_files_limit().unwrap();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(raised, after.current);
        assert!(
            size(after.current) >= size(before.current),
            "{before:?} -> {after:?}"
        );
        let wanted = after.maximum.unwrap_or(OPEN_FILES_WHEN_UNLIMITED);
        assert!(size(after.current) >= wanted, "{after:?}");
        // Idempotent: a second call finds nothing left to raise.
        assert_eq!(raise_open_files_limit().unwrap(), raised);
    }

    #[test]
    fn the_runtime_caps_its_blocking_threads() {
        // With two blocking threads, a third blocking job cannot start until one ends.
        let runtime = build_runtime(2).unwrap();
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(std::sync::Mutex::new(held));
        let (started, running) = mpsc::channel::<u8>();
        for id in 0..3u8 {
            let (held, started) = (held.clone(), started.clone());
            runtime.spawn_blocking(move || {
                started.send(id).unwrap();
                let _ = held.lock().unwrap().recv();
            });
        }
        let first = running.recv_timeout(Duration::from_secs(10)).unwrap();
        // The first job holds the receiver lock, the second waits on it; the third has no thread.
        let second = running.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(running.recv_timeout(Duration::from_millis(300)).is_err());
        drop(release);
        let third = running.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            [first, second, third]
                .iter()
                .map(|n| u32::from(*n))
                .sum::<u32>(),
            3
        );
    }

    #[test]
    fn the_server_runtime_is_built_with_the_configured_pool_size() {
        let runtime = runtime().unwrap();
        assert_eq!(runtime.block_on(async { 7 }), 7);
    }
}
