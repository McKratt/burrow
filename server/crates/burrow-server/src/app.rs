//! The HTTP application: routes, the per-request registry check and the identity extractor.
//!
//! Identity flows one way only. The accept loop attaches the fingerprint of the
//! peer certificate it verified ([`DeviceFingerprint`], not constructible outside
//! this crate); a layer in front of every route resolves it against the registry
//! on every request and attaches the resulting [`AuthenticatedUser`]. Handlers
//! learn who is calling only through that extractor, never from the request
//! contents, so no header, path or body can name or change the user.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Request, State},
    http::{HeaderValue, StatusCode, Version, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use tokio::sync::Notify;

use crate::{
    photo_api,
    photos::Photos,
    registry::{AuthenticatedUser, Registry, unix_now},
};

/// Fingerprint of the client certificate the TLS handshake verified for this connection.
#[derive(Clone)]
pub(crate) struct DeviceFingerprint(pub(crate) String);

/// Lets the request layer ask the accept loop to shut this connection down.
#[derive(Clone)]
pub(crate) struct CloseConnection(pub(crate) Arc<Notify>);

/// The routes alone: private, so none can be served without the registry layer.
fn routes(photos: Arc<Photos>) -> Router {
    Router::new()
        .route("/v1/whoami", get(whoami))
        .merge(photo_api::routes(photos))
}

/// Build the application. Every route, and the fallback, sits behind the registry layer.
pub fn router(registry: Registry, photos: Arc<Photos>) -> Router {
    routes(photos).layer(middleware::from_fn_with_state(
        registry,
        require_registered_device,
    ))
}

/// Re-check the registry for every request, so a revoked device or disabled
/// user is cut off at its next request even on a connection opened earlier.
/// Fail closed: no fingerprint, no answer or a denial all stop the request here, and every
/// refusal also closes the connection. A denial is a 403; no answer (registry down, or
/// lookups saturated) is a 503.
async fn require_registered_device(
    State(registry): State<Registry>,
    mut request: Request,
    next: Next,
) -> Response {
    let close = request.extensions().get::<CloseConnection>().cloned();
    let version = request.version();
    let Some(DeviceFingerprint(fingerprint)) =
        request.extensions().get::<DeviceFingerprint>().cloned()
    else {
        return refuse(StatusCode::UNAUTHORIZED, close, version);
    };
    match registry
        .lookup_device_limited(&fingerprint, unix_now())
        .await
    {
        Ok(Some(user)) => {
            request.extensions_mut().insert(user);
            next.run(request).await
        }
        Ok(None) => refuse(StatusCode::FORBIDDEN, close, version),
        // No answer is not a revocation: 503 tells the client to retry later, and the request
        // is still refused (fail closed).
        Err(error) => {
            tracing::warn!(
                ?error,
                "registry lookup gave no answer; refusing the request"
            );
            refuse(StatusCode::SERVICE_UNAVAILABLE, close, version)
        }
    }
}

/// A refusal that also ends the connection: `Connection: close` for HTTP/1 (the header
/// does not exist in HTTP/2), and a shutdown signal to the accept loop for both.
fn refuse(status: StatusCode, close: Option<CloseConnection>, version: Version) -> Response {
    let mut response = status.into_response();
    if version <= Version::HTTP_11 {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    if let Some(CloseConnection(notify)) = close {
        notify.notify_one();
    }
    response
}

impl<S: Send + Sync> FromRequestParts<S> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AuthenticatedUser>()
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}

#[derive(Serialize)]
struct WhoAmI {
    user: String,
    device_fingerprint: String,
}

async fn whoami(user: AuthenticatedUser) -> Json<WhoAmI> {
    Json(WhoAmI {
        user: user.user_name().to_owned(),
        device_fingerprint: user.device_fingerprint().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::unix_now;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use std::time::Duration;
    use tower::ServiceExt;

    struct Env {
        _dir: tempfile::TempDir,
        registry: Registry,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite"));
        registry.migrate().unwrap();
        let alice = registry.insert_user("alice", "/srv/alice").unwrap();
        registry.insert_user("bob", "/srv/bob").unwrap();
        registry
            .insert_device("aa11", alice, "phone", 0, unix_now() + 1000)
            .unwrap();
        Env {
            _dir: dir,
            registry,
        }
    }

    fn app(env: &Env) -> Router {
        let photos = Photos::new(env.registry.clone(), &crate::config::Limits::default());
        router(env.registry.clone(), Arc::new(photos))
    }

    async fn call(
        env: &Env,
        fingerprint: Option<&str>,
        uri: &str,
        extra_header: Option<(&str, &str)>,
    ) -> (u16, String) {
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        if let Some(fp) = fingerprint {
            request
                .extensions_mut()
                .insert(DeviceFingerprint(fp.to_owned()));
        }
        if let Some((name, value)) = extra_header {
            request.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let response = app(env).oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn whoami_reports_the_registry_identity() {
        let env = env();
        let (status, body) = call(&env, Some("aa11"), "/v1/whoami", None).await;
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"user":"alice","device_fingerprint":"aa11"}"#);
    }

    #[tokio::test]
    async fn a_request_without_a_connection_identity_is_refused() {
        let env = env();
        assert_eq!(call(&env, None, "/v1/whoami", None).await.0, 401);
        assert_eq!(call(&env, None, "/anything", None).await.0, 401);
    }

    #[tokio::test]
    async fn an_unknown_device_is_refused_on_every_route() {
        let env = env();
        assert_eq!(call(&env, Some("zz99"), "/v1/whoami", None).await.0, 403);
        assert_eq!(call(&env, Some("zz99"), "/anything", None).await.0, 403);
    }

    #[tokio::test]
    async fn headers_cannot_name_or_change_the_user() {
        let env = env();
        for header in [
            ("x-user", "bob"),
            ("x-burrow-user", "bob"),
            ("authorization", "Bearer bob"),
            ("x-user-id", "2"),
        ] {
            let (status, body) = call(&env, Some("aa11"), "/v1/whoami", Some(header)).await;
            assert_eq!(status, 200);
            assert!(
                body.contains("alice") && !body.contains("bob"),
                "{header:?}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn a_registry_that_cannot_answer_refuses_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let broken = Env {
            registry: Registry::new(dir.path().join("absent.sqlite")),
            _dir: dir,
        };
        // An outage is not a revocation: 503, so clients retry later instead of giving up.
        assert_eq!(call(&broken, Some("aa11"), "/v1/whoami", None).await.0, 503);
    }

    #[tokio::test]
    async fn a_revoked_device_and_a_disabled_user_are_still_403() {
        let env = env();
        let carol = env.registry.insert_user("carol", "/srv/carol").unwrap();
        env.registry
            .insert_device("cc33", carol, "tablet", 0, unix_now() + 1000)
            .unwrap();
        env.registry.revoke_device("aa11", 1).unwrap();
        env.registry.disable_user(carol, 1).unwrap();
        assert_eq!(call(&env, Some("aa11"), "/v1/whoami", None).await.0, 403);
        assert_eq!(call(&env, Some("cc33"), "/v1/whoami", None).await.0, 403);
    }

    #[tokio::test]
    async fn saturated_registry_lookups_are_refused_with_503_and_the_connection_closes() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::new(dir.path().join("registry.sqlite")).with_max_lookups(1);
        registry.migrate().unwrap();
        let alice = registry.insert_user("alice", "/srv/alice").unwrap();
        registry
            .insert_device("aa11", alice, "phone", 0, unix_now() + 1000)
            .unwrap();
        let env = Env {
            _dir: dir,
            registry,
        };
        let held = env.registry.lookups.clone().try_acquire_owned().unwrap();
        let mut request = request_from("GET", "/v1/whoami", "aa11");
        let notify = Arc::new(Notify::new());
        request
            .extensions_mut()
            .insert(CloseConnection(notify.clone()));
        let response = send(&env, request).await;
        assert_eq!(response.status(), 503);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), notify.notified())
                .await
                .is_ok(),
            "the connection must be told to shut down"
        );
        drop(held);
        assert_eq!(call(&env, Some("aa11"), "/v1/whoami", None).await.0, 200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn many_concurrent_requests_from_one_device_do_not_starve_another_device() {
        let env = env();
        let carol = env.registry.insert_user("carol", "/srv/carol").unwrap();
        env.registry
            .insert_device("cc33", carol, "tablet", 0, unix_now() + 1000)
            .unwrap();
        let env = Env {
            registry: env.registry.clone().with_max_lookups(16),
            ..env
        };
        let app = app(&env);
        let one = |fingerprint: &'static str| {
            let app = app.clone();
            tokio::spawn(async move {
                app.oneshot(request_from("GET", "/v1/whoami", fingerprint))
                    .await
                    .unwrap()
                    .status()
            })
        };
        // The most one device can have in flight: 8 connections of 16 HTTP/2 streams each.
        let flood: Vec<_> = (0..8 * 16).map(|_| one("aa11")).collect();
        tokio::task::yield_now().await;
        assert_eq!(one("cc33").await.unwrap(), 200);
        for request in flood {
            // The flooder may be told to come back later, but is never misidentified.
            let status = request.await.unwrap();
            assert!(status == 200 || status == 503, "{status}");
        }
    }

    async fn send(env: &Env, request: Request<Body>) -> axum::response::Response {
        app(env).oneshot(request).await.unwrap()
    }

    fn request_from(method: &str, uri: &str, fingerprint: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(DeviceFingerprint(fingerprint.to_owned()));
        request
    }

    #[tokio::test]
    async fn no_route_method_or_path_escapes_the_registry_check() {
        let env = env();
        let alice = env.registry.lookup_device("aa11", 0).unwrap().unwrap();
        env.registry
            .insert_device("rv11", alice.user_id(), "old phone", 0, unix_now() + 1000)
            .unwrap();
        env.registry.revoke_device("rv11", 1).unwrap();
        let probes = [
            ("GET", "/v1/whoami"),
            ("POST", "/v1/whoami"),
            ("OPTIONS", "/v1/whoami"),
            ("GET", "/no/such/path"),
            ("OPTIONS", "/no/such/path"),
            ("DELETE", "/"),
            (
                "PUT",
                "/v1/photos/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                "HEAD",
                "/v1/photos/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("POST", "/v1/photos/have"),
            ("PUT", "/v1/photos/have"),
        ];
        for (method, uri) in probes {
            for refused in ["rv11", "zz99"] {
                let response = send(&env, request_from(method, uri, refused)).await;
                assert_eq!(response.status(), 403, "{method} {uri} as {refused}");
            }
            // Control: the registered device passes the layer (and gets the route's own answer).
            let response = send(&env, request_from(method, uri, "aa11")).await;
            assert_ne!(
                response.status(),
                403,
                "{method} {uri} as the registered device"
            );
        }
    }

    #[tokio::test]
    async fn the_routes_alone_never_provide_an_identity() {
        // `router()` is the only public way to reach `routes()`, and it adds the layer.
        let photos = Photos::new(env().registry, &crate::config::Limits::default());
        let response = routes(Arc::new(photos))
            .oneshot(Request::get("/v1/whoami").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
    }

    async fn denial_signal(version: axum::http::Version) -> (axum::response::Response, bool) {
        let env = env();
        let mut request = request_from("GET", "/v1/whoami", "zz99");
        *request.version_mut() = version;
        let notify = Arc::new(Notify::new());
        request
            .extensions_mut()
            .insert(CloseConnection(notify.clone()));
        let response = send(&env, request).await;
        let signalled = tokio::time::timeout(Duration::from_millis(100), notify.notified())
            .await
            .is_ok();
        (response, signalled)
    }

    #[tokio::test]
    async fn a_denial_closes_an_http1_connection() {
        let (response, signalled) = denial_signal(axum::http::Version::HTTP_11).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.headers()["connection"], "close");
        assert!(signalled, "the connection must be told to shut down");
    }

    #[tokio::test]
    async fn a_denial_signals_shutdown_of_an_http2_connection_without_a_connection_header() {
        let (response, signalled) = denial_signal(axum::http::Version::HTTP_2).await;
        assert_eq!(response.status(), 403);
        assert!(response.headers().get("connection").is_none());
        assert!(signalled, "the connection must be told to shut down");
    }

    #[tokio::test]
    async fn an_allowed_request_leaves_the_connection_open() {
        let env = env();
        let mut request = request_from("GET", "/v1/whoami", "aa11");
        let notify = Arc::new(Notify::new());
        request
            .extensions_mut()
            .insert(CloseConnection(notify.clone()));
        let response = send(&env, request).await;
        assert_eq!(response.status(), 200);
        assert!(response.headers().get("connection").is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), notify.notified())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_extractor_refuses_when_no_identity_was_attached() {
        // A handler mounted outside the registry layer can never obtain an identity.
        let bare = Router::new().route("/x", get(whoami));
        let response = bare
            .oneshot(Request::get("/x").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 401);
    }
}
