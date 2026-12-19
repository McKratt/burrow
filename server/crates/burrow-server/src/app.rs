//! The HTTP application: routes, the per-request registry check and the identity extractor.
//!
//! Identity flows one way only. The accept loop attaches the fingerprint of the
//! peer certificate it verified ([`DeviceFingerprint`], not constructible outside
//! this crate); a layer in front of every route resolves it against the registry
//! on every request and attaches the resulting [`AuthenticatedUser`]. Handlers
//! learn who is calling only through that extractor, never from the request
//! contents, so no header, path or body can name or change the user.

use axum::{
    Json, Router,
    extract::{FromRequestParts, Request, State},
    http::{StatusCode, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;

use crate::registry::{AuthenticatedUser, Registry, unix_now};

/// Fingerprint of the client certificate the TLS handshake verified for this connection.
#[derive(Clone)]
pub(crate) struct DeviceFingerprint(pub(crate) String);

/// Build the application. Every route, and the fallback, sits behind the registry layer.
pub fn router(registry: Registry) -> Router {
    Router::new()
        .route("/v1/whoami", get(whoami))
        .layer(middleware::from_fn_with_state(
            registry,
            require_registered_device,
        ))
}

/// Re-check the registry for every request, so a revoked device or disabled
/// user is cut off at its next request even on a connection opened earlier.
/// Fail closed: no fingerprint, no answer or a denial all stop the request here.
async fn require_registered_device(
    State(registry): State<Registry>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(DeviceFingerprint(fingerprint)) =
        request.extensions().get::<DeviceFingerprint>().cloned()
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let lookup =
        tokio::task::spawn_blocking(move || registry.lookup_device(&fingerprint, unix_now())).await;
    match lookup {
        Ok(Ok(Some(user))) => {
            request.extensions_mut().insert(user);
            next.run(request).await
        }
        Ok(Ok(None)) => StatusCode::FORBIDDEN.into_response(),
        // The registry (or its worker task) failed: refuse rather than guess.
        Ok(Err(_)) | Err(_) => {
            tracing::warn!("registry lookup failed; refusing the request");
            StatusCode::FORBIDDEN.into_response()
        }
    }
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
        let response = router(env.registry.clone()).oneshot(request).await.unwrap();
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
        assert_eq!(call(&broken, Some("aa11"), "/v1/whoami", None).await.0, 403);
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
