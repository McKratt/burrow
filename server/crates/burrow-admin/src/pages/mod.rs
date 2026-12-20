//! The router and what every page shares: the application state, the session gate, the CSRF check
//! and the page shell. The gate wraps the whole router and lets only `PUBLIC` paths through
//! without a session, so a new route is protected unless someone opts it out.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use aws_lc_rs::constant_time;
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
};
use burrow_server::config::Config;

use crate::{
    credentials::{ADMIN_USER, Credentials, PasswordError},
    session::{Clock, MAX_REAUTH_FAILURES, Session, Sessions, SystemClock, Throttle},
    web::{self, apply_security_headers, escape},
};

pub mod auth;
pub mod pki;
pub mod registry;

/// The `__Host-` prefix makes browsers accept the cookie only with `Secure`, `Path=/` and no `Domain`.
const COOKIE_NAME: &str = "__Host-sid";
/// Reachable without a session.
const PUBLIC: [&str; 2] = ["/login", "/style.css"];
/// The only pages open to a session that still has to change the initial password.
const CONFINED_OK: [&str; 2] = ["/password", "/logout"];
const MAX_BODY_BYTES: usize = 64 * 1024;

/// An enrollment that passed validation and now waits for the admin to type the device fingerprint.
pub struct PendingEnrollment {
    pub csr_pem: String,
    pub user: String,
    pub label: String,
    pub expires_at: Instant,
}

pub struct AppState {
    pub config: Config,
    /// `Some` only when the admin started the tool with `--ca-dir`.
    pub ca_dir: Option<PathBuf>,
    /// Held only for a copy or a swap, never across a hash, so nothing waits behind PBKDF2.
    pub credentials: Mutex<Credentials>,
    pub credentials_path: PathBuf,
    /// Serialises password changes (the whole hash, save and swap).
    change_lock: Mutex<()>,
    pub sessions: Sessions,
    pub throttle: Mutex<Throttle>,
    pub pending: Mutex<Option<PendingEnrollment>>,
    pub clock: Arc<dyn Clock>,
}

impl AppState {
    pub fn new(
        config: Config,
        ca_dir: Option<PathBuf>,
        credentials: Credentials,
        credentials_path: PathBuf,
    ) -> Arc<Self> {
        Self::with_clock(
            config,
            ca_dir,
            credentials,
            credentials_path,
            Arc::new(SystemClock),
        )
    }

    pub fn with_clock(
        config: Config,
        ca_dir: Option<PathBuf>,
        credentials: Credentials,
        credentials_path: PathBuf,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            ca_dir,
            credentials: Mutex::new(credentials),
            credentials_path,
            change_lock: Mutex::new(()),
            sessions: Sessions::default(),
            throttle: Mutex::new(Throttle::default()),
            pending: Mutex::new(None),
            clock,
        })
    }

    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Whether the initial password is still in force.
    pub fn must_change(&self) -> bool {
        self.credentials.lock().unwrap().must_change()
    }

    /// Change the password: checked and hashed on a copy, saved atomically, then swapped in. Two
    /// changes at once run one after the other. Blocking: call it off the async runtime.
    pub fn change_password(&self, new: &str) -> Result<(), PasswordError> {
        let _serial = self.change_lock.lock().unwrap();
        let current = self.credentials.lock().unwrap().clone();
        let updated = current.changed(new)?;
        updated.save(&self.credentials_path)?;
        *self.credentials.lock().unwrap() = updated;
        Ok(())
    }
}

/// The whole application. Layers, innermost first: session gate, same-origin check, body limit,
/// security headers (outermost, so redirects and errors get them too).
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(auth::routes())
        .merge(registry::routes())
        .merge(pki::routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ))
        .layer(middleware::from_fn(same_origin))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: Request, next: Next) -> Response {
    apply_security_headers(next.run(request).await)
}

/// A state-changing request that names an `Origin` must come from this very host.
async fn same_origin(request: Request, next: Next) -> Response {
    if !matches!(*request.method(), Method::GET | Method::HEAD)
        && let Some(origin) = request.headers().get(header::ORIGIN)
    {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .or_else(|| {
                request
                    .uri()
                    .authority()
                    .map(|authority| authority.as_str())
            });
        let same = origin
            .to_str()
            .ok()
            .and_then(|origin| origin.strip_prefix("https://"))
            .zip(host)
            .is_some_and(|(origin, host)| origin.eq_ignore_ascii_case(host));
        if !same {
            return (StatusCode::FORBIDDEN, "Forbidden").into_response();
        }
    }
    next.run(request).await
}

async fn require_session(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if PUBLIC.contains(&path) {
        return next.run(request).await;
    }
    let now = state.now();
    let Some(session) =
        web::cookie(request.headers(), COOKIE_NAME).and_then(|id| state.sessions.get(&id, now))
    else {
        return redirect("/login");
    };
    state.sessions.touch(&session.id, now);
    if state.must_change() && !CONFINED_OK.contains(&path) {
        return redirect("/password");
    }
    request.extensions_mut().insert(session);
    next.run(request).await
}

pub fn redirect(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response()
}

/// The `Set-Cookie` value for a session; `None` clears the cookie.
pub fn session_cookie(id: Option<&str>) -> String {
    let (value, expiry) = match id {
        Some(id) => (id, ""),
        None => ("", "; Max-Age=0"),
    };
    format!("{COOKIE_NAME}={value}; HttpOnly; Secure; SameSite=Strict; Path=/{expiry}")
}

pub fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = cookie.parse() {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// The hidden CSRF input every `POST` form of a logged-in page must contain.
pub fn csrf_field(session: &Session) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        escape(&session.csrf)
    )
}

/// An error box; `msg` is escaped here.
pub fn flash_error(msg: &str) -> String {
    format!(
        "<p class=\"flash flash-error\" role=\"alert\">{}</p>",
        escape(msg)
    )
}

/// A success box; `msg` is escaped here.
pub fn flash_ok(msg: &str) -> String {
    format!(
        "<p class=\"flash flash-ok\" role=\"status\">{}</p>",
        escape(msg)
    )
}

/// A logged-in page with the navigation and a logout button. `body_html` must already be safe.
pub fn page(session: &Session, title: &str, body_html: &str) -> Response {
    page_status(StatusCode::OK, session, title, body_html)
}

pub fn page_status(
    status: StatusCode,
    session: &Session,
    title: &str,
    body_html: &str,
) -> Response {
    let logout = format!(
        "<form method=\"post\" action=\"/logout\">{}<button type=\"submit\">Log out</button></form>",
        csrf_field(session)
    );
    let html = web::layout(
        title,
        true,
        &format!("<h2>{}</h2>\n{body_html}\n{logout}", escape(title)),
    );
    apply_security_headers((status, Html(html)).into_response())
}

/// Parse a `POST` body and require its `csrf` field to match the session's token (constant time).
/// Every state-changing handler starts with this and acts only on `Ok`.
pub fn guarded_form(session: &Session, body: &[u8]) -> Result<HashMap<String, String>, Response> {
    let Some(form) = web::parse_form(body) else {
        return Err(page_status(
            StatusCode::BAD_REQUEST,
            session,
            "Bad request",
            &flash_error("The form is too large or malformed."),
        ));
    };
    let token = form.get("csrf").map_or("", String::as_str);
    if constant_time::verify_slices_are_equal(token.as_bytes(), session.csrf.as_bytes()).is_err() {
        return Err(page_status(
            StatusCode::FORBIDDEN,
            session,
            "Forbidden",
            &flash_error(
                "The form token is missing or wrong. Go back, reload the page and try again.",
            ),
        ));
    }
    Ok(form)
}

/// Check a password off the async runtime (PBKDF2 is slow on purpose). Fails closed. This is the raw
/// check with no throttling: callers go through `check_password` or `reauthenticate`. It hashes a
/// copy of the credentials, so the lock is never held for the slow part.
pub async fn verify_password(state: &Arc<AppState>, user: String, password: String) -> bool {
    let credentials = state.credentials.lock().unwrap().clone();
    tokio::task::spawn_blocking(move || credentials.verify(&user, &password))
        .await
        .unwrap_or(false)
}

pub enum Verdict {
    Right,
    Wrong,
    /// Too many recent failures: the password was not even looked at.
    Locked,
}

/// The login check, behind the global throttle. The attempt is registered before the slow check so
/// parallel guesses cannot all pass the throttle. Re-authentication does not come through here.
pub async fn check_password(state: &Arc<AppState>, user: String, password: String) -> Verdict {
    if state.throttle.lock().unwrap().check(state.now()).is_err() {
        return Verdict::Locked;
    }
    if verify_password(state, user, password).await {
        state.throttle.lock().unwrap().success();
        return Verdict::Right;
    }
    let delay = state.throttle.lock().unwrap().failure(state.now());
    if delay > Duration::ZERO {
        tokio::time::sleep(delay).await;
    }
    Verdict::Wrong
}

/// What a re-authentication decided.
pub enum Reauth {
    Right,
    /// Wrong password: the caller shows its own page and changes nothing.
    Wrong,
    /// Too many wrong passwords in a row: the session is gone and this is the response that sends
    /// the browser to `/login` and clears the cookie. Return it as is.
    SessionEnded(Response),
}

/// Re-authentication of the logged-in admin. It never touches the login throttle (a host failing
/// logins must not lock the admin out); only this session's own counter applies, and the session
/// that gets it wrong `MAX_REAUTH_FAILURES` times in a row is removed. The attempt is counted
/// before the slow check, so parallel requests of one session cannot all guess for free.
pub async fn reauthenticate(state: &Arc<AppState>, session: &Session, password: String) -> Reauth {
    let ended = || {
        state.sessions.remove(&session.id);
        Reauth::SessionEnded(with_cookie(redirect("/login"), &session_cookie(None)))
    };
    let Some(attempt) = state.sessions.reauth_attempt(&session.id) else {
        return ended();
    };
    if attempt > MAX_REAUTH_FAILURES {
        return ended();
    }
    if verify_password(state, ADMIN_USER.to_owned(), password).await {
        state.sessions.reauth_ok(&session.id);
        return Reauth::Right;
    }
    if attempt >= MAX_REAUTH_FAILURES {
        return ended();
    }
    Reauth::Wrong
}

/// Re-authentication for sensitive actions: the form's `confirm_password` must be the admin's.
pub async fn confirm_password(
    state: &Arc<AppState>,
    session: &Session,
    form: &HashMap<String, String>,
) -> Reauth {
    reauthenticate(
        state,
        session,
        form.get("confirm_password").cloned().unwrap_or_default(),
    )
    .await
}

/// The `confirm_password` input to put in every sensitive form. A page can hold several of these
/// (one per table row), so `id_suffix` makes the id, and so the label's `for`, unique on the page.
pub fn confirm_password_field(id_suffix: &str) -> String {
    let id = escape(&format!("confirm_password_{id_suffix}"));
    format!(
        "<label for=\"{id}\">Your password</label><input id=\"{id}\" type=\"password\" name=\"confirm_password\" autocomplete=\"current-password\" required>"
    )
}

#[cfg(test)]
pub(crate) mod testing {
    //! Shared test setup: a state backed by a temporary directory and a manual clock.

    use std::time::Duration;

    use axum::{
        body::Body,
        http::{Request, Response},
    };
    use tower::ServiceExt;

    use super::*;
    use crate::session::ManualClock;

    pub struct Harness {
        pub state: Arc<AppState>,
        pub clock: Arc<ManualClock>,
        /// Holds the config paths, the registry and the credentials file; deleted on drop.
        #[allow(dead_code)]
        pub dir: tempfile::TempDir,
        pub initial_password: String,
    }

    /// A state with `must_change` still set (as after `init`), a zero login delay and no CA.
    pub fn harness() -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config = Config::parse(&format!(
            "server_cert = \"{r}/server.pem\"\nserver_key = \"{r}/server.key\"\nca_cert = \"{r}/ca.pem\"\ndatabase = \"{r}/burrow.db\"\nstorage_root = \"{r}/storage\"\n",
            r = root.display()
        ))
        .unwrap();
        let path = root.join("admin-auth.json");
        let initial_password = Credentials::create(&path).unwrap();
        let clock = Arc::new(ManualClock::new());
        let state = AppState::with_clock(
            config,
            None,
            Credentials::load(&path).unwrap(),
            path,
            clock.clone(),
        );
        state.throttle.lock().unwrap().delay = Duration::ZERO;
        Harness {
            state,
            clock,
            dir,
            initial_password,
        }
    }

    impl Harness {
        pub fn app(&self) -> Router {
            router(self.state.clone())
        }

        /// A logged-in session, bypassing the login form. Changes the password first when it
        /// still has to be changed, so every page is reachable.
        pub fn session(&self) -> Session {
            {
                let mut creds = self.state.credentials.lock().unwrap();
                if creds.must_change() {
                    creds
                        .change(&self.state.credentials_path, "a long test password")
                        .unwrap();
                }
            }
            self.state.sessions.create(self.state.now()).unwrap()
        }
    }

    pub fn cookie_of(session: &Session) -> String {
        format!("__Host-sid={}", session.id)
    }

    /// `POST` a form (fields already encoded) with a session cookie.
    pub async fn post(
        app: &Router,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> Response<Body> {
        let mut request =
            Request::post(path).header("content-type", "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        app.clone()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }

    pub async fn get(app: &Router, path: &str, cookie: Option<&str>) -> Response<Body> {
        let mut request = Request::get(path);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        app.clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    pub async fn text(response: Response<Body>) -> String {
        let bytes = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}
