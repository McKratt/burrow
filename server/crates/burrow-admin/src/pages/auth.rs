//! Login, forced password change and logout.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};

use super::{
    AppState, Reauth, Verdict, check_password, csrf_field, flash_error, guarded_form, page_status,
    reauthenticate, redirect, session_cookie, with_cookie,
};
use crate::{
    session::Session,
    web::{self, STYLE_CSS, apply_security_headers, parse_form},
};

const LOGIN_FAILED: &str = "Wrong user name or password.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/login", get(login_form).post(login))
        .route("/password", get(password_form).post(change_password))
        .route("/logout", post(logout))
        .route("/style.css", get(style))
}

async fn style() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
        .into_response()
}

fn login_page(status: StatusCode, message: Option<&str>) -> Response {
    let flash = message.map(flash_error).unwrap_or_default();
    let body = format!(
        "{flash}<form method=\"post\" action=\"/login\"><label for=\"user\">User name</label><input id=\"user\" name=\"user\" autocomplete=\"username\" required><label for=\"password\">Password</label><input id=\"password\" type=\"password\" name=\"password\" autocomplete=\"current-password\" required><button type=\"submit\">Log in</button></form>"
    );
    apply_security_headers((status, Html(web::layout("Log in", false, &body))).into_response())
}

async fn login_form() -> Response {
    login_page(StatusCode::OK, None)
}

async fn login(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let Some(form) = parse_form(&body) else {
        return login_page(StatusCode::BAD_REQUEST, Some("The form is malformed."));
    };
    let field = |name: &str| form.get(name).cloned().unwrap_or_default();
    match check_password(&state, field("user"), field("password")).await {
        Verdict::Locked => {
            return login_page(
                StatusCode::TOO_MANY_REQUESTS,
                Some("Too many failed attempts. Try again in a few minutes."),
            );
        }
        Verdict::Wrong => return login_page(StatusCode::OK, Some(LOGIN_FAILED)),
        Verdict::Right => {}
    }
    let Ok(session) = state.sessions.create(state.now()) else {
        return login_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("Cannot start a session."),
        );
    };
    with_cookie(
        redirect(if state.must_change() {
            "/password"
        } else {
            "/"
        }),
        &session_cookie(Some(&session.id)),
    )
}

fn password_page(
    status: StatusCode,
    session: &Session,
    state: &AppState,
    message: &str,
) -> Response {
    let intro = if state.must_change() {
        "<p>The initial password must be changed before anything else.</p>"
    } else {
        ""
    };
    let body = format!(
        "{intro}{message}<form method=\"post\" action=\"/password\">{csrf}<label for=\"current_password\">Current password</label><input id=\"current_password\" type=\"password\" name=\"current_password\" autocomplete=\"current-password\" required><label for=\"new_password\">New password (at least 12 characters)</label><input id=\"new_password\" type=\"password\" name=\"new_password\" autocomplete=\"new-password\" required><label for=\"repeat_password\">Repeat the new password</label><input id=\"repeat_password\" type=\"password\" name=\"repeat_password\" autocomplete=\"new-password\" required><button type=\"submit\">Change password</button></form>",
        csrf = csrf_field(session)
    );
    page_status(status, session, "Change password", &body)
}

async fn password_form(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
) -> Response {
    password_page(StatusCode::OK, &session, &state, "")
}

async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let field = |name: &str| form.get(name).cloned().unwrap_or_default();
    let refuse = |message: &str| {
        password_page(
            StatusCode::BAD_REQUEST,
            &session,
            &state,
            &flash_error(message),
        )
    };
    let new = field("new_password");
    if new != field("repeat_password") {
        return refuse("The two new passwords differ.");
    }
    match reauthenticate(&state, &session, field("current_password")).await {
        Reauth::Right => {}
        Reauth::Wrong => return refuse("The current password is wrong."),
        Reauth::SessionEnded(response) => return response,
    }
    let worker = Arc::clone(&state);
    let changed = tokio::task::spawn_blocking(move || worker.change_password(&new)).await;
    match changed {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return refuse(&err.to_string()),
        Err(_) => return refuse("The password could not be changed."),
    }
    // A new password ends every session, this one included, and starts a fresh one.
    state.sessions.clear();
    let Ok(fresh) = state.sessions.create(state.now()) else {
        return redirect("/login");
    };
    with_cookie(redirect("/"), &session_cookie(Some(&fresh.id)))
}

async fn logout(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    if let Err(response) = guarded_form(&session, &body) {
        return response;
    }
    state.sessions.remove(&session.id);
    with_cookie(redirect("/login"), &session_cookie(None))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::testing::{cookie_of, get, harness, post, text};
    use super::*;
    use crate::credentials::Credentials;

    fn location(response: &axum::http::Response<axum::body::Body>) -> &str {
        response.headers()["location"].to_str().unwrap()
    }

    fn set_cookie(response: &axum::http::Response<axum::body::Body>) -> String {
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn login_body(password: &str) -> String {
        format!("user=admin&password={password}")
    }

    #[tokio::test]
    async fn no_cookie_redirects_to_login_and_pages_carry_headers() {
        let h = harness();
        for path in ["/", "/users", "/password", "/nope"] {
            let response = get(&h.app(), path, None).await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(location(&response), "/login");
            assert!(response.headers().contains_key("content-security-policy"));
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let response = post(&h.app(), "/logout", None, "").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let css = get(&h.app(), "/style.css", None).await;
        assert_eq!(css.headers()["content-type"], "text/css; charset=utf-8");
        assert!(css.headers().contains_key("x-content-type-options"));
        let login = get(&h.app(), "/login", None).await;
        assert_eq!(login.status(), StatusCode::OK);
        assert!(text(login).await.contains("name=\"password\""));
    }

    #[tokio::test]
    async fn wrong_user_and_wrong_password_look_the_same() {
        let h = harness();
        let wrong_password = post(&h.app(), "/login", None, "user=admin&password=nope").await;
        let wrong_user = post(
            &h.app(),
            "/login",
            None,
            &format!("user=root&password={}", h.initial_password),
        )
        .await;
        assert_eq!(wrong_password.status(), StatusCode::OK);
        assert_eq!(wrong_user.status(), StatusCode::OK);
        assert!(!wrong_password.headers().contains_key("set-cookie"));
        let (a, b) = (text(wrong_password).await, text(wrong_user).await);
        assert_eq!(a, b);
        assert!(a.contains(LOGIN_FAILED));
    }

    #[tokio::test]
    async fn five_failures_lock_logins_for_five_minutes() {
        let h = harness();
        for _ in 0..5 {
            let response = post(&h.app(), "/login", None, "user=admin&password=nope").await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let locked = post(&h.app(), "/login", None, &login_body(&h.initial_password)).await;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(!locked.headers().contains_key("set-cookie"));
        h.clock.advance(Duration::from_secs(5 * 60));
        let ok = post(&h.app(), "/login", None, &login_body(&h.initial_password)).await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn a_malformed_login_form_is_refused() {
        let h = harness();
        let body = "a=1&".repeat(40);
        let response = post(&h.app(), "/login", None, &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let big = format!("password={}", "x".repeat(70 * 1024));
        let response = post(&h.app(), "/login", None, &big).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_failed_login_waits_for_the_configured_delay() {
        let h = harness();
        h.state.throttle.lock().unwrap().delay = Duration::from_millis(60);
        let start = std::time::Instant::now();
        post(&h.app(), "/login", None, "user=admin&password=nope").await;
        assert!(start.elapsed() >= Duration::from_millis(60));
    }

    #[tokio::test]
    async fn first_login_is_confined_to_the_password_page() {
        let h = harness();
        let login = post(&h.app(), "/login", None, &login_body(&h.initial_password)).await;
        assert_eq!(login.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&login), "/password");
        let cookie = set_cookie(&login);
        for attribute in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(cookie.contains(attribute), "{cookie}");
        }
        let sid = cookie.split(';').next().unwrap().to_owned();
        assert_eq!(sid.len(), "__Host-sid=".len() + 64);
        assert!(sid.starts_with("__Host-sid="), "{sid}");
        assert!(!cookie.to_lowercase().contains("domain"), "{cookie}");

        for path in ["/", "/users", "/devices", "/enroll", "/ca", "/nope"] {
            let response = get(&h.app(), path, Some(&sid)).await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(location(&response), "/password", "{path}");
        }
        let form = get(&h.app(), "/password", Some(&sid)).await;
        assert_eq!(form.status(), StatusCode::OK);
        let html = text(form).await;
        assert!(html.contains("initial password must be changed"));
        assert!(html.contains("name=\"csrf\""));
    }

    #[tokio::test]
    async fn two_logins_get_different_session_ids() {
        let h = harness();
        h.state
            .credentials
            .lock()
            .unwrap()
            .change(&h.state.credentials_path, "a long test password")
            .unwrap();
        let a = post(
            &h.app(),
            "/login",
            None,
            "user=admin&password=a%20long%20test%20password",
        )
        .await;
        let b = post(
            &h.app(),
            "/login",
            None,
            "user=admin&password=a%20long%20test%20password",
        )
        .await;
        assert_eq!(location(&a), "/");
        assert_ne!(set_cookie(&a), set_cookie(&b));
    }

    async fn password_post(
        h: &super::super::testing::Harness,
        body: &str,
        cookie: &str,
    ) -> axum::http::Response<axum::body::Body> {
        post(&h.app(), "/password", Some(cookie), body).await
    }

    #[tokio::test]
    async fn password_change_rules_csrf_and_session_rotation() {
        let h = harness();
        let session = h.state.sessions.create(h.state.now()).unwrap();
        let cookie = cookie_of(&session);
        let initial = &h.initial_password;
        let good = format!(
            "csrf={}&current_password={initial}&new_password=a%20long%20new%20password&repeat_password=a%20long%20new%20password",
            session.csrf
        );

        // No token and a wrong token change nothing.
        let no_token = good.replace(&format!("csrf={}&", session.csrf), "");
        let wrong_token = good.replace(&session.csrf, &"0".repeat(64));
        for body in [no_token, wrong_token] {
            let response = password_post(&h, &body, &cookie).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        assert!(h.state.credentials.lock().unwrap().must_change());

        let csrf = &session.csrf;
        let refused = [
            format!(
                "csrf={csrf}&current_password={initial}&new_password=short&repeat_password=short"
            ),
            format!(
                "csrf={csrf}&current_password={initial}&new_password={initial}&repeat_password={initial}"
            ),
            format!(
                "csrf={csrf}&current_password={initial}&new_password=a%20long%20new%20password&repeat_password=another%20long%20one"
            ),
            format!(
                "csrf={csrf}&current_password=wrong&new_password=a%20long%20new%20password&repeat_password=a%20long%20new%20password"
            ),
        ];
        for (case, body) in refused.iter().enumerate() {
            let response = password_post(&h, body, &cookie).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {case}");
            assert!(text(response).await.contains("flash-error"));
        }
        assert!(h.state.credentials.lock().unwrap().must_change());

        let response = password_post(&h, &good, &cookie).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response), "/");
        let fresh = set_cookie(&response);
        assert!(fresh.contains("Secure"));
        let fresh_sid = fresh.split(';').next().unwrap().to_owned();
        assert_ne!(fresh_sid, cookie);

        // The old session id is gone; the new one reaches the pages (404: no page at `/` yet).
        let old = get(&h.app(), "/users", Some(&cookie)).await;
        assert_eq!(location(&old), "/login");
        let new = get(&h.app(), "/users", Some(&fresh_sid)).await;
        assert_ne!(new.status(), StatusCode::SEE_OTHER);

        let old_login = post(&h.app(), "/login", None, &login_body(initial)).await;
        assert_eq!(old_login.status(), StatusCode::OK);
        let new_login = post(
            &h.app(),
            "/login",
            None,
            "user=admin&password=a%20long%20new%20password",
        )
        .await;
        assert_eq!(location(&new_login), "/");
    }

    #[tokio::test]
    async fn sessions_expire_when_idle_and_after_eight_hours() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        let reaches = |response: &axum::http::Response<axum::body::Body>| {
            response.status() != StatusCode::SEE_OTHER
        };

        h.clock.advance(Duration::from_secs(5 * 60));
        assert!(reaches(&get(&h.app(), "/users", Some(&cookie)).await));
        h.clock.advance(Duration::from_secs(15 * 60));
        let idle = get(&h.app(), "/users", Some(&cookie)).await;
        assert_eq!(location(&idle), "/login");

        let session = h.state.sessions.create(h.state.now()).unwrap();
        let cookie = cookie_of(&session);
        for _ in 0..17 {
            h.clock.advance(Duration::from_secs(30 * 60));
            if !reaches(&get(&h.app(), "/users", Some(&cookie)).await) {
                break;
            }
        }
        assert!(!reaches(&get(&h.app(), "/users", Some(&cookie)).await));
    }

    #[tokio::test]
    async fn logout_needs_the_token_and_removes_the_session() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        let denied = post(&h.app(), "/logout", Some(&cookie), "").await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(h.state.sessions.get(&session.id, h.state.now()).is_some());

        let out = post(
            &h.app(),
            "/logout",
            Some(&cookie),
            &format!("csrf={}", session.csrf),
        )
        .await;
        assert_eq!(location(&out), "/login");
        assert!(set_cookie(&out).contains("Max-Age=0"));
        assert!(h.state.sessions.get(&session.id, h.state.now()).is_none());
        let after = get(&h.app(), "/users", Some(&cookie)).await;
        assert_eq!(location(&after), "/login");
    }

    #[tokio::test]
    async fn a_foreign_origin_is_refused_and_the_same_origin_passes() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        let send = |origin: &str| {
            let request = axum::http::Request::post("/logout")
                .header("cookie", &cookie)
                .header("host", "192.168.1.5:8444")
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!("csrf={}", session.csrf)))
                .unwrap();
            let app = h.app();
            async move { tower::ServiceExt::oneshot(app, request).await.unwrap() }
        };
        for origin in ["https://evil.example", "http://192.168.1.5:8444", "null"] {
            let response = send(origin).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
            assert!(response.headers().contains_key("content-security-policy"));
        }
        assert!(h.state.sessions.get(&session.id, h.state.now()).is_some());
        let ok = send("https://192.168.1.5:8444").await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn without_a_host_header_the_uri_authority_is_the_host() {
        // As over HTTP/2: no `Host` header, the host is in the request URI.
        let h = harness();
        let session = h.session();
        let send = |origin: &str| {
            let request = axum::http::Request::post("https://192.168.1.5:8444/logout")
                .header("cookie", cookie_of(&session))
                .header("origin", origin)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!("csrf={}", session.csrf)))
                .unwrap();
            let app = h.app();
            async move { tower::ServiceExt::oneshot(app, request).await.unwrap() }
        };
        let foreign = send("https://evil.example").await;
        assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
        assert!(h.state.sessions.get(&session.id, h.state.now()).is_some());
        let same = send("https://192.168.1.5:8444").await;
        assert_eq!(same.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn a_malformed_form_after_login_is_a_400_and_changes_nothing() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        // More than 32 fields: the form is refused before its token is even looked at.
        let body = (0..33)
            .map(|i| format!("f{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let response = post(&h.app(), "/logout", Some(&cookie), &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(text(response).await.contains("too large or malformed"));
        assert!(h.state.sessions.get(&session.id, h.state.now()).is_some());
    }

    const GOOD: &str = "a%20long%20test%20password";

    /// `POST /users/disable` (a `confirm_password` page) with a session; returns status and body.
    async fn disable(
        h: &super::super::testing::Harness,
        session: &Session,
        password: &str,
    ) -> (StatusCode, String, Option<String>) {
        let body = format!(
            "csrf={}&name=nobody&confirm_password={password}",
            session.csrf
        );
        let response = post(&h.app(), "/users/disable", Some(&cookie_of(session)), &body).await;
        let status = response.status();
        let cleared = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned());
        (status, text(response).await, cleared)
    }

    fn rejected(status: StatusCode, body: &str) -> bool {
        status != StatusCode::TOO_MANY_REQUESTS && body.contains("password is wrong")
    }

    #[tokio::test]
    async fn reauthentication_neither_reads_nor_feeds_the_login_lockout() {
        let h = harness();
        // Failed logins from the network lock the login, but not the logged-in admin.
        let s = h.session();
        for _ in 0..5 {
            post(&h.app(), "/login", None, "user=admin&password=nope").await;
        }
        let locked = post(&h.app(), "/login", None, &login_body(GOOD)).await;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
        let (status, body, _) = disable(&h, &s, GOOD).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(!body.contains("password is wrong"), "{body}");
        let (status, body, _) = disable(&h, &s, "nope").await;
        assert!(rejected(status, &body), "{body}");

        // And wrong re-authentications, however many, do not lock the login. Each session
        // survives its first two wrong answers.
        let h = harness();
        for _ in 0..4 {
            let s = h.session();
            for _ in 0..2 {
                let (status, body, _) = disable(&h, &s, "nope").await;
                assert!(rejected(status, &body), "{body}");
            }
        }
        let ok = post(&h.app(), "/login", None, &login_body(GOOD)).await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn the_third_wrong_reauthentication_ends_the_session() {
        let h = harness();
        let s = h.session();
        for _ in 0..2 {
            let (status, body, _) = disable(&h, &s, "nope").await;
            assert!(rejected(status, &body));
            assert!(h.state.sessions.get(&s.id, h.state.now()).is_some());
        }
        let (status, _, cookie) = disable(&h, &s, "nope").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(cookie.unwrap().contains("Max-Age=0"));
        assert!(h.state.sessions.get(&s.id, h.state.now()).is_none());
        let after = get(&h.app(), "/users", Some(&cookie_of(&s))).await;
        assert_eq!(location(&after), "/login");
    }

    #[tokio::test]
    async fn a_right_password_resets_both_counters() {
        let h = harness();
        let s = h.session();
        for _ in 0..2 {
            disable(&h, &s, "nope").await;
        }
        let (_, body, _) = disable(&h, &s, GOOD).await;
        assert!(!body.contains("password is wrong"));
        // Two more wrong answers would be the fourth in a row without the reset.
        for _ in 0..2 {
            let (status, body, _) = disable(&h, &s, "nope").await;
            assert!(rejected(status, &body));
        }
        assert!(h.state.sessions.get(&s.id, h.state.now()).is_some());

        // A right re-authentication does not reset the login lockout: 4 failed logins, a right
        // re-authentication, and the 5th failed login still locks.
        let h = harness();
        let s = h.session();
        for _ in 0..4 {
            post(&h.app(), "/login", None, "user=admin&password=nope").await;
        }
        disable(&h, &s, GOOD).await;
        post(&h.app(), "/login", None, "user=admin&password=nope").await;
        let locked = post(&h.app(), "/login", None, &login_body(GOOD)).await;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    async fn change(
        h: &super::super::testing::Harness,
        s: &Session,
        current: &str,
    ) -> axum::http::Response<axum::body::Body> {
        let body = format!(
            "csrf={}&current_password={current}&new_password=another%20long%20one&repeat_password=another%20long%20one",
            s.csrf
        );
        post(&h.app(), "/password", Some(&cookie_of(s)), &body).await
    }

    #[tokio::test]
    async fn the_current_password_check_uses_the_session_counter_only() {
        let h = harness();
        let s = h.session();
        for _ in 0..2 {
            let response = change(&h, &s, "nope").await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let ended = change(&h, &s, "nope").await;
        assert_eq!(ended.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&ended), "/login");
        assert!(set_cookie(&ended).contains("Max-Age=0"));
        assert!(h.state.sessions.get(&s.id, h.state.now()).is_none());

        // The login throttle never saw those failures, and another session is not affected.
        let other = h.session();
        let changed = change(&h, &other, GOOD).await;
        assert_eq!(location(&changed), "/");
        let ok = post(
            &h.app(),
            "/login",
            None,
            "user=admin&password=another%20long%20one",
        )
        .await;
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn two_password_changes_at_once_leave_one_consistent_state() {
        let h = harness();
        h.session();
        let state = h.state.clone();
        let (a, b) = {
            let (sa, sb) = (state.clone(), state.clone());
            let a = std::thread::spawn(move || sa.change_password("first long password"));
            let b = std::thread::spawn(move || sb.change_password("second long password"));
            (a.join().unwrap(), b.join().unwrap())
        };
        assert!(a.is_ok() && b.is_ok());
        let on_disk = Credentials::load(&state.credentials_path).unwrap();
        let in_memory = state.credentials.lock().unwrap().clone();
        // Whichever ran last is in force, in memory and on disk alike, and the other is gone.
        let winner = ["first long password", "second long password"]
            .into_iter()
            .filter(|p| on_disk.verify("admin", p))
            .collect::<Vec<_>>();
        assert_eq!(winner.len(), 1, "{winner:?}");
        assert!(in_memory.verify("admin", winner[0]));
        assert!(!state.credentials_path.with_extension("json.tmp").exists());
    }

    #[test]
    fn the_flag_is_readable_while_a_password_change_hashes() {
        let h = harness();
        let state = h.state.clone();
        let worker = {
            let state = state.clone();
            std::thread::spawn(move || state.change_password("a long enough password"))
        };
        // Ordering, not a time limit: a read that starts and returns while the change is still
        // hashing proves the flag is not held behind it. A blocked read would only return once
        // the change had finished.
        let mut concurrent_reads = 0;
        while !worker.is_finished() {
            state.must_change();
            if !worker.is_finished() {
                concurrent_reads += 1;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        worker.join().unwrap().unwrap();
        assert!(concurrent_reads > 0);
        assert!(!state.must_change());
    }

    #[tokio::test]
    async fn shared_helpers_render_and_confirm() {
        let h = harness();
        let session = h.session();
        assert!(super::super::csrf_field(&session).contains(&session.csrf));
        assert!(super::super::flash_error("<b>").contains("&lt;b&gt;"));
        assert!(super::super::flash_ok("x").contains("flash-ok"));
        assert!(super::super::confirm_password_field("x").contains("id=\"confirm_password_x\""),);
        let confirm = async |fields: &[(&str, &str)]| {
            let form = fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            super::super::confirm_password(&h.state, &session, &form).await
        };
        let right = confirm(&[("confirm_password", "a long test password")]).await;
        assert!(matches!(right, Reauth::Right));
        let wrong = confirm(&[("confirm_password", "nope")]).await;
        assert!(matches!(wrong, Reauth::Wrong));
        assert!(matches!(confirm(&[]).await, Reauth::Wrong));
        let page = super::super::page(&session, "<T>", "<p>x</p>");
        assert!(page.headers().contains_key("content-security-policy"));
        let html = text(page).await;
        assert!(
            html.contains("&lt;T&gt;") && html.contains("/logout") && html.contains(&session.csrf)
        );
    }
}
