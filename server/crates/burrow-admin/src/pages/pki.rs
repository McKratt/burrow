//! Device enrollment and the certificate authority pages. The CA key is loaded by the admin
//! functions for each operation and dropped with it; this module never keeps it. All of it is off
//! unless the tool was started with `--ca-dir`.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::constant_time;
use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use burrow_server::{
    admin::{self, Enrollment},
    config::Config,
};

use super::{
    AppState, PendingEnrollment, Reauth, confirm_password, confirm_password_field, csrf_field,
    flash_error, flash_ok, guarded_form, page, page_status,
};
use crate::{
    session::Session,
    web::{apply_security_headers, escape},
};

const PENDING_LIFETIME: Duration = Duration::from_secs(5 * 60);
const CSR_FIELD_BYTES: usize = 16 * 1024;
/// The file names `admin::issue_server` writes.
const SERVER_CERT_NAME: &str = "server.pem";
const SERVER_KEY_NAME: &str = "server.key";
const BUNDLE_NAME: &str = "burrow-device.pem";
const MISMATCH: &str = "The fingerprint does not match, or the enrollment expired. Nothing was signed. Start again from the Enroll page.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/enroll", get(enroll_form))
        .route("/enroll/prepare", post(enroll_prepare))
        .route("/enroll/sign", post(enroll_sign))
        .route("/ca", get(ca_form))
        .route("/ca/init", post(ca_init))
        .route("/ca/server-cert", post(ca_server_cert))
}

fn disabled(session: &Session, title: &str) -> Response {
    page(
        session,
        title,
        "<p>The certificate authority is not available. Restart <code>burrow-admin serve</code> with <code>--ca-dir &lt;directory&gt;</code> (the directory that holds <code>ca.pem</code> and <code>ca.key</code>) to enable enrollment and CA operations. Nothing here changes anything until then.</p>",
    )
}

/// Run blocking work (file and registry access, key generation) off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err("The operation failed unexpectedly.".to_owned()))
}

fn field(form: &std::collections::HashMap<String, String>, name: &str) -> String {
    form.get(name).cloned().unwrap_or_default()
}

// ------------------------------------------------------------------ enrollment

fn enroll_page(status: StatusCode, session: &Session, flash: &str) -> Response {
    let body = format!(
        "{flash}<form method=\"post\" action=\"/enroll/prepare\">{csrf}<label for=\"user\">User name</label><input id=\"user\" name=\"user\" required><label for=\"label\">Device label</label><input id=\"label\" name=\"label\" required><label for=\"csr\">Certificate request (PEM)</label><textarea id=\"csr\" name=\"csr\" required></textarea><button type=\"submit\">Check the request</button></form>",
        csrf = csrf_field(session)
    );
    page_status(status, session, "Enroll a device", &body)
}

/// The confirmation form. It never shows the fingerprint: the admin reads it off the device.
fn sign_page(
    status: StatusCode,
    session: &Session,
    user: &str,
    label: &str,
    flash: &str,
) -> Response {
    let body = format!(
        "{flash}<p>The request for user <strong>{user}</strong>, device <strong>{label}</strong> is valid. Type the key fingerprint the device displays. It is not shown here on purpose.</p><form method=\"post\" action=\"/enroll/sign\">{csrf}<label for=\"fingerprint\">Key fingerprint shown on the device</label><input id=\"fingerprint\" name=\"fingerprint\" autocomplete=\"off\" required>{confirm}<button type=\"submit\">Sign and download</button></form>",
        user = escape(user),
        label = escape(label),
        csrf = csrf_field(session),
        confirm = confirm_password_field("sign")
    );
    page_status(status, session, "Confirm the device key", &body)
}

async fn enroll_form(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
) -> Response {
    if state.ca_dir.is_none() {
        return disabled(&session, "Enroll a device");
    }
    enroll_page(StatusCode::OK, &session, "")
}

async fn enroll_prepare(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let Some(ca_dir) = state.ca_dir.clone() else {
        return disabled(&session, "Enroll a device");
    };
    let form = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let (user, label, csr) = (
        field(&form, "user"),
        field(&form, "label"),
        field(&form, "csr"),
    );
    if csr.len() > CSR_FIELD_BYTES {
        return enroll_page(
            StatusCode::BAD_REQUEST,
            &session,
            &flash_error("The certificate request is too large."),
        );
    }
    let worker = Arc::clone(&state);
    let (u, l, c) = (user.clone(), label.clone(), csr.clone());
    // The checked value is dropped at once: only the text is kept, and it is checked again at signing.
    let checked = blocking(move || {
        Enrollment::prepare_pem(&worker.config, &ca_dir, &c, &u, &l)
            .map(drop)
            .map_err(|err| err.to_string())
    })
    .await;
    if let Err(message) = checked {
        return enroll_page(StatusCode::BAD_REQUEST, &session, &flash_error(&message));
    }
    *state.pending.lock().unwrap() = Some(PendingEnrollment {
        csr_pem: csr,
        user: user.clone(),
        label: label.clone(),
        expires_at: state.now() + PENDING_LIFETIME,
    });
    sign_page(StatusCode::OK, &session, &user, &label, "")
}

enum Signed {
    Mismatch,
    Failed(String),
    Bundle(String),
}

async fn enroll_sign(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let Some(ca_dir) = state.ca_dir.clone() else {
        return disabled(&session, "Enroll a device");
    };
    let form = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let fail = |message: &str| {
        page_status(
            StatusCode::BAD_REQUEST,
            &session,
            "Enrollment failed",
            &flash_error(message),
        )
    };
    // A wrong password consumes nothing: only someone holding the password may spend the attempt.
    let wrong = match confirm_password(&state, &session, &form).await {
        Reauth::Right => false,
        Reauth::Wrong => true,
        Reauth::SessionEnded(response) => return response,
    };
    if wrong {
        let waiting = state.pending.lock().unwrap().as_ref().and_then(|pending| {
            (state.now() < pending.expires_at)
                .then(|| (pending.user.clone(), pending.label.clone()))
        });
        let flash = flash_error("The password is wrong.");
        return match waiting {
            Some((user, label)) => {
                sign_page(StatusCode::BAD_REQUEST, &session, &user, &label, &flash)
            }
            None => fail(MISMATCH),
        };
    }
    // Taken out before anything else is checked, so every outcome consumes it.
    let pending = state.pending.lock().unwrap().take();
    let Some(pending) = pending.filter(|pending| state.now() < pending.expires_at) else {
        return fail(MISMATCH);
    };
    let typed = field(&form, "fingerprint").trim().to_lowercase();
    let worker = Arc::clone(&state);
    let signed = blocking(move || {
        let enrollment = Enrollment::prepare_pem(
            &worker.config,
            &ca_dir,
            &pending.csr_pem,
            &pending.user,
            &pending.label,
        )
        .map_err(|err| err.to_string())?;
        let equal = constant_time::verify_slices_are_equal(
            typed.as_bytes(),
            enrollment.key_fingerprint().as_bytes(),
        );
        if equal.is_err() {
            return Ok(Signed::Mismatch);
        }
        Ok(match enrollment.sign_bundle() {
            Ok((bundle, _)) => Signed::Bundle(bundle),
            Err(err) => Signed::Failed(err.to_string()),
        })
    })
    .await;
    match signed {
        Ok(Signed::Bundle(bundle)) => apply_security_headers(
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/x-pem-file".to_owned()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename={BUNDLE_NAME}"),
                    ),
                ],
                bundle,
            )
                .into_response(),
        ),
        Ok(Signed::Mismatch) => fail(MISMATCH),
        Ok(Signed::Failed(message)) | Err(message) => fail(&message),
    }
}

// ------------------------------------------------------------------ certificate authority

fn ca_page(status: StatusCode, session: &Session, state: &AppState, flash: &str) -> Response {
    let present = state
        .ca_dir
        .as_ref()
        .is_some_and(|dir| dir.join("ca.pem").is_file());
    let out = state
        .config
        .server_cert
        .parent()
        .map(|dir| dir.display().to_string())
        .unwrap_or_default();
    let status_line = if present {
        "A CA already exists in the CA directory."
    } else {
        "There is no CA in the CA directory yet."
    };
    let body = format!(
        "{flash}<p>{status_line}</p><h3>Create the CA</h3><form method=\"post\" action=\"/ca/init\">{csrf}{confirm_init}<button type=\"submit\">Create the CA</button></form><h3>Issue the server certificate</h3><p>Written to <code>{out}</code>; it fails if a certificate is already there.</p><form method=\"post\" action=\"/ca/server-cert\">{csrf}<label for=\"names\">Server names and addresses (one per line or comma separated)</label><textarea id=\"names\" name=\"names\" required></textarea>{confirm_cert}<button type=\"submit\">Issue the certificate</button></form>",
        csrf = csrf_field(session),
        confirm_init = confirm_password_field("ca-init"),
        confirm_cert = confirm_password_field("ca-server-cert"),
        out = escape(&out)
    );
    page_status(status, session, "Certificate authority", &body)
}

async fn ca_form(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
) -> Response {
    if state.ca_dir.is_none() {
        return disabled(&session, "Certificate authority");
    }
    ca_page(StatusCode::OK, &session, &state, "")
}

/// The checks every CA `POST` shares; `Err` is the response to send.
async fn authorize(
    state: &Arc<AppState>,
    session: &Session,
    body: &[u8],
) -> Result<
    (
        std::path::PathBuf,
        std::collections::HashMap<String, String>,
    ),
    Response,
> {
    let Some(ca_dir) = state.ca_dir.clone() else {
        return Err(disabled(session, "Certificate authority"));
    };
    let form = guarded_form(session, body)?;
    match confirm_password(state, session, &form).await {
        Reauth::Right => {}
        Reauth::Wrong => {
            return Err(ca_page(
                StatusCode::BAD_REQUEST,
                session,
                state,
                &flash_error("The password is wrong."),
            ));
        }
        Reauth::SessionEnded(response) => return Err(response),
    }
    Ok((ca_dir, form))
}

fn ca_result(state: &AppState, session: &Session, result: Result<String, String>) -> Response {
    match result {
        Ok(message) => ca_page(StatusCode::OK, session, state, &flash_ok(&message)),
        Err(message) => ca_page(
            StatusCode::BAD_REQUEST,
            session,
            state,
            &flash_error(&message),
        ),
    }
}

async fn ca_init(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let (ca_dir, _) = match authorize(&state, &session, &body).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let created = blocking(move || admin::ca_init(&ca_dir).map_err(|err| err.to_string())).await;
    ca_result(
        &state,
        &session,
        created.map(|fingerprint| format!("The CA was created. Its fingerprint is {fingerprint}.")),
    )
}

/// `issue_server` writes `server.pem` and `server.key` into one directory, so the configuration
/// must name exactly those two files there; anything else would be reported as issued and then not
/// be what the server loads.
fn server_cert_dir(config: &Config) -> Result<std::path::PathBuf, String> {
    let dir = config
        .server_cert
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty());
    match dir {
        Some(dir)
            if config.server_cert == dir.join(SERVER_CERT_NAME)
                && config.server_key == dir.join(SERVER_KEY_NAME) =>
        {
            Ok(dir.to_path_buf())
        }
        _ => Err(format!(
            "Cannot issue the certificate here: server_cert must be <directory>/{} and server_key <directory>/{} in the same directory, because those are the file names this tool writes. Change the configuration or use the command line.",
            SERVER_CERT_NAME, SERVER_KEY_NAME
        )),
    }
}

async fn ca_server_cert(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let (ca_dir, form) = match authorize(&state, &session, &body).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let names: Vec<String> = field(&form, "names")
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    let out = match server_cert_dir(&state.config) {
        Ok(out) => out,
        Err(message) => return ca_result(&state, &session, Err(message)),
    };
    let issued =
        blocking(move || admin::issue_server(&ca_dir, &names, &out).map_err(|err| err.to_string()))
            .await;
    ca_result(
        &state,
        &session,
        issued.map(|()| {
            "The server certificate was issued. Restart the server to use it.".to_owned()
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use axum::{body::Body, http::Response};
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    use super::super::testing::{Harness, cookie_of, get, harness, post, text};
    use super::*;

    const PASSWORD: &str = "a long test password";

    fn enc(value: &str) -> String {
        utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
    }

    /// A harness with a CA, a registry, the CA certificate where the config expects it and a
    /// user "alice"; the session is logged in.
    struct Fixture {
        h: Harness,
        session: Session,
        cookie: String,
    }

    impl Fixture {
        fn without_ca() -> Self {
            let h = harness();
            let session = h.session();
            let cookie = cookie_of(&session);
            Self { h, session, cookie }
        }

        fn new() -> Self {
            let mut f = Self::without_ca();
            let root = f.h.dir.path().to_path_buf();
            let ca_dir = root.join("ca");
            admin::ca_init(&ca_dir).unwrap();
            fs::copy(ca_dir.join("ca.pem"), root.join("ca.pem")).unwrap();
            admin::init(&f.h.state.config).unwrap();
            fs::create_dir_all(root.join("storage/alice")).unwrap();
            admin::users_add(&f.h.state.config, "alice", None).unwrap();
            Arc::get_mut(&mut f.h.state).unwrap().ca_dir = Some(ca_dir);
            f
        }

        fn csrf(&self) -> String {
            self.session.csrf.clone()
        }

        async fn get(&self, path: &str) -> Response<Body> {
            get(&self.h.app(), path, Some(&self.cookie)).await
        }

        async fn post(&self, path: &str, fields: &str) -> Response<Body> {
            let body = format!("csrf={}&{fields}", self.csrf());
            post(&self.h.app(), path, Some(&self.cookie), &body).await
        }

        async fn prepare(&self, user: &str, label: &str, csr: &str) -> Response<Body> {
            self.post(
                "/enroll/prepare",
                &format!("user={}&label={}&csr={}", enc(user), enc(label), enc(csr)),
            )
            .await
        }

        async fn sign(&self, fingerprint: &str, password: &str) -> Response<Body> {
            self.post(
                "/enroll/sign",
                &format!(
                    "fingerprint={}&confirm_password={}",
                    enc(fingerprint),
                    enc(password)
                ),
            )
            .await
        }

        fn devices(&self) -> usize {
            admin::devices_list(&self.h.state.config, None)
                .unwrap()
                .len()
        }

        fn has_pending(&self) -> bool {
            self.h.state.pending.lock().unwrap().is_some()
        }
    }

    /// A fresh device request and the key fingerprint the device would show.
    fn new_csr() -> (String, String) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let shown = burrow_pki::csr_key_fingerprint(&csr).unwrap();
        (csr, shown)
    }

    #[tokio::test]
    async fn a_full_enrollment_returns_the_bundle_and_registers_the_device() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        let prepared = f.prepare("alice", "phone", &csr).await;
        assert_eq!(prepared.status(), StatusCode::OK);
        let page = text(prepared).await;
        assert!(page.contains("alice") && page.contains("phone"));
        assert!(!page.contains(&shown), "the fingerprint must not be shown");
        assert_eq!(f.devices(), 0);

        let response = f
            .sign(&format!("  {} ", shown.to_uppercase()), PASSWORD)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers["content-type"], "application/x-pem-file");
        assert_eq!(
            headers["content-disposition"],
            "attachment; filename=burrow-device.pem"
        );
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert!(headers.contains_key("content-security-policy"));
        let bundle = text(response).await;
        assert_eq!(bundle.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(!bundle.contains("PRIVATE KEY"));
        let devices = admin::devices_list(&f.h.state.config, Some("alice")).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].label, "phone");
        assert!(!f.has_pending());
    }

    #[tokio::test]
    async fn a_second_sign_after_success_fails() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        f.prepare("alice", "phone", &csr).await;
        assert_eq!(f.sign(&shown, PASSWORD).await.status(), StatusCode::OK);
        let again = f.sign(&shown, PASSWORD).await;
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
        assert!(!text(again).await.contains("BEGIN CERTIFICATE"));
        assert_eq!(f.devices(), 1);
    }

    #[tokio::test]
    async fn a_wrong_fingerprint_consumes_the_enrollment_and_leaks_nothing() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        f.prepare("alice", "phone", &csr).await;
        let wrong = f.sign(&"0".repeat(64), PASSWORD).await;
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        let page = text(wrong).await;
        assert!(!page.contains(&shown) && !page.contains(&"0".repeat(64)));
        assert!(page.contains("does not match"));
        assert!(!f.has_pending());
        // The right fingerprint on the same enrollment no longer works.
        let right = f.sign(&shown, PASSWORD).await;
        assert_eq!(right.status(), StatusCode::BAD_REQUEST);
        assert_eq!(f.devices(), 0);
    }

    #[tokio::test]
    async fn a_wrong_password_does_not_consume_the_enrollment() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        f.prepare("alice", "phone", &csr).await;
        let refused = f.sign(&shown, "not the password").await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let page = text(refused).await;
        assert!(page.contains("password is wrong") && page.contains("phone"));
        assert!(!page.contains(&shown));
        assert!(f.has_pending());
        assert_eq!(f.devices(), 0);
        assert_eq!(f.sign(&shown, PASSWORD).await.status(), StatusCode::OK);
        assert_eq!(f.devices(), 1);
    }

    #[tokio::test]
    async fn an_expired_enrollment_is_refused() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        f.prepare("alice", "phone", &csr).await;
        f.h.clock.advance(Duration::from_secs(5 * 60));
        assert_eq!(
            f.sign(&shown, PASSWORD).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(f.devices(), 0);
        assert!(!f.has_pending());
        // An expired one is also refused after a wrong password, without a form to retry.
        f.prepare("alice", "phone", &csr).await;
        f.h.clock.advance(Duration::from_secs(5 * 60));
        let page = text(f.sign(&shown, "nope").await).await;
        assert!(page.contains("expired") && !page.contains("name=\"fingerprint\""));
    }

    #[tokio::test]
    async fn a_new_prepare_replaces_the_previous_one() {
        let f = Fixture::new();
        let (first, first_shown) = new_csr();
        let (second, second_shown) = new_csr();
        f.prepare("alice", "one", &first).await;
        f.prepare("alice", "two", &second).await;
        assert_eq!(
            f.sign(&first_shown, PASSWORD).await.status(),
            StatusCode::BAD_REQUEST
        );
        f.prepare("alice", "one", &first).await;
        f.prepare("alice", "two", &second).await;
        assert_eq!(
            f.sign(&second_shown, PASSWORD).await.status(),
            StatusCode::OK
        );
        let devices = admin::devices_list(&f.h.state.config, None).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].label, "two");
    }

    #[tokio::test]
    async fn a_request_that_fails_validation_stores_nothing_and_is_escaped() {
        let f = Fixture::new();
        let (csr, _) = new_csr();
        let hostile = "<script>alert(1)</script>";
        for (user, label, csr) in [
            (hostile, "phone", csr.as_str()),
            ("alice", "phone", "not a request"),
            ("alice", "phone", &"x".repeat(CSR_FIELD_BYTES + 1)),
            ("nobody", "phone", csr.as_str()),
        ] {
            let response = f.prepare(user, label, csr).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!text(response).await.contains("<script>"));
            assert!(!f.has_pending());
        }
    }

    #[tokio::test]
    async fn a_hostile_label_is_escaped_wherever_it_is_echoed() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        let hostile = "<img src=x onerror=alert(1)>";
        let response = f.prepare("alice", hostile, &csr).await;
        let page = text(response).await;
        assert!(!page.contains("<img"));
        // Whether the label is accepted (echoed escaped) or refused (error escaped), it is inert.
        if f.has_pending() {
            assert!(page.contains("&lt;img"));
            let page = text(f.sign(&shown, "wrong").await).await;
            assert!(!page.contains("<img") && page.contains("&lt;img"));
        }
    }

    #[tokio::test]
    async fn a_user_disabled_after_the_check_cannot_be_enrolled() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        f.prepare("alice", "phone", &csr).await;
        admin::users_disable(&f.h.state.config, "alice").unwrap();
        let response = f.sign(&shown, PASSWORD).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(text(response).await.contains("disabled"));
        assert_eq!(f.devices(), 0);
        assert!(!f.has_pending());
    }

    #[tokio::test]
    async fn forms_without_the_csrf_token_change_nothing() {
        let f = Fixture::new();
        let (csr, shown) = new_csr();
        let app = f.h.app();
        let body = format!("user=alice&label=phone&csr={}", enc(&csr));
        let response = post(&app, "/enroll/prepare", Some(&f.cookie), &body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!f.has_pending());
        f.prepare("alice", "phone", &csr).await;
        let body = format!("fingerprint={shown}&confirm_password={}", enc(PASSWORD));
        let response = post(&app, "/enroll/sign", Some(&f.cookie), &body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(f.has_pending());
        for path in ["/ca/init", "/ca/server-cert"] {
            let body = format!("names=localhost&confirm_password={}", enc(PASSWORD));
            let response = post(&app, path, Some(&f.cookie), &body).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
        assert!(!f.h.dir.path().join("server.pem").exists());
        assert_eq!(f.devices(), 0);
    }

    #[tokio::test]
    async fn the_pages_need_a_session() {
        let f = Fixture::new();
        let app = f.h.app();
        for path in ["/enroll", "/ca"] {
            assert_eq!(get(&app, path, None).await.status(), StatusCode::SEE_OTHER);
        }
        for path in [
            "/enroll/prepare",
            "/enroll/sign",
            "/ca/init",
            "/ca/server-cert",
        ] {
            assert_eq!(
                post(&app, path, None, "").await.status(),
                StatusCode::SEE_OTHER
            );
        }
    }

    #[tokio::test]
    async fn without_a_ca_dir_every_post_changes_nothing() {
        let f = Fixture::without_ca();
        for path in ["/enroll", "/ca"] {
            let page = text(f.get(path).await).await;
            assert!(page.contains("--ca-dir"), "{path}");
        }
        let (csr, shown) = new_csr();
        let responses = [
            f.prepare("alice", "phone", &csr).await,
            f.sign(&shown, PASSWORD).await,
            f.post("/ca/init", &format!("confirm_password={}", enc(PASSWORD)))
                .await,
            f.post(
                "/ca/server-cert",
                &format!("names=localhost&confirm_password={}", enc(PASSWORD)),
            )
            .await,
        ];
        for response in responses {
            assert_eq!(response.status(), StatusCode::OK);
            assert!(text(response).await.contains("--ca-dir"));
        }
        assert!(!f.has_pending());
        let root = f.h.dir.path();
        assert!(!root.join("ca").exists() && !root.join("server.pem").exists());
        assert!(!root.join("burrow.db").exists());
    }

    #[tokio::test]
    async fn the_server_certificate_is_refused_unless_the_config_names_the_written_files() {
        let mut f = Fixture::new();
        let root = f.h.dir.path().to_path_buf();
        let names = format!("names=localhost&confirm_password={}", enc(PASSWORD));
        let cases = [
            (root.join("other.pem"), root.join("server.key")),
            (root.join("server.pem"), root.join("other.key")),
            (root.join("server.pem"), root.join("sub/server.key")),
        ];
        for (cert, key) in cases {
            let config = &mut Arc::get_mut(&mut f.h.state).unwrap().config;
            (config.server_cert, config.server_key) = (cert, key);
            let before = fs::read_dir(&root).unwrap().count();
            let response = f.post("/ca/server-cert", &names).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let page = text(response).await;
            assert!(
                page.contains("server.pem") && page.contains("same directory"),
                "{page}"
            );
            assert_eq!(fs::read_dir(&root).unwrap().count(), before);
        }
        // The matching names issue (the other test covers the files).
        let config = &mut Arc::get_mut(&mut f.h.state).unwrap().config;
        (config.server_cert, config.server_key) =
            (root.join("server.pem"), root.join("server.key"));
        assert_eq!(
            f.post("/ca/server-cert", &names).await.status(),
            StatusCode::OK
        );
        assert!(root.join("server.pem").is_file());
    }

    #[tokio::test]
    async fn the_ca_pages_create_the_ca_and_the_server_certificate() {
        let f = Fixture::without_ca();
        let root = f.h.dir.path().to_path_buf();
        let mut f = f;
        Arc::get_mut(&mut f.h.state).unwrap().ca_dir = Some(root.join("fresh-ca"));
        let page = text(f.get("/ca").await).await;
        assert!(page.contains("no CA") && page.contains(&escape(&root.display().to_string())));

        let wrong = f.post("/ca/init", "confirm_password=nope").await;
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        assert!(!root.join("fresh-ca").exists());

        let ok = f
            .post("/ca/init", &format!("confirm_password={}", enc(PASSWORD)))
            .await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(text(ok).await.contains("The CA was created"));
        let key = root.join("fresh-ca/ca.key");
        assert!(key.is_file() && root.join("fresh-ca/ca.pem").is_file());
        assert!(text(f.get("/ca").await).await.contains("already exists"));
        let again = f
            .post("/ca/init", &format!("confirm_password={}", enc(PASSWORD)))
            .await;
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
        assert!(text(again).await.contains("already exists"));

        let names = enc("localhost, 127.0.0.1\nburrow.lan\r\n");
        let wrong = f
            .post(
                "/ca/server-cert",
                &format!("names={names}&confirm_password=nope"),
            )
            .await;
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
        assert!(!root.join("server.pem").exists());
        let body = format!("names={names}&confirm_password={}", enc(PASSWORD));
        let ok = f.post("/ca/server-cert", &body).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(root.join("server.pem").is_file() && root.join("server.key").is_file());
        let cert = fs::read_to_string(root.join("server.pem")).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(cert.as_bytes()).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
        let sans = format!(
            "{:?}",
            parsed.subject_alternative_name().unwrap().unwrap().value
        );
        assert!(sans.contains("burrow.lan") && sans.contains("localhost"));

        // A second certificate does not overwrite the first; a bad or empty list is refused and escaped.
        let again = f.post("/ca/server-cert", &body).await;
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
        for names in ["", "%3Cscript%3E"] {
            let body = format!("names={names}&confirm_password={}", enc(PASSWORD));
            let response = f.post("/ca/server-cert", &body).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!text(response).await.contains("<script>"));
        }
    }
}
