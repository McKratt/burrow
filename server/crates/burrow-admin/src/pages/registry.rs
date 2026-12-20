//! Status, users and devices pages. Blocking registry calls run off the async runtime, and
//! every error from them is shown escaped in a flash, never as a server error.

use std::{collections::HashMap, fs, io, os::unix::fs::DirBuilderExt, sync::Arc};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{RawQuery, State},
    http::StatusCode,
    response::Response,
    routing::{get, post},
};
use burrow_server::{
    admin,
    config::Config,
    names::{fold_name, normalize_name, validate_user_name},
    registry::{DeviceRecord, UserRecord},
};

use super::{
    AppState, Reauth, confirm_password, confirm_password_field, csrf_field, flash_error, flash_ok,
    guarded_form, page, page_status,
};
use crate::{
    session::Session,
    web::{escape, parse_form},
};

const WRONG_PASSWORD: &str = "The password is wrong. Nothing was changed.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(status))
        .route("/users", get(users_form).post(users_add))
        .route("/users/disable", post(users_disable))
        .route("/devices", get(devices_form))
        .route("/devices/revoke", post(devices_revoke))
}

/// Run a blocking registry call and flatten its error to text (the error type is not `Send`).
async fn blocking<T: Send + 'static>(
    state: &Arc<AppState>,
    work: impl FnOnce(&Config) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || work(&state.config))
        .await
        .unwrap_or_else(|_| Err("internal error".to_owned()))
}

/// A calendar date from a Unix timestamp.
fn date(timestamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .map_or_else(|_| "?".to_owned(), |t| t.date().to_string())
}

fn user_status(user: &UserRecord) -> String {
    user.disabled_at.map_or_else(
        || "active".to_owned(),
        |at| format!("disabled {}", date(at)),
    )
}

fn device_status(device: &DeviceRecord) -> String {
    if let Some(at) = device.revoked_at {
        format!("revoked {}", date(at))
    } else if let Some(at) = device.user_disabled_at {
        format!("user disabled {}", date(at))
    } else {
        "active".to_owned()
    }
}

// ------------------------------------------------------------------ status

async fn status(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
) -> Response {
    let counts = blocking(&state, |config| {
        let users = admin::users_list(config).map_err(|e| e.to_string())?.len();
        let devices = admin::devices_list(config, None)
            .map_err(|e| e.to_string())?
            .len();
        Ok((users, devices))
    })
    .await;
    let (registry, counts) = match counts {
        Ok((users, devices)) => (
            "present".to_owned(),
            format!(
                "<tr><th>Users</th><td>{users}</td></tr><tr><th>Devices</th><td>{devices}</td></tr>"
            ),
        ),
        Err(err) => (format!("not available ({})", escape(&err)), String::new()),
    };
    let ca = if state.ca_dir.is_some() {
        "enabled"
    } else {
        "disabled (start the tool with --ca-dir to enable it)"
    };
    page(
        &session,
        "Status",
        &format!(
            "<table><tr><th>Registry</th><td>{registry}</td></tr><tr><th>CA operations</th><td>{ca}</td></tr>{counts}</table>"
        ),
    )
}

// ------------------------------------------------------------------ users

async fn users_page(
    state: &Arc<AppState>,
    session: &Session,
    code: StatusCode,
    flash: &str,
) -> Response {
    let users = blocking(state, |config| {
        admin::users_list(config).map_err(|e| e.to_string())
    })
    .await;
    let list = match users {
        Ok(users) => users_table(session, &users),
        Err(err) => flash_error(&err),
    };
    let add = format!(
        "<h3>Add a user</h3><form method=\"post\" action=\"/users\">{}<label for=\"name\">User name</label><input id=\"name\" name=\"name\" required><button type=\"submit\">Add user</button></form>",
        csrf_field(session)
    );
    page_status(code, session, "Users", &format!("{flash}{list}{add}"))
}

fn users_table(session: &Session, users: &[UserRecord]) -> String {
    let mut rows = String::new();
    for (index, user) in users.iter().enumerate() {
        let name = escape(&user.name);
        let action = if user.disabled_at.is_some() {
            String::new()
        } else {
            format!(
                "<form method=\"post\" action=\"/users/disable\">{}<input type=\"hidden\" name=\"name\" value=\"{name}\">{}<button type=\"submit\">Disable</button></form>",
                csrf_field(session),
                confirm_password_field(&format!("user-{index}"))
            )
        };
        rows.push_str(&format!(
            "<tr><td>{name}</td><td>{}</td><td>{}</td><td>{action}</td></tr>",
            escape(&user.share_path),
            escape(&user_status(user))
        ));
    }
    format!(
        "<table><thead><tr><th>Name</th><th>Share</th><th>Status</th><th>Action</th></tr></thead><tbody>{rows}</tbody></table>"
    )
}

async fn users_form(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
) -> Response {
    users_page(&state, &session, StatusCode::OK, "").await
}

/// Validate, then create the private share folder and register the user; the folder is made last
/// and removed again if the registry refuses, so a refused name leaves nothing behind.
fn add_user(config: &Config, name: &str) -> Result<String, String> {
    let name = normalize_name(name);
    validate_user_name(&name).map_err(|e| format!("invalid user name: {e}"))?;
    let wanted = fold_name(&name);
    let taken = admin::users_list(config)
        .map_err(|e| e.to_string())?
        .iter()
        .any(|user| fold_name(&user.name) == wanted);
    if taken {
        return Err("a user with that name already exists (names are compared ignoring case and Unicode normalization)".to_owned());
    }
    // Not recursive, like the CLI: a missing `storage_root` is the admin's to create (and mount).
    let share = config.storage_root.join(&name);
    let created = match fs::DirBuilder::new().mode(0o700).create(&share) {
        Ok(()) => true,
        // Used as is, like `users add` does.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "storage_root {} does not exist; create it first, then add the user",
                config.storage_root.display()
            ));
        }
        Err(err) => return Err(format!("cannot create the share: {err}")),
    };
    admin::users_add(config, &name, None)
        .map(|(name, _)| name)
        .map_err(|err| {
            if created {
                // Ours (created just above) and still empty, so this removes nothing else.
                let _ = fs::remove_dir(&share);
            }
            err.to_string()
        })
}

async fn users_add(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let name = form.get("name").cloned().unwrap_or_default();
    let added = blocking(&state, move |config| add_user(config, &name)).await;
    match added {
        Ok(name) => {
            let message = flash_ok(&format!("User {name} added."));
            users_page(&state, &session, StatusCode::OK, &message).await
        }
        Err(err) => {
            users_page(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                &flash_error(&err),
            )
            .await
        }
    }
}

async fn users_disable(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let form = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    match confirm_password(&state, &session, &form).await {
        Reauth::Right => {}
        Reauth::Wrong => {
            return users_page(
                &state,
                &session,
                StatusCode::FORBIDDEN,
                &flash_error(WRONG_PASSWORD),
            )
            .await;
        }
        Reauth::SessionEnded(response) => return response,
    }
    let name = form.get("name").cloned().unwrap_or_default();
    let done = blocking(&state, move |config| {
        admin::users_disable(config, &name).map_err(|e| e.to_string())
    })
    .await;
    match done {
        Ok(true) => {
            users_page(
                &state,
                &session,
                StatusCode::OK,
                &flash_ok("User disabled."),
            )
            .await
        }
        Ok(false) => {
            users_page(
                &state,
                &session,
                StatusCode::OK,
                &flash_ok("The user was already disabled."),
            )
            .await
        }
        Err(err) => {
            users_page(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                &flash_error(&err),
            )
            .await
        }
    }
}

// ------------------------------------------------------------------ devices

async fn devices_page(
    state: &Arc<AppState>,
    session: &Session,
    code: StatusCode,
    filter: &str,
    flash: &str,
) -> Response {
    let wanted = filter.to_owned();
    let loaded = blocking(state, move |config| {
        let users = admin::users_list(config).map_err(|e| e.to_string())?;
        let devices = admin::devices_list(config, (!wanted.is_empty()).then_some(wanted.as_str()))
            .map_err(|e| e.to_string())?;
        Ok((users, devices))
    })
    .await;
    let body = match loaded {
        Ok((users, devices)) => format!(
            "{}{}",
            filter_form(&users, filter),
            devices_table(session, &devices)
        ),
        Err(err) => flash_error(&err),
    };
    page_status(code, session, "Devices", &format!("{flash}{body}"))
}

fn filter_form(users: &[UserRecord], filter: &str) -> String {
    let mut options = "<option value=\"\">All users</option>".to_owned();
    for user in users {
        let name = escape(&user.name);
        let selected = if user.name == filter { " selected" } else { "" };
        options.push_str(&format!(
            "<option value=\"{name}\"{selected}>{name}</option>"
        ));
    }
    format!(
        "<form method=\"get\" action=\"/devices\"><label for=\"user\">Show the devices of</label><select id=\"user\" name=\"user\">{options}</select><button type=\"submit\">Filter</button></form>"
    )
}

fn devices_table(session: &Session, devices: &[DeviceRecord]) -> String {
    let mut rows = String::new();
    for (index, device) in devices.iter().enumerate() {
        let fingerprint = escape(&device.fingerprint);
        let action = if device.revoked_at.is_some() {
            String::new()
        } else {
            format!(
                "<form method=\"post\" action=\"/devices/revoke\">{}<input type=\"hidden\" name=\"fingerprint\" value=\"{fingerprint}\">{}<button type=\"submit\">Revoke</button></form>",
                csrf_field(session),
                confirm_password_field(&format!("device-{index}"))
            )
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{fingerprint}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{action}</td></tr>",
            escape(&device.user_name),
            escape(&device.label),
            date(device.issued_at),
            date(device.expires_at),
            escape(&device_status(device)),
        ));
    }
    format!(
        "<table><thead><tr><th>User</th><th>Label</th><th>Fingerprint</th><th>Issued</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>{rows}</tbody></table>"
    )
}

async fn devices_form(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    RawQuery(query): RawQuery,
) -> Response {
    let filter = query
        .and_then(|q| parse_form(q.as_bytes()))
        .and_then(|mut q| q.remove("user"))
        .unwrap_or_default();
    devices_page(&state, &session, StatusCode::OK, &filter, "").await
}

async fn devices_revoke(
    State(state): State<Arc<AppState>>,
    Extension(session): Extension<Session>,
    body: Bytes,
) -> Response {
    let form: HashMap<String, String> = match guarded_form(&session, &body) {
        Ok(form) => form,
        Err(response) => return response,
    };
    match confirm_password(&state, &session, &form).await {
        Reauth::Right => {}
        Reauth::Wrong => {
            return devices_page(
                &state,
                &session,
                StatusCode::FORBIDDEN,
                "",
                &flash_error(WRONG_PASSWORD),
            )
            .await;
        }
        Reauth::SessionEnded(response) => return response,
    }
    let fingerprint = form.get("fingerprint").cloned().unwrap_or_default();
    let done = blocking(&state, move |config| {
        admin::devices_revoke(config, &fingerprint).map_err(|e| e.to_string())
    })
    .await;
    match done {
        Ok(()) => {
            devices_page(
                &state,
                &session,
                StatusCode::OK,
                "",
                &flash_ok("Device revoked."),
            )
            .await
        }
        Err(err) => {
            devices_page(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                "",
                &flash_error(&err),
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use burrow_server::registry::Registry;

    use super::super::testing::{Harness, cookie_of, get, harness, post, text};
    use super::*;
    use crate::credentials::Credentials;

    const FP_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const PASSWORD: &str = "a long test password";

    /// A harness with an initialised registry and a logged-in session.
    fn ready() -> (Harness, Session, String) {
        let h = harness();
        admin::init(&h.state.config).unwrap();
        fs::create_dir(&h.state.config.storage_root).unwrap();
        let session = h.session();
        let cookie = cookie_of(&session);
        (h, session, cookie)
    }

    fn body(session: &Session, fields: &str) -> String {
        format!("csrf={}&{fields}", session.csrf)
    }

    async fn add_user(h: &Harness, session: &Session, cookie: &str, name: &str) {
        let response = post(
            &h.app(),
            "/users",
            Some(cookie),
            &body(session, &format!("name={name}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Two devices for `alice` and one for `bob`, registered directly.
    fn add_devices(h: &Harness) {
        let registry = Registry::new(h.state.config.database.clone());
        let id = |name: &str| {
            admin::users_list(&h.state.config)
                .unwrap()
                .into_iter()
                .find(|u| u.name == name)
                .unwrap()
                .id
        };
        registry
            .insert_device(FP_A, id("alice"), "phone", 1_700_000_000, 1_800_000_000)
            .unwrap();
        registry
            .insert_device(FP_B, id("bob"), "tablet", 1_700_000_000, 1_800_000_000)
            .unwrap();
    }

    #[tokio::test]
    async fn status_reports_a_missing_registry_then_counts() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        let page = text(get(&h.app(), "/", Some(&cookie)).await).await;
        assert!(page.contains("not available"), "{page}");
        assert!(page.contains("disabled (start the tool with --ca-dir"));

        admin::init(&h.state.config).unwrap();
        fs::create_dir(&h.state.config.storage_root).unwrap();
        add_user(&h, &session, &cookie, "alice").await;
        add_devices_for_status(&h, &session, &cookie).await;
        let page = text(get(&h.app(), "/", Some(&cookie)).await).await;
        assert!(page.contains("<th>Registry</th><td>present</td>"), "{page}");
        assert!(page.contains("<th>Users</th><td>2</td>"));
        assert!(page.contains("<th>Devices</th><td>2</td>"));
    }

    async fn add_devices_for_status(h: &Harness, session: &Session, cookie: &str) {
        add_user(h, session, cookie, "bob").await;
        add_devices(h);
    }

    #[tokio::test]
    async fn status_shows_that_the_ca_is_enabled() {
        let h = harness();
        h.session();
        let root = h.dir.path();
        let config = Config::parse(&format!(
            "server_cert = \"{r}/s.pem\"\nserver_key = \"{r}/s.key\"\nca_cert = \"{r}/ca.pem\"\ndatabase = \"{r}/burrow.db\"\nstorage_root = \"{r}/storage\"\n",
            r = root.display()
        ))
        .unwrap();
        let state = AppState::with_clock(
            config,
            Some(root.join("ca")),
            Credentials::load(&h.state.credentials_path).unwrap(),
            h.state.credentials_path.clone(),
            h.clock.clone(),
        );
        let session = state.sessions.create(state.now()).unwrap();
        let response = get(
            &super::super::router(state),
            "/",
            Some(&cookie_of(&session)),
        )
        .await;
        assert!(
            text(response)
                .await
                .contains("<th>CA operations</th><td>enabled</td>")
        );
    }

    #[tokio::test]
    async fn adding_a_user_lists_it_and_makes_a_private_share() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        let page = text(get(&h.app(), "/users", Some(&cookie)).await).await;
        assert!(page.contains("<td>alice</td>"), "{page}");
        assert!(page.contains("active"));
        let share = h.state.config.storage_root.join("alice");
        assert_eq!(
            fs::metadata(&share).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let again = post(
            &h.app(),
            "/users",
            Some(&cookie),
            &body(&session, "name=alice"),
        )
        .await;
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
        assert!(text(again).await.contains("already exists"));
    }

    fn share_folders(h: &Harness) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&h.state.config.storage_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_name_taken_in_another_case_creates_no_folder() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        let response = post(
            &h.app(),
            "/users",
            Some(&cookie),
            &body(&session, "name=Alice"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(text(response).await.contains("already exists"));
        assert_eq!(share_folders(&h), ["alice"]);
        assert_eq!(admin::users_list(&h.state.config).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_missing_storage_root_is_an_error_and_is_not_created() {
        let (h, session, cookie) = ready();
        fs::remove_dir(&h.state.config.storage_root).unwrap();
        let response = post(
            &h.app(),
            "/users",
            Some(&cookie),
            &body(&session, "name=alice"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let page = text(response).await;
        assert!(
            page.contains("storage_root") && page.contains("create it first"),
            "{page}"
        );
        assert!(!h.state.config.storage_root.exists());
        assert!(admin::users_list(&h.state.config).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_registration_removes_the_folder_it_created() {
        let (h, session, cookie) = ready();
        // A user whose share is the whole storage root: any new share overlaps it.
        admin::users_add(&h.state.config, "bob", Some(&h.state.config.storage_root)).unwrap();
        let before = share_folders(&h);
        let response = post(
            &h.app(),
            "/users",
            Some(&cookie),
            &body(&session, "name=carol"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(text(response).await.contains("flash-error"));
        assert_eq!(share_folders(&h), before);
        assert_eq!(admin::users_list(&h.state.config).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_existing_folder_is_used_and_kept() {
        let (h, session, cookie) = ready();
        fs::create_dir(h.state.config.storage_root.join("dave")).unwrap();
        add_user(&h, &session, &cookie, "dave").await;
        assert_eq!(admin::users_list(&h.state.config).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn every_confirmation_field_has_its_own_id_and_label() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        add_user(&h, &session, &cookie, "bob").await;
        add_devices(&h);
        for path in ["/users", "/devices"] {
            let page = text(get(&h.app(), path, Some(&cookie)).await).await;
            let ids: Vec<&str> = page
                .split("<input id=\"")
                .skip(1)
                .map(|rest| rest.split('"').next().unwrap())
                .filter(|id| id.starts_with("confirm_password"))
                .collect();
            assert!(ids.len() >= 2, "{path}: {page}");
            let mut unique = ids.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), ids.len(), "{path}: {ids:?}");
            for id in ids {
                assert!(page.contains(&format!("<label for=\"{id}\"")), "{id}");
            }
        }
    }

    #[tokio::test]
    async fn a_hostile_user_name_is_refused_and_creates_nothing() {
        let (h, session, cookie) = ready();
        for hostile in ["%3Cscript%3Ex%3C%2Fscript%3E", "..%2Fescape", "..", ""] {
            let response = post(
                &h.app(),
                "/users",
                Some(&cookie),
                &body(&session, &format!("name={hostile}")),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{hostile}");
            let page = text(response).await;
            assert!(page.contains("invalid user name"), "{page}");
            assert!(!page.contains("<script>x"), "{page}");
        }
        assert!(!h.state.config.storage_root.join("escape").exists());
        assert!(admin::users_list(&h.state.config).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_missing_registry_is_a_flash_not_a_crash() {
        let h = harness();
        let session = h.session();
        let cookie = cookie_of(&session);
        for path in ["/users", "/devices"] {
            let response = get(&h.app(), path, Some(&cookie)).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert!(text(response).await.contains("flash-error"));
        }
        let response = post(
            &h.app(),
            "/users",
            Some(&cookie),
            &body(&session, "name=alice"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn forms_without_the_csrf_token_do_nothing() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        for (path, fields) in [
            ("/users", "name=bob"),
            ("/users/disable", "name=alice"),
            ("/devices/revoke", "fingerprint=x"),
        ] {
            let response = post(
                &h.app(),
                path,
                Some(&cookie),
                &format!("{fields}&confirm_password={PASSWORD}"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
        let users = admin::users_list(&h.state.config).unwrap();
        assert_eq!(users.len(), 1);
        assert!(users[0].disabled_at.is_none());
    }

    #[tokio::test]
    async fn disabling_a_user_needs_the_right_password() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        for fields in ["name=alice", "name=alice&confirm_password=wrong"] {
            let response = post(
                &h.app(),
                "/users/disable",
                Some(&cookie),
                &body(&session, fields),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{fields}");
            assert!(text(response).await.contains("password is wrong"));
            assert!(
                admin::users_list(&h.state.config).unwrap()[0]
                    .disabled_at
                    .is_none()
            );
        }
        let fields = format!("name=alice&confirm_password={}", PASSWORD.replace(' ', "+"));
        let response = post(
            &h.app(),
            "/users/disable",
            Some(&cookie),
            &body(&session, &fields),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = text(response).await;
        assert!(page.contains("User disabled."), "{page}");
        assert!(page.contains("disabled 20"), "{page}");
        assert!(
            admin::users_list(&h.state.config).unwrap()[0]
                .disabled_at
                .is_some()
        );

        let again = post(
            &h.app(),
            "/users/disable",
            Some(&cookie),
            &body(&session, &fields),
        )
        .await;
        assert!(text(again).await.contains("already disabled"));
        let unknown = post(
            &h.app(),
            "/users/disable",
            Some(&cookie),
            &body(&session, &fields.replace("alice", "%3Cb%3E")),
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
        let page = text(unknown).await;
        assert!(page.contains("no such user"), "{page}");
    }

    #[tokio::test]
    async fn devices_filter_by_user_and_show_full_fingerprints() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        add_user(&h, &session, &cookie, "bob").await;
        add_devices(&h);
        let all = text(get(&h.app(), "/devices", Some(&cookie)).await).await;
        assert!(all.contains(FP_A) && all.contains(FP_B), "{all}");
        let only = text(get(&h.app(), "/devices?user=bob", Some(&cookie)).await).await;
        assert!(only.contains(FP_B) && !only.contains(FP_A), "{only}");
        assert!(only.contains("<option value=\"bob\" selected>"));
        assert!(only.contains("name=\"fingerprint\""));

        let unknown = get(&h.app(), "/devices?user=%3Cb%3Ex", Some(&cookie)).await;
        let page = text(unknown).await;
        assert!(
            page.contains("no such user") && !page.contains("<b>x"),
            "{page}"
        );
    }

    #[tokio::test]
    async fn revoking_a_device_needs_the_password_and_shows_the_status() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        add_user(&h, &session, &cookie, "bob").await;
        add_devices(&h);
        let wrong = post(
            &h.app(),
            "/devices/revoke",
            Some(&cookie),
            &body(
                &session,
                &format!("fingerprint={FP_A}&confirm_password=nope"),
            ),
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
        assert!(text(wrong).await.contains("password is wrong"));
        let devices = admin::devices_list(&h.state.config, None).unwrap();
        assert!(devices.iter().all(|d| d.revoked_at.is_none()));

        let fields = format!(
            "fingerprint={FP_A}&confirm_password={}",
            PASSWORD.replace(' ', "+")
        );
        let done = post(
            &h.app(),
            "/devices/revoke",
            Some(&cookie),
            &body(&session, &fields),
        )
        .await;
        assert_eq!(done.status(), StatusCode::OK);
        let page = text(done).await;
        assert!(page.contains("Device revoked."), "{page}");
        assert!(page.contains("revoked 20"), "{page}");
        // Only the still active device keeps a revoke form.
        assert_eq!(page.matches("action=\"/devices/revoke\"").count(), 1);

        let bad = post(
            &h.app(),
            "/devices/revoke",
            Some(&cookie),
            &body(&session, &fields.replace(FP_A, "short%3Cb%3E")),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let page = text(bad).await;
        assert!(page.contains("64 hexadecimal"), "{page}");
        let missing = post(
            &h.app(),
            "/devices/revoke",
            Some(&cookie),
            &body(&session, &fields.replace(FP_A, &"c".repeat(64))),
        )
        .await;
        assert!(text(missing).await.contains("no such device"));
    }

    #[tokio::test]
    async fn disabled_users_show_their_devices_as_such() {
        let (h, session, cookie) = ready();
        add_user(&h, &session, &cookie, "alice").await;
        add_user(&h, &session, &cookie, "bob").await;
        add_devices(&h);
        let fields = format!("name=alice&confirm_password={}", PASSWORD.replace(' ', "+"));
        post(
            &h.app(),
            "/users/disable",
            Some(&cookie),
            &body(&session, &fields),
        )
        .await;
        let page = text(get(&h.app(), "/devices?user=alice", Some(&cookie)).await).await;
        assert!(page.contains("user disabled 20"), "{page}");
    }

    #[test]
    fn dates_survive_out_of_range_timestamps() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(i64::MAX), "?");
    }
}
