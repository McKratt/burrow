//! The photo routes. The caller comes only from the `AuthenticatedUser` extractor:
//! no header, path segment or body names a user, and the only things a client picks
//! are the photo's hash, its display name and its capture date.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    routing::{post, put},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    photos::{PhotoError, Photos, PutOutcome, Upload},
    registry::AuthenticatedUser,
};

const FILENAME_HEADER: &str = "x-burrow-filename";
const TAKEN_AT_HEADER: &str = "x-burrow-taken-at";
/// Room for one hash in a `have` list: its 64 characters, the quotes and a comma (67 bytes),
/// plus the indentation and line break of a pretty-printed list (a client may indent with four
/// spaces or a tab) with some slack.
const BYTES_PER_LISTED_HASH: usize = 80;

pub(crate) fn routes(photos: Arc<Photos>) -> Router {
    let have_limit = photos.max_hashes() * BYTES_PER_LISTED_HASH + 1024;
    Router::new()
        .route("/v1/photos/{sha256}", put(put_photo).head(head_photo))
        .route(
            "/v1/photos/have",
            post(have).layer(DefaultBodyLimit::max(have_limit)),
        )
        .with_state(photos)
}

async fn put_photo(
    State(photos): State<Arc<Photos>>,
    user: AuthenticatedUser,
    Path(sha256): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, PhotoError> {
    let file_name = decode_file_name(&headers)?;
    let taken_at = parse_taken_at(&headers)?;
    let upload = Upload::new(&sha256, file_name, taken_at, user.device_fingerprint())?;
    let declared_len = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    match photos
        .put(user.user_id(), upload, declared_len, body)
        .await?
    {
        PutOutcome::Created => Ok(StatusCode::CREATED),
        PutOutcome::Existing => Ok(StatusCode::OK),
    }
}

async fn head_photo(
    State(photos): State<Arc<Photos>>,
    user: AuthenticatedUser,
    Path(sha256): Path<String>,
) -> Result<StatusCode, PhotoError> {
    if photos.has(user.user_id(), &sha256).await? {
        Ok(StatusCode::OK)
    } else {
        Ok(StatusCode::NOT_FOUND)
    }
}

/// The hashes from the list that the caller does not have.
async fn have(
    State(photos): State<Arc<Photos>>,
    user: AuthenticatedUser,
    payload: Result<Json<Vec<String>>, JsonRejection>,
) -> Result<Json<Vec<String>>, PhotoError> {
    // The parser's own message would go to the client as the body; only a bare status does.
    let Json(hashes) = payload.map_err(|rejection| match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => PhotoError::TooLarge,
        _ => PhotoError::BadRequest,
    })?;
    Ok(Json(photos.missing(user.user_id(), hashes).await?))
}

/// The single `X-Burrow-Filename` header, percent-decoded to UTF-8. Bad escapes,
/// invalid UTF-8, a repeated header or a missing one are all refused here; whether
/// the name is safe is decided later by the shared name rules.
fn decode_file_name(headers: &HeaderMap) -> Result<String, PhotoError> {
    let mut values = headers.get_all(FILENAME_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(PhotoError::BadRequest);
    };
    let encoded = value.to_str().map_err(|_| PhotoError::BadRequest)?;
    let bytes = encoded.as_bytes();
    let well_formed = bytes.iter().enumerate().all(|(i, &b)| {
        b != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    if !well_formed {
        return Err(PhotoError::BadRequest);
    }
    percent_encoding::percent_decode_str(encoded)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| PhotoError::BadRequest)
}

fn parse_taken_at(headers: &HeaderMap) -> Result<Option<OffsetDateTime>, PhotoError> {
    let mut values = headers.get_all(TAKEN_AT_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(PhotoError::BadRequest);
    }
    let text = value.to_str().map_err(|_| PhotoError::BadRequest)?;
    OffsetDateTime::parse(text, &Rfc3339)
        .map(Some)
        .map_err(|_| PhotoError::BadRequest)
}
