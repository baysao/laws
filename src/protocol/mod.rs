pub mod cbor;
pub mod event_stream;
pub mod json;
pub mod query;
pub mod rest_json;
pub mod rest_xml;
pub mod signed_route;
pub mod tags;

use axum::http::StatusCode;

/// Maps a `LawsError` variant to the appropriate HTTP status code.
pub fn status_for_error(err: &crate::error::LawsError) -> StatusCode {
    use crate::error::LawsError;
    match err {
        LawsError::NotFound(_) => StatusCode::NOT_FOUND,
        LawsError::AlreadyExists(_) => StatusCode::CONFLICT,
        LawsError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
        LawsError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        LawsError::Service { status, .. } => {
            StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_REQUEST)
        }
    }
}

/// A unique request ID in the style AWS returns.
pub fn request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
