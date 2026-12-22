use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum LawsError {
    #[error("Resource not found: {0}")]
    NotFound(String),
    #[error("Resource already exists: {0}")]
    AlreadyExists(String),
    #[error("Invalid request: {0}")]
    InvalidRequest(String),
    #[error("Internal error: {0}")]
    Internal(String),
    /// An error with the exact code and HTTP status the real service uses.
    #[error("{message}")]
    Service {
        code: &'static str,
        status: u16,
        message: String,
    },
}

impl LawsError {
    pub fn error_code(&self) -> &str {
        match self {
            LawsError::NotFound(_) => "ResourceNotFoundException",
            LawsError::AlreadyExists(_) => "ResourceAlreadyExistsException",
            LawsError::InvalidRequest(_) => "InvalidParameterValueException",
            LawsError::Internal(_) => "InternalServiceError",
            LawsError::Service { code, .. } => code,
        }
    }

    /// Swaps the generic "not found" and "already exists" codes for the ones a
    /// service documents. SDKs and OpenTofu decide what to do from these codes.
    pub fn named(self, not_found: (&'static str, u16), exists: (&'static str, u16)) -> Self {
        let ((code, status), message) = match self {
            LawsError::NotFound(message) => (not_found, message),
            LawsError::AlreadyExists(message) => (exists, message),
            other => return other,
        };
        LawsError::Service {
            code,
            status,
            message,
        }
    }
}

impl IntoResponse for LawsError {
    fn into_response(self) -> Response {
        let status = crate::protocol::status_for_error(&self);
        let body = serde_json::json!({
            "__type": self.error_code(),
            "message": self.to_string(),
        });
        (status, axum::Json(body)).into_response()
    }
}
