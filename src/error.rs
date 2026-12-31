use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Invalid request: {0}")]
    BadRequest(String),

    #[error("Consent required before sending data to cloud LLM provider")]
    CloudConsentRequired,

    #[error("Resource not found: {0}")]
    NotFound(String),

    #[error("LLM provider error: {0}")]
    LlmProvider(String),

    #[error("LLM request timed out after {0}s")]
    LlmTimeout(u64),

    #[error("Malformed LLM response: {0}")]
    LlmParse(String),

    #[error("LLM response validation failed: {0}")]
    LlmValidation(String),

    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            AppError::BadRequest(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            AppError::CloudConsentRequired => (StatusCode::FORBIDDEN, "CLOUD_CONSENT_REQUIRED"),
            AppError::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            AppError::LlmProvider(_) => (StatusCode::BAD_GATEWAY, "LLM_PROVIDER_ERROR"),
            AppError::LlmTimeout(_) => (StatusCode::GATEWAY_TIMEOUT, "LLM_TIMEOUT"),
            AppError::LlmParse(_) => (StatusCode::BAD_GATEWAY, "LLM_PARSE_ERROR"),
            AppError::LlmValidation(_) => (StatusCode::BAD_GATEWAY, "LLM_VALIDATION_ERROR"),
            AppError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
            AppError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR"),
        };

        let body = Json(ErrorBody {
            error: self.to_string(),
            code,
        });

        (status, body).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;
