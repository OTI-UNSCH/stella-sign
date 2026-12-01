//! Errors as RFC 9457 `application/problem+json`, with the trace id for support.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use sign_domain::DomainError;

use crate::observability::current_trace_id;

#[derive(Debug, Serialize)]
pub struct Problem {
    /// Stable code clients can branch on (`invalid_request`, `forbidden`…).
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trace_id: String,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub kind: &'static str,
    pub title: &'static str,
    pub detail: String,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        kind: &'static str,
        title: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            kind,
            title,
            detail: detail.into(),
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Solicitud inválida",
            detail,
        )
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "No autenticado",
            detail,
        )
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "Prohibido", detail)
    }
}

impl From<DomainError> for ApiError {
    fn from(e: DomainError) -> Self {
        let detail = e.to_string();
        let (status, kind, title) = match e {
            DomainError::InvalidParams(_) => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Solicitud inválida",
            ),
            DomainError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found", "No encontrado"),
            DomainError::CanRequired => (
                StatusCode::BAD_REQUEST,
                "can_required",
                "El DNIe requiere el CAN",
            ),
            DomainError::InvalidPin(_) => {
                (StatusCode::BAD_REQUEST, "invalid_pin", "PIN incorrecto")
            }
            DomainError::UnsupportedDocument(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_document",
                "Documento no soportado",
            ),
            DomainError::UnsupportedCard(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_card",
                "Tarjeta no soportada",
            ),
            DomainError::Unavailable(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Servicio externo no disponible",
            ),
            DomainError::Unauthenticated(_) => {
                (StatusCode::UNAUTHORIZED, "unauthorized", "No autenticado")
            }
            DomainError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden", "Prohibido"),
            DomainError::Conflict(_) => (StatusCode::CONFLICT, "conflict", "Conflicto"),
            DomainError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Error interno",
            ),
        };
        Self::new(status, kind, title, detail)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(status = self.status.as_u16(), kind = self.kind, detail = %self.detail, "error en la solicitud");
        } else {
            tracing::info!(status = self.status.as_u16(), kind = self.kind, detail = %self.detail, "solicitud rechazada");
        }
        let problem = Problem {
            kind: self.kind,
            title: self.title,
            status: self.status.as_u16(),
            // Internal details stay in the logs.
            detail: if self.status == StatusCode::INTERNAL_SERVER_ERROR {
                "Error interno; ver los logs con el trace_id".into()
            } else {
                self.detail
            },
            trace_id: current_trace_id(),
        };
        let mut res = (self.status, Json(problem)).into_response();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        res
    }
}
