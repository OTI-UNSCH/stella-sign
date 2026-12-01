use thiserror::Error;

pub type Result<T, E = DomainError> = std::result::Result<T, E>;

/// Domain errors; the text is the user-facing message (WebSocket `message` as in 1.x), each adapter picks the code.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Missing or invalid parameters.
    #[error("{0}")]
    InvalidParams(String),
    /// File, folder or certificate does not exist.
    #[error("{0}")]
    NotFound(String),
    /// The DNIe v3 card needs the CAN to open the secure channel.
    #[error("CAN_REQUIRED")]
    CanRequired,
    #[error("{0}")]
    InvalidPin(String),
    #[error("{0}")]
    UnsupportedDocument(String),
    /// A card is in the reader but cannot be used here (e.g. DNIe 3.0 outside Windows): the user
    /// must be told, unlike a missing reader or card.
    #[error("{0}")]
    UnsupportedCard(String),
    /// Network, external service or local software (LibreOffice, Word) unavailable.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
    /// Missing, invalid, revoked or expired credential (server mode).
    #[error("{0}")]
    Unauthenticated(String),
    /// Valid credential without permission for the operation (role, domain).
    #[error("{0}")]
    Forbidden(String),
    /// Current state prevents the operation (revoked key, duplicate domain).
    #[error("{0}")]
    Conflict(String),
}

impl DomainError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidParams(msg.into())
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }
    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::Unavailable(msg.into())
    }
    pub fn unsupported_card(msg: impl Into<String>) -> Self {
        Self::UnsupportedCard(msg.into())
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self::Unauthenticated(msg.into())
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::Forbidden(msg.into())
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }
}

impl From<std::io::Error> for DomainError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(e.to_string())
    }
}
