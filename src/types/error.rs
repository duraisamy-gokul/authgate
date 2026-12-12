use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("user is disabled")]
    UserDisabled,
    #[error("user not found")]
    UserNotFound,
    #[error("identifier is already registered")]
    IdentifierTaken,
    #[error("unknown auth provider: {0}")]
    UnknownProvider(String),
    #[error("token is invalid")]
    InvalidToken,
    #[error("token has expired")]
    TokenExpired,
    #[error("refresh token was already used")]
    TokenReused,
    #[error("verification code is invalid")]
    InvalidCode,
    #[error("verification code has expired")]
    CodeExpired,
    #[error("secret does not meet the policy")]
    WeakSecret,
    #[error("key material is invalid")]
    InvalidKey,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;

impl From<sqlx::Error> for AuthError {
    fn from(e: sqlx::Error) -> Self {
        AuthError::Storage(e.to_string())
    }
}
