mod challenge;
mod claims;
mod config;
mod db;
mod error;
mod jwt;
mod keys;
mod service;
mod user;

pub use challenge::{ChallengePurpose, IssuedChallenge};
pub use claims::{AccessClaims, TokenPair};
pub use config::Config;
pub use error::{AuthError, Result};
pub use keys::KeyPairHex;
pub use service::AuthService;
pub use user::{Meta, User, UserId};

pub(crate) use db::{
    ChallengeKey, ChallengeWrite, CredentialWrite, Db, RefreshWrite, RotatedRefresh,
    StoredChallenge, StoredCredential, StoredRefresh,
};
pub(crate) use jwt::JwtHeader;
