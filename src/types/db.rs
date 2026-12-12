use sqlx::AnyPool;

pub struct Db {
    pub(crate) pool: AnyPool,
}

pub(crate) struct CredentialWrite<'a> {
    pub provider: &'a str,
    pub identifier: &'a str,
    pub user_id: &'a str,
    pub secret: &'a str,
    pub now: i64,
}

pub(crate) struct StoredCredential {
    pub user_id: String,
    pub secret: String,
    pub disabled: bool,
}

pub(crate) struct RefreshWrite<'a> {
    pub token_hash: &'a str,
    pub family_id: &'a str,
    pub user_id: &'a str,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub(crate) struct StoredRefresh {
    pub family_id: String,
    pub revoked: bool,
    pub rotated: bool,
}

pub(crate) struct RotatedRefresh {
    pub user_id: String,
    pub family_id: String,
}
