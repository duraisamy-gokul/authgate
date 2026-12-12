use std::collections::HashMap;

use super::db::Db;
use crate::provider::AuthProvider;
use crate::signer::TokenSigner;

pub struct AuthService {
    pub(crate) db: Db,
    pub(crate) providers: HashMap<String, Box<dyn AuthProvider>>,
    pub(crate) signer: Box<dyn TokenSigner>,
    pub(crate) verifying_key: String,
    pub(crate) issuer: Option<String>,
    pub(crate) access_ttl_secs: i64,
    pub(crate) refresh_ttl_secs: i64,
    pub(crate) challenge_ttl_secs: i64,
    pub(crate) challenge_max_attempts: i64,
    pub(crate) challenge_cooldown_secs: i64,
}
