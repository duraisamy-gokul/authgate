use std::sync::OnceLock;

use argon2::Argon2;

use crate::types::Result;

pub trait AuthProvider: Send + Sync {
    fn kind(&self) -> &str;
    fn make_secret(&self, raw: &str) -> Result<String>;
    fn verify(&self, presented: &str, stored: &str) -> Result<bool>;

    fn normalize_identifier(&self, identifier: &str) -> String {
        identifier.trim().to_owned()
    }

    fn verify_unknown(&self, _presented: &str) {}
}

pub struct PasswordProvider {
    pub(crate) argon: Argon2<'static>,
    pub(crate) min_length: usize,
    pub(crate) timing_equalizer_hash: OnceLock<String>,
}
