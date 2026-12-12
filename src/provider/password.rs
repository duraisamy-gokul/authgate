use std::sync::OnceLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use super::{AuthProvider, PasswordProvider};
use crate::constants::{DEFAULT_MIN_PASSWORD_LENGTH, PASSWORD_KIND, TIMING_EQUALIZER_INPUT};
use crate::types::{AuthError, Result};

impl PasswordProvider {
    pub fn new() -> Self {
        Self::from_argon(Argon2::default())
    }

    pub fn with_params(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        let params = Params::new(memory_kib, iterations, parallelism, None)
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Self::from_argon(Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )))
    }

    pub fn with_min_length(mut self, min_length: usize) -> Self {
        self.min_length = min_length;
        self
    }

    fn from_argon(argon: Argon2<'static>) -> Self {
        Self {
            argon,
            min_length: DEFAULT_MIN_PASSWORD_LENGTH,
            timing_equalizer_hash: OnceLock::new(),
        }
    }

    fn hash(&self, raw: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        self.argon
            .hash_password(raw.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|e| AuthError::Internal(e.to_string()))
    }
}

impl Default for PasswordProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthProvider for PasswordProvider {
    fn kind(&self) -> &str {
        PASSWORD_KIND
    }

    fn make_secret(&self, raw: &str) -> Result<String> {
        if raw.chars().count() < self.min_length {
            return Err(AuthError::WeakSecret);
        }
        self.hash(raw)
    }

    fn verify(&self, presented: &str, stored: &str) -> Result<bool> {
        let parsed = PasswordHash::new(stored)
            .map_err(|_| AuthError::Internal("stored password hash is malformed".into()))?;
        Ok(self
            .argon
            .verify_password(presented.as_bytes(), &parsed)
            .is_ok())
    }

    fn normalize_identifier(&self, identifier: &str) -> String {
        identifier.trim().to_lowercase()
    }

    fn verify_unknown(&self, presented: &str) {
        let stored = self
            .timing_equalizer_hash
            .get_or_init(|| self.hash(TIMING_EQUALIZER_INPUT).unwrap_or_default());
        if let Ok(parsed) = PasswordHash::new(stored) {
            let _ = self.argon.verify_password(presented.as_bytes(), &parsed);
        }
    }
}
