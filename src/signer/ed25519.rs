use ed25519_dalek::{Signature, Signer};

use super::{Ed25519Signer, Ed25519Verifier, TokenSigner, TokenVerifier};
use crate::constants::EDDSA;
use crate::keys::{signing_key_from_hex, verifying_key_from_hex};
use crate::types::{AuthError, Result};

impl Ed25519Signer {
    pub fn from_hex(signing_key: &str, kid: impl Into<String>) -> Result<Self> {
        Ok(Self {
            key: signing_key_from_hex(signing_key)?,
            kid: kid.into(),
        })
    }
}

impl TokenSigner for Ed25519Signer {
    fn algorithm(&self) -> &str {
        EDDSA
    }

    fn key_id(&self) -> &str {
        &self.kid
    }

    fn verifying_key(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.key.sign(message).to_bytes().to_vec())
    }

    fn verifier(&self) -> Box<dyn TokenVerifier> {
        Box::new(Ed25519Verifier {
            key: self.key.verifying_key(),
            kid: Some(self.kid.clone()),
        })
    }
}

impl Ed25519Verifier {
    pub fn from_hex(verifying_key: &str) -> Result<Self> {
        Ok(Self {
            key: verifying_key_from_hex(verifying_key)?,
            kid: None,
        })
    }

    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }
}

impl TokenVerifier for Ed25519Verifier {
    fn algorithm(&self) -> &str {
        EDDSA
    }

    fn key_id(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let bytes: [u8; 64] = signature.try_into().map_err(|_| AuthError::InvalidToken)?;
        self.key
            .verify_strict(message, &Signature::from_bytes(&bytes))
            .map_err(|_| AuthError::InvalidToken)
    }
}
