use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::types::Result;

pub trait TokenSigner: Send + Sync {
    fn algorithm(&self) -> &str;
    fn key_id(&self) -> &str;
    fn verifying_key(&self) -> String;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    fn verifier(&self) -> Box<dyn TokenVerifier>;
}

pub trait TokenVerifier: Send + Sync {
    fn algorithm(&self) -> &str;
    fn key_id(&self) -> Option<&str>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()>;
}

pub struct Ed25519Signer {
    pub(crate) key: SigningKey,
    pub(crate) kid: String,
}

pub struct Ed25519Verifier {
    pub(crate) key: VerifyingKey,
    pub(crate) kid: Option<String>,
}

#[derive(Default)]
pub struct KeySet {
    pub(crate) verifiers: Vec<Box<dyn TokenVerifier>>,
}
