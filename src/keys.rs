use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;

use crate::types::{AuthError, KeyPairHex, Result};

pub(crate) fn generate_keypair() -> KeyPairHex {
    let key = SigningKey::generate(&mut OsRng);
    KeyPairHex {
        signing_key: hex::encode(key.to_bytes()),
        verifying_key: hex::encode(key.verifying_key().to_bytes()),
    }
}

pub(crate) fn signing_key_from_hex(s: &str) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&decode_32(s)?))
}

pub(crate) fn verifying_key_from_hex(s: &str) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(&decode_32(s)?).map_err(|_| AuthError::InvalidKey)
}

fn decode_32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim())
        .map_err(|_| AuthError::InvalidKey)?
        .try_into()
        .map_err(|_| AuthError::InvalidKey)
}
