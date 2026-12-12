use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{de::DeserializeOwned, Serialize};

use crate::constants::{ACCESS_TYP, CLOCK_SKEW_SECS, JWT_TYP};
use crate::signer::{KeySet, TokenSigner};
use crate::types::{AccessClaims, AuthError, JwtHeader, Result};

pub(crate) fn encode(claims: &AccessClaims, signer: &dyn TokenSigner) -> Result<String> {
    let header = JwtHeader {
        alg: signer.algorithm().to_owned(),
        typ: JWT_TYP.to_owned(),
        kid: Some(signer.key_id().to_owned()),
    };
    let signing_input = format!("{}.{}", encode_json(&header)?, encode_json(claims)?);
    let signature = signer.sign(signing_input.as_bytes())?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

pub(crate) fn decode(token: &str, keys: &KeySet, now: i64) -> Result<AccessClaims> {
    let (signing_input, signature_b64) = token.rsplit_once('.').ok_or(AuthError::InvalidToken)?;
    let (header_b64, claims_b64) = signing_input
        .split_once('.')
        .ok_or(AuthError::InvalidToken)?;
    if claims_b64.contains('.') {
        return Err(AuthError::InvalidToken);
    }
    let header: JwtHeader = decode_json(header_b64)?;
    let verifier = keys
        .select(&header.alg, header.kid.as_deref())
        .ok_or(AuthError::InvalidToken)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| AuthError::InvalidToken)?;
    verifier.verify(signing_input.as_bytes(), &signature)?;
    let claims: AccessClaims = decode_json(claims_b64)?;
    if claims.typ != ACCESS_TYP || claims.iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(AuthError::InvalidToken);
    }
    if claims.exp <= now {
        return Err(AuthError::TokenExpired);
    }
    Ok(claims)
}

fn encode_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_vec(value)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|e| AuthError::Internal(e.to_string()))
}

fn decode_json<T: DeserializeOwned>(segment: &str) -> Result<T> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| AuthError::InvalidToken)?;
    serde_json::from_slice(&bytes).map_err(|_| AuthError::InvalidToken)
}
