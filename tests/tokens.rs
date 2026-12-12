mod common;

use authgate::{
    AccessClaims, AuthError, AuthService, Ed25519Signer, Ed25519Verifier, KeySet, TokenSigner,
    TokenVerifier,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::*;
use serde_json::{json, Value};

fn segments(token: &str) -> Vec<String> {
    token.split('.').map(str::to_owned).collect()
}

fn decode_segment(segment: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
}

fn encode_segment(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

fn signed_with(signer: &dyn TokenSigner, header: &Value, claims: &Value) -> String {
    let input = format!("{}.{}", encode_segment(header), encode_segment(claims));
    let signature = signer.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn claims_json(sub: &str, typ: &str, iat: i64, exp: i64) -> Value {
    json!({ "sub": sub, "roles": [], "perms": [], "iat": iat, "exp": exp, "typ": typ, "jti": "j" })
}

async fn issued() -> (AuthService, String) {
    let (svc, _, tokens) = logged_in().await;
    (svc, tokens.access_token)
}

#[tokio::test]
async fn header_is_eddsa_jwt_with_kid() {
    let (_, token) = issued().await;
    let header = decode_segment(&segments(&token)[0]);
    assert_eq!(
        header,
        json!({ "alg": "EdDSA", "typ": "JWT", "kid": "dev-1" })
    );
}

#[tokio::test]
async fn tampered_claims_are_rejected() {
    let (svc, token) = issued().await;
    let parts = segments(&token);
    let mut claims = decode_segment(&parts[1]);
    claims["sub"] = json!("someone-else");
    let forged = format!("{}.{}.{}", parts[0], encode_segment(&claims), parts[2]);
    assert_eq!(
        AuthService::verify(&forged, svc.verifying_key(), NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn tampered_header_is_rejected() {
    let (svc, token) = issued().await;
    let parts = segments(&token);
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "dev-1", "x": 1 });
    let forged = format!("{}.{}.{}", encode_segment(&header), parts[1], parts[2]);
    assert_eq!(
        AuthService::verify(&forged, svc.verifying_key(), NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn tampered_signature_is_rejected() {
    let (svc, token) = issued().await;
    let parts = segments(&token);
    let mut signature = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
    signature[0] ^= 0xff;
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode(signature)
    );
    assert_eq!(
        AuthService::verify(&forged, svc.verifying_key(), NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn truncated_signature_is_rejected() {
    let (svc, token) = issued().await;
    let parts = segments(&token);
    let forged = format!("{}.{}.{}", parts[0], parts[1], &parts[2][..10]);
    assert_eq!(
        AuthService::verify(&forged, svc.verifying_key(), NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn wrong_verifying_key_is_rejected() {
    let (_, token) = issued().await;
    let other = AuthService::generate_keypair();
    assert_eq!(
        AuthService::verify(&token, &other.verifying_key, NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn malformed_verifying_key_is_invalid_key() {
    let (_, token) = issued().await;
    assert_eq!(
        AuthService::verify(&token, "zz", NOW),
        Err(AuthError::InvalidKey)
    );
}

#[tokio::test]
async fn expired_token_is_rejected() {
    let (svc, token) = issued().await;
    assert_eq!(
        AuthService::verify(&token, svc.verifying_key(), NOW + 15 * 60),
        Err(AuthError::TokenExpired)
    );
    assert!(AuthService::verify(&token, svc.verifying_key(), NOW + 15 * 60 - 1).is_ok());
}

#[tokio::test]
async fn token_from_the_future_is_rejected_beyond_clock_skew() {
    let (svc, token) = issued().await;
    assert!(AuthService::verify(&token, svc.verifying_key(), NOW - 30).is_ok());
    assert_eq!(
        AuthService::verify(&token, svc.verifying_key(), NOW - 31),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn alg_none_is_rejected() {
    let keys = AuthService::generate_keypair();
    let token = format!(
        "{}.{}.",
        encode_segment(&json!({ "alg": "none", "typ": "JWT" })),
        encode_segment(&claims_json("u", "access", NOW, NOW + 60))
    );
    assert_eq!(
        AuthService::verify(&token, &keys.verifying_key, NOW),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn hs256_header_is_rejected_even_with_a_valid_ed25519_signature() {
    let keys = AuthService::generate_keypair();
    let signer = Ed25519Signer::from_hex(&keys.signing_key, "k").unwrap();
    let token = signed_with(
        &signer,
        &json!({ "alg": "HS256", "typ": "JWT", "kid": "k" }),
        &claims_json("u", "access", NOW, NOW + 60),
    );
    assert_eq!(
        AuthService::verify(&token, &keys.verifying_key, NOW),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn non_access_typ_is_rejected() {
    let keys = AuthService::generate_keypair();
    let signer = Ed25519Signer::from_hex(&keys.signing_key, "k").unwrap();
    let token = signed_with(
        &signer,
        &json!({ "alg": "EdDSA", "typ": "JWT", "kid": "k" }),
        &claims_json("u", "refresh", NOW, NOW + 60),
    );
    assert_eq!(
        AuthService::verify(&token, &keys.verifying_key, NOW),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn malformed_tokens_are_rejected() {
    let keys = AuthService::generate_keypair();
    for token in ["", "abc", "a.b", "a.b.c.d", "!!.!!.!!"] {
        assert_eq!(
            AuthService::verify(token, &keys.verifying_key, NOW),
            Err(AuthError::InvalidToken),
            "{token}"
        );
    }
}

#[tokio::test]
async fn key_set_selects_by_kid() {
    let (svc, token) = issued().await;
    let stranger = AuthService::generate_keypair();
    let keys = KeySet::new()
        .with(Box::new(
            Ed25519Verifier::from_hex(&stranger.verifying_key)
                .unwrap()
                .with_kid("old"),
        ))
        .with(Box::new(
            Ed25519Verifier::from_hex(svc.verifying_key())
                .unwrap()
                .with_kid("dev-1"),
        ));
    assert!(AuthService::verify_with(&token, &keys, NOW).is_ok());
}

#[tokio::test]
async fn key_set_with_no_matching_kid_rejects() {
    let (svc, token) = issued().await;
    let keys = KeySet::new().with(Box::new(
        Ed25519Verifier::from_hex(svc.verifying_key())
            .unwrap()
            .with_kid("some-other-kid"),
    ));
    assert_eq!(
        AuthService::verify_with(&token, &keys, NOW),
        Err(AuthError::InvalidToken)
    );
}

#[tokio::test]
async fn empty_key_set_rejects() {
    let (_, token) = issued().await;
    assert_eq!(
        AuthService::verify_with(&token, &KeySet::new(), NOW),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn signer_exposes_its_metadata_and_verifier() {
    let keys = AuthService::generate_keypair();
    let signer = Ed25519Signer::from_hex(&keys.signing_key, "kid-1").unwrap();
    assert_eq!(signer.algorithm(), "EdDSA");
    assert_eq!(signer.key_id(), "kid-1");
    assert_eq!(signer.verifying_key(), keys.verifying_key);
    let verifier = signer.verifier();
    assert_eq!(verifier.algorithm(), "EdDSA");
    assert_eq!(verifier.key_id(), Some("kid-1"));
    let signature = signer.sign(b"message").unwrap();
    assert!(verifier.verify(b"message", &signature).is_ok());
    assert_eq!(
        verifier.verify(b"other message", &signature),
        Err(AuthError::InvalidToken)
    );
}

#[test]
fn verifier_without_kid_has_none() {
    let keys = AuthService::generate_keypair();
    let verifier = Ed25519Verifier::from_hex(&keys.verifying_key).unwrap();
    assert_eq!(verifier.key_id(), None);
    assert_eq!(verifier.with_kid("k").key_id(), Some("k"));
}

#[test]
fn malformed_keys_are_rejected() {
    assert!(matches!(
        Ed25519Signer::from_hex("abcd", "k"),
        Err(AuthError::InvalidKey)
    ));
    assert!(matches!(
        Ed25519Verifier::from_hex("not hex"),
        Err(AuthError::InvalidKey)
    ));
}

#[test]
fn claims_role_and_permission_checks() {
    let claims = AccessClaims {
        sub: "u".into(),
        roles: vec!["editor".into()],
        perms: vec!["documents:write".into()],
        iat: NOW,
        exp: NOW + 60,
        typ: "access".into(),
        iss: None,
        jti: "j".into(),
    };
    assert!(claims.has_role("editor"));
    assert!(!claims.has_role("admin"));
    assert!(claims.has_permission("documents:write"));
    assert!(!claims.has_permission("documents:delete"));
}
