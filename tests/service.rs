mod common;

use authgate::{AuthError, AuthProvider, AuthService, Config, Ed25519Signer, Result};
use common::*;

#[tokio::test]
async fn register_login_verify_round_trip() {
    let (svc, user, tokens) = logged_in().await;
    let claims = AuthService::verify(&tokens.access_token, svc.verifying_key(), NOW).unwrap();
    assert_eq!(claims.sub, user.id);
    assert_eq!(claims.typ, "access");
    assert_eq!(claims.iat, NOW);
    assert_eq!(claims.exp, NOW + 15 * 60);
    assert_eq!(tokens.access_expires_at, claims.exp);
    assert_eq!(tokens.refresh_expires_at, NOW + 30 * 86_400);
    assert!(claims.iss.is_none());
}

#[tokio::test]
async fn register_returns_the_stored_user() {
    let (svc, user) = registered().await;
    assert!(!user.disabled);
    assert_eq!(user.created_at, NOW);
    assert_eq!(user.meta, meta(&[("label", "first")]));
    assert_eq!(svc.user(&user.id).await.unwrap(), user);
}

#[tokio::test]
async fn unknown_user_lookup_fails() {
    let svc = service().await;
    assert_eq!(svc.user("nobody").await, Err(AuthError::UserNotFound));
}

#[tokio::test]
async fn login_normalizes_the_email() {
    let (svc, _) = registered().await;
    assert!(svc
        .login(PASSWORD_KIND, "  USER@example.com ", PASSWORD, NOW)
        .await
        .is_ok());
}

#[tokio::test]
async fn wrong_password_and_unknown_user_give_the_same_error() {
    let (svc, _) = registered().await;
    let wrong = error_of(
        svc.login(PASSWORD_KIND, EMAIL, "not the password", NOW)
            .await,
    );
    let unknown = error_of(
        svc.login(PASSWORD_KIND, "other@example.com", PASSWORD, NOW)
            .await,
    );
    assert_eq!(wrong, AuthError::InvalidCredentials);
    assert_eq!(unknown, AuthError::InvalidCredentials);
}

#[tokio::test]
async fn duplicate_identifier_is_rejected_case_insensitively() {
    let (svc, _) = registered().await;
    let result = svc
        .register(PASSWORD_KIND, "User@Example.com", PASSWORD, meta(&[]), NOW)
        .await;
    assert_eq!(error_of(result), AuthError::IdentifierTaken);
}

#[tokio::test]
async fn weak_password_is_rejected_at_register() {
    let svc = service().await;
    let result = svc
        .register(PASSWORD_KIND, EMAIL, "short", meta(&[]), NOW)
        .await;
    assert_eq!(error_of(result), AuthError::WeakSecret);
}

#[tokio::test]
async fn unknown_provider_is_rejected() {
    let svc = service().await;
    let result = svc
        .register("carrier-pigeon", EMAIL, PASSWORD, meta(&[]), NOW)
        .await;
    assert_eq!(
        error_of(result),
        AuthError::UnknownProvider("carrier-pigeon".into())
    );
    let login = svc.login("carrier-pigeon", EMAIL, PASSWORD, NOW).await;
    assert_eq!(
        error_of(login),
        AuthError::UnknownProvider("carrier-pigeon".into())
    );
}

#[tokio::test]
async fn set_credential_replaces_the_password() {
    let (svc, user) = registered().await;
    svc.set_credential(&user.id, PASSWORD_KIND, EMAIL, "a brand new password", NOW)
        .await
        .unwrap();
    assert!(svc
        .login(PASSWORD_KIND, EMAIL, "a brand new password", NOW)
        .await
        .is_ok());
    assert_eq!(
        error_of(svc.login(PASSWORD_KIND, EMAIL, PASSWORD, NOW).await),
        AuthError::InvalidCredentials
    );
}

#[tokio::test]
async fn set_credential_adds_a_second_identifier() {
    let (svc, user) = registered().await;
    svc.set_credential(&user.id, PASSWORD_KIND, "alias@example.com", PASSWORD, NOW)
        .await
        .unwrap();
    let tokens = svc
        .login(PASSWORD_KIND, "alias@example.com", PASSWORD, NOW)
        .await
        .unwrap();
    let claims = AuthService::verify(&tokens.access_token, svc.verifying_key(), NOW).unwrap();
    assert_eq!(claims.sub, user.id);
}

#[tokio::test]
async fn set_credential_cannot_take_another_users_identifier() {
    let (svc, _) = registered().await;
    let other = svc
        .register(PASSWORD_KIND, "other@example.com", PASSWORD, meta(&[]), NOW)
        .await
        .unwrap();
    let result = svc
        .set_credential(&other.id, PASSWORD_KIND, EMAIL, "hijack attempt", NOW)
        .await;
    assert_eq!(result, Err(AuthError::IdentifierTaken));
    assert!(svc.login(PASSWORD_KIND, EMAIL, PASSWORD, NOW).await.is_ok());
}

#[tokio::test]
async fn set_credential_for_missing_user_fails() {
    let svc = service().await;
    let result = svc
        .set_credential("nobody", PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await;
    assert_eq!(result, Err(AuthError::UserNotFound));
}

#[tokio::test]
async fn disabled_user_cannot_log_in_until_enabled() {
    let (svc, user) = registered().await;
    svc.set_user_disabled(&user.id, true).await.unwrap();
    assert!(svc.user(&user.id).await.unwrap().disabled);
    assert_eq!(
        error_of(svc.login(PASSWORD_KIND, EMAIL, PASSWORD, NOW).await),
        AuthError::UserDisabled
    );
    svc.set_user_disabled(&user.id, false).await.unwrap();
    assert!(svc.login(PASSWORD_KIND, EMAIL, PASSWORD, NOW).await.is_ok());
}

#[tokio::test]
async fn disabled_user_with_wrong_password_sees_invalid_credentials() {
    let (svc, user) = registered().await;
    svc.set_user_disabled(&user.id, true).await.unwrap();
    assert_eq!(
        error_of(
            svc.login(PASSWORD_KIND, EMAIL, "not the password", NOW)
                .await
        ),
        AuthError::InvalidCredentials
    );
}

#[tokio::test]
async fn disabling_missing_user_fails() {
    let svc = service().await;
    assert_eq!(
        svc.set_user_disabled("nobody", true).await,
        Err(AuthError::UserNotFound)
    );
}

#[tokio::test]
async fn connect_uses_the_configured_key_and_kid() {
    let keys = AuthService::generate_keypair();
    let svc = AuthService::connect(Config {
        database_url: database_url().await,
        signing_key: keys.signing_key.clone(),
        signing_kid: "auth-test-1".into(),
    })
    .await
    .unwrap();
    assert_eq!(svc.verifying_key(), keys.verifying_key);
    assert_eq!(svc.signing_kid(), "auth-test-1");
}

#[tokio::test]
async fn connect_rejects_a_malformed_signing_key() {
    let result = AuthService::connect(Config {
        database_url: database_url().await,
        signing_key: "not-hex".into(),
        signing_kid: "k".into(),
    })
    .await;
    assert_eq!(error_of(result), AuthError::InvalidKey);
}

#[tokio::test]
async fn connect_dev_uses_dev_kid() {
    let svc = service().await;
    assert_eq!(svc.signing_kid(), "dev-1");
    assert_eq!(svc.verifying_key().len(), 64);
}

#[test]
fn generated_keypairs_are_hex_and_unique() {
    let a = AuthService::generate_keypair();
    let b = AuthService::generate_keypair();
    assert_eq!(a.signing_key.len(), 64);
    assert_eq!(a.verifying_key.len(), 64);
    assert!(hex::decode(&a.signing_key).is_ok());
    assert_ne!(a.signing_key, b.signing_key);
}

#[tokio::test]
async fn builders_change_ttls_and_issuer() {
    let svc = service()
        .await
        .with_access_ttl_secs(60)
        .with_refresh_ttl_secs(3_600)
        .with_issuer("issuer-under-test");
    svc.register(PASSWORD_KIND, EMAIL, PASSWORD, meta(&[]), NOW)
        .await
        .unwrap();
    let tokens = svc
        .login(PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await
        .unwrap();
    let claims = AuthService::verify(&tokens.access_token, svc.verifying_key(), NOW).unwrap();
    assert_eq!(claims.exp, NOW + 60);
    assert_eq!(tokens.refresh_expires_at, NOW + 3_600);
    assert_eq!(claims.iss.as_deref(), Some("issuer-under-test"));
}

#[tokio::test]
async fn with_signer_swaps_the_signing_key() {
    let keys = AuthService::generate_keypair();
    let signer = Ed25519Signer::from_hex(&keys.signing_key, "swapped").unwrap();
    let svc = service().await.with_signer(Box::new(signer));
    assert_eq!(svc.verifying_key(), keys.verifying_key);
    assert_eq!(svc.signing_kid(), "swapped");
    svc.register(PASSWORD_KIND, EMAIL, PASSWORD, meta(&[]), NOW)
        .await
        .unwrap();
    let tokens = svc
        .login(PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await
        .unwrap();
    assert!(AuthService::verify(&tokens.access_token, &keys.verifying_key, NOW).is_ok());
}

struct PinProvider;

impl AuthProvider for PinProvider {
    fn kind(&self) -> &str {
        "pin"
    }

    fn make_secret(&self, raw: &str) -> Result<String> {
        Ok(raw.chars().rev().collect())
    }

    fn verify(&self, presented: &str, stored: &str) -> Result<bool> {
        Ok(self.make_secret(presented)? == stored)
    }
}

#[tokio::test]
async fn custom_providers_plug_in() {
    let mut svc = service().await;
    svc.register_provider(Box::new(PinProvider));
    let user = svc
        .register("pin", " desk-7 ", "4321", meta(&[]), NOW)
        .await
        .unwrap();
    let tokens = svc.login("pin", "desk-7", "4321", NOW).await.unwrap();
    let claims = AuthService::verify(&tokens.access_token, svc.verifying_key(), NOW).unwrap();
    assert_eq!(claims.sub, user.id);
    assert_eq!(
        error_of(svc.login("pin", "desk-7", "0000", NOW).await),
        AuthError::InvalidCredentials
    );
}

#[test]
fn default_provider_hooks_trim_and_do_nothing() {
    assert_eq!(PinProvider.normalize_identifier("  Desk-7 "), "Desk-7");
    PinProvider.verify_unknown("anything");
}
