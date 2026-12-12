mod common;

use authgate::{AuthError, AuthService};
use common::*;

#[tokio::test]
async fn refresh_issues_a_new_pair() {
    let (svc, user, first) = logged_in().await;
    let later = NOW + 600;
    let second = svc.refresh(&first.refresh_token, later).await.unwrap();
    assert_ne!(second.refresh_token, first.refresh_token);
    assert_ne!(second.access_token, first.access_token);
    let claims = AuthService::verify(&second.access_token, svc.verifying_key(), later).unwrap();
    assert_eq!(claims.sub, user.id);
    assert_eq!(claims.iat, later);
    assert_eq!(second.refresh_expires_at, later + 30 * 86_400);
}

#[tokio::test]
async fn refresh_tokens_are_long_random_strings() {
    let (_, _, tokens) = logged_in().await;
    assert!(tokens.refresh_token.len() >= 43);
}

#[tokio::test]
async fn chained_refreshes_keep_working() {
    let (svc, _, mut tokens) = logged_in().await;
    for step in 1..=3 {
        tokens = svc
            .refresh(&tokens.refresh_token, NOW + step)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn reusing_a_rotated_token_revokes_the_whole_family() {
    let (svc, _, first) = logged_in().await;
    let second = svc.refresh(&first.refresh_token, NOW).await.unwrap();
    assert_eq!(
        error_of(svc.refresh(&first.refresh_token, NOW).await),
        AuthError::TokenReused
    );
    assert_eq!(
        error_of(svc.refresh(&second.refresh_token, NOW).await),
        AuthError::InvalidToken
    );
}

#[tokio::test]
async fn reuse_does_not_touch_other_sessions() {
    let (svc, _, first) = logged_in().await;
    let other_session = svc
        .login(PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await
        .unwrap();
    svc.refresh(&first.refresh_token, NOW).await.unwrap();
    let _ = svc.refresh(&first.refresh_token, NOW).await;
    assert!(svc.refresh(&other_session.refresh_token, NOW).await.is_ok());
}

#[tokio::test]
async fn expired_refresh_token_is_rejected() {
    let (svc, _, tokens) = logged_in().await;
    assert_eq!(
        error_of(
            svc.refresh(&tokens.refresh_token, tokens.refresh_expires_at)
                .await
        ),
        AuthError::TokenExpired
    );
}

#[tokio::test]
async fn unknown_refresh_token_is_rejected() {
    let svc = service().await;
    assert_eq!(
        error_of(svc.refresh("never-issued", NOW).await),
        AuthError::InvalidToken
    );
}

#[tokio::test]
async fn logout_revokes_the_session() {
    let (svc, _, first) = logged_in().await;
    let second = svc.refresh(&first.refresh_token, NOW).await.unwrap();
    svc.logout(&second.refresh_token).await.unwrap();
    assert_eq!(
        error_of(svc.refresh(&second.refresh_token, NOW).await),
        AuthError::InvalidToken
    );
}

#[tokio::test]
async fn logout_is_idempotent_and_ignores_unknown_tokens() {
    let (svc, _, tokens) = logged_in().await;
    svc.logout(&tokens.refresh_token).await.unwrap();
    svc.logout(&tokens.refresh_token).await.unwrap();
    svc.logout("never-issued").await.unwrap();
}

#[tokio::test]
async fn logout_all_revokes_every_session_of_the_user() {
    let (svc, user, first) = logged_in().await;
    let second = svc
        .login(PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await
        .unwrap();
    let other = svc
        .register(PASSWORD_KIND, "other@example.com", PASSWORD, meta(&[]), NOW)
        .await
        .unwrap();
    let other_tokens = svc
        .login(PASSWORD_KIND, "other@example.com", PASSWORD, NOW)
        .await
        .unwrap();
    svc.logout_all(&user.id).await.unwrap();
    for token in [&first.refresh_token, &second.refresh_token] {
        assert_eq!(
            error_of(svc.refresh(token, NOW).await),
            AuthError::InvalidToken
        );
    }
    assert!(svc.refresh(&other_tokens.refresh_token, NOW).await.is_ok());
    assert_ne!(other.id, user.id);
}

#[tokio::test]
async fn disabled_user_cannot_refresh_and_token_survives_reenable() {
    let (svc, user, tokens) = logged_in().await;
    svc.set_user_disabled(&user.id, true).await.unwrap();
    assert_eq!(
        error_of(svc.refresh(&tokens.refresh_token, NOW).await),
        AuthError::UserDisabled
    );
    svc.set_user_disabled(&user.id, false).await.unwrap();
    assert!(svc.refresh(&tokens.refresh_token, NOW).await.is_ok());
}
