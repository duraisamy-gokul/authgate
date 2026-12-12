mod common;

use authgate::{AuthError, AuthService, ChallengePurpose, IssuedChallenge};
use common::*;

const VERIFY: ChallengePurpose = ChallengePurpose::VerifyIdentifier;
const RESET: ChallengePurpose = ChallengePurpose::ResetSecret;
const NEW_PASSWORD: &str = "a fresh new password";

async fn issue(svc: &AuthService, purpose: ChallengePurpose, now: i64) -> IssuedChallenge {
    svc.begin_challenge(purpose, PASSWORD_KIND, EMAIL, now)
        .await
        .unwrap()
        .expect("a challenge should be issued")
}

fn wrong_code(code: &str) -> String {
    let flipped = (code.parse::<u32>().unwrap() + 1) % 1_000_000;
    format!("{flipped:06}")
}

#[test]
fn purposes_have_stable_names() {
    assert_eq!(VERIFY.as_str(), "verify_identifier");
    assert_eq!(RESET.as_str(), "reset_secret");
}

#[tokio::test]
async fn begin_issues_a_six_digit_code_for_the_user() {
    let (svc, user) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    assert_eq!(challenge.user_id, user.id);
    assert_eq!(challenge.identifier, EMAIL);
    assert_eq!(challenge.code.len(), 6);
    assert!(challenge.code.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(challenge.expires_at, NOW + 10 * 60);
}

#[tokio::test]
async fn debug_output_hides_the_code() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    let printed = format!("{challenge:?}");
    assert!(!printed.contains(&challenge.code));
    assert!(printed.contains("<redacted>"));
    assert!(printed.contains(EMAIL));
}

#[tokio::test]
async fn unknown_identifier_gets_no_challenge() {
    let (svc, _) = registered().await;
    let issued = svc
        .begin_challenge(RESET, PASSWORD_KIND, "nobody@example.com", NOW)
        .await
        .unwrap();
    assert!(issued.is_none());
}

#[tokio::test]
async fn disabled_user_gets_no_challenge() {
    let (svc, user) = registered().await;
    svc.set_user_disabled(&user.id, true).await.unwrap();
    let issued = svc
        .begin_challenge(RESET, PASSWORD_KIND, EMAIL, NOW)
        .await
        .unwrap();
    assert!(issued.is_none());
}

#[tokio::test]
async fn unknown_provider_is_rejected() {
    let svc = service().await;
    assert_eq!(
        error_of(
            svc.begin_challenge(VERIFY, "carrier-pigeon", EMAIL, NOW)
                .await
        ),
        AuthError::UnknownProvider("carrier-pigeon".into())
    );
    assert_eq!(
        error_of(svc.is_verified("carrier-pigeon", EMAIL).await),
        AuthError::UnknownProvider("carrier-pigeon".into())
    );
}

#[tokio::test]
async fn verifying_with_the_code_marks_the_identifier_verified() {
    let (svc, _) = registered().await;
    assert!(!svc.is_verified(PASSWORD_KIND, EMAIL).await.unwrap());
    let challenge = issue(&svc, VERIFY, NOW).await;
    svc.verify_identifier(
        PASSWORD_KIND,
        " USER@example.com ",
        &challenge.code,
        NOW + 1,
    )
    .await
    .unwrap();
    assert!(svc.is_verified(PASSWORD_KIND, EMAIL).await.unwrap());
    assert!(svc
        .is_verified(PASSWORD_KIND, "User@Example.com")
        .await
        .unwrap());
}

#[tokio::test]
async fn already_verified_identifier_gets_no_new_verify_challenge() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    svc.verify_identifier(PASSWORD_KIND, EMAIL, &challenge.code, NOW)
        .await
        .unwrap();
    let again = svc
        .begin_challenge(VERIFY, PASSWORD_KIND, EMAIL, NOW + 3_600)
        .await
        .unwrap();
    assert!(again.is_none());
}

#[tokio::test]
async fn code_is_accepted_with_surrounding_whitespace() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    let padded = format!("  {} ", challenge.code);
    svc.verify_identifier(PASSWORD_KIND, EMAIL, &padded, NOW)
        .await
        .unwrap();
}

#[tokio::test]
async fn wrong_code_is_rejected_and_the_right_one_still_works() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &wrong_code(&challenge.code), NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
    assert!(!svc.is_verified(PASSWORD_KIND, EMAIL).await.unwrap());
    svc.verify_identifier(PASSWORD_KIND, EMAIL, &challenge.code, NOW)
        .await
        .unwrap();
}

#[tokio::test]
async fn code_is_single_use() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, RESET, NOW).await;
    svc.reset_secret(PASSWORD_KIND, EMAIL, &challenge.code, NEW_PASSWORD, NOW)
        .await
        .unwrap();
    assert_eq!(
        svc.reset_secret(
            PASSWORD_KIND,
            EMAIL,
            &challenge.code,
            "yet another password",
            NOW
        )
        .await,
        Err(AuthError::InvalidCode)
    );
}

#[tokio::test]
async fn expired_code_is_rejected_then_forgotten() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &challenge.code, challenge.expires_at)
            .await,
        Err(AuthError::CodeExpired)
    );
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &challenge.code, NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
}

#[tokio::test]
async fn too_many_wrong_codes_burn_the_challenge() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, VERIFY, NOW).await;
    let wrong = wrong_code(&challenge.code);
    for _ in 0..5 {
        assert_eq!(
            svc.verify_identifier(PASSWORD_KIND, EMAIL, &wrong, NOW)
                .await,
            Err(AuthError::InvalidCode)
        );
    }
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &challenge.code, NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
}

#[tokio::test]
async fn code_without_a_challenge_is_invalid() {
    let (svc, _) = registered().await;
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, "123456", NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
}

#[tokio::test]
async fn reissue_is_blocked_during_cooldown_then_replaces_the_code() {
    let (svc, _) = registered().await;
    let first = issue(&svc, VERIFY, NOW).await;
    let blocked = svc
        .begin_challenge(VERIFY, PASSWORD_KIND, EMAIL, NOW + 59)
        .await
        .unwrap();
    assert!(blocked.is_none());
    let second = issue(&svc, VERIFY, NOW + 60).await;
    assert_eq!(second.expires_at, NOW + 60 + 10 * 60);
    if first.code != second.code {
        assert_eq!(
            svc.verify_identifier(PASSWORD_KIND, EMAIL, &first.code, NOW + 61)
                .await,
            Err(AuthError::InvalidCode)
        );
    }
    svc.verify_identifier(PASSWORD_KIND, EMAIL, &second.code, NOW + 61)
        .await
        .unwrap();
}

#[tokio::test]
async fn codes_only_work_for_their_own_purpose() {
    let (svc, _) = registered().await;
    let verify = issue(&svc, VERIFY, NOW).await;
    assert_eq!(
        svc.reset_secret(PASSWORD_KIND, EMAIL, &verify.code, NEW_PASSWORD, NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
    let reset = issue(&svc, RESET, NOW).await;
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &reset.code, NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
}

#[tokio::test]
async fn reset_replaces_the_password_and_signs_out_everywhere() {
    let (svc, _, tokens) = logged_in().await;
    let challenge = issue(&svc, RESET, NOW).await;
    svc.reset_secret(PASSWORD_KIND, EMAIL, &challenge.code, NEW_PASSWORD, NOW)
        .await
        .unwrap();
    assert_eq!(
        error_of(svc.login(PASSWORD_KIND, EMAIL, PASSWORD, NOW).await),
        AuthError::InvalidCredentials
    );
    assert!(svc
        .login(PASSWORD_KIND, EMAIL, NEW_PASSWORD, NOW)
        .await
        .is_ok());
    assert_eq!(
        error_of(svc.refresh(&tokens.refresh_token, NOW).await),
        AuthError::InvalidToken
    );
    assert!(svc.is_verified(PASSWORD_KIND, EMAIL).await.unwrap());
}

#[tokio::test]
async fn weak_new_password_keeps_the_code_usable() {
    let (svc, _) = registered().await;
    let challenge = issue(&svc, RESET, NOW).await;
    assert_eq!(
        svc.reset_secret(PASSWORD_KIND, EMAIL, &challenge.code, "short", NOW)
            .await,
        Err(AuthError::WeakSecret)
    );
    svc.reset_secret(PASSWORD_KIND, EMAIL, &challenge.code, NEW_PASSWORD, NOW)
        .await
        .unwrap();
}

#[tokio::test]
async fn builders_change_ttl_attempts_and_cooldown() {
    let svc = service()
        .await
        .with_challenge_ttl_secs(30)
        .with_challenge_max_attempts(1)
        .with_challenge_cooldown_secs(0);
    svc.register(PASSWORD_KIND, EMAIL, PASSWORD, meta(&[]), NOW)
        .await
        .unwrap();
    let first = issue(&svc, VERIFY, NOW).await;
    assert_eq!(first.expires_at, NOW + 30);
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &wrong_code(&first.code), NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
    assert_eq!(
        svc.verify_identifier(PASSWORD_KIND, EMAIL, &first.code, NOW)
            .await,
        Err(AuthError::InvalidCode)
    );
    let second = issue(&svc, VERIFY, NOW).await;
    svc.verify_identifier(PASSWORD_KIND, EMAIL, &second.code, NOW)
        .await
        .unwrap();
}
