use authgate::{AuthError, AuthProvider, PasswordProvider};

#[test]
fn kind_is_password() {
    assert_eq!(PasswordProvider::new().kind(), "password");
}

#[test]
fn default_matches_new() {
    assert_eq!(
        PasswordProvider::default().kind(),
        PasswordProvider::new().kind()
    );
}

#[test]
fn identifiers_are_trimmed_and_lowercased() {
    assert_eq!(
        PasswordProvider::new().normalize_identifier("  User@Example.COM "),
        "user@example.com"
    );
}

#[test]
fn secret_is_an_argon2id_hash_not_the_password() {
    let provider = PasswordProvider::new();
    let stored = provider.make_secret("correct horse").unwrap();
    assert!(stored.starts_with("$argon2id$"));
    assert!(!stored.contains("correct horse"));
}

#[test]
fn same_password_hashes_differently_each_time() {
    let provider = PasswordProvider::new();
    assert_ne!(
        provider.make_secret("correct horse").unwrap(),
        provider.make_secret("correct horse").unwrap()
    );
}

#[test]
fn verify_accepts_right_and_rejects_wrong_password() {
    let provider = PasswordProvider::new();
    let stored = provider.make_secret("correct horse").unwrap();
    assert!(provider.verify("correct horse", &stored).unwrap());
    assert!(!provider.verify("wrong horse", &stored).unwrap());
}

#[test]
fn short_password_is_weak() {
    assert_eq!(
        PasswordProvider::new().make_secret("short"),
        Err(AuthError::WeakSecret)
    );
}

#[test]
fn min_length_is_configurable() {
    let provider = PasswordProvider::new().with_min_length(3);
    assert!(provider.make_secret("abc").is_ok());
    assert_eq!(provider.make_secret("ab"), Err(AuthError::WeakSecret));
}

#[test]
fn custom_params_are_used_in_the_hash() {
    let provider = PasswordProvider::with_params(8_192, 1, 1).unwrap();
    let stored = provider.make_secret("correct horse").unwrap();
    assert!(stored.contains("m=8192,t=1,p=1"));
    assert!(provider.verify("correct horse", &stored).unwrap());
}

#[test]
fn invalid_params_are_rejected() {
    assert!(matches!(
        PasswordProvider::with_params(1, 0, 0),
        Err(AuthError::Internal(_))
    ));
}

#[test]
fn malformed_stored_hash_is_an_error() {
    assert!(matches!(
        PasswordProvider::new().verify("anything", "not-a-hash"),
        Err(AuthError::Internal(_))
    ));
}

#[test]
fn verify_unknown_runs_without_panicking() {
    let provider = PasswordProvider::new();
    provider.verify_unknown("whatever");
    provider.verify_unknown("whatever again");
}
