#![allow(dead_code)]

use authgate::{AuthError, AuthService, Meta, Result, TokenPair, User};
use sqlx::{Connection, Executor, PgConnection};

pub const NOW: i64 = 1_765_000_000;
pub const EMAIL: &str = "user@example.com";
pub const PASSWORD: &str = "correct horse battery";
pub const PASSWORD_KIND: &str = "password";
pub const POSTGRES_URL_VAR: &str = "AUTHGATE_TEST_PG_URL";
pub const SQLITE_MEMORY_URL: &str = "sqlite::memory:";

pub async fn database_url() -> String {
    match std::env::var(POSTGRES_URL_VAR) {
        Ok(admin_url) => fresh_postgres_database(&admin_url).await,
        Err(_) => SQLITE_MEMORY_URL.to_owned(),
    }
}

async fn fresh_postgres_database(admin_url: &str) -> String {
    let name = format!("authgate_test_{}", uuid::Uuid::new_v4().simple());
    let mut conn = PgConnection::connect(admin_url).await.unwrap();
    conn.execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let (server, _) = admin_url.rsplit_once('/').unwrap();
    format!("{server}/{name}")
}

pub fn meta(pairs: &[(&str, &str)]) -> Meta {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub async fn service() -> AuthService {
    AuthService::connect_dev(database_url().await)
        .await
        .unwrap()
}

pub async fn registered() -> (AuthService, User) {
    let svc = service().await;
    let user = svc
        .register(
            PASSWORD_KIND,
            EMAIL,
            PASSWORD,
            meta(&[("label", "first")]),
            NOW,
        )
        .await
        .unwrap();
    (svc, user)
}

pub async fn logged_in() -> (AuthService, User, TokenPair) {
    let (svc, user) = registered().await;
    let tokens = svc
        .login(PASSWORD_KIND, EMAIL, PASSWORD, NOW)
        .await
        .unwrap();
    (svc, user, tokens)
}

pub fn error_of<T>(result: Result<T>) -> AuthError {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}
