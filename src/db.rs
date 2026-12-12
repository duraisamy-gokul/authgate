use sqlx::any::{install_default_drivers, AnyPoolOptions, AnyRow};
use sqlx::{AnyConnection, Row};

use crate::constants::SCHEMA;
use crate::types::{
    AuthError, CredentialWrite, Db, Meta, RefreshWrite, Result, RotatedRefresh, StoredCredential,
    StoredRefresh, User,
};

impl Db {
    pub(crate) async fn connect(url: &str) -> Result<Self> {
        install_default_drivers();
        let mut opts = AnyPoolOptions::new();
        if url.contains(":memory:") {
            opts = opts
                .max_connections(1)
                .idle_timeout(None)
                .max_lifetime(None);
        }
        if url.starts_with("sqlite") {
            opts = opts.after_connect(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("PRAGMA foreign_keys = ON")
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            });
        }
        let pool = opts.connect(url).await?;
        let mut tx = pool.begin().await?;
        for stmt in SCHEMA {
            sqlx::query(stmt).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(Db { pool })
    }
}

pub(crate) async fn insert_user(conn: &mut AnyConnection, user: &User) -> Result<()> {
    sqlx::query(
        "INSERT INTO authgate_users (id, created_at, disabled, meta) VALUES ($1, $2, $3, $4)",
    )
    .bind(&user.id)
    .bind(user.created_at)
    .bind(i64::from(user.disabled))
    .bind(meta_to_db(&user.meta)?)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn find_user(conn: &mut AnyConnection, id: &str) -> Result<Option<User>> {
    let row =
        sqlx::query("SELECT id, created_at, disabled, meta FROM authgate_users WHERE id = $1")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    row.map(|r| user_from_row(&r)).transpose()
}

pub(crate) async fn set_user_disabled(
    conn: &mut AnyConnection,
    id: &str,
    disabled: bool,
) -> Result<bool> {
    let result = sqlx::query("UPDATE authgate_users SET disabled = $1 WHERE id = $2")
        .bind(i64::from(disabled))
        .bind(id)
        .execute(conn)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn insert_credential(
    conn: &mut AnyConnection,
    credential: &CredentialWrite<'_>,
) -> Result<bool> {
    let result = sqlx::query(
        "INSERT INTO authgate_credentials
            (provider, identifier, user_id, secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $5)
         ON CONFLICT (provider, identifier) DO NOTHING",
    )
    .bind(credential.provider)
    .bind(credential.identifier)
    .bind(credential.user_id)
    .bind(credential.secret)
    .bind(credential.now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn upsert_own_credential(
    conn: &mut AnyConnection,
    credential: &CredentialWrite<'_>,
) -> Result<bool> {
    let result = sqlx::query(
        "INSERT INTO authgate_credentials
            (provider, identifier, user_id, secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $5)
         ON CONFLICT (provider, identifier) DO UPDATE SET
            secret = excluded.secret,
            updated_at = excluded.updated_at,
            failed_attempts = 0,
            locked_until = NULL
         WHERE authgate_credentials.user_id = excluded.user_id",
    )
    .bind(credential.provider)
    .bind(credential.identifier)
    .bind(credential.user_id)
    .bind(credential.secret)
    .bind(credential.now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub(crate) async fn find_credential(
    conn: &mut AnyConnection,
    provider: &str,
    identifier: &str,
) -> Result<Option<StoredCredential>> {
    let row = sqlx::query(
        "SELECT c.user_id, c.secret, u.disabled
         FROM authgate_credentials c
         JOIN authgate_users u ON u.id = c.user_id
         WHERE c.provider = $1 AND c.identifier = $2",
    )
    .bind(provider)
    .bind(identifier)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(StoredCredential {
            user_id: r.try_get("user_id")?,
            secret: r.try_get("secret")?,
            disabled: r.try_get::<i64, _>("disabled")? != 0,
        })
    })
    .transpose()
}

pub(crate) async fn insert_refresh(
    conn: &mut AnyConnection,
    token: &RefreshWrite<'_>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO authgate_refresh_tokens
            (token_hash, family_id, user_id, issued_at, expires_at, revoked)
         VALUES ($1, $2, $3, $4, $5, 0)",
    )
    .bind(token.token_hash)
    .bind(token.family_id)
    .bind(token.user_id)
    .bind(token.issued_at)
    .bind(token.expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn rotate_refresh(
    conn: &mut AnyConnection,
    token_hash: &str,
    replaced_by: &str,
    now: i64,
) -> Result<Option<RotatedRefresh>> {
    let row = sqlx::query(
        "UPDATE authgate_refresh_tokens
         SET revoked = 1, replaced_by = $2
         WHERE token_hash = $1 AND revoked = 0 AND expires_at > $3
         RETURNING user_id, family_id",
    )
    .bind(token_hash)
    .bind(replaced_by)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(RotatedRefresh {
            user_id: r.try_get("user_id")?,
            family_id: r.try_get("family_id")?,
        })
    })
    .transpose()
}

pub(crate) async fn find_refresh(
    conn: &mut AnyConnection,
    token_hash: &str,
) -> Result<Option<StoredRefresh>> {
    let row = sqlx::query(
        "SELECT family_id, revoked, replaced_by FROM authgate_refresh_tokens WHERE token_hash = $1",
    )
    .bind(token_hash)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(StoredRefresh {
            family_id: r.try_get("family_id")?,
            revoked: r.try_get::<i64, _>("revoked")? != 0,
            rotated: r.try_get::<Option<String>, _>("replaced_by")?.is_some(),
        })
    })
    .transpose()
}

pub(crate) async fn revoke_family(conn: &mut AnyConnection, family_id: &str) -> Result<()> {
    sqlx::query("UPDATE authgate_refresh_tokens SET revoked = 1 WHERE family_id = $1")
        .bind(family_id)
        .execute(conn)
        .await?;
    Ok(())
}

pub(crate) async fn revoke_user_tokens(conn: &mut AnyConnection, user_id: &str) -> Result<()> {
    sqlx::query("UPDATE authgate_refresh_tokens SET revoked = 1 WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

fn user_from_row(r: &AnyRow) -> Result<User> {
    Ok(User {
        id: r.try_get("id")?,
        created_at: r.try_get("created_at")?,
        disabled: r.try_get::<i64, _>("disabled")? != 0,
        meta: meta_from_db(&r.try_get::<String, _>("meta")?)?,
    })
}

fn meta_to_db(meta: &Meta) -> Result<String> {
    serde_json::to_string(meta).map_err(|e| AuthError::Storage(e.to_string()))
}

fn meta_from_db(s: &str) -> Result<Meta> {
    serde_json::from_str(s).map_err(|e| AuthError::Storage(e.to_string()))
}
