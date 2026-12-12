pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS authgate_users (
        id          TEXT   PRIMARY KEY,
        created_at  BIGINT NOT NULL,
        disabled    BIGINT NOT NULL DEFAULT 0,
        meta        TEXT   NOT NULL DEFAULT '{}'
    )",
    "CREATE TABLE IF NOT EXISTS authgate_credentials (
        provider         TEXT   NOT NULL,
        identifier       TEXT   NOT NULL,
        user_id          TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
        secret           TEXT   NOT NULL,
        created_at       BIGINT NOT NULL,
        updated_at       BIGINT NOT NULL,
        failed_attempts  BIGINT NOT NULL DEFAULT 0,
        locked_until     BIGINT,
        PRIMARY KEY (provider, identifier)
    )",
    "CREATE INDEX IF NOT EXISTS authgate_credentials_user_idx
        ON authgate_credentials (user_id)",
    "CREATE TABLE IF NOT EXISTS authgate_refresh_tokens (
        token_hash   TEXT   PRIMARY KEY,
        family_id    TEXT   NOT NULL,
        user_id      TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
        issued_at    BIGINT NOT NULL,
        expires_at   BIGINT NOT NULL,
        revoked      BIGINT NOT NULL DEFAULT 0,
        replaced_by  TEXT
    )",
    "CREATE INDEX IF NOT EXISTS authgate_refresh_tokens_user_idx
        ON authgate_refresh_tokens (user_id)",
    "CREATE INDEX IF NOT EXISTS authgate_refresh_tokens_family_idx
        ON authgate_refresh_tokens (family_id)",
];
