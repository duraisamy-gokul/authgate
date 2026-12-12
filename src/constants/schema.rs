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
    "CREATE TABLE IF NOT EXISTS authgate_challenges (
        purpose     TEXT   NOT NULL,
        provider    TEXT   NOT NULL,
        identifier  TEXT   NOT NULL,
        user_id     TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
        code_hash   TEXT   NOT NULL,
        created_at  BIGINT NOT NULL,
        expires_at  BIGINT NOT NULL,
        attempts    BIGINT NOT NULL DEFAULT 0,
        PRIMARY KEY (purpose, provider, identifier)
    )",
    "CREATE INDEX IF NOT EXISTS authgate_challenges_user_idx
        ON authgate_challenges (user_id)",
    "CREATE TABLE IF NOT EXISTS authgate_verified_identifiers (
        provider     TEXT   NOT NULL,
        identifier   TEXT   NOT NULL,
        verified_at  BIGINT NOT NULL,
        PRIMARY KEY (provider, identifier),
        FOREIGN KEY (provider, identifier)
            REFERENCES authgate_credentials (provider, identifier) ON DELETE CASCADE
    )",
];
