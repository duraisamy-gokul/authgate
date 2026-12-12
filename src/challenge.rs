use std::fmt;

use rand::{rngs::OsRng, Rng};
use sha2::{Digest, Sha256};
use sqlx::AnyConnection;

use crate::constants::{
    CHALLENGE_CODE_DIGITS, CHALLENGE_CODE_SPACE, REDACTED, RESET_SECRET_PURPOSE,
    VERIFY_IDENTIFIER_PURPOSE,
};
use crate::db;
use crate::types::{
    AuthError, AuthService, ChallengeKey, ChallengePurpose, ChallengeWrite, IssuedChallenge,
    Result, UserId,
};

impl ChallengePurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifyIdentifier => VERIFY_IDENTIFIER_PURPOSE,
            Self::ResetSecret => RESET_SECRET_PURPOSE,
        }
    }
}

impl fmt::Debug for IssuedChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedChallenge")
            .field("user_id", &self.user_id)
            .field("identifier", &self.identifier)
            .field("code", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl AuthService {
    pub async fn begin_challenge(
        &self,
        purpose: ChallengePurpose,
        kind: &str,
        identifier: &str,
        now: i64,
    ) -> Result<Option<IssuedChallenge>> {
        let identifier = self.provider(kind)?.normalize_identifier(identifier);
        let mut tx = self.db.pool.begin().await?;
        let Some(credential) = db::find_credential(&mut tx, kind, &identifier).await? else {
            return Ok(None);
        };
        if credential.disabled {
            return Ok(None);
        }
        if purpose == ChallengePurpose::VerifyIdentifier
            && db::is_verified(&mut tx, kind, &identifier).await?
        {
            return Ok(None);
        }
        let code = generate_code();
        let key = ChallengeKey {
            purpose: purpose.as_str(),
            provider: kind,
            identifier: &identifier,
        };
        let expires_at = now.saturating_add(self.challenge_ttl_secs);
        let challenge = ChallengeWrite {
            code_hash: &hash_code(&key, &code),
            key,
            user_id: &credential.user_id,
            created_at: now,
            expires_at,
            reissue_cutoff: now.saturating_sub(self.challenge_cooldown_secs),
        };
        if !db::upsert_challenge(&mut tx, &challenge).await? {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(IssuedChallenge {
            user_id: credential.user_id,
            identifier,
            code,
            expires_at,
        }))
    }

    pub async fn verify_identifier(
        &self,
        kind: &str,
        identifier: &str,
        code: &str,
        now: i64,
    ) -> Result<()> {
        let identifier = self.provider(kind)?.normalize_identifier(identifier);
        let key = ChallengeKey {
            purpose: ChallengePurpose::VerifyIdentifier.as_str(),
            provider: kind,
            identifier: &identifier,
        };
        let mut tx = self.db.pool.begin().await?;
        if let Err(rejected) = self.consume_challenge(&mut tx, &key, code, now).await? {
            tx.commit().await?;
            return Err(rejected);
        }
        db::mark_verified(&mut tx, kind, &identifier, now).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn reset_secret(
        &self,
        kind: &str,
        identifier: &str,
        code: &str,
        new_secret: &str,
        now: i64,
    ) -> Result<()> {
        let provider = self.provider(kind)?;
        let identifier = provider.normalize_identifier(identifier);
        let secret = provider.make_secret(new_secret)?;
        let key = ChallengeKey {
            purpose: ChallengePurpose::ResetSecret.as_str(),
            provider: kind,
            identifier: &identifier,
        };
        let mut tx = self.db.pool.begin().await?;
        let user_id = match self.consume_challenge(&mut tx, &key, code, now).await? {
            Ok(user_id) => user_id,
            Err(rejected) => {
                tx.commit().await?;
                return Err(rejected);
            }
        };
        db::replace_secret(&mut tx, kind, &identifier, &secret, now).await?;
        db::mark_verified(&mut tx, kind, &identifier, now).await?;
        db::revoke_user_tokens(&mut tx, &user_id).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn is_verified(&self, kind: &str, identifier: &str) -> Result<bool> {
        let identifier = self.provider(kind)?.normalize_identifier(identifier);
        let mut conn = self.db.pool.acquire().await?;
        db::is_verified(&mut conn, kind, &identifier).await
    }

    async fn consume_challenge(
        &self,
        conn: &mut AnyConnection,
        key: &ChallengeKey<'_>,
        code: &str,
        now: i64,
    ) -> Result<Result<UserId>> {
        let Some(stored) = db::find_challenge(conn, key).await? else {
            return Ok(Err(AuthError::InvalidCode));
        };
        if stored.expires_at <= now {
            db::delete_challenge(conn, key).await?;
            return Ok(Err(AuthError::CodeExpired));
        }
        if !same_hash(&hash_code(key, code.trim()), &stored.code_hash) {
            if db::record_failed_challenge(conn, key).await? >= self.challenge_max_attempts {
                db::delete_challenge(conn, key).await?;
            }
            return Ok(Err(AuthError::InvalidCode));
        }
        db::delete_challenge(conn, key).await?;
        Ok(Ok(stored.user_id))
    }
}

fn generate_code() -> String {
    format!(
        "{:0width$}",
        OsRng.gen_range(0..CHALLENGE_CODE_SPACE),
        width = CHALLENGE_CODE_DIGITS
    )
}

fn hash_code(key: &ChallengeKey<'_>, code: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [key.purpose, key.provider, key.identifier, code] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

fn same_hash(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}
