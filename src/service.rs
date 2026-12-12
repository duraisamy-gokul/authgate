use std::collections::HashMap;

use sqlx::AnyConnection;
use uuid::Uuid;

use crate::constants::{
    ACCESS_TYP, DEFAULT_ACCESS_TTL_SECS, DEFAULT_CHALLENGE_COOLDOWN_SECS,
    DEFAULT_CHALLENGE_MAX_ATTEMPTS, DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_REFRESH_TTL_SECS, DEV_KID,
};
use crate::db;
use crate::provider::{AuthProvider, PasswordProvider};
use crate::signer::{Ed25519Signer, Ed25519Verifier, KeySet, TokenSigner};
use crate::types::{
    AccessClaims, AuthError, AuthService, Config, CredentialWrite, Db, KeyPairHex, Meta,
    RefreshWrite, Result, TokenPair, User,
};
use crate::{jwt, keys, refresh};

impl AuthService {
    pub async fn connect(config: Config) -> Result<Self> {
        let signer = Ed25519Signer::from_hex(&config.signing_key, config.signing_kid)?;
        let db = Db::connect(&config.database_url).await?;
        let password: Box<dyn AuthProvider> = Box::new(PasswordProvider::new());
        let providers = HashMap::from([(password.kind().to_owned(), password)]);
        Ok(Self {
            db,
            providers,
            verifying_key: signer.verifying_key(),
            signer: Box::new(signer),
            issuer: None,
            access_ttl_secs: DEFAULT_ACCESS_TTL_SECS,
            refresh_ttl_secs: DEFAULT_REFRESH_TTL_SECS,
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            challenge_max_attempts: DEFAULT_CHALLENGE_MAX_ATTEMPTS,
            challenge_cooldown_secs: DEFAULT_CHALLENGE_COOLDOWN_SECS,
        })
    }

    pub async fn connect_dev(database_url: impl Into<String>) -> Result<Self> {
        let keys = Self::generate_keypair();
        Self::connect(Config {
            database_url: database_url.into(),
            signing_key: keys.signing_key,
            signing_kid: DEV_KID.into(),
        })
        .await
    }

    pub fn generate_keypair() -> KeyPairHex {
        keys::generate_keypair()
    }

    pub fn verify(token: &str, verifying_key: &str, now: i64) -> Result<AccessClaims> {
        let keys = KeySet::new().with(Box::new(Ed25519Verifier::from_hex(verifying_key)?));
        jwt::decode(token, &keys, now)
    }

    pub fn verify_with(token: &str, keys: &KeySet, now: i64) -> Result<AccessClaims> {
        jwt::decode(token, keys, now)
    }

    pub fn register_provider(&mut self, provider: Box<dyn AuthProvider>) {
        self.providers.insert(provider.kind().to_owned(), provider);
    }

    pub fn with_access_ttl_secs(mut self, secs: i64) -> Self {
        self.access_ttl_secs = secs;
        self
    }

    pub fn with_refresh_ttl_secs(mut self, secs: i64) -> Self {
        self.refresh_ttl_secs = secs;
        self
    }

    pub fn with_challenge_ttl_secs(mut self, secs: i64) -> Self {
        self.challenge_ttl_secs = secs;
        self
    }

    pub fn with_challenge_max_attempts(mut self, attempts: i64) -> Self {
        self.challenge_max_attempts = attempts;
        self
    }

    pub fn with_challenge_cooldown_secs(mut self, secs: i64) -> Self {
        self.challenge_cooldown_secs = secs;
        self
    }

    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    pub fn with_signer(mut self, signer: Box<dyn TokenSigner>) -> Self {
        self.verifying_key = signer.verifying_key();
        self.signer = signer;
        self
    }

    pub fn verifying_key(&self) -> &str {
        &self.verifying_key
    }

    pub fn signing_kid(&self) -> &str {
        self.signer.key_id()
    }

    pub async fn register(
        &self,
        kind: &str,
        identifier: &str,
        raw_secret: &str,
        meta: Meta,
        now: i64,
    ) -> Result<User> {
        let provider = self.provider(kind)?;
        let identifier = provider.normalize_identifier(identifier);
        let secret = provider.make_secret(raw_secret)?;
        let user = User {
            id: Uuid::new_v4().to_string(),
            created_at: now,
            disabled: false,
            meta,
        };
        let mut tx = self.db.pool.begin().await?;
        db::insert_user(&mut tx, &user).await?;
        let credential = CredentialWrite {
            provider: kind,
            identifier: &identifier,
            user_id: &user.id,
            secret: &secret,
            now,
        };
        if !db::insert_credential(&mut tx, &credential).await? {
            return Err(AuthError::IdentifierTaken);
        }
        tx.commit().await?;
        Ok(user)
    }

    pub async fn set_credential(
        &self,
        user_id: &str,
        kind: &str,
        identifier: &str,
        raw_secret: &str,
        now: i64,
    ) -> Result<()> {
        let provider = self.provider(kind)?;
        let identifier = provider.normalize_identifier(identifier);
        let secret = provider.make_secret(raw_secret)?;
        let mut tx = self.db.pool.begin().await?;
        if db::find_user(&mut tx, user_id).await?.is_none() {
            return Err(AuthError::UserNotFound);
        }
        let credential = CredentialWrite {
            provider: kind,
            identifier: &identifier,
            user_id,
            secret: &secret,
            now,
        };
        if !db::upsert_own_credential(&mut tx, &credential).await? {
            return Err(AuthError::IdentifierTaken);
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn user(&self, user_id: &str) -> Result<User> {
        let mut conn = self.db.pool.acquire().await?;
        db::find_user(&mut conn, user_id)
            .await?
            .ok_or(AuthError::UserNotFound)
    }

    pub async fn set_user_disabled(&self, user_id: &str, disabled: bool) -> Result<()> {
        let mut conn = self.db.pool.acquire().await?;
        if !db::set_user_disabled(&mut conn, user_id, disabled).await? {
            return Err(AuthError::UserNotFound);
        }
        Ok(())
    }

    pub async fn login(
        &self,
        kind: &str,
        identifier: &str,
        raw_secret: &str,
        now: i64,
    ) -> Result<TokenPair> {
        let provider = self.provider(kind)?;
        let identifier = provider.normalize_identifier(identifier);
        let found = {
            let mut conn = self.db.pool.acquire().await?;
            db::find_credential(&mut conn, kind, &identifier).await?
        };
        let Some(credential) = found else {
            provider.verify_unknown(raw_secret);
            return Err(AuthError::InvalidCredentials);
        };
        if !provider.verify(raw_secret, &credential.secret)? {
            return Err(AuthError::InvalidCredentials);
        }
        if credential.disabled {
            return Err(AuthError::UserDisabled);
        }
        let family_id = Uuid::new_v4().to_string();
        let mut conn = self.db.pool.acquire().await?;
        self.issue(
            &mut conn,
            &credential.user_id,
            &family_id,
            refresh::generate(),
            now,
        )
        .await
    }

    pub async fn refresh(&self, refresh_token: &str, now: i64) -> Result<TokenPair> {
        let presented = refresh::hash(refresh_token);
        let next = refresh::generate();
        let mut tx = self.db.pool.begin().await?;
        let Some(rotated) =
            db::rotate_refresh(&mut tx, &presented, &refresh::hash(&next), now).await?
        else {
            let rejection = classify_rejected_refresh(&mut tx, &presented).await?;
            tx.commit().await?;
            return Err(rejection);
        };
        match db::find_user(&mut tx, &rotated.user_id).await? {
            None => return Err(AuthError::UserNotFound),
            Some(user) if user.disabled => return Err(AuthError::UserDisabled),
            Some(_) => {}
        }
        let pair = self
            .issue(&mut tx, &rotated.user_id, &rotated.family_id, next, now)
            .await?;
        tx.commit().await?;
        Ok(pair)
    }

    pub async fn logout(&self, refresh_token: &str) -> Result<()> {
        let mut tx = self.db.pool.begin().await?;
        if let Some(stored) = db::find_refresh(&mut tx, &refresh::hash(refresh_token)).await? {
            db::revoke_family(&mut tx, &stored.family_id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn logout_all(&self, user_id: &str) -> Result<()> {
        let mut conn = self.db.pool.acquire().await?;
        db::revoke_user_tokens(&mut conn, user_id).await
    }

    pub(crate) fn provider(&self, kind: &str) -> Result<&dyn AuthProvider> {
        self.providers
            .get(kind)
            .map(|p| p.as_ref())
            .ok_or_else(|| AuthError::UnknownProvider(kind.to_owned()))
    }

    async fn issue(
        &self,
        conn: &mut AnyConnection,
        user_id: &str,
        family_id: &str,
        raw_refresh: String,
        now: i64,
    ) -> Result<TokenPair> {
        let claims = AccessClaims {
            sub: user_id.to_owned(),
            roles: Vec::new(),
            perms: Vec::new(),
            iat: now,
            exp: now.saturating_add(self.access_ttl_secs),
            typ: ACCESS_TYP.to_owned(),
            iss: self.issuer.clone(),
            jti: Uuid::new_v4().to_string(),
        };
        let access_token = jwt::encode(&claims, self.signer.as_ref())?;
        let refresh_expires_at = now.saturating_add(self.refresh_ttl_secs);
        let token_hash = refresh::hash(&raw_refresh);
        db::insert_refresh(
            conn,
            &RefreshWrite {
                token_hash: &token_hash,
                family_id,
                user_id,
                issued_at: now,
                expires_at: refresh_expires_at,
            },
        )
        .await?;
        Ok(TokenPair {
            access_token,
            access_expires_at: claims.exp,
            refresh_token: raw_refresh,
            refresh_expires_at,
        })
    }
}

async fn classify_rejected_refresh(
    conn: &mut AnyConnection,
    token_hash: &str,
) -> Result<AuthError> {
    match db::find_refresh(conn, token_hash).await? {
        None => Ok(AuthError::InvalidToken),
        Some(stored) if stored.rotated => {
            db::revoke_family(conn, &stored.family_id).await?;
            Ok(AuthError::TokenReused)
        }
        Some(stored) if stored.revoked => Ok(AuthError::InvalidToken),
        Some(_) => Ok(AuthError::TokenExpired),
    }
}
