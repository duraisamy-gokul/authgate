# authgate

Pluggable authentication and role-based access control (RBAC) for Rust.

authgate gives an application a login system and an authorization model it can reuse
anywhere:

- **Pluggable auth providers** — email+password out of the box (argon2id), behind an
  `AuthProvider` trait so OTP, email magic-link, eKYC and other methods plug in later
  without changing the core.
- **Ed25519-signed tokens** — a short-lived **access** token plus a rotating **refresh**
  token. Asymmetric: authgate holds the private key and signs; *any* other service verifies
  with just the public key — no shared secret, no callback.
- **RBAC** — users ↔ roles ↔ permissions, with a one-call permission check other services
  drop in.
- **Bring your own database** — storage is sqlx (Postgres or SQLite); authgate creates and
  manages its own `authgate_*` tables.

It is the auth counterpart to [keygate](https://github.com/duraisamy-gokul/key-gate).

## Status

**In progress.** Password login, Ed25519 access tokens, rotating refresh tokens (M0, M1)
and one-time codes for email verification and password reset (first part of M3) are
implemented and tested. RBAC, OTP login and lockout are next. Design
is in [docs/PLAN.md](docs/PLAN.md); the build-level spec (schema, token format, flows,
testing) is in [docs/TECHNICAL.md](docs/TECHNICAL.md). This repo
currently holds the plan, the rules ([CLAUDE.md](CLAUDE.md)) and a starter `Cargo.toml`.

## Usage

```rust
use authgate::{AuthService, Config};

let auth = AuthService::connect(Config {
    database_url: "postgres://user:pass@localhost/app".into(),
    signing_key: load_secret("auth-signing-key"),
    signing_kid: "auth-2026-12".into(),
})
.await?;

let user = auth.register("password", "user@example.com", "correct horse", meta, now).await?;
let tokens = auth.login("password", "user@example.com", "correct horse", now).await?;
let tokens = auth.refresh(&tokens.refresh_token, now).await?;

let claims = AuthService::verify(&tokens.access_token, VERIFYING_KEY, now)?;
assert_eq!(claims.sub, user.id);
```

Email verification and password reset use one-time codes. authgate creates and checks
them; your app delivers them however it likes (email API, SMS, …):

```rust
use authgate::ChallengePurpose;

if let Some(challenge) = auth
    .begin_challenge(ChallengePurpose::VerifyIdentifier, "password", "user@example.com", now)
    .await?
{
    send_email(&challenge.identifier, &challenge.code).await?;
}
auth.verify_identifier("password", "user@example.com", &code_from_user, now).await?;

if let Some(challenge) = auth
    .begin_challenge(ChallengePurpose::ResetSecret, "password", "user@example.com", now)
    .await?
{
    send_email(&challenge.identifier, &challenge.code).await?;
}
auth.reset_secret("password", "user@example.com", &code_from_user, "new password", now).await?;
```

For local development, `AuthService::connect_dev("sqlite::memory:")` generates throwaway
keys. Never use it in production: keys change on every start.

## Add it to a project

```toml
authgate = { git = "https://github.com/duraisamy-gokul/authgate", branch = "release" }
```

MIT licensed.
