# authgate — design & build plan

**Status:** planning · **Repo:** `github.com/duraisamy-gokul/authgate` (public, MIT) ·
**Last updated:** 2026-12-12

authgate is a reusable Rust library: **authentication + RBAC**, with auth methods behind a
pluggable trait so new providers (OTP, email-link, eKYC) drop in without touching the core.
This doc is the design a fresh session should build against.

---

## 1. Goals

- **Email + password now**, but the login mechanism is **pluggable** — adding OTP, magic
  links, WhatsApp codes, etc. is a new `AuthProvider` impl, nothing else changes.
- **RBAC**: users have roles, roles have permissions, and a single call answers "may this
  user do X?".
- **Reusable and generic** — no app/business specifics. Any project imports it (like
  [keygate](https://github.com/duraisamy-gokul/key-gate)).
- **Stateless verification** — other services verify tokens with just a public key.

Non-goals (for v1): a UI, email/SMS delivery (authgate issues/validates codes; the app
sends them), social/OAuth federation (can be a later provider), multi-tenant org modelling.

---

## 2. Architecture

Four parts, mirroring keygate's shape:

```
AuthService  ── the engine: register, login, refresh, logout, RBAC ops, verify
   ├── providers: HashMap<kind, Box<dyn AuthProvider>>   (pluggable auth methods)
   ├── jwt:       Ed25519 sign/verify for access tokens
   └── db:        sqlx (Postgres | SQLite), owns the authgate_* tables
```

- **`AuthService`** is constructed with a database URL and a signing key (or
  `connect_dev` generates a keypair for local use, like keygate's `connect_dev`).
- Providers are **registered** on the service. The password provider is registered by
  default; others are added by the consuming app.

### 2.1 Pluggable providers — the core idea

A provider is a **pure strategy object**: it knows how to turn a raw secret into a stored
form and how to check a presented secret. It does **not** touch the database — the service
handles all storage. That keeps providers trivial to add.

```rust
pub trait AuthProvider: Send + Sync {
    fn kind(&self) -> &str;                                   // "password", "otp", ...
    fn make_secret(&self, raw: &str) -> Result<String>;      // what gets stored
    fn verify(&self, presented: &str, stored: &str) -> Result<bool>;
}
```

- **PasswordProvider** (v1): `make_secret` = argon2id hash; `verify` = argon2 verify.
- **OtpProvider** (later): `make_secret` = hash of a generated code; `verify` = compare +
  (service enforces expiry). Delivery of the code is the app's job — authgate issues and
  validates, it does not send SMS/email.
- **MagicLinkProvider**, **eKYC**, etc.: same shape, new impl.

Two-step flows (request a code, then submit it) are modelled with an optional challenge
hook on the service (`begin_challenge(kind, identifier)`) that providers opt into; single
-step providers like password ignore it.

### 2.2 Tokens

- **Access token:** Ed25519-signed, short-lived (~15 min). Carries `sub`, `roles`, `perms`,
  `iat`, `exp`, `typ: "access"`. Any service verifies it offline with the public key.
- **Refresh token:** opaque random string, longer-lived (~30 days), **rotating** — each use
  issues a new refresh token and revokes the old one. Stored server-side (hashed) so it can
  be revoked (logout, compromise).
- **Key model:** asymmetric. authgate holds the Ed25519 private key and signs; verifiers
  only need the public key. The private key never ships to a client. (Same trust model as
  keygate's intermediate key.)

### 2.3 RBAC

- `users` ↔ `roles` (many-to-many), `roles` ↔ `permissions` (many-to-many).
- Permissions are free-form strings the app defines, e.g. `machines:activate`,
  `distributors:approve`.
- The access token embeds the user's current roles + permissions, so most checks are a
  local token check; the service also offers `has_permission(user, perm)` against the DB.

---

## 3. Data model (authgate_* tables)

- **authgate_users** — id, created_at, disabled, meta (free-form key/value).
- **authgate_credentials** — provider, identifier, user_id, secret (stored form).
  Primary key (provider, identifier).
- **authgate_roles** — name.
- **authgate_permissions** — name.
- **authgate_user_roles** — user_id, role.
- **authgate_role_permissions** — role, permission.
- **authgate_refresh_tokens** — token_hash, user_id, expires_at, revoked.

sqlx `Any` driver with `$1` placeholders and a schema created on connect (mirror keygate's
`db.rs`: `install_default_drivers()`, `:memory:` → `max_connections(1)`).

---

## 4. Public API (target surface)

```rust
pub struct AuthService { /* db, providers, keys, ttls */ }

impl AuthService {
    pub async fn connect(config: Config) -> Result<Self>;
    pub async fn connect_dev(database_url: impl Into<String>) -> Result<Self>;
    pub fn register_provider(&mut self, provider: Box<dyn AuthProvider>);

    pub async fn register(&self, kind, identifier, raw_secret, meta) -> Result<User>;
    pub async fn set_credential(&self, user_id, kind, identifier, raw_secret) -> Result<()>;
    pub async fn login(&self, kind, identifier, raw_secret) -> Result<TokenPair>;
    pub async fn refresh(&self, refresh_token) -> Result<TokenPair>;
    pub async fn logout(&self, refresh_token) -> Result<()>;

    pub async fn create_role(&self, role) -> Result<()>;
    pub async fn create_permission(&self, perm) -> Result<()>;
    pub async fn grant(&self, role, perm) -> Result<()>;
    pub async fn assign_role(&self, user_id, role) -> Result<()>;
    pub async fn permissions_of(&self, user_id) -> Result<Vec<String>>;
    pub async fn has_permission(&self, user_id, perm) -> Result<bool>;

    pub fn verify(token, public_key, now) -> Result<AccessClaims>;   // static, offline
    pub fn generate_keypair() -> KeyPairHex;
}
```

Also exported: `AuthProvider` trait, `PasswordProvider`, `Config`, `TokenPair`,
`AccessClaims`, `User`, `AuthError`, `Perms`/role types.

---

## 5. Security

- argon2id for passwords; constant-time verify; never log secrets.
- Rotating refresh tokens stored **hashed**; revoke on logout and on reuse-detection.
- Rate-limit and lock out repeated failed logins (service-level counter).
- Access tokens short-lived; revocation is via refresh rotation, not access-token
  blacklists.
- Signing key is the consumer's to generate and guard; `connect_dev` keys are for local
  dev only.
- See [CLAUDE.md](../CLAUDE.md) security rules — no secrets in the repo.

---

## 6. Build phases

1. **M0 — core + password.** types, error, `jwt` (Ed25519 access sign/verify), `provider`
   trait + `PasswordProvider` (argon2), `db` (sqlx schema + user/credential queries),
   `AuthService` register/login/verify. Tests: register → login → verify; wrong password
   rejected; tampered/expired token rejected.
2. **M1 — refresh + logout.** Rotating refresh tokens, `refresh`, `logout`, reuse
   detection.
3. **M2 — RBAC.** roles/permissions tables + ops, embed roles/perms in the access token,
   `has_permission`.
4. **M3 — one-time codes and a second provider.** First the `begin_challenge` hook with
   email verification (`verify_identifier`) and password reset (`reset_secret`) codes,
   plus `is_verified`. Then an `OtpProvider` for passwordless login on the same challenge
   table. (Delivery stays the app's job.)
5. **M4 — hardening.** Lockout/rate-limit, clippy/fmt clean, docs, consider crates.io.

---

## 7. Open questions

- **User identifier:** is `identifier` (email/mobile) global, or per-provider? Plan assumes
  per-provider (so one user can have both a password email and an OTP mobile). Confirm.
- **Token claims size:** embed full `perms` in the access token, or just `roles` and resolve
  perms per-service? Plan embeds both; revisit if tokens get large.
- **Refresh storage:** hash with SHA-256 (fast, fine for high-entropy random tokens) vs
  argon2. Plan: SHA-256, since refresh tokens are long random strings, not human secrets.
- **Delivery hooks:** should authgate expose a sender trait (so OTP delivery is pluggable
  too), or stay delivery-agnostic? Decided: delivery-agnostic. `begin_challenge` returns
  the raw code and the app sends it, so authgate needs no HTTP client or vendor SDK.
