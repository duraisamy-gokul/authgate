# authgate — technical specification

**Status:** draft, pre-implementation · **Last updated:** 2026-12-12

This is the build-level companion to [PLAN.md](PLAN.md). PLAN.md says *what* authgate is
and *why*; this document says *exactly how* to build it: modules, database schema, token
format, flows, errors, configuration, testing and the contribution workflow. If the two
disagree, fix both in the same PR — [CLAUDE.md](../CLAUDE.md) requires the security model
to stay in sync.

---

## Contents

1. [Scope](#1-scope)
2. [Crate layout](#2-crate-layout)
3. [Core types](#3-core-types)
4. [Database](#4-database)
5. [Tokens](#5-tokens)
6. [Providers](#6-providers)
7. [Flows](#7-flows)
8. [RBAC](#8-rbac)
9. [Errors](#9-errors)
10. [Configuration and key management](#10-configuration-and-key-management)
11. [Security checklist](#11-security-checklist)
12. [Testing](#12-testing)
13. [How to work in this repo](#13-how-to-work-in-this-repo)
14. [Consuming authgate from an app](#14-consuming-authgate-from-an-app)

---

## 1. Scope

| In scope (v1)                                  | Out of scope (v1)                         |
|------------------------------------------------|-------------------------------------------|
| Email + password login (argon2id)              | Any UI                                    |
| Pluggable `AuthProvider` trait                 | Sending email / SMS / WhatsApp            |
| Ed25519-signed access tokens, offline verify   | OAuth / social federation                 |
| Rotating, revocable refresh tokens             | Multi-tenant org modelling                |
| Roles, permissions, permission checks          | HTTP server / middleware (app's job)      |
| Postgres and SQLite via sqlx                   | Other databases                           |
| Failed-login lockout                           | Access-token blacklists                   |

authgate is a **library**. It has no HTTP layer, no binary and no global state. Everything
hangs off an `AuthService` value the consuming app constructs and owns.

---

## 2. Crate layout

```
src/
  lib.rs          module list + re-exports, nothing else
  constants/      every constant, grouped by area
    challenge.rs  code length, default challenge TTL / attempts / cooldown, purpose names
    password.rs   PASSWORD_KIND, DEFAULT_MIN_PASSWORD_LENGTH, TIMING_EQUALIZER_INPUT
    token.rs      EDDSA, JWT_TYP, ACCESS_TYP, CLOCK_SKEW_SECS, default TTLs, DEV_KID, REFRESH_TOKEN_BYTES
    schema.rs     SCHEMA (DDL)
  types/          core data types, one file each (keygate layout)
    challenge.rs  ChallengePurpose, IssuedChallenge
    claims.rs     AccessClaims, TokenPair
    config.rs     Config
    db.rs         Db + crate-internal row structs
    error.rs      AuthError, Result<T>
    jwt.rs        JwtHeader
    keys.rs       KeyPairHex
    service.rs    AuthService struct
    user.rs       User, UserId, Meta
  provider/
    types.rs      AuthProvider trait, PasswordProvider struct
    password.rs   PasswordProvider impl (argon2id)
    otp.rs        OtpProvider (M3)
  signer/
    types.rs      TokenSigner, TokenVerifier traits, Ed25519Signer, Ed25519Verifier, KeySet
    mod.rs        KeySet impl
    ed25519.rs    Ed25519 impls
  keys.rs         keypair generation, hex decode
  jwt.rs          access-token encode / decode
  refresh.rs      refresh-token generation and SHA-256 hashing
  challenge.rs    one-time codes: issue, verify identifier, reset secret
  db.rs           schema bootstrap + all queries
  service.rs      AuthService impl — orchestrates everything above
tests/
  common/mod.rs   shared fixtures (connect_dev on sqlite::memory:)
  password.rs     PasswordProvider
  service.rs      register, login, credentials, users, config, builders, custom providers
  tokens.rs       token format, tampering, expiry, alg checks, KeySet
  refresh.rs      rotation, reuse detection, logout, logout_all
  challenge.rs    verify-identifier and reset-secret codes (M3)
  rbac.rs         roles, grants, checks, claims (M2)
  otp.rs          second provider (M3)
  lockout.rs      failed-attempt lockout (M4)
```

Rules:

- Providers never import `db`. The service is the only module that talks to storage.
- `jwt` and `keys` never import `db`. Verification must work with no database at all.
- No comments in source (CLAUDE.md). Names and types carry the meaning; prose lives here.
- Struct, enum and trait definitions live in a `types` file, never next to logic: core
  types in `types/`, module-specific types in that module's `types.rs`. Implementation
  files hold only `impl` blocks and functions.
- No inline `const` in logic files; every constant lives in `constants/`.

---

## 3. Core types

```rust
pub type UserId = String;
pub type Meta = BTreeMap<String, String>;

pub struct User {
    pub id: UserId,
    pub created_at: i64,
    pub disabled: bool,
    pub meta: Meta,
}

pub struct TokenPair {
    pub access_token: String,
    pub access_expires_at: i64,
    pub refresh_token: String,
    pub refresh_expires_at: i64,
}

pub struct AccessClaims {
    pub sub: UserId,
    pub roles: Vec<String>,
    pub perms: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    pub typ: String,
    pub iss: Option<String>,
    pub jti: String,
}

impl AccessClaims {
    pub fn has_role(&self, role: &str) -> bool;
    pub fn has_permission(&self, perm: &str) -> bool;
}

pub struct KeyPairHex {
    pub signing_key: String,
    pub verifying_key: String,
}
```

- All timestamps are **Unix seconds as `i64`**, UTC. This keeps the sqlx `Any` driver
  portable across Postgres and SQLite and keeps token claims compact.
- `UserId` is a UUID v4 rendered as a lowercase hyphenated string.
- `now` is always passed in by the caller, as in keygate — `register(…, now)`,
  `login(…, now)`, `refresh(token, now)`, `verify(token, verifying_key, now)`. authgate
  never reads the clock, so expiry and rotation are deterministic in tests.
- `Meta` is a string-to-string map, same shape as keygate's `Meta`.

---

## 4. Database

### 4.1 Driver strategy

- sqlx with the **`Any`** driver: `sqlx::any::install_default_drivers()` once, then
  `AnyPoolOptions::new().connect(url)`.
- URL decides the backend: `postgres://…` or `sqlite:…` / `sqlite::memory:`.
- `sqlite::memory:` → `max_connections(1)`, otherwise every connection would see its own
  empty database.
- SQLite connections run `PRAGMA foreign_keys = ON` after connect.
- All queries use `$1, $2, …` placeholders (accepted by both backends through `Any`).
- The `Any` driver supports only a small set of column types, so the schema uses only
  **`TEXT`** and **`BIGINT`**. No `UUID`, `TIMESTAMPTZ`, `BOOLEAN` or `JSONB`:
  - ids → `TEXT`
  - timestamps → `BIGINT` (Unix seconds)
  - flags → `BIGINT` (`0` / `1`)
  - JSON → `TEXT` (serialized with `serde_json`)

### 4.2 Schema bootstrap

The schema is created on `connect` with `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF
NOT EXISTS`, inside one transaction. No version table: while authgate is consumed as a git
dependency, schema changes are additive only (new tables, new nullable columns), so
`IF NOT EXISTS` is enough.

All tables are prefixed `authgate_` so they can live in the app's own database without
colliding with app tables.

### 4.3 Tables

```sql
CREATE TABLE IF NOT EXISTS authgate_users (
    id          TEXT   PRIMARY KEY,
    created_at  BIGINT NOT NULL,
    disabled    BIGINT NOT NULL DEFAULT 0,
    meta        TEXT   NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS authgate_credentials (
    provider         TEXT   NOT NULL,
    identifier       TEXT   NOT NULL,
    user_id          TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
    secret           TEXT   NOT NULL,
    created_at       BIGINT NOT NULL,
    updated_at       BIGINT NOT NULL,
    failed_attempts  BIGINT NOT NULL DEFAULT 0,
    locked_until     BIGINT,
    PRIMARY KEY (provider, identifier)
);
CREATE INDEX IF NOT EXISTS authgate_credentials_user_idx
    ON authgate_credentials (user_id);

CREATE TABLE IF NOT EXISTS authgate_roles (
    name        TEXT   PRIMARY KEY,
    created_at  BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS authgate_permissions (
    name        TEXT   PRIMARY KEY,
    created_at  BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS authgate_user_roles (
    user_id     TEXT NOT NULL REFERENCES authgate_users(id)   ON DELETE CASCADE,
    role        TEXT NOT NULL REFERENCES authgate_roles(name) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role)
);

CREATE TABLE IF NOT EXISTS authgate_role_permissions (
    role        TEXT NOT NULL REFERENCES authgate_roles(name)       ON DELETE CASCADE,
    permission  TEXT NOT NULL REFERENCES authgate_permissions(name) ON DELETE CASCADE,
    PRIMARY KEY (role, permission)
);

CREATE TABLE IF NOT EXISTS authgate_refresh_tokens (
    token_hash   TEXT   PRIMARY KEY,
    family_id    TEXT   NOT NULL,
    user_id      TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
    issued_at    BIGINT NOT NULL,
    expires_at   BIGINT NOT NULL,
    revoked      BIGINT NOT NULL DEFAULT 0,
    replaced_by  TEXT
);
CREATE INDEX IF NOT EXISTS authgate_refresh_tokens_user_idx
    ON authgate_refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS authgate_refresh_tokens_family_idx
    ON authgate_refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS authgate_challenges (
    purpose     TEXT   NOT NULL,
    provider    TEXT   NOT NULL,
    identifier  TEXT   NOT NULL,
    user_id     TEXT   NOT NULL REFERENCES authgate_users(id) ON DELETE CASCADE,
    code_hash   TEXT   NOT NULL,
    created_at  BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL,
    attempts    BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (purpose, provider, identifier)
);
CREATE INDEX IF NOT EXISTS authgate_challenges_user_idx
    ON authgate_challenges (user_id);

CREATE TABLE IF NOT EXISTS authgate_verified_identifiers (
    provider     TEXT   NOT NULL,
    identifier   TEXT   NOT NULL,
    verified_at  BIGINT NOT NULL,
    PRIMARY KEY (provider, identifier),
    FOREIGN KEY (provider, identifier)
        REFERENCES authgate_credentials (provider, identifier) ON DELETE CASCADE
);
```

`authgate_challenges` holds pending one-time codes (§7.7): the app calls `begin_challenge`,
authgate stores the *hashed* code here with an expiry and attempt counter, the app delivers
the raw code (email, SMS, …), and the user submits it back. There is at most **one live
challenge per (purpose, provider, identifier)**; issuing a new one replaces the old one.
Password login never touches it. `purpose` keeps codes for different jobs apart: a
verify-email code can never reset a password.

`authgate_verified_identifiers` records that the user proved they control an identifier
(for example, they received the code at that email address). It is a separate table, not a
column on `authgate_credentials`, so existing databases pick it up through `IF NOT EXISTS`
without a migration. Deleting the credential deletes its verification.

### 4.4 Entity relationships

```
authgate_users 1 ──── * authgate_credentials        (one user, many login methods)
authgate_users 1 ──── * authgate_refresh_tokens
authgate_users * ──── * authgate_roles              via authgate_user_roles
authgate_roles * ──── * authgate_permissions        via authgate_role_permissions
authgate_users 1 ──── * authgate_challenges         (keyed by purpose + provider + identifier)
authgate_credentials 1 ── 0..1 authgate_verified_identifiers
```

### 4.5 Column notes

| Column | Meaning |
|---|---|
| `credentials.provider` | `AuthProvider::kind()` — `"password"`, `"otp"`, … |
| `credentials.identifier` | Normalized login name. Emails are trimmed and lowercased before storage and lookup. Unique **per provider** (PLAN §7 assumption). |
| `credentials.secret` | Provider's stored form. For passwords: the full argon2id PHC string (`$argon2id$v=19$m=…`). Never plaintext. |
| `credentials.failed_attempts` / `locked_until` | Lockout state, per credential (see §7.6). |
| `refresh_tokens.token_hash` | Hex SHA-256 of the raw refresh token. The raw token is never stored. |
| `refresh_tokens.family_id` | Shared by every token in a rotation chain, so a reused token can revoke the whole chain. |
| `refresh_tokens.replaced_by` | Hash of the token that superseded this one; non-null means "already rotated". |
| `users.meta` | Free-form JSON object for the app. authgate never interprets it. |
| `challenges.purpose` | `ChallengePurpose::as_str()` — `"verify_identifier"` or `"reset_secret"`. |
| `challenges.code_hash` | Hex SHA-256 over purpose, provider, identifier and code (NUL-separated), so a hash is only valid for its own purpose and identifier. The raw code is never stored. |
| `challenges.attempts` | Wrong codes submitted so far. At the cap the challenge is deleted. |

### 4.6 Query rules

- Every multi-statement operation (register, refresh rotation, role assignment) runs in a
  **transaction**.
- Refresh rotation is a single conditional
  `UPDATE … SET revoked = 1, replaced_by = $new WHERE token_hash = $1 AND revoked = 0 AND
  expires_at > $now RETURNING user_id, family_id`. Only one concurrent caller can win it,
  on both Postgres and SQLite, so no backend-specific locking is needed.
- Tables are created by the milestone that first uses them: users, credentials and
  refresh tokens in M0/M1; roles and permissions in M2; challenges in M3.
- Lookups always bind values; no string-built SQL apart from the static DDL.

---

## 5. Tokens

### 5.1 Access token format

A compact **JWS / JWT**, so any standard JWT library can verify it with the public key,
not just authgate. Default algorithm is `EdDSA` (Ed25519); others plug in via §5.5.

```
base64url(header) . base64url(claims) . base64url(ed25519_signature)
```

Header:

```json
{ "alg": "EdDSA", "typ": "JWT", "kid": "<Config::signing_kid>" }
```

Claims:

```json
{
  "sub":   "6f1c…-uuid",
  "roles": ["admin"],
  "perms": ["documents:read", "documents:write"],
  "iat":   1765497600,
  "exp":   1765498500,
  "typ":   "access",
  "iss":   "optional-issuer-from-config",
  "jti":   "random-uuid"
}
```

- Signature covers the ASCII bytes of `header_b64 + "." + claims_b64`.
- base64url **without padding** (`base64::engine::general_purpose::URL_SAFE_NO_PAD`).
- `kid` lets a verifier pick the right public key during key rotation.

### 5.2 Verification (`AuthService::verify`)

Static, offline, no database. In order, reject on the first failure:

1. Exactly three dot-separated segments.
2. Header decodes and `alg` equals the algorithm **of the verifier's configured key**
   (`verifier.algorithm()`). The header never chooses the algorithm; it is only checked
   against the key. `none` is never accepted. See §5.5.
3. Signature verifies against the public key using that verifier
   (Ed25519: `VerifyingKey::verify_strict`).
4. Claims decode.
5. `typ == "access"`.
6. `exp > now` (else `TokenExpired`) and `iat <= now + 30 s` (clock-skew allowance).

Returns `AccessClaims` on success. If the app sets an issuer with `with_issuer`, it is in
`claims.iss`; checking it is up to the verifying app.

### 5.3 Refresh tokens

- 32 random bytes from `OsRng`, base64url-encoded → the raw token handed to the client.
- Stored as hex `sha256(raw)`. SHA-256 (not argon2) is enough because the token has 256
  bits of entropy — there is nothing to brute-force (PLAN §7).
- Default lifetime 30 days. Rotating: every successful `refresh` revokes the presented
  token and issues a new one in the same `family_id`.

### 5.4 Default lifetimes

| Token | Default | Configurable |
|---|---|---|
| Access | 15 minutes | `with_access_ttl_secs` |
| Refresh | 30 days | `with_refresh_ttl_secs` |
| Verification / reset code | 10 minutes | `with_challenge_ttl_secs` |

### 5.5 Pluggable signing algorithms

Signing and verification sit behind two traits, the same plug-in idea as `AuthProvider`:

```rust
pub trait TokenSigner: Send + Sync {
    fn algorithm(&self) -> &str;
    fn key_id(&self) -> &str;
    fn verifying_key(&self) -> String;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    fn verifier(&self) -> Box<dyn TokenVerifier>;
}

pub trait TokenVerifier: Send + Sync {
    fn algorithm(&self) -> &str;
    fn key_id(&self) -> Option<&str>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()>;
}

let keys = KeySet::new()
    .with(Box::new(Ed25519Verifier::from_hex(old_hex)?.with_kid("auth-2026-06")))
    .with(Box::new(Ed25519Verifier::from_hex(new_hex)?.with_kid("auth-2026-12")));
let claims = AuthService::verify_with(token, &keys, now)?;
```

A verifier with no kid (`Ed25519Verifier::from_hex(hex)` alone) accepts any `kid`; one with
a kid only accepts tokens carrying that kid.

| Impl | `alg` | Ships in |
|---|---|---|
| `Ed25519Signer` / `Ed25519Verifier` | `EdDSA` | M0 (default) |
| `Es256Signer` / `Es256Verifier` | `ES256` | later, behind feature `es256` |
| `Rs256Signer` / `Rs256Verifier` | `RS256` | later, behind feature `rs256` |

Rules that keep this safe:

- **Asymmetric only.** No `HS256` or any shared-secret HMAC. With HMAC every verifier holds
  the signing secret, which breaks the "only authgate can mint tokens" model in CLAUDE.md.
- **The key decides the algorithm, not the token.** A verifier is built for one key and one
  `alg`; a token whose header says anything else is `InvalidToken`. This blocks the classic
  alg-confusion and `alg: none` attacks.
- **Multiple keys** (rotation, or mixing algorithms during a migration) use a `KeySet`;
  verify picks the first entry whose algorithm equals the header `alg` and whose kid
  matches the header `kid`. No match → `InvalidToken`.
- Adding an algorithm = new signer/verifier impl + tests. `jwt.rs` and `service.rs` do not
  change.

---

## 6. Providers

### 6.1 Trait

```rust
pub trait AuthProvider: Send + Sync {
    fn kind(&self) -> &str;
    fn make_secret(&self, raw: &str) -> Result<String>;
    fn verify(&self, presented: &str, stored: &str) -> Result<bool>;
    fn normalize_identifier(&self, identifier: &str) -> String { identifier.trim().to_owned() }
    fn verify_unknown(&self, presented: &str) {}
    fn supports_challenge(&self) -> bool { false }
    fn generate_challenge(&self) -> Result<String> { Err(AuthError::ChallengeNotSupported) }
}
```

- `verify_unknown` runs when the identifier does not exist, so a miss costs the same time as
  a wrong password. `PasswordProvider` verifies against a cached dummy argon2id hash.
- `supports_challenge` / `generate_challenge` arrive in M3; both have defaults, so adding
  them does not break existing providers.

- Providers are **pure**: no I/O, no database, no clock. That is what makes them trivial to
  add and test.
- Registered in a `HashMap<String, Arc<dyn AuthProvider>>` keyed by `kind()`. Registering
  a second provider with the same kind replaces the first.

### 6.2 PasswordProvider

- `kind` → `"password"`.
- `normalize_identifier` → trim + lowercase.
- `make_secret` → argon2id, random 16-byte salt, PHC string output. Parameters default to
  the `argon2` crate's OWASP-aligned defaults (`m=19456 KiB, t=2, p=1`) and are overridable
  via `PasswordProvider::with_params`.
- `verify` → `PasswordHash::new(stored)` + `Argon2::verify_password` (constant-time).
- Minimum password length enforced in `make_secret` (default 8, configurable). Any further
  policy is the app's call.

### 6.3 OtpProvider (M3)

- `kind` → `"otp"`; `supports_challenge` → `true`.
- `generate_challenge` → 6-digit numeric code from `OsRng`.
- `make_secret` → SHA-256 hex of the code; `verify` → constant-time compare of hashes.
- Expiry, attempt counting and single use are enforced by the **service** via
  `authgate_challenges`, not by the provider.

### 6.4 Adding a new provider

1. Implement `AuthProvider` in its own file under `src/provider/`.
2. Keep it pure — if it needs external calls (eKYC vendor, etc.) that belongs in the
   consuming app, which then calls `set_credential` / `login` with the result.
3. Add a test file under `tests/` covering make → verify → reject-wrong.
4. Nothing in `service.rs` or `db/` should need to change. If it does, the trait is
   missing something — change the trait deliberately, update this doc.

---

## 7. Flows

### 7.1 Register

```
register(kind, identifier, raw_secret, meta)
  provider   = providers[kind]                       else UnknownProvider
  identifier = provider.normalize_identifier(identifier)
  secret     = provider.make_secret(raw_secret)
  tx:
    INSERT authgate_users (id, created_at, disabled=0, meta)
    INSERT authgate_credentials (kind, identifier, user_id, secret, …)
                                                     unique violation → IdentifierTaken
  return User
```

### 7.2 Login

```
login(kind, identifier, raw_secret)
  provider   = providers[kind]
  identifier = normalize
  row = SELECT credential JOIN user WHERE provider=$1 AND identifier=$2
  if no row:
      provider.verify_unknown(raw_secret)                (equalize timing)
      return InvalidCredentials
  if row.locked_until > now:   return Locked { until }   (M4)
  if !provider.verify(raw_secret, row.secret):
      failed_attempts += 1; maybe set locked_until       (M4)
      return InvalidCredentials
  if user.disabled:            return UserDisabled
  reset failed_attempts = 0, locked_until = NULL         (M4)
  if the argon2 params in row.secret are weaker than current: rehash and UPDATE   (M4)
  return issue_token_pair(user_id, new family_id)
```

Unknown identifier and wrong password return the **same** error, so login cannot be used
to enumerate accounts. The disabled check comes *after* the password check, so only
someone who knows the password learns that the account is disabled.

`set_user_disabled(user_id, bool)` and `user(user_id)` manage and read the account.

### 7.3 Issue token pair

```
issue_token_pair(user_id, family_id)
  roles, perms = load from authgate_user_roles / authgate_role_permissions
  access       = sign(AccessClaims { sub, roles, perms, iat=now, exp=now+access_ttl, … })
  raw_refresh  = random 32 bytes
  INSERT authgate_refresh_tokens (sha256(raw_refresh), family_id, user_id, now, now+refresh_ttl)
  return TokenPair
```

### 7.4 Refresh (rotation + reuse detection)

```
refresh(raw_refresh)
  hash = sha256(raw_refresh); next = random 32 bytes
  tx:
    rotated = UPDATE … SET revoked=1, replaced_by=sha256(next)
              WHERE token_hash=hash AND revoked=0 AND expires_at>now
              RETURNING user_id, family_id
    if nothing updated:
        row = SELECT … WHERE token_hash = hash
        no row                 → InvalidToken
        row.replaced_by set    → revoke whole family, TokenReused
        row.revoked (logout)   → InvalidToken
        otherwise              → TokenExpired
    if user disabled:          → rollback, UserDisabled   (token stays usable after re-enable)
    insert next with the same family_id, sign access token
  commit; return new pair
```

A stolen refresh token used after the legitimate client already rotated it (or vice versa)
trips reuse detection and logs out every session in that family.

### 7.5 Logout

```
logout(raw_refresh)
  UPDATE authgate_refresh_tokens SET revoked=1
    WHERE family_id = (SELECT family_id … WHERE token_hash = sha256(raw_refresh))
```

Idempotent: logging out an unknown or already-revoked token is `Ok(())`.
`logout_all(user_id)` revokes every refresh token for the user.

Access tokens already issued stay valid until `exp` (≤ 15 min). That is the deliberate
trade-off for offline verification (PLAN §5).

### 7.6 Lockout

Per credential row, `LockoutPolicy { max_attempts: 5, lock_secs: 900 }` by default
(override with `with_lockout`):

- Each failed verify increments `failed_attempts`.
- When it reaches `max_attempts`, set `locked_until = now + window_lock` and reset the
  counter.
- A successful login resets both.
- Per-IP rate limiting is the app's job (authgate has no notion of IP).

### 7.7 Challenge flow: verify identifier and reset secret (M3)

One-time codes prove that a user controls an identifier (usually an email address). They
back two jobs today, picked with `ChallengePurpose`:

| Purpose | App calls | Effect of a correct code |
|---|---|---|
| `VerifyIdentifier` | `verify_identifier(kind, identifier, code, now)` | Marks the identifier verified |
| `ResetSecret` | `reset_secret(kind, identifier, code, new_secret, now)` | Replaces the secret, marks the identifier verified, revokes every refresh token of the user |

```
begin_challenge(purpose, kind, identifier, now) -> Option<IssuedChallenge>
  provider   = providers[kind]                       else UnknownProvider
  identifier = normalize
  no credential, or user disabled                    → None
  purpose = VerifyIdentifier and already verified    → None
  code = 6 random digits from OsRng
  UPSERT authgate_challenges (purpose, kind, identifier, user_id, sha256(…code), now, now+ttl)
    only replaces an existing row if it is older than the cooldown   else → None
  return IssuedChallenge { user_id, identifier, code, expires_at }

verify_identifier / reset_secret(…, code, now)
  reset_secret only: make_secret(new_secret) first   → WeakSecret leaves the code usable
  tx:
    row = challenge for (purpose, kind, identifier)  none → InvalidCode
    row.expires_at <= now                            → delete, CodeExpired
    hash mismatch (constant-time)                    → attempts += 1, delete at cap, InvalidCode
    delete row (single use), then apply the effect above
  commit (failed attempts are committed too)
```

`begin_challenge` returns `None` instead of an error for unknown, disabled, already-verified
and cooling-down identifiers. The app should answer the client the same way in every case
("if that address has an account, we sent a code"), so the endpoint can't be used to find
out which emails are registered.

**Delivery is the app's job.** authgate never sends email or SMS; the app takes
`IssuedChallenge.code` and delivers it through its own provider. `IssuedChallenge`'s
`Debug` output redacts the code so it does not end up in logs by accident.

Defaults: 10-minute expiry, 5 wrong attempts per code, 60-second cooldown before a new code
can replace a live one. Overridable with `with_challenge_ttl_secs`,
`with_challenge_max_attempts` and `with_challenge_cooldown_secs`. With these defaults an
attacker gets at most 5 guesses a minute against a 1-in-a-million code; apps should still
add per-IP rate limits.

Passwordless OTP login (`OtpProvider`) will reuse this table with a new purpose.

---

## 8. RBAC

- **Permissions** are free-form strings the app defines. Convention: `resource:action`,
  e.g. `documents:read`, `reports:export`. authgate does no wildcard matching in v1.
- **Roles** group permissions. A user's effective permissions are the union over all their
  roles, deduplicated and sorted (sorted so tokens are deterministic in tests).
- `create_role` / `create_permission` are idempotent (`INSERT … ON CONFLICT DO NOTHING`).
- `grant(role, perm)` and `assign_role(user_id, role)` fail with `RoleNotFound` /
  `PermissionNotFound` / `UserNotFound` rather than auto-creating, so typos surface.
- Revocation counterparts: `revoke(role, perm)`, `unassign_role(user_id, role)`.

Two ways to check:

| Where | How | Freshness |
|---|---|---|
| Any service, offline | `AuthService::verify(...)?.has_permission("documents:write")` | As of token issue (≤ access TTL) |
| Service holding the DB | `auth.has_permission(user_id, "documents:write").await?` | Live |

Role changes take effect in tokens at the next `refresh`. For an immediate effect, call
`logout_all(user_id)`.

---

## 9. Errors

```rust
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    InvalidCredentials,
    Locked { until: i64 },
    UserDisabled,
    UserNotFound,
    IdentifierTaken,
    UnknownProvider(String),
    ChallengeNotSupported,
    InvalidCode,
    CodeExpired,
    InvalidToken,
    TokenExpired,
    TokenReused,
    RoleNotFound(String),
    PermissionNotFound(String),
    WeakSecret,
    InvalidKey,
    Storage(String),
    Internal(String),
}
pub type Result<T> = std::result::Result<T, AuthError>;
```

- `AuthError` derives `PartialEq`, so sqlx errors are converted to `Storage(String)` (as in
  keygate's `EngineError::Storage`) rather than wrapped.
- Variants are added by the milestone that first returns them (`Locked` in M4,
  `RoleNotFound` / `PermissionNotFound` in M2, `ChallengeNotSupported` in M3).
- `Display` strings never include secrets, hashes or raw tokens.
- `InvalidToken` is deliberately coarse: verify does not say *which* check failed.
- Apps map these to HTTP status codes themselves (`InvalidCredentials` → 401,
  `Locked` → 429/423, `PermissionNotFound`… → 400/404, etc.).

---

## 10. Configuration and key management

Initialization follows **keygate's `LicenceService` pattern** exactly: authgate never reads
environment variables, files or secret stores. The consuming app fetches its keys however
it likes (env, Vault, AWS Secrets Manager, a mounted file) and hands them in as plain
values. authgate only sees strings.

### 10.1 Config

```rust
pub struct Config {
    pub database_url: String,
    pub signing_key: String,
    pub signing_kid: String,
}
```

| Field | What it is | keygate equivalent |
|---|---|---|
| `database_url` | `postgres://…` or `sqlite:…` | `database_url` |
| `signing_key` | Ed25519 private seed, 64 hex chars | `intermediate_signing_key` |
| `signing_kid` | Key id written into every token header (`kid`), e.g. `"auth-2026-12"` | `intermediate_kid` |

Only required values live in `Config`, as in keygate. Everything optional has a default and
a `with_*` builder on the service (keygate's `with_lease_secs` pattern):

```rust
impl AuthService {
    pub fn with_access_ttl_secs(self, secs: i64) -> Self;
    pub fn with_refresh_ttl_secs(self, secs: i64) -> Self;
    pub fn with_challenge_ttl_secs(self, secs: i64) -> Self;
    pub fn with_challenge_max_attempts(self, attempts: i64) -> Self;
    pub fn with_challenge_cooldown_secs(self, secs: i64) -> Self;
    pub fn with_issuer(self, issuer: impl Into<String>) -> Self;
    pub fn with_lockout(self, policy: LockoutPolicy) -> Self;
    pub fn with_signer(self, signer: Box<dyn TokenSigner>) -> Self;
}
```

`with_signer` replaces the Ed25519 signer built from `Config` with any other
`TokenSigner` (§5.5).

### 10.2 Constructors and key helpers

```rust
impl AuthService {
    pub async fn connect(config: Config) -> Result<Self>;
    pub async fn connect_dev(database_url: impl Into<String>) -> Result<Self>;

    pub fn generate_keypair() -> KeyPairHex;

    pub fn verifying_key(&self) -> &str;
    pub fn signing_kid(&self) -> &str;

    pub fn verify(token: &str, verifying_key: &str, now: i64) -> Result<AccessClaims>;
    pub fn verify_with(token: &str, keys: &KeySet, now: i64) -> Result<AccessClaims>;
}

pub struct KeyPairHex {
    pub signing_key: String,
    pub verifying_key: String,
}
```

- `connect` decodes `signing_key` immediately; a malformed key fails with
  `AuthError::InvalidKey` at startup, not at first login. The verifying key is derived from
  the signing key, so it is never passed in separately.
- `connect_dev` mirrors keygate: generates a throwaway keypair, uses kid `"dev-1"`, calls
  `connect`. Keys change on every start. **Never use in production.**
- `verify` is static and offline, like keygate's `LicenceService::verify`: the caller passes
  the verifying key it trusts. `verify_with` takes a `KeySet` for rotation or
  non-Ed25519 algorithms.

### 10.3 Two keys, not one shared secret

| Value | Who holds it | Secret? |
|---|---|---|
| `signing_key` | Only the service that issues tokens (runs `login` / `refresh`) | **Yes** — never in git, never sent to a client |
| `verifying_key` | Every service that checks tokens | No — safe to embed in config |

Generate once per environment with `AuthService::generate_keypair()` (dev, staging, prod
each get their own pair). Where the app stores them is the app's decision.

### 10.4 Key rotation

Same idea as keygate's intermediate rotation, keyed by `kid`:

1. Generate a new pair with a new `signing_kid`.
2. Give verifiers the new verifying key alongside the old one; they pick by the token's
   `kid` header (`verify_with` + a `KeySet`).
3. Restart the issuer with the new `Config`.
4. After one access TTL, verifiers drop the old key.

---

## 11. Security checklist

Every PR touching auth logic should keep all of these true:

- [ ] Passwords hashed with argon2id; plaintext never stored, logged or put in errors.
- [ ] Password and OTP comparison is constant-time.
- [ ] Unknown user and wrong password are indistinguishable (error and timing).
- [ ] Refresh tokens stored only as SHA-256; raw value returned once and forgotten.
- [ ] Refresh rotation and reuse detection happen inside one transaction.
- [ ] Token verify rejects any `alg` that doesn't match the configured key, `none`, any
      HMAC alg, wrong `typ`, expired tokens, tampered header/claims/signature.
- [ ] authgate never reads env vars or files for keys; the signing key arrives only via
      `Config`, is never logged and never returned by any API.
- [ ] All randomness from `OsRng`.
- [ ] No `Debug` impl prints secret material (`Config`, keys use a redacted `Debug`).
- [ ] No private keys, `.env`, credentials or real hashes committed (CLAUDE.md).
- [ ] PLAN.md and this doc updated if the security model changed.

---

## 12. Testing

- Integration tests in `tests/` against `sqlite::memory:` via `connect_dev` — fast, no
  external services.
- Postgres run: the same tests, switched on by `AUTHGATE_TEST_PG_URL` (an admin URL such as
  `postgres://localhost/postgres`). Each test creates its own `authgate_test_<uuid>` database
  so tests never collide. They are not dropped automatically; clean up with
  `psql -Atc "select datname from pg_database where datname like 'authgate_test_%'" | xargs -n1 dropdb`.
- Pure units (`jwt`, `keys`, `refresh`, providers) tested without any database.
- Time-dependent tests pass an explicit `now` instead of sleeping.
- **Every public item has a test** (CLAUDE.md).

Minimum cases per milestone:

| Milestone | Must-have tests |
|---|---|
| M0 | register → login → verify; wrong password rejected; unknown user same error; duplicate identifier rejected; tampered header / claims / signature rejected; expired token rejected; `alg: none` and `HS256` headers rejected; wrong verifying key rejected; `connect` fails fast on a malformed signing key; `connect_dev` issues tokens that verify with `verifying_key()`; `with_*` builders take effect |
| M1 | refresh returns new pair and old refresh stops working; reusing a rotated token revokes the family; expired refresh rejected; logout revokes; logout idempotent |
| M2 | roles and perms appear in claims; union across roles; `has_permission` live check; grant to missing role errors; unassign removes from next token |
| M3 | verify and reset codes: correct code works; wrong code rejected; expired code rejected; code single-use; attempt cap; cooldown; purposes kept apart; reset revokes sessions; `Debug` redacts the code. Later: OTP challenge → login |
| M4 | lockout after N failures; lockout clears after window; success resets counter |

Commands:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
AUTHGATE_TEST_PG_URL=postgres://localhost/authgate_test cargo test
```

All four must pass before a PR is opened.

---

## 13. How to work in this repo

From [CLAUDE.md](../CLAUDE.md), condensed:

1. Branch from `release`: `feat/<name>`, `fix/<name>` or `chore/<name>`.
   Never commit to `release` directly.
2. Write code with **no comments** of any kind; explain in docs and commit messages.
3. `cargo fmt`, `cargo clippy` clean, tests for every public item.
4. Commit message format:

   ```
   feat: short lowercase imperative summary

   - what changed
   - what else changed
   - why, if it isn't obvious
   ```

5. Before merge: `git fetch && git rebase origin/release`.
6. Open a PR, merge with **Rebase and merge** only. No merge commits, no squash.
7. Delete the branch after merge. Nothing else in git.

Suggested PR sequence, one milestone per PR (or smaller):

| Branch | Contents |
|---|---|
| `feat/core-password` | M0 |
| `feat/refresh-tokens` | M1 |
| `feat/rbac` | M2 |
| `feat/otp-provider` | M3 |
| `chore/hardening` | M4 |

---

## 14. Consuming authgate from an app

```toml
[dependencies]
authgate = { git = "https://github.com/duraisamy-gokul/authgate", branch = "release" }
```

**Issuing service** (holds the DB and the private key):

```rust
let auth = AuthService::connect(Config {
    database_url: "postgres://user:pass@localhost/app".into(),
    signing_key: load_secret("auth-signing-key"),
    signing_kid: "auth-2026-12".into(),
})
.await?
.with_issuer("my-issuer")
.with_access_ttl_secs(15 * 60);

auth.create_role("editor").await?;
auth.create_permission("documents:write").await?;
auth.grant("editor", "documents:write").await?;

let user = auth.register("password", "user@example.com", "correct horse", meta, now).await?;
auth.assign_role(&user.id, "editor").await?;

let tokens = auth.login("password", "user@example.com", "correct horse", now).await?;
let tokens = auth.refresh(&tokens.refresh_token, now).await?;
auth.logout(&tokens.refresh_token).await?;
```

**Verifying service** (only the public key, no DB):

```rust
let claims = AuthService::verify(bearer_token, VERIFYING_KEY, now)?;
if !claims.has_permission("documents:write") {
    return Err(Forbidden);
}
```

**Email verification and password reset** (the app delivers the code):

```rust
use authgate::ChallengePurpose;

if let Some(challenge) = auth
    .begin_challenge(ChallengePurpose::VerifyIdentifier, "password", email, now)
    .await?
{
    mailer.send_code(&challenge.identifier, &challenge.code).await?;
}
auth.verify_identifier("password", email, &code_from_user, now).await?;
let verified = auth.is_verified("password", email).await?;

if let Some(challenge) = auth
    .begin_challenge(ChallengePurpose::ResetSecret, "password", email, now)
    .await?
{
    mailer.send_code(&challenge.identifier, &challenge.code).await?;
}
auth.reset_secret("password", email, &code_from_user, &new_password, now).await?;
```

Whether an unverified user may log in is the app's decision; call `is_verified` where it
matters.

The app is responsible for: HTTP routes, cookie/header transport, CORS, per-IP rate limits,
delivering verification and OTP codes, and loading and storing the signing key securely.

For local development: `AuthService::connect_dev("sqlite::memory:")` and read the key back
with `auth.verifying_key()`.
