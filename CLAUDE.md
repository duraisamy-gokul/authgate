# CLAUDE.md

Rules for anyone (human or AI) working in this repository.

## Project

`authgate` is a reusable **authentication + RBAC** library crate for Rust. Email+password
to start, but behind a **pluggable provider trait** so OTP, email-link, eKYC and other
methods plug in without touching the core. It issues **Ed25519-signed tokens** that any
service can verify with just the public key, and ships a roles/permissions model with a
simple check API. Storage is sqlx (Postgres or SQLite).

It is the auth counterpart to [keygate](https://github.com/duraisamy-gokul/key-gate) and
is meant to be reused across projects, so **nothing in here is app-specific** — no product
names, no business logic. See [docs/PLAN.md](docs/PLAN.md) for the design.

## Security rules (read first)

- **No secrets in the repo, ever.** No private signing keys, no `.env`, no real
  credentials, no password hashes from real users. The consuming app generates and holds
  the signing key; authgate only verifies with the public key.
- **Passwords are hashed with argon2id** — never stored or logged in plaintext.
- **The signing key is asymmetric (Ed25519).** authgate signs; other services verify with
  the public key. The private key never ships to a client.
- Keep the security model in sync with [docs/PLAN.md](docs/PLAN.md).

## Code style

- **No comments in the codebase.** Write code that explains itself through clear names and
  structure. This covers all source: `//`, `///`, `//!`, `/* */`. Keep prose in docs and
  commit messages, not in code.
- Rust: run `cargo fmt` and `cargo clippy` clean. Every public item is tested.

## Branching

- `release` is the release branch.
- **Never commit or push directly to `release`.** Every change goes through a branch and a
  pull request.
- Branch names: `feat/<short-name>`, `fix/<short-name>`, `chore/<short-name>`.
- Before merging, rebase the branch onto the latest `release` (`git fetch && git rebase origin/release`).
- Merge only with **Rebase and merge**. No merge commits and no squash merges, so history
  stays linear.
- **Keep git clean. The whole workflow is: branch from `release` → rebase onto `release` →
  Rebase and merge to `release`. Nothing else.** No stray branches, no extra git commands.
- **One branch, one PR, one commit.** Squash your work so each PR merges to `release` as a
  single commit — never more than one commit per branch.
- **One PR, one scope.** A branch/PR addresses a single concern — don't bundle unrelated
  changes together. Separate concerns go in separate PRs.

## Commit messages

Use exactly this format: a summary line, a blank line, then a `-` bullet for each change.

```
feat: short summary of the change

- what changed
- what else changed
- why, if it isn't obvious
```

- Keep the summary line lowercase, imperative, under about 60 characters.
- One bullet per meaningful change.

## Publishing

- Consumed by other projects as a **git dependency** while the API settles:
  `authgate = { git = "https://github.com/duraisamy-gokul/authgate", branch = "release" }`.
- `cargo publish` to crates.io only once the API is stable — a published version is
  permanent (yank, never delete). The name `authgate` is reserved/free on crates.io.
