# Releasing to crates.io

Every crate in this family (keygate, authgate, tracklink, and any future ones) is built and
published by **GitHub Actions**. The same workflow
([.github/workflows/ci.yml](.github/workflows/ci.yml)) drops into each repo unchanged — it
reads the crate name and version from `Cargo.toml`.

## CI on every branch

Every push and pull request runs the full check suite: `cargo fmt --check`, `cargo check`,
`cargo clippy -D warnings`, `cargo build`, and `cargo test`. The cargo steps run on any
branch that actually contains the crate (a `Cargo.toml`); a docs-only branch passes
trivially, so the workflow is safe to land before the code does.

## Release: version-change gate

A release happens only when the version changes.

- Bump `version` in `Cargo.toml` in your PR, and merge to `release` (branch → rebase →
  **Rebase and merge**, one commit per PR).
- On a push to `release`, after the checks pass, the workflow:
  1. reads the version from `Cargo.toml`,
  2. asks crates.io whether that version already exists,
  3. if it is **new** → publishes, then pushes a lightweight `vX.Y.Z` tag,
  4. if it **already exists** → does nothing.

Versions on crates.io are immutable, so the gate stops the workflow ever trying to
republish an existing version.

## Authentication: Trusted Publishing (no token)

Publishing uses crates.io **Trusted Publishing** over GitHub's OIDC — there is **no API
token stored anywhere**. The workflow requests a short-lived token at run time with
`rust-lang/crates-io-auth-action`, which needs `permissions: id-token: write` (already set
in the workflow).

One-time setup per crate, on crates.io:

- The **first ever publish of a new crate** cannot use trusted publishing, because the
  trusted-publisher config lives on the crate and the crate does not exist yet. Do that
  first publish once from your machine — `cargo login` then `cargo publish` — which claims
  the name and creates the crate.
- Then open the crate on crates.io → **Settings → Trusted Publishing → Add** and enter:
  repository `duraisamy-gokul/<crate>`, workflow `ci.yml` (environment optional).
- From then on every release is published by Actions with no token.

If crates.io offers a pending/pre-configured trusted publisher for a not-yet-existing crate,
you can set that up first and let Actions do even the first publish.

## Tagging

The workflow pushes the `vX.Y.Z` tag using the built-in `GITHUB_TOKEN` (needs
`permissions: contents: write`, already set). No SSH key or secret required.

## Secrets

With trusted publishing there are **no repository secrets to add**. (If you ever switch to a
token instead, add it as the repo secret `CARGO_REGISTRY_TOKEN` under
**Settings → Secrets and variables → Actions**.)

## Dependency order (once crates depend on each other)

crates.io needs published **version** dependencies, not git/path ones — switch the
dependency in `Cargo.toml` from `{ git = "..." }` to `"x.y"` before publishing, and publish
the dependency crate first.

## What the workflow does NOT do

- It never bumps the version for you — that is your decision in the PR.
- It never merges anything.
- It never force-pushes or deletes tags.
