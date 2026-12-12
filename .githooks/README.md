# Git hooks

`pre-commit` runs `cargo fmt --check` and `cargo clippy -D warnings` before each commit, so
nothing unformatted or lint-dirty gets committed. It is skipped automatically when the tree
has no `Cargo.toml`.

Enable it once per clone:

```
git config core.hooksPath .githooks
```

Caveat: if your machine already sets a **global** `core.hooksPath` (for example an
organisation security hook), the command above overrides it for this repo and that global
hook will no longer run here. On such a machine, enable this only if you understand that
trade-off.
