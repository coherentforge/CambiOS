---
paths:
  - "tools/sign-elf/**"
  - "tools/build-manifest/**"
  - "tools/gen-bootstrap-key/**"
  - "tools/format-volume/**"
  - "tools/check-claude-staged-files.py"
  - "tools/check-preflight-discipline.py"
  - "tools/log-claude-edit.py"
  - "tools/check-edit-window.py"
  - "tools/claude-rm.py"
  - ".githooks/**"
  - "user/key-store-service/**"
  - "user/fde-mount/**"
  - "user/libsys/src/vault.rs"
  - "manifest.toml"
---

# Hooks, host tools and signing

## Git hooks

What the hooks require of a commit is stated in the root [CLAUDE.md](../../CLAUDE.md) Commit Cadence, because it binds every Claude-authored commit whichever files it touches. How each hook decides is the header of its script: `tools/check-claude-staged-files.py` (the `Staged files:` block), `tools/check-preflight-discipline.py` (the sticky preflight), `tools/check-edit-window.py` (the pre-push edit-window gate), `tools/log-claude-edit.py` and `tools/claude-rm.py` (what writes the edit log that gate reads). `make install-hooks` installs them; their tests run under `make test-tools`.

What a session does because of them:

- Preflight a file by its relative path. A preflight given an absolute path does not count.
- A commit run in a terminal names the conversation, `CLAUDE_PREFLIGHT_SESSION=<id> git commit …`. With no id the preflight gate warns and passes.
- Change a committed file with Edit, Write or NotebookEdit: the pre-push gate reads the log those tools write. Don't re-touch a file just to create a log entry; that is a human's call.
- Delete with `make claude-rm FILE=<path>`. A deletion made with `git rm` alone is refused unless some session once edited the file.
- A `Cargo.lock` that cargo regenerated needs no edit of its own when its sibling `Cargo.toml` changed in the same commit and is in the edit log, and only path-package lines changed.
- A linked worktree runs the hook scripts its own branch checks out, and is checked against its own state.

## Keys and signing

The build, manifest, dev-PIV and signing targets are in the [Makefile](../../Makefile); the key story is [identity.md](../../docs/identity.md) § The Bootstrap Principal. What binds a change here:

- **No key is committed.** The bootstrap public key, the signing seed and the dev-PIV bundle are generated per checkout and gitignored; `make check-tracked-keys` (CI, hook) fails on a tracked one.
- **The kernel trusts the key the same build signs with.** `make bootstrap-key` is a prerequisite of every kernel build and every signing step; a bare `cargo build` for a kernel target without `bootstrap_pubkey.bin` stops in `build.rs`.
- **`SIGN_MODE`** is `software` (the default: this checkout's generated key) or `yubikey`. The dev-PIV targets run under `software`, because the dev-PIV bundle holds that key.
- **Signing by hand:** `$(make -s print-SIGN_ELF) --seed-file bootstrap_signing_seed.bin <elf-file>`. With no seed argument the tool signs with the YubiKey. `--seed <hex>` puts the seed in the process list.
- **User crates build standalone:** the Makefile's user-crate rule passes `CARGO_ENCODED_RUSTFLAGS`, which replaces the flags of the parent `.cargo/config.toml`.
