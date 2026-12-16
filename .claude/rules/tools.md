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

What the hooks require of a commit is stated in the root [CLAUDE.md](../../CLAUDE.md) Commit Cadence, because it binds every Claude-authored commit whichever files it touches. The mechanics:

```bash
# Commit-msg hooks:
# 1. H1 (2026-04-23): `Staged files:` block must match `git diff --cached
#    --name-only`. Applies to any commit with a Co-Authored-By trailer,
#    whatever it names (2026-12-01; it matched a list of agent names
#    before, and an unlisted agent skipped it). Script:
#    tools/check-claude-staged-files.py; the trailer rule is
#    tools/_agent.py, tests tools/test_agent.py.
# 2. Sticky preflight (2026-04-25; Claude-authored commits only, because
#    it reads Claude Code's session state): rejects commits that stage a file
#    which was already dirty at the start of the current Claude session
#    AND was never preflighted. Catches the 6th-recurrence shape that H1
#    misses (within-file sweeps). State is keyed by the conversation's
#    id (tools/claude_session.py): Claude Code's CLAUDE_CODE_SESSION_ID
#    inside the conversation; a commit run in a terminal names it as
#    `CLAUDE_PREFLIGHT_SESSION=<id> git commit ...` (2026-11-29).
#    Warn-but-pass when no id is set.
#    The state lives in the git directory of the checkout that holds
#    the file, so a commit in a linked worktree is checked against that
#    worktree (2026-11-29). Only a preflight given a relative path
#    counts; the PreToolUse hook's absolute-path calls do not.
#    Script: tools/check-preflight-discipline.py.
# Pre-push hook (Claude-authored commits only: it reads the edit log
# Claude Code's PostToolUse hook writes, which no other agent writes):
# 3. Edit-window gate (2026-04-25): rejects pushes whose Claude-authored
#    commits modify files no Claude session ever touched via Edit/Write/
#    NotebookEdit. Defense-in-depth on top of (2); catches anything that
#    bypassed commit-msg via `--no-verify`. Requires the PostToolUse hook
#    in .claude/settings.local.json (calls tools/log-claude-edit.py),
#    which logs under the conversation's id. Warn-but-pass without an
#    edit log.
#    The log lives in the git directory every worktree shares, with
#    paths relative to the checkout that holds each file, so a push
#    from a linked worktree is checked too (2026-11-29). A worktree
#    runs the hook scripts its own branch checks out.
#    Checks only commits neither origin nor the destination remote
#    already has, so a commit only the sandbox exchange has is checked
#    when it is pushed to origin (2026-11-29). A file missing from the
#    log also passes when a commit origin or the destination already
#    has changed it identically (per-file patch-id, whitespace kept): a
#    rebase or cherry-pick of published work. A change only on another
#    remote, or binary, does not.
#    When the remote's tip is a commit this clone lacks (someone pushed
#    since the last fetch), the gate says so and checks every pushed
#    commit no trusted remote has; git then refuses the push itself
#    (2026-12-15; it was a traceback before).
#    Don't re-touch a file just to create a log entry; that is a human's
#    call.
#    One derived-file case is accepted (2026-11-22): a Cargo.lock that
#    cargo regenerated, when its sibling Cargo.toml changed in the same
#    commit and is in the edit log, and only path-package lines changed.
#    A `source =` / `checksum =` line (registry or git dependency) is
#    still refused. Each acceptance prints a NOTICE. Tests: make test-tools.
#    Deleting a file (2026-12-15): Edit and Write cannot delete, so a
#    session deletes with `make claude-rm FILE=<path>` (a file, or a
#    directory of tracked files), which runs `git rm` and writes a
#    `deleted` record to the same log. That record passes the path only
#    in a commit that deletes it; a commit that changes the path, or
#    writes it back, still needs an edit. A deletion made with `git rm`
#    alone is refused unless some session once edited the file.
#    Scripts: tools/log-claude-edit.py + tools/claude-rm.py +
#    tools/check-edit-window.py.
# All run automatically when installed via `make install-hooks`.
```

## Standalone builds, dev-PIV builds, ELF signing

```bash
# Standalone builds
make fs-service                  # user/fs-service — separate crate, uses CARGO_ENCODED_RUSTFLAGS to override parent .cargo/config.toml
make sign-tool                   # tools/sign-elf — host-side tool, built for the detected host triple
make manifest                    # ADR-018: emit manifest.bin from manifest.toml via tools/build-manifest (`--arch x86_64 --profile default`; manifest-aarch64 / manifest-riscv64 for the other arches), sign with sign-elf. What the manifest governs: platform-gotchas.md, first entry. A dependant can name a role by endpoint (`depends_on_endpoints = [27]`); build-manifest resolves it to the one kept owner per arch/profile, so the wire blob is always plain name deps.
make init                        # user/init — PID 1 supervisor (init-aarch64 / init-riscv64 for other arches); host tests: `make host-test-user-init`
make gen-bootstrap-key           # tools/gen-bootstrap-key — derives dev Ed25519+X25519 keys from a persistent per-developer seed at tools/gen-bootstrap-key/.dev-seed.bin (gitignored); writes dev_bootstrap_pubkey.bin (workspace root) + dev_slot_9c_seed.bin (workspace root, for sign-elf via SIGN_MODE=dev-piv) + user/key-store-service/dev_piv_secret.bin. Idempotent; required before any `--features dev-piv` build (kernel + key-store-service must both be built with this feature for SwPivBackend's pubkey to match the kernel-baked bootstrap pubkey).
make format-volume               # tools/format-volume — host tool that writes a fresh signed ADR-032 volume header to a raw disk image. Run as `$(make -s print-FORMAT_VOLUME) <disk-image>`. Requires gen-bootstrap-key to have run first. The header pairs with the dev_bootstrap_pubkey.bin baked into the kernel under `--features dev-piv`; fde-mount reads + verifies + unwraps the master key at boot. Stream A A-v.e.

# Dev-PIV feature builds (Stream A; ADR-032 Migration Path step 2)
make kernel-dev-piv              # kernel built with --features dev-piv (replaces baked bootstrap pubkey with the dev one)
make key-store-service-dev-piv   # key-store-service built with --features dev-piv (loads SwPivBackend with the DPIV's slot-9C/9D keys)
make iso-dev-piv                 # Re-assembles the ISO with dev-piv kernel + key-store binaries (uses --assume-old + SIGN_MODE=dev-piv so sign-elf signs with the slot-9C seed the dev-piv kernel accepts)
make run-quiet-dev-piv           # Formats cambios-disk.img with a fresh signed FDE header + boots under iso-dev-piv. Stream A A-v.d end-to-end smoke test.
# Manual: cargo build --target x86_64-unknown-none --release --features dev-piv (kernel) + CARGO_ENCODED_RUSTFLAGS=... cargo build --release --features dev-piv inside user/key-store-service/

# ELF signing (produces ARCSIG trailer). The tool is built under its host triple; `make -s print-SIGN_ELF` prints the path.
$(make -s print-SIGN_ELF) <elf-file>                                    # YubiKey (default)
$(make -s print-SIGN_ELF) --seed <hex> <elf-file>                       # seed (CI/test)
$(make -s print-SIGN_ELF) --export-pubkey bootstrap_pubkey.bin          # one-time setup
$(make -s print-SIGN_ELF) --print-pubkey
```

## tools/sign-elf

- **`tools/sign-elf/`** — host-side Ed25519 ELF signer (YubiKey or seed), produces the ARCSIG trailer. Built for the host (`host-tuple` in its `.cargo/config.toml`).
