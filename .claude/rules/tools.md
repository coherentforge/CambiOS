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
make gen-bootstrap-key           # tools/gen-bootstrap-key — this checkout's bootstrap key (identity.md § The Bootstrap Principal). From a seed at tools/gen-bootstrap-key/.dev-seed.bin (made on first run) it writes bootstrap_pubkey.bin (the public key the kernel compiles in and trusts), bootstrap_signing_seed.bin (the build signs with it) and user/key-store-service/dev_piv_secret.bin (SwPivBackend's keys; its slot-9C key is the bootstrap key). All gitignored, secrets mode 0600; a file whose bytes would not change is left alone, so the kernel does not rebuild.
make bootstrap-key               # the trust root for the current SIGN_MODE: gen-bootstrap-key under `software` (the default), the YubiKey's exported signing pubkey under `yubikey`. A prerequisite of every kernel build (kernel, kernel-aarch64, kernel-riscv64, check-*, check-clippy-*) and every manifest signing; a bare `cargo build` for a kernel target without bootstrap_pubkey.bin stops in build.rs with this advice. No key is committed: `make check-tracked-keys` (CI, hook).
make format-volume               # tools/format-volume — host tool that writes a fresh signed ADR-032 volume header to a raw disk image. Run as `$(make -s print-FORMAT_VOLUME) <disk-image>`. Requires gen-bootstrap-key to have run first. The header is signed with the dev-PIV bundle's slot-9C key, the bootstrap key every kernel built under SIGN_MODE=software trusts; fde-mount reads + verifies + unwraps the master key at boot. Stream A A-v.e.

# Dev-PIV builds (Stream A; ADR-032 Migration Path step 2)
make key-store-service-dev-piv   # key-store-service built with --features dev-piv (loads SwPivBackend with the DPIV's slot-9C/9D keys)
make iso-dev-piv                 # Re-assembles the ISO with the dev-piv key-store binary (uses --assume-old, and SIGN_MODE=software: the bundle holds that key)
make run-quiet-dev-piv           # Formats cambios-disk.img with a fresh signed FDE header + boots under iso-dev-piv. Stream A A-v.d end-to-end smoke test.
# Manual: make gen-bootstrap-key, then CARGO_ENCODED_RUSTFLAGS=... cargo build --release --features dev-piv inside user/key-store-service/

# ELF signing (produces ARCSIG trailer). The tool is built under its host triple; `make -s print-SIGN_ELF` prints the path.
$(make -s print-SIGN_ELF) --seed-file bootstrap_signing_seed.bin <elf-file>   # what SIGN_MODE=software runs (the file: 32 raw bytes or 64 hex chars)
$(make -s print-SIGN_ELF) <elf-file>                                    # YubiKey (the tool's default with no seed; SIGN_MODE=yubikey)
$(make -s print-SIGN_ELF) --seed <hex> <elf-file>                       # seed on the command line (visible in the process list)
$(make -s print-SIGN_ELF) --export-pubkey <path>                        # CKEY v1 pubkey file of the signing source
$(make -s print-SIGN_ELF) --print-pubkey
```

## tools/sign-elf

- **`tools/sign-elf/`** — host-side Ed25519 ELF signer (YubiKey or seed), produces the ARCSIG trailer. Built for the host (`host-tuple` in its `.cargo/config.toml`).
