# ADR-024: Syscall ABI in a Standalone Contract Crate (`cambios-abi`)

- **Status:** Accepted
- **Date:** 2026-04-26
- **Depends on:** [ADR-002](002-three-layer-enforcement-pipeline.md) (the pipeline that enforces the ABI), [ADR-022](022-wall-clock-time.md) (slot reservation discipline that depends on a stable ABI definition)
- **Related:** [ADR-023](023-audit-consumer-capability.md) (concurrent landing whose dead-code warnings on policy-service made the duplication concrete), [ADR-038](038-sandboxed-guest-processes.md) (sandboxed guests: the first binaries not built in this tree, so the first the promise in § Stability is made to)
- **Context:** Where the canonical syscall-number table lives, and why the kernel and userspace both depend on a third crate rather than embedding their own copies

## Problem

Through 2026-04, the syscall-number table was encoded in three places:

1. The kernel's `SyscallNumber` enum in `src/syscalls/mod.rs` (canonical, `repr(u64)`).
2. `user/libsys/src/lib.rs` — 37 private `const SYS_*: u64` declarations referenced by every wrapper function (`sys::audit_attach()` etc.).
3. `user/policy-service/src/main.rs` — 38 private `const SYS_*: u32` declarations used to build per-process syscall allowlists.

The userspace mirrors were maintained by hand. The comment "must match `src/syscalls/mod.rs`" was the only enforcement mechanism. Drift was inevitable and observable: when `SYS_GET_PROCESS_PRINCIPAL = 42` landed in the [ADR-023](023-audit-consumer-capability.md) chain, libsys was updated but policy-service was missed; the next `make iso` emitted **9 dead-code warnings** for constants policy-service had declared but didn't reference for any tracked process. Those warnings were the symptom; the missing entries that would have been needed for a future profile change were the latent bug.

A "compile fails if mismatched" enforcement was structurally impossible while three separate copies existed.

## Decision

Factor the syscall ABI out into a standalone `cambios-abi` crate that both the kernel and userspace depend on. The kernel re-exports the types via `pub use cambios_abi::*` so existing call sites (`use crate::syscalls::SyscallNumber`) compile unchanged; userspace crates depend on `cambios-abi` directly (libsys consumes it; libsys re-exports `SyscallNumber` so downstream user crates don't need to take a direct dep on cambios-abi).

`cambios-abi` owns:
- `pub enum SyscallNumber`: `repr(u64)`, the only definition of the enum, with `from_u64`, `requires_identity`, and the `NAMES` table that the manifest's syscall lists resolve against.
- `pub enum SyscallError`: return-code variants.
- `pub struct SyscallArgs` and `pub type SyscallResult`: the kernel's decoded argument shape and its handlers' return type. Userspace uses neither.
- The sender field of a received message: `KERNEL_ORIGIN_SENDER` and `WireSender` ([identity.md](../identity.md) § Kernel transcribes).
- The audit taxonomy, in the `audit` module: `AuditEventKind`, `AuditClass`, the flags-byte layout and `AUDIT_TAXONOMY_VERSION` ([ADR-007](007-capability-revocation-and-telemetry.md)).
- Rust types for the storage and stream syscalls ([ADR-028](028-three-storage-models.md), [ADR-029](029-posix-file-storage-model.md), [ADR-030](030-stream-cap-variant.md)): handles, rights, inode and stream records. The structs among them carry no `repr`, so they are shared source and have no byte layout a program could depend on (§ Stability, condition 2).
- Host tests beside the types: the identity gate's exempt set, every assigned syscall number and every audit discriminant held to its name (a `PINNED` table for each), the sender field's decoding, and the audit taxonomy's consistency.

## Architecture

### Why a separate crate, not a shared module

Cargo workspace mechanics: the kernel is the workspace root crate; userspace crates are workspace-excluded (different targets, different linker scripts, different toolchain configs). A shared module across that boundary requires *some* crate to own it. Embedding the ABI in `cambios` (kernel) means userspace can't consume it without depending on the kernel binary; embedding in `cambios-libsys` means the kernel depends on a userspace crate. A third crate is the only shape that lets both sides consume cleanly.

### Why permissive license (MPL-2.0)

The kernel is AGPL-3.0-or-later; libsys is MPL-2.0. AGPL → MPL consumption is one-way (an MPL contract can be consumed by AGPL code; the reverse would virally restrict). Putting the ABI under MPL-2.0 (matching libsys) preserves the option for future non-AGPL consumers — a Windows compatibility layer ([ADR-016](016-win-compat-api-ai-boundary.md)), a non-Rust ABI client (cbindgen target eventually), or a third-party user crate — to depend on the contract without inheriting AGPL terms.

### Why `no_std` + zero dependencies beyond `core`

`cambios-abi` is consumable by every CambiOS target — `x86_64-unknown-none`, `aarch64-unknown-none-softfloat` (the kernel) and `aarch64-unknown-none` (user crates; [ADR-041](041-user-fp-simd-register-state.md) § 1), `riscv64gc-unknown-none-elf`, plus the host triple `make test-user` builds for. Any non-`core` dependency would have to satisfy all of them. More importantly, the crate is a future verification target: a Kani harness proving `from_u64 ∘ as_u64 = id` is straightforward when there's nothing to mock. Adding deps now would foreclose that.

### Why workspace-excluded

`cambios-abi` is not a kernel workspace member. Mirrors the existing posture for libsys and every user crate: kernel and userspace both reference it via `path = "..."`, build it once per consumer's target, and don't pull it into `cargo build` against the kernel workspace.

## Migration

Four-commit chain on the `syscall-abi-crate` branch (each independently passes `make check-all`):

1. **Crate creation.** `cambios-abi/{Cargo.toml,src/lib.rs}` with the full type mirror. Workspace `exclude` updated. Standalone build + tests pass; nothing else uses it yet (intentional dead code for one commit, bisect-friendly).
2. **Kernel migration.** `Cargo.toml` adds the path dep; `src/syscalls/mod.rs` cuts ~590 lines and replaces them with `pub use cambios_abi::{...}`. Kernel call sites unchanged. `make stats` repointed at the new file.
3. **libsys migration.** `user/libsys/Cargo.toml` adds its first dependency (`cambios-abi`); 37 private `const SYS_*` declarations cut; every wrapper-internal `SYS_FOO` becomes `SyscallNumber::Foo as u64`; `pub use cambios_abi::SyscallNumber` re-exports the type for downstream consumers.
4. **policy-service migration.** Drops 38 private `const SYS_*: u32` plus the `_SYS_MAP_FRAMEBUFFER_KEPT` dead-code-silencing hack. `fn profile(syscalls: &[u32]) -> Profile` becomes `fn profile(syscalls: &[SyscallNumber]) -> Profile` — type-safe profile arrays. The 9 dead-code warnings vanish.

After the chain lands, the canonical ABI lives in exactly one file. Adding a new syscall touches cambios-abi (the enum variant, its `from_u64` arm, its `NAMES` row and its `PINNED` row in the tests) and downstream consumers as needed, in the order [syscall-workflow.md](../dev-notes/syscall-workflow.md) gives; the kernel re-export propagates the new variant automatically; drift is structurally impossible.

## Verification Stance

- **Coverage tests stay where the types live.** The tests on `SyscallNumber` live in cambios-abi beside it: exempt-set membership, identity-gate completeness, exempt-set size, and `all_syscall_numbers_covered`, which holds every assigned number to the name it was assigned under through a second, hand-written table (`PINNED`) and refuses any number that decodes without a row there. The sender-field and audit-taxonomy tests have been added since. `make test-user` runs them with the other host-tested crates. No test pins a byte layout yet; § Stability, condition 2 is where that becomes required.
- **Type-system enforcement.** `policy-service`'s profile arrays now type-check at compile time: `&[SyscallNumber::Write, …]` cannot accidentally include a non-syscall integer.
- **Zero `unsafe`.** `cambios-abi` has no unsafe blocks. Future Kani proofs land cleanly.

## Stability

Two things can be called stable here, and they are different promises.

- **The wire contract** is what a compiled binary depends on: a syscall's number, the registers its arguments travel in, the bytes it reads and writes, its error values, and what it does. The kernel makes this promise to binaries. A C program built against a libc port never links this crate and depends on all of it.
- **The crate's Rust API** is what a Rust source consumer depends on. The crate's version number describes this and nothing else. Every consumer today is in this repository and builds the crate by path at the kernel's commit, so the version has no reader. It stays `0.x`.

This ADR first planned to bump the crate to 1.0 at a "public-stability point" and call that the commitment. That tied the first promise to the second and named no test for either. It is withdrawn; § Divergence keeps the wording.

### What is promised today

A syscall number is in one of five states, and the state says what a call to it returns.

| State | Where it is recorded | What a call returns |
|---|---|---|
| Unassigned | nowhere | `Enosys`, to every caller, before any check |
| Reserved by an ADR | [.claude/rules/syscalls.md](../../.claude/rules/syscalls.md) § Numbers an ADR has reserved | the same |
| Retired | the comment at the enum's gap, and `RETIRED` in the crate's tests | the same, for good |
| Assigned, handler not built | the enum, and a stub in the dispatcher | `Enosys` to a caller the gates admit; `PermissionDenied` to one they refuse |
| Assigned, built | the enum | the handler's result, or `PermissionDenied` |

- **Numbers are permanent.** A number that has left the first state is never given to another syscall. `make check-adrs` holds the reservation table and the ADRs to each other, and the crate's `PINNED` table holds each assigned number to its name. The discipline is the one [ADR-022](022-wall-clock-time.md) followed when it reserved its two numbers before its code.
- **Audit kind discriminants are permanent** in the same way ([ADR-007](007-capability-revocation-and-telemetry.md)), and the audit module's own `PINNED` table holds each to its name. A kind's name may be changed, by a rename that bumps `AUDIT_TAXONOMY_VERSION`; its discriminant may not. The generated taxonomy document is not what holds them: CI checks that it matches the table, so it follows a renumbering instead of refusing it.
- **A number with no handler returns `Enosys`.** That direction is promised. What `Enosys` from a built handler means is not: handlers use it for more than one thing today, and a syscall's error values, with what each one means, are fixed when it is frozen (condition 4). `PermissionDenied` says nothing either way: the identity gate and the policy check run before the dispatcher looks for a handler, so a caller they refuse is refused the same for a built call and an unbuilt one. A program asking whether it can use a call reads both as no.

Nothing else is promised. Until a syscall is frozen, its argument shape, its byte layouts and its meaning may change, and it may be retired by vacating its number.

### Freezing

Stability is granted per item of the wire contract, not to the crate. There are three kinds of item: a syscall, the register convention every syscall uses on one architecture, and the state a guest starts in.

One rule covers all three. A frozen item is not changed in any way a binary built against it can observe. What supersedes it is added beside it, and the frozen item goes on working. What "beside it" means depends on the kind:

| Item | What is frozen | What a change requires |
|---|---|---|
| A syscall | its number, argument list, byte layouts, its error values and what each means, and what a permitted call does | a new number; the old one is not retired |
| The register convention | which register carries the number, each of the six arguments and the result, and which registers a syscall leaves as it found them | nothing replaces it in place. A syscall that needs more than six registers can carry takes a pointer to a structure. A different convention is one a binary opts into in a way a binary built against this one cannot trigger: a high bit in the number register, which returns `Enosys` today, or a choice made when the binary is loaded. This ADR does not choose the mechanism. It cannot assume a second trap instruction: RISC-V gives user mode `ecall` and nothing else to enter the kernel by |
| The initial state of a guest (ADR-038 § 6) | the registers at entry, the stack's alignment, the order of `argc`, `argv`, `envp` and the auxiliary vector, and what each auxiliary-vector tag means | a new fact is a new auxiliary-vector tag, which a program that does not know it skips. Anything else is chosen per guest in the spawn descriptor, and a guest that does not choose it starts as before. A manifest-spawned process starts on a bare stack and is not this item |

**A freeze is not a promise that a call stays permitted.** Whether a caller may make a call is decided by the enforcement pipeline ([ADR-002](002-three-layer-enforcement-pipeline.md)), per caller, at every call. Every syscall can already answer `PermissionDenied`, and a program written for CambiOS handles it. So a frozen syscall may be changed in three ways, each naming the review finding it closes:

- **It may refuse a call** the security model ([ADR-000](000-zta-and-cap.md)) does not allow, where it used to perform it. The refusal is `PermissionDenied`, with the audit record every refusal writes ([ADR-007](007-capability-revocation-and-telemetry.md)).
- **It may confer less authority by a call** than it used to. The call returns what it returned. A later call that needed the excess is refused, like any call made without authority.
- **It may reject an argument** its documented contract never allowed, with an error value the syscall already had. That is an argument error and not a refusal.

None of the three changes a layout, adds an error value, or changes the result of a well-formed call that is still permitted. Two changes of 2026 show where the line falls. `SYS_MAP_MMIO` mapping only device registers (2026-11-21) is the first kind, and `SYS_REGISTER_ENDPOINT` granting send and receive instead of every right (2026-12-15) is the second; both would have been allowed on a frozen syscall. Giving `SYS_WRITE` a fourth argument (2026-12-15) would not: the kernel reads a register that a caller built before the change never set.

An item can be frozen when all four of these hold:

1. **A test fails when it is wrong.** For a syscall: it has a handler, and a test that runs from ring 3 under QEMU calls it and fails when the result is wrong. A caller whose boot passes whatever the call returned is not that test. For the register convention and the initial state: a test of the same kind that checks every register and every stack slot the item fixes. The test runs in CI on every push, on each architecture the freeze covers, and stays for as long as the item is frozen. A freeze names its architectures: the register convention is a different item on each, and a syscall frozen on one is not thereby frozen on another. No test meets this on 2026-12-25. The tests of this kind are `user/regression-probe`'s. The boot-smoke workflow runs them nightly on all three architectures (`make run-regress`, `run-regress-aarch64`, `run-regress-riscv64`); no workflow runs them on a push, which is what the condition asks.
2. **Its bytes have one definition.** Every layout it reads or writes is a type or a constant in this crate, with a host test that pins the bytes. A layout written as offsets in the dispatcher and again in libsys has two definitions.
3. **Nothing pending changes it.** The commit that freezes it lists, in its message, every open issue labelled `review-finding` and every ADR whose status is Proposed that touches the item, and says for each why it does not change what a permitted caller observes. A list that is empty says so.
4. **The freeze is in the code.** This crate records each frozen item as far as it can be written down: for a syscall its number, name, argument list, byte layouts, and error values with what each means; for the other two, the registers and the layout. A test fails when a record changes.

What a record cannot hold is what a permitted call does. That rests on the test of condition 1 and on review of every change to a frozen syscall's handler.

### The first freeze: the guest surface

The first binaries not built in this tree at the kernel's commit are sandboxed guests ([ADR-038](038-sandboxed-guest-processes.md)). The guest surface is:

- the syscalls an in-tree host sets in a guest's `syscall_mask` (ADR-038 § 5);
- `Exit` and `Yield`, which no mask can clear;
- the register convention, on each architecture a guest runs on;
- the initial stack a guest starts on (ADR-038 § 6).

> **Deferred decision.** Which items are frozen first. **Revisit when:** ADR-038 is Accepted and its § Migration Path step 6 is on `main`: a `sandbox-host` manifest row runs an unsigned guest. The list above, read from that host's source, is then the candidate list. Each item on it is frozen when it meets the four conditions, and the items that do not are the work left before a guest built outside the tree can rely on the kernel.

**Service protocols are not on the guest surface.** A guest that talks to a service also depends on that service's message format. Freezing `Write` and `RecvMsg` freezes the transport those messages travel in and not the messages. Each protocol's stability belongs to the ADR that defines it and to its `cambios-*-proto` crate.

> **Deferred decision.** How a service protocol a guest uses is frozen. **Revisit when:** an in-tree host grants a guest a capability on a service's endpoint.

Every other syscall is called only by boot modules, which are signed into the same image as the kernel and built at its commit ([ADR-004](004-cryptographic-integrity.md), [ADR-018](018-init-process-and-boot-manifest.md)). The device syscalls that drivers use are the clearest case.

> **Deferred decision.** Whether any syscall outside the guest surface is frozen. **Revisit when:** a binary that is not a boot module of the running image calls one.

## What This Does NOT Decide

- **The ABI shape itself.** Numbers, identity gating, capability requirements, error-code semantics — all unchanged from before the refactor. This ADR is about *where* the contract lives, not *what* it says.
- **Multi-language clients.** `cambios-abi` is the cbindgen target when one is needed. No header is generated today; the crate's permissive license + lean dep tree keep that option open.

## Open Questions

1. **Kani proof crate for ABI invariants?** `from_u64 ∘ as_u64 = id` for every variant, exempt-set inclusion in the identity-gate complement, and so on. Trivial proofs against pure pattern-matching. The host tests check the same properties by enumeration today. **Revisit when:** the first syscall is frozen (§ Stability); the frozen set's round trip is then a claim with a reader outside the tree.
2. **Which types move here next?** The audit taxonomy and the sender field have moved in since this ADR was written. Still in the kernel: `Principal` (`src/ipc/mod.rs`), the `RawAuditEvent` record ([ADR-007](007-capability-revocation-and-telemetry.md)) and `ChannelRole` ([ADR-005](005-ipc-primitives-control-and-bulk.md)). Defined twice, once on each side of the boundary: the 36-byte header `RecvMsg` and `TryRecvMsg` write ahead of a payload (the dispatcher's `receive_header`, libsys's `split_received`), which matters most because a guest is likely to receive; the 36-byte member record `SYS_CLUSTER_CREATE` reads (libsys's `ClusterMember`); and `VirtioModernCaps`, a `repr(C)` struct the kernel and libsys each declare. Not a type anywhere: the descriptors `SYS_DEVICE_INFO`, `SYS_CHANNEL_INFO`, `SYS_CLUSTER_INFO`, `SYS_AUDIT_INFO` and `SYS_MAP_FRAMEBUFFER` write, which the dispatcher and libsys each spell as offsets. This list is what reading found on 2026-12-21 and is not a census; condition 2 is checked per syscall when it is frozen. The rule stays per type: what the kernel and userspace must both agree on is a candidate, and what is kernel-internal stays in the kernel. **Revisit when:** a syscall that reads or writes one of them is a candidate for freezing.

## Divergence

The body above reflects the current design. Wordings it replaced are preserved here, with the date they were replaced.

### 2026-12-21 — Stability is per item of the wire contract, and the crate's version no longer carries it (with this change)

**What changed.** The body had no decision on stability. § What This Does NOT Decide said:

> **Stability commitment.** Slots are reserved per ADR-022 discipline; that discipline now applies to cambios-abi rather than `src/syscalls/mod.rs`. Nothing about the long-term ABI commitment changes.

and Open Question 3 said:

> **Versioning and compatibility.** `cambios-abi` is at `0.1.0` today; pre-1.0 means breaking changes are allowed. When the project hits a public-stability point (post-HN, post-IIW external feedback absorbed), bump to 1.0 and commit to no-renumber, no-removal — the same discipline ADR-022 already applies to slot reservations.

Both are replaced by § Stability.

**Why.** The trigger named two events, the Internet Identity Workshop of April 2026 and the Hacker News launch of 2026-05-05. Both passed, the crate stayed at 0.1.0, and nothing was decided, because "feedback absorbed" is not something a commit can show. Read on 2026-12-21, the crate was also not what a 1.0 would have promised: 23 of its 72 syscalls returned `Enosys` and had never had a caller, the descriptor layouts were not in it, four numbers had been retired (three of them in September 2026), and the meaning of a message's `from` field had changed six days earlier. No test held a number to its name: with the `from_u64` arms for `Write` and `Read` exchanged, every test in the crate passed, and so it did with two audit kinds' discriminants exchanged. A crate version was the wrong carrier in any case: the first outside consumers are guests that never link the crate.

### 2026-12-21 — The list of what the crate owns (with this change)

**What changed.** § Decision listed `SyscallNumber` ("full mirror of the kernel-side enum, with `from_u64` and `requires_identity` impls"), `SyscallError`, `SyscallArgs`, `SyscallResult` and "the four ABI tests", one of them a "full `from_u64` round-trip". The kernel-side enum it mirrored was deleted by the migration this ADR describes. Since then the crate gained the `NAMES` table, the sender field, the audit taxonomy and the storage and stream types. The round-trip test checked that each number decoded and never compared the result back; it does since the `PINNED` table. § Verification Stance named `cargo test --target x86_64-apple-darwin` and a kernel test count; the tests now run under `make test-user`.

### 2026-12-25 — The regression probe runs nightly on three architectures (with this change)

**What changed.** § Freezing, condition 1, ended:

> No test meets this on 2026-12-21. The tests of this kind are `user/regression-probe`'s, which `make run-regress` runs on x86_64 alone and no workflow runs.

The boot-smoke workflow now runs the probe nightly on x86_64, aarch64 and riscv64, the last two through `make run-regress-aarch64` and `make run-regress-riscv64`. The condition is unchanged and still unmet: it asks for a run on every push.
