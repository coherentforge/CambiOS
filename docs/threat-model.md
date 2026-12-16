<!--
doc_type: implementation_reference
owns: adversarial threat ledger — known penetration paths, severity, mitigations, revisit triggers
last_synced_to_code: 2026-04-23 (initial)
authoritative_for: ranked adversarial attack surfaces against CambiOS, what each one needs to become exploitable, and what observable trigger should cause it to be re-audited
-->

# CambiOS Adversarial Threat Model

Companion to [SECURITY.md](SECURITY.md), which describes *posture* and *enforcement points*. This document describes *attacks* — ranked by yield against CambiOS as it exists today, with current mitigations and the observable trigger that should cause each to be re-audited.

A threat listed here is not a bug report. Some are live (exploitable today), some are latent (need future code to become live), some are out-of-scope-today (depend on environmental assumptions that haven't been resolved, e.g. physical access on bare metal). The ledger's purpose is twofold:

1. **No threat gets forgotten.** When something is mitigated or deleted, the entry moves to `Status: Mitigated` / `Removed`, it does not disappear.
2. **External review has a starting point.** Post-HN, this is the document a security researcher reads first to understand what has and has not been audited.

## Severity legend

- **Critical** — achieves kernel-mode code execution, or exfiltrates the bootstrap Principal, or bypasses the capability check.
- **High** — elevates one user-space process to privileges it was not granted; leaks another process's data.
- **Medium** — denial-of-service, denial-of-audit, information leak that does not directly elevate.
- **Low** — latent hazard; no current exploit, but the invariant is weaker than the code reads.

## Status legend

- **Live** — exploitable today given the stated attacker capability.
- **Latent** — no current exploit path; becomes live if future code crosses a named boundary.
- **Mitigated** — defense-in-depth reduces severity; primary defense still applies.
- **Out-of-scope-today** — depends on an environmental assumption that hasn't been resolved (physical access, external CI, etc.).
- **Dead-code** — associated code path is unreachable; deletion tracked separately.

Each entry carries a `Revisit when:` line naming an **observable trigger** (per Dev Convention 9). "Eventually" / "when that matters" is not a valid trigger.

---

## T-1 — Build-time supply chain

**Threat.** A poisoned Cargo dependency (direct or transitive) runs arbitrary code in `build.rs` or a proc macro on the developer host during `cargo build --target x86_64-unknown-none`. The compromised kernel image is then handed to `sign-elf`, which signs whatever bytes it receives. ARCSIG verification in the kernel passes because the signature is over the compromised bytes.

**Why it matters for CambiOS.** The verification story ends at the Rust source. Build scripts are not sandboxed by the kernel target triple — they run as the developer's user on the developer's macOS host, with full FS access. The signing key signs hashes, not intent; the signed-ELF chain of trust is only as strong as the host that produced the hash. Under the default `SIGN_MODE=software` the signing secret is a file in the checkout (`bootstrap_signing_seed.bin`, readable only by its owner), so a compromise of the build host's user takes the key as well as the hash; `SIGN_MODE=yubikey` keeps the key off the host, not the hash.

**Current mitigation.** Solo author with an auditable tree. No known poisoned deps. Formal verification (future) would not catch this — it verifies the written source, not the built artifact. **2026-04-25:** added `tools/check-lockfile-additions.py` + `.githooks/pre-commit` invocation + `make check-lockfile` (advisory, exit 0 always). Every commit that stages `Cargo.lock` prints added/removed `(crate, version)` pairs to stderr so the committer sees the supply-chain delta at the moment it enters the tree. This is *visibility*, not enforcement — legitimate `cargo update` and intentional new deps still flow.

**Gap.** Visibility gate doesn't block — a fast-moving solo author can still merge a poisoned PR without reading the stderr. No reproducible-build check. No `cargo-vet` / `cargo-crev` per-(crate, version) audit state. No host hardening discipline documented.

**Severity.** Critical. **Status.** Live (now with visibility advisory; structural mitigation deferred).

**Revisit when:** first external contributor lands a PR that touches `Cargo.toml` or `Cargo.lock`; or when CI infrastructure (GitHub Actions, etc.) gains the ability to run `cargo build` on fork PRs. At that trigger, layer in `cargo-vet` initialization (seed `supply-chain/audits.toml` from the current lockfile) and tighten the lint to a hard block on un-vetted additions.

---

## T-2 — Pre-kernel attacker on boot media

**Threat.** An adversary with brief physical access to a bare-metal CambiOS install (evil maid), or with pre-boot malware persistence, modifies the Limine config or the kernel ELF on the boot partition. The modified kernel boots, ARCSIG verification is irrelevant because *the verifier is the kernel itself* and no measurement exists below the kernel.

**Why it matters for CambiOS.** The project's identity model anchors at the bootstrap Principal, whose public key is compiled into the very kernel it is meant to vouch for. Nothing in firmware measures the kernel before it runs. On QEMU this is abstract. On real hardware it's physical reality.

**Current mitigation.** None on bare metal. UEFI image validates in QEMU; bare-metal boot pending.

**Gap.** Secure Boot / TPM measured-boot integration not decided. Firmware-level anchor does not exist.

**Severity.** Critical (attacker with physical access). **Status.** Out-of-scope-today pending the bare-metal boot story; Live the moment physical deployment begins without a firmware anchor.

**Revisit when:** the bare-metal target and its boot anchor (Secure Boot, TPM, or `docs/camBIOS.md` per project memory `cambios_firmware`) are chosen.

---

## T-3 — Bootstrap Principal as kernel-held secret

**Threat.** The bootstrap Principal is the most privileged identity in the running system — it can `bind_principal`, `claim_bootstrap_key`, `audit_attach`, `channel_revoke`, and perform early `revoke_capability`. If the bootstrap *secret key* ever lands in kernel memory, any info-leak primitive elsewhere in the kernel exfiltrates the crown jewel.

**Why it matters for CambiOS.** The identity story's entire weight sits on this key. "Frame-A" identity (project memory: `frame_b_identity`) treated the kernel as a Principal; "Frame-B" reframes the kernel as an arbiter. Until the Frame-B rewrite lands, the Frame-A code paths are vestigial but still shaped like real attack surface.

**Current mitigation.** `BootstrapSecretKey::store()` is never called anywhere in the tree (see [F2](#f2--dead-bootstrap-claim-syscall) below). `SYS_CLAIM_BOOTSTRAP_KEY` therefore always returns `PermissionDenied`. The "key in kernel memory" threat is *not live* because the key is never there. But the mechanism remains shaped for a key that no longer exists in the design.

**Gap.** Dead code occupying a syscall number and an API-visible concept. Frame-B identity rewrite pending — until it lands, the Frame-A-shaped surface is bait for a future contributor who "fixes" the dead path by reviving it.

**Severity.** High (if revived without Frame-B). **Status.** Dead-code.

**Revisit when:** Frame-B identity rewrite lands (project memory: `frame_b_identity`); or someone proposes restoring `BootstrapSecretKey::store()`.

---

## T-4 — `unsafe` in syscall entry/exit and context switch

**Threat.** A mismatch between the syscall-entry stack swap and the timer-ISR / `yield_save_and_switch` save-context paths corrupts `SavedContext` or leaves the kernel `RSP` pointing at attacker-influenced memory. Result: kernel-mode RIP control at the next return — full compromise, no capability check ever runs.

**Why it matters for CambiOS.** These `unsafe` blocks are irreducible (the hardware semantics require raw asm). They are also the blocks where a bug is invisible in SAFETY comments — the invariant lives in the *agreement* between two separate asm paths (syscall vs. ISR vs. voluntary yield) that must produce bit-identical frames. x86_64 `syscall_entry` / AArch64 SPSel toggle / RISC-V S-mode trap are the three hot sites.

**Current mitigation.** SAFETY comments + host-side layout tests on `SavedContext`. Tri-arch build gate (`make check-all`) catches compile-time frame mismatches. `PerCpu.kernel_rsp0` updated on every context switch. On x86_64 every interrupt and exception enters through one common trap entry and every saved context is resumed through one common exit ([ADR-040](adr/040-trap-entry-discipline.md) § 3), so two paths build a `SavedContext` (the trap entry and `yield_save_and_switch`'s synthetic frame) where there were three stubs and about thirty compiler-generated prologues; the slot offsets both depend on and the 16-byte frame size are compile-time assertions in `arch/x86_64/mod.rs`. `syscall_entry` keeps its own frame. The per-CPU anchor those paths find the kernel stack through is no longer writable from ring 3: the kernel's GS base lives in `IA32_KERNEL_GS_BASE` while a program runs, and `swapgs` at every ring-3 boundary brings it back ([ADR-040](adr/040-trap-entry-discipline.md) § 2; NMI, #DF and #MC decide from the GS base itself). Before that, one `mov gs` from ring 3 moved the kernel's per-CPU block to address 0 for the next syscall or interrupt on that CPU, and the syscall entry takes its stack pointer from that block. On riscv64 the anchor is `sscratch`, which U-mode cannot read or write: the user-entry path reads the program's `tp` out of it and writes 0 back in one instruction, one store after entry and before it touches any stack; every return to S-mode keeps the hart's own `tp` instead of a frame's copy; and the trap handler halts with a typed report if the branch the vector took disagrees with the frame's `sstatus.SPP` ([ADR-040](adr/040-trap-entry-discipline.md) § 9). Before that, the kernel ran with `sscratch` holding the program's `tp` after every entry from U-mode, and the next trap it took in S-mode (a timer tick during a fault reap, or after a switch into a context saved in S-mode) used that value as its per-CPU pointer and stack source. On aarch64 two further assembly routines sit beside the context paths since 2026-11-29: `fpsimd_save` and `fpsimd_restore` ([ADR-041](adr/041-user-fp-simd-register-state.md) § 3), the only FP/SIMD instructions the kernel binary may contain (`make check-aarch64-fpsimd` names exactly them). Neither builds or reads a `SavedContext`; the save runs inside the scheduler's critical section from the portable hint builder, the restore where the hint is applied, and their contract (a 16-byte-aligned 528-byte area, interrupts masked, the calling CPU the slot's sole accessor at that moment) is the SAFETY comment on each call. Every return to EL0 checks the CPU's recorded owner against the task being resumed.

**Gap.** No formal proof that the three save paths produce identical frames. No Kani harness on context switch. The "three sites must agree" invariant is enforced by human discipline, not the type system.

**Severity.** Critical. **Status.** Mitigated (no known exploit), Live for a future regression.

**Revisit when:** a context-switch Kani proof crate lands (mirror the `capability-proofs` crate shape from prompt-shaping changelog 2026-04-21); or any of the three arch backends grows a fourth save path; or x86_64 gains its FP area (ADR-041 step 4), which adds the same two routines there.

---

## T-5 — ELF loader permission-merge

**Threat.** Two `PT_LOAD` segments in a signed ELF share a page with different permissions (e.g. `.text` RX + `.got`/`.data` RW). The loader uses the first segment's permissions for the shared page. A carefully laid-out ELF gets a page mapped more permissively than the author intended — specifically, an RW page where an RX page was expected, or vice versa, producing a W^X violation that survives signature verification.

**Why it matters for CambiOS.** The signature covers the bytes, not the layout semantics. A self-signed binary that crafts a tail-sharing layout defeats the W^X invariant the rest of the system assumes. Attacker then has a legitimate code-signing primitive via ordinary `ObjPutSigned` flows.

**Current mitigation.** Loader-side rejection landed 2026-04-25: `DefaultVerifier` now rejects any pair of `PT_LOAD` segments whose page-aligned ranges overlap with conflicting permissions (`DenyReason::PagePermConflict`). A signed binary that tail-shares a 4 KiB page across an RX and RW segment fails verification before any frame is allocated. User-space linker scripts continue to use `ALIGN(4096)` before `.data` as build-time hygiene; the loader check is the structural backstop signed binaries can't bypass.

**Gap.** None known.

**Severity.** High. **Status.** Mitigated.

**Revisit when:** a signed-binary toolchain ever needs to legitimately tail-share a page across different perms (extremely unlikely — would defeat W^X by design).

---

## T-6 — Syscall user-pointer double-fetch

**Threat family.** A syscall handler reads user memory once to validate/parse, then reads the same (or derived) user memory again to act. A concurrent thread in the same process swaps the page between reads. Kernel validates one value and acts on a different one.

**Why it matters for CambiOS.** User pointers are page-walked and copied through the HHDM, not through a hardware-atomic path. SMAP is on where the CPU reports it ([ADR-040](adr/040-trap-entry-discipline.md) § 6), but it does not apply here: the HHDM is a kernel mapping. The kernel's guarantees about what it "read" are only as strong as its discipline about re-reading.

**Current mitigation.** ADR-020 typed slices (`UserReadSlice` / `UserWriteSlice`) force a validate-once / read-into-kernel-buffer-once shape. Audited 2026-04-23: every handler in `src/syscalls/dispatcher.rs` that touches user memory reads into a kernel `kbuf` and makes all downstream decisions from `kbuf`. `dispatch()` resolves `caller_principal` once from `CAPABILITY_MANAGER`, not user memory. `SyscallArgs` is a by-value register snapshot — no back-channel through arg accessors.

**Gap.** The family-level invariant is discipline, not the type system. A future handler that acts on a derived user pointer (reads a header, extracts a pointer field, re-validates) reintroduces the hazard. Two sub-findings below.

**Severity.** Medium (family). **Status.** Mitigated for current handlers; Latent for future handlers.

**Revisit when:** any new handler reads a user buffer and then validates a *second* user address whose value was derived from the first read; or when `UserReadSlice::read_into` is called more than once on the same slice.

### F1 — Intra-`read_into` cross-page TOCTOU

**Threat.** `copy_from_user_pages` at [user_slice.rs:91-131](user_slice.rs) walks pages in a loop: `translate(vaddr_n)` then `read_phys(...)` per page. The loop is not atomic across pages. A multithreaded caller unmaps+remaps page N+1 between the N-th and (N+1)-th iterations. Kernel's `kbuf` ends up mixed from two timelines of the caller's memory.

**Why it matters.** The invariant "`kbuf` is a faithful point-in-time snapshot of caller memory" is false today. No current handler is exploitable because nobody acts on *derived pointers* inside `kbuf`; `handle_obj_put_signed` verifies the signature over the same `kbuf` it stores, so intra-read inconsistency costs the attacker a valid signature rather than earning them anything.

**Current mitigation.** None beyond the `kbuf`-is-consistent-with-itself-not-with-reality shape.

**Gap.** A future handler that reads a header containing a pointer, then validates and reads from that pointer, would be vulnerable. There is no lint for this.

**Fix menu, cheap → expensive.** (a) Document `kbuf` as non-atomic with respect to caller memory; callers must not trust cross-page consistency for security decisions. (b) Hold the process's VMA lock for the duration of the read (new lock-order position). (c) Page-pin the entire range via refcount. Near-term answer is (a).

**Severity.** Low. **Status.** Latent.

**Revisit when:** a new handler reads `> 4096 / PAGE_SIZE` pages of user memory in one call and acts on a pointer field inside the read.

### F3 — Pre-validate u64 arithmetic

**Threat.** Several handlers compute `user_addr + offset` in raw `u64` before passing to `UserWriteSlice::validate`. Specifically: `handle_recv_msg` [dispatcher.rs:1034](../src/syscalls/dispatcher.rs#L1034), `handle_try_recv_msg` [dispatcher.rs:1139](../src/syscalls/dispatcher.rs#L1139), `handle_obj_list` [dispatcher.rs:1350](../src/syscalls/dispatcher.rs#L1350). A wrapping add silently produces a low address that passes `validate`'s canonical-range checks.

**Why it matters.** The practical safety of these sites depends on a *different* function's invariant — `validate` rejects `addr >= USER_SPACE_END`, and `USER_SPACE_END < 2^47`, so a `user_buf` that passes validate-for-the-header cannot wrap when 36 or 4096 is added. The argument is correct but cross-function; it survives one refactor and dies at the second.

**Current mitigation.** `USER_SPACE_END` bound in [user_slice.rs:64-68](../src/syscalls/user_slice.rs#L64-L68) sits two orders of magnitude below `u64::MAX`.

**Gap.** Defense-in-depth missing. `checked_add` at each of the three sites is a two-line change.

**Severity.** Low. **Status.** Mitigated (practically); defense-in-depth gap.

**Revisit when:** `USER_SPACE_END` is raised (e.g., port to a 57-bit VA architecture), or a fourth site is added.

---

## T-7 — Virtio-input focus hijack

**Threat.** First-live-window focus per ADR-012 Divergence: whichever process creates a window first becomes the focused recipient of `MsgTag::InputEvent = 0x4030`. A malicious application that wins the focus race receives keystrokes intended for a later-created sensitive window (e.g., key-store password entry).

**Why it matters for CambiOS.** The compositor trusts the first-window-wins policy. There is no trust tier on input routing — every focused window is equally trusted with every input event. ADR-012 Input-5 (trust tiers / signed carrier) is explicitly deferred.

**Current mitigation.** Phase A landed 2026-04-25 (`95389de`): every focus transition the compositor performs is recorded in the kernel audit ring as an `InputFocusChange` event (`SYS_AUDIT_EMIT_INPUT_FOCUS = 41`, `CapabilityKind::EmitInputAudit`). The capability is granted **only** to the compositor at spawn time — the original landing over-granted to every spawned boot module, which the 2026-04-25 self-review caught (F1) and a follow-up commit narrowed to `name == b"compositor"` in `handle_spawn`. The structural first-live-window focus model is unchanged; what's new is that a snoop-by-focus-race no longer happens silently — every focus transition leaves an audit trail with the new owner Principal, observable by any consumer holding `SYS_AUDIT_ATTACH`.

**Gap.** Audit observability is a Phase A mitigation, not a structural defense — the underlying first-live-window focus model still routes keystrokes to whoever wins the slot-0 race. Phase B (trust-tier filtering at routing time) is blocked on ADR-012 Input-Hub. Phase C (focus-display UI) is blocked on `SYS_SLEEP`. No automatic alarm or anomaly detector consumes the audit stream yet; the trail exists but nothing reads it on a schedule.

**Severity.** Medium (elevation of one app to snoop another's input). **Status.** Mitigated (Phase A — observability shipped; structural defense Phase B/C still queued).

**Revisit when:** a second input consumer appears (triggers Input Hub per ADR-012 Divergence) for Phase B; `SYS_SLEEP` lands and a Principal-name registry exists for Phase C; or a privileged audit consumer (init, policy service, dedicated audit-health task) starts polling the ring and acting on focus-transition anomalies.

---

## T-8 — Audit silencing via ring-lock contention

**Threat.** `AUDIT_RING` is drained by `drain_tick()` from the BSP via `try_lock`. A capability-holding attacker who contends the ring lock across drain intervals (e.g., via timed `SYS_AUDIT_ATTACH` / `SYS_AUDIT_INFO` calls) causes per-CPU SPSC buffers to overflow. Overflowed events are dropped. Dropped events are the attacker's footprint — if the drop counter does not fail loud, the attack leaves no trace.

**Why it matters for CambiOS.** Audit is the only observable below-the-policy-service telemetry path. Denial-of-audit is a prerequisite for any multi-step attack that would otherwise trip a behavioral anomaly detector. Silent audit failure is strictly worse than loud audit failure.

**Current mitigation.** Per-CPU SPSC buffers reduce contention; `try_lock` on BSP prevents deadlock; staging-buffer drop counter exists and is reported via synthetic `AuditDropped` events on the next successful drain (already wired in `drain_all_staging`). Two-phase protocol in `SYS_AUDIT_ATTACH` avoids lock-ordering violations. **2026-04-25:** added `AUDIT_DRAIN_SKIPS` lock-free atomic counter — incremented every time `drain_tick` finds `AUDIT_RING` contended and skips. Surfaced via `SYS_AUDIT_INFO` at offset 44..48 (u32 saturating at `u32::MAX`). This is the *leading indicator* — sustained contention shows up as rising skips before any actual event is lost, where the staging-drop counter only fires after events are already gone.

**Gap.** No automatic alarm: the counter is readable, but nothing in the kernel proactively escalates when it crosses a threshold. A privileged observer (init process, policy service, or dedicated audit-health task) needs to poll `SYS_AUDIT_INFO` and react to rising skip counts. That observer doesn't exist yet.

**Severity.** Medium. **Status.** Live (visibility now in place; automatic escalation deferred).

**Revisit when:** a policy-service consumer or dedicated audit-health task starts polling `SYS_AUDIT_INFO` and acting on rising skip counts; or kernel-side escalation lands (e.g. unconditional `println!` after N consecutive contended drains).

---

## T-9 — The FP/SIMD register file as a cross-task channel

**Threat.** If a program's vector and floating-point registers are not part of its saved context, (a) the next task on the CPU reads the previous task's values (key-store-service's blake3 hash state passes through them, and any byte that process copies with `memcpy`, key material included, passes through the same registers on aarch64; a program's own secrets do too); (b) a task preempted between a vector load and its store, or returning from a syscall whose kernel path wrote vector registers, resumes with another task's or the kernel's values in them: silent corruption of every `memset` / `memcpy` and every computation that uses the unit; (c) a kernel that uses the unit returns to EL0 with kernel-staged bytes in the registers, other processes' IPC payloads among them. Until 2026-11-29 this was the aarch64 state: no FP/SIMD state was saved across a switch and the kernel was itself a NEON user (688 instructions in 38 functions of the release kernel, 2026-11-26), so any trap through one of those functions was a write and a disclosure.

**Why it matters for CambiOS.** Every aarch64 Rust program reaches NEON through `compiler_builtins` and LLVM's inlined copies, so the channel is not opt-in; no static setting distinguishes kernel from user FP use (`CPACR_EL1.FPEN` traps EL0 alone or both levels, never EL1 alone), so nothing short of a toggle on every entry and exit says which side is writing.

**Current mitigation.** [ADR-041](adr/041-user-fp-simd-register-state.md) steps 1-3 (2026-11-29). (c) is removed at the source: the aarch64 kernel is built on the soft-float target and holds no FP/SIMD state, and `make check-aarch64-fpsimd` (inside `make check-all` and CI) fails the build on any FP/SIMD instruction in the kernel binary outside the two save and restore routines, failing closed on anything the disassembler cannot decode. (a) and (b): each task has a 528-byte area indexed by its global slot; the outgoing task's v0-v31, FPCR and FPSR are saved into it inside the scheduler's critical section, before the lock drops, and the incoming task's are restored where the architecture applies the switch hint; a new task starts from the reset image (all zeros) written at slot claim, and the area is zeroed at slot release; every return to EL0 checks that the CPU's recorded owner is the task being resumed and halts with a report otherwise, so a switch path that missed either half cannot resume a program silently. `CPACR_EL1.ZEN` and `SMEN` are cleared on every CPU, so an SVE or SME instruction traps and the area is a complete record of what EL0 can hold. The syscall half of (b) stays closed in user space as well: libsys's aarch64 `svc` blocks declare the vector registers clobbered (`clobber_abi("C")`, 2026-11-28), and ADR-041 § 5 keeps that as the syscall ABI. Evidence: the regression probe's `fp-switch` stage (a pattern in v0-v31, FPCR and FPSR survives 30 ticks of yields, preemption and syscalls while four other tasks keep filling theirs) and `fp-fresh` stage (a new program reads all 34 items as zero at its first instruction), both failing on the kernel before step 2 and passing after it. x86_64 and riscv64 are closed by keeping their programs off the units: `CR0.EM` = 1 and `CR4.OSXSAVE` = 0 ([ADR-040](adr/040-trap-entry-discipline.md) § 6, both rows; the probe's `trap-x87` stage); `sstatus.FS` = Off and `sstatus.VS` = Off, written by every hart at init rather than inherited from firmware (ADR-041 § 4; the probe's `trap-fp-off` stage).

**Gap.** The gate is a disassembly pattern match whose decode coverage is asserted by its own tests, not proven. The single-owner rule on the per-task area (one writer at switch-out, one reader at switch-in, ordered by the scheduler lock) and restore-before-resume rest on the lock argument and review; the EL0-return check catches a missed switch path, not a wrong migration or release ordering. The x86_64 area is not built: x86_64 programs cannot use floating point at all until ADR-041 step 4. riscv64's exclusion is the harshest: `riscv64gc` is a hard-float ABI, so the first `f64` a program computes reaps it.

**Severity.** High (leaks another process's data). **Status.** Mitigated on aarch64 (ADR-041 steps 1-3, 2026-11-29); closed by exclusion on x86_64 and riscv64.

**Revisit when:** ADR-041 step 4 (the x86_64 area; `trap-x87` becomes a survives-a-switch stage); a riscv64 program needs floating point (ADR-041 § 4, Open Problems); a kernel path takes the FP/SIMD bracket ADR-041's Open Problems describe (the `fp-switch` stage's syscall part is then rewritten); a target CPU exposes SVE or SME (the area's size).

---

## F2 — Dead bootstrap-claim syscall

**Finding.** `BOOTSTRAP_SECRET_KEY` at [lib.rs:421](../src/lib.rs#L421) is declared as 64 zero bytes. `BootstrapSecretKey::store()` is defined but **never called anywhere in the source tree** (grep 2026-04-23). `SYS_CLAIM_BOOTSTRAP_KEY` at [dispatcher.rs:1386-1388](../src/syscalls/dispatcher.rs#L1386-L1388) therefore always takes the `None` branch of `claim()` and returns `PermissionDenied`. The syscall number, the enum variant, the handler, the userspace wrapper, and the kernel-side secret slot are all vestigial Frame-A surface.

**Why it matters for CambiOS.** Dead code that looks like live code is a future-contributor trap. Someone will "fix" the unreachable `None` branch by wiring up `store()` without understanding the Frame-B implications.

**Recommended action.** Either delete the whole Frame-A path (`BOOTSTRAP_SECRET_KEY`, `SYS_CLAIM_BOOTSTRAP_KEY`, `BootstrapSecretKey` struct, userspace wrapper), or annotate each site with a `Revisit when: Frame-B lands` deferral comment per Dev Convention 9. Deletion is cleaner; annotation preserves optionality if Frame-B reuses the slot.

**Severity.** High if revived without Frame-B. **Status.** Dead-code.

**Revisit when:** Frame-B identity rewrite lands; or any commit adds a call to `BootstrapSecretKey::store()`.

---

## How to use this document

- **Before starting work on security-adjacent code:** scan the `Revisit when:` lines for triggers that match your change. If a trigger matches, re-audit the entry before editing.
- **When a threat is mitigated:** move it to `Status: Mitigated`, add a line explaining what mitigated it, keep the entry. Do not delete.
- **When a threat is obsoleted** (the code it referred to no longer exists): move to `Status: Removed`, add the commit that removed it, keep the entry. Historical attack surface that came and went is useful to future reviewers.
- **When a new threat is identified:** add a new entry. If it's a sub-finding of an existing family (like F1 under T-6), nest it. If it's orthogonal, give it a new top-level slot.

This file is not a dashboard. It does not get auto-generated. It gets updated by hand when the world changes.
