<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors -->

# Claim-to-evidence map

**Status.** The four property statements are ratified ([§ Property statements](#property-statements-for-ratification)), statement 2 as amended and confirmed on 2026-12-14. Everything else (the classifications, the ranking, the reword lists) is this audit's finding and binds nothing: it changes no classification in [CLAIMS.md](CLAIMS.md), no ADR (Architecture Decision Record) and no published sentence. It is the input for those changes.

[CLAIMS.md](CLAIMS.md) is keyed by *property*: one row per thing that must hold, with its proof. This document is keyed by *published sentence*: one row per security or correctness claim the project makes in public, with the strongest evidence that exists for it today. The two meet in the "CLAIMS row" references below. Of the 79 rows here, 11 point at a CLAIMS.md row; the other 68 are published claims with no row.

- **Audited commit:** `248d7a9` (`main`, equal to `origin/main` on 2026-12-03).
- **Re-checked at `cc6479d` on 2026-12-10:** the rows the nine commits after the audit touch, and no others. Those commits replaced `load_elf_process` with three typed steps (`4682219`), gave a spawned process its identity before its task can run (`d9c3cd8`), and made the spawn authority check deny when there is no capability manager (`6857bdb`). Rows re-checked: M-01, M-02, M-03, M-18, M-29, M-30, M-31, M-32, M-46, M-56, M-57, M-63, M-66, the new M-79, the gap ranks, and the reword lists. Every other row still describes `248d7a9`. The nine commits were pushed that day. Four more followed the same day, to `06b4bc9` (the loader's documents, `SYS_SPAWN`'s error codes, a virtio-blk fix, STATUS.md); no row was re-checked against them, beyond confirming that every STATUS.md Known issue quoted here is still there. Nor against later commits, with one exception noted where it matters: `22d0d98` (2026-12-14) gives an unreserved endpoint one registrant, which closes half of #19 (statement 3 says which half); rows M-11, M-20 and M-22 still describe #19 as it stood at the audit.
- **Issue snapshot:** the 69 open issues of `coherentforge/CambiOS` on 2026-12-03, all labelled `review-finding`. Five were closed on 2026-12-10 as a result of this map (#37, #38, #58, #63, #71), each with a note naming its fixing commit; see [§ Open issues](#open-issues-checked-against-the-code).
- **Row numbers are stable.** A row added after the first audit takes the next free number and sits in its section, so numbers are not in order everywhere.
- **Sources read:** [README.md](../README.md), [CLAIMS.md](CLAIMS.md), [SECURITY.md](../SECURITY.md) (reporting policy), [docs/SECURITY.md](../docs/SECURITY.md) (enforcement map), [STATUS.md](../STATUS.md), and the public site at `coherentforge.com/cambios` as its source stood that day: the landing page, "Why not just use X?", the site's Security page, and the organisation landing page.
- **Not covered:** the long-form pages the site mirrors (architecture, identity, philosophy, the manuals). They restate the claims below at greater length. **Revisit when:** the first reword from [§ Sentences to reword](#sentences-to-reword-now) reaches the site; sweep the mirrored pages in the same change.

## Terms

- **IPC**: inter-process communication, the 256-byte message path and the shared-memory channels ([ADR-005](../docs/adr/005-ipc-primitives-control-and-bulk.md)).
- **Principal / AID**: Autonomic Identifier, the 32-byte identity the kernel binds to a process ([ADR-025](../docs/adr/025-principal-as-aid.md), [identity.md](../docs/identity.md)).
- **ELF**: Executable and Linkable Format, the binary format of every boot module.
- **W^X**: writable or executable, never both (a page-permission rule).
- **NX**: no-execute, the page-table bit that enforces it.
- **CI**: continuous integration, the three workflows under `.github/workflows/`.
- **Kani**: the bounded model checker behind the six crates under `verification/`.
- **DMA**: direct memory access, a device reading or writing physical memory on its own.
- **IOMMU**: input-output memory management unit, the hardware that confines DMA.
- **MMIO**: memory-mapped input/output, device registers mapped as memory.
- **FDE**: full-disk encryption ([ADR-032](../docs/adr/032-full-disk-encryption-below-substrate.md)).
- **FP/SIMD**: floating-point and vector register state ([ADR-041](../docs/adr/041-user-fp-simd-register-state.md)).
- **NTP**: Network Time Protocol.
- **QEMU**: the emulator every boot test runs under.
- **MMU**: memory management unit, the hardware that enforces page permissions.
- **PCI**: Peripheral Component Interconnect, the device bus.
- **TPM**: Trusted Platform Module (appears in a quoted threat-model line).
- **BSOD**: "blue screen of death" (appears in a quoted site line).
- **FS service**: the file-system service, `user/fs-service`.
- **R1, R4, K2, F5, M9 and the like**: finding identifiers from the review documents under [docs/dev-notes/](../docs/dev-notes/) (`review-*.md`); each maps to an issue number given beside it.

## Classes

This map uses four classes. They are not CLAIMS.md's four, and one word collides.

| Class | Meaning here | CLAIMS.md equivalent |
|---|---|---|
| **PROVEN** | A Kani harness in the tree states the property. True only within the bound given. | Proven |
| **TESTED** | An executable check in the tree covers the property as worded: a host unit test, a fuzz target with an oracle, a stage of `user/regression-probe`, a line the CI boot requires, a lint that checks the thing itself, or a type the compiler enforces on every build (the row says which). | Tested |
| **ASSERTED** | Prose or code reading only. No executable check of the property exists in the tree. A demonstration run once by hand counts as this. | **Aspirational** (CLAIMS.md's own "Asserted" means a `debug_assert!`) |
| **CONTRADICTED** | The sentence is false as worded. The row names what contradicts it: an open issue, a Known issue in STATUS.md, another project document, or the code at the audited commit. | none |

Rules applied:

- A sentence gets the class of its weakest part. Where a proof covers a predicate and the published claim is about a path that uses it, the row says so and takes the lower class.
- Where a sentence has two separable halves with different evidence, it is split into two rows.
- An open issue was checked against the code before it was allowed to contradict anything. Four open issues were already fixed at the audited commit, and three more are fixed in whole or in part by the commits after it (see [§ Open issues](#open-issues-checked-against-the-code)).
- TESTED covers two strengths, and the rows say which. A host test, a lint or a CI boot line runs on every push or every night. A stage of `user/regression-probe`, and an aarch64 or riscv64 boot, runs when someone runs it (`make run-regress` is in no workflow; row M-61). No row is TESTED on a by-hand check alone; where a row cites one, it stands beside a check that CI runs. Putting `make run-regress` in the nightly workflow would remove the distinction.
- No Kani harness was re-run for this audit. "PROVEN" means the harness exists and names the property; CI compiles every proof crate on each push and runs the solver only for crates whose inputs changed.

## Totals

| Class | Rows |
|---|---|
| PROVEN | 5 |
| TESTED | 24 |
| ASSERTED | 17 |
| CONTRADICTED | 33 |
| **Total** | **79** |

Of the 33 contradicted rows, 16 are contradicted chiefly by an open issue; 8 are sentences that are out of date against the code or another project document; and 9 are contradicted by a Known issue or landing note in STATUS.md, the threat model, the manifest format, what the code does, or a count made in this audit. A row with a split class (M-10, M-11, M-72) is counted under its first word. Since the first audit, M-03 moved from CONTRADICTED to TESTED and M-32 from ASSERTED to TESTED, and M-79 was added as ASSERTED. After review on 2026-12-14, M-73 moved from ASSERTED to CONTRADICTED.

---

## 1. Identity and message origin

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-01 | "every IPC message carries an unforgeable cryptographic identity" (README intro). Same claim: "Every IPC message carries an unforgeable sender." (README § The Software Problem); "The kernel stamps the sender's Principal onto every IPC message. It cannot be forged — user-space code never has the opportunity to write that field." (README § Identity); "Sender identity is unforgeable. … User-space values are overwritten." (docs/SECURITY.md invariant 7); "Every message and object carries its author's unforgeable stamp." (site) | Host tests `src/ipc/mod.rs::tests::{test_send_with_capability_stamps_principal, test_send_with_capability_stamps_every_endpoint_as_the_process, test_send_with_capability_refuses_unbound_sender, test_send_from_kernel_is_stamped_kernel}`. Kani `capability-proofs::proof_bind_principal_refuses_reserved_sender_values` (CLAIMS C-19). **Establishes:** one call to `send_message_with_capability` on a one-process fixture yields a message whose sender is the table's Principal; an unbound sender is refused; no process can be bound to zero or the kernel-origin value (every 32-byte value, 3-slot table). **Does not establish:** that every path which enqueues a message goes through that function (the reply intercept on endpoint 25 builds and enqueues its own). "Cryptographic" overstates: the stamp is a copy from a kernel table and nothing is signed. CLAIMS C-11 already carries this as Aspirational. | #18: the `from` field services reply to is not the stamp and can name another service's endpoint. | TESTED |
| M-02 | "Every process is bound to a **Principal**: a 32-byte Ed25519 public key." (README § Identity). Same: "A `Principal` is a 32-byte Ed25519 public key bound to a process by the kernel." (docs/SECURITY.md); "Every process has a cryptographic identity." (README); "Every process gets an Ed25519 identity" (site § Where we are today); "cryptographic key pairs" (site, Why not) | Host test `src/manifest.rs::tests::install_manifest_row_applies_exactly_the_row`. **Establishes:** installing a manifest row binds that row's AID. A service's AID is `blake3(domain tag ‖ module name)` (`cambios-manifest`), not a public key; no service holds a private key for its identity. | ADR-025 and the STATUS identity row ("Principal as 32-byte AID") say what the code does; the README and site sentences are the old model. (At the audited commit #58 also made "every process" false; `d9c3cd8` closed that, see M-03.) | CONTRADICTED |
| M-03 | "bound by the kernel at spawn" (site § Where we are today). Same: "bound at spawn from a signed manifest" (site, Why not); row "Principal binding is kernel-internal (bound at spawn from the signed manifest row…)" marked **Enforced** (docs/SECURITY.md); "A spawned process has its identity before it can run" (STATUS 2026-12-09). What the identity *is* belongs to M-02. | **At `cc6479d`:** the order is carried by a state and a type. A loaded task starts in `TaskState::Created`, which is in no ready queue; `Scheduler::admit` is the only way to Ready, and it takes an `IdentityBound` value that only a successful `bind_principal` returns, for that process. A spawn whose registration, install or admission fails is discarded and returns `PermissionDenied`. Host tests `src/scheduler/mod.rs::tests::{test_created_task_is_never_scheduled, test_created_task_cannot_be_woken_blocked_or_moved, test_admit_makes_a_created_task_ready_once, test_admit_refuses_a_witness_for_another_process, test_admit_refuses_a_stale_task_id, test_discard_created_removes_only_a_created_task}`, `src/manifest.rs::tests::register_and_install_row_returns_the_witness_for_its_process`, and the scheduler model test, which asserts that no CPU is ever on an unadmitted task. **Does not establish:** by proof, that `admit` is the only transition out of Created or that `IdentityBound` has no other constructor; both are by reading and by Rust's visibility rules. No syscall binds an identity (slot 11 is retired). | At `248d7a9` this row was CONTRADICTED by #58 (K2): the task was made runnable before the bind. #58 is fixed by `d9c3cd8` and closed. | TESTED |
| M-04 | "A malicious module cannot forge the identity of a peer." (README § Architecture) | As M-01. | As M-01. | TESTED |
| M-05 | "The bootstrap Principal derives from a compiled-in YubiKey public key. No private key ever lives in kernel memory." (README § Identity). Same: "The private key lives exclusively on the hardware YubiKey — it never enters kernel memory." (docs/SECURITY.md) | None executable. The Makefile's default is `SIGN_MODE ?= seed` with the seed published in the file, so in a default build the private half of the trust root is public. Root SECURITY.md says this accurately ("a default build proves nothing about who built it"). The README sentence describes the maintainer's hardware-key builds, which nothing in the tree can check. The kernel does hold one secret key, the disk master key; the sentence is true only read as "no signing key". | — | ASSERTED |
| M-06 | "Only a process whose own Principal matches the **bootstrap Principal** can call `SYS_BIND_PRINCIPAL` (syscall 11)." and invariant 8, "Only bootstrap can bind identity." (docs/SECURITY.md, repository copy) | None. | The code: syscall 11 was retired on 2026-09-15. The same document's table row and the site's copy of invariant 8 both say so. | CONTRADICTED |
| M-07 | "Process reads another's identity / GetPrincipal returns caller's own / No cross-process read" (docs/SECURITY.md § What Identity Prevents) | None. | The code: `SYS_GET_PROCESS_PRINCIPAL` returns another process's Principal to a holder of `AuditConsumer` (by design, [ADR-023](../docs/adr/023-audit-consumer-capability.md)). #57 (K1), confirmed: `handle_channel_info` returns any channel's creator and peer slots, both virtual addresses and the physical base to any caller. | CONTRADICTED |
| M-08 | "Kernel transcribes identity, never interprets." (site Security page, invariant 10; STATUS identity row) | None. CLAIMS C-14 files it as a meaning-claim no verifier settles. | — | ASSERTED |
| M-09 | "Security model live end-to-end: cryptographic identity, signed-ELF verification, capability-gated IPC, content-addressed ObjectStore, audit ring, kernel identity gate, userspace `recv_verified`." (STATUS § At a glance). Same: "The security model … is implemented and exercised end-to-end." (README § Status) | Nightly CI boot, x86_64 only, to the shell with `policy queries submitted N answered N expired 0` required. `cambios-abi` tests `identity_required_syscalls_are_gated`, `exempt_set_is_minimal`. **Establishes:** each component exists and one architecture boots through them. It does not establish that any of them refuses what it should; the component rows do that. | #21: the identity gate is a list a new syscall must be added to, and `all_syscall_numbers_covered` asserts nothing about the result. | TESTED |

## 2. Capabilities and the message path

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-10 | "IPC send: capability check, interceptor hook, sender_principal stamp" (README § Enforcement pipeline). Same: row "Capability check (IPC send)" marked **Enforced** (docs/SECURITY.md); "capability-checked IPC" (README, twice); "capability-gated IPC" (STATUS) | Kani `capability-proofs::{proof_verify_access_empty_table_denies, proof_grant_then_verify_access_succeeds, proof_revoke_denies_future_access, proof_stale_generation_rejected}`; `fuzz_capability` (shadow model of one process's table). **Establishes:** on a 3-slot table, `verify_access` denies when empty, allows after a grant, denies after a revoke, refuses a stale generation. **Does not establish:** that the send path applies it. No host test calls `send_message_with_capability` with a sender that lacks the right (three call sites in the test module, all with the right granted). **And in every shipped manifest the check restricts nobody:** each row carries send on all endpoints, so it passes for any sender to any endpoint. The sends that are refused are refused by hand-written gates on endpoints 22, 23, 25 and 26, ahead of the pipeline (host-tested: `kernel_endpoint_table_is_exactly_the_four`, `handle_write_to_kernel_endpoints_is_denied_before_the_buffer_is_read`). | #30 follows from it: any process can fill any endpoint's queue. | ASSERTED (table predicate PROVEN) |
| M-11 | "IPC recv: capability check, interceptor hook" (README). Same: row "Capability check (IPC recv)" marked **Enforced** (docs/SECURITY.md) | The same four harnesses. No host test calls `recv_message_with_capability` at all. By reading: the three receive handlers call it before they dequeue. | #19, confirmed: any identified caller obtains receive, delegate and revoke on any unreserved endpoint by registering it, and the registration empties the queue. #28: a receive denial leaves no audit event. | ASSERTED (table predicate PROVEN) |
| M-12 | "No IPC without capability. Every `send_message` and `recv_message` passes through `verify_access()`. There is no "internal" send that skips the check." (docs/SECURITY.md invariant 2, both copies) | None. | The code: `send_from_kernel` (policy queries, block commands) and the endpoint-25 reply intercept enqueue with no `verify_access`, by design ([ADR-002](../docs/adr/002-three-layer-enforcement-pipeline.md) § Mandatory Enforcement). The sentence predates the kernel-endpoint table. | CONTRADICTED |
| M-13 | "Everything else runs in its own sealed room and must hold a permission to talk to anything." (site landing). Same: "must hold an explicit permission to talk to anything" (site, Why not) | None for the sentence. | The manifest format gives every row send on all endpoints; the comment in `handle_write` reads "every process holds `AllEndpoints { send }`". #19, #30. | CONTRADICTED |
| M-14 | Row "Capability delegation validation" marked **Enforced**; "Escalate rights. A process with send-only cannot delegate recv." (docs/SECURITY.md); CLAIMS C-5 | Kani `proof_delegate_cannot_escalate_rights`, `proof_delegate_without_delegate_right_denied`; `fuzz_capability`. **Bound:** 3-slot table, every rights mask. No syscall reaches `delegate_capability`, so no boot exercises it. | — | PROVEN |
| M-15 | Row "Interceptor: delegation policy" marked **Enforced**; "Self-delegate. The interceptor rejects source == target." (docs/SECURITY.md) | Host test `test_delegate_denies_self_delegation`, on the interceptor alone. | #27: `delegate_capability` passes `None` for the interceptor, so `on_delegate` is never called. | CONTRADICTED |
| M-16 | Rows "Interceptor: IPC send policy" and "Interceptor: IPC recv policy" marked **Enforced**: endpoint bounds, payload at most 256 bytes (docs/SECURITY.md § Interceptor Details) | Host tests `test_send_denies_endpoint_out_of_bounds`, `test_send_denies_oversized_payload`, `test_recv_denies_endpoint_out_of_bounds`. The document says the bound is 32; `MAX_ENDPOINTS` is 64. | — | TESTED |
| M-17 | "No self-send" (docs/SECURITY.md, Layer 3); "Sender process ID != endpoint ID — prevents self-send deadlock" | Host test `test_send_denies_self_send`, which uses process slot 3 and endpoint 3, the one case where the rule fires. | #27: the rule compares a process slot with an endpoint number, so a process in slot 3 that owns endpoint 16 may send to 16. | CONTRADICTED |
| M-18 | "Interceptor is not optional. The interceptor is set at boot and cannot be removed at runtime. Every IPC operation passes through it." (invariant 4). Same: "Together, they make exploitation require three independent bypasses." | None. | #20, confirmed: the interceptor field is an `Option` and the check is skipped when it is `None`. (The other half of #20, `handle_spawn`'s `CreateProcess` check, denies since `6857bdb`.) #13: Layer 1 is off with no policy service. M-10: Layer 2 passes every sender. | CONTRADICTED |
| M-19 | "Deny by default. A new process holds zero capabilities." (invariant 6, first two sentences) | Kani `proof_verify_access_empty_table_denies`. **Bound:** 3-slot table. | — | PROVEN |
| M-20 | "It cannot do anything until explicitly granted access." (invariant 6, third sentence) | None. | #19: an identified process grants itself full rights on any unreserved endpoint by registering it. Identity-exempt syscalls run regardless. | CONTRADICTED |
| M-21 | "There are no privileges to escalate — no capabilities are given without established credentials." (README § The Software Problem) | None. The second half holds only as "the caller has a Principal" (#19). | #19. | ASSERTED |
| M-22 | "There is no syscall that says "give me a capability for endpoint X."" (docs/SECURITY.md § What Prevents Forgery). Same: "Capabilities are unforgeable kernel-managed tokens." | None. | #19, confirmed: `SYS_REGISTER_ENDPOINT` on an unreserved endpoint grants `CapabilityRights::FULL` (send, receive, delegate, revoke) with no check. | CONTRADICTED |
| M-23 | Row "Capability revocation (`SYS_REVOKE_CAPABILITY`)" marked **Enforced** "(caller must hold the `revoke` right on the endpoint…)" (docs/SECURITY.md); STATUS row; CLAIMS C-18 | Kani `proof_revoke_without_revoke_right_rejected`, `proof_revoke_self_rejected`, `proof_revoke_with_revoke_right_removes_capability`. **Bound:** 3 slots, one endpoint, on the table. Not the syscall's argument handling, and not who may come to hold the right. | #16: the syscall can only name a process whose slot was never reused. #19: any registrant of an unreserved endpoint holds `revoke` on it. | PROVEN |
| M-24 | "Today only the bootstrap Principal can call `SYS_REVOKE_CAPABILITY`." (docs/SECURITY.md § Gap Analysis) | None. | The same document's table row, STATUS, and the code. | CONTRADICTED |
| M-25 | "Atomic teardown of in-flight references is in place via the existing channel close path + capability table mutation." (docs/SECURITY.md) | Channel host tests cover state transitions, not concurrency. | #14: a kernel copy is not synchronised with another process tearing the pages down. #15: a task can stay blocked in the quiesce wait. | CONTRADICTED |
| M-26 | "shared-memory channels with MMU-enforced producer / consumer / bidirectional roles. Creator names the peer Principal; the kernel verifies identity on attach." (README § IPC). Same: row "Bulk-data channel capability checks" marked **Enforced** | Host tests `src/ipc/channel.rs::tests::{test_attach_wrong_principal, test_attach_wrong_state, test_attach_stale_generation}`; probe stage R4 (the kernel refuses to write through a read-only mapping; run by hand with `make run-regress`). **Establishes:** attach refuses a wrong Principal, state or stale id. Role permissions are exercised by one probe stage outside CI. | #57 (K1): any caller reads any channel's record. | TESTED |
| M-27 | "The mapped pages are only accessible to processes that hold a capability for that channel." (docs/SECURITY.md § Bulk-Data Channels) | None. | #54 (F5), confirmed: `SYS_FREE` on a channel mapping returns its frames to the per-CPU cache while the peer keeps its mapping, and the next allocation on that CPU hands them to another process. | CONTRADICTED |
| M-28 | "Channels are revocable. `SYS_CHANNEL_REVOKE` … tears down the shared mapping", under the heading "Bulk-Data Channels (Phase 3 — Designed)" (docs/SECURITY.md) | None. | The code: slot 31 (`ChannelRevoke`) was retired on 2026-09-15, and channels shipped. | CONTRADICTED |
| M-29 | CLAIMS C-10: "Exit revokes every capability held by the exiting process" | The three host tests the row cites exist; Kani `proof_revoke_all_clears_endpoints_and_system_caps`. | #22, confirmed: `revoke_all_for_process` does not clear `unlock_volume` (no effect on exit today, because unregister rebuilds the slot). The second half of #58, a child exiting before its parent registered it, cannot happen since `d9c3cd8`: registration precedes admission. | TESTED |

## 3. Binary verification and the boot chain

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-30 | "every binary is verified before it runs" (README, twice). Same: "The kernel only loads signed modules." (README § Licensing); "No binary runs without verification." (invariant 1); row "ELF Ed25519 signature verification" marked **Enforced**; "Can a Binary Bypass the Verifier? No." | Host tests `src/loader/mod.rs::tests::{test_signed_verifier_denies_unsigned, test_signed_verifier_denies_wrong_key, test_signed_verifier_denies_tampered_binary, test_signed_verifier_still_checks_wxe}`. Kani `elf-proofs` (7): parser arithmetic and bounds, headers up to 65 bytes, at most 2 program headers. `fuzz_elf_parser` (crash-only). At `cc6479d`, also `test_verify_image_refuses_what_the_verifier_refuses` and `test_verify_image_refuses_a_malformed_image`. **Establishes:** the signed verifier refuses four bad inputs, and `verify_image` passes a refusal on. **By type, since `4682219`:** `load_elf_process` is gone. `build_process` accepts only a `VerifiedImage`, whose fields are private and which only `verify_image` constructs, so neither call site (`handle_spawn`, init's creation at boot) can build a process from bytes that were not verified. **Still by reading:** which verifier. `verify_image` is generic over any `BinaryVerifier` (one test passes an allow-all verifier), so that both call sites pass `SignedBinaryVerifier` is not something the type requires. **"Every binary" overclaims:** nothing verifies the kernel image or the bootloader ([threat-model.md](../docs/threat-model.md): no firmware anchor), and in a default build the signing key is public (M-05). | — | TESTED (user modules only) |
| M-31 | "BinaryVerifier: W^X, entry validation, overlap detection, Ed25519 signature" (README). Same: the five ELF rows marked **Enforced** and the table "What the Verifier Prevents" (docs/SECURITY.md) | Host tests `test_verifier_denies_*` (entry, kernel-space segment, writable-and-executable, overlap, page-permission conflict, excessive memory), `test_segment_perm_truth_table`, `test_enforce_wx_denies_what_a_lax_verifier_allowed`, `test_verify_image_applies_wx_whatever_the_verifier_says`; `fuzz_binary_verifier` (property oracle over synthetic segments); probe stage `trap-exec-ro` on three architectures (by hand). | STATUS § Known issues still lists "ELF loader overlapping-segment permissions: … the first segment's permissions win"; the verifier tests and docs/SECURITY.md say such a binary is refused. One of the two is out of date. | TESTED |
| M-32 | "Verification before allocation. … A denied binary consumes zero resources." (invariant 5) | **By type, since `4682219`:** `verify_image` takes neither the process table nor the frame allocator, and `build_process`, the first step that allocates, cannot be called without the `VerifiedImage` it returns. A refused binary never reaches an allocator; the compiler checks that at every build. Host test `test_verify_image_refuses_what_the_verifier_refuses`. One thing a refusal does consume: an audit event. | At `248d7a9` this was ASSERTED: one function did the whole load and nothing checked the order. | TESTED |
| M-33 | "The signed boot manifest is verified and transcribed" (README § Boot Sequence). Same: "started by a signed boot manifest" (site) | Host tests in `cambios-manifest` and `src/manifest.rs` cover the format (bad magic, truncation, overflow, zero AIDs). The signature check is in `src/manifest.rs` and returns `ManifestSignatureInvalid`; a name search found no test that feeds it a bad signature. | — | ASSERTED (parsing TESTED) |
| M-34 | "Secure boot protects your boot chain from tampering -- the signing keys are yours." (site § Commitments) | None. | [threat-model.md](../docs/threat-model.md): "Secure Boot / TPM measured-boot integration not decided. Firmware-level anchor does not exist." | CONTRADICTED |
| M-35 | "Users control their own trust chain: add signing keys, remove the default, replace it entirely." (README § Licensing) | None. There is one compiled-in key; changing it means rebuilding the kernel. | — | ASSERTED |
| M-79 | "The loader is three steps under three lock scopes, and a spawn that fails partway frees what it built" (STATUS 2026-12-09) | The order of the three steps is carried by types (M-30, M-32). Host tests `src/loader/mod.rs::tests::{test_place_at_slot_leaves_a_created_task_tied_to_its_process, test_place_at_slot_hands_the_process_back_when_the_slot_is_occupied, test_place_at_slot_releases_the_bit_for_a_slot_the_scheduler_refuses}` cover a failed placement. **Not checked by anything in the tree:** the lock scopes, which are by reading, and the cleanup inside `build_process`. STATUS records the evidence for the cleanup as a temporary injection, removed before the commit: 28 forced failures, each leaving the free-frame count where it started. A `BuiltProcess` that is dropped instead of placed or discarded leaks, as its own doc comment says; `#[must_use]` catches only the unused return. | — | ASSERTED (step order TESTED by type) |

## 4. Isolation and memory

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-36 | "Every process is isolated" (README intro). Same: "Drivers and services run isolated in user-space" (README); "Each program gets its own isolated lane" (site) | Kani `userslice-proofs` (12, CLAIMS C-6); host tests for `translate_user`; probe stages R1, R4, `trap-exec-ro` (by hand). **Establishes:** the kernel refuses the specific cross-boundary accesses that reviews found and fixes closed. No property about which process owns a physical frame is stated or checked anywhere. | #54 (F5), confirmed: a frame can reach a second owner while the first still maps it. #12 (R3): exit frees and zeroes frames the process never owned, the audit ring and device registers among them. #51, #40, #14. | CONTRADICTED |
| M-37 | "A buggy filesystem service cannot corrupt the kernel." (README § Architecture) | None. | #12 and #54, for any service that holds a mapping of shared or kernel-owned frames. | CONTRADICTED |
| M-38 | "A compromised network driver cannot read another process's memory." (README § Architecture) | None. | STATUS § Known issues: "Drivers are trusted with all of memory: no IOMMU … a driver that can start DMA on any device can read or write any physical address, kernel included." #40. | CONTRADICTED |
| M-39 | "One crash is one crash. A misbehaving app or device can't take the machine down with it. We don't do BSOD." (site). Same: "a crash here is more a hiccup than a blue screen of death" (README) | Probe reaper stage and `faultme` (a faulting program is reaped and the boot continues; by hand). | #23: a dead policy service cannot be restarted, and every uncached syscall is then denied. #51 and STATUS § Known issues: a block-driver exit leaves the storage seam unusable with the kernel holding a freed page. #65. | CONTRADICTED |
| M-40 | Row "User pages never executable (x86_64 NX on every user mapping; riscv64 user space bounded at 2^47)" marked **Enforced** (site Security page); STATUS 2026-11-24 and 2026-11-29 | Host tests on the x86_64 and aarch64 flag constructors; probe stage `trap-exec-ro`. The wording is loose: code pages are executable; the rule covers writable and read-only data. | #78: the riscv64 backend's tests compile on no host, and the aarch64 backend's run only on an Apple Silicon machine, not in CI. | TESTED (x86_64 in CI) |
| M-41 | Row "User-buffer copies checked per page (user bit, writability, RAM-backed, at every level of the walk)" marked **Enforced** (site); STATUS 2026-11-23; CLAIMS C-6 | Kani `userslice-proofs` covers the validators over every `(address, length)` and root; the per-page permission walk is covered by host tests and probe stage R4. | #14. | TESTED (validators PROVEN) |
| M-42 | Row "`SYS_MAP_MMIO` confined to discovered device registers" marked **Enforced** (site); STATUS 2026-11-21 | Host tests on `range_within_bar`; probe stage R1. Limit, in STATUS § Known issues: any driver row may map any device's range. | — | TESTED |
| M-43 | CLAIMS C-4: frame allocator arithmetic does not overflow | Kani `frame-proofs` (11). **Bound:** 256 frames under Kani. | #61, confirmed: `free` accepts and zeroes a frame that was never added. That is outside C-4's stated property, and nothing else covers it. #50. | PROVEN |

## 5. Policy

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-44 | "Policy service (syscall allowlisting): Done (Phase 3.4b, per-process allowlists)" (STATUS). Same: row "Externalized policy service" marked **Enforced** "(… fails closed — an unanswered query is a denial; live since 2026-10-27)" (site); "under real policy enforcement" (site); "Syscall pre-dispatch: interceptor hook before handler" (README) | Host tests on the pure parts (`PolicyRouter`, `PolicyCache`). The nightly CI boot requires every policy query answered and none expired (x86_64). `policy_check` itself is compiled out of tests and replaced by a stub that always allows, so no host test covers the decision path and no automated test asserts a denial. | #13 (R5), confirmed: with no policy service running, `policy_check` returns Allow for every process for the whole boot. #59 (K3), confirmed: the cache key is the process slot without its generation, so a process in a reused slot inherits the previous occupant's decisions for the lifetime of a cache entry. #62, confirmed: the cache is read and written with preemption on. #23. | CONTRADICTED |
| M-45 | "Status: SCAFFOLDING (allows until policy service registers; see ADR-006)" for Layer 1; "Per-process syscall allowlists: Designed in ADR-006, not implemented"; "fail-open semantics on policy-service crash … are all spelled out in the ADR" (docs/SECURITY.md, repository copy) | None. | STATUS, the site's copy of the same page, and [ADR-006](../docs/adr/006-policy-service.md) § Divergence 2026-10-28. The repository copy describes the design before October. | CONTRADICTED |
| M-46 | "a dozen automated checks — one of which fails the build if any enforcement path could fail open." (site § Proof, not promises) | `make check-fail-open` (CI and pre-commit). **Establishes:** no Rust file contains one of five phrases. It reads words, not control flow. | #13 and the interceptor half of #20 are paths of exactly that shape, and both pass the lint. So did the spawn half of #20 until `6857bdb` fixed it. | CONTRADICTED |

## 6. Objects and storage

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-47 | "ObjectStore: ownership enforced on get / put / delete" (README § Enforcement pipeline) | None at the handler. | The code and docs/SECURITY.md: `handle_obj_get` checks neither ownership nor a capability ("Any process can read by hash"). | CONTRADICTED |
| M-48 | Row "ObjDelete ownership enforcement" marked **Enforced**; "Only owners can delete objects." (invariant 9) | By reading: the handler compares the object's owner with the caller. Store-level tests cover delete mechanics; none drives the handler with a non-owner. CLAIMS C-12 carries the wider property as Aspirational. | — | ASSERTED |
| M-49 | Row "ObjPut Ed25519 signature verification" marked **Enforced** | Host tests `verify_rejects_tampered_content`, `test_verify_empty_signature_fails`, `reboot_preserves_signed_object`, at the crypto and store layers. | — | TESTED |
| M-50 | "Your files are yours. Each one is sealed and signed by its maker" (site). Same: "every message and file is stamped, in the kernel, with the identity of its author … The stamp can't be forged, and it can't be peeled off without breaking the object." (site § Provenance) | None. | STATUS, FS service row: saves have been unsigned since 2026-08-25. The code: the content hash covers content only, so an unsigned object carries nothing that ties author or owner to it; and an object saved through fs-service is authored by fs-service, the caller of `obj_put`, not by the program that asked. | CONTRADICTED |
| M-51 | "Content-addressed, signed objects that survive reboot, over full-disk encryption unlocked through the vault." (site § Where we are today) | Host tests on the disk store against an in-memory device (`reboot_preserves_signed_object` and others). | STATUS § Known issues (2026-11-22): the encrypted-volume smoke run fails at the first block read, "so the disk never mounts encrypted", and nothing in CI runs it. | CONTRADICTED |
| M-52 | Row "FS service principal-based access" marked **Enforced** | None found. | — | ASSERTED |
| M-53 | "Persistent storage live: … objects survive reboot." (STATUS) | Host tests (30 on the disk store). Under QEMU on x86_64 only. | — | TESTED |

## 7. Audit

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-54 | "Capability grant / revocation / denial, … all produce audit events." (docs/SECURITY.md) | 44 audit host tests cover buffers, the ring and event encoding. | #28: denials on the receive paths and on eleven system-capability gates emit nothing. | CONTRADICTED |
| M-55 | Rows "Audit telemetry channel", "Audit drain-skip counter" marked **Enforced** | The same host tests. | #60: `handle_audit_attach` can return on a race with the ring still mapped. The repository copy still says attach is "bootstrap-only"; it is gated by `AuditConsumer`. | TESTED |

## 8. Proofs, tests and process

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-56 | "51 Kani proofs passing" (site); "51 harnesses across 6 proof crates" (STATUS, site Why not) | Counted: 1 + 7 + 11 + 15 + 12 + 5 = 51 `#[kani::proof]` attributes. CI checks the count against STATUS. "Passing": CI compiles all six on every push and solves a crate when its inputs change or on schedule. Not re-run here. Still 51 at `cc6479d`. | — | TESTED |
| M-57 | "1002 unit tests passing" (site); "447 tests passing" (organisation landing page) | `make test`: 1029 passed, 0 failed at `248d7a9`; 1051 passed, 0 failed at `cc6479d`. Both published numbers are out of date, in the harmless direction. | — | TESTED |
| M-58 | "Static analysis and fuzzing are active" (README § Status); "cargo-fuzz targets with shadow-model oracles" (README); "5 fuzz targets" (site) | CI builds the five targets. No workflow runs them and no corpus is committed. Three have property oracles (capability, buddy allocator, binary verifier); the ELF parser and syscall dispatcher targets detect crashes only. | — | ASSERTED |
| M-59 | "The parts everything else rests on — the memory allocators, the loader that reads a program before it runs, the table that decides who may talk to whom — carry formal proofs: specific safety properties shown to hold for every input the proof covers" (site) | The six crates. **Bounds:** buddy allocator, one harness (free refuses the reserved prefix, 16 to 256 bytes); frame allocator, 11 (256 frames); ELF, the parser's arithmetic only, not the verifier or the loader; capability table, 15 (3 slots). The sentence is hedged correctly; "the loader" means its parser. | — | PROVEN |
| M-60 | "Everything else is tested on every change, on all three processor families" (site) | On every push CI builds and lints three targets and runs the host unit tests on x86_64 Linux. The boot test is nightly and x86_64 only. | #78. | CONTRADICTED |
| M-61 | "each fix ships with a reproduction that reruns on every regression boot." (site) | `user/regression-probe` has stages for R1, R4, the reaper, read-only execution, FP/SIMD and the trap paths. | STATUS's own landings: the attach fix (R2) was "verified by tracing" and has no stage. `make run-regress` is in no workflow; it reruns when someone runs it. | CONTRADICTED |
| M-62 | "CLAIMS.md is the published ledger of every security claim we make, each marked proven, tested, or not yet" (site). Same: "every load-bearing safety/identity/correctness claim the project makes anywhere … gets a row" (CLAIMS.md) | None. | This map: 68 of its 79 rows have no CLAIMS.md row. The four `verify_access` harnesses behind M-10 and M-11 back no CLAIMS.md row either. | CONTRADICTED |
| M-63 | "Strict lock hierarchy, no exceptions, documented and enforced in source." (README) | None mechanical: there is no lock-rank check in `src/`. A debug assertion fires on a yield with a plain lock held. | #52: the object-store lock is held across a context switch. #56: stale order numbers in comments (`handle_spawn`'s header was one at the audit; `4682219` rewrote it with the current numbers). #35, #29. | CONTRADICTED |
| M-64 | "Every `unsafe` block carries a `// SAFETY:` comment." (README) | `make check-unsafe-coverage` (CI, pre-commit) and clippy's `undocumented_unsafe_blocks` as a deny on three targets. **Establishes:** the comment is present. #62 is one whose statement is false. | — | TESTED |
| M-65 | "No panics, unwraps, or expects in kernel code. Every failure is a typed `Result`." (README § Contributing) | `make check-boot-panics` covers boot-init paths only (#69: it misses sites near `#[cfg(test)]`). | A scan of non-test code under `src/` at `248d7a9` finds 6 `panic!`, 5 `expect`, 1 `unwrap`, 6 `unreachable!` and about a dozen runtime `assert!` (a text scan that stops at each file's test module; approximate). #80, #64. | CONTRADICTED |
| M-66 | "No dynamic dispatch in kernel hot paths." (README § Contributing) | None; no lint. At `cc6479d` one `&dyn` parameter remains in `src/`: `delegate_capability`'s interceptor, which nothing reaches. The loader's verifier was the other until `4682219` made it a type parameter. | #27 notes the one that remains. | ASSERTED |
| M-67 | "No task migrates off a CPU that may still be on its kernel stack" (STATUS 2026-11-30) | A shadow-model host test that fails with either refusal removed; `make check-sched-entries` (CI). The interrupt-masking precondition is assumed by the model, as STATUS says. | — | TESTED |
| M-68 | "aarch64: only the timer's interrupt can switch tasks" and "a task's FP/SIMD registers are its own again" (STATUS 2026-11-29) | `irq_class.rs` host tests; `make check-aarch64-fpsimd` (CI); probe stages `fp-switch`, `fp-fresh` (by hand). | #75 describes the state before these landings; the two probe stages were rerun on 2026-12-10 and pass (see § Open issues). | TESTED |
| M-69 | "`SYS_CHANNEL_ATTACH` checks, maps and commits under one channel-lock hold." (STATUS 2026-11-23) | "Verified by tracing"; no test was added. | #60 is the same shape, still open, in the audit attach. | ASSERTED |
| M-70 | "Messages from the kernel carry the kernel origin, and the services that act on them check it." and "User processes can no longer send on the kernel-origin endpoints (22, 26)." (STATUS 2026-11-22, 2026-11-21) | Host tests `test_send_from_kernel_is_stamped_kernel`, `kernel_endpoint_table_is_exactly_the_four`, `handle_write_to_kernel_endpoints_is_denied_before_the_buffer_is_read`; Kani C-19 for the table half. Limit, in STATUS: a new endpoint added without a table variant is treated as ordinary. | — | TESTED |
| M-71 | "The block-driver reply endpoint is identity-gated; the kernel takes only tagged, stamped replies" (STATUS 2026-11-10) | Host tests on the grant record (6) and the wire crate (2). | #53: tags restart at 0 per client and a reply does not echo its command. #51. | TESTED |
| M-72 | "all three boot in QEMU to the `cambios>` shell" (STATUS); "boots in QEMU on all three" (README) | CI boots x86_64 nightly. The aarch64 and riscv64 boots are runs by hand recorded in STATUS, which also records riscv64 console input and the riscv64 reaper stage as broken. | — | TESTED (x86_64); ASSERTED (aarch64, riscv64) |

## 9. Commitments and design-stage claims

| ID | Published wording (source) | Strongest evidence, and what it establishes | Contradicted or weakened by | Class |
|---|---|---|---|---|
| M-73 | "Nothing phones home." (README § The Software Problem); "nothing in the stack phones home" (README intro); "No telemetry. No analytics, no phone-home, no usage reporting." (site) | None executable: no lint, no test of network egress. | The code. `user/udp-stack` is a boot-wave service of the default profile, and it sends an NTP query to one fixed public address at start and again on a refresh timer, with no user action; under the Makefile's QEMU networking the packet leaves the host. It carries no data about the device or its user, and it sets the wall clock, so it is not telemetry. But a reader of "nothing phones home" expects a system that contacts no outside party on its own, and this one does, at every boot. The sentence survives only on the narrow reading that "home" means the vendor. | CONTRADICTED |
| M-74 | "No backdoors. No remote access mechanism that bypasses the capability model. No "emergency" channels. No "debug" overrides that work without the user's explicit action." (site) | None. A default build accepts any module signed with the published seed (M-05). | — | ASSERTED |
| M-75 | "zero-trust IPC" (organisation landing page); "Zero-trust, capability-based Rust microkernel" (repository description) | CLAIMS C-13: a meaning-claim, Aspirational for good. | — | ASSERTED |
| M-76 | "Your identity is yours. It is a key you hold, enforced by the kernel." (site). Same: "Of the five, the first three run today." (site, Why not) | None. Today's identities are names derived from the manifest (M-02); there is no path by which a person enrols a key. For the second and third of "the five", see M-02 and M-50. | M-02, M-50. | ASSERTED |
| M-77 | "Updates without reboots." (site); "The network carries your messages without reading them." (site) | None; neither is built. The body text under each says "designed"; the headings do not. | — | ASSERTED |
| M-78 | "each open finding is a GitHub issue labelled `review-finding` with its severity." (root SECURITY.md) | The issue list. | 30 of the 69 open issues (#51 to #80) carry no `severity:` label. | CONTRADICTED |

## CLAIMS.md rows re-checked

Every harness and test a row names was looked up by name. None was re-run.

| Row | Backing found | Note | Class here |
|---|---|---|---|
| C-1, C-2, C-3, C-6, C-7, C-19 | yes | No open issue touches the stated property. | PROVEN |
| C-4 | yes | #61 and #50 sit just outside the stated property (M-43). | PROVEN |
| C-5 | yes | The row says 14 harnesses; there are 15. The code it covers is unreachable from any syscall (M-14). | PROVEN |
| C-18 | yes | #16 and #19 limit what the proof means in practice (M-23). | PROVEN |
| C-8 | **no** | The row cites "`src/syscalls/dispatcher.rs` unit tests". The only receive-handler tests there check buffer length. The block-and-wake behaviour is backed by boots alone. | TESTED (boot only) |
| C-10 | yes | #22 (M-29). | TESTED |
| C-15 | yes | #59 is the same stale-slot fault in the policy cache, which this row does not cover. | TESTED |
| C-9 | yes (`debug_assert!` in `heap.rs`) | Boot images are release builds, so the assertion never runs in a boot. | ASSERTED |
| C-11, C-12 | prose | As the rows say. C-11 and C-14 cite a path under a maintainer's home directory, which a reader of the public repository cannot open. | ASSERTED |
| C-13, C-14 | prose | Meaning-claims. | ASSERTED |
| C-16, C-17 | disassembly | As the rows say. #35 and #46 are adjacent and open. | ASSERTED |

## Open issues checked against the code

**Confirmed live at `248d7a9`:** #57 (K1), #58 (K2), #59 (K3), #61, #62, #13, #19, #20, #21, #22, #54. Each was read in the code, not taken from the issue text.

**Open at the audit but already fixed:**

- #71 (x86_64 `kernel_rw()` lacks no-execute): `kernel_rw()` in `src/memory/paging.rs` sets `NO_EXECUTE` (`a7eb2c8`). Closed 2026-12-10.
- #37 (M9, read-only user mappings executable): `user_ro()` is non-executable on all three backends (`cf5f799`). Closed 2026-12-10.
- #63 (aarch64 PCI configuration space mapped as normal memory): `init_ecam` maps with `kernel_mmio()` (`071fb6f`). Closed 2026-12-10.
- #75 (aarch64 FP/SIMD state corruptible): describes the state before the ADR-041 landings of 2026-11-29 (`0edc802`, `5ad2741`, and `0d462f0` for the syscall path). Confirmed on 2026-12-10 against a clean export of `7a1b3e8`, whose kernel is `06b4bc9`'s: the aarch64 image built with the `regress` profile booted under QEMU and the probe reported 10 pass, 0 fail, with `fp-switch` (v0-v31, FPCR and FPSR intact across 30 ticks of yields, preemption and syscalls while other tasks fill theirs) and `fp-fresh` (a new program's registers read as zero) both passing; `make check-aarch64-fpsimd` found no FP/SIMD instruction in the kernel outside the save and restore routines. Closed 2026-12-10.

**Fixed by commits after the audit, pushed 2026-12-10:**

- #58 (K2): fixed by `d9c3cd8`. A task is created in `TaskState::Created` and admitted only with the witness of a successful bind (M-03). Closed 2026-12-10.
- #38 (M10, the load ran under a scheduler lock with interrupts masked): fixed by `4682219`. `handle_spawn` calls `verify_image` before it takes any lock. Closed 2026-12-10.
- #20 (R12), in part: the spawn authority check denies since `6857bdb`. The interceptor half is unchanged, and the issue stays open for it, with a comment saying so.

**Not checked:** the other 53. Where a row above cites one of them, it relies on the issue text and the review document it points to.

---

## Gaps, ranked by how much of the public pitch rests on them

Ranked by the number and prominence of published sentences that depend on the property, not by ease of proof.

| Rank | Property | Rests on it | Evidence today | Open issues |
|---|---|---|---|---|
| 1 | **The kernel stamps the sender's Principal on every message** | M-01, M-04, M-09, M-50, M-70; the whole provenance section of the site; every `recv_verified` caller | Host tests on one send function; table half proven (C-19); CLAIMS C-11 Aspirational | #18 |
| 2 | **A physical frame has one owner, and only its owner frees it** | M-36 to M-39, M-27: every sentence that says "isolated", "sealed" or "cannot corrupt" | None executable. Since 2026-12-14 the property is ratified (statement 2) and [ADR-042](../docs/adr/042-frame-ownership.md) proposes the design | #12, #54, #51, #40, #61, #14 |
| 3 | **Capability check on IPC send and receive** | M-10 to M-13, M-18 to M-22; "capability-checked IPC" in README, STATUS and the site | Table predicate proven; no test of the send or receive path; the send check restricts nobody in shipped manifests | #19, #20 (interceptor half), #27, #28, #30 |
| 4 | **Identity is bound before a spawned task can run** | M-03; a precondition of ranks 1 and 3 | Closed in code by `d9c3cd8`: a state and a witness type carry the order, with host tests and the scheduler model test. Not proven | #58 (fixed in `d9c3cd8`, closed) |
| 5 | **Policy decisions belong to one process and deny when there is no decider** (cache keyed by slot and generation; no Allow without an answer) | M-44 to M-46; "under real policy enforcement" | Pure parts tested; decision path untested | #13, #59, #62, #23 |
| 6 | **Every load path uses the signed verifier** | M-30, M-32, M-33, M-34, M-79 | Verifier tested. Since `4682219` no process can be built from an unverified image, by type. Which verifier each call site passes is by reading | — |
| 7 | **Object ownership and authorship** | M-47, M-48, M-50; CLAIMS C-12 | By reading | — |

Rank 2 was not on the expected list. It is there because the first claim in the README and on the site is isolation, six open issues bear on it, and at the audit it had neither a CLAIMS.md row nor a design to state a proof against. Ranks 1, 3 and 4 match the expected list; the policy cache is rank 5. Rank 4 was closed in code on 2026-12-09. It keeps its place because its evidence is a type and tests, not a proof, and because ranks 1 and 3 rest on it.

## Property statements for ratification

Plain statements of what would be proven for the top three gaps, and a fourth they rest on. All four are ratified: the fourth on 2026-12-09, the first three on 2026-12-14. Each ends with what was decided. A harness is written against the wording here, and a change to the wording is a change to this section first.

### 1. The sender stamp

*Whenever a send syscall from a user process succeeds and a message is placed on any endpoint queue, the sending process had a bound Principal, and the message's sender field equals the Principal that the capability table held for that process, matched by slot and generation, at the moment the send was checked; that value is neither all zeros nor the kernel-origin value. A send from a process with no bound Principal places nothing on any queue. In the other direction, a message whose sender field is the kernel-origin value was placed by the kernel's own send function and by no syscall.* Preconditions: the capability table and both message managers are initialised; the process id the send path uses is the one syscall entry resolved for the running task; the sender's Principal was bound before the send (statement 4, which the code has ordered by type since `d9c3cd8`; this statement is only as strong as that one). The statement is about the three paths that place a message on a queue today, by name: `IpcManager::send_message_with_capability` (the ordinary write path), `write_block_reply` (the block driver's reply on a kernel-consumed endpoint) and `ShardedIpcManager::send_from_kernel` (kernel origin, called from the policy check and the block client). A fourth path is outside the statement until it is added to this list and checked; a lint that pins the callers of the queue push, in the style of `check-sched-entries`, is what turns that sentence into a build failure, and it lands with the first harness. The synchronous path is reachable from no syscall. Out of scope: what a receiver does with the field; the `from` reply-endpoint field, which is not an identity (#18); whether the Principal is the right one for that program, which is the manifest's job; who *originated* a request that a service forwards, since the stamp names the process that handed the message to the kernel (row M-50); corruption of a queued message by an unrelated kernel memory fault; interleavings across CPUs beyond the locks the send path holds. **Decided 2026-12-14:** the refusal of an unbound sender is part of this property, and the three paths are named. The published sentence keeps "cryptographic identity" and gives the unforgeability to the stamp: "every IPC message carries its sender's cryptographic identity, stamped by the kernel where user code cannot write it." The identity is cryptographic by design ([identity.md](../docs/identity.md)); the stamp is the kernel's attestation and involves no signature, and that is deliberate. A signature made by the kernel cannot be more trustworthy than the kernel that makes it; a key held in the kernel turns a memory-disclosure bug into forgery that works offline and outlives the fix; and a signed message is transferable proof of who said what, where a stamp convinces only its receiver. Signatures belong to data that leaves the kernel's custody (stored objects, other machines), made with the originator's own key.

### 2. Frame ownership

*Every physical frame mapped into a user address space is, at every moment, in exactly one of four states: private to one process; owned by one channel and mapped only into that channel's creator and attached peer with the permissions of their roles; owned by the kernel and mapped read-only (the audit ring, the tombstone page, the manifest); or a device range that the allocator never managed. A frame returns to the allocator from the first two states only through its owner's teardown, exactly once, and only after every mapping of it has been removed and flushed. A frame that a device was told the address of does not return directly: when its owner dies it becomes held, mapped nowhere and owned by the kernel, and it returns only once that device can no longer write it. The allocator never hands out a frame that is mapped anywhere or held, and never accepts a frame it was not given at boot.* Preconditions: the frame allocator and process table are initialised; page tables are changed only through the kernel's mapping functions; a process has exactly one task. Out of scope: what a *live* driver's device reaches, which is [ADR-043](../docs/adr/043-dma-confinement.md)'s claim; whether a stopped device has in fact stopped, which rests on hardware; the kernel's own mappings; timing and cache side channels; the ordering of translation-cache invalidation on weakly ordered hardware (CLAIMS C-16, C-17) and of the copy wait in ADR-042 § 6, which gets a claims row of its own. **Amended 2026-12-14 after review, and confirmed the same day:** the statement as first ratified listed all device DMA as out of scope and said a frame returns "only through its owner's teardown", while the decision below brought a dead driver's frames in. The body now has the held state, which a frame leaves only when its device is quiet (its owner is dead, so no owner's teardown is involved), and names the one-task precondition. The scratch frame a dead channel's writable side lands on is private to its process; the tombstone is kernel-owned and read-only, as the statement already said. **Decided 2026-12-14:** accepted as the design target. [ADR-042](../docs/adr/042-frame-ownership.md) (Proposed) turns it into a design: a backing per kind of region, one pure function that says what each releases, an allocator that takes back only what it handed out. DMA is split. A dead driver's frames are in scope: they are held until the device is quiet. A live driver's device is confined by [ADR-043](../docs/adr/043-dma-confinement.md) (Proposed), its own decision; until that is implemented the published sentences about drivers carry the exclusion.

### 3. The capability check on send and receive

*A send from a user process to an endpoint places a message there only if, when the check ran, the capability table held for that process, by slot and generation, an entry granting send on that endpoint; or the endpoint is one of the two kernel-consumed reply endpoints and the process is its recorded owner. A receive returns a message to a process only if the table held an entry granting receive on that endpoint. An operation that is denied changes no queue. If the capability table or the interceptor is absent, the operation is denied.* Preconditions: the process id is the one syscall entry resolved; the two kernel-origin endpoints are refused to every user sender before this check. Out of scope: how a right enters the table (manifest install and endpoint registration; #19 has to be closed, or registration has to be named as an allowed way in); a revocation that lands between the check and the enqueue, beyond what the held lock orders; queue exhaustion (#30); the interceptor's structural checks; audit events. **Decided 2026-12-14:** both, in sequence. The target is narrowed send: a row's send targets are declared in the signed manifest and installed as capabilities at spawn, so the check in this statement is what restricts a sender; the blanket send-on-all-endpoints grant goes. Replies then need their own path (reserved reply endpoints per row, or a reply right that arrives with a message), which is an ADR change to be shown for approval before any code. Until that lands, the published wording says what is true today: a process must hold a capability to receive, and the kernel's own endpoints are gated. The clause "absent means denied" is accepted as written, which makes the interceptor non-optional (the open half of #20). #19 has two halves. The takeover half (a second process registers an endpoint another is receiving on, reads its messages and empties its queue) was closed by `22d0d98` on 2026-12-14: an unreserved endpoint has one registrant at a time, proven on the table (CLAIMS C-20) and rerun by the probe's `ep-takeover` stage. The escalation half is open: a registration still grants full rights, delegate and revoke included, where the target is send and receive only. And a free unreserved endpoint is still first-come; with narrowed send every endpoint a process listens on, reply endpoints included, is reserved to its row, and registration of anything else can be refused outright. The manifest row changes twice in this work (declared send targets here, device matches in [ADR-043](../docs/adr/043-dma-confinement.md) § 1); the two are one format revision and one ADR-018 amendment.

### 4. Identity before first run

Accepted 2026-12-09. Statements 1 and 3 both assume it. *A task created for a user process, on any path that creates one, executes no user instruction, and no scheduler can select it, until its process is registered in the capability table with its Principal and its grants: for a spawned process, those of its manifest row. When the process is the policy service, the kernel records which process and task that is inside the same window, before the task can be selected, and clears the record if the task is not admitted. If registration or installation fails, the task never becomes runnable and its slot is released. A process that exits at any point after creation leaves no capability-table entry under its slot's old generation.* Two amendments accepted with the wording (2026-12-09) are in the statement above: the policy-service step is inside the window, and the statement covers every creation path, not `SYS_SPAWN` alone. There are two paths today, `handle_spawn` and init's creation at boot, and both go through `loader::place_task` and `Scheduler::admit`; a path added later (ADR-038 guests) is covered only if it does the same. Out of scope: the idle tasks, which belong to no process; what happens after a failed init creation, which is a boot failure and not a released slot. **Status:** `d9c3cd8` implements this. A task is created in a state no scheduler selects, `admit` takes the witness of a successful bind, and a failed spawn is discarded with its registration removed. Ratifying the statement now settles what a proof would have to show: that `admit` is the only way out of the created state, and that the witness has no constructor but a successful bind.

---

## Sentences to reword now

Each is CONTRADICTED or ASSERTED above. The replacement says only what the evidence supports. Where the fix is to the code and not the sentence, the row says so.

### README.md

| Row | Now | Reword to |
|---|---|---|
| M-01 | "every IPC message carries an unforgeable cryptographic identity" | "every IPC message carries its sender's cryptographic identity, stamped by the kernel where user code cannot write it" (decided 2026-12-14, statement 1) |
| M-02 | "Every process is bound to a **Principal**: a 32-byte Ed25519 public key." | "Every process is bound to a **Principal**: a 32-byte identifier the kernel assigns at spawn from the signed manifest (ADR-025)." |
| M-05 | "The bootstrap Principal derives from a compiled-in YubiKey public key. No private key ever lives in kernel memory." | "The bootstrap key is compiled in. Default builds use a published development key and prove nothing about who built them; the maintainer's builds use a hardware key whose private half never leaves the device." |
| M-21 | "There are no privileges to escalate — no capabilities are given without established credentials." | "There is no superuser. A process starts with the capabilities its manifest row grants." |
| M-30 | "every binary is verified before it runs" | "every user-space module is signature-checked before it runs" |
| M-73 | "Nothing phones home." | Keep the sentence and make it true: see the fixes table below. |
| M-35 | "Users control their own trust chain: add signing keys, remove the default, replace it entirely." | "The signing key is compiled in; replace it and rebuild to change who the kernel trusts." |
| M-37, M-38 | "A buggy filesystem service cannot corrupt the kernel. A compromised network driver cannot read another process's memory." | "A service runs in its own address space and reaches the kernel only through syscalls. Two limits are open and tracked: frame ownership (#12, #54), and drivers, which without an IOMMU can reach any memory through their device." |
| M-47 | "ObjectStore: ownership enforced on get / put / delete" | "ObjectStore: ownership enforced on delete; reads are open to any identified process" |
| M-58 | "Static analysis and fuzzing are active" | "Static analysis runs on every push; five fuzz targets build in CI and are run by hand" |
| M-63 | "Strict lock hierarchy, no exceptions, documented and enforced in source." | "A documented lock hierarchy that every change is reviewed against." |
| M-65 | "No panics, unwraps, or expects in kernel code." | Keep the sentence and make it true: see the fixes table below. |

### docs/SECURITY.md (repository copy)

The repository copy and the site copy have diverged, and the site copy is the newer. Replace the repository copy's stale passages with the site's corrected text, then apply the rows below to both.

| Row | Now | Action |
|---|---|---|
| M-06 | § Principal Binding and invariant 8 (`SYS_BIND_PRINCIPAL`) | Replace with the site's invariant 8. |
| M-45 | Layer 1 "SCAFFOLDING", "allows by default", "fail-open semantics" | Replace with the site's rows, then see M-44. |
| M-24, M-28 | "only the bootstrap Principal can call `SYS_REVOKE_CAPABILITY`"; "`SYS_CHANNEL_REVOKE`"; heading "(Phase 3 — Designed)" | Delete or correct; both describe retired designs. |
| M-07 | "No cross-process read" | "A process reads its own Principal; an audit consumer may read another's." |
| M-12 | "There is no "internal" send that skips the check." | "User sends pass `verify_access`. The kernel's own sends and the two kernel-consumed reply endpoints are gated separately (ADR-002 § Mandatory Enforcement)." |
| M-15, M-17, M-18 | Delegation policy **Enforced**; "No self-send"; "Interceptor is not optional"; "three independent bypasses" | Mark the first two as not enforced (#27); reword the third to "installed at boot" until the interceptor half of #20 closes; drop the fourth. |
| M-20, M-22 | "It cannot do anything until explicitly granted access."; "There is no syscall that says…" | State the registration path and its open issue (#19). |
| M-25, M-27 | "Atomic teardown…"; "only accessible to processes that hold a capability" | Add the open issues (#14, #15, #54) beside each. |
| M-54 | "…denial … all produce audit events" | "Send-path denials produce audit events; receive-path and system-capability denials do not yet (#28)." |
| M-16 | "MAX_ENDPOINTS (32)" | 64. |
| M-32 | Invariant 5, "A denied binary consumes zero resources." | True by type now; add "beyond its audit event". |

### Public site

| Row | Now | Reword to |
|---|---|---|
| M-02 | "Every process gets an Ed25519 identity, bound by the kernel at spawn." | "Every process gets an identity from the signed manifest, bound by the kernel before it can run." ("at spawn" is accurate since `d9c3cd8`; "Ed25519" is not.) |
| M-13 | "must hold a permission to talk to anything" | "must hold a permission to receive anything, and to reach the kernel's own endpoints" until narrowed send lands (statement 3); the original sentence becomes true then |
| M-34 | "Secure boot protects your boot chain from tampering -- the signing keys are yours." | "The kernel checks a signature on every module it loads, against a key you can replace. Nothing yet checks the kernel itself." |
| M-36, M-39 | "One crash is one crash. A misbehaving app or device can't take the machine down with it. We don't do BSOD." | "A crashed program is reaped and the rest keeps running. Two services are still single points of failure: the policy service and the block driver." |
| M-44 | "fails closed — an unanswered query is a denial" | Keep only after #13 closes; until then add "once the policy service is running". |
| M-46 | "one of which fails the build if any enforcement path could fail open" | "one of which fails the build when code or a comment describes a fail-open path" |
| M-50 | "Each one is sealed and signed by its maker"; "it can't be peeled off without breaking the object" | "Each object records who stored it. Signing by the author is built and currently switched off for files saved through the file service." |
| M-51 | "over full-disk encryption unlocked through the vault" | "full-disk encryption is built and its end-to-end run is currently failing (see Status)" |
| M-57 | "1002 unit tests passing"; "447 tests passing" | Generate from `make stats`, or drop the number. |
| M-60 | "tested on every change, on all three processor families" | "built and linted for all three processor families on every change; unit-tested on the host; booted nightly on x86_64" |
| M-61 | "each fix ships with a reproduction that reruns on every regression boot" | "where a finding can be reproduced from user space, its fix ships with a probe stage, and the probe runs before changes to the kernel boundary" |
| M-62 | "the published ledger of every security claim we make" | "the published ledger of the properties we have proven, tested, or not yet" |
| M-76 | "Of the five, the first three run today." | "Of the five, the first runs today; identity and storage run for the system's own services, and the parts a person holds are designed." |
| M-77 | "Updates without reboots." | "Designed for updates without reboots." |

### STATUS.md, CLAIMS.md and root SECURITY.md

| Row | Now | Action |
|---|---|---|
| M-44 | "Policy service (syscall allowlisting): Done" | Add "open: #13, #59, #62" to the cell. |
| M-31 | Known issue "ELF loader overlapping-segment permissions" | Remove if the verifier's page-permission-conflict refusal covers it; otherwise say what still gets through. |
| C-8 | Backing: "`src/syscalls/dispatcher.rs` unit tests" | Change to "boot runs only", or add the test. |
| C-5 | "14 harnesses" | 15. |
| C-11, C-14 | Paths under `~/.claude/…` | Remove; cite a document in the repository. |
| M-78 | "labelled `review-finding` with its severity" | Label #51 to #80, or drop "with its severity". |
| Statement 1 | [identity.md](../docs/identity.md) § Kernel transcribes; never interprets states that no key lives in the kernel, without the argument for it | Add the three-sentence argument recorded under statement 1. |

### Fixes that are cheaper than the reword

Raised in review on 2026-12-14. Each makes a published sentence true instead of weaker. None is done; each is a change to code, tools or CI and goes through the usual gates.

| Row | Fix | Result |
|---|---|---|
| M-73 | Take the NTP query out of the boot wave: `udp-stack` asks for the time when a user command tells it to, and never on its own. | "Nothing phones home" is true with no narrow reading. This is the row an outside reader will check first. |
| M-65 | Extend `check-boot-panics` from the boot path to all of `src/`, and remove the sites it finds (#80 and #64 among them; about thirty by the scan in M-65). | CONTRADICTED to TESTED, with no hedge in the sentence. |
| M-30 | Make the verifier a concrete `SignedBinaryVerifier` in `verify_image`'s production signature, generic only under `cfg(test)`. | "Which verifier" is settled by type; the row loses its qualifier. |
| M-61, and every row that cites a probe stage | Run `make run-regress` in the nightly workflow, and the aarch64 and riscv64 boots with it. | A probe stage becomes a check that runs without being remembered, and M-72's split class closes. |
| Statement 1 | A lint that pins the callers of the endpoint-queue push. | A fourth send path fails the build until it is listed and checked. |
| Reproducibility | Set `--remap-path-prefix` (or `trim-paths`) for the kernel and `SOURCE_DATE_EPOCH` for the images; add a CI job that builds twice and compares. | The build is reproducible across machines, and stays so. |
| Dependency vetting | Vendor the kernel's dependencies (six direct, 21 packages in its lockfile) and gate them with `cargo-deny`. | The kernel builds from sources in the tree, checked on every push. |

---

## Build reproducibility and dependency vetting

Report only. Nothing was changed.

**Is the build reproducible bit for bit?** On one machine, yes for the kernel; across machines, no; for boot images, not established.

- Two clean release builds of the x86_64 kernel at `248d7a9`, on the same machine and source path with separate target directories, produced the same SHA-256 (Secure Hash Algorithm, 256-bit) digest.
- The same binary contains 11 absolute paths under the builder's home directory: the cargo registry (`blake3`, `ed25519-compact`, `x86_64`) and the toolchain directory, whose name includes the host platform. No `--remap-path-prefix` or `trim-paths` is set. A build by another user, or on Linux instead of macOS, differs in those bytes.
- The boot images are assembled with `xorriso`, `mformat` and `mcopy`, which write timestamps, and no `SOURCE_DATE_EPOCH` is set. Not tested.
- Seed signing is deterministic (no noise argument). Hardware-key signing was not checked.
- No CI job builds twice and compares, and no document claims reproducibility.

**What is pinned:** the nightly toolchain (`nightly-2026-02-07`); 58 committed `Cargo.lock` files with registry checksums; `--locked` in CI; the bootloader, fetched at a fixed commit as prebuilt binaries; `cargo-fuzz` and Kani by version.

**Is there dependency vetting?** No. There is no `cargo-vet` configuration, no `cargo-deny` configuration, no `cargo-audit` step, and nothing is vendored. `make check-lockfile` is an advisory pre-commit step that lists lockfile changes. The kernel's own lockfile has 21 registry packages; its direct third-party dependencies are `bitflags`, `limine`, `blake3`, `ed25519-compact`, `x86_64` and `uart_16550`. The host tools pull a wider set (smart-card, serialisation and font crates).
