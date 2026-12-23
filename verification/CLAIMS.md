# CambiOS Verification Claims

The honest gap-map between *what runs* and *what's proven*.

[STATUS.md](../STATUS.md) is the index of "what runs" (subsystems built, phases reached, test counts). This document is the index of "what's proven" — every load-bearing safety/identity/correctness claim the project makes anywhere (CLAUDE.md, ADRs, [PHILOSOPHY.md](../docs/PHILOSOPHY.md), [SECURITY.md](../docs/SECURITY.md)) gets a row, with an honest column saying how strongly we actually back it. The gap between the two documents is the gap between marketing and reality.

If you came here looking for a list of features, that's STATUS.md. This file is what to point at when someone asks "you keep saying X — what does that mean and how do you know?"

## Schema

One row per *property*, not per harness. A single proof crate may back many properties; conversely, a single property may be backed by multiple harnesses or a mix of proof + tests.

```
## C-N: <one-sentence property statement, in safety-property form>

| Layer        | 1 (behavior) / 2 (guarantee) / 3 (meaning) |
| Status       | Proven / Tested / Asserted / Aspirational |
| Backing      | <crate>::<harness> or <test path> or "prose only" |
| Bound        | <symbolic input range> or "N/A for tests" |
| Gap          | <what's NOT covered — the honest column> |
| Cited where  | <ADR / file:line / CLAUDE.md section> |
| Revisit when | <observable trigger>  (Aspirational rows only) |
```

`Gap:` is the honesty mechanism. A row whose gap reads "behavior on inputs > 256 bytes" is much more useful than a row that just says "memory-safe." Vacuous rows fail review.

## Status — drawn strictly

| Value | Meaning |
| --- | --- |
| **Proven** | Kani / Verus / proof harness in CI. The verifier is the witness. |
| **Tested** | `cargo test --lib` (or equivalent) covers it. Real but weaker — passes are existential ("there exists an input where it works"), not universal. |
| **Asserted** | `debug_assert!` at the relevant callsite. Catches regressions in debug builds; silent in release. Weakest non-trivial backing. |
| **Aspirational** | Claim is made in prose somewhere, with no executable backing. The honest gap. |

If a row would conflate two values (e.g. "Tested at the unit level but Proven at the boundary"), split it into two rows.

## Layer — what kind of claim it is

| Value | Meaning |
| --- | --- |
| **1 (behavior)** | Observable: "RecvMsg blocks on an empty queue and wakes on send." Tests are a natural fit; proofs sometimes apply. |
| **2 (guarantee)** | Invariant: "Every IPC message a process sends carries that process's bound Principal as its sender." Proofs are the right tool; tests can corroborate. |
| **3 (meaning)** | Intent: "Zero-trust: no operation is implicitly trusted." Always `Aspirational` — meaning-claims are not proof-shaped. Adjudicated by ADR review and red-team, never by a verifier. Layer-3 rows exist so the doc explicitly maps the territory verifiers cannot reach. |

## How to add rows

1. Pick the next free `C-N` (rows are append-only; renumbering breaks every external reference).
2. State the property in safety-property form — what *can't* happen, or what *must* hold. "Foo is fast" is not a property; "Foo terminates within K iterations" is.
3. Fill every field. If `Bound:` would be empty, the property is probably stated wrong. If `Gap:` would be empty, you've over-claimed; widen the property until the gap shows up.
4. If Status is `Aspirational`, the `Revisit when:` field is mandatory and must name an *observable* trigger (Convention 9). "Eventually" / "later" fail the rule.
5. When a Kani harness (or Verus proof, or unit test) lands that strengthens a row, edit the row in the same commit. Don't let proof landings drift out of sync with their CLAIMS.md row.

`make check-claims` is the planned drift gate — orphan harnesses (no corresponding row) and orphan rows (cite a harness/test that doesn't exist) both fail. Lint deferred per the usual cadence: prose first, mechanism on first drift.

---

# Rows

## C-1: ELF parse_header is memory-safe on bounded adversarial input

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/elf-proofs::{proof_parse_header_safe_below_size, proof_parse_header_safe_at_size}` |
| Bound        | symbolic `[u8; HDR_SIZE+1]`, len ∈ [0, HDR_SIZE+1] |
| Gap          | Behavior on inputs > 65 bytes is not exhaustively explored. Functional correctness on well-formed binaries is not the proof target — only "no panic, no OOB, no overflow on adversarial input." |
| Cited where  | [ADR-004](../docs/adr/004-cryptographic-integrity.md), CLAUDE.md "Signed ELF loading" |

## C-2: ELF get_program_header arithmetic does not overflow

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/elf-proofs::{proof_get_program_header_arithmetic_safe, proof_get_program_header_rejects_out_of_range_index}` |
| Bound        | symbolic `[u8; 256]` + symbolic header + symbolic index |
| Gap          | Loops in `analyze_binary` / `collect_load_segments` are bounded with `e_phnum ≤ 2` so unwind stays tractable; the proof holds per-iteration but iteration count is restricted under symbolic execution. |
| Cited where  | [ADR-004](../docs/adr/004-cryptographic-integrity.md), `src/loader/elf.rs` |

## C-3: BuddyAllocator free() rejects every offset inside the reserved prefix

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/buddy-proofs::proof_free_rejects_reserved_prefix` |
| Bound        | reserved prefix size ∈ [16, 256] bytes; symbolic offsets across the full reserved range |
| Gap          | Generalizes a unit test from three hand-picked offsets to *all* offsets at the proven prefix bounds. Larger prefix sizes and the rest of the BuddyAllocator API surface (allocate, order_for_size, etc.) are not yet covered by harnesses; rely on host unit tests. |
| Cited where  | CLAUDE.md "BuddyAllocator template", `src/memory/buddy_allocator.rs` |

## C-4: Frame allocator add_region / reserve_region do not overflow on physical-address arithmetic

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/frame-proofs::{proof_add_region_overflow_safe, proof_add_region_idempotent_accounting, proof_allocate_returns_in_bounds, proof_allocate_free_roundtrip}` (11 harnesses total) |
| Bound        | symbolic region (base, length) pairs at u64::MAX boundary; bitmap state up to a small N (`MAX_FRAMES` is shrunk to 256 under `cfg(kani)` so symbolic-base proofs stay tractable) |
| Gap          | Allocator-state-explosion limits prove-able loop depth; mechanical wrap-boundary cases verified, but multi-region interactions beyond the symbolic budget rely on host unit tests as a regression gate. Two real overflow sites in `add_region`/`reserve_region` were found by these proofs and fixed (`saturating_add`) — see CLAUDE.md changelog 2026-04-21. **Honesty note (2026-05-30):** this crate silently stopped compiling once `zero_frame_range` added a `crate::hhdm_offset()` call the proof crate didn't stub, so for an unknown window this "Proven" status was *vacuous* — the suite is in no commit gate, so `make verify` erroring at `verify-frame` went unnoticed. Repaired with a crate-root stub; same pass added `proof_add_region_idempotent_accounting` (the free-frame double-count, P2.10b) and the `cfg(kani)` `MAX_FRAMES` shrink. The deeper fix is gating the suite, not the per-bug repairs. |
| Cited where  | CLAUDE.md changelog 2026-04-21, `src/memory/frame_allocator.rs` |

## C-5: Capability delegation cannot escalate rights

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::{proof_delegate_cannot_escalate_rights, proof_delegate_without_delegate_right_denied}` |
| Bound        | symbolic grantor rights ⊆ `CapabilityRights::all()`, symbolic delegated rights, exhaustive over the rights bitmask space |
| Gap          | The full `CapabilityManager` lifecycle (grant + revoke + delegate + lookup against a generation-counter `ProcessId`) is covered by 14 harnesses, but cross-process composition (sender's caps × receiver's caps × interceptor decision) is per-function — not yet a single end-to-end claim. Identity-binding is C-9 / C-10 below. |
| Cited where  | [ADR-000](../docs/adr/000-zta-and-cap.md), [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md), `src/ipc/capability.rs` |

## C-6: User-pointer slice validators reject every kernel pointer with non-zero length

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/userslice-proofs::{proof_read_kernel_root_with_nonzero_len_rejects, proof_write_kernel_root_with_nonzero_len_rejects, proof_read_addr_plus_len_overflow_rejects, proof_write_addr_plus_len_overflow_rejects}` (12 harnesses total across read + write) |
| Bound        | symbolic `(addr, len)` over the full u64 × usize space; symbolic page-table root / page-walk state |
| Gap          | The validators (typed `UserReadSlice` / `UserWriteSlice` from ADR-020) are proven safe at the syscall boundary; correctness of the page-walk *result* against actual page-table contents is enforced by the page-walker itself, not these harnesses. |
| Cited where  | [ADR-020](../docs/adr/020-typed-user-buffer-slices-at-syscall-boundary.md), `src/syscalls/user_slice.rs` |

## C-7: DTB byte-extraction primitives never panic on any (slice, offset)

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/dtb-proofs::{proof_be_reads_safe_for_any_offset, proof_header_rejects_undersized, proof_header_accepted_offsets_in_range, proof_parse_chosen_addr_length_contract, proof_parse_reg_pairs_bounded}` |
| Bound        | symbolic `[u8; 32]` + symbolic offset for byte-extraction; symbolic `[u8; 96]` for `parse_reg_pairs` with unwind 6; header proofs over `[u8; 40]` |
| Gap          | The end-to-end walker (`walk_dtb_slice`) is *not* yet proven memory-safe at the natural bound — its CBMC budget on macOS Apple Silicon exceeds one CPU-hour per run, and the fix needs walker restructuring, not unwind-tuning. See the deferred P-DTB-6 comment in `verification/dtb-proofs/src/lib.rs` for the trigger. Real bug surfaced and fixed by these proofs: `be_u32_at`/`be_u64_at` claimed "return 0 on overrun" but actually panicked with `attempt to add with overflow` at `usize::MAX - 8` — fixed with `checked_add` (commit `e99cbb8`). |
| Cited where  | [ADR-013](../docs/adr/013-riscv64-architecture-support.md) Decision 2, `src/boot/riscv.rs` |

## C-8: RecvMsg blocks on an empty queue and wakes on subsequent send

| Layer        | 1 |
| Status       | Tested |
| Backing      | `src/syscalls/dispatcher.rs` unit tests + integration tests via `make run` smoke runs across x86_64/aarch64/riscv64 |
| Bound        | N/A — tests pick representative inputs, not symbolic ones |
| Gap          | No proof that for *all* queue states the wake-up is delivered exactly once with no torn read. Concurrency claims (cross-CPU send + recv with intervening preemption) are not proof-shaped under Kani; eventually a TLA+ or seL4-style refinement target. |
| Cited where  | [ADR-005](../docs/adr/005-ipc-primitives-control-and-bulk.md), `src/ipc/mod.rs` |

## C-9: Heap allocation requires `init_kernel_heap()` to have completed first

| Layer        | 1 |
| Status       | Asserted |
| Backing      | `debug_assert!` at `src/memory/heap.rs::alloc` entry (CLAUDE.md changelog 2026-04-16) |
| Bound        | N/A — fires at the bad call-site in debug builds; silent in release |
| Gap          | Release builds lose the guard. The invariant is also documented in CLAUDE.md ("No heap allocation before `init_kernel_heap()` completes in `main.rs`"), but the only mechanical enforcement is the assert. A static analysis pass that traces reachable code from boot symbols and rejects allocator calls before the init point would be the upgrade. |
| Cited where  | CLAUDE.md "Critical Rules" / Development Convention 5, `src/memory/heap.rs` |

## C-10: Exit revokes every capability held by the exiting process

| Layer        | 2 |
| Status       | Tested |
| Backing      | `src/ipc/capability.rs::tests::{test_revoke_all_for_process_returns_count, test_revoke_all_clears_every_system_capability, test_revoke_all_for_process_preserves_other_processes}`; the table-level half is also proven by `verification/capability-proofs::proof_revoke_all_clears_endpoints_and_system_caps` |
| Bound        | N/A — tests pick representative cap states, not symbolic ones |
| Gap          | Cross-module property (ProcessTable + CapabilityManager) — Kani's per-function model can't state the claim because the postcondition mentions invariants from two different modules. Targeted for the planned Kani→Verus pivot once contracts compose. The deliberate-fail-in-Kani artifact is row C-11's planned scaffold. |
| Cited where  | [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md), `src/syscalls/dispatcher.rs::handle_exit` |

## C-11: Identity transcription invariant — every IPC message a process sends carries `Sender::Process` of that process's bound Principal at send time

| Layer        | 2 |
| Status       | Aspirational |
| Backing      | prose only — [ADR-026](../docs/adr/026-identity-transcription-at-the-kernel-ring.md) |
| Bound        | N/A |
| Gap          | The entire claim. The property spans `IpcManager::send_message_with_capability` (builds the message with the bound Principal as its sender) + `CapabilityManager::verify_access` (cap check) + `ProcessTable::lookup` (resolves caller's Principal) + `IpcInterceptor` (potential tampering). Four modules, three lock domains, no Kani vocabulary for stating it. The deliberate-Kani-failure step in the planned pivot turns this row's `Backing:` into "Kani harness X (deliberately fails to discharge); Verus harness Y (proven)" once the artifact lands. |
| Cited where  | [ADR-026](../docs/adr/026-identity-transcription-at-the-kernel-ring.md), [identity.md](../docs/identity.md), [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md) |
| Revisit when | Verus proof crate `verification/identity-proofs-verus/` lands with this claim as row 1; per the Kani→Verus pivot plan in `~/.claude/projects/.../memory/project_verification_claims_and_verus_pivot.md`. The ipc-proofs-failed/ Kani harness is the load-bearing artifact justifying the pivot. |

## C-12: ObjectStore put/get is gated by Principal-based authorization across the fs-service ↔ kernel boundary

| Layer        | 2 |
| Status       | Aspirational |
| Backing      | prose only — [ADR-003](../docs/adr/003-content-addressed-storage-and-identity.md), [ADR-010](../docs/adr/010-persistent-object-store-on-disk-format.md) |
| Bound        | N/A |
| Gap          | Whole claim. Closer to Kani's reach than C-11 (cap-table state is bounded), but cross-process composition (caller's Principal × object owner × ARCSIG signature verification per ADR-010) puts it in Verus territory once the toolchain is paid for. Targeted as the second proof on the Verus crate after C-11 lands. |
| Cited where  | [ADR-003](../docs/adr/003-content-addressed-storage-and-identity.md), [ADR-010](../docs/adr/010-persistent-object-store-on-disk-format.md), [identity.md](../docs/identity.md) |
| Revisit when | C-11 has a Verus proof in CI; the toolchain is then paid-for and C-12 is the next consumer. |

## C-13: Zero-trust — no operation in CambiOS is implicitly trusted

| Layer        | 3 |
| Status       | Aspirational  *(and always will be)* |
| Backing      | prose — [PHILOSOPHY.md](../docs/PHILOSOPHY.md), [ADR-000](../docs/adr/000-zta-and-cap.md), [SECURITY.md](../docs/SECURITY.md) |
| Bound        | N/A |
| Gap          | This is a meaning-claim, not a proof-shape. Adjudicated by ADR review, threat-model coverage, and red-team — never by a verifier. The doc records it explicitly so future readers know the project's verification strategy is *part of* its zero-trust posture, not a substitute for it. The constituent guarantees that *do* compose into "zero-trust" are split out as Layer-2 rows above (C-5 capability non-escalation, C-6 user-pointer validators, C-10 capability revocation, C-11 identity transcription, C-12 storage authorization). |
| Cited where  | [PHILOSOPHY.md](../docs/PHILOSOPHY.md), [CambiOS.md](../docs/CambiOS.md), [ADR-000](../docs/adr/000-zta-and-cap.md), [SECURITY.md](../docs/SECURITY.md) |
| Revisit when | Never (Layer-3). The constituent Layer-2 rows have their own triggers; this row stays Aspirational and acts as the integrator. |

## C-14: AI watches, flags, and sandboxes — but does not write policy

| Layer        | 3 |
| Status       | Aspirational |
| Backing      | prose — [PHILOSOPHY.md](../docs/PHILOSOPHY.md), [ADR-026](../docs/adr/026-identity-transcription-at-the-kernel-ring.md) §3, [SECURITY.md](../docs/SECURITY.md) |
| Bound        | N/A |
| Gap          | A meaning-claim about where AI sits in the trust hierarchy. The mechanical commitment is "AI takes containment action (flag + narrow caps) but does not author the policy that's being enforced" — adjudicated by reviewing every AI-adjacent feature against the rule, never by a verifier. Identity transcription (C-11) is the Layer-2 manifestation of *part* of this stance: the kernel does not branch on AID values, so an AI-mediated decision can never be hidden inside an apparently-mechanical transcription. |
| Cited where  | [PHILOSOPHY.md](../docs/PHILOSOPHY.md), [ADR-026](../docs/adr/026-identity-transcription-at-the-kernel-ring.md), `~/.claude/projects/.../memory/feedback_ai_watches_flags_sandboxes.md` |
| Revisit when | Never (Layer-3). Tracked here so the project's verification strategy stays honest: this is the AI-trust commitment the *rest* of the architecture is being built to make believable, and it cannot be discharged by proof alone. |

## C-15: ProcessTable lookups reject a stale ProcessId whose slot has been reused

| Layer        | 2 |
| Status       | Tested |
| Backing      | `src/process.rs::tests::{process_table_rejects_stale_generation_on_reads, process_table_stale_id_cannot_destroy_current_occupant}` |
| Bound        | N/A — tests pick representative (slot, generation) pairs, not symbolic ones |
| Gap          | Found and fixed a *live* confused-deputy. Every `ProcessTable` read/mutate path (`get_page_table_root`, `get_heap_base`, `get_heap_size`, `vma`, `vma_mut`, `slot_occupied`, `allocate_for`, `free_for`, `destroy_process`) indexed by `slot()` without checking the generation counter that `destroy_process` bumps on reuse. A stale `creator_pid`/`peer_pid` held in a long-lived channel record therefore resolved to the slot's *new* occupant — `teardown_channel_mappings` freed the wrong process's VMA region and unmapped/tombstoned pages out of an unrelated process's page table. All paths now route through `ProcessTable::resolve` (range + generation + occupancy). Not yet a Kani harness: the `&'static mut` slot array plus a frame-allocating, HHDM-writing `ProcessDescriptor::new` need a `verification/process-proofs` stub crate (mirroring `capability-proofs`) before the property is symbolic. The generation predicate itself is a trivial `!=`; the value of a proof here is cross-path coverage, which the host tests already give. |
| Cited where  | [ADR-019](../docs/adr/019-process-fault-reaping-and-peer-generation.md), `src/process.rs::resolve`, `src/syscalls/dispatcher.rs::teardown_channel_mappings` |
| Revisit when | A `verification/process-proofs/` crate lands (stubs for memory/paging/config, mirroring capability-proofs) — then this row's Backing gains a Kani harness driving create→destroy→reuse→stale-lookup over a symbolic generation, and Status moves Tested → Proven. |

## C-16: An aarch64 TLB shootdown orders the unmapped PTE write before the broadcast invalidation, so no remote core retains a live mapping after the shootdown returns

| Layer        | 2 |
| Status       | Aspirational |
| Backing      | Barrier emitted, disassembly-confirmed (WI-1, `4f29675`): `dsb ishst` precedes every broadcast `tlbi ...is` in `shootdown_page` / `shootdown_range` / `shootdown_all`, with the trailing `dsb ish; isb` retained. Arm ARM DDI 0487 requires the store-ordering `DSB ISHST` before a broadcast TLBI so the PTE write is observable to the invalidate. Not a test, not a proof - the witness is the emitted instruction plus the spec rule. |
| Bound        | The three shootdown primitives in `src/arch/aarch64/tlb.rs`; every unmap path that reaches them. |
| Gap          | QEMU TCG is too strongly ordered to witness the race, so a green boot proves only no-regression and no test can exercise it; no herd7/litmus or Kani weak-memory model exists. The claim rests on (a) the `dsb ishst` being present in the emitted code and (b) the Arm ARM ordering rule being applied correctly - neither is machine-checked. The TLBI *completion* ordering (trailing `dsb ish`) was already correct before WI-1; only the *pre-TLBI store* ordering was missing. |
| Cited where  | `src/arch/aarch64/tlb.rs`, WI-1 (`4f29675`), `notes/audit-concurrency-cfg-parity.md` finding A |
| Revisit when | Real weakly-ordered aarch64 SMP hardware is in the test loop, OR a herd7/litmus or Kani weak-memory model of the shootdown handshake is added to CI - then Status can move toward Tested/Proven. |

## C-17: A riscv64 TLB-shootdown responder always observes the current request payload, never a stale VA/page-count from a prior shootdown

| Layer        | 2 |
| Status       | Aspirational |
| Backing      | Fences emitted, disassembly-confirmed (WI-2, `3cb182b`): `fence rw, w` (Release) before the SBI IPI send in `broadcast_shootdown`, and `fence r, rw` (Acquire) in the inlined `handle_ipi` after clearing `sip.SSIP` and before the payload loads. RISC-V RVWMO: release/acquire synchronize only on the *same* location, so the `SHOOTDOWN_ACK` counter does not order the *payload* (a different location), and neither the SBI IPI nor trap entry is a cross-hart fence - the explicit fence pair is the message-passing happens-before edge. Not a test, not a proof. |
| Bound        | `broadcast_shootdown` + `handle_ipi` in `src/arch/riscv64/tlb.rs`; the `SHOOTDOWN_VA` / `SHOOTDOWN_PAGES` payload. |
| Gap          | QEMU TCG cannot reproduce the stale-read race (it serializes the IPI under a strong model), so no test witnesses it; no litmus/Kani RVWMO model exists. The claim rests on (a) both fences being present in the emitted code and (b) the RVWMO message-passing argument being correct - neither is machine-checked. The `SHOOTDOWN_ACK` release/acquire counter (a separate location) was already correct and is unchanged; only the payload publication lacked an edge. |
| Cited where  | `src/arch/riscv64/tlb.rs`, WI-2 (`3cb182b`), `notes/audit-concurrency-cfg-parity.md` finding B |
| Revisit when | Real riscv64 SMP hardware is in the test loop, OR a herd7/litmus or Kani RVWMO model of the shootdown handshake is added to CI - then Status can move toward Tested/Proven. |

## C-18: Revoking another process's capability requires the `revoke` right on that endpoint, and a process cannot revoke its own capability through this path

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::{proof_revoke_without_revoke_right_rejected, proof_revoke_self_rejected, proof_revoke_with_revoke_right_removes_capability}` |
| Bound        | 3-slot `CapabilityManager`, one endpoint, holder with `SEND_ONLY`. The revoker's standing is symbolic: no capability on the endpoint, or any combination of send / receive / delegate with `revoke` clear (denied); `revoke` set with the other three rights symbolic (allowed). |
| Gap          | Authority paths 1 and 3 of ADR-007 § "Who can revoke" (original grantor, policy service) are not implemented, so nothing is proven about them. The proof is per-function on the capability table: it does not cover `handle_revoke_capability`'s argument handling, the audit emit (compiled out of the proof crate), or channel-role unmap (stubbed in the kernel). History worth keeping: these three harnesses replace one for the retired bootstrap-only rule, which stopped compiling on 2026-09-15 (`e40096e`). From that commit until this row landed the capability crate did not build, and its required CI check reported success without running, because the workflow skips Kani when no proof input changes. Rows C-5 and C-10 were not backed during that window. |
| Cited where  | [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md) § "Who can revoke", `src/ipc/capability.rs::CapabilityManager::revoke` |

## C-19: No process is bound to a value the message sender field reserves, so no process's messages carry the kernel origin

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::proof_bind_principal_refuses_reserved_sender_values`; host tests `src/ipc/capability.rs::tests::test_bind_principal_refuses_reserved_values`, `src/ipc/mod.rs::tests::test_send_with_capability_stamps_every_endpoint_as_the_process` |
| Bound        | 3-slot `CapabilityManager`, one registered process, the AID fully symbolic (every 32-byte value). Kani checks: a value that `cambios_abi::WireSender::decode` reads as unstamped or kernel is refused with `ReservedPrincipal` and leaves the process unbound; any other value binds and is returned unchanged by `get_principal`. The harness fails when the refusal is removed (checked 2026-11-22). |
| Gap          | This is the table half of identity.md's forgery argument (closure 1). The other half, that a process's messages are stamped from this table and a `Sender::Kernel` message is built only by `ShardedIpcManager::send_from_kernel`, rests on the type (the private `Message::from_kernel` constructor) and on host tests, not on a proof; stating it needs the IPC send path in a proof crate. Overlaps C-11's gap. |
| Cited where  | [identity.md](../docs/identity.md) § Kernel transcribes; never interprets, `src/ipc/capability.rs::CapabilityManager::bind_principal`, `cambios-abi::WireSender` |

## C-20: An endpoint the manifest does not reserve has at most one registrant, and a reserved endpoint admits only the AID (Autonomic Identifier, the 32-byte Principal; ADR-025) it is reserved for

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::{proof_unreserved_endpoint_admits_one_registrant, proof_unregister_frees_every_registration, proof_reserved_endpoint_admits_only_its_aid, proof_registration_confers_send_and_receive_only, proof_receive_admits_only_the_registrant}`; host tests `src/ipc/capability.rs::tests::{test_register_*, test_unregister_process_*, test_registration_*, test_receive_needs_the_right_and_the_registration, test_reserved_endpoint_has_one_reader_at_a_time}` and `src/ipc/mod.rs::tests::test_recv_with_capability_admits_only_the_registrant`; from ring 3, the `ep-takeover` and `ep-rights` stages of `user/regression-probe` (`make run-regress`) |
| Bound        | 3-slot `CapabilityManager`, two registered processes. Unreserved: the endpoint id is symbolic over the proof crate's registrant table (8 records; the kernel's has 64); the second process's registration is refused with `HeldByAnother`, it holds no right on the endpoint (every non-empty combination of rights checked), and the first process's record and capability are unchanged. Exit: three symbolic endpoint ids, two held by the process that is unregistered; afterwards no record names it (symbolic probe id), the other process's record is unchanged and the registration's decision admits another process to a freed endpoint (the decision half since 2026-12-18; before, a whole second registration). Reserved (on the decision half of the registration since 2026-12-18): for every endpoint id, every AID the caller is bound to and every reservation AID, the decision admits the caller exactly when the two AIDs are equal and refuses with `NotReservationOwner` otherwise; a process with no Principal bound is refused, and so is one whose bind was refused (C-19), so a reservation naming the all-zero AID or the kernel origin admits no process. Before that date the harness ran the whole call with the caller's AID one fixed value. What a registration confers (added 2026-12-15): for every endpoint id and every set of rights held beforehand, the rights afterwards are send and receive plus exactly the `delegate` and `revoke` held before; before that date a registration conferred all four (issue #19). One reader (added 2026-12-15): of two processes on one endpoint, `verify_receive` admits exactly the one the registrant record names, whether or not the second has replaced the first, and a process holding the receive right without the record is refused. From ring 3, `ep-rights`: a process that registered an endpoint is refused when it tries to revoke another process's capability on it. |
| Gap          | Per-function on the capability table: the proof does not cover `handle_register_endpoint` (the reservation lookup, the audit record, the queue clear that follows a granted registration), which the ring-3 stage exercises on one endpoint. The registrant table is 8 records in the proof crate against 64 in the kernel; nothing in the code depends on the count except the bound of one loop. A process that is mid-exit holds its registrations until `reap_process` reaches the capability cleanup, which is after its parent is woken (ADR-019 § Reap-path lock order): a parent that respawns at once can be refused for that instant, and no test covers the window. Two live processes bound to one AID can both register that AID's reserved endpoint; the second replaces the first as registrant (the restart case of ADR-018 § Endpoint reservation check), and nothing limits a manifest row to one live instance. The one-reader harness replaces the registrant through the effect half of the registration (`install_registrant_for_proof`, compiled only under Kani), not through `register_endpoint`: reaching a replacement through the whole call takes the 32-byte AID comparison, whose loop bound made the harness 35 million solver variables. That the decision half admits a second process only for a reserved endpoint's AID is the third harness; that `register_endpoint` is the decision followed by the effect is two lines, read, and the host test `test_reserved_endpoint_has_one_reader_at_a_time` runs the whole call. Since 2026-12-18 the third harness enters at the decision half too (`registration_decision_for_proof`, compiled only under Kani). Through the whole call it had grown from 11.3 million solver variables to 26.5 million with the three IPC commits of 2026-12-15, and from that day the CI job stopped inside it with the runner shut down, so CI solved eight of this crate's 26 harnesses until the change. On the decision half it is 1.75 million variables. The cost: no harness now runs `register_endpoint` with a reservation and a caller it admits. That a refusal changes nothing rests on the decision taking `&self`; that an admitted caller gets what the effect harnesses prove rests on the effect half not being given the reservation. Both are read from the two signatures, and the host tests `test_register_reserved_endpoint_*` and `test_register_refusals_change_nothing` run the whole call on fixed AIDs. |
| Cited where  | [ADR-018](../docs/adr/018-init-process-and-boot-manifest.md) § 3 (unreserved endpoints are first-come) and § Endpoint reservation check, `src/ipc/capability.rs::CapabilityManager::register_endpoint` |

## C-21: Every refusal the syscall dispatcher returns as `PermissionDenied` writes an audit record that names the caller and what was refused

| Layer        | 2 |
| Status       | Tested |
| Backing      | `src/syscalls/dispatcher.rs::tests::{every_permission_denied_goes_through_a_recording_helper, declared_fn_reads_the_forms_this_file_uses}`; from ring 3, the `denial-record` stage of `user/regression-probe` and the two audit lines `make run-regress` requires (`REGRESS_REQUIRES` in the Makefile) |
| Bound        | The host test reads the dispatcher's own source up to its test module. `SyscallError::PermissionDenied` is named in three functions and no other: `deny` (writes `enforce.syscall_denied` with the syscall number), `deny_endpoint` (writes `cap.denied` with the endpoint) and `spawn_load_error` (the loader has already written `loader.binary_rejected`). Each of the two event constructors is called once, in its helper. From ring 3, two refusals: a `TryRecvMsg` on an endpoint the caller holds no right on and a `Spawn` of an init-only row; both return `PermissionDenied`, and the run fails unless `audit-tail` prints a `cap.denied` line for that endpoint and an `enforce.syscall_denied` line for that syscall number. |
| Gap          | A scan of source text, not a proof. It shows no handler builds the error without a helper; it does not show every path that should refuse reaches one. A handler that answers a refusal with another error (`InvalidArg`, `EndpointNotFound`) writes no record and the test does not see it. `audit::emit` is compiled out of host tests, so the host test observes no record; the ring-3 stage observes two of the sites. The record is staged per CPU and can be dropped when the staging ring is full (ADR-007; `AuditInfo` reports the drop count). `spawn_load_error`'s record is the loader's and this row does not check it. Refusals made below the dispatcher reach it as an error it maps (`IpcError::PermissionDenied`, `ChannelError::PermissionDenied`); a new error variant that means refusal has to be mapped to a helper by hand. |
| Cited where  | [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md) (the audit taxonomy: which layer refused), CLAUDE.md § Formal Verification (enforcement fails closed: deny and audit), `.claude/rules/syscalls.md` § Refusals |

## C-22: A message's `from` is one of the sender's own registered endpoints or zero, and zero is nobody's endpoint

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::{proof_from_is_the_senders_own_endpoint_or_none, proof_endpoint_zero_is_never_registered}`; host tests `src/ipc/capability.rs::tests::{test_sender_*, test_register_endpoint_zero_is_refused}` and `src/ipc/mod.rs::tests::{test_send_with_capability_writes_the_from_it_is_given, test_send_with_capability_refuses_endpoint_zero}`; from ring 3, the `from-unregistered`, `from-named` and `ep-zero` stages of `user/regression-probe` (`make run-regress`) |
| Bound        | 4-slot `CapabilityManager`. Two processes each hold one endpoint (any two distinct ids in the proof crate's 8-record table); the sender also holds a capability with any rights on the other's. Naming no endpoint answers the sender's own; naming any `u32` answers that endpoint only when the sender is its registrant and is `AccessDenied` otherwise, whatever capability it holds there; a process that has registered nothing gets zero. Endpoint 0: for no reservation, for a reservation of the caller's own AID and for any other AID, the registration is `SentinelEndpoint`, the record stays `Free` and the caller holds no right on 0. From ring 3: a child that has registered nothing sends with `from = 0`; a named endpoint the caller does not hold is refused; a registration of 0 and a send to 0 are refused. Against the kernel before the fix the same stages failed: the child's `from` was 18, the number of its process slot and of the shell's endpoint (issue #18). |
| Gap          | The proof is of `CapabilityManager::sender_endpoint`. That `handle_write` passes its answer, and nothing else, to the message is by reading and by the host test on `send_message_with_capability`; the kernel's own sends write a `from` of the kernel's choosing and are outside the statement. The default is the *first* endpoint a process registered, which for a service that calls another service is its command endpoint: such a service has to name a second endpoint, and nothing checks that it does. A receiver that ignores `from` and answers a number carried in the payload is outside the statement too (the compositor's `CreateWindow.reply_endpoint` is one). |
| Cited where  | [ADR-005](../docs/adr/005-ipc-primitives-control-and-bulk.md) § 1, `src/ipc/capability.rs::CapabilityManager::sender_endpoint`, `.claude/rules/syscalls.md` § Write |

## C-23: A user send to an ordinary endpoint is admitted only by a table grant or by a reply right, a reply right for an endpoint exists only while that endpoint's current registrant has written to its holder, and no send to an endpoint with the kernel at one end is admitted by either

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/capability-proofs::{proof_send_decision_is_the_gate_then_grant_or_reply_right, proof_reply_right_is_set_only_by_the_registrants_enqueue, proof_reply_right_ends_when_the_registrant_exits, proof_reply_right_ends_when_the_registrant_is_replaced}`; host tests `src/ipc/capability.rs::tests::{test_reply_right_*, test_no_reply_right_*, test_send_*, test_repeat_registration_keeps_reply_rights, test_reply_rights_do_not_survive_slot_reuse, test_revoke_all_clears_reply_rights}` and `src/ipc/mod.rs::tests::test_send_with_capability_{lets_the_receiver_answer, reply_right_ends_with_the_client, grants_nothing_when_the_send_fails, refuses_kernel_endpoints_to_a_reply_right_holder}` |
| Bound        | 2- and 3-slot `CapabilityManager`, the proof crate's 8-endpoint space with four ids standing for the kernel's four (`KernelEndpoint`, the kernel's own classification, included as it is). The decision: a service holds one endpoint and possibly a capability with any rights on any endpoint, kernel endpoints included, and a client has possibly written to it; for every `u32` target, `verify_send` is `Ok` exactly when the target is ordinary and the table grants send or the reply right is set, every refusal is `AccessDenied`, and no reply right is held for a kernel endpoint. Set only by the enqueue: two processes each hold an endpoint or none; for a `from` computed for either process naming any endpoint or none, and any destination, a right is recorded exactly when `from` is an endpoint the sender is the registrant of, neither end is a kernel endpoint and the destination has a registrant; it is recorded in that registrant for `from`; and neither process holds any other reply right afterwards. Exit: after the registrant is unregistered the right to its endpoint is gone and the send refused, and the next process in its slot holds none for any endpoint id. Replacement: after a second process becomes the endpoint's registrant no process holds a right to it, the replaced process holds none at all, and the send is refused until the new registrant writes. |
| Gap          | Per-function on the capability table. Not covered: that `send_message_with_capability` records the right only after the enqueue succeeded and under the same lock hold as the check (host test `…grants_nothing_when_the_send_fails`, and by reading); that the kernel's own sends (`ShardedIpcManager::send_from_kernel`) and the block driver's reply path never reach the recording step (by reading: neither takes the capability manager); the dispatcher's gates on the four kernel endpoints, which run first. The replacement harness enters at `install_registrant_for_proof`, as C-20's one-reader harness does and for the same reason. A repeat registration by the same process keeping its rights is host-tested, not proven; it is the direction in which a mistake clears too much. The right is standing: nothing takes it back while the registrant holds the endpoint, and nothing bounds what a holder sends with it but the queue. **No boot exercises any of this:** every manifest row still holds send on every endpoint, so every send is admitted by a grant and the reply right decides none. The ring-3 stages that would show it (a refused send, the same send admitted after the peer writes, the right gone after the peer exits) arrive with the manifest change that removes the wildcard. Revisit when: build-manifest stops emitting the wildcard grant (ADR-018 wire format v3). |
| Cited where  | [ADR-005](../docs/adr/005-ipc-primitives-control-and-bulk.md) § 1, [ADR-002](../docs/adr/002-three-layer-enforcement-pipeline.md) § Mandatory Enforcement, `src/ipc/capability.rs::CapabilityManager::{verify_send, note_user_enqueue}`, `src/ipc/kernel_endpoint.rs` |

## C-24: A scheduler entry clears `leaving`, writes a saved context, or makes a switch decision only when the frame it was handed lies on the kernel stack of the task its CPU is recorded as running

| Layer        | 2 |
| Status       | Proven |
| Backing      | `verification/scheduler-proofs::{proof_check_accepts_exactly_a_frame_on_the_recorded_stack, proof_accepted_entry_is_off_the_stack_it_stops_protecting, proof_token_is_refused_after_a_switch_and_from_another_scheduler, proof_switch_records_the_task_it_leaves, proof_purge_keeps_the_stack_and_reap_clears_only_its_task, proof_usable_token_is_on_the_recorded_stack_at_every_step, proof_no_write_off_the_recorded_stack_within_one_entry, proof_kernel_stack_is_one_allocation_below_its_top, proof_separate_allocations_share_no_address, proof_refusal_decision_is_the_run_against_the_bound}`; host tests `src/scheduler/entry.rs::tests` and `src/scheduler/mod.rs::tests::{test_entry_*, test_second_check_after_a_decision_is_refused, test_two_checks_then_two_decisions_refuses_the_second_decision, test_repick_then_switch_in_one_entry_both_go_through, test_token_*, test_refused_yield_halts_at_the_first_refusal, test_interrupt_entries_continue_on_a_refusal_and_halt_at_the_bound, test_model_migration_never_takes_a_stack_in_use}`; at boot, `make run-regress` requires zero refused entries on every CPU |
| Bound        | The proof is of `src/scheduler/entry.rs`, the kernel's file, from every combination of its state's field values (any CPU index, any recorded task or none, any `leaving`, both refusal counts over their whole range), not only from states its methods reach. The check: for every frame and every answer to "which stack is this task's" (any stack the type admits, or none), an entry is accepted exactly when a task is recorded and the frame lies in its stack; accepted, it clears `leaving`, resets the run of refusals and changes nothing else; refused, it changes only the two refusal counts, so `leaving` is cleared by an accepted entry only. With the recorded task's stack and the left task's stack separate allocations, an accepted entry's frame is not on the stack of the task `leaving` stops naming. The token test: for every state and every token, `usable` answers `Ok` exactly for this scheduler's token while `leaving` is clear. The claim at each write, two ways. By induction over the steps of one entry, with no bound on their number: from any state in which a token of this entry, while `leaving` is clear, is on the recorded stack, a check or a write (the token test, then nothing or a switch to any task) finds the token's frame on the recorded stack and leaves such a state. And run: every entry of up to five steps from any state, each step a check or a write on either of two held tokens, over any assignment of separate stacks to tasks; among them two checks then two decisions, a check then a switch then a tick-only call or a save step, and a re-pick then a switch. The stack type: `from_top` gives a stack exactly for a 16-aligned top with a whole allocation below it not starting at address 0, and two stacks share no address exactly when their tops are at least one stack apart. The refusal decision: halt exactly at a run of `MAX_CONSECUTIVE_OFF_STACK`. |
| Gap          | Per-file. A write here is the token test followed by an assertion; that each of the scheduler's writing methods (`isr_tick_only`, `isr_tick_and_schedule`, `isr_kick`, `voluntary_yield`, `schedule`) opens with that test and writes nothing when it refuses is by reading `src/scheduler/mod.rs` and by the host tests, not proven: that file is in no proof crate. Three facts are assumed, as ADR-001 states them: the scheduler answers the check with the true bounds of the task's stack (`note_entry` builds them from the task record's `kernel_stack_top`); two tasks' stacks are separate `KERNEL_STACK_SIZE` allocations (the kernel heap's allocator, unproven); the architecture hands each entry the address of the frame it pushed (by reading each backend; one boot with a wrong frame showed the refusal and the count). One entry is assumed to stay on one stack, to hold the scheduler's lock from its check to its last write, and to drop its tokens when it ends; purge and reap are taken to run outside entries. The types enforce none of these, and with a token kept across entries the claim is false. A switch decision that makes current the dying task it leaves breaks `EntryState`'s third invariant (`leaving` then names the current task); the claim holds through it, and that the scheduler never makes one is by reading (a purged task is in no ready queue). Nothing here covers the architecture code between an entry's return and its stack switch, which interrupt masking still guards (ADR-001 § Task Migration). `TaskId` and `KERNEL_STACK_SIZE` are stand-ins in the proof crate, the size at the kernel's value, copied by hand. The halt at the eighth consecutive refusal is proven as a decision and host-tested at the entry points; no boot has shown it. |
| Cited where  | [ADR-001](../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration, `src/scheduler/entry.rs::EntryState::{check, usable}`, `src/scheduler/mod.rs::Scheduler::note_entry` |

---

# Status summary

As of 2026-12-22:

| Status | Layer 1 | Layer 2 | Layer 3 | Total |
| --- | --- | --- | --- | --- |
| Proven | 0 | 13 | 0 | 13 |
| Tested | 1 | 3 | 0 | 4 |
| Asserted | 1 | 0 | 0 | 1 |
| Aspirational | 0 | 4 | 2 | 6 |
| **Total** | **2** | **20** | **2** | **24** |

The shape is what it should be at this stage: most of the load-bearing safety properties (parsers, allocator, capability manager, user-slice validators) have proof backing; the cross-module identity / authorization properties are honestly Aspirational with a concrete pivot plan; the meaning-claims are Aspirational by their nature and the doc explicitly says so. The two weak-memory TLB-shootdown ordering invariants (C-16, C-17) are a third honest-Aspirational kind: the barrier/fence is provably emitted (disassembly) but the only witness QEMU can give is no-regression, so real weakly-ordered SMP hardware or a litmus/Kani model is the path to a stronger status.

Counts are not the goal; the goal is that the gap is named everywhere it exists.
