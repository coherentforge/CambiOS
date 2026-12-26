---
paths:
  - "src/syscalls/**"
  - "cambios-abi/**"
  - "user/libsys/**"
  - "user/libsys-rt/**"
---

# Syscall Numbers

The canonical list is the `SyscallNumber` enum in [cambios-abi/src/lib.rs](../../cambios-abi/src/lib.rs) ([ADR-024](../../docs/adr/024-syscall-abi-crate.md)); [src/syscalls/mod.rs](../../src/syscalls/mod.rs) re-exports it. That enum is the ABI. Run `make stats` for the current count. Handlers live in [src/syscalls/dispatcher.rs](../../src/syscalls/dispatcher.rs), and what each one does is read there. The enum does not show a number an ADR has reserved and no commit has added; [Numbers an ADR has reserved](#numbers-an-adr-has-reserved) below does. Adding a syscall: [docs/dev-notes/syscall-workflow.md](../../docs/dev-notes/syscall-workflow.md).

What a change to a handler keeps:

- **Retired slots are never reused**: 11, 18, 31 and 36. The enum's comments say what each was.
- **Refusals**: every `PermissionDenied` the dispatcher returns is built by `deny(ctx)` or `deny_endpoint(ctx, endpoint)`, and each writes one audit record ([ADR-007](../../docs/adr/007-capability-revocation-and-telemetry.md)) before it returns. A system-capability check is `require_system_capability(ctx, kind)?`. The host test `every_permission_denied_goes_through_a_recording_helper` reads the dispatcher's source and fails when a handler names the error or either event constructor itself; the one `PermissionDenied` built elsewhere is `spawn_load_error`'s, whose record is the loader's. A manager other than the capability manager being absent (IPC, channel, cluster, object store, audit ring) is an availability error, not a refusal, and writes no record.
- **Write**: which endpoint a message's `from` names, and the reply right a receiver answers by, are [ADR-005](../../docs/adr/005-ipc-primitives-control-and-bulk.md) § 1 (`CapabilityManager::sender_endpoint`, `verify_send`). Every manifest row still grants send on every endpoint, so today the reply right decides no send.

## Numbers an ADR has reserved

A number is taken from the moment an ADR reserves it ([cambios-abi/src/lib.rs](../../cambios-abi/src/lib.rs) § Stability: assigned or reserved, never reused), and the code cannot show a reservation. This table does, for the three append-only number spaces. An ADR that reserves a number takes the next one above both the code's highest and this table's highest for that space, and adds its row in the same change. The row is removed by the commit that adds the number to the code. Reserved numbers need not reach the code in order: a row below the code's highest stands until the code assigns its number. `make check-adrs` holds the table and the ADRs to each other: it fails on a number an ADR body states that the code has neither assigned nor retired with no row here, on a row no ADR body states, on a row whose number the code has taken, and on one number under two names. It reads the first cell's leading words (Syscall, Audit kind, System capability), the number, and the first name in backticks, which for an audit kind is the wire name; it does not read an ADR's Divergence section, so a reservation is stated in the body. The table exists because [ADR-038](../../docs/adr/038-sandboxed-guest-processes.md) and [ADR-039](../../docs/adr/039-network-stack-architecture.md) both reserved syscalls 76 and 77 and audit kind 23 from 2026-11-28 to 2026-12-19 (ADR-038 § Divergence 2026-12-19).

| Space (where the code's list is) | Number | Name | Reserved by |
|---|---|---|---|
| Syscall (`SyscallNumber`, cambios-abi) | 76 | `GetEntropy` | ADR-039 § 12 |
| Syscall | 77 | `EndpointOwner` | ADR-039 § 12 |
| Syscall | 78 | `WaitEndpoints` | ADR-039 § 12 |
| Syscall | 79 | `SpawnGuest` | ADR-038 § 2 |
| Syscall | 80 | `KillTask` | ADR-038 § 7 |
| Audit kind (`AuditEventKind`, cambios-abi) | 23 | `chan.peer_violation` | [ADR-007](../../docs/adr/007-capability-revocation-and-telemetry.md) § Divergence 8, ADR-039 § 12 |
| Audit kind | 24 | `proc.guest_spawned` (`GuestSpawned`) | ADR-038 § 8 |
| Audit kind | 25 | `proc.killed` (`ProcessKilled`) | ADR-038 § 8 |
| System capability (`system_caps`, cambios-manifest) | 11 | `CREATE_GUEST` | ADR-038 § 1 |
