# CambiOS Security Architecture

This document maps the zero-trust enforcement points in the CambiOS microkernel — *what* is enforced, *where* in the code, and *why*. It is the security-specific reference; project-wide implementation status (what's built vs. designed vs. planned, test counts, phase markers) lives in **[STATUS.md](../STATUS.md)**.

Where this page and the code disagree, the code is right and this page has a bug. Each claim here is tracked against its evidence in [verification/CLAIM-EVIDENCE-MAP.md](../verification/CLAIM-EVIDENCE-MAP.md), and open defects are cited by issue number (`#nn`) beside the claim they limit.

**Required reading by topic:**
- Foundational security *decision* (why capabilities, why zero-trust): [ADR-000](adr/000-zta-and-cap.md)
- Enforcement *pipeline* decision (why three layers, why this ordering): [ADR-002](adr/002-three-layer-enforcement-pipeline.md)
- Content-addressed storage and identity: [ADR-003](adr/003-content-addressed-storage-and-identity.md)
- Cryptographic integrity (signed binaries, signed objects): [ADR-004](adr/004-cryptographic-integrity.md)
- IPC primitives — control path and bulk-data channels: [ADR-005](adr/005-ipc-primitives-control-and-bulk.md)
- Policy service — externalized syscall policy decisions: [ADR-006](adr/006-policy-service.md)
- Capability revocation and audit telemetry: [ADR-007](adr/007-capability-revocation-and-telemetry.md)

---

## Enforcement Status Summary

This table maps every enforcement point to its code location and *what* it does. For the project-wide "is X built yet" view, see [STATUS.md § Subsystem status](../STATUS.md#subsystem-status).

| Enforcement Point | Status | Blocks on Failure | Where |
|---|---|---|---|
| ELF entry point validation | **Enforced** | Binary not loaded | `loader/mod.rs` |
| ELF kernel space rejection | **Enforced** | Binary not loaded | `loader/mod.rs` |
| ELF W^X enforcement | **Enforced** | Binary not loaded | `loader/mod.rs` |
| ELF segment overlap detection | **Enforced** | Binary not loaded | `loader/mod.rs` |
| ELF memory limit | **Enforced** | Binary not loaded | `loader/mod.rs` |
| ELF Ed25519 signature verification | **Enforced** | Binary not loaded | `loader/mod.rs` (`SignedBinaryVerifier`) |
| Capability check (IPC send) | **Enforced** (a send grant, or the reply right) | `PermissionDenied` | `ipc/capability.rs` (`verify_send`), `ipc/mod.rs` |
| Capability check (IPC recv) | **Enforced** (the receive right and the endpoint's registrant record, together) | `PermissionDenied` | `ipc/capability.rs` (`verify_receive`), `ipc/mod.rs` |
| Capability delegation validation | **Enforced in the table** (`delegate_capability`: no escalation, the `delegate` right required). No syscall reaches it. | `AccessDenied` | `ipc/capability.rs` |
| Layer 1 syscall pre-dispatch check (per-service syscall profiles) | **Enforced** (`policy::policy_check` asks the user-space policy service, which answers from the profiles in the signed boot manifest; an unanswered query is a denial; live since 2026-10-27) | `PermissionDenied` | `syscalls/dispatcher.rs`, `policy/mod.rs`, `user/policy-service/` |
| Interceptor: IPC send policy | **Enforced** for endpoint bounds and payload size. Its self-send rule compares a process slot with an endpoint number and is not a real check (#27). | `PermissionDenied` | `ipc/mod.rs`, `ipc/interceptor.rs` |
| Interceptor: IPC recv policy | **Enforced** (endpoint bounds) | `PermissionDenied` | `ipc/mod.rs`, `ipc/interceptor.rs` |
| Interceptor: delegation policy | **Not wired** (`on_delegate` exists; `delegate_capability` is given no interceptor, and no syscall reaches delegation; #27) | — | `ipc/capability.rs` |
| IPC sender stamping | **Enforced** | N/A (fixed when the kernel constructs the message; a process with no bound Principal cannot send) | `ipc/mod.rs` |
| Principal binding is kernel-internal (bound at spawn from the signed manifest row; no userspace binding syscall — slot 11 retired) | **Enforced** | N/A (structural) | `manifest.rs::install_manifest_row`, `microkernel/main.rs::create_init_process` |
| The kernel is not a process and not a Principal (no process is bound to the bootstrap Principal; process id 0 is never a process; the kernel's messages carry the kernel origin) | **Enforced** | N/A (structural) | `process.rs` (`SlotState::Reserved`), `ipc/mod.rs` (`Sender::Kernel`) |
| ObjPut Ed25519 signature verification | **Enforced** | `PermissionDenied` | `syscalls/dispatcher.rs` (`ObjPutSigned`) |
| ObjDelete ownership enforcement | **Enforced** (the caller must be the object's owner; an object stored through the FS service is owned by the service, which makes the per-client check, next row) | `PermissionDenied` | `syscalls/dispatcher.rs` |
| FS service per-client delete and names | **Enforced** in the service (DELETE reaches the kernel only for the Principal that stored the object; a name is re-pointed, renamed or removed only for the Principal that bound it; neither record survives a restart of the service). See [§ FS Service](#fs-service-user-space-gateway) | `STATUS_DENIED` | `user/fs-service/src/owners.rs`, `main.rs` |
| Bulk-data channel capability checks | **Enforced** (creator + peer-Principal match at attach). Open: #54, #57, #14 (see [§ Bulk-Data Channels](#bulk-data-channels)) | `ChannelError::*` | `ipc/channel.rs` |
| Capability revocation (`SYS_REVOKE_CAPABILITY`) | **Enforced** (caller must hold the `revoke` right on the endpoint — ADR-007 path 2; grantor + policy-service paths pending). It can only name a process whose slot was never reused (#16). | `PermissionDenied` | `syscalls/dispatcher.rs`, `ipc/capability.rs::revoke` |
| Audit telemetry channel | **Enforced** (per-CPU SPSC buffers → BSP drain → `AUDIT_RING`; consumer reads via `SYS_AUDIT_ATTACH`/`SYS_AUDIT_INFO`) | N/A (best-effort, drops counted) | `audit/{mod,buffer,drain}.rs`, `syscalls/dispatcher.rs` |
| Every refusal the dispatcher returns writes an audit record | **Enforced** (since 2026-12-15; a host test fails when a handler builds `PermissionDenied` without a recording helper) | N/A | `syscalls/dispatcher.rs` (`deny`, `deny_endpoint`) |
| Audit on input focus transition (T-7 Phase A) | **Enforced** (compositor emits `InputFocusChange` via `SYS_AUDIT_EMIT_INPUT_FOCUS`, gated by the `EmitInputAudit` system capability) | `PermissionDenied` without the capability | `syscalls/dispatcher.rs::handle_audit_emit_input_focus` |
| Audit drain-skip counter (T-8) | **Enforced** (lock-free `AUDIT_DRAIN_SKIPS` atomic; surfaced through `SYS_AUDIT_INFO` offset 44..48) | N/A (visibility primitive) | `audit/drain.rs`, `syscalls/dispatcher.rs::handle_audit_info` |
| Audit consumer capability + `audit-tail` | **Enforced** (`CapabilityKind::AuditConsumer` gates `SYS_AUDIT_ATTACH` and `SYS_GET_PROCESS_PRINCIPAL`; [ADR-023](adr/023-audit-consumer-capability.md)) | `PermissionDenied` | `syscalls/dispatcher.rs`, `user/audit-tail/` |
| User data pages are never executable (x86_64 NX on every writable and read-only-data user mapping; riscv64 user space bounded at 2^47) | **Enforced** | fault → process reaped | `memory/paging.rs`, `arch/aarch64/paging.rs`, `arch/riscv64/paging.rs` |
| User-buffer copies checked per page (user bit, writability, RAM-backed, at every level of the walk) | **Enforced** | `PermissionDenied` / fault | `syscalls/user_slice.rs`, [ADR-020](adr/020-typed-user-buffer-slices-at-syscall-boundary.md) |
| `SYS_MAP_MMIO` confined to the memory BARs of discovered devices | **Enforced** (a row holding `map-mmio` may still map any device's BAR: there is no device assignment yet, [ADR-043](adr/043-dma-confinement.md)) | `PermissionDenied` | `syscalls/dispatcher.rs`, `pci/` |
| Kernel-origin endpoints refuse user senders; kernel messages carry the kernel origin and their receivers check it | **Enforced** | `PermissionDenied` | `syscalls/dispatcher.rs`, `ipc/kernel_endpoint.rs` |
| Trap entry discipline ([ADR-040](adr/040-trap-entry-discipline.md)) | **Enforced on x86_64** (swapgs at every ring-3 boundary, one entry per vector, syscall-entry flags cleared, per-CPU emergency stacks, SMEP / SMAP / UMIP on). The other architectures' state is in ADR-040 and STATUS.md. | fault → process reaped | `arch/x86_64/` |
| Runtime behavioral AI (advisory only) | **Designed in [ADR-007](adr/007-capability-revocation-and-telemetry.md)**, not implemented | — | — |
| Cryptographic capabilities (cross-node) | Planned (post-v1) | — | — |

**Enforced** = real check that returns an error and blocks the operation on failure. **Gap** = the protection a reader would expect is absent. **Not wired** = the check exists but nothing calls it. **Designed** = ADR drafted, code not yet written.

Code line numbers are intentionally absent from this document — they drift on every change. Use grep or your editor's symbol search to find the specific call site within the listed file.

---

## The Three-Layer Enforcement Pipeline

Every IPC operation a process requests passes through three enforcement layers.

```
Process makes SYS_WRITE or SYS_READ syscall
    |
    v
+-----------------------------------------------+
|  Layer 1: Pre-dispatch policy                  |
|  policy::policy_check()                        |
|  - Per-service syscall profile                 |
|  - Status: ENFORCED (the policy service        |
|    decides; no answer is a denial)             |
|  - File: syscalls/dispatcher.rs                |
+-----------------------------------------------+
    |
    v
+-----------------------------------------------+
|  Layer 2: Capability verification              |
|  CapabilityManager::verify_send() /            |
|  verify_receive()                              |
|  - Process must hold the right for the         |
|    target endpoint (and, to receive, be        |
|    its registrant)                             |
|  - Status: ENFORCED                            |
|  - File: ipc/capability.rs                     |
+-----------------------------------------------+
    |
    v
+-----------------------------------------------+
|  Layer 3: Interceptor post-capability          |
|  IpcInterceptor::on_send() / on_recv()         |
|  - Endpoint bounds check                       |
|  - Payload size limit (256 bytes)              |
|  - Status: ENFORCED                            |
|  - File: ipc/interceptor.rs                    |
+-----------------------------------------------+
    |
    v
  IPC operation proceeds
```

Layer 1 used to be wired through `IpcInterceptor::on_syscall`; the actual transport in shipping code is `policy::policy_check` ([ADR-002 § Divergence 2026-05-12](adr/002-three-layer-enforcement-pipeline.md#divergence) records the trait-surface cleanup that made the divergence permanent).

The pipeline is for messages a process sends. The kernel's own sends (a policy query, a block-driver command) and the two kernel-consumed reply endpoints do not pass `verify_send`; they are gated separately ([ADR-002](adr/002-three-layer-enforcement-pipeline.md) § Mandatory Enforcement, and the kernel-endpoint table in `ipc/kernel_endpoint.rs`).

### Why Three Layers Instead of One

A single capability check would be sufficient if capabilities were the only thing that could go wrong. They aren't:

- **Layer 1** catches a compromised process that tries to invoke syscalls outside its profile. A serial driver that only needs `Write` and `WaitIrq` should never call `Allocate`. Even if it holds capabilities, it shouldn't be making that syscall at all.

- **Layer 2** is the core access control. Capabilities are unforgeable kernel-managed tokens. If you don't hold the right token, the operation fails. This is the load-bearing wall.

- **Layer 3** catches structural violations that capabilities don't address: oversized payloads (buffer overflow prevention) and out-of-bounds endpoints (kernel memory safety). These are invariants about the *message*, not the *authority*.

Each layer is independently useful. Two limits are open: the interceptor's self-send rule does not do what its name says (#27), and if no interceptor were installed Layer 3 would be skipped, not denied (#20).

---

## ELF Verification Gate

The verifier runs before the loader allocates any resources. A binary that fails verification causes no side effects beyond its audit record — no frames allocated, no pages mapped, no process created.

```
Raw ELF binary bytes
    |
    v
Parse ELF header + collect LOAD segments
    |
    v
+-----------------------------------------------+
|  BinaryVerifier::verify()                      |
|  1. Entry point falls within a LOAD segment    |
|  2. All segments in user space (< canonical)   |
|  3. No segment is both writable AND executable  |
|  4. No overlapping segment virtual addresses    |
|  5. No page shared by segments whose            |
|     permissions conflict                        |
|  6. Total memory footprint <= 256 MB            |
+-----------------------------------------------+
    |                          |
    | Allow                    | Deny(reason)
    v                          v
  Allocate frames,           Return error immediately.
  create page table,         Nothing allocated; the
  map segments,              refusal is audited.
  create process.
```

### What the Verifier Prevents

| Attack | Check | Result |
|---|---|---|
| Jump to kernel code | Entry point must be in a LOAD segment | `EntryPointOutOfRange` |
| Map pages into kernel space | All segments < 0x0000_8000_0000_0000 | `SegmentInKernelSpace` |
| Self-modifying shellcode | No page is W+X simultaneously | `WritableAndExecutable` |
| Aliased memory confused deputy | Segments must not overlap | `OverlappingSegments` |
| Two segments giving one page different permissions | Page-aligned ranges must not overlap with conflicting permissions (T-5) | `PagePermConflict` |
| OOM denial of service | Total memory <= 256 MB | `ExcessiveMemory` |

### Can a Binary Bypass the Verifier?

No. The loader is three functions and the types chain them. `loader::build_process()`, the only function that creates a process from a binary, takes a `VerifiedImage`. That type's fields are private and `loader::verify_image()` is its only constructor; `verify_image()` takes the verifier as a required parameter (`V: BinaryVerifier`, a concrete type at each call site, not a trait object), calls it unconditionally and applies the loader's own W^X check to the answer. `loader::place_task()`, the only function that gives a loaded process a task, takes the `BuiltProcess` that only `build_process()` returns. A caller that skips verification has nothing to pass to `build_process()`, so the omission does not compile. The only way to load a binary without verification is to change the loader itself, which requires modifying kernel code.

---

## Capability System

### What a Capability Is

A capability is a kernel-managed `(endpoint, rights)` pair. User-space cannot see, touch, or fabricate capabilities. They exist only inside the kernel's `CapabilityManager`.

```
Capability {
    endpoint: EndpointId,     // Which IPC endpoint
    rights: CapabilityRights, // What operations are allowed
}

CapabilityRights {
    send: bool,      // Can send messages to this endpoint
    receive: bool,   // Can receive messages from this endpoint
    delegate: bool,  // Can grant this capability to another process
    revoke: bool,    // Can revoke another process's capability on this endpoint
}
```

### How Capabilities Are Created

A process comes to hold a capability in one of two ways today:

1. **The boot manifest, at spawn.** The kernel installs exactly the grants a service's row in the signed boot manifest names ([ADR-018](adr/018-init-process-and-boot-manifest.md)). This is where almost every capability comes from. Today every manifest row is granted send on every endpoint, so a service must authorize its callers itself.

2. **SYS_REGISTER_ENDPOINT** — A process registers an IPC endpoint. The kernel makes it the endpoint's registrant, the one process that may receive there, and grants it send and receive on that endpoint. Registration does not confer `delegate` or `revoke`. An endpoint the manifest reserves admits only the reservation's AID; a free endpoint the manifest does not reserve goes to the first identified process that asks, and a second process is refused while that registrant is alive.

A third path, **delegation**, exists in the capability table and is proven there, but no syscall reaches it: a process that holds a capability with `delegate = true` could grant a subset of its rights to another process. You cannot delegate more rights than you hold. You cannot delegate without the delegate right.

### The Reply Right

A send is also admitted to an ordinary endpoint whose current registrant has written to the sender ([ADR-005](adr/005-ipc-primitives-control-and-bulk.md)). The kernel records this when the message is enqueued, in the process that holds the receiving endpoint, for the endpoint the kernel wrote as the message's `from`. It is not a capability: it is not in the table, cannot be delegated, and admits nothing but a send to that one endpoint. It is cleared in every process when that endpoint's registrant exits or is replaced, and a new process has none. The kernel's own messages record nothing, and the four endpoints with the kernel at one end are never reached by it.

### What Prevents Forgery

- `ProcessCapabilities` is a struct in `capability.rs` with all internal fields private. No public constructor — only `CapabilityManager` methods can create or mutate instances.
- Capabilities are stored in a kernel-managed table indexed by process ID. User-space has no pointer to this table.
- The only mutations are through `CapabilityManager` methods, which enforce all invariants.
- One syscall hands out a capability: `SYS_REGISTER_ENDPOINT`, under the rules above. A process cannot name an endpoint another live process registered, or one the manifest reserves to another AID, and get anything.

### Delegation Flow

No syscall reaches delegation today. This is the contract of the table function, `CapabilityManager::delegate_capability`:

```
Process A holds: Capability { endpoint: 5, rights: send + delegate }
Process A delegates to Process B: rights = send (no delegate)

Checks:
  1. Interceptor: on_delegate(A, B, endpoint=5, rights=send) → Allow?
     (not called today: the function is given no interceptor, #27)
  2. A has delegate right on endpoint 5? → Yes
  3. A holds at least the rights being delegated (send)? → Yes
  4. Grant to B: Capability { endpoint: 5, rights: send }

Result: B can send to endpoint 5. B cannot delegate further.
```

### What Delegation Cannot Do

- **Escalate rights.** A process with send-only cannot delegate recv. A process without delegate cannot delegate at all.
- **Self-delegate.** `on_delegate` rejects source == target, but it is not called (#27).
- **Exceed 64 capabilities per process.** The per-process table has a hard limit.

### Formal Backing

`CapabilityManager` invariants are backed by Kani harnesses in `verification/capability-proofs/`, covering empty-table denial, grant and verify composition, revoke effectiveness, rights escalation in delegation, the receive decision, and the reserved Principal values. The proven source is the source the kernel compiles. Which claim each harness backs, and the bound it was proven at, is in [verification/CLAIMS.md](../verification/CLAIMS.md).

---

## Identity Enforcement

Cryptographic identity is woven into the kernel's IPC and storage layers. There are no passwords. Every process has a bound Principal: a spawn that cannot bind one is discarded before the process runs.

### Principal Binding

A `Principal` is a 32-byte AID (Autonomic Identifier, [ADR-025](adr/025-principal-as-aid.md)): an identifier, not key bytes. Binding is structural, not gated:

- There is no userspace binding syscall. The kernel binds a process's Principal at spawn, from the row the signed boot manifest holds for that program ([ADR-018](adr/018-init-process-and-boot-manifest.md)); `SYS_BIND_PRINCIPAL` (slot 11) was retired on 2026-09-15.
- A process is bound exactly once, for its lifetime.
- init is created by the kernel with its manifest identity, as PID 1, and supervises the rest of the boot wave.
- No process is bound to the bootstrap Principal; kernel-originated messages carry `Sender::Kernel`. The kernel is not a process and holds no Principal ([identity.md](identity.md) § Kernel transcribes).

The bootstrap Principal's public key is compiled into the kernel from `bootstrap_pubkey.bin`, which each checkout that builds a kernel generates (`make gen-bootstrap-key`); no commit carries it or its private key. The private key never enters kernel memory: the build signs boot modules with it on the build host, or, under `SIGN_MODE=yubikey`, inside a YubiKey through the `sign-elf` tool's OpenPGP smart card interface. The kernel uses the key for one thing: checking the signatures of boot modules, the boot manifest and the volume header.

### IPC Sender Identity (Unforgeable)

Every IPC message carries a `sender`, fixed when the message is constructed. A process's message gets the process's bound Principal, read from the capability table in `send_message_with_capability()` ([src/ipc/mod.rs](../src/ipc/mod.rs)). A message the kernel sends itself carries `Sender::Kernel`, which only `crate::ipc` can construct. The field is private and has no setter, so user code never supplies it. The kernel transcribes the Principal; it does not branch on its value ([ADR-026](adr/026-identity-transcription-at-the-kernel-ring.md)).

```
Process A calls SYS_WRITE → kernel IPC path:
  1. Capability check (does A have SEND on this endpoint, or the reply right?)
  2. Kernel reads A's bound Principal from CapabilityManager
  3. Kernel constructs the message with sender = A's Principal
     (a process with no bound Principal is refused: PermissionDenied)
  4. Interceptor check
  5. Message enqueued with unforgeable identity
```

The receiving process (via `SYS_RECV_MSG`, syscall 13) reads `[sender:32][from_endpoint:4][payload]`. The sender field is the sending process's Principal, or `cambios_abi::KERNEL_ORIGIN_SENDER` for a message the kernel sent; libsys's `recv_verified` accepts only a Principal and `recv_kernel` only the kernel origin. A receiver can verify who sent a message without trusting the sender's self-identification.

### The Vault

Which Principal a person acts under is decided in user space, by the vault (`user/key-store-service`, [ADR-033](adr/033-multi-principal-vault.md)); the kernel keeps one Principal per process. What the vault does today, and what waits on a hardware-key backend, is in [identity.md](identity.md) and [STATUS.md](../STATUS.md).

### What Identity Prevents

| Attack | Enforcement | Result |
|---|---|---|
| Process claims to be another identity | Kernel stamps real Principal | Forgery impossible |
| Unauthorized process binds identities | No binding syscall exists; the kernel binds at spawn from the signed manifest | Structurally impossible |
| Process reads another's identity | `SYS_GET_PRINCIPAL` returns the caller's own; `SYS_GET_PROCESS_PRINCIPAL` returns another's only to a holder of `AuditConsumer` ([ADR-023](adr/023-audit-consumer-capability.md)) | A process reads its own Principal; an audit consumer may read another's |

---

## ObjectStore Enforcement

CambiOS storage is content-addressed signed objects, not files-at-paths. The `ObjectStore` is the kernel's storage primitive; the FS service is a user-space gateway to it.

### Ownership Model

Every `CambiObject` has an immutable **author** (who created it) and a transferable **owner** (who controls it). The kernel enforces ownership on destructive operations:

- **ObjPut** (syscall 14): The caller's Principal becomes the author and owner. Content is hashed (Blake3) and stored. Returns the 32-byte content hash.
- **ObjGet** (syscall 15): Any process can read by hash. No ownership check on read (content-addressed data is inherently shareable).
- **ObjDelete** (syscall 16): The kernel verifies the caller's Principal matches the object's owner, in `handle_obj_delete` ([src/syscalls/dispatcher.rs](../src/syscalls/dispatcher.rs)). Non-owners get `PermissionDenied`.
- **ObjList** (syscall 17): Lists all hashes. No access restriction (hashes are not secrets — the content they reference may be).

### FS Service (User-Space Gateway)

The FS service (`user/fs-service/`) runs as a user-space process on IPC endpoint 16 and forwards requests to the kernel's ObjectStore syscalls.

- It receives with `recv_verified`, so it holds each request's kernel-stamped sender.
- It calls the ObjectStore syscalls as itself. The kernel records the caller of `ObjPut` as the object's owner, so an object stored through the FS service is owned by the FS service's Principal, not by the client that asked, and the kernel's ObjDelete ownership check compares the FS service with itself. That check cannot tell one client of the service from another.
- The service therefore decides DELETE itself. It records the Principal whose request first stored each object (`user/fs-service/src/owners.rs`) and passes a DELETE to the kernel only when the sender is that Principal. Anyone else gets `STATUS_DENIED`.

Four rules follow from the store being content-addressed and from the store and the service not sharing a lifetime:

- **The first storer owns.** A second client that stores the same bytes gets the same hash back and no right to delete.
- **Only an object the service put into the store gets a record.** The service computes the hash before it stores and asks the store whether the object is already there. An object that is there with no record was stored before the service last started; storing its bytes again records nobody. Without this a client could read such an object, store the same bytes, and be recorded as its owner.
- **No record, no delete.** The record is in memory. After a restart of the service, or a reboot onto a disk that kept its objects, no client may delete an object stored earlier. **Revisit when:** the persistent name index ships; the storing client is then recorded on disk beside the object.
- **A record does not outlive its object.** The kernel replaces the RAM store with the disk store when the volume is unlocked (`handle_install_master_key`, [ADR-032](adr/032-full-disk-encryption-below-substrate.md)), and the RAM store's objects are not carried over. Every store request asks the store first, and a record whose object is gone is dropped, so the next storer of those bytes is a first storer.

GET and LIST consult no sender: any process can read an object by hash, as with the syscalls.

The regression probe's `fs-delete` stage (`make run-regress`) asks the service, from another Principal, to delete an object the service stored itself, before and after storing the same bytes, and the host tests of `owners.rs` hold the four rules. A refusal by the service writes no audit record: only the kernel writes to the audit ring.

The name-binding commands record the sender of PUT_BY_NAME as the name's author and owner. A PUT_BY_NAME on a name that is already bound, a RENAME and a REMOVE are refused with `STATUS_DENIED` unless the sender is that owner, and the refusal comes before anything is stored. The names the service binds at boot belong to the service's own Principal, so no client can change them. GET_BY_NAME, STAT and LIST_NAMED consult no sender. The name table is in memory and is empty after a restart of the service. The probe's `fs-names` stage asks for the three changes on a seeded name from another Principal.

---

## Interceptor Details

The `IpcInterceptor` trait defines three hooks (`on_send`, `on_recv`, `on_delegate`). The `DefaultInterceptor` provides baseline policy. Custom interceptors can be substituted for stricter enforcement.

Layer 1 (pre-dispatch policy) is not one of the interceptor's hooks — see [ADR-002 § Divergence 2026-05-12](adr/002-three-layer-enforcement-pipeline.md#divergence). The Layer 1 transport is documented below for completeness.

### Layer 1 transport: policy::policy_check

**Current status: Enforced, fail-closed, since 2026-10-27.**

Called at the top of `SyscallDispatcher::dispatch` after the identity gate and before any handler runs. It asks the user-space policy service whether this process may make this syscall. The service answers from per-service syscall profiles carried in the signed boot manifest (each row's `syscalls = [...]` list), keyed on the caller's AID, and the kernel acts on the answer through a per-CPU cache with a time-to-live.

A process that attempts a syscall outside its profile gets `PermissionDenied` before any work happens. An unanswered or expired query, a full table and a full queue are all denials, each audited and none cached ([ADR-006 § Divergence 2026-10-28](adr/006-policy-service.md#divergence)). The one structural exception is init before the policy service exists: there is no one to ask.

### Hook: on_send (Layer 3)

**Current status: Enforced** for the first two checks:

1. Endpoint ID < `MAX_ENDPOINTS` (64) — prevents out-of-bounds access
2. Payload length <= 256 bytes — prevents buffer overflow
3. A self-send rule that compares the sender's process slot with the endpoint number. It fires only when the two numbers happen to coincide, so it does not prevent a process from sending to its own endpoint (#27).

### Hook: on_recv (Layer 3)

**Current status: Enforced.** One check:

1. Endpoint ID < `MAX_ENDPOINTS` (64) — prevents out-of-bounds access

### Hook: on_delegate (Layer 3)

**Current status: Not wired.** `delegate_capability` is called with no interceptor, and no syscall reaches it (#27). The hook would make two checks:

1. Endpoint ID < `MAX_ENDPOINTS` (64) — prevents out-of-bounds access
2. Source process ID != target process ID — prevents self-delegation

### Substituting a Custom Interceptor

The interceptor is held as `IpcInterceptorBackend` — an enum-dispatch shim ([ADR-002 § Divergence](adr/002-three-layer-enforcement-pipeline.md#divergence)) chosen over `Box<dyn IpcInterceptor>` so dispatch monomorphizes (no dynamic dispatch in the kernel hot path; same precedent as ADR-003 for `OBJECT_STORE`). At boot, `main.rs` installs the `DefaultInterceptor` variant. Adding a new interceptor implementation today means adding a variant to the enum and an arm to the impl; the swap site is still a single line: `ipc.set_interceptor(IpcInterceptorBackend::MyInterceptor(MyInterceptor::new()))`.

The IPC manager holds the interceptor as an `Option`. Boot always installs one, but a send or receive with none installed would skip Layer 3 instead of denying (#20).

A production deployment's interceptor could:

- Log all capability exercises to an audit buffer
- Connect to the AI security engine for behavioral analysis
- Enforce rate limits on IPC send frequency

---

## Bulk-Data Channels

The 256-byte fixed control IPC is *not* the data plane. Bulk data (video frames, file blocks, LLM token streams) needs a separate primitive: shared-memory **channels**, designed in [ADR-005](adr/005-ipc-primitives-control-and-bulk.md) and shipped. Channels are a security-relevant addition because they introduce the first IPC path the kernel does *not* read byte-for-byte. The security model must hold without that read.

How the model holds, and where it does not yet:

- **Channel creation is a control operation.** `SYS_CHANNEL_CREATE` is mediated by the kernel and gated by the `CreateChannel` system capability. A process cannot conjure a channel into existence.
- **Attach is by Principal, not by pointer.** The creator names the peer's Principal, and the kernel maps the channel's pages only into the creator and a caller whose bound Principal matches. Two limits are open. `SYS_FREE` on a channel mapping returns its frames while the peer keeps its mapping, and the next allocation can hand them to another process (#54; [ADR-042](adr/042-frame-ownership.md), Proposed, is the design that closes it). And `SYS_CHANNEL_INFO` returns any channel's record, including both virtual addresses and the physical base, to any caller (#57).
- **Notification still goes through control IPC.** The producer writes data into the shared ring, then sends a small "data ready" message through the existing 256-byte IPC path. The kernel still sees the notification, still stamps the sender on it, still runs the interceptor. The bulk data is the payload of the *transaction*, but the *transaction itself* is still kernel-mediated.
- **Channels are torn down with their parties.** Teardown is two-phase (`ChannelBeginTeardown` / `ChannelCompleteTeardown`, with the quiesce protocol from [ADR-027](adr/027-service-clusters.md)) and runs for every channel a process is party to when it exits, faults, or leaves its cluster; a surviving peer's mapping becomes a read-only tombstone or a scratch frame ([ADR-007](adr/007-capability-revocation-and-telemetry.md) § Divergence 7, 8). The standalone `SYS_CHANNEL_REVOKE` syscall was retired on 2026-09-15 (slot 31, never reused). Two limits are open: a kernel copy into a process's memory is not synchronised with another process tearing those pages down (#14), and a task can stay blocked in the quiesce wait (#15).
- **The kernel can still observe.** Audit telemetry ([ADR-007](adr/007-capability-revocation-and-telemetry.md)) records channel create/attach/close events. The AI never sees the bytes flowing through a channel; it sees that two services have a channel, how often it's used, and whether the topology is anomalous. *The AI watches; it does not decide.*

What channels do *not* change: the verification stance for control-path messages (256 bytes, fixed, kernel reads every byte), the capability model, the three-layer enforcement pipeline, or sender stamping. Channels are an *additional* primitive, not a replacement.

---

## Externalized Policy and Audit Telemetry

Three architectural moves shift how security policy is decided and observed without changing what the kernel enforces. All three have shipped:

**Capability revocation ([ADR-007](adr/007-capability-revocation-and-telemetry.md)).** `SYS_REVOKE_CAPABILITY` lives in `syscalls/dispatcher.rs`, backed by `CapabilityManager::revoke` with audit emission. Authority is the `revoke` right on the endpoint (ADR-007 path 2, granted through the manifest's `Rights::revoke` bit; the bootstrap-only stand-in was retired 2026-09-15); the original-grantor and policy-service paths are still queued. The syscall can only name a process whose slot was never reused (#16). Teardown of in-flight channel references runs through the channel close path, with the two open limits listed under [§ Bulk-Data Channels](#bulk-data-channels) (#14, #15).

**Audit telemetry ([ADR-007](adr/007-capability-revocation-and-telemetry.md)).** Capability grant / revocation / denial, IPC send/recv (sampled), channel create/attach/close, syscall denial, binary load/reject, process create/exit, and (T-7 Phase A) input focus transitions produce audit events; the current list is generated into [docs/generated/audit-taxonomy.md](generated/audit-taxonomy.md). Since 2026-12-15 every `PermissionDenied` the syscall dispatcher returns writes one record before it returns. Events flow through per-CPU lock-free SPSC staging buffers → BSP-driven `drain_tick` → a global `AUDIT_RING`. User-space consumers attach via `SYS_AUDIT_ATTACH` (gated by the `AuditConsumer` capability, [ADR-023](adr/023-audit-consumer-capability.md)) and read offsets via `SYS_AUDIT_INFO`. Best-effort delivery: dropped events are counted both per-buffer (`AuditDropped` synthetic event) and at drain time (T-8 `AUDIT_DRAIN_SKIPS` lock-free counter, `SYS_AUDIT_INFO` offset 44..48). An event about the kernel's own work carries subject 0 (`AUDIT_SUBJECT_KERNEL`), an id no process has. The audit channel is the *only* way the AI security service learns what's happening on the system — there is no kernel hook the AI can call directly, no capability the AI holds to suspend a process, no out-of-band introspection.

**Policy externalization ([ADR-006](adr/006-policy-service.md)).** Enforcing, and fail-closed, since 2026-10-27. The Layer 1 pre-dispatch check (`policy::policy_check`, called from the syscall dispatcher) asks the user-space `policy-service` whether process P may call syscall N; the service answers from per-service profiles carried in the signed boot manifest, and the kernel acts. An unanswered or expired query is a denial, not an allow. Until October the upcall had never been delivered: every gated syscall timed out and was allowed, and nothing said so. The fix is what made enforcement real, and `make check-fail-open` now flags the phrase in kernel and user code. Critically: the AI is never the policy service. The policy service is deterministic Rust code; the AI is an *advisor*. The AI watches, the policy service decides, the kernel enforces.

**Hardening from adversarial review.** Since November 2026 the kernel boundary is reviewed in sandboxed runs. The first rounds closed: user pages that were executable, user-buffer copies that trusted any present page, a device-mapping syscall that accepted any non-RAM address including the kernel image, a channel attach that could leave a mapping behind on failure, kernel-origin endpoints any process could send on, and an endpoint registration that gave any caller receive on an endpoint another process was using. [ADR-040](adr/040-trap-entry-discipline.md) then put x86_64 trap entry under one discipline. Each fixed finding has a ring-3 reproduction that `make run-regress` reruns. The open findings are the issue numbers cited through this document. How to report a problem is in the repository's root [SECURITY.md](../SECURITY.md).

---

## Gap Analysis

The gaps below are organized by whether they have a design (ADR drafted) or are still open questions. Implementation status of each item lives in [STATUS.md](../STATUS.md).

### Designed, Implementation Pending

| Gap | Impact | Where It's Designed |
|---|---|---|
| **Capability revocation — broader authority** | Today a process holding the `revoke` right on an endpoint can call `SYS_REVOKE_CAPABILITY`. ADR-007 also calls for the original grantor and the policy service to be able to revoke; those two paths are queued. | [ADR-007](adr/007-capability-revocation-and-telemetry.md) |
| **Frame ownership** | Exit and `SYS_FREE` release frames by what is mapped, not by who owns them (#12, #54). | [ADR-042](adr/042-frame-ownership.md) (Proposed) |
| **Device assignment** | A driver with `map-mmio` may map any discovered device's registers, and nothing confines what a device can reach by DMA. | [ADR-043](adr/043-dma-confinement.md) (Proposed) |
| **Sandboxed guest processes** | No way yet to run code the operator did not sign. | [ADR-038](adr/038-sandboxed-guest-processes.md) (Proposed) |
| **Runtime behavioral AI (advisory)** | No detection of anomalous capability usage patterns | [ADR-007](adr/007-capability-revocation-and-telemetry.md) — AI consumes the audit channel, recommends to policy service, never decides directly |
| **Privileged audit consumer** | The audit ring + drain-skip counter ship today, but no kernel-side actor polls them and escalates on rising skip counts. T-7 / T-8 in [threat-model.md](threat-model.md) document the gap. | TBD — likely a small `audit-health` boot module or a policy-service responsibility |

### Open Defects

Findings that are confirmed and not yet fixed. Each limits a claim made above.

| Issue | What it is | Claim it limits |
|---|---|---|
| #12 | When a process exits, the kernel frees and zeroes everything it had mapped, including memory it never owned. | Process isolation |
| #14 | A kernel copy into a process's memory is not synchronised with another process tearing those pages down. | Channel teardown |
| #15 | Two-phase channel teardown can leave a task blocked in the quiesce wait. | Channel teardown |
| #16 | `SYS_REVOKE_CAPABILITY` can only name a process whose slot was never reused. | Revocation |
| #20 | Layer 3 is skipped, not denied, when no interceptor is installed (the issue's other half, the spawn check, is fixed). | Layer 3; fail-closed |
| #27 | The interceptor's self-send rule compares a process slot with an endpoint number, and `on_delegate` is never called. | Layer 3 |
| #54 | `SYS_FREE` frees any region whose start address it is given, channel memory included. | Channel isolation |
| #57 | `SYS_CHANNEL_INFO` and `SYS_CLUSTER_INFO` return any channel's or cluster's record to any caller. | Channel and cluster confidentiality |

### Open / Not Yet Designed

| Gap | Impact | Notes |
|---|---|---|
| **ObjGet access control** | Any process can read any object by hash | Hashes are not secrets, so this is not strictly a defect — but per-object ACLs may be wanted for sensitive content. ObjectStore already has the `ObjectCapSet` field; needs an enforcement story. |
| **Narrowed send** | Every manifest row is granted send on every endpoint, so a service's own caller checks are the only thing between any process and its commands | Manifest rows do not declare their send targets yet. The reply right ([ADR-005](adr/005-ipc-primitives-control-and-bulk.md)) is what lets a service answer a client once they do. |
| **Capability expiry / TTL** | Granted capabilities last forever unless revoked | Add TTL field to `Capability`, check it where the capability is verified. Useful for short-lived delegations (e.g., "let this one binary read this one file"). |
| **IPC rate limiting** | No defense against IPC flooding DoS | `on_send` hook — track send count per process per interval. More important now that channels exist (ADR-005), since channels open a path the kernel *doesn't* per-byte inspect. |
| **Cryptographic capabilities** | Capabilities don't work across networked CambiOS nodes | Replace kernel tables with signed tokens. Only matters once Yggdrasil mesh networking lands; not a v1 concern. |

### Done (Historical)

- ~~**Bootstrap Principal hardening**~~ — Secret key never enters kernel memory. Boot modules signed at build time, verified at load time. Since 2026-12-16 each building checkout generates the key; before then the default build trusted the public key of a seed published in the Makefile. A hardware-held bootstrap key by default is identity.md's v1+ target.
- ~~**ELF signature verification**~~ — `SignedBinaryVerifier` enforces Ed25519 signatures (ARCSIG trailer) on all boot modules.
- ~~**IPC sender stamping**~~ — Every message has exactly one sender, fixed at construction: a process's bound Principal, or the kernel origin for the kernel's own sends (2026-11-22). Transcribe-not-interpret is [ADR-026](adr/026-identity-transcription-at-the-kernel-ring.md).
- ~~**Principal as a 32-byte AID**~~ — [ADR-025](adr/025-principal-as-aid.md): the identifier is decoupled from key bytes, so a later signature algorithm does not change its size.
- ~~**The kernel is not a Principal or a process**~~ — No process is bound to the bootstrap Principal and process id 0 is reserved for the audit log's kernel-context subject (2026-12-16; [ADR-008](adr/008-boot-time-sized-object-tables.md) § Divergence, [ADR-006](adr/006-policy-service.md) § Divergence 2026-11-22).
- ~~**Capability revocation primitive**~~ — `SYS_REVOKE_CAPABILITY` lives at `syscalls/dispatcher.rs`; backed by `CapabilityManager::revoke` with audit emission. Authority is the `revoke` right on the endpoint (grantor + policy-service paths queued — see Gap Analysis above).
- ~~**Audit telemetry channel**~~ — Per-CPU lock-free SPSC staging buffers + BSP-driven `drain_tick` → `AUDIT_RING` consumer (see [threat-model.md T-7 / T-8](threat-model.md#t-7--virtio-input-focus-hijack)). Best-effort delivery: drops are counted (per-buffer staging-drop counter + `AUDIT_DRAIN_SKIPS` lock-free leading-indicator counter, surfaced through `SYS_AUDIT_INFO`).
- ~~**Audit consumer capability**~~ — [ADR-023](adr/023-audit-consumer-capability.md): `AuditConsumer` replaces the bootstrap-Principal-only check on `SYS_AUDIT_ATTACH`; the signed `audit-tail` boot module attaches and prints event summaries to serial.
- ~~**Every refusal is audited**~~ — Each `PermissionDenied` the dispatcher returns writes one record (2026-12-15).
- ~~**Bulk-data shared-memory channels (control-path)**~~ — `SYS_CHANNEL_CREATE` / `SYS_CHANNEL_ATTACH` / `SYS_CHANNEL_CLOSE` (+ the two-phase teardown pair) ship per [ADR-005](adr/005-ipc-primitives-control-and-bulk.md). Kernel-mediated creation, capability-gated allocation, peer-Principal match at attach. The pages flow user-to-user; the create/attach/close events flow through the audit ring.
- ~~**Externalized policy service**~~ — Per-service syscall profiles decided by the user-space `policy-service` boot module, with kernel enforcement, fail-closed since 2026-10-27.
- ~~**ELF page-permission conflict rejection (T-5)**~~ — `DefaultVerifier` rejects any pair of `PT_LOAD` segments whose page-aligned ranges overlap with conflicting permissions (`DenyReason::PagePermConflict`). Closes the build-time hygiene gap that signed binaries could otherwise sneak through.

### Priority Order

Items 1–4 below have shipped (see "Done (Historical)"); items 5–6 are what's left of the original Phase 3 list, in dependency order. Tracked alongside the project-wide phase markers in [STATUS.md § Phase markers](../STATUS.md#phase-markers). The open defects above are ordered by their issues, not by this list.

1. ~~**Capability revocation** — every other Phase 3 item depended on this.~~ Shipped (`revoke`-right authority; grantor + policy-service paths tracked under Gap Analysis).
2. ~~**Audit telemetry channel**~~ — shipped (per-CPU buffers + drain + ring + `SYS_AUDIT_*` consumer surface).
3. ~~**Channels** — bulk-data path.~~ Shipped (create/attach/close through capabilities; bulk pages flow user-to-user).
4. ~~**Policy service**~~ — shipped: externalized, manifest-keyed syscall profiles, fail-closed.
5. **Privileged audit consumer** — the audit ring + drain-skip counter are observable but nothing kernel-side polls them and escalates. Required for T-7 / T-8 to graduate from "visibility" to "structural defense."
6. **Behavioral AI** — sits on top of policy + audit consumer. Watches the audit channel, emits recommendations into the policy service's input.

For test coverage of the currently-enforced security points, see [STATUS.md § Test coverage](../STATUS.md#test-coverage).

---

## Architectural Invariants

These properties must hold after every change to security-related code. Where an open issue means one does not fully hold today, the issue is named.

1. **No binary runs without verification.** Every path from raw bytes to a process passes through `loader::verify_image()`, the only constructor of the `VerifiedImage` that `build_process()` takes.

2. **No user IPC without capability.** User sends pass `verify_send` and user receives pass `verify_receive`. The kernel's own sends and the two kernel-consumed reply endpoints are gated separately ([ADR-002](adr/002-three-layer-enforcement-pipeline.md) § Mandatory Enforcement).

3. **No delegation without authorization.** `can_delegate()` enforces that the source holds the delegate right and is not escalating beyond its own rights. No syscall reaches delegation today.

4. **The interceptor is installed at boot.** Nothing removes it at runtime, and it is independent of the capability check. If none were installed, Layer 3 would be skipped, not denied (#20).

5. **Verification before allocation.** The ELF verifier runs before any frame allocation, page mapping, or process creation. A denied binary consumes no resources beyond its audit record.

6. **Deny by default.** A new process holds no capabilities except those its manifest row grants; rights come only from the signed manifest and from registering an endpoint. Every manifest row is granted send on every endpoint today, so a service must authorize its callers itself; the FS service gap is reachable from any process for that reason.

7. **Sender identity is unforgeable.** The kernel fixes a message's sender when it constructs it: the sending process's bound Principal, or the kernel origin for its own sends. The field has no setter. A receiver can trust it as kernel-attested.

8. **Nothing in userspace can bind identity.** There is no binding syscall; the kernel assigns a process its Principal at spawn from the signed manifest. No process can assign identities, even if it holds all IPC capabilities.

9. **Only owners can delete objects.** `SYS_OBJ_DELETE` verifies the caller's Principal matches the object's `owner` field, in the kernel. An object stored through the FS service is owned, in the kernel's record, by the FS service, which passes on a DELETE only from the Principal that stored the object ([§ FS Service](#fs-service-user-space-gateway)).

10. **The kernel transcribes identity, never interprets it.** Per [ADR-026](adr/026-identity-transcription-at-the-kernel-ring.md), kernel code reads a Principal and copies it onto outgoing IPC, authored objects, and audit events; it does not branch on the value to make a policy decision.

11. **The kernel is not a Principal and not a process.** It holds no keys and no capabilities. No process is bound to the bootstrap Principal, the kernel's own messages carry the kernel origin, and process id 0 names no process.

12. **Enforcement fails closed.** A path that cannot obtain an authorization decision denies, audits, and does not cache the non-answer ([ADR-006 § Divergence 2026-10-28](adr/006-policy-service.md#divergence)). #20 tracks the one place that still skips: Layer 3 when no interceptor is installed.
