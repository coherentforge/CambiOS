# ADR-038: Sandboxed Guest Processes - Unsigned Code Under a Derived Principal

- **Status:** Proposed
- **Date:** 2026-10-27
- **Depends on:** [ADR-000](000-zta-and-cap.md) (zero trust + capabilities: a guest holds exactly what its host handed down), [ADR-004](004-cryptographic-integrity.md) (the signed-ELF gate this ADR carves one audited, capability-gated exception into), [ADR-018](018-init-process-and-boot-manifest.md) (manifest-only spawn; every guest host is a manifest row), [ADR-025](025-principal-as-aid.md) (Principal as 32-byte AID; guest AIDs are derived AIDs), [ADR-026](026-identity-transcription-at-the-kernel-ring.md) (transcribe-not-interpret; the derivation is mechanical), [ADR-019](019-process-fault-reaping-and-peer-generation.md) + [ADR-034](034-deferred-task-resource-reclamation.md) (the exit, fault and reap substrate guests die through), [ADR-020](020-typed-user-buffer-slices-at-syscall-boundary.md) (the descriptor and image are user buffers), [ADR-006](006-policy-service.md) (the policy service decides under the ceiling this ADR adds, from the row of the guest's manifest host), [ADR-007](007-capability-revocation-and-telemetry.md) (audit)
- **Related:** [ADR-016](016-win-compat-api-ai-boundary.md) + [win-compat.md](../win-compat.md) (the first consumer design, written before this primitive existed; its `SandboxedPrincipal` is realised here as a derived AID), [ADR-033](033-multi-principal-vault.md) (guests are never vault entries, which is what keeps them from signing as the user), [ADR-035](035-translation-layer-compatibility.md) (a Principal-bound, policy-bounded agent as a checkable identity), [ADR-029](029-posix-file-storage-model.md) + [ADR-030](030-stream-cap-variant.md) (the fd table and streams a POSIX guest's I/O rides on), [ADR-037](037-native-app-framework.md) (the host is an ordinary `service_main!` service), [SECURITY.md](../SECURITY.md), [threat-model.md](../threat-model.md)
- **Supersedes:** N/A

## Scope Boundary (read this first)

This ADR defines the **kernel primitive** for running code the operator did not sign: how a guest process is created, what identity it carries, what authority it can hold, how its syscall and memory envelopes are bounded, and how its host ends it. It is not a POSIX layer, not a Win32 layer, not a browser process model and not an agent runtime. Those are hosts: userspace services that consume this primitive.

| Concern | Owner |
|---|---|
| Creating a guest from an unsigned ELF image, under a derived AID, with delegated authority | **This ADR (kernel)** |
| Syscall ceiling and memory ceiling per guest, enforced mechanically | **This ADR (kernel)** |
| Host-initiated termination of a guest | **This ADR (kernel)** |
| Initial-stack layout a C runtime expects (`argc` / `argv` / `envp` / `auxv`) | **This ADR (kernel loader)** |
| What a guest's syscalls *mean* (libc semantics, Win32 semantics, Linux ABI) | Hosts and the libc port; [ADR-016](016-win-compat-api-ai-boundary.md) for Win32 |
| Which manifest row answers a guest's policy queries (its profile Principal, § 5) | **This ADR (kernel)** |
| Dynamic (post-spawn) allow/deny decisions under the ceiling | [ADR-006](006-policy-service.md) policy service, deciding from that row |
| Which files a guest sees, what its stdio is wired to, whether it has network | Host, via the caps it delegates and the services it brokers |
| Pre-execution analysis of guest code (the AI watcher's static pass) | Host, before it calls the spawn; the kernel supplies the content hash and the audit record |
| Which user Persona a guest acts for | [ADR-033](033-multi-principal-vault.md) vault, via the host as broker. Deferred here; see Open Questions |

The rule is the one every ADR since [ADR-002](002-three-layer-enforcement-pipeline.md) follows: the kernel makes mechanical checks, userspace makes decisions. The kernel checks that a guest's authority is a subset of its host's. The host decides what that subset is.

## Context

Since [ADR-018](018-init-process-and-boot-manifest.md) step 9, `SYS_SPAWN` is manifest-only: the name must be a transcribed row, the row's `SpawnAuthority` decides who may spawn it, the ELF is a boot module verified against the bootstrap key, and the kernel binds the row's derived AID and installs exactly the row's grants. There is no other way to create a process. This is correct for the operating system's own services and apps: every byte that runs was signed by the operator at build time.

It also means CambiOS cannot run anything else. Three consumers now need exactly that:

1. **The headless agent sandbox.** An LLM agent's tool calls (`python3 script.py`, `git clone`, a compiler) are arbitrary programs the operator never saw. The product is running them with least privilege and a faithful audit record.
2. **Windows compatibility** ([win-compat.md](../win-compat.md)). A PE binary cannot carry an ARCSIG trailer. The design already calls for a sandboxed Principal per application instance, a private endpoint per sandbox, and a declarative `SandboxPolicy`; it assumed a primitive that did not exist.
3. **A browser.** Per-site processes running untrusted JavaScript and Wasm are the same shape again: unsigned code, isolated address space, authority handed down by a host.

All three want the same five things from the kernel: run unsigned code in its own address space; give it an identity that is attributable to its host but cannot impersonate anything; let it hold only a strict subset of its host's authority; bound its syscalls and memory structurally; and let the host end it. The three consumers satisfy the second-consumer rule for a shared primitive several times over.

What exists today and is reused unchanged: per-process page tables and heaps, the capability table and its monotone delegation check ([ADR-000](000-zta-and-cap.md) Verified Properties), the structural ELF checks in `DefaultVerifier`, the identity gate, `SYS_WAIT_TASK` with generation-carrying handles ([ADR-019](019-process-fault-reaping-and-peer-generation.md)), the reap substrate ([ADR-034](034-deferred-task-resource-reclamation.md)), the per-process fd table ([ADR-029](029-posix-file-storage-model.md)), the manifest's 128-bit syscall set and the policy service that interprets it ([ADR-006](006-policy-service.md), manifest wire v2), and the audit taxonomy in `cambios-abi`.

What does not exist: a spawn path that takes an image from memory instead of the boot module registry; a verifier that accepts an unsigned image; an identity for a process the manifest does not name; a kernel-enforced syscall or memory ceiling; a way to kill a child; and an initial user stack carrying arguments. Today the loader sets `rsp` to the stack top and nothing else, which no C runtime survives.

One thing ADR-019 specifies is also not built: `ExitInfo`, its phase 019.D. `SYS_WAIT_TASK` returns an `i32` today, and a faulted child reads as `i32::MIN`. § 7's `Killed` reason has nowhere to go without it, so Migration Path step 5 builds it first.

## Problem

**Problem 1 - admission.** The only loader entry verifies an ARCSIG trailer against the bootstrap key. Admitting unsigned code by weakening that check for everyone would destroy the property [ADR-004](004-cryptographic-integrity.md) exists to give. Admitting it through a separate, capability-gated path that keeps every structural check and records what was admitted does not.

**Problem 2 - identity.** Every process must have a bound Principal before it can do anything ([ADR-000](000-zta-and-cap.md) Divergence, identity gate). Manifest rows get build-time derived AIDs. A guest has no row. If the host could supply any AID, it could supply fs-service's and squat its reserved endpoints; if the kernel bound no AID, the guest could not even write to its own stdout. The guest needs an AID that is unforgeable, attributable to its host, structurally disjoint from every manifest and key-backed AID, and useless for signing.

**Problem 3 - authority.** `install_manifest_row` installs grants the operator signed. A guest's grants come from an untrusted host at runtime. The kernel must refuse any grant the host does not itself hold, with the same no-escalation rule `delegate_capability` already proves.

**Problem 4 - envelope.** The policy service can deny syscalls dynamically, but it is an IPC round trip to a userspace service, it falls back to Allow before that service exists, and a decision is not a bound. A guest running agent-generated code needs a ceiling the kernel enforces with a bit test before any decision is consulted, plus a memory ceiling so one runaway `SYS_ALLOCATE` loop cannot take the machine with it.

**Problem 5 - termination.** There is no kill primitive. A host whose guest loops forever can only wait. A sandbox the host cannot stop is not a sandbox.

**Problem 6 - the first instruction.** A musl or relibc `_start` reads `argc`, `argv`, `envp` and the auxiliary vector from the initial stack. Without that layout no POSIX program starts, and the libc port ([ADR-038 § Cross-References](#cross-references) names where that lands) has nothing to stand on.

**Why these are one mechanism.** Admission without identity cannot pass the identity gate. Identity without the subset rule is impersonation with a different name. A subset of capabilities without a syscall ceiling still allows `SYS_SPAWN`-shaped mischief under whatever the host forgot to withhold. All of it without a kill is a denial of service the host cannot end. The first instruction is what makes any of it useful for the consumers that motivated it.

## The Reframe

> **A guest is an ordinary process whose identity and authority are both derived from its host's, and whose envelope is a strict subset of its host's. The sandbox is not a mode the kernel enters. It is the absence of any authority the host did not hand down.**

Once created, a guest is scheduled, audited and waited on exactly like every other process. Nothing downstream of creation knows it is a guest. The only places that know are the spawn path (derivation and subset checks), the dispatcher's first check (the ceiling bit test), the policy query (which names the manifest row that answers for it, § 5), the calls that charge its budget (`SYS_ALLOCATE` and `SYS_CHANNEL_CREATE`, § 6), the kill path, and the reap (a dying host kills its guests first, and a guest's reap returns its budget; § 6, § 7).

## Decision

### 1. A new system capability: `CreateGuest`

`CapabilityKind::CreateGuest` (manifest `system_caps::CREATE_GUEST = 11`) gates `SYS_SPAWN_GUEST`. It is granted by the manifest to hosts: the agent sandbox host, `win-compat`, a browser's process broker. `CreateProcess` does not imply it; a shell that may launch manifest apps may not run unsigned code.

A guest may hold `CreateGuest` only if its host delegated it under the subset rule (§ 4). This is what makes nested guests possible (a shell guest spawning `python3` spawning a compiler) without any special case: every level is a guest of the level above. Nesting depth is bounded:

```rust
/// SCAFFOLDING: maximum guest nesting depth (a manifest process is depth 0).
/// Why: bounds how far a kill travels down a guest tree and how far a
///      budget subdivides; keeps ceilings composable without recursion. v1-endgame estimate: shell →
///      interpreter → subprocess → build tool ≈ 4; 16 = ≤25% utilization.
///      Memory cost: one u8 per process descriptor.
/// Replace when: a real workload nests past 16 (a build system inside an
///      agent inside an agent would be the shape). See docs/ASSUMPTIONS.md.
pub const MAX_GUEST_DEPTH: u8 = 16;
```

### 2. `SYS_SPAWN_GUEST`: image from memory, descriptor by value

```text
SpawnGuest = 79    arg1 = descriptor_ptr (user), arg2 = descriptor_len (must equal size_of::<GuestSpawnDescriptor>())
                   returns the child's generation-carrying TaskId (as SYS_SPAWN does), or a typed error
```

The descriptor is a fixed-layout `#[repr(C)]` struct defined in `cambios-abi` ([ADR-024](024-syscall-abi-crate.md)), read through `UserReadSlice` ([ADR-020](020-typed-user-buffer-slices-at-syscall-boundary.md)):

```rust
#[repr(C)]
pub struct GuestSpawnDescriptor {
    /// ELF image in the host's address space. The only loadable container.
    /// A host that loads another format (PE) builds an ELF-shaped image in
    /// memory: sections become LOAD segments with their permissions, the
    /// entry is the host's thunk. Bounded by the loader's MAX_PROCESS_MEMORY.
    pub image_ptr: u64,
    pub image_len: u64,
    /// Host-chosen label, mixed into the guest AID (§ 3). The host decides
    /// whether a label is stable ("python3") or per-instance (label || nonce).
    pub label: [u8; 32],
    /// Authority to hand down. Each entry must be ≤ what the host holds (§ 4).
    /// No wildcard form: a guest is told exactly which endpoints it may reach.
    pub grants: [GuestGrant; GUEST_GRANTS_MAX],
    pub grant_count: u32,
    /// Syscall ceiling, same representation as the manifest's per-entry set
    /// (`SYSCALL_MASK_WORDS` words, bit N = syscall N). Must be ⊆ the host's
    /// effective ceiling (§ 5).
    pub syscall_mask: [u64; SYSCALL_MASK_WORDS],
    /// Page budget (§ 6): the guest's heap, image, stack, SYS_ALLOCATE regions
    /// and the channels it creates. Must cover the heap, image and stack.
    /// Must be ≤ the host's remaining budget when the host is itself a guest,
    /// and is charged to that budget until this guest's reap is complete.
    pub mem_limit_pages: u32,
    /// Nesting depth is kernel-computed (host depth + 1); this field is
    /// reserved and must be 0.
    pub reserved: u32,
    /// NUL-separated argv strings, then an empty string, then NUL-separated
    /// envp strings, laid onto the guest's initial stack per § 6.
    pub args_ptr: u64,
    pub args_len: u64,
    /// Must be 0. Reserved for the Linux-ABI trap-redirect flag a binary-
    /// compatibility host will need (see Open Questions).
    pub flags: u64,
}

#[repr(C)]
pub struct GuestGrant {
    /// 0 = Endpoint { endpoint, rights }, 1 = System { kind }
    pub tag: u32,
    pub endpoint: u32,
    pub rights: u32,
    pub kind: u32,
}
```

```rust
/// ARCHITECTURAL: a guest can be handed at most as many endpoint capabilities
/// as a process can hold. Lockstep with the per-process capability table size
/// (32, ADR-000). Changing one changes the other.
pub const GUEST_GRANTS_MAX: usize = 32;

/// SCAFFOLDING: argv + envp blob ceiling.
/// Why: Linux's ARG_MAX is 128 KiB; agent tool calls and build commands run to
///      a few KiB. 64 KiB sits well under 25% of what musl-built tools ask for
///      in practice while bounding the stack copy. Memory cost: none resident;
///      it is a per-call copy bound.
/// Replace when: a real guest's argv + envp exceeds 64 KiB (a generated
///      compiler command line is the likely shape). See docs/ASSUMPTIONS.md.
pub const GUEST_ARGS_MAX: usize = 64 * 1024;
```

The handler follows `handle_spawn`'s sequence exactly: `CreateGuest` check under `CAPABILITY_MANAGER(4)` alone; descriptor and image read via typed slices; subset checks (§ 4, § 5) under `CAPABILITY_MANAGER(4)` alone; then `SCHEDULER(1)` of the home CPU → `PROCESS_TABLE(7)` → `FRAME_ALLOCATOR(8)` for the load; drop all three; then `CAPABILITY_MANAGER(4)` again to install grants and bind the AID. No new lock. No lock held across the subset checks and the load at once, so a host that drops a capability between check and install only ever under-grants its guest, never over-grants it: the install re-validates each grant against the host's table at install time and skips (and audits) any that no longer hold.

The image is read from the host's address space through `UserReadSlice` in page-sized steps straight into the guest's freshly allocated segment frames, never into a kernel buffer: an image can be tens of megabytes and the kernel heap is 4 MiB.

### 3. Identity: a derived AID the kernel computes

```text
guest_aid = blake3( GUEST_AID_DOMAIN_TAG || host_aid || label )
GUEST_AID_DOMAIN_TAG = "cambios:v1:guest-aid:"
```

The tag joins `SERVICE_AID_DOMAIN_TAG` and `INIT_AID_DOMAIN_TAG` in `cambios-manifest`. Properties, each load-bearing:

- **Structurally disjoint from every manifest AID.** Different domain tag, so no guest AID equals a service or init AID; endpoint reservations key on manifest AIDs, so a guest can never register a reserved endpoint whatever label its host picks.
- **Disjoint from key-backed AIDs** with overwhelming probability, and in v1.5+ structurally (key-backed AIDs are `blake3(inception_block)` under their own derivation).
- **Attributable.** The host's AID is an input; the audit record (§ 8) carries host pid and guest pid; fs-service and the vault can treat "derived from host X" as a fact, because the derivation is public and recomputable.
- **Not a signing key, not a vault entry.** The vault's trust boundary ([ADR-033](033-multi-principal-vault.md) § 4) recognises only its own entries and the bootstrap Principal. A guest asking `sign_with` gets `NotAuthorized` with no new code. A guest that needs something signed asks its host; the host decides and brokers. This is the "cycles outside the ring" shape and it is also the security property: unsigned code cannot produce the user's signature.
- **Deterministic by construction, ephemeral by convention.** The kernel adds no nonce. A host that wants per-instance identity mixes one into the label; a host that wants a stable identity for ACL grants ("this sandbox may read `/work`") reuses the label. The kernel does not decide which is right.

On [ADR-026](026-identity-transcription-at-the-kernel-ring.md): the kernel hashing a host identity and a label into a child identity interprets nothing about what either identity means, who the human is, or what the label denotes. It is the same class of operation as stamping `sender_principal`: mechanical transcription of a fact the kernel already holds. `blake3` is already in the kernel (object hashing, manifest verification). The alternative, a host-supplied AID, is rejected for v1 and recorded under Why Not (Option E).

### 4. Authority: the subset rule, re-validated at install

Every `GuestGrant` is checked against the host's own capability table:

- `Endpoint { endpoint, rights }`: the host must hold a capability on `endpoint` whose rights are a superset of `rights` **and** carry `delegate`. This is `delegate_capability`'s monotone rule ([ADR-000](000-zta-and-cap.md) Verified Properties: Monotone delegation), applied to a not-yet-existing grantee.
- `System { kind }`: the host must hold `kind`. `CreateGuest` is delegable like any other; so is `CreateProcess` (a guest may then spawn manifest apps, which is a host decision).
- Nothing else is installed. No `AllEndpoints` form, no implicit reply-send grant: a guest that must reply to a client is handed that client's endpoint explicitly or talks only to its host.

Any grant that fails the check fails the whole spawn with `PermissionDenied` before any resource is allocated, and emits `CapabilityDenied` with the host as subject. The spawn is all-or-nothing on the pre-check so a host cannot probe its own table by partial success. At install time (after the load, under a second `CAPABILITY_MANAGER` acquisition) each grant is checked again against the host's table; a grant that no longer holds is skipped and audited, never installed. Under-granting is fail-safe; over-granting is the bug the two checks exclude.

### 5. Syscall ceiling: a bit test before any decision

`ProcessDescriptor` gains `syscall_ceiling: [u64; SYSCALL_MASK_WORDS]`. For manifest-spawned processes it is all-ones (the manifest's per-entry set is the policy service's to enforce, unchanged). For a guest it is the descriptor's `syscall_mask`, which must satisfy `mask ⊆ host.syscall_ceiling` or the spawn fails with `InvalidArg`.

The dispatcher tests the ceiling bit immediately after the identity gate and before `policy_check`: clear bit → `PermissionDenied`, `SyscallDenied` audit event with `arg0 = syscall_number`. Two syscalls are unmaskable: `Exit` and `Yield`. A guest must always be able to die and to give up the CPU; every other syscall, `Print` included, is the host's to allow. The policy service is not asked about either call, for any process ([ADR-006](006-policy-service.md) § Failure modes), and the identity gate exempts both, so no gate stands between a guest and these two. The set is `SyscallNumber::never_refused` in `cambios-abi`, and the ceiling test uses it.

This is layered under [ADR-006](006-policy-service.md), not instead of it. The ceiling is a structural bound set once at creation (the host's statement of what the guest can ever do); the policy service is the dynamic decision under that bound (what the guest may do now). The ceiling never consults anything, never blocks, never falls back to Allow, and costs one `AND` per syscall. It also closes, for guests, [SECURITY.md](../SECURITY.md) gap #1's "allows by default before the policy service registers" window: a guest's ceiling is in force from its first instruction.

**Whose row answers for a guest.** The policy service decides from the signed manifest: it keys each query on an AID and denies an AID that no row names ([ADR-006](006-policy-service.md) § Failure modes, "Profiles are the manifest's"). A guest's AID is in no row and cannot be, because it is derived at run time from a label its host picks. Asked about a guest under the guest's own AID, the policy service would refuse every call the guest makes, `Exit` included. So each process carries a second identity fact, its **profile Principal**: the AID whose manifest row answers its policy queries.

- For a manifest-spawned process it is the process's own AID.
- For a guest it is its host's profile Principal, copied at spawn. By induction it is the AID of the manifest process at the root of the guest's host chain, at any depth, and it is always an AID the manifest names.

The kernel binds it in the same `CAPABILITY_MANAGER(4)` acquisition that binds the guest's AID, stores it beside that AID, and never changes it. It is stored, and not found by walking the host chain, so a query costs one read at any depth. The policy query carries both identities: the caller's own AID, where it is today, and the profile Principal after it (the query grows from 48 bytes to 80). The policy service looks the profile Principal up in its table and decides from that row; a profile Principal that no row names is denied, as an unnamed AID is today. The caller's own AID tells the policy service that the caller is a guest (the two differ) and which guest, for its denial line and for any rule that treats a guest more strictly than its host.

The kernel copies an identity it already holds from one process to the next and interprets nothing ([ADR-026](026-identity-transcription-at-the-kernel-ring.md)). Which row judges a guest's calls is a fact of how the guest was created; what that row permits stays the policy service's decision.

What follows:

- **A guest may make a call only if its mask has the bit and its manifest host's row allows it.** The first is the kernel's bit test and the second is the policy service's answer. While the policy service decides from the row alone, as it does today, a guest is allowed no call its manifest host is refused, and a nested guest none its own host is refused (its mask is a subset and the row is the same one). This is § 4's rule for capabilities applied to syscalls: a host hands down only what it holds. What unsigned code under a host can ever call is bounded by what the operator signed for that host.
- **A host's row lists what its guests call.** A sandbox host whose guests open files has the file calls in its own row, whether or not the host makes them itself.
- **A mask bit outside the row is not refused at spawn.** The kernel does not read a row's syscall set (the policy service is its only reader), so the spawn succeeds and the call is denied when the guest makes it, with the denial on the console and in the audit record.
- **`Exit` and `Yield` need no row.** They are not asked, so a guest can exit when the policy service is dead, when its query queue is full, and when its manifest host's row is wrong.
- **A manifest row that a guest spawns is a manifest process.** With `CreateProcess` handed down (§ 4), the child's profile Principal is its own AID and its own row answers for it.
- **A dead or slow policy service denies a guest as it denies any process** ([ADR-006](006-policy-service.md): enforcement fails closed). The ceiling never stands in for a decision that could not be obtained.

**The decision cache.** `policy_check` caches each answer per process and syscall for one second. Its key is the process slot without the generation (issue 59), so a process that takes a slot within a second of the last occupant's exit inherits that occupant's answers. A host that runs one tool call after another reuses slots that quickly, and the last occupant may have been judged by another row. An inherited answer cannot pass the new guest's own ceiling, which is tested first, but it can allow a call that its manifest host's row refuses. The cache is keyed on the generation-carrying process id before the first guest runs (§ Migration Path step 4).

### 6. Memory ceiling and the initial stack

`ProcessDescriptor` gains `alloc_budget_pages: u32` and `alloc_used_pages: u32`. For manifest processes the budget is unbounded (today's behaviour). For a guest it is `mem_limit_pages`, and it counts every frame the allocator hands out as memory the guest owns or creates:

| Charged | When | Returned |
|---|---|---|
| The process heap, `HEAP_PAGES` (4 MiB). Every process is created with one, and the guest's scratch frame ([ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 8) lies inside it | at creation | with the guest |
| Image segments and the stack | at creation | with the guest |
| `SYS_ALLOCATE` regions | in `handle_allocate` | in `handle_free` |
| The frames of a channel the guest creates | in `SYS_CHANNEL_CREATE` | when the channel's teardown frees them |

Exceeding the budget is `OutOfMemory`, the error `SYS_ALLOCATE` already returns. A guest's limit has to cover its own creation: a spawn whose heap, image and stack come to more than `mem_limit_pages` fails with `OutOfMemory` and creates nothing. A channel's frames are charged to the guest that created it, never to a guest that attaches to it. They belong to the channel ([ADR-042](042-frame-ownership.md) § 1, Proposed), and the charge goes back wherever the channel's teardown frees them: a close by either end, a revoke, or the reap of either end.

**A guest gets no DMA (direct memory access) grant.** `SpawnGuest` refuses a `syscall_mask` that carries `AllocDma` (`InvalidArg`), and a nested guest's mask is a subset of its host's, so no guest at any depth can make the call. A guest owns no device ([ADR-043](043-dma-confinement.md) § 1, Proposed, binds a device to a manifest row). And a frame whose address a device was told cannot be handed back when the guest is reaped: [ADR-042](042-frame-ownership.md) § 5 holds it until that device is quiet, so a host could spawn guest after guest and leave each one's grant held.

**What the budget does not count.** Three things the kernel allocates for a guest: the frames of its page tables, its kernel stack (`KERNEL_STACK_SIZE`, 32 KiB), and its slots in the boot-sized tables ([ADR-008](008-boot-time-sized-object-tables.md)), which take no frame at spawn. The guest chooses the size of none of them. Page tables follow what is mapped: about one frame for every 512 mapped pages, and a few more for each region that lies apart from the others, of which a process has at most `MAX_VMAS`. A channel that a guest attaches to and did not create is counted against its creator, or against nobody when its creator is a manifest process.

**A guest's budget comes out of its host's.** When the host is itself a guest, the spawn requires `child.limit ≤ host.limit - host.used` and charges the child's whole limit to the host (`host.used += child.limit`) in the `PROCESS_TABLE(7)` hold that makes the check. A spawn that fails after the charge returns it. The host gets the limit back when the child's reap is complete, which § 7 defines as the end of its inline reclamation, and a guest's reap begins only after the reap of every guest under it is complete (§ 7). So no page is ever counted in two budgets. The check without the charge would not subdivide anything: a host could spawn any number of guests and give each one its whole remainder.

With the charge, every guest satisfies `used = the pages charged to it by the table above + the limits of its guests whose reaps are not complete` and `used ≤ limit`, so the counted pages a guest tree holds never exceed the limit of the guest at its root. The uncounted ones are bounded through the same limit. Every guest's limit covers at least its own heap, so a tree whose root has limit `L` holds at most `L / HEAP_PAGES` guests, each with one kernel stack and with page tables in proportion to what it maps.

A manifest host's budget is unbounded and nothing is charged to it; each guest it spawns is the root of its own tree. The number of those trees is bounded by the process table alone, as a manifest process's own allocations are bounded by the frame allocator alone.

CPU-time quotas are not in this ADR. The agent sandbox's first deployment is one sandbox per microVM, so the VM is the CPU boundary. **Revisit when:** a host wants more than one mutually-untrusted guest tree per machine (multi-tenant in one VM).

**Initial stack.** The loader lays out the guest's user stack in the System V ELF ABI shape every libc `_start` expects, from `args_ptr`:

```text
higher addresses
    envp strings, argv strings (copied)
    16 bytes of AT_RANDOM material
    auxv: AT_PHDR, AT_PHENT, AT_PHNUM, AT_PAGESZ, AT_ENTRY, AT_RANDOM, AT_NULL
    NULL
    envp[0..m]
    NULL
    argv[0..n]
    argc
rsp →
```

16-byte aligned at `argc`. Manifest-spawned processes keep today's bare stack (`argc = 0` is not written; nothing reads it) so no existing service changes. `AT_RANDOM` is filled from the kernel's timer-derived seed today, which is weak; musl uses it for the stack-protector canary and `AT_RANDOM`'s quality bounds that defence. The kernel entropy source this waits for is specified: `GetEntropy` ([ADR-039](039-network-stack-architecture.md) § 12), which reads the CPU's hardware generator and nothing else, and returns `Enosys` on a CPU without one (riscv64 today). The network stack is its first consumer; this field is the second. **Revisit when:** `GetEntropy` is on `main`. The decision then is what fills the field on a CPU with no generator: the timer-derived seed, or a refused spawn.

### 7. Termination: `SYS_KILL_TASK`

```text
KillTask = 80    arg1 = child TaskId (generation-carrying, as returned by SpawnGuest / Spawn)
                 returns 0, or NotFound (stale generation), PermissionDenied (not a child), InvalidArg
```

Only the parent may kill. Killing a guest kills every guest under it (below), so a host needs neither a loop over its guests' guests nor a right over them. The caller's `parent_task` relationship is checked under the target's `SCHEDULER` lock, resolved through `TASK_CPU_MAP` exactly as `wake_task_on_cpu` does.

Mechanism: the kernel sets the target's kill mark and wakes the target if it is blocked. The mark is a field beside the task's state, `kill: KillMark`, with two values, `Clear` and `Pending { by: ProcessId }`, and one transition: it is set once and never cleared. It is not a `TaskState` variant. A killed task still passes through `Ready`, `Running` and `Blocked` on its way to its reap (a killed host blocks in its own drain, below), and the first of those transitions would overwrite a state that meant "killed"; `block_task` accepts only a `Running` or `Ready` task, and a state that could also be blocked from would lose the mark there.

A marked task runs the [ADR-019](019-process-fault-reaping-and-peer-generation.md) reap in its own context, with `ExitReason::Killed { by }`, at the point where the kernel would return to its user code: at syscall return and at the exit of a trap taken from user mode. Its own context is what the ADR-034 self-referential capture requires, and the return boundary means no handler is abandoned part-way: a handler the task was inside returns first, releasing what it holds. If the task is running on another CPU, x86_64 kicks that CPU (`kick_cpu`): the kick is itself a trap, and when it lands in user mode its exit is such a boundary. On aarch64 and riscv64 `kick_cpu` is empty today, and the target's next timer tick is the boundary. A task that was `Ready` with a user-mode frame when it was marked meets the boundary at its first tick or syscall after it next runs. So on every architecture the tick is what bounds a kill: it takes effect within one timer period of the target's running, and it depends on the target's CPU taking ticks. No cross-CPU reap, no new lock, no reap from the killer's context.

The reap needs interrupts enabled: its reclamation waits for other CPUs to acknowledge TLB (translation lookaside buffer) shootdowns (ADR-019 § 6). The syscall path makes the check after the handler has returned, where interrupts are enabled, as they are when `handle_exit` reaps. A trap's exit has them masked, so a reap entered there enables them first, as each architecture's fault handler does today before it reaps. Like a fault's reap it runs on the task's own kernel stack ([ADR-040](040-trap-entry-discipline.md) § 4).

An interrupt's handler first does all of its interrupt work: the device wake, the tick's accounting (on the boot CPU that includes the audit drain and the expiry of policy queries), the timer's rearm, and the interrupt's completion, which is the EOI (end of interrupt) write at the local APIC (Advanced Programmable Interrupt Controller) on x86_64 and at the GIC (Generic Interrupt Controller) on aarch64, and the complete at the PLIC (Platform-Level Interrupt Controller) on riscv64. Only the switch decision is replaced by the reap. So `on_timer_isr` splits into its tick and its decision. On this path no decision is made, and so the reap never stands between a scheduler entry point's decision and the stack switch that follows it ([ADR-001](001-smp-scheduling-and-lock-hierarchy.md) § Task Migration, the masking precondition).

The order matters because, as built, x86_64 and aarch64 complete the interrupt after the scheduler call returns, and a reap never returns there. On aarch64 the one-shot timer would not be rearmed and the interrupt would stay active at the GIC, so that CPU would take no further tick. On x86_64 the vector would stay in service and hold off every vector of its priority class and below. For the timer vector (32) that is the timer itself and the device vectors beside it. For the reschedule vector (0xFD) it includes the TLB-shootdown vector (0xFE), which the reap waits for other CPUs to take, so two CPUs that reaped this way could wait on each other for good. A reap in place of the whole of `on_timer_isr` would also drop that tick's accounting. The check is made only when the trap came from user mode; a trap that interrupted kernel code returns to it, and the task meets the check at its syscall return. A reap from the exit of an interrupt, as opposed to an exception, is new on all three architectures.

**A marked task does not block again.** After any wake, a marked task unwinds to its reap. The one block it may still make is its own guest drain (below). The state machine enforces it: `Task::transition_to`, which every state change goes through, refuses `Blocked` for a marked task unless the reason is `GuestDrain`. Seven sites ask for that transition, and each has an answer to the refusal:

| Site | A refused block today | For a marked task |
|---|---|---|
| `SYS_WAIT_TASK`, the blocking receive, `SYS_WAIT_IRQ` | discarded (`let _ = sched.block_task(..)`) | the handler returns an error, and the task reaches its syscall return and its reap |
| `policy_check` | denies | denies, and the denied call returns to the same place |
| `SYS_CHANNEL_QUIESCE_ACK`, a peer parking itself | discarded | the handler returns an error; the task is reaped at this call's return and never touches the channel again |
| `arm_quiesce`, an initiator parking its peer | `InvalidTaskState`, which the initiator discards | its own outcome: nothing is parked and no hint is set. The initiator goes on as it does for a peer it could not park |
| the quiesce hook at a tick or a yield (`try_park_current_for_quiesce`) | no park | no park. The tick's or the yield's own return boundary reaps the task |

The last three leave a dying peer unparked while its channel is torn down. That is safe for the reason an unparked peer is safe today: v1 quiesce is advisory ([ADR-027](027-service-clusters.md) § Divergence 2), and the teardown replaces the peer's mappings with the tombstone page or its own scratch frame ([ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 7 and 8) whether or not it parked. A marked peer also has at most one timer period of user code left. A task that is already parked in `ChannelQuiesceWait` when it is marked is woken like any blocked target and goes to its reap.

This rule carries more than one task's kill. A host's reap waits for every guest under it to reach its own reap, so a single handler that blocked a marked task again would hold every host above it in its drain, and nothing could kill them out of it.

**A guest does not outlive its host.** A process that has guests and is dying, whether by `Exit`, by a fault or by `KillTask`, does two things before its own reap. It sets the kill mark of each of its guests, as `KillTask` would, naming itself. Then it blocks (a new `BlockReason` variant, `GuestDrain`) until the count of its guests, which its descriptor keeps, is zero. Each guest does the same when it reaches its own return boundary, so the kill travels down the tree and the reaps come back up it, each in its own task's context: a leaf first, and a host only after the last of its guests. The tree is at most `MAX_GUEST_DEPTH` deep, and no step waits on anything but a marked task reaching its reap, which the rule above guarantees. The drain decides from the count alone. It does not read the exit ring, whose entries age out ([ADR-034](034-deferred-task-resource-reclamation.md) § Residual Risks).

A host that dies by a fault drains from the fault handler's context, with interrupts enabled as ADR-019 § 6 already requires for the reap. Returning from a block into a fault handler is new on all three architectures: today that context reaps and yields for the last time.

**When a reap is complete.** A process's reap is complete when its inline reclamation has returned: its capabilities, channels, cluster memberships, frames and heap are released (ADR-019 § Reap-path lock order, through `destroy_process`). Every page a budget counted is free at that point. It is not the later drain of the page-table root, the kernel stack and the task slot by the ADR-034 reaper, which no budget counts and which can lag. At that point, in this order: the dying guest's limit goes back to its host and the host's guest count is lowered, in one `PROCESS_TABLE(7)` hold; the exit record is latched; a parent in `ChildWait` and a host in `GuestDrain` are woken.

That moves the exit record and the parent's wake, for every process. As built they come first, straight after the `Terminated` transition and before any reclamation, and `SYS_WAIT_TASK` also returns for a child it finds `Terminated` with no record yet. On another CPU a parent can therefore run while its child's frames are still mapped, and a host would see a wait return with its budget not yet back. The order changes for every process and not for guests alone, for two reasons. ADR-019 has one reap sequence, entered from every way a process dies, and a second order for guests would make two. And init gains the same guarantee for a service it restarts: the dead service's endpoints and capabilities are released before init learns of the death. `SYS_WAIT_TASK` then has to tell two `Terminated` children apart, and the ring cannot do it: it holds `TASK_EXIT_RING_SIZE` (64) records, and a dead task's slot stays `Terminated` until its CPU next idles or sees another death ([ADR-034](034-deferred-task-resource-reclamation.md) § Divergence, the reaper's vehicle), which can be long enough for 64 other exits. So the step that latches the record also sets a field on the dying task, under its scheduler lock: `exit_record: ExitRecord`, with the values `NotLatched` and `Latched`, set once. A waiter that finds its child `Terminated` and `NotLatched` waits as it does for a live child; its wake is still to come, because the record, the field and the wake are made in that order. A waiter that finds it `Terminated` and `Latched` with no record in the ring returns what the task itself keeps (its `exit_code` today, its `ExitInfo` once phase 019.D has widened the field) without blocking, as it does today for any `Terminated` child: the record has aged out and no wake will follow. Record-then-wake, the order that closes ADR-034's lost-wake window, is kept: the two move together. The record is still latched before the dying task queues its slot for the reaper, so no slot is freed with its exit unrecorded. The audit record's place in the sequence does not change.

**The dying task keeps its CPU until its reap is queued.** Preemption is off from `purge_task` through the push of the task's item onto its CPU's reaper queue. Interrupts stay on throughout, for the shootdowns. `purge_task` leaves the CPU with no current task, and a reschedule kick that arrives then switches to another task (`isr_kick` takes a CPU whose current task is not `Running` as free). Nothing switches back: the dying task is `Terminated` and in no queue. As built, preemption is off only from the reaper's drain through the push, and a switch earlier in the window leaks whatever had not been reclaimed ([ADR-034](034-deferred-task-resource-reclamation.md) § Divergence, "Reaper vehicle: also the death path", records the window and what it takes to hit it). With the exit record and the wakes behind the reclamation, the same switch would also leave the parent in `ChildWait` and the host in `GuestDrain` with no wake to come, so the window is closed and not narrowed. Holding preemption off requires that the task neither yields nor blocks in the stretch ([ADR-001](001-smp-scheduling-and-lock-hierarchy.md) § Divergence 2026-10-28), and it does not: the guest drain comes before `purge_task` and the terminal yield after the push. The stretch is as long as the reclamation, which is bounded by the process's capability table, its channels and its regions, and most of which already runs under plain locks that hold preemption off.

What the rules give:

- **No orphan.** A guest whose host was gone would keep its grants with nobody able to kill it: only a parent may, and a restarted host is a new process and not its parent.
- **A wait that means the tree is gone.** `SYS_WAIT_TASK` on a guest returns after the reap of every guest under it is complete and its budget is back with the host. A host that kills, waits and spawns again is never refused for a budget that is still draining.
- **A refund always has somewhere to go.** A host's reap begins after its guests' are complete, so the descriptor a guest's reap returns its budget to exists.

The subtree a kill takes is the guest subtree: the processes created by `SYS_SPAWN_GUEST` under the target. A manifest process spawned by name (`SYS_SPAWN`) holds its own row's authority and an unbounded budget, and outlives its parent as it does today. So a guest that was delegated `CreateProcess` can start manifest apps that survive its kill and that no ceiling or budget of this ADR reaches. That delegation is the host's to make (§ 4), and a host that wants a sandbox it can end with one kill does not make it.

A task that is already dying is not killed twice. `KillTask` on a task whose mark is set, or which is blocked in `GuestDrain`, returns 0 and changes nothing; a host that was draining after an `Exit` or a fault keeps the reason it began dying with.

> **Deferred decision.** How a dying host finds its guests: a scan of the task table for the tasks whose `parent_task` names it, bounded by the table's size ([ADR-008](008-boot-time-sized-object-tables.md)), or a list threaded through `ProcessDescriptor`. **Revisit when:** step 5's `handle_kill_task` is written.

**What kill asks of the policy path.** Kill is the first way a task can die while it is blocked in `PolicyWait`. As built, the answer to a query is stored by the waiter's task slot, and nothing withdraws a dying waiter's query. An answer that arrived after the kill would stay in the slot for the next task to occupy it, which could take it as the answer to its own first query and then stay one answer behind, an Allow for one syscall answering a query about another. So before `KillTask` exists (step 5), a stored answer carries the id of its query and a waiter ignores any id but its own, and the reap withdraws the dying task's pending query. [ADR-006](006-policy-service.md) already says a response is matched on `query_id`; this makes the stored answer keep that promise.

This amends ADR-019 and [ADR-034](034-deferred-task-resource-reclamation.md): `ExitReason` gains a `Killed` variant, and `ExitInfo`, which phase 019.D has still to build, is built with a tag for it; the kill-and-drain step goes in front of the exit sequence; the exit record and the parent's wake move behind the inline reclamation, with preemption held off from `purge_task` through the reaper push; and `SYS_WAIT_TASK` returns for a `Terminated` child only once its exit is `Latched`. Three more records change where they state what this section changes: [ADR-001](001-smp-scheduling-and-lock-hierarchy.md) (the sites that block, and what holds preemption off), [ADR-027](027-service-clusters.md) (what quiesce does for a dying peer) and [ADR-040](040-trap-entry-discipline.md) (a trap's exit may reap). The amendments are shown as diffs before they land, per the ADR-edit rule; this ADR records the intent.

### 8. Audit

Two taxonomy rows in `cambios-abi`, the next free kinds after `chan.peer_violation` = 23 ([ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 8):

```text
GuestSpawned = 24 => "proc.guest_spawned", Security,
    "subject=guest_pid object=host_pid arg0=depth arg1..arg3=image_hash[0..24]";
ProcessKilled = 25 => "proc.killed", Lifecycle,
    "subject=pid arg0=killer_pid arg1=runtime_ticks";
```

`GuestSpawned` is the admission record the signed-ELF path does not need: what ran, who ran it, how deep. Together with `BinaryLoaded`'s existing hash prefix convention it lets an operator or an AI watcher answer "which unsigned images ran today, under whom". Existing kinds carry the rest unchanged: `ProcessCreated`, `ProcessTerminated`, `ProcessFaulted`, `CapabilityDenied` (subset-rule failures), `SyscallDenied` (ceiling denials).

The content hash is computed once at admission (`blake3(image)`), emitted here, and otherwise discarded: the kernel keeps no image hash table. A host that wants allow-lists keeps its own.

### 9. Admission: structural checks without the signature

A `GuestVerifier` implements `BinaryVerifier` with every `DefaultVerifier` check (entry in a LOAD segment, user-space only, W^X, no overlapping segments, no page-permission conflict, memory limit) and no signature check. An ARCSIG trailer, if present, is stripped and ignored: a host-signed guest would attest nothing (the host would sign anything) and would blur what a signature means in this system. The verifier is selected by the `SpawnGuest` path only; `SYS_SPAWN` and boot-module load keep `SignedBinaryVerifier`.

W^X holds for guests. JIT engines need writable-then-executable pages; V8's `--jitless` and SpiderMonkey's interpreter modes run without them. **Revisit when:** the first JIT guest (a browser engine or Node without `--jitless`) is a consumer; the primitive then is a `SYS_MPROTECT` that permits W→X transitions under a `JitPages` system capability a host must explicitly delegate, never an RWX mapping.

## Architecture

### Host anatomy (userspace, for orientation)

A host is an ordinary manifest service ([ADR-037](037-native-app-framework.md) `service_main!`) whose row grants it `CreateGuest`, `CreateProcess` if it should also launch apps, and the endpoint caps it intends to hand down. For the agent sandbox:

```text
sandbox-host (manifest row, depth 0)
  ├─ reads a tool call from the control channel (virtio-vsock service)
  ├─ runs any pre-execution analysis it likes on the image bytes
  ├─ SpawnGuest { image: busybox/python3/git (musl static), label, grants: [stdio endpoints, fs endpoint], mask: POSIX-tier-1 set, mem_limit }
  ├─ brokers stdio: guest writes to a host endpoint; host forwards to the control channel
  ├─ WaitTask with a deadline; KillTask on timeout
  └─ relays ExitInfo (Exited / Faulted / Killed) and the audit slice
```

`win-compat` is the same skeleton with a PE-to-ELF image builder and its shim endpoint in the grants. A browser's process broker is the same skeleton with one guest per site.

### What a guest sees

An address space with its image, a stack carrying `argv` / `envp` / `auxv`, a 4 MiB heap region like every process, a bound Principal that passes the identity gate, exactly the capabilities in its descriptor, a syscall set no wider than its host's ceiling and no wider than its manifest host's signed row, and a page budget that counts the heap. It can register endpoints from the unreserved range ([ADR-018](018-init-process-and-boot-manifest.md) § 3), open files its ACLs permit ([ADR-029](029-posix-file-storage-model.md)), and die by `Exit`, fault, or kill. It cannot tell it is a guest except by reading its own AID and noticing nobody will sign for it.

### Lock ordering

No new lock enters the hierarchy. `SpawnGuest` replicates `handle_spawn`'s acquisition sequence. `KillTask` takes exactly one `SCHEDULER` lock (the target's home CPU, via `TASK_CPU_MAP`), holds no other lock, and kicks the CPU after release. A dying host takes its guests' `SCHEDULER` locks one at a time in the same way. Its decision to block in `GuestDrain` reads its guest count under `SCHEDULER(1) → PROCESS_TABLE(7)`, and a guest's reap lowers that count under `PROCESS_TABLE(7)`, releases it, and then wakes the host, so the last guest's wake cannot fall between the host's check and its block. The charge and the refund of § 6 are writes to descriptors under `PROCESS_TABLE(7)`, a channel's charge to its creator included: `SYS_CHANNEL_CREATE` and channel teardown already take that lock for the mappings, below `CHANNEL_MANAGER(6)`. A dying task sets its `exit_record` under its own `SCHEDULER(1)` lock, held alone. The ceiling bit test and budget accounting read fields of the current process's descriptor under locks the dispatcher already takes for those paths (`PROCESS_TABLE(7)` in `handle_allocate`; the ceiling is copied into the per-task fast-path state at creation so the dispatcher's bit test takes no lock at all). The profile Principal is read only on a policy cache miss, in the `CAPABILITY_MANAGER(4)` acquisition in which `policy_check` already reads the caller's AID.

## Threat Model Impact

| Threat | Before this ADR | With this ADR |
|---|---|---|
| Unsigned code runs on CambiOS | Impossible, and so is every consumer in Context | Possible only through `SpawnGuest`, only for `CreateGuest` holders, only with every structural ELF check, only with an admission audit record carrying the content hash |
| Guest impersonates a service (squats endpoint 16) | n/a | Guest AID is domain-tagged; reservations key on manifest AIDs; structurally impossible regardless of label |
| Guest signs as the user | n/a | Guest AID is not a vault entry; `sign_with` → `NotAuthorized` ([ADR-033](033-multi-principal-vault.md) § 4) with no new code |
| Host escalates its guest beyond itself | n/a | Subset rule, pre-checked and re-validated at install; the monotone-delegation property already proved for `delegate_capability` |
| Host forgets to withhold a dangerous syscall | n/a | Ceiling is a bit test before policy; policy service still decides underneath, from the manifest host's row; `Exit`/`Yield` only unmaskable |
| Guest makes a call its manifest host's signed row does not allow | n/a | Denied by the policy service whatever the mask says: the query names the manifest host's AID as the profile Principal, and the kernel copies that AID down the host chain and never takes it from the descriptor (§ 5) |
| Guest exhausts memory | Any process can today, bounded only by the frame allocator | Page budget per guest, counting its heap, image, stack, allocations and the channels it creates; charged to its host at spawn and returned when the reaps of the guest and of every guest under it are complete, so the counted pages of a guest tree never exceed the limit of the guest at its root. Page tables and kernel stacks are not counted and are bounded through the same limit. No guest holds a DMA grant (§ 6) |
| Runaway guest cannot be stopped | No kill primitive | `KillTask` by the parent, which takes every guest under the target with it; each reap in the dying task's own context through ADR-019/034; a marked task cannot block again (§ 7) |
| Guest outlives its host, keeping its grants with nobody able to kill it | n/a | A dying host kills its guests and is reaped after them, however it died (§ 7) |
| Compromised host | Same as any compromised manifest service | Blast radius is the host's own capability set and its row's syscall set; its guests hold subsets of the first and are judged by the second; nothing a guest does widens the host |
| Guest faults | ADR-019 reaps and reports `Faulted` | Unchanged; the host receives `ExitInfo` and decides |
| Image bytes change between host analysis and spawn (TOCTOU in the host's own memory) | n/a | The kernel hashes what it loads and records that hash; a host that analysed different bytes can detect the mismatch in the audit record. Host-internal; not a kernel invariant |

Key property: **the kernel's signed-only admission is unchanged for everything the manifest describes.** The exception is a separate path, gated by a capability the manifest must grant, that keeps every structural check and adds an admission record. [ADR-004](004-cryptographic-integrity.md)'s claim becomes "every byte the operator's image runs was signed; every byte that was not signed is attributed to the manifest service that admitted it".

## Verification Stance

The additions are pure functions over bounded inputs, the shape the verification posture wants:

- **Descriptor parse:** fixed layout, bounded arrays, total validator; host-testable, Kani target ("accepted descriptor ⇒ every grant has a valid tag and every count is within bound").
- **Subset rule:** `grant ⊆ host_caps` over a 32-slot table and a 128-bit mask; the monotone-delegation proof in `verification/capability-proofs/` extends to "a guest's installed set is a subset of its host's set at install time".
- **AID derivation:** a hash over fixed-size inputs; the property to pin is domain separation ("no guest AID equals any AID derivable under the service or init tags for any inputs"), which follows from the tag prefix and is stated as an invariant test rather than proved.
- **Ceiling test:** one `AND`; the property is "a clear bit is never dispatched", a dispatcher-level harness.
- **Profile Principal:** copied at bind, never computed and never rebound; the property is "every process's profile Principal is an AID the manifest names", by induction over the two spawn paths (a manifest process's is its own, a guest's is its host's). "A guest is allowed no call its manifest host is refused" is not a kernel property: the kernel gives the ceiling half (`mask ⊆ host.syscall_ceiling`) and the policy service, which is not a verification target, gives the other half by answering a whole host chain from one row.
- **Budget:** a counter with a bound, and pure bookkeeping over a tree of bounded depth; the property is "for every guest, used = the pages charged to it (heap, image, stack, allocations, the channels it created) + the limits of its guests whose reaps are not complete, and used ≤ limit, after any sequence of spawn, allocate, free, channel create, channel teardown and reap", the capacity-invariant shape already proved for the capability table.
- **Kill:** the kill mark is a two-valued field with one transition, and the refusal to block a marked task is one more arm of the state machine's transition check; the reap runs through the ADR-019/034 path. The properties to add there are "a marked task reaches `Terminated` through `reap_process` exactly once", "a marked task is never `Blocked` for a reason other than `GuestDrain`", "a process's reap begins only when its guest count is zero", and, for the reordered reap, "no task stays in `ChildWait` on a child whose `exit_record` is `Latched`".

Nothing here is a trait object, an unbounded loop, or a new lock. Hosts are userspace and are not verification targets.

## Why Not Other Options

### Option A: Policy service mediates guest admission via upcall
Route `SpawnGuest` through the ADR-006 upcall so the policy service approves each image. **Rejected.** Admission of untrusted code should not depend on an IPC round trip to a userspace service that falls back to Allow before it exists; a ceiling must be a bound, not a decision. The policy service keeps the dynamic layer under the ceiling, which is its role.

### Option B: Host loads the guest into its own address space (the Wine shape)
No new primitive; the host maps and jumps. **Rejected.** No isolation between guest and shim, W^X becomes the host's problem, a guest fault kills the host, and the capability model has nothing to attach to. win-compat.md already chose separate processes for these reasons.

### Option C: Guests are manifest entries
Describe every runnable program in the signed manifest. **Rejected.** The manifest is signed at build time; the whole point is code the operator never saw. On-demand apps stay manifest rows; guests are a different thing.

### Option D: Host signs the guest with a host key and the normal loader accepts it
**Rejected.** The signature would attest only that the host chose to run it, which the `CreateGuest` capability and the admission audit already say more honestly. It would also make "signed" mean two different things in one system.

### Option E: Host supplies the guest AID (vault `bind_for_spawn` → `spawn(elf, aid)`)
[ADR-033](033-multi-principal-vault.md) sketched this shape. **Deferred, not rejected.** Any AID-accepting syscall needs an anti-impersonation rule (not a reserved AID, not a manifest AID, not bootstrap, not init), which is a blacklist where derivation gives a structural guarantee. The derived AID also leaves the vault boundary untouched. **Revisit when:** a guest must act *as* a user Persona rather than *for* one through its host (signed commits from inside an agent sandbox is the likely first case); the descriptor's `flags` reserves the bit.

### Option F: Reuse `SYS_SPAWN` with a flag
**Rejected.** `SYS_SPAWN` takes a name; this takes an image, a label, grants, a mask, a budget and arguments. Overloading it would make the identity-gate and capability tests in `cambios-abi` lie about what the number does. Two syscalls, two meanings.

### Option G: The host registers its guest's profile with the policy service
The host sends the policy service a message at spawn: this AID, this syscall set. **Rejected.** The policy service takes instructions from the kernel alone today; this would give it a second input, from every host and (for nested guests) from unsigned code. Its table would become mutable state that has to be evicted when a guest dies and rebuilt by every host after the policy service restarts. A guest's first call would race the registration, and a call that loses the race is denied and that denial cached. The profile Principal needs none of this: the fact travels in the query the kernel already sends.

### Option H: A guest's calls skip the policy service; the ceiling is the whole check
**Rejected.** A manifest host's own ceiling is all-ones, so its guest's mask is bounded only by what the host chose to pass. A host the policy service confines to its row could then spawn a guest with every bit set and call, through it, what its own row refuses. It would also take the dynamic decision away from exactly the processes that run code nobody signed, and it would be an enforcement path that stops asking while there is someone to ask.

### Option I: The query carries the manifest host's AID in place of the guest's
No change to the query's size or to the policy service. **Rejected.** The policy service could not tell a guest from its host, so no rule could ever treat the guest more strictly, and a denial line would name the host for a call the host never made.

### Option J: The kernel reads each row's syscall set and makes it the manifest process's ceiling
A guest's mask would then be checked against the signed row at spawn, in the kernel, and "a guest is allowed no call its manifest host is refused" would be a kernel property. **Not taken here.** It gives the signed set a second enforcer and moves the allowlist's first denial from the policy service to the kernel, which is a change to [ADR-006](006-policy-service.md)'s division of work between them and is decided there. It also does not answer this section's question: the policy service would still be asked about an AID it cannot find.

> **Deferred decision.** Whether the kernel enforces a manifest row's syscall set itself. **Revisit when:** the harness for § Verification Stance's profile Principal property is written. That is where the cost of the subset property being half the policy service's can be measured against a proof that states all of it.

## Migration Path

Dependency-ordered; each step builds and passes the tri-arch gate on its own.

1. **ABI.** `SyscallNumber::{SpawnGuest = 79, KillTask = 80}` (76 to 78 are [ADR-039](039-network-stack-architecture.md) § 12's), both `requires_identity`; `GuestSpawnDescriptor`, `GuestGrant`, `GUEST_GRANTS_MAX`, `GUEST_ARGS_MAX` in `cambios-abi`; `GUEST_AID_DOMAIN_TAG` and `system_caps::CREATE_GUEST = 11` in `cambios-manifest`; the two taxonomy rows; identity-gate tests updated. `CapabilityKind::CreateGuest` and its manifest mapping in `src/manifest.rs`.
2. **Loader.** `GuestVerifier`; `loader::verify_image` and `build_process` gain an image source that reads through a `UserReadSlice` page by page; the initial-stack builder (§ 6) behind an `Option<&ArgsBlob>` so existing callers pass `None`.
3. **Spawn.** `handle_spawn_guest`: descriptor read, `CreateGuest` check, subset pre-check, mask-subset check and the refusal of a mask that carries `AllocDma`, budget check and charge with the creation charge of heap, image and stack (§ 6), AID derivation, load, install with re-validation, `GuestSpawned` audit. `ProcessDescriptor` gains `syscall_ceiling`, `alloc_budget_pages`, `alloc_used_pages`, `guest_depth`, and a count of its guests; a guest's reap returns its budget to its host and lowers that count. The capability manager's per-process record gains the profile Principal beside the AID (§ 5); the manifest spawn path binds it to the process's own AID.
4. **Envelope.** Ceiling bit test in the dispatcher after the identity gate, skipping the two calls `SyscallNumber::never_refused` names; budget accounting in `handle_allocate` / `handle_free`, and for a created channel's frames in `SYS_CHANNEL_CREATE` and at the channel's teardown. The policy query carries the profile Principal and the policy service keys its table on it (§ 5); the decision cache is keyed on the generation-carrying process id (issue 59). [ADR-006](006-policy-service.md)'s body is amended with the shown diff. Step 3 can create a guest before this step lets the policy service answer for one; no host exists until step 6.
5. **Kill.** First, what kill depends on (§ 7). ADR-019's phase 019.D, which is not built: `SYS_WAIT_TASK` writes an `ExitInfo` to its caller's buffer, the exit ring and the task keep an `ExitInfo` where they keep an `i32`, and every caller changes in the same commit (the shell's `cmd_spawn`, terminal-window's `play`, init's supervise loop). It is a breaking change to one syscall, so it is made once, and the ADR-019 diff that precedes it settles the layout. That diff corrects the size: the struct ADR-019 § 4 shows is 32 bytes under `repr(C)`, not the 24 it states, with 4 bytes of implicit padding after `exit_code`. It adds the `Killed` tag and gives the killer a field of its own, since a process id is 8 bytes and does not fit that padding. And it makes every padding byte explicit and written as zero, so no kernel byte reaches the caller's buffer. The change lands before the first guest binary of step 6 can depend on the old form ([ADR-024](024-syscall-abi-crate.md) § Stability). The policy path: a stored policy answer carries its query id, a waiter ignores any other, and the reap withdraws a dying task's pending query. The reap order: preemption held off from `purge_task` through the reaper push, the exit record and the parent's wake behind the inline reclamation, `ExitRecord` beside the task's state, and `SYS_WAIT_TASK` deciding from it. Then the kill mark (`KillMark` beside the task's state), `Task::transition_to` refusing to block a marked task for any reason but `GuestDrain`, each of the seven sites that ask for a block giving § 7's answer to that refusal, the reap at the return boundary (the syscall return, and on each architecture the exit of a trap from user mode, with `on_timer_isr` split into its tick and its decision so that an interrupt is accounted and completed before the reap), `handle_kill_task`, `ExitReason::Killed`, the `ExitInfo` wire tag, the `ProcessKilled` audit, and the host-death rule: a dying process marks its guests and blocks in `BlockReason::GuestDrain` until their reaps are complete. ADR-019 and ADR-034 bodies amended with the shown diffs, and ADR-001, ADR-027 and ADR-040 where § 7 names them.
6. **First host.** `libsys` wrappers `spawn_guest` / `kill_task`; a `sandbox-host` manifest row that spawns fixed unsigned guests and relays their exits. The first is a musl-static `hello` that prints its `argv` and exits. The runs below that need a guest still alive use three more: one that blocks in a receive nobody answers, one that spins in user mode and makes no syscall, and one that spawns a guest of its own and then blocks. This is the first visible demo and the test fixture for every step above. It runs with the policy service answering, and it is not done until the guest has also been refused twice, each refusal a `SyscallDenied` record: once for a call whose ceiling bit is clear, and once for a call that its mask has and `sandbox-host`'s row does not. `KillTask` is called three times. On the guest blocked in receive: the wake, and the block it is refused afterwards. On the guest spinning in user mode: the reap at a trap's exit, with no syscall to return from, after which the CPU the spinner ran on must still take timer ticks (its tick count goes on rising). On aarch64 and riscv64 nothing but that CPU's tick delivers this kill, so there the run also depends on, and tests, a working tick on every CPU a guest can be placed on. On the guest that has a guest of its own: the mark going down and the reaps coming back up, with a `ProcessKilled` record for each naming the process that marked it, the inner guest's first, and `sandbox-host` spawning again at its full limit straight after its wait returns. Each wait returns `ExitInfo` `Killed`. Two more runs end `sandbox-host` while a guest that does not exit by itself is running, one by `Exit` and one by a fault, and each ends with the guest's `ProcessKilled` record naming `sandbox-host` and with `sandbox-host`'s own exit recorded after the guest's.
7. **Docs sync.** SECURITY.md enforcement rows (guest admission, ceiling, budget, kill); ASSUMPTIONS.md rows for `MAX_GUEST_DEPTH`, `GUEST_GRANTS_MAX`, `GUEST_ARGS_MAX`; win-compat.md alignment note (`SandboxedPrincipal` → derived AID; `SandboxPolicy` → descriptor fields); CLAUDE.md Required Reading row "Guest processes / sandbox hosts / unsigned code"; STATUS.md.

The libc port and the agent sandbox host proper are consumers that start at step 6 and are tracked outside this ADR.

## Open Questions / Deferrals

- **Linux-ABI binary compatibility (guest syscalls trapped to a personality server).** The descriptor's `flags` reserves the redirect bit. **Revisit when:** a specific Linux binary that cannot be recompiled against the libc port is the blocker (Node without a musl build is the likely first).
- **JIT pages.** § 9. **Revisit when:** the first JIT guest is a consumer.
- **Entropy for `AT_RANDOM`.** § 6. **Revisit when:** `GetEntropy` ([ADR-039](039-network-stack-architecture.md) § 12) is on `main`.
- **CPU-time quotas.** § 6. **Revisit when:** multi-tenant guests in one VM.
- **How a dying host finds its guests.** § 7. **Revisit when:** step 5's `handle_kill_task` is written.
- **Guest acting as a Persona.** Option E. **Revisit when:** signed artefacts from inside a guest are required.
- **Guest file ownership.** win-compat.md's "author = sandbox, owner = parent user" is an fs-service policy over the guest AID's derivation; this ADR gives fs-service the fact (host AID is an input to the derivation) but does not specify the policy. **Revisit when:** the first host writes files on a guest's behalf through fs-service.

## Cross-References

- [SECURITY.md](../SECURITY.md): enforcement table gains four rows at step 7.
- [threat-model.md](../threat-model.md): a `T-9 - Unsigned guest admission` entry lands with step 3, cross-referencing the table above.
- [win-compat.md](../win-compat.md) and [ADR-016](016-win-compat-api-ai-boundary.md): first consumer; alignment note at step 7. ADR-016's body is untouched by this ADR.
- [ADR-019](019-process-fault-reaping-and-peer-generation.md), [ADR-034](034-deferred-task-resource-reclamation.md): amended at step 5, diffs shown first. ADR-019's phase 019.D (`ExitInfo`) is built first, as that step's prerequisite. `ExitReason::Killed`; the kill-and-drain step ahead of the exit sequence; the exit record and the parent's wake behind the inline reclamation, with preemption held off across it; `SYS_WAIT_TASK` deciding from `ExitRecord`.
- [ADR-001](001-smp-scheduling-and-lock-hierarchy.md), [ADR-027](027-service-clusters.md), [ADR-040](040-trap-entry-discipline.md): amended at step 5 where § 7 changes what they state (the sites that block, quiesce for a dying peer, a reap at a trap's exit), diffs shown first.
- [ADR-042](042-frame-ownership.md), [ADR-043](043-dma-confinement.md) (both Proposed): § 6 charges a guest for the frames ADR-042 § 1 calls its own and for the channels it creates, and refuses it a DMA grant. Kill adds no path that ends a process from outside: a killed task releases its own regions in its own context, so ADR-042 § 6's two skip cases stand as written.
- [ADR-006](006-policy-service.md): the "Profiles are the manifest's" paragraph (the service keys on the profile Principal) and the query's layout are amended at step 4, diff shown first. Until then its body describes what is built: one AID per query.
- [ADR-033](033-multi-principal-vault.md): § 4 trust boundary is what makes guest AIDs unable to sign; no change needed there.
- [STATUS.md](../../STATUS.md): the headless agent sandbox track lists this ADR as its first kernel step.
- Stage note (working doc, not checked in): `notes/stage-f-cross-platform-hardware.md` § 11 and § 13 record the decision chain that led here.

## Divergence

The body above reflects the current plan. Wordings it replaced are preserved here, with the date and the commit that made them stale.

### 2026-12-10 — Migration step 2 names the loader's two functions (commit 4682219)

**What changed.** § Migration Path, step 2 said the guest image source would be added to `load_elf_process`. That function was split into `loader::verify_image`, `build_process` and `place_task` ([ADR-001](001-smp-scheduling-and-lock-hierarchy.md) § Divergence 2026-12-09) before this ADR's implementation began, so the step now names the two of them that read the image: `verify_image`, which parses and checks it, and `build_process`, which copies its segments into the new address space. The split suits the step: an image read page by page through a `UserReadSlice` is read with no lock held in `verify_image`, where the old function would have read it under a scheduler lock.

**Unchanged.** The decision, the verifier (`GuestVerifier`), the initial-stack builder, and every other step.

**Prior wording (for the record).** "2. **Loader.** `GuestVerifier`; `load_elf_process` gains an image source that reads through a `UserReadSlice` page by page; the initial-stack builder (§ 6) behind an `Option<&ArgsBlob>` so existing callers pass `None`."

### 2026-12-19 — Syscall numbers 79 and 80, audit kinds 24 and 25 (commits 63ade7f, 1aaaf49)

**What changed.** § 2, § 7 and § Migration Path step 1 reserved syscall numbers 76 and 77 for `SpawnGuest` and `KillTask`, and § 8 reserved audit kinds 23 and 24 for `GuestSpawned` and `ProcessKilled`. Those were the next free values when this ADR was drafted (2026-10-27). A month later [ADR-039](039-network-stack-architecture.md) § 12 reserved syscalls 76 to 78 (`GetEntropy`, `EndpointOwner`, `WaitEndpoints`), and [ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 8 reserved audit kind 23 (`chan.peer_violation`), without this record being changed. Two records then named the same three values. This one moves: `SpawnGuest` = 79, `KillTask` = 80, `GuestSpawned` = 24, `ProcessKilled` = 25. ADR-039 is Accepted, the kernel pull request that carries 76 and 23 is the next kernel work for the network stack ([STATUS.md](../../STATUS.md)), and ADR-007 states the audit kind as well; this ADR is Proposed and no step of it has begun. No code changes: when the collision was found the `SyscallNumber` enum ended at `InstallMasterKey` = 75 and the audit taxonomy at `ProcessFaulted` = 22.

**Unchanged.** Both syscalls' arguments, return values and gates; both audit rows' names, classes and field layouts; `system_caps::CREATE_GUEST` = 11, which no other record claims (the manifest's highest assigned value is `UNLOCK_VOLUME` = 10).

**Prior wording (for the record).** § 2: "SpawnGuest = 76". § 7: "KillTask = 77". § 8: "Two taxonomy rows in `cambios-abi` (next free kinds at drafting time):", with rows "GuestSpawned = 23" and "ProcessKilled = 24". § Migration Path step 1: "`SyscallNumber::{SpawnGuest = 76, KillTask = 77}`, both `requires_identity`".

### 2026-12-19 — The entropy deferral names `GetEntropy` (commit 63ade7f)

**What changed.** § 6 and § Open Questions deferred the quality of `AT_RANDOM` until "a kernel entropy source" existed, named it `SYS_GET_RANDOM` or a hardware RNG (random number generator) driver, and called this field its first consumer. [ADR-039](039-network-stack-architecture.md) § 12 has since specified that source as the `GetEntropy` syscall, for the network stack's initial sequence numbers. Both deferrals now name it as their trigger, § 6 says the network stack is the first consumer, and § 6 records the one thing `GetEntropy`'s contract leaves open here: it returns `Enosys` on a CPU with no hardware generator and never substitutes software randomness, so the revisit has to decide what fills the field there.

**Unchanged.** The initial-stack layout and its 16 bytes of `AT_RANDOM` material; the field is filled from the timer-derived seed until the revisit. Which of the two answers (the weak seed, or a refused spawn) is not decided here.

**Prior wording (for the record).** § 6: "**Revisit when:** a kernel entropy source lands (`SYS_GET_RANDOM` or a hardware RNG driver), at which point this field is the first consumer." § Open Questions: "- **Entropy for `AT_RANDOM`.** § 6. **Revisit when:** a kernel entropy source lands."

### 2026-12-21 — The policy service answers for a guest from its manifest host's row (no code; commit 3badd89 made the prior wording unworkable)

**What changed.** The body said the policy service "still decides underneath" a guest's ceiling and did not say how. This ADR was written on 2026-10-27, and commit 3badd89 of the same day made the policy service build its table from the signed manifest alone and deny any AID that no row names ([ADR-006](006-policy-service.md) § Divergence 2026-10-28). A guest's derived AID is in no row. The dispatcher then asked the policy service about every syscall, `Exit` and `Yield` included (those two until 2026-12-21, [ADR-006](006-policy-service.md) § Divergence), so as the body stood a guest would have been refused every call it made once the policy service was running, and step 6 of the Migration Path could not have passed. No step of this ADR had been built, so nothing ran this way; the gap was found on 2026-12-21 in review of [ADR-024](024-syscall-abi-crate.md)'s freeze trigger, which is that step.

§ 5 now gives every process a profile Principal, the AID whose manifest row answers its policy queries: its own for a manifest process, its host's for a guest. The policy query carries it and the policy service keys on it. § 5 also states what follows (a host's row bounds its guests' calls; `Exit` and `Yield` are refused by no gate, the policy service's included; the decision cache must tell a reused slot's occupants apart). The scope table, the Reframe's list of places that know a process is a guest, the threat table, the Verification Stance, Why Not (Options G to J) and Migration Path steps 3, 4 and 6 follow from it.

**Unchanged.** The ceiling, its place in the dispatcher and its two unmaskable calls; the descriptor; the derivation of a guest's AID; every syscall number, audit kind and capability value.

**Prior wording (for the record).** Scope table: "| Dynamic (post-spawn) allow/deny decisions under the ceiling | [ADR-006](006-policy-service.md) policy service |", with no row for which manifest row answers. The Reframe: "The only places that know are the spawn path (derivation and subset checks), the dispatcher's first check (the ceiling bit test), `SYS_ALLOCATE` (the memory ceiling), and the kill path." § 5: the paragraph on the two unmaskable calls ended at "is the host's to allow.", and the section ended at "a guest's ceiling is in force from its first instruction." What a guest sees: "a syscall set no wider than its host's". Threat table: "Ceiling is a bit test before policy; policy service still decides underneath; `Exit`/`Yield` only unmaskable" and "Blast radius is the host's own capability set; its guests hold subsets of it; nothing a guest does widens the host". Migration Path step 3 ended at "`guest_depth`."; step 4 read "4. **Envelope.** Ceiling bit test in the dispatcher after the identity gate; budget accounting in `handle_allocate` / `handle_free`."; step 6 ended at "This is the first visible demo and the test fixture for every step above."

### 2026-12-21 — A guest's budget is charged to its host, a guest does not outlive its host, and kill is a mark beside the state (no code)

**What changed.** Three rules the body stated did not do what it said, one case it did not cover, and one thing it took as built is not. All were found reading the text against the kernel's reap path, ADR-019 and ADR-034 on 2026-12-21; no step of this ADR had been built.

§ 6 said budgets "subdivide rather than multiply", and its rule only compared a child's limit with the host's remainder at spawn. Nothing was charged, so a host could give each of any number of guests its whole remainder. § 6 now charges the child's limit to the host at spawn and returns it when the child's reap is complete. The budget also counted only the image, the stack and `SYS_ALLOCATE`. Every process is created with a 4 MiB heap and a guest may be handed `CreateChannel`, so a guest could hold memory its limit did not count. § 6 now counts the heap and the channels a guest creates, says what stays uncounted and why that is bounded, and refuses a guest a DMA grant.

§ 7 let only the parent kill and left a host's death unspecified. The reap path does nothing to a dying process's children, so a guest would have outlived its host with its grants and with nobody able to kill it. § 7 now has a dying host kill its guests and wait for their reaps before its own. That order is also what makes § 6's refund safe: a limit returned while guests under the dying guest still held pages would count those pages in two budgets. Killing a guest therefore kills the guests under it, which closes the open question about killing a subtree.

§ 7 made `KillPending` a `TaskState` variant. A killed host has to block in its own drain, `block_task` accepts only a `Running` or `Ready` task, and a state that could be blocked from would be overwritten by the block. The kill is now a mark beside the state, set once, and § 7 states the rule the drain depends on: a marked task does not block again except in its own drain. § 7 also said the target reaps "at its next kernel entry", the wake included; it now reaps at the return to user code, after any handler it was inside has returned.

§ 7 now says when a reap is complete (the end of inline reclamation) and moves the exit record and the parent's wake behind that point for every process. As built, both come before any reclamation, so a wait could have returned with the guest's budget not yet back. Two things follow from the move and are stated with it. Preemption is held off across the whole reap, because a switch after `purge_task` would now strand the waiters as well as leak. And a waiter needs a field on the dying task, `exit_record`, to tell a child that is still being reclaimed from one whose record has aged out of the ring.

The Context listed `ExitInfo` among what exists and is reused. It is ADR-019's phase 019.D and was never built: `SYS_WAIT_TASK` returns an `i32`. The Context now says so, and step 5 builds it first, with the `Killed` tag in its layout.

§ 7 also records what kill asks of the policy path: a stored policy answer must carry its query id before a task can be killed while it waits for one.

**Unchanged.** The `KillTask` call and its number, parent-only authority, and the reap in the dying task's own context; the descriptor's layout; `MAX_GUEST_DEPTH`'s value.

**Prior wording (for the record).** Context, in the list of what exists and is reused unchanged: "`SYS_WAIT_TASK` with generation-carrying handles and `ExitInfo`". § 2's descriptor: "Cumulative SYS_ALLOCATE ceiling in pages, image and stack included. Must be ≤ the host's remaining budget when the host is itself a guest." § 6: "For a guest it is `mem_limit_pages`, charged at creation for image segments and stack, and charged in `handle_allocate` / credited in `handle_free`." § 6: "A guest host's remaining budget bounds its guests' budgets (`child.limit ≤ host.limit - host.used` at spawn), so budgets subdivide rather than multiply down a nesting chain." § 7: "Only the parent may kill, in v1 (ancestor kill is a host-side loop over its own children's children; **Revisit when:** a host needs to kill a subtree whose intermediate guest is unresponsive, which argues for kernel-side subtree kill)." § 7: "Mechanism: the target is marked `KillPending` (a new `TaskState` variant, so the state machine stays explicit) and woken if blocked. At its next kernel entry on its own CPU (syscall return, timer tick, or the wake itself) it runs the [ADR-019](019-process-fault-reaping-and-peer-generation.md) reap in its own context with `ExitReason::Killed { by: ProcessId }`, which is what the ADR-034 self-referential capture requires. If it is currently running on another CPU, that CPU is kicked (`kick_cpu`) so the next timer entry is immediate. No cross-CPU reap, no new lock, no reap from the killer's context." § 7's last paragraph: "This amends ADR-019's `ExitReason` with a `Killed` variant and `ExitInfo`'s wire tag accordingly. The amendment is shown as a diff before it lands, per the ADR-edit rule; this ADR records the intent." The Reframe: "Once created, a guest is scheduled, audited, reaped and waited on exactly like every other process." § 1's bound: "Why: bounds the ancestor walk in kill and in budget subdivision". Threat table: "Page budget per guest, subdivided down nesting chains" and "`KillTask` by the parent; reap in the target's own context through ADR-019/034", with no row for a guest that outlives its host. Verification Stance: "**Budget:** a counter with a bound; the property is "used ≤ limit after any sequence of allocate/free"" and "**Kill:** the new `KillPending` state is one arm in an exhaustive `match`; the reap runs through the already-specified ADR-019/034 path. The property to add there is "a `KillPending` task reaches `Terminated` through `reap_process` exactly once"." Migration Path step 3: "budget check" and no guest count; step 5: "5. **Kill.** `TaskState::KillPending`, `handle_kill_task`, `ExitReason::Killed`, `ExitInfo` wire tag, `ProcessKilled` audit. ADR-019 body amended with the shown diff." Open Questions: "**Subtree kill.** § 7. **Revisit when:** an unresponsive intermediate guest blocks a host's teardown."
