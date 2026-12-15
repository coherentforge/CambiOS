# ADR-042: Frame Ownership: every mapped frame has one owner, and only its owner returns it

- **Status:** Proposed
- **Date:** 2026-12-14
- **Depends on:** [ADR-005](005-ipc-primitives-control-and-bulk.md) (channels: the one case where two processes map the same frames), [ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 7 and 8 (the tombstone page and the scratch frame a surviving peer lands on), [ADR-034](034-deferred-task-resource-reclamation.md) (what the death path frees inline and what the reaper frees), [ADR-020](020-typed-user-buffer-slices-at-syscall-boundary.md) (kernel copies to and from user pages)
- **Related:** [ADR-043](043-dma-confinement.md) (which process drives which device, when a device is quiet, and what a live driver's device may reach), [ADR-019](019-process-fault-reaping-and-peer-generation.md) (reaping), [ADR-008](008-boot-time-sized-object-tables.md) (the frame bitmap's sizing), [verification/CLAIM-EVIDENCE-MAP.md](../../verification/CLAIM-EVIDENCE-MAP.md) (property statement 2, which this ADR turns into a design)
- **Supersedes:** N/A

## Scope Boundary (read this first)

This ADR decides who owns a physical frame that a user process can reach, how the kernel records that, and which code path is allowed to hand the frame back to the allocator.

| Concern | Owner |
|---|---|
| What a region record says about the frames behind it | **This ADR § 1** |
| What process exit and `SYS_FREE` release, per kind of region, and in what order | **This ADR § 2, § 3** |
| What the frame allocator accepts back | **This ADR § 4** |
| A dead driver's DMA (direct memory access) frames, and kernel references that outlive a copy | **This ADR § 5** |
| A kernel copy in flight while pages are torn down | **This ADR § 6** |
| When a device is quiet; what a *live* driver's device may reach | [ADR-043](043-dma-confinement.md) |
| What a surviving channel peer's mapping is replaced with | [ADR-007](007-capability-revocation-and-telemetry.md) § Divergence 7, 8 (unchanged) |
| When a dead task's root, stack and slot are freed | [ADR-034](034-deferred-task-resource-reclamation.md) (unchanged) |
| The kernel's own mappings (heap, direct map, object tables) | Out of scope |

## Context

A process reaches physical memory through regions the kernel records in its `VmaTracker`. Seven sites record one: the loader (segments and stack), `SYS_ALLOCATE`, `SYS_ALLOC_DMA`, `SYS_MAP_MMIO`, `SYS_MAP_FRAMEBUFFER`, `SYS_CHANNEL_CREATE` / `SYS_CHANNEL_ATTACH`, and `SYS_AUDIT_ATTACH`. The record's `backing` field has two values. `DmaGrant` names a contiguous run the process was told the physical address of. `Mapped` is everything else, and its doc comment says the kernel "keeps no physical record" of it.

Two paths release regions. `SYS_FREE` takes a region's base address, unmaps each page and pushes the frame onto the per-CPU frame cache. Process exit (`reclaim_user_vmas`) does the same for every region and calls `FrameAllocator::free`, which zeroes the frame.

One thing is mapped with no record at all. When a channel dies, the surviving side's pages are remapped ([ADR-007](007-capability-revocation-and-telemetry.md)): a read-only side onto the kernel's one zeroed tombstone page, and (as designed in Divergence 8, not yet in the code) a writable side onto the survivor's own scratch frame. The region record is dropped and the remapped leaves stay.

The public claim that rests on all of this is isolation: the README's first sentence, and the claim map's rows M-36 to M-39.

## Problem

`Mapped` does not say whose the frames are, and both release paths treat every mapped leaf as a frame the process alone owns. Most kinds of region are not that.

- **Exit frees memory the process never owned** (sandbox review R3, issue #12). When an audit consumer exits, the kernel's audit ring frames go back to the allocator, zeroed, while the kernel keeps writing events into them. When a driver exits, its device-register pages are "freed": `FrameAllocator::free` checks only that the index is in range and the bit is set, and a frame that was never added has its bit set from construction.
- **`SYS_FREE` frees any region** (review F5, issue #54). Called on a channel mapping, it puts the channel's frames in the per-CPU cache while the peer still maps them; the next allocation on that CPU hands them to a third process.
- **The allocator takes back frames it never gave out** (issue #61), and the per-CPU cache takes any frame with no check and no zeroing (issue #50).
- **A dead driver's DMA frames are reused while its device can still write them** (review M12, issue #40), and the kernel's block client keeps copying through a shared page after the driver that granted it has exited (review F2, issue #51).
- **A kernel copy is not ordered against teardown** (review R6, issue #14): the copy translates a page, a channel close by the other end frees the frame, and the copy completes into memory that is free or already someone else's.

None of this needs malice. An ordinary exit of `audit-tail`, `scanout-limine` or any of the six driver rows triggers the first.

## Decision

### 1. A region record names its backing, and the backing names the owner

`VmaBacking` loses `Mapped` and gains a variant per owner:

| Backing | Frames belong to | Recorded by |
|---|---|---|
| `Private` | this process alone; the region owns them | the loader (segments, stack), `SYS_ALLOCATE` |
| `DmaGrant { phys_base, phys_pages, device }` | this process, and one device has been told the address | `SYS_ALLOC_DMA` ([ADR-043](043-dma-confinement.md) § 3 supplies `device`) |
| `Channel { id }` | the channel; mapped into its creator and its attached peer and nobody else | `SYS_CHANNEL_CREATE`, `SYS_CHANNEL_ATTACH` |
| `DeadChannel { side }` | not the region. A read-only side maps the kernel's tombstone page; a writable side maps this process's own scratch frame, which belongs to the process record | channel teardown, on the surviving side |
| `KernelShared { what }` | the kernel; mapped read-only | `SYS_AUDIT_ATTACH` (the ring), the manifest blob mapping |
| `Device` | nobody: a device range the allocator never managed | `SYS_MAP_MMIO`, `SYS_MAP_FRAMEBUFFER` |

There is no default variant and no way to record a region without choosing one: `allocate_region` (which defaulted to `Mapped`) is removed, and every site calls the form that takes the backing. A site that maps something new does not compile until it says whose it is.

Two frames are easy to confuse and are different things. The **tombstone** is one frame for the whole system, kernel-owned, zeroed, and only ever mapped read-only. The **scratch frame** is one frame per process, writable, owned by that process's record the way its heap is, and freed with the process. Neither is owned by a region that maps it, which is why a dead channel's side gets its own backing: after teardown the survivor's region keeps a record (today it loses it), and that record says its frames are not its to free. Every user-mapped page then lies inside a recorded region.

Ownership is recorded per region, in the owner's own record: the process's region table for `Private` and `DmaGrant`, the `ChannelRecord` for a channel's run, the process record for its scratch frame, kernel statics for the audit ring and the tombstone. There is no per-frame owner table (see Alternatives).

### 2. Exit releases in a fixed order, and one pure function says what each region releases

```
release_action(backing) -> ReleaseAction { frames, detach }

    backing       frames   detach
    Private       Free     none
    DmaGrant      Hold     none            (§ 5)
    Channel       Leave    none            (must not be met at exit; see below)
    DeadChannel   Leave    none
    KernelShared  Leave    AuditConsumer   (when `what` is the audit ring; none otherwise)
    Device        Leave    none
```

It is an exhaustive match with no wildcard, it touches no hardware, and it is host-testable and provable.

The death path's order is the one the code has today, now stated:

1. Capabilities are revoked and the process's endpoints cleared.
2. **Every channel the process is an end of is torn down.** Teardown replaces the surviving side's mapping per ADR-007, removes the dying side's, completes the TLB shootdown, waits for copies in flight (§ 6), and then frees the channel's run, once, from the `ChannelRecord`. It removes the dying side's region record and rewrites the survivor's to `DeadChannel`.
3. Cluster departure.
4. **Every remaining region is released by `release_action`:** unmapped, then its frames freed, held or left, then its detach run. An exiting audit consumer clears the ring's consumer record (`AuditRing::clear_consumer`, which has had no caller), so a later consumer can attach.

A `Channel` region met at step 4 means step 2 missed a channel. It is unmapped, never freed, and counted as an invariant violation.

A frame that a user process could reach is returned to the allocator in exactly three places: the release of a `Private` region; a channel's teardown, for its run; and the release of held DMA frames (§ 5). What belongs to the process record (its heap, its scratch frame, its page tables, its kernel stack) is freed with the record, as [ADR-034](034-deferred-task-resource-reclamation.md) says.

### 3. `SYS_FREE` frees `Private` regions, drops dead-channel remnants, and refuses the rest

- **`Private`:** unmapped, frames freed.
- **`DeadChannel`:** unmapped, the record released, no frame freed. A long-lived survivor (the compositor, across many client windows) gets its region slots back this way.
- **Anything else:** `PermissionDenied` and a `syscall_denied` audit event; the region and its mappings are unchanged. A live channel mapping goes away through `SYS_CHANNEL_CLOSE`. A device mapping and a DMA grant last as long as the process.

> **Deferred decision.** No syscall lets a live driver return a DMA grant. **Revisit when:** a driver needs to resize its buffers at run time; the release then goes through the quiet condition of § 5, not through `SYS_FREE`.

### 4. The allocator takes back only what it handed out, and zeroes once

A frame is `Unmanaged` when it lies in no range that `add_region` recorded: device ranges, holes, anything above the map. Otherwise it is `Free` or `Allocated`, by the existing bitmap.

- **Managed ranges are a sorted table, not a second bitmap.** `add_region` is called once per usable entry of the boot memory map, tens of entries at most, and adjacent entries coalesce. The table is written during boot and read-only afterwards, so a lookup needs no lock. It replaces the allocator's existing `ram_extents` table, which silently drops entries past its sixteenth (issue #43): a full table is a typed error from `add_region`, and the range is then not handed out. The table's bound is chosen with the project's sizing rule when the step is implemented.
- `free` and `free_contiguous` return a typed error for an `Unmanaged` frame, and do not write to it. A device register page can no longer be "freed".
- The per-CPU cache refuses an `Unmanaged` frame on push, and refuses a frame it already holds (a bounded scan of its own 32 entries). A frame in a cache is `Allocated` in the global bitmap, so the bitmap cannot see a double push; the cache can.
- **A frame is zeroed exactly once, where it leaves its owner.** `free` zeroes. The cache zeroes on push, and its drain hands frames back through a path that does not zero again.

### 5. A frame a device was told about is not reused until that device is quiet

When a process with `DmaGrant` regions exits, their frames are unmapped and **held**: they stay `Allocated`, owned by the kernel, mapped nowhere, and are not returned to the allocator. They are released when the grant's device is quiet, as [ADR-043](043-dma-confinement.md) § 3 defines it: the device has been stopped, and where translation hardware is present its domain has been emptied and the flush observed complete. If the kernel cannot establish that (the device has no owner record, or its reset does not complete), the frames are **quarantined** until reboot. The kernel counts held and quarantined frames and reports both.

Quarantine is a leak by design, bounded by how often drivers die (init's restart budget) times the size of their grants. It is the honest answer when the kernel cannot make a device stop.

**Kernel references that outlive one copy.** The kernel may keep the address of a user process's frame across syscalls only if the frame is a `DmaGrant` of that process. The block client is the one such reference today, and it already refuses any other page at its handshake. The rule is what makes a stale reference safe: after the driver dies the frame is held, so the client's late write lands in memory nobody else owns. A future kernel-side reference to a `Private` frame would be freed and zeroed under it; the rule forbids it.

### 6. A frame is not released while a kernel copy may still be writing it

A user copy translates one page and then copies through the direct map. Between the two it holds no lock.

**The invariant this section rests on: a process has exactly one task.** A process's own syscalls are then the only copies through its address space, and they run on one CPU at a time. [ADR-020](020-typed-user-buffer-slices-at-syscall-boundary.md) assumed this without naming it.

> **Revisit when:** a process may own more than one task. Every skip case below becomes a wait, and ADR-020's argument has to be remade.

**The copy.** Each CPU has a copy counter. A page copy:

1. raises the preempt count;
2. increments the counter (now odd: in a copy);
3. executes a full fence;
4. translates the page and copies at most one page;
5. increments the counter with release ordering (now even), so the copy's stores are visible before the counter reads even;
6. lowers the preempt count.

**The release.** A path that frees frames which were mapped into a user address space:

1. changes the page tables;
2. completes the TLB shootdown, as today;
3. executes a full fence;
4. reads every *other* CPU's counter and waits for each odd one to change;
5. frees.

After the wait, no copy that translated before the unmap is still in flight, and any later translate fails or lands on the tombstone or scratch frame. The wait is bounded: a page copy is at most 4 KiB and cannot be descheduled.

**The ordering argument is stated in fences, because the page table is not an atomic.** The copier stores its counter and then loads a page-table entry; the releaser stores a page-table entry and then loads the counter. Each side's load must not be reordered before its own store. That store-then-load reordering is the one that x86_64's memory model permits, so no architecture is exempt. A full fence between each side's store and its load is the whole requirement, and it is the single thing to check in the generated code on all three architectures.

**Waiting is the default; skipping is enumerated.** A release skips step 4 only when the releasing task is the only context that can be inside a copy through an address space that maps the frames:

- `SYS_FREE` of a `Private` region, by the process itself;
- the death path releasing the dying process's own `Private` regions, which runs as the dying task (a self-exit, or the reap of a task that faulted in user mode).

Both rest on the one-task invariant. Everything else waits: channel teardown, which another process's copy may be passing through; the release of held frames; and any path that ends a process from outside, of which there are none today.

**Release runs in task context only.** A releaser reads the other CPUs' counters, not its own. That is sound in task context: a copy cannot be descheduled, so task-context code on a CPU is never interleaved with a copy on that CPU. From an interrupt handler it would not be sound, and waiting on its own counter there would never end. So no release path runs from an interrupt handler; a debug assertion checks that the releaser's own counter is even, and a lint in the style of `check-sched-entries` pins the callers of the wait.

No lock is added and the lock hierarchy is unchanged.

## Architecture

```
            record                          release
  loader ─┐                                 ┌─ SYS_FREE ──── Private; DeadChannel (unmap only) (§ 3)
  7 sites ├─► VmaEntry { backing } ───────► ├─ exit, step 2: channel teardown ── remap survivor, shootdown,
          ┘        (§ 1)                    │                                    copy wait (§ 6), free run once
                                            └─ exit, step 4: release_action(backing) (§ 2)
                                            │
                                            ▼
                              FrameAllocator::free / cache push
                              refuse Unmanaged, zero once (§ 4)
                                            │
                              DmaGrant frames: held until the device is quiet (§ 5, ADR-043 § 3)
```

`release_action` and the managed-range lookup are pure. The copy counter is a per-CPU atomic written only by its own CPU, the same shape as `PER_CPU_REAPER_STATS`.

## Threat Model Impact

| Before | After |
|---|---|
| Any exit of an audit consumer or driver corrupts kernel-owned or device memory | Exit frees only `Private` frames |
| A channel peer can hand the channel's frames to a third process with `SYS_FREE` | Refused and audited |
| A frame the allocator never managed can be freed and zeroed | Typed error, no write |
| A dead driver's device writes into reallocated memory | Its frames are held until the device is quiet, or for good |
| A kernel copy can land in a frame freed under it | Release waits for copies in flight |
| A *live* malicious driver reads or writes any memory through its device | **Unchanged.** [ADR-043](043-dma-confinement.md) |

The last row is the limit of this ADR, and the published sentences about drivers carry it until ADR-043 is implemented.

## Verification Target

The property, as the claim map states it (statement 2):

> Every physical frame mapped into a user address space is, at every moment, in exactly one of four states: private to one process; owned by one channel and mapped only into that channel's creator and attached peer with the permissions of their roles; owned by the kernel and mapped read-only; or a device range that the allocator never managed. A frame returns to the allocator from the first two states only through its owner's teardown, exactly once, and only after every mapping of it has been removed and flushed. A frame that a device was told the address of does not return directly: when its owner dies it becomes held, mapped nowhere and owned by the kernel, and it returns only once that device can no longer write it. The allocator never hands out a frame that is mapped anywhere or held, and never accepts a frame it was not given at boot.

How the six backings map onto the statement's states:

| Statement | Backings |
|---|---|
| private to one process | `Private`; `DmaGrant` (private, with a device told); the writable side of `DeadChannel` (the process's scratch frame) |
| owned by one channel | `Channel` |
| kernel-owned, read-only | `KernelShared`; the read-only side of `DeadChannel` (the tombstone) |
| device range | `Device` |
| held | no backing: the frame is mapped nowhere |

What can be checked, in order of reach:

1. **Proof (Kani), on the pure parts:** `release_action` frees for `Private` and for nothing else; `free` and the cache push refuse every `Unmanaged` frame within the proof bound; a region cannot be recorded without a backing (by type).
2. **Model test:** a shadow model that tracks an owner per frame across random sequences of allocate, map, attach, close, free and exit, in the style of the scheduler model test, asserting the property after every step.
3. **Regression probe stages:** `SYS_FREE` on a channel mapping is refused; an audit consumer exits and a second one attaches with the ring intact; a driver exits and the held count rises by its grant.

Two things are separate claims with their own rows in the claims ledger, not consequences of this property:

- **The copy-wait ordering (§ 6).** It is a weak-memory argument of the same kind as the TLB-shootdown rows (C-16, C-17) and a different one. Its row lands with step 4, backed by the disassembled fences on all three architectures until a memory-model check exists.
- **That a device stops writing.** The property says held frames wait for a quiet device; that a device *is* quiet when ADR-043 § 3 says so is ADR-043's claim, and rests on hardware.

## Alternatives Considered

### A per-frame owner table

One owner record per frame would make the property directly checkable at run time. At the current bound it is 4 million entries; at eight bytes each, 32 MiB, and it grows with RAM. The region records are still needed, so it would be a second source of truth. Rejected for the kernel; the model test keeps exactly this table on the host, where its cost is nothing.

### Keep `Mapped` and add a "borrowed" flag

Smaller diff: one boolean says "do not free". It reintroduces a default (a new site that forgets the flag frees), it cannot say *which* kernel object to detach or *which* channel owns the run, and a boolean standing in for a six-way distinction is the pattern the project's verification rules exclude.

### A second bitmap for "managed"

One bit per frame, checked in constant time, with no bound to choose. It costs 512 KiB at the current frame bound and grows with it, to record what a few dozen ranges already say. It would win if `add_region` were called with many small or fragmented ranges; it is called once per usable entry of the boot map.

### Drop the surviving side's record at teardown, as today

Nothing to free later and no region slot held. It leaves user-mapped pages that no record describes, so "every mapped page lies in a recorded region" would have an exception that only the teardown code knows about. Keeping the record was chosen over this on 2026-12-14.

### Take a lock across every user copy

Holding `PROCESS_TABLE` across translate and copy would order copies against teardown with no new mechanism. Handlers copy while holding higher-numbered locks (the object store's, for one), so this inverts the hierarchy; and it would serialise every syscall with a buffer on one lock.

### Free a dead driver's frames at once and rely on the device behaving

What the code does today. A device mid-transfer writes into whoever is given the frames next.

## Open Problems (deferred)

> **Deferred decision.** The three kernel-task "processes" each pin an unused 4 MiB heap (memory-core review, census). **Revisit when:** kernel tasks stop being `ProcessDescriptor`s, or the first out-of-memory report on a small-memory target.

> **Deferred decision.** The model test covers the portable bookkeeping only; the three architectures' `unmap_page` and shootdown are trusted. **Revisit when:** a weak-memory model of the shootdown is added to CI (claim rows C-16, C-17).

## Sequencing

Each step builds and passes the tri-arch gate on its own.

1. **Backings.** The six variants, the seven sites, the survivor's record kept as `DeadChannel`, `release_action`, the death path's order stated in code, the audit consumer detach, `SYS_FREE` per § 3. Closes #12 and #54. The audit-attach race arm unmaps what it mapped (#60).
2. **Allocator.** The managed-range table in place of `ram_extents`, the refusals, zero-once. Closes #61, #50 and #43. Extends `verification/frame-proofs`.
3. **Held DMA frames.** Exit holds `DmaGrant` frames; the held and quarantined counters; the rule on kernel references, with a check that the block client's page is still required to be a grant. Closes #40 and the memory half of #51. Until [ADR-043](043-dma-confinement.md) § 1 lands, every held frame is quarantined.
4. **Copy wait.** The per-CPU counter, the fences, the wait, the task-context assertion and the caller lint. Closes #14. This step adds a concurrency invariant, lands with its own claims row, and is reviewed as one.
5. **Model test and proofs.** The shadow-model test; the `release_action` harness; a claims row for the property.

## Divergence

None yet. The body above is the design as proposed.
