---
paths:
  - "src/**/*"
---

# Lock Ordering

Lock ordering MUST be followed to prevent deadlock.

```
SCHEDULER(1)* → TIMER(2)* → IPC_MANAGER(3) → CAPABILITY_MANAGER(4) →
CLUSTER_MANAGER(5) → CHANNEL_MANAGER(6) → PROCESS_TABLE(7) →
FRAME_ALLOCATOR(8) → INTERRUPT_ROUTER(9) → OBJECT_STORE(10) →
POSIX_STORE(11) → BLOCK_BITMAP_LOCK(12) → JOURNAL_LOCK(13)
```
`*` = IrqSpinlock (saves/disables interrupts before acquiring, prevents same-CPU deadlock when timer ISR fires while lock is held). Others use plain Spinlock — including `CLUSTER_MANAGER`, `POSIX_STORE`, `BLOCK_BITMAP_LOCK`, and `JOURNAL_LOCK`, which never run in ISR context (all four are syscall-driven).

Lower-numbered locks must be acquired before higher-numbered ones. A path may skip positions; it never goes back up. The comment above the statics in `src/lib.rs` carries the same list: a change to the hierarchy changes both.

`POSIX_STORE(11)` is a position with no static behind it; the `src/lib.rs` comment says what declares one.

`BLOCK_BITMAP_LOCK` and `JOURNAL_LOCK` are held only briefly: lock, mutate, journal-append, unlock. No device I/O while held ([ADR-029 § Decision 2 step 4](../../docs/adr/029-posix-file-storage-model.md): the journal record is durable before the in-memory bitmap commits).

**A plain `Spinlock` holder is never descheduled** (`PREEMPT_DEPTH`, raised and lowered by the lock and its guard in `src/arch/spinlock.rs`). The hierarchy's deadlock-freedom argument depends on it: every lock holder is running and makes progress. Without it a CPU spinning with interrupts masked can wait forever on a holder that was preempted (the 2026-10-27 spawn deadlock). Interrupts stay live under a plain lock; this is not IrqSpinlock-everywhere. What it asks of new code:

- Never block or yield with a plain lock held (the [Blocking pattern](scheduling.md) already requires dropping it first).
- The boot context is held the same way until the BSP's `kmain` calls `boot_handoff()`. Boot work that must precede the first task goes before that call, never after.

**Lock domains outside the hierarchy:**
- `PER_CPU_FRAME_CACHE[cpu]`: never held with `FRAME_ALLOCATOR`. The cache lock is released before the global allocator is taken on refill or drain.
- `SHARDED_IPC.shards[endpoint]`: never held across endpoints, and no path holds a shard while taking a scheduler lock. The one nesting is a blocking receiver on a kernel-origin endpoint, which holds `SCHEDULER → IPC_MANAGER → shard` across its block decision: the shard is the lock the kernel-side sender publishes under, so it is the lock the [Blocking pattern](scheduling.md)'s atomic re-check must hold (a check that took and dropped it left the policy service sleeping through queries on the Dell 3630, 2026-10-28).
- `BOOTSTRAP_PRINCIPAL`, `ENDPOINT_RESERVATIONS`, `SPAWN_GRANTS`, `INIT_PROCESS`: written once during single-threaded boot, read-only after. Every accessor is a self-contained lock-copy-unlock, never called with another lock held.
- `AUDIT_RING`: never held while `PROCESS_TABLE` or `FRAME_ALLOCATOR` is held. `audit::emit()` never touches it, so it may be called with hierarchy locks held.
- `PER_CPU_AUDIT_BUFFER`, `PER_CPU_REAPER_STATS`, `CPU_IDLE`, `TASK_SLOT_BITMAP`: lock-free. `CPU_IDLE` is advisory (a stale read costs one timer tick, never correctness) and the reaper statistics are diagnostic (no decision reads them).
- `SERIAL1` and `io::fbcon::FBCON`, the two console sinks: each a plain `Spinlock`, never held together, and nothing inside them may block or take another lock. **Interrupt handlers never call `print`/`println!`; they use `io::try_print`**, which drops the output on contention. A CPU halting with an exception report uses `io::halt_print`, which reads no per-CPU data. An interrupt-masking `IrqSpinlock` was tried here and froze the Dell 3630's boot mid-print (2026-10-22): interrupts stay live during the slow real-hardware console writes.
