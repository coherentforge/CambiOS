# ADR-001: Per-CPU Scheduling and SMP Task Management

- **Status:** Accepted
- **Date:** 2026-04-03
- **Supersedes:** N/A (foundational)
- **Context:** SMP Phases 4a–4c — restructure global scheduler for multicore scheduling, implement task migration and load balancing

## Problem

CambiOS had a single global `SCHEDULER: IrqSpinlock<Option<Box<Scheduler>>>` and `TIMER: IrqSpinlock<Option<Timer>>` protecting all task state behind one lock per resource. With SMP (multiple CPUs online since Phase 2), this created a serialization bottleneck: every timer ISR on every CPU contended on the same lock. Only one CPU could advance its scheduler tick or perform a context switch at a time.

The existing ISR hot path already used `try_lock()` to avoid deadlock, meaning a CPU that lost the race simply skipped its tick entirely — acceptable for a single CPU, but a scaling wall for multicore.

## Decision

Replace the global `SCHEDULER` and `TIMER` statics with **per-CPU arrays** indexed by logical CPU ID, and provide `local_scheduler()` / `local_timer()` accessor helpers that read the current CPU ID from the GS base segment register.

### What becomes per-CPU

| Resource | Type | Rationale |
|---|---|---|
| `PER_CPU_SCHEDULER[cpu_id]` | `IrqSpinlock<Option<Box<Scheduler>>>` | Each CPU schedules its own run queue independently |
| `PER_CPU_TIMER[cpu_id]` | `IrqSpinlock<Option<Timer>>` | Each CPU has its own APIC timer and tick counter |

### What stays global

| Resource | Type | Rationale |
|---|---|---|
| `IPC_MANAGER` | `Spinlock<Option<Box<IpcManager>>>` | Cross-CPU message passing is inherently shared |
| `CAPABILITY_MANAGER` | `Spinlock<Option<Box<CapabilityManager>>>` | System-wide security policy |
| `PROCESS_TABLE` | `Spinlock<Option<Box<ProcessTable>>>` | System-wide process metadata |
| `FRAME_ALLOCATOR` | `Spinlock<FrameAllocator>` | Physical memory is a shared resource |
| `INTERRUPT_ROUTER` | `Spinlock<InterruptRoutingTable>` | System-wide IRQ routing table |

## Architecture

### Parallel static arrays

```
PER_CPU_SCHEDULER: [IrqSpinlock<Option<Box<Scheduler>>>; 256]
PER_CPU_TIMER:     [IrqSpinlock<Option<Timer>>;          256]
```

Each CPU owns its entry. The 256-entry size matches the xAPIC 8-bit APIC ID space. Memory cost: 256 × ~16 bytes per array slot = ~4 KB per array. Trivial.

### CPU identification

`local_scheduler()` and `local_timer()` read the logical CPU ID from the `PerCpu` struct via `gs:[0]` (IA32_GS_BASE MSR), set once during `init_bsp()` / `init_ap()`. This is a single register read — no lock, no atomic, no memory bus contention.

### Why arrays instead of embedding in PerCpu

The `PerCpu` struct is `#[repr(C)]` with assembly-known field offsets (`self_ptr` at 0, `cpu_id` at 8, etc.). Embedding a `Box<Scheduler>` (containing `[Option<Task>; 32]`) inside `PerCpu` would:

1. Couple the `PerCpu` layout to the Scheduler type, breaking the assembly contract
2. Require the heap to be available before PerCpu init (currently PerCpu is BSS-allocated)
3. Make `PerCpu` much larger, inflating the static array and cache footprint

Parallel static arrays give the same O(1) indexed access without any of these problems.

## Lock Ordering

The seven-level lock hierarchy is preserved with the per-CPU arrays at positions 1 and 2. See **The Seven-Lock Hierarchy** section below for the full rationale behind each position.

```
PER_CPU_SCHEDULER[*](1)* → PER_CPU_TIMER[*](2)* → IPC_MANAGER(3) →
CAPABILITY_MANAGER(4) → PROCESS_TABLE(5) → FRAME_ALLOCATOR(6) →
INTERRUPT_ROUTER(7)
```

`*` = IrqSpinlock (saves/disables interrupts before acquiring).

**Holder-progress rule:** a task holding a plain `Spinlock` is never descheduled. `Spinlock::lock`/`try_lock` raise the per-CPU `PREEMPT_DEPTH` before the acquire attempt and the guard lowers it after the release; `on_timer_isr` and `on_resched_ipi` switch tasks only when it is zero (the tick is still accounted; an expired slice is collected at the first tick after release). Interrupts stay live — `IrqSpinlock` holders already have them masked and need no count. This is what the deadlock-freedom argument below assumes when it says a lower-numbered holder "will release": the holder is running. The same gate holds the boot context: `boot_context_holds_cpu()` is true until the boot CPU's `kmain` calls `boot_handoff()` at the door of its idle loop, and until then `on_timer_isr` / `on_resched_ipi` switch nothing on any CPU (§ Divergence 2026-11-04).

**Cross-CPU rule:** When acquiring the same lock level on multiple CPUs, acquire in ascending CPU index order. See **Cross-CPU lock rule** below.

The authoritative copy of this ordering lives in the comment block in `src/lib.rs`.

## Access Pattern Migration

### Local-CPU paths (ISR + syscall hot paths)

All timer ISR and syscall handler sites were trivial renames — the executing code is always on the local CPU:

| Caller | Old | New |
|---|---|---|
| `on_timer_isr()` | `crate::TIMER.try_lock()` | `crate::local_timer().try_lock()` |
| `on_timer_isr()` | `crate::SCHEDULER.try_lock()` | `crate::local_scheduler().try_lock()` |
| `SYS_EXIT` handler | `crate::SCHEDULER.lock()` | `crate::local_scheduler().lock()` |
| `SYS_YIELD` handler | `crate::SCHEDULER.lock()` | `crate::local_scheduler().lock()` |
| `SYS_WAIT_IRQ` handler | `crate::SCHEDULER.lock()` | `crate::local_scheduler().lock()` |
| SYSCALL entry | `crate::SCHEDULER.lock()` | `crate::local_scheduler().lock()` |

The syscall-entry lookup is one portable function, `Scheduler::syscall_caller`, and every architecture calls it with interrupts still masked from the entry. It is the syscall's first per-CPU read, so the caller is found on the CPU the syscall was made on, and it is where a kernel-mode hold is released (§ Task Migration). x86_64 enables interrupts after it; before 2026-12-15 its stub enabled them first.

### Cross-CPU wake (device IRQs)

`device_irq_handler(gsi)` must wake tasks blocked on a hardware IRQ that may reside on any CPU's scheduler. The handler iterates all online CPUs:

```rust
let count = percpu::cpu_count() as usize;
for cpu in 0..count {
    if let Some(mut guard) = PER_CPU_SCHEDULER[cpu].try_lock() {
        if let Some(sched) = guard.as_mut() {
            sched.wake_irq_waiters(gsi);
        }
    }
}
```

**Known latency bound:** If `try_lock()` fails due to contention on a remote CPU's scheduler, the blocked task will not be woken until the next timer tick (~10ms at 100 Hz). This is acceptable for device IRQs. The worst case is documented in `src/interrupts/mod.rs`.

### IPC helper functions (cross-CPU via TASK_CPU_MAP)

A wake that targets one task resolves the task's CPU through a lock-free task→CPU lookup (see "Cross-CPU Task Wake" below) and acquires that CPU's scheduler directly, rather than scanning all schedulers or hardcoding CPU 0: `wake_task_on_cpu` (the policy service's reply waking the task whose syscall it decided) and `wake_child_waiter` (a child's exit waking its parent in `SYS_WAIT_TASK`). A wake keyed by endpoint rather than by task cannot use the lookup: `wake_message_waiters_all_cpus` scans every CPU (§ IPC send below).

## Task IDs and Global Uniqueness

`TaskId(u32)` is an index into each Scheduler's `[Option<Task>; 32]` array. With per-CPU schedulers, a task's ID is its slot number — globally unique because `accept_task()` places a migrated task at the same slot index on the destination scheduler. This means TaskId space is system-wide: slot 3 on CPU 0 and slot 3 on CPU 1 cannot both be occupied.

This approach was chosen over a global `AtomicU32` counter because:

1. The `TASK_CPU_MAP` and all IPC helpers index by `TaskId.0` as usize — O(1) lookup
2. 32 task slots is sufficient for the current workload; dynamic scaling is deferred
3. Cross-CPU migration preserves task identity (the same TaskId before and after)

## AP Initialization

Each AP initializes its own scheduler and timer during `ap_entry`:

```rust
let mut scheduler = Box::new(Scheduler::new());
scheduler.init()?;  // Creates per-CPU idle task
*PER_CPU_SCHEDULER[cpu_index].lock() = Some(scheduler);

let mut timer = Timer::new(TimerConfig::HZ_100)?;
timer.init()?;
*PER_CPU_TIMER[cpu_index].lock() = Some(timer);
```

After all APs are online, `distribute_tasks_to_aps()` migrates approximately half of CPU 0's Ready tasks to APs in round-robin order. This provides an initial balanced distribution before the runtime load balancer takes over.

Each AP also increments `ONLINE_CPU_COUNT` (atomic), which the load balancer reads to know how many CPUs to sample.

## Cross-CPU Task Wake

The central correctness challenge in SMP scheduling: when an IPC helper or ISR needs to wake a task, *which CPU's scheduler holds it?*

### The problem with scanning

Naively iterating all CPU schedulers to find a task is O(n) in CPU count, requires acquiring and releasing multiple locks, and introduces latency spikes when locks are contended. It also doesn't work for blocking — you must know the local CPU to block a task on its own scheduler.

### TASK_CPU_MAP: lock-free task→CPU lookup

```rust
pub static TASK_CPU_MAP: [AtomicU16; MAX_TASKS] =
    [const { AtomicU16::new(TASK_CPU_NONE) }; MAX_TASKS];
```

A global array of 32 `AtomicU16` values, indexed by `TaskId`. Each entry stores the logical CPU ID that currently owns the task, or `TASK_CPU_NONE` (0xFFFF) if unassigned.

**Properties:**
- **Lock-free reads** (`Acquire` ordering): `get_task_cpu()` is a single atomic load — no lock, no contention
- **Lock-free writes** (`Release` ordering): `set_task_cpu()` is a single atomic store
- **Maintained atomically** by `migrate_task_between()` and `scheduler_init()`
- **Consistent with scheduler state**: the map is updated inside the migration path, after the task has been moved between schedulers

### Wake and block primitives

```rust
pub fn wake_task_on_cpu(task_id: TaskId) -> bool {
    let cpu = get_task_cpu(task_id.0)?;  // Lock-free lookup
    let mut guard = PER_CPU_SCHEDULER[cpu].lock();  // Acquire correct CPU
    guard.as_mut()?.wake_task(task_id).is_ok()
}
```

Wakes find the task's CPU through `TASK_CPU_MAP` instead of a hardcoded `PER_CPU_SCHEDULER[0]`. This is what makes task migration transparent to the rest of the kernel: wake a task by ID and the infrastructure finds it.

Blocking needs no lookup. A task blocks only itself, so the blocking site masks interrupts, takes the calling CPU's scheduler lock with `scheduler::lock_local_to_block()`, and blocks through the `BlockingHold` that returns. The mask has to precede the lock: the lock's guard restores the interrupt state it found, so only a site that masked first has interrupts off from the block to the yield, and a timer interrupt in that stretch would find the current task Blocked before the yield had saved its context. Under the lock the two cases look the same (interrupts are off for every holder), so `lock_local_to_block` reads the interrupt flag before it takes the lock and halts the CPU when interrupts are live (`BrokenSwitch::BlockUnmasked`), in every build. `Scheduler::block_task` is private to the scheduler, so a blocking site outside the module that uses it goes through that check. The scheduler's quiesce paths write `Blocked` directly: `arm_quiesce` on a `Ready` task, and `try_park_current_for_quiesce` on the current task inside a scheduler entry, with interrupts already masked. `Task::transition_to` remains reachable from outside; convention, not the type system, keeps blocking sites off it. A site whose wake can arrive before the block re-checks the condition it waits for while it holds that lock: `SYS_RECV_MSG` its endpoint's queue, `SYS_WAIT_TASK` the exit ring, the policy upcall its decision slot. A signal published before the check is seen by it; one published after finds the task blocked and wakes it. The hold is the lock and stays with the caller for that re-check; a helper that took and released the lock itself would leave its caller no way to make it. Not checked: that the site yields without unmasking once the hold drops.

### IPC send: cross-CPU receiver wake

The send path (`handle_write`) enqueues the message, then wakes every task blocked on the endpoint on every online CPU through `wake_message_waiters_all_cpus(endpoint)`. An endpoint is not a task, so `TASK_CPU_MAP` cannot name a CPU, and the wake scans the schedulers:

```rust
for (cpu, sched_lock) in PER_CPU_SCHEDULER.iter().enumerate().take(online_cpu_count()) {
    let woken_here = {
        let mut guard = sched_lock.lock();
        guard.as_mut().map_or(0, |sched| sched.wake_message_waiters(endpoint))
    };
    // The guard has dropped: kick after the lock is released.
    if woken_here > 0 && cpu_is_idle(cpu) {
        arch::kick_cpu(cpu);
    }
}
```

Each lock is acquired and released in turn, never two held at once. The lock is a plain `lock()`, not `try_lock()`: a skipped CPU would be a lost wake, since the receiver's lost-wakeup guard in `handle_recv_msg` relies on the sender's wake reaching a receiver that is mid-block. ISR wakers keep the `try_lock` discipline and do not call it.

## Task Migration

### Primitives

| Method | Scope | Purpose |
|---|---|---|
| `remove_task(TaskId)` | Single scheduler | Extract a Ready/Blocked task from the run queue |
| `accept_task(Task)` | Single scheduler | Insert a task at its existing slot index |
| `migrate_task_between(src, dst, TaskId, dst_cpu)` | Two schedulers (caller holds both locks) | Pure logic: remove → update `home_cpu` → accept → update `TASK_CPU_MAP` |
| `migrate_task(TaskId, from_cpu, to_cpu)` | Global | Acquires both scheduler locks in ascending CPU-index order, then calls `migrate_task_between` |

### Constraints

- **Cannot migrate the idle task** (slot 0 on every CPU). Each CPU must always have a fallback task.
- **Cannot migrate a task whose kernel stack a CPU may still be on.** The task must be Ready or Blocked, and none of the three a CPU may be executing on: the idle task (on its CPU's idle stack, a kernel-heap stack the CPU moved onto before it first enabled interrupts; next bullet), the task that CPU's `on_cpu` names (its current task, or a purged one still on its death path, `OnCpu::Dying`), and the task its last switch decision left (`Scheduler::leaving`). `remove_task` refuses all three, and a Terminated task for its own reason (below), and `pick_migratable_task` skips them through the same predicate, `migration_refusal`. `leaving` exists because a switch decision is made under the scheduler lock but the CPU leaves the old task's stack only after the lock drops, at the `eret` / `iretq` / `sret` onto the next frame. `schedule()` sets it to the task it switches away from (not on a re-pick: that task stays current), the terminal switch from a dying task included; `reap_slot` clears it when it names the task being reaped, so it only ever names a live task. The CPU's next scheduler entry clears it, first thing under the lock, once that entry has checked that it runs on the stack of the task `on_cpu` names (next bullet). The refusals differ in what they return and whether they lift: `leaving` returns `ScheduleError::StillOnCpu` and lifts at that CPU's next scheduler entry; the current task returns `InvalidTaskState` and becomes migratable once its CPU has switched away from it and entered again; the idle task and a Terminated task return `InvalidTaskState` and never lift. The one caller, `try_load_balance`, ignores the error and picks afresh at its next round.
- **Each scheduler entry checks the stack it runs on.** Every entry point is handed the address of the frame the trap just pushed, on the stack the CPU was running on. `note_entry(frame)` returns a `SchedulerEntry` only when that frame lies in the kernel stack of the task `on_cpu` names (`OnCpu::Task`, the idle task on its CPU's idle stack; or `OnCpu::Dying`), and only then clears `leaving`. A scheduler that has not been initialized names no task (`OnCpu::NoTask`) and refuses every entry. Otherwise it returns `OffStack` and the entry changes no scheduler state: no tick accounting, no IRQ-waiter wake, no saved-context write, no decision. The token carries the frame it checked and its scheduler's CPU index; the methods that consume it read the frame from it, and refuse a token from another CPU's scheduler. The check is what three things rest on: the `leaving` clear; the saved-context write (an entry inside the window would otherwise store the old task's frame as the new current task's context); and the switch decision. It rests in turn on three local facts:
  - the stack bounds: every stack the scheduler records, the idle task's included, is a `KERNEL_STACK_SIZE` kernel-heap allocation, and its bounds are taken from that allocation. Each CPU moves its boot context onto its idle stack (`arch::run_on_stack`) immediately before it first enables interrupts, so no scheduler entry ever runs on a bootloader's stack. Before that enable, the CPU checks that its stack pointer lies in the idle stack its scheduler recorded, read back from the scheduler rather than from the value it switched to, so a scheduler initialized with the wrong stack is caught too: on the BSP a mismatch is a typed `BootError` (ADR-021), and an AP parks with a report, as on any AP boot failure. No guard page backs a kernel stack. The entry check detects part of an overflow (a frame below the stack's base is refused, and a persistent run halts), which is no substitute for the size margin recorded in ASSUMPTIONS.md;
  - their disjointness: separate kernel-heap allocations. The emergency stacks come from the frame allocator, which the kernel heap's region is reserved from;
  - the arch code passing the real frame address.

  It is checked at each entry, and its predicate is proved (verification/CLAIMS.md C-24); it is not correctness by construction.

  Refusals are counted per CPU and shown on the `[sched]` line. With masking intact none are expected, and `make run-regress` requires none. What happens on a refusal depends on the entry:
  - **The interrupt entries (`on_timer_isr`, `on_resched_ipi`).** A refused entry returns the frame it was given with no switch hint, and the arch code still sends the EOI and rearms the timer. An isolated refusal continues: its transient cause, an entry inside a window, is followed by an accepted entry once the pending switch completes. A run of `MAX_CONSECUTIVE_OFF_STACK` consecutive refusals on one CPU halts that CPU with a report, through the same post-guard path as `BrokenSwitch`. An accepted entry of any kind, a yield included, resets the run. A persistent cause (a wrong RSP0 or `sscratch`, an idle stack recorded wrong, a lost switch) would otherwise leave a CPU that never schedules again while looking alive. A cause that refuses only some entries does not reach the bound while accepted entries arrive between them: the CPU is still scheduling, the count on the `[sched]` line grows, and `make run-regress` fails on it. Refusals are counted only when the entry's `try_lock` succeeds, so a CPU whose timer entry keeps losing that `try_lock` never advances the run; such an entry does nothing, and the next one that gets the lock is checked.
  - **The yield entry (`on_voluntary_yield`).** A refused yield halts at once, through the same path. It is never transient, because window code is arch exit code and never yields. Resuming its frame would return into a caller that has already changed state: a Blocked task's blocking call would return spuriously, and a dying task's terminal yield would return into code that must not continue. A yield on a CPU that has not yet moved onto its idle stack would be refused and halt; nothing yields that early.
- **Interrupts stay masked from each entry call to its stack switch, for the exit path.** The check covers scheduler state, not the arch code that runs after the entry returns: the hint application (x86_64 TSS RSP0 and CR3; aarch64 `fp_switch_in`, `set_kernel_stack`, TTBR0_EL1 and the TLB invalidate; riscv64 `set_kernel_stack` and satp), then each stub's restore and `iretq` / `eret` / `sret`. Nothing yet shows that code safe to interrupt, so masking stays a safety precondition there. On the interrupt paths the trap's own masking provides it. On the yield path the trampoline's explicit mask (`cli` / `msr daifset, #2` / `csrci sstatus, 2`) provides it before the scheduler is called, and `on_voluntary_yield` checks it on every call, before it takes the scheduler lock: with interrupts live it changes no state and halts through `broken_switch_halt`. The check is in release builds, since every boot image is one; as a `debug_assert!` it ran only in host tests, where the interrupt state is a stub. The scheduler lock's guard does not provide the mask: it restores the state it found.

  No trap that ignores the mask (NMI, machine check, double fault, a kernel-mode synchronous exception) calls the scheduler, for two reasons. The first is exit-path reentrancy, as above. The second is self-deadlock: the check runs under the scheduler lock, and `on_voluntary_yield` takes it with `lock()`, so such a trap arriving while this CPU holds the lock would spin before it could be refused. (`on_timer_isr` and `on_resched_ipi` take it with `try_lock` and would skip.)

  `make check-sched-entries` (CI) pins the functions that call the three entry points to `tools/sched-entry-sites.txt`, so a new path into the scheduler fails the gate until it is checked for both and listed by hand. The rule is also carried in [.claude/rules/scheduling.md](../../.claude/rules/scheduling.md) and the new-architecture checklist in [src/arch/mod.rs](../../src/arch/mod.rs). **Revisit when:** each architecture's exit path is shown safe to interrupt with an entry that is either refused or, after the stack pointer has moved, accepted (an accepted entry can decide mid-restore). That is the exit-side twin of the check. Masking then becomes a liveness property for the exit path. The caller pin narrows to the self-deadlock reason, which the twin does not remove; it does not retire.
- **One switch per entry, and no write after it.** `SchedulerEntry` (private fields, neither Clone nor Copy) is the token that the check passed. Every method that writes scheduler state on the strength of the check consumes one: `isr_tick_only`, `isr_tick_and_schedule`, `isr_kick`, `voluntary_yield`, and the private `schedule()` they call. So no such write runs without a check before it.

  The check only speaks for the moment it ran, and a switch later in the same entry changes `on_cpu`. Two checks before any use give two valid tokens. So each consumer's first statement, before any write, tests that the token is this scheduler's and that `leaving` is `None`, and reports through `BrokenSwitch` otherwise. The test has to come first because the consumers write before they decide: `isr_tick_and_schedule` runs the tick accounting and the quiesce park before `schedule()`, and `isr_kick` and `voluntary_yield` store the saved context first.

  The invariant: within an entry, `leaving` is `Some` exactly when `on_cpu` has changed since the check. After an accepted check it is `None`, a re-pick leaves it `None`, and a switch sets it. Two other writers act only outside entries, in task context: `reap_slot`, which clears `leaving` when it names the task being reaped, and `purge_task`, which changes `on_cpu` from `Task(t)` to `Dying(t)`, the same stack.

  That rules out three sequences: two checks then two decisions; a switch then a tick-only or save step that would store the old task's frame as the new task's saved context; and a refused second decision doing damage before its refusal. A re-pick followed by a switch still works. A second `note_entry` after a switch is refused by the check itself, because `on_cpu` changed and the frame did not.

  What the type does not enforce: a token outliving the entry that minted it. Spent in a later entry, after that entry's own accepted check, it would pass the `leaving` test and write its stale frame. That would take deliberately storing a private, non-Clone value, and no code does.
- **Cannot migrate a Terminated task.** After `purge_task` a dying task runs its death path on its own stack, recorded as `OnCpu::Dying`, and its terminal switch records it in `leaving`, so its stack is covered as any current or left task's is. A Terminated task still does not move, because of its slot. The task stays in its own CPU's scheduler, and that CPU's reaper releases its stack and slot. The reap waits for the switch: the item sits on that CPU's queue, which only that CPU drains, and a drain runs in task context, from the idle loop or from a later death path before it queues its own item, so by then the CPU is on another task's stack.
- **Cannot migrate a pinned task.** `handle_wait_irq` pins the calling task to its CPU (IRQ affinity: `Task::affinity` becomes `CpuAffinity::Pinned`), and nothing unpins it. The pin is set while the task is current, and the task then blocks, so between the balancer's pick and its migration a picked task can become pinned and Blocked. `remove_task` therefore refuses a pinned task itself (`InvalidTaskState`, never lifts), in the same predicate as the stack cases, rather than relying on the pick.
- **Cannot migrate a task the timer preempted in kernel mode, until it has returned to user mode.** Kernel code reads per-CPU state (which scheduler is local, which preempt counter is this CPU's) and then uses it. A tick between the read and the use leaves the task Ready with a value on its stack that is wrong on another CPU: migrated, it would lock another CPU's scheduler and take that CPU's current task for its own, or raise another CPU's preempt count. So when the timer switches away from a task whose interrupted context was kernel mode, it records `Task::kernel_hold = KernelHold::Held`, and `migration_refusal` refuses a held task (`PreemptedInKernel`). The architecture reads the mode from the frame the interrupt saved and passes it to `on_timer_isr` (`Interrupted::User` or `Interrupted::Kernel`). The hold is released when the kernel next sees the task arrive from user mode: at its next syscall entry, where the caller lookup (`Scheduler::syscall_caller`) runs with interrupts masked on all three architectures and releases it under the same scheduler lock, or at a timer tick that interrupts it in user mode. Until one of those the task is either held or Running, and both are refused, so releasing there is the same for every migration decision as releasing at the return itself. A task that blocks or yields later in the same syscall stays held. A task that was never preempted in kernel mode is not held: a voluntary switch is a point where kernel code re-derives its per-CPU state. The reschedule interrupt never preempts a Running task, so only the timer sets the hold; a task the quiesce hook parks at a kernel-mode tick is held like one moved to Ready.
- **Cannot migrate a Created task.** A task between its creation and its admission ([ADR-018](018-init-process-and-boot-manifest.md) § 5) stays on the CPU spawn placed it on, so the spawner admits or discards it under that one scheduler lock. `remove_task` refuses it (`InvalidTaskState`); the refusal lifts at admission.
- **Cost: a CPU running exactly two tasks that switch at every entry cannot shed either.** A task just switched away from cannot migrate until its CPU next enters the scheduler. When two tasks alternate at every entry (two yield-polling services, or one-tick slices), whenever the lock is free one is current and the other `leaving`, so the balancer cannot take either from a CPU holding only those two, which is exactly the imbalance of 2 it acts on. With three or more there is always a candidate. **Revisit when:** the endpoint-set wait syscall lands (the balancer then runs after the boot wave) and a `[sched]` line shows a CPU with runnable 2 beside one with runnable 0. A second cost, of the kernel-mode hold: a held task that then blocks stays on its CPU until it has run to user mode again, so the balancer sees one fewer candidate for that long.
- **Lock ordering: ascending CPU index.** `migrate_task` always acquires the lower-numbered CPU's lock first to prevent A-B / B-A deadlock.
- **Slot preservation.** A task keeps its `TaskId` across migrations. `accept_task` places it at `tasks[task_id.0]`, which must be free on the destination scheduler. `remove_task`'s lookup is generation-checked: the pick and the migration are separate lock holds, and between them the picked task can exit, be reaped, and have its global slot (`claim_task_slot`) claimed for a new task on the same CPU, so a stale `TaskId` whose slot holds a newer task is `TaskNotFound`, never that task.

## Load Balancing

### Design

Push-based periodic balancing, triggered from the BSP idle loop:

```rust
pub fn try_load_balance() {
    // Throttle: once per BALANCE_INTERVAL_TICKS (100 ticks = 1 second at 100Hz)
    // Sample: read active_runnable_count() from each CPU via try_lock()
    // Decide: if max_load - min_load >= 2, migrate one task
    // Execute: pick_migratable_task() on overloaded CPU, migrate_task() to underloaded
}
```

### Key decisions

| Choice | Decision | Rationale |
|---|---|---|
| Push vs pull | Push (overloaded → underloaded) | Simpler; idle CPUs don't need to actively steal |
| Trigger | BSP idle loop, throttled to 1Hz | Avoids wasting cycles on a 5-task system |
| Imbalance threshold | ≥ 2 runnable tasks difference | Prevents pointless single-task thrashing |
| Migration quantum | 1 task per balance attempt | Conservative; avoids oscillation |
| Sampling method | `try_lock()` (non-blocking) | Safe in idle context; skips contended CPUs |
| Load metric | `active_runnable_count()` | Ready + Running tasks excluding idle — the actual CPU contention metric |

### Load metric

`active_runnable_count()` counts non-idle tasks in Ready or Running state:

```rust
pub fn active_runnable_count(&self) -> usize {
    self.tasks[1..].iter().filter(|t| {
        t.as_ref().map(|task| {
            task.state == TaskState::Ready || task.state == TaskState::Running
        }).unwrap_or(false)
    }).count()
}
```

This excludes:
- The idle task (slot 0) — always present, not a real workload
- Blocked tasks — they aren't competing for CPU time
- Terminated tasks, and Created tasks not yet admitted — neither can run

### Migration candidate selection

`pick_migratable_task()` returns the first Ready task that `remove_task` would accept (§ Task Migration › Constraints: not the idle task, the current task, `leaving`, a Terminated task, a Created task or a pinned one). This is deliberately simple: at a 1-task-per-second migration rate, optimal selection doesn't matter. What matters is not migrating the wrong thing. The pick and the migration are separate lock holds, so `remove_task` applies the same predicate again under both locks, `pinned` included, and its lookup is generation-checked; the pick only spares the balancer a round spent on a refusal.

## Timer Architecture

### Per-CPU timers

Each CPU has its own Local APIC timer running in periodic mode at 100 Hz (10ms ticks). The BSP calibrates against the PIT at boot; APs reuse the calibrated count.

```
APIC timer interrupt (vector 32)
    │
    ▼
Naked ASM stub (save all registers → SavedContext on stack)
    │
    ▼
on_timer_isr(current_rsp) — portable scheduler logic
    ├── local_timer().try_lock() → tick counter
    ├── local_scheduler().try_lock() → wake IRQ waiters + tick + schedule
    │       └── if time_slice expired → schedule() → return new_rsp
    └── return (new_rsp, Option<ContextSwitchHint>)
    │
    ▼
ASM stub: if hint → update TSS.RSP0 + CR3, APIC EOI, iretq with new_rsp
```

### Why `try_lock()` in the ISR

The timer ISR fires asynchronously — it can interrupt code that already holds the scheduler or timer lock (e.g., a syscall handler mid-operation). Using `lock()` would deadlock the CPU. `try_lock()` means the ISR either succeeds (common case) or skips this tick (next one is 10ms away). At 100 Hz with sub-microsecond lock hold times, contention is rare.

### Global vs local tick counters

`Timer::get_ticks()` reads a global `AtomicU64` counter — all CPUs increment it, so it reflects wall-clock ticks. Each Timer also tracks `local_ticks` for per-CPU diagnostics. The load balancer uses `get_ticks()` for its throttle interval.

## The Seven-Lock Hierarchy

CambiOS has seven system-wide lock groups, ordered to prevent deadlock. This is the single most important architectural invariant for contributors to understand.

```
PER_CPU_SCHEDULER[*](1)* → PER_CPU_TIMER[*](2)* → IPC_MANAGER(3) →
CAPABILITY_MANAGER(4) → PROCESS_TABLE(5) → FRAME_ALLOCATOR(6) →
INTERRUPT_ROUTER(7)
```

`*` = IrqSpinlock (saves and disables interrupts before acquiring). All others are plain Spinlock, whose holders are never descheduled (holder-progress rule, § Lock Ordering).

### Why this order

| Position | Lock | Rationale |
|---|---|---|
| 1 | `PER_CPU_SCHEDULER` | Acquired first in every hot path (timer ISR, syscall entry). Must be outermost to avoid nesting inside anything else. |
| 2 | `PER_CPU_TIMER` | Only needed alongside scheduler (in `on_timer_isr`). Always acquired immediately after scheduler. |
| 3 | `IPC_MANAGER` | Syscall handlers acquire scheduler first (to identify the calling task), then IPC. Never the reverse. |
| 4 | `CAPABILITY_MANAGER` | Checked during IPC operations — after IPC state is consistent, before process metadata. |
| 5 | `PROCESS_TABLE` | Read during ELF loading and task creation, after IPC/capability setup. |
| 6 | `FRAME_ALLOCATOR` | Physical memory allocation happens deep in the call stack (page mapping, ELF loading). Must not hold scheduler. |
| 7 | `INTERRUPT_ROUTER` | Only touched during boot (route setup) and ISR dispatch. Innermost because it's rarely contended. |

### Why IrqSpinlock for positions 1 and 2

A plain Spinlock does not disable interrupts. If code holds the scheduler lock and a timer IRQ fires on the same CPU, the ISR would try to acquire the same lock → deadlock. `IrqSpinlock` saves RFLAGS, clears IF, acquires the lock, and restores on drop. This makes the scheduler and timer locks safe to hold when an interrupt could fire.

The remaining five locks (positions 3–7) use plain Spinlock because they are never acquired from ISR context. The timer ISR only touches positions 1 and 2.

### Cross-CPU lock rule

When acquiring the same lock level on multiple CPUs (e.g., two scheduler locks during migration), always acquire in ascending CPU index order:

```rust
let (first, second) = if from_cpu < to_cpu {
    (from_cpu, to_cpu)
} else {
    (to_cpu, from_cpu)
};
let mut guard1 = PER_CPU_SCHEDULER[first].lock();
let mut guard2 = PER_CPU_SCHEDULER[second].lock();
```

This prevents the classic A-B / B-A deadlock between two CPUs migrating tasks in opposite directions.

## Untouched Subsystems

The following code required zero changes across all SMP phases:

- **`src/ipc/`** — All IPC code uses global `IPC_MANAGER`; capability and interceptor logic is lock-agnostic
- **`src/ipc/capability.rs`** — Global `CAPABILITY_MANAGER`
- **`src/process.rs`** — Global `PROCESS_TABLE`
- **`src/memory/`** — Frame allocator, paging, heap
- **`src/loader/`** — Takes `&mut Scheduler` by injection (exemplary pattern)
- **`src/scheduler/task.rs`**, **`timer.rs`** — Pure data types, no globals (except `home_cpu: u16` added to Task)

## Future Work

### IRQ affinity

Route each device IRQ to a specific CPU via I/O APIC, and pin `SYS_WAIT_IRQ` tasks to that CPU. Eliminates the iterate-and-try-lock wake pattern for device IRQs.

### Work stealing

The current push-based balancer runs from BSP only. For larger CPU counts, idle APs should actively steal from overloaded neighbors (pull-based). Requires per-CPU deque with lock-free steal end.

### NUMA awareness

Task migration should prefer CPUs on the same NUMA node. Requires ACPI SRAT parsing and per-node task affinity hints.

### Priority-aware migration

The load balancer currently picks the first Ready task. For mixed-priority workloads, it should prefer migrating lower-priority tasks to avoid disrupting latency-sensitive ones.

## Verification

Test counts and what each scheduler test covers (creation, task lifecycle, block/wake, IRQ wake, priority scheduling, migration primitives, idle task immutability, etc.) live in [STATUS.md § Test coverage](../../STATUS.md#test-coverage). The current scheduler implementation reference is [SCHEDULER.md](../../src/scheduler/SCHEDULER.md). QEMU integration covers `-smp 1` and `-smp 2`: stable preemptive multitasking, task migration, cross-CPU wake, load balancer quiescence when balanced. `test_model_migration_never_takes_a_stack_in_use` checks § Task Migration's stack constraints against a model of which kernel stack each CPU is physically on, across random interleavings of entries, stack switches, blocks, wakes, deaths, reaps and migrations on two CPUs. It asserts that no migration succeeds on a task whose stack a CPU may be on, that no two CPUs are ever on one task's stack, and that every reap, run where the kernel runs it (a death path before it queues its own item, the idle loop), finds its task on no CPU's stack and still in its own CPU's scheduler. It fails with either the `leaving` or the Terminated refusal removed. It also creates, admits and discards tasks, and asserts that no CPU is ever on a task that has not been admitted. The model makes entries inside the window and from a stack that is no task's, and asserts that they are refused and change no scheduler state, that a persistent mismatch at the interrupt entries halts at the bound, that a refused yield halts at once, that two checks followed by two decisions halt at the second decision, and that a check, a switch and then a tick-only call halt with the new task's saved context untouched. It does not model the arch exit path, which masking still guards. It runs each pick and its migration as one step; the window between them is covered by unit tests (`test_remove_task_refuses_a_task_pinned_after_the_pick`, `test_remove_task_stale_generation_is_not_found`). The frame check's predicate, its clear rule and the consumers' `leaving` test are proved for arbitrary disjoint stacks and frames (verification/CLAIMS.md C-24). The proof covers bounded sequences within one entry of checks, decisions and non-deciding writes (tick-only, the save steps), including two tokens taken before either is used. The harness asserts the claim at each write, not only at each check. A second harness proves the claim by induction over the steps of one entry, with no bound on their number, given that one entry stays on one stack and that every write opens with the token test. `make check-sched-entries` (CI; host tests in `tools/test_check_sched_entries.py`) checks the callers of the three entry points against `tools/sched-entry-sites.txt`.

## Divergence

The original ADR text above is the decision record as ratified on 2026-04-03. Subsequent changes that intersect this ADR's surface are recorded here as appendices — the original reasoning is not edited.

### 2026-04-05 — Scheduler task storage moved to Vec; MAX_TASKS 32 → 256 (commit 41ed98c)

`Scheduler.tasks` changed from a fixed `[Option<Task>; 32]` to `Vec<Option<Task>>`, and `MAX_TASKS` changed from 32 to 256. The per-priority ready queues are `VecDeque<TaskId>`. Rationale: the 32-slot bound was tight even for development workloads, and a heap-backed table keeps the per-CPU stack footprint constant as the task table grows (Convention 4). `TASK_CPU_MAP` scaled in lockstep to `[AtomicU16; 256]` ([src/lib.rs:208](../../src/lib.rs#L208)); both bounds are SCAFFOLDING per Convention 8 and must move together. The slot-preservation migration property is unchanged — slot 3 on CPU 0 and slot 3 on CPU 1 still cannot both be occupied.

### 2026-04-05 — `ShardedIpcManager` introduced; cross-CPU send path replaced (commits 41ed98c, d69ca6e)

The "IPC send: cross-CPU receiver search" pseudocode in the ADR (a scan-all-schedulers loop in a function called `ipc_send_and_notify`) was the global-`IpcManager` shape. The current send path goes through `ShardedIpcManager` ([src/ipc/mod.rs:978](../../src/ipc/mod.rs#L978)) with per-endpoint shard locks (see "Additional lock domains" in [CLAUDE.md § Lock Ordering](../../CLAUDE.md)). `Scheduler::find_highest_priority_receiver` ([src/scheduler/mod.rs:983](../../src/scheduler/mod.rs#L983)) is preserved as the per-scheduler receiver-lookup primitive. The stale prose was deleted from `microkernel/main.rs` on 2026-04-17 (commit f2fe33f).

### 2026-04-15 — Per-priority-band ready queues added (commit 8f24c33)

The ADR describes a single Ready queue per scheduler. The current scheduler has 4 priority bands ([src/scheduler/mod.rs:187](../../src/scheduler/mod.rs#L187), `NUM_PRIORITY_BANDS`, ARCHITECTURAL per Convention 8) — Idle / Low / Normal / High+Critical — with a `VecDeque<TaskId>` per band. `schedule()` checks bands 3 → 0. Band mapping: `priority / 64`. This is purely additive to the migration / wake / load-balancing primitives in the ADR; the load metric `active_runnable_count()` counts across all bands.

### 2026-04-05 through 2026-05-04 — Lock hierarchy expanded from 7 to 10 levels

Three locks were inserted into the hierarchy by subsequent ADRs, preserving the relative order of the original seven:

- **OBJECT_STORE** (position 10) — added 2026-04-05 (commit 41ed98c) per [ADR-003](003-content-addressed-storage-and-identity.md). Innermost; touched only via FS syscalls.
- **CHANNEL_MANAGER** (position 6, was 5) — added 2026-04-10 (commit b57b19d) per [ADR-005](005-ipc-primitives-control-and-bulk.md). Per-channel teardown sits between capability checks and process-table lookups.
- **CLUSTER_MANAGER** (position 5) — added 2026-05-04 (commit b887604) per [ADR-027](027-service-clusters.md). Cluster bookkeeping. Strictly downward into CAPABILITY_MANAGER → CHANNEL_MANAGER → PROCESS_TABLE → FRAME_ALLOCATOR.

Current canonical ordering ([src/lib.rs:67-79](../../src/lib.rs#L67-L79)):

```
PER_CPU_SCHEDULER(1)* → PER_CPU_TIMER(2)* → IPC_MANAGER(3) →
CAPABILITY_MANAGER(4) → CLUSTER_MANAGER(5) → CHANNEL_MANAGER(6) →
PROCESS_TABLE(7) → FRAME_ALLOCATOR(8) → INTERRUPT_ROUTER(9) →
OBJECT_STORE(10)
```

`*` = IrqSpinlock. Positions 3–10 use plain Spinlock; none of them are acquired from ISR context. The "Seven-Lock Hierarchy" framing in the original section is therefore numerically obsolete, but the per-position rationale for the original seven still applies — new locks slot in per their own ADRs.

Additional lock domains independent of this hierarchy (`PER_CPU_FRAME_CACHE`, `SHARDED_IPC.shards`, `BOOTSTRAP_PRINCIPAL`, `AUDIT_RING`, `PER_CPU_AUDIT_BUFFER`) are catalogued in [CLAUDE.md § Lock Ordering](../../CLAUDE.md).

### 2026-04-XX — AArch64 + RISC-V backends landed; per-CPU/SMP design is portable

The ADR's examples (GS base, `IA32_GS_BASE`, TSS.RSP0, APIC timer, naked-ASM `iretq` stub) are x86_64-specific. The portable scheduler logic (`on_timer_isr()`, `ContextSwitchHint`, `wake_task_on_cpu`, `block_local_task`, `TASK_CPU_MAP`, `try_load_balance`, the migration primitives) survived the AArch64 port and the RISC-V port without modification. AArch64 uses `TPIDR_EL1` instead of GS base; RISC-V uses an `sscratch`-routed `PerCpu` per [ADR-013](013-riscv64-architecture-support.md). The cross-CPU lock rule (ascending CPU index) and the per-CPU array shape are architecture-independent.

### Status of "Future Work" items

- **IRQ affinity** — partial. `TASK_CPU_MAP` plus `wake_task_on_cpu` already gives registered device IRQs a targeted single-CPU wake (see [CLAUDE.md § Platform Gotchas](../../CLAUDE.md) on `SYS_WAIT_IRQ`). The unregistered-IRQ fallback retains the iterate-and-try-lock pattern.
- **Work stealing** — not pursued. Push-based balancer remains adequate at current core counts.
- **NUMA awareness** — not pursued. No ACPI SRAT parsing yet.
- **Priority-aware migration** — not pursued. `pick_migratable_task()` still returns the first Ready non-idle task.

### 2026-10-26 — Cross-CPU wake sends a reschedule IPI (commit 3d0e3cf)

**What changed from the plan.** § "Wake and block primitives" has `wake_task_on_cpu` acquire the target CPU's scheduler and mark the task Ready, and leaves it there: the target noticed the wake at its next timer tick (`hlt` in the idle loop; preemption is timer-driven). With one service per hardware thread on the Dell 3630 that put up to 10 ms on every IPC hop. The helpers (`wake_task_on_cpu`, `wake_message_waiters_all_cpus`, `wake_child_waiter`) now release the target's lock and, if that CPU was last seen idle (`CPU_IDLE`, published by the three scheduling entry points after each decision), send it a reschedule IPI (`arch::kick_cpu`; x86_64 vector 0xFD, `RESCHED_VECTOR`). The handler reuses the timer ISR's frame and post-switch work and calls `Scheduler::isr_kick`, which switches only off the idle task or a no-longer-Running current task — preemption stays the timer's. The `try_lock` rule for ISR-side scheduler access is unchanged, which is why the waker must drop the lock before kicking. Device ISRs keep the no-kick shape (ICR reentrancy); their remote wakes ride the tick as before. aarch64 / riscv64 `kick_cpu` are no-ops with Revisit-when triggers (GICv3 SGI / SBI IPI).

**Unchanged.** Lock hierarchy, `TASK_CPU_MAP`, the all-CPU scan for endpoint waiters, and the ISR `try_lock` discipline.

**Prior wording (for the record).** § "Wake and block primitives": "`wake_task_on_cpu(task_id)` — looks up the task's home CPU in the lock-free `TASK_CPU_MAP`, acquires that CPU's scheduler, and wakes the task." Nothing in the section said how the target CPU learned of the wake; the timer tick was the implicit answer.

### 2026-10-27 — Spawn-time placement on the least-populated CPU (commit 034128f, corrected in the follow-up kernel commit)

**What changed from the plan.** § "Task Migration" relies on the push-based balancer ("adequate at current core counts") to spread tasks after they are created on the spawning CPU. Its load metric is Ready + Running tasks; services spend their lives Blocked, so the imbalance it waits for never appeared and every task stayed on CPU 0 — measured 2026-10-27 with the new `tasks/cpu` diagnostic: QEMU `[17, 0]`, the Dell 3630 one reschedule kick in twenty seconds across twelve threads. `SYS_SPAWN` now picks the online CPU with the fewest tasks (`tasks_per_cpu` over `TASK_CPU_MAP`) before taking any lock and creates the task directly on that CPU's scheduler — one level-1 lock, taken first, PROCESS_TABLE and FRAME_ALLOCATOR after it — then kicks the target if idle. (A first cut migrated the task afterwards under a second scheduler lock while the level-7/8 locks were held; that inverted the hierarchy and deadlocked against a concurrent exit as soon as tasks lived on more than one core.) The balancer is unchanged.

**Unchanged.** Lock hierarchy, `TASK_CPU_MAP`, the migration primitives, the balancer's own policy and throttle.

**Revisit when:** a workload shows Ready tasks piling on one CPU despite placement — then the balancer's metric (Ready-only) is the next thing to look at.

**Prior wording (for the record).** Future work: "**Work stealing** — not pursued. Push-based balancer remains adequate at current core counts." That sentence described a balancer that, in practice, never moved anything, because nothing it measured was ever imbalanced.

### 2026-10-28 — A plain-spinlock holder is never descheduled (commit 3badd89)

**What changed from the plan.** The hierarchy's deadlock-freedom argument assumed every lock holder makes progress, and nothing enforced it. Syscall handlers run with interrupts on, so the timer could switch away from a task holding a plain `Spinlock`; a CPU then spinning on that lock with interrupts masked — an `IrqSpinlock` holder, which is `handle_spawn` with the target CPU's scheduler lock or any cross-CPU wake in `wake_message_waiters_all_cpus` — could never run the holder. Reachable once spawn-time placement spread tasks over CPUs and the policy upcall really blocked and woke (QEMU, 2026-10-27: init in spawn holding `PER_CPU_SCHEDULER[0]` + `PROCESS_TABLE`, spinning on `FRAME_ALLOCATOR`; virtio-net spinning interrupts-off on `PER_CPU_SCHEDULER[0]`; the allocator's holder preempted and parked Ready on a CPU that would never take a tick). Register dump and disassembly in the hand-off note.

**Decision (approved 2026-10-28).** A per-CPU `PREEMPT_DEPTH`, raised by `Spinlock::lock`/`try_lock` before the acquire attempt (so a waiter is not preemptible either, closing the acquire-then-count window) and lowered by the guard after the release (release first, so a tick between the two sees a free lock and a non-zero count, and simply waits). `on_timer_isr` runs `isr_tick_only` and returns without a switch while the count is non-zero; `on_resched_ipi` declines; `on_voluntary_yield` debug-asserts zero — blocking or yielding with a plain lock held was already forbidden by the Blocking pattern, and this names the invariant where it is relied upon. Live after each arch's `percpu::init_bsp`; every AP initializes its per-CPU block before its first lock. Interrupts stay live, so this is not IrqSpinlock-everywhere (the console freeze of 2026-10-22 rules that out). The verifier's statement: a task holding a kernel spinlock is running.

**Rejected.** Reordering spawn's acquisitions (breaks the hierarchy). Spinning with interrupts enabled in `IrqSpinlock` and masking only on success (closes the cross-CPU shape, not a holder preempted on the spinner's own CPU).

**Found in the same boot, fixed in the same commit.** `handle_register_endpoint` held `CAPABILITY_MANAGER(4)` while taking `IPC_MANAGER(3)` — an upward acquisition against `handle_try_recv_msg` (3 then 4) that froze both CPUs as soon as two services hit the pair concurrently. The capability guard is now scoped before the IPC acquisition. An approximate per-function scan of acquisition order flagged nineteen other sequences; all were verified sequential (guard dropped between), none nested.

**Unchanged.** The hierarchy order and numbering, the ISR `try_lock` discipline, the Blocking pattern, `IrqSpinlock`.

**Prior wording (for the record).** § Lock Ordering carried only "`*` = IrqSpinlock (saves/disables interrupts before acquiring)" and the cross-CPU rule; the holder-progress assumption was implicit in "Why this order."

### 2026-11-04 — The boot context is held until hand-off (boot-smoke regression 2026-10-31 → 11-02)

**What changed from the plan.** The idle task (slot 0) was created `Running` at scheduler init and *is* the boot CPU's `kmain` context. On x86_64 interrupts come on inside `init_hardware_interrupts`, and the PCI scan, AP bring-up, `distribute_tasks_to_aps` and the `kernel_rsp0` pre-set run after that, as the idle task: lowest band, preemptible, re-picked only when nothing else is Ready. Nothing stated that this work must finish before the first task runs; a 100 ms idle slice had hidden it. The 2026-10-29 one-tick idle slice (commit bd32532) shrank the window to 10 ms and the 2026-10-30 policy-registration fix (3886c94) removed the accidental one-second gap in which kmain used to get the CPU back. On the nightly boot-smoke's TCG runner the first tick then handed the CPU to init mid PCI scan; every driver probed an empty device table; scanout-virtio-gpu's no-device fallback yield-spun, so a task was always Ready and the idle task never ran again — no PCI table, no APs, wave never settled. Reproduced on the Mac by duty-cycling QEMU with SIGSTOP/SIGCONT.

**Decision (approved 2026-11-04).** A global `BOOT_CONTEXT_HOLDS_CPU`, true from power-on, cleared by `boot_handoff()` which each architecture's BSP `kmain` calls immediately before entering its idle loop. `on_timer_isr` runs `isr_tick_only` and `on_resched_ipi` declines while it is set, on every CPU (APs' schedulers hold their distributed tasks Ready until hand-off). This is the holder-progress rule one level up: the boot context holds the whole system, and a holder is always running. Companion changes outside this ADR: the x86_64 PCI scan moved before `init_hardware_interrupts` (mechanism-1 config access documented interrupts-quiet all along), and the scanout driver's fallback blocks on its endpoint.

**Rejected.** Keeping interrupts masked across the rest of boot (AP bring-up and the APIC calibration path were designed with the timer live, and aarch64/riscv64 already differ). Reverting the one-tick idle slice (it fixed a measured Dell latency; it only exposed the ordering). Fixing only the yield-spin (the drivers would still have probed an empty table).

**Prior wording (for the record).** § Lock Ordering's holder-progress paragraph covered plain-spinlock holders only; the boot context's ordering requirement was implicit in `kmain`'s comment "Enter idle loop — all scheduling is now interrupt-driven".

### 2026-11-30 — No task leaves a CPU that may still be on its kernel stack, and no pinned task leaves at all (commits 38e2fc8, 802d2e9)

**What changed from the plan.** "Cannot migrate the currently running task" protected the task a CPU had just made current, not the one it had just left. A switch decision is made under the scheduler lock; the CPU moves off the old task's stack only after the guard drops, at the `eret` / `iretq` / `sret`. In that stretch the old task is Ready (or Blocked) and was migratable, and a balancer on another CPU holding both locks could resume it there, with two CPUs on one kernel stack (sandbox review 006, V2). Separately, `remove_task` accepted a Terminated task, which runs its death path on its own stack after `purge_task` cleared `current_task`; once moved, its own CPU's reaper could not find it and its slot was never released (V6). Both were reachable only through `try_load_balance`, which runs from the BSP idle loop: during the boot wave, and wherever the BSP goes idle. Two more gaps in the same path came from the pick and the migration being separate lock holds. Only the pick checked `pinned`, and a picked task can pin itself in `handle_wait_irq` and block before the migration (found reviewing this text). And `remove_task` took `tasks[slot]` without checking the generation, so if the picked task was reaped in between and its global slot claimed for a new task on the same CPU, the new task would have moved.

**Decision (approved 2026-11-30).** A per-scheduler `leaving` record, set by `schedule()`, cleared by `note_entry()` at the CPU's next entry, refused by `remove_task` (`ScheduleError::StillOnCpu`) and skipped by `pick_migratable_task`; the Terminated refusal; the pinned refusal, in the same predicate; `SchedulerEntry`, which makes each decision consume a clear; `remove_task` generation-checked. The masking precondition is now stated (§ Constraints), debug-asserted on the yield path, carried in the scheduling rules and the new-architecture checklist, and its sites, with the one clear in each entry point, pinned by `make check-sched-entries`. No new lock, no change to the hierarchy, no architecture code: the trampolines' masks (2026-04) and `arch::interrupts_enabled` predate this change, and the checklist step is a comment.

**Rejected.** A per-task `on_cpu` flag cleared by each architecture after its stack switch (Linux's `on_cpu`): exact, so it would also let a CPU running two alternating tasks shed one, but it needs the outgoing task's address in every exit stub and a new cross-CPU Release/Acquire pair to prove. Traded for the two-task case (§ Constraints, Cost), which is accepted until that bullet's Revisit-when trigger. Holding the scheduler lock across the stack switch (a raw unlock in each exit path, by a context other than the acquirer). Reusing `pinned` for a tick, or comparing a last-ran tick (implicit state). Setting `leaving` only when it is empty: it guards against two decisions on one clear but turns a missed clear into a stale record that leaves the real outgoing task unprotected; the token rules out both. A token that owns the lock guard (`note_entry` takes it, the decision releases it), which would also put one clear per lock hold into the type and bind the token to its scheduler: one lock hold per entry would still be the entry points' structure, the property that matters, so the gain did not pay for reshaping all three entry points and the host tests.

**Unchanged.** The lock hierarchy, `migrate_task`'s ascending lock order, the balancer's policy and threshold.

**Prior wording (for the record).** § Constraints: "**Cannot migrate the currently running task.** The task must be Ready or Blocked." § Migration candidate selection: "`pick_migratable_task()` returns the first Ready non-idle task. This is deliberately simple — with 32 task slots and a 1-task-per-second migration rate, optimal selection doesn't matter. What matters is not migrating the wrong thing (idle, running, blocked)."

### 2026-12-09 — `Suspended` removed from the task states (with the code change)

**What changed from the plan.** § Task Migration › Constraints and § Load metric named a `Suspended` state. `TaskState::Suspended` came with the first commit's scheduler skeleton ("suspended by debugger/management") and nothing in the kernel ever put a task in it, so every mention was a match arm for a state no task could be in. It is removed, with the two block reasons that had no user either (`DebuggerWait`, `SyncWait`). `TimerWait` has no user yet and stays, because [ADR-011](011-graphics-architecture-and-scaling.md) names it as the hook for the sleep syscall. A state with no transition into it is surface a proof has to carry for nothing.

**A suspend is still planned, and this was not its shape.** [ADR-006](006-policy-service.md) and [ADR-007](007-capability-revocation-and-telemetry.md) list "suspend" among the responses to an anomaly report, between revoking a capability and terminating. That mechanism has to hold a task whatever it was doing and put it back exactly there: a task suspended while Blocked must keep its block reason, an event that arrives meanwhile must not make it runnable and must not be lost, and a task Running on another CPU has to be brought off it first. The removed variant recorded none of that (its transitions were "Suspended → Ready or Blocked" with nothing saying which). The channel quiesce park (`arm_quiesce`, `ChannelQuiesceWait`) is the existing pattern for the kernel holding a task from outside. **Revisit when:** the policy service gains an anomaly response that suspends (ADR-006 `should_handle_anomaly`), or a debugger design needs to hold a task.

**Unchanged.** Every refusal in § Constraints: `migration_refusal` accepts exactly the states it accepted in practice, Ready and Blocked.

**Prior wording (for the record).** § Constraints: "The task must be Ready, Blocked or Suspended, and none of the four a CPU may be executing on". § Load metric: "Terminated/Suspended tasks — dead weight".

### 2026-12-09 — A new task is `Created` until its spawner admits it (with the code change)

**What changed from the plan.** A task used to be Ready, queued and counted runnable from the moment `create_isr_task` returned, so it was also a migration candidate from that moment. [ADR-018](018-init-process-and-boot-manifest.md) § 5 now has the loader place it in `TaskState::Created`, and the spawner makes it Ready with `Scheduler::admit` only after the process has its Principal and grants, or removes it with `Scheduler::discard_created`. § Task Migration › Constraints gains the bullet that keeps such a task on the CPU it was placed on: admission and discard each take that one scheduler lock, and a task that could move between the placement and the admission would have to be found again first. § Load metric names the state among those the count excludes, so a task waiting for admission does not make its CPU look busier to the balancer. Spawn-time placement counts `TASK_CPU_MAP` entries, which is written when the task is placed, so a second spawn in the same window still sees the first.

**Unchanged.** The lock hierarchy, and every other refusal in § Constraints.

**Prior wording (for the record).** § Constraints had no Created bullet. § Load metric: "Terminated tasks — dead weight". § Migration candidate selection: "not the idle task, the current task, `leaving`, a Terminated task or a pinned one". § Verification had no sentence on creation, admission and discard (these last two were completed in a follow-up commit the same day).

### 2026-12-09 — Spawn takes the scheduler lock alone, after the process is built (with the code change)

**What changed from the plan.** The 2026-10-27 entry above records the spawn path's lock order as "one level-1 lock, taken first, PROCESS_TABLE and FRAME_ALLOCATOR after it", the fix for a first cut that took a second scheduler lock under the level-7/8 locks and deadlocked. That order respected the hierarchy and had two costs. The scheduler lock is an `IrqSpinlock`, so the home CPU ran with interrupts masked for the whole load: the hash over the binary, the signature verification, every frame allocation and mapping. And it made `SYS_SPAWN` a level-1 holder spinning on plain level-7/8 locks with interrupts off, the shape the 2026-10-28 entry had to make safe. The loader is now three steps and `SYS_SPAWN` takes them under three separate scopes: `loader::verify_image` with no lock held; `loader::build_process` under PROCESS_TABLE → FRAME_ALLOCATOR; and, with both released, `loader::place_task` under the home CPU's scheduler lock alone, held for a slot claim and one insert. The home CPU is picked between the last two, with no lock held, so the counts it reads are as fresh as the placement allows. Nothing can run the process between the build and the placement, because it has no task until `place_task` creates one, and that task is `Created` (the entry above) until its admission. Init's creation at boot takes the same three steps under the scheduler lock the boot path already holds, a downward nesting on a single-threaded path.

**Why the 2026-10-27 inversion does not return.** That deadlock needed a scheduler lock requested while PROCESS_TABLE or FRAME_ALLOCATOR was held. `SYS_SPAWN` now requests a scheduler lock only with both released, on success and on every failure: a placement that fails drops the scheduler lock before the level-7/8 pair is retaken to free the process. No hierarchy lock is held together with a scheduler lock anywhere on the `SYS_SPAWN` path.

**Unchanged.** The lock hierarchy, the rule spawn-time placement picks by (fewest homed tasks), `TASK_CPU_MAP`, the `Created` state and its admission, and the 2026-10-28 rule that a plain-spinlock holder is never descheduled, which every other `IrqSpinlock` holder that takes a plain lock still relies on.

**Prior wording (for the record).** The 2026-10-27 entry: "`SYS_SPAWN` now picks the online CPU with the fewest tasks (`tasks_per_cpu` over `TASK_CPU_MAP`) before taking any lock and creates the task directly on that CPU's scheduler — one level-1 lock, taken first, PROCESS_TABLE and FRAME_ALLOCATOR after it — then kicks the target if idle." That entry is left as written: it describes the code from 2026-10-27 until this change.

### 2026-12-14 — The pin is `CpuAffinity::Pinned`, not a bool (commit 3c96762)

**What changed.** § Task Migration › Constraints named the field `Task::pinned`. Commit 3c96762 replaced that `bool` with `Task::affinity`, a `CpuAffinity` that is `Migratable` or `Pinned`, matched without a wildcard arm in `migration_refusal`. The Constraints bullet now names the field and the variant.

**Unchanged.** The rule: `handle_wait_irq` pins, nothing unpins, and `remove_task` refuses a pinned task in the same predicate as the stack cases. The 2026-11-30 entry above describes the decision and is left as written.

**Prior wording (for the record).** "`handle_wait_irq` pins the calling task to its CPU (IRQ affinity, `Task::pinned`), and nothing unpins it."

### 2026-12-15 — A task preempted in kernel mode is held on its CPU (with the code change)

**Trigger.** The memory-core review of 2026-11-24, findings M4 and M6 (issues #32 and #34). On x86_64 the syscall stub enabled interrupts before the handler read which scheduler was local. A tick in that gap left the task Ready, preempted in kernel mode; the balancer could move it, and it then locked the first CPU's scheduler and dispatched its syscall as that CPU's current task: another process's identity and page-table root. `preempt_disable` had the same shape (read the CPU index, then increment that CPU's count), and so did every other per-CPU read made with interrupts on.

**What changed.** § Task Migration › Constraints gains the kernel-mode bullet and its cost. `Task::kernel_hold` (`KernelHold::{Clear, Held}`) is set when the timer switches away from a task interrupted in kernel mode and released at the task's next arrival from user mode. `on_timer_isr` takes the interrupted mode from the architecture. The three architectures' copies of the syscall-entry caller lookup became `Scheduler::syscall_caller`, and x86_64's syscall stub no longer enables interrupts: the handler does, after the lookup. § Access Pattern Migration says so.

**Unchanged.** A voluntary switch sets no hold, so a task that only ever blocks or yields migrates as before. The pin, the `Created` refusal and the `leaving` rule are as they were; `leaving` protects the stretch between a switch decision and its stack switch, which is a different window from this one.

**Not chosen.** Releasing the hold as soon as the task runs again would close the same two issues and leave a task that later blocks in the same syscall movable. The rule as decided is "until it returns to user mode", which does not depend on every voluntary switch re-deriving its per-CPU state. Holding every task that is in the kernel would also hold every blocked task, and services are blocked nearly all the time.

**Evidence.** Seven host tests on the hold, and the scheduler model test, which now carries each task's mode and fails with the refusal removed (seed 1, step 343). No ring-3 reproduction: the window was a few instructions wide.

**Prior state (for the record).** A Ready task was migratable whatever its saved context, and the x86_64 syscall stub read: "Interrupts are enabled (sti) after the kernel stack switch so the handler is preemptible by the timer ISR."

### 2026-12-15 — IPC send wakes every receiver; `find_highest_priority_receiver` removed (with the code change)

**What changed.** `Scheduler::find_highest_priority_receiver` is removed. The 2026-04-05 entry above kept it as "the per-scheduler receiver-lookup primitive", but nothing called it after the send path moved to `ShardedIpcManager`: the send path wakes every task blocked on the endpoint, on every online CPU (`wake_message_waiters_all_cpus`), and no path selects a highest-priority receiver. § IPC send now describes that path. The wake takes each scheduler lock with a plain `lock()`, where the old pseudocode used `try_lock()` and skipped a contended CPU. § IPC helper functions named six helpers that no longer exist; it now names the two task-keyed wakes, `wake_task_on_cpu` and `wake_child_waiter`, and points the endpoint-keyed one to § IPC send.

**Unchanged.** One scheduler lock at a time, never two.

**Prior wording (for the record).** § IPC helper functions: "IPC helpers (`ipc_send_and_notify`, `sync_ipc_send/recv/call/reply`, `dispatch_interrupt`) need to wake or block tasks that may reside on any CPU. Rather than scanning all schedulers or hardcoding CPU 0, these use a lock-free task→CPU lookup (see "Cross-CPU Task Wake" below) to acquire the correct CPU's scheduler directly." § IPC send: cross-CPU receiver search: "`ipc_send_and_notify()` is a special case — it must find the highest-priority receiver blocked on an endpoint, across all CPUs. This requires scanning all schedulers:", then a loop over `0..MAX_CPUS` taking each `PER_CPU_SCHEDULER[cpu].try_lock()` and calling `sched.find_highest_priority_receiver(endpoint)`, then "Each lock is acquired and released independently (never two held simultaneously). If a lock is contended, that CPU is skipped — the message stays queued and will be picked up by the next recv."

### 2026-12-15 — `block_local_task` removed; a blocking site holds the scheduler lock across its re-check (with the code change)

**What changed.** `block_local_task` is removed from `src/lib.rs`, and the code sample in § Wake and block primitives no longer shows it. It took the calling CPU's scheduler lock, blocked the task and released the lock, so its caller could not re-check the condition it was waiting for under that lock: a wake published between the caller's check and the block was lost. Its last caller, the policy upcall, became a block under the held lock with its decision slot re-checked first in commit 3badd89 (2026-10-27). § Wake and block primitives now says why blocking has no helper and names the sites that re-check.

**Unchanged.** A task blocks only itself, on its own CPU's scheduler. `wake_task_on_cpu` and `TASK_CPU_MAP`.

**Prior wording (for the record).** § Wake and block primitives, after `wake_task_on_cpu` in the code sample: `pub fn block_local_task(task_id: TaskId, reason: BlockReason) -> bool { let mut guard = local_scheduler().lock();  // Always the calling CPU` / `guard.as_mut()?.block_task(task_id, reason).is_ok() }`, then "All IPC helpers, ISR dispatch, and diagnostics use these instead of hardcoded `PER_CPU_SCHEDULER[0]`. This is what makes task migration transparent to the rest of the kernel: wake a task by ID and the infrastructure finds it."

### 2026-12-21 — A block is taken through `lock_local_to_block`; three checks run in every build (with the code change)

**What changed.** (1) `Scheduler::block_task` carried a `debug_assert!` that interrupts were off. It ran in no boot (every boot image is a release build), and it could not have caught a blocking site that forgot its mask in any build: it ran under the scheduler lock, where interrupts are always off. The check now runs before the lock is taken, in `scheduler::lock_local_to_block()`, which halts through `BrokenSwitch::BlockUnmasked`; `Scheduler::block_task` is private and reached through the `BlockingHold` that function returns. The four blocking sites in the syscall dispatcher and the policy upcall use it. (2) `on_voluntary_yield`'s `debug_assert!` that no plain spinlock is held (§ Divergence 2026-10-28) is a check in every build that halts through `BrokenSwitch::YieldHoldingSpinlock`. (3) `on_voluntary_yield`'s `debug_assert!` that interrupts are masked (§ Task Migration, the masking bullet) is a check in every build that halts through `BrokenSwitch::YieldUnmasked`. The bullet kept it debug-only on the ground that "a release-build assert would be a panic in kernel code". A halt with a report is not a panic: it is the answer ADR-040 § 4 gives for a broken kernel invariant, and the scheduler already gave it for a task it could not resume.

**Unchanged.** A task blocks only itself, on its own CPU's scheduler, and the site holds the scheduler lock across its re-check. The lock hierarchy.

**Prior wording (for the record).** § Wake and block primitives, last paragraph: "Blocking needs no lookup and has no helper. A task blocks only itself, so the blocking site takes the calling CPU's scheduler lock (`local_scheduler()`) and calls `Scheduler::block_task` under it." and, closing it, "A helper that took and released the lock itself would leave its caller no way to make that re-check." § Task Migration, the masking bullet: "`on_voluntary_yield` checks this with a `debug_assert!`, so debug builds only: a release build relies on the trampoline, and a release-build assert would be a panic in kernel code."

### 2026-12-23 — Each scheduler entry checks the stack it runs on (with the code change)

**What changed from the plan.** The 2026-11-30 entry rested the `leaving` clear on interrupts being masked from each decision to its stack switch, a property of every path into the scheduler that could be audited but not proved. Review found that masking also protected two things the ADR did not name: the saved-context write and the switch decision itself. Each entry now checks that its frame lies on the stack of the task the scheduler records the CPU as running, and changes no scheduler state when it does not. `current_task: Option<TaskId>` became `on_cpu: OnCpu` with a `Dying` variant. That gives the check a stack on the death path and gives the terminal switch something to record. Masking is narrowed to the arch exit path, which the check does not cover. The token alone never gave one switch per entry: two checks before any use give two tokens, and the old text left that to how the entry points were written. Nor did it guard the writes that are not decisions. `isr_tick_only` took no token, so a switch followed by a tick-only call could store the old task's frame as the new task's context. Every consumer now takes a token and opens with the `leaving` test. Each CPU's idle task also moved off the bootloader's stack onto a kernel-heap stack, so every stack the scheduler records has one source.

**Decision (approved 2026-11-30; revisions approved through 2026-12-23).**
- The check, with `SchedulerEntry` as its token, consumed by every method that writes on its strength. Each opens by testing that `leaving` is `None`: one switch per entry and no write after it, whatever the order of checks. The token carries its frame and its scheduler's CPU index.
- `OnCpu::Dying`; `leaving` recorded by the terminal switch and cleared by `reap_slot`.
- Each CPU moves its boot context onto a `KERNEL_STACK_SIZE` kernel-heap idle stack immediately before its first interrupt enable.
- Refusals counted. At the interrupt entries an isolated one continues and a run of `MAX_CONSECUTIVE_OFF_STACK` halts with a report; a refused yield halts at once.
- The `note_entry` pin of `make check-sched-entries` retired; the caller pin kept for exit-path reentrancy and lock self-deadlock.
- The predicate proved (C-24).

No new lock: the counters live in the `Scheduler`, under the lock the check holds.

**Rejected.**
- **A zero-sized `IrqsMasked` proof type required by the entry points.** It would be built only by an `unsafe` assumption at each trap entry or by the trampoline's masking call. That moves the audit into `SAFETY:` comments rather than removing it, and a misplaced assumption in an NMI handler compiles.
- **Halting on the first refusal at the interrupt entries.** That turns a transient into a dead CPU.
- **Logging once with no bound.** A persistent mismatch would leave a silent dead CPU.
- **One refusal rule for all three entries.** Continuing after a refused yield returns into a caller that has already changed state (a spurious return from a blocking call; a terminal yield that returns), and a yield refusal is never transient.
- **Keeping `current_task: None` on the death path and searching for a Terminated task whose stack holds the frame.** A scan, and implicit state.
- **Retiring the caller pin now.** The exit path still depends on masking.
- **Keeping the `note_entry` pin and the old caveat instead of the `leaving` refusal.** The pin is a lint over call sites. The refusal is one comparison at each consumer, and it holds however an entry point is written.
- **The `leaving` test at the decision only.** A switch followed by a non-deciding write stored the old task's frame as the new task's context.
- **Recording each CPU's bootloader stack in place.** This could be done exactly, with an entry stub, by the Limine protocol's "top of a stack", or by an allowance constant over an unmeasured frame size. Either way bootloader-reclaimable memory is pinned for the kernel's lifetime, and stack bounds have two sources.

**Unchanged.** The lock hierarchy, the migration refusals and their errors, and the two-task liveness cost: only a per-task `on_cpu` flag cleared by each exit path would fix that, and it would not replace this check, which protections 2 and 3 still need.

**Prior wording (for the record; full text at f0b073d).**
- § Constraints, the masking bullet: "**No scheduler entry between a switch decision and its stack switch.** The clear at the next entry is sound only because interrupts are masked from the decision to the stack switch".
- The one-clear bullet: "The type does not stop an entry from calling `note_entry` twice, which would clear the record of a decision whose stack switch has not happened, and it does not tie a token to one scheduler or to one lock hold. Those are kept by how the three entry points (`on_timer_isr`, `on_resched_ipi`, `on_voluntary_yield`) are written".
- The Terminated bullet: "`leaving` never names it (its terminal switch has no current task to record), so this refusal is the only protection that stack has".
- The `leaving` sentence: "the CPU's next scheduler entry clears it, first thing under the lock, because that entry runs on the stack of the task it resumed".
