<!--
doc_type: implementation_reference
owns: src/scheduler/
auto_refresh: required
last_synced_to_code: 2026-12-23
authoritative_for: scheduler internals, task lifecycle, time slicing, priority bands, blocking primitives, IPC integration with the scheduler
-->

# CambiOS Preemptive SMP Scheduler

> **Implementation reference.** This document describes what is currently in `src/scheduler/`. It is auto-refreshed when scheduler code changes (see `CLAUDE.md` § "Post-Change Review Protocol", Step 8). For the *decisions* behind the SMP architecture, see [ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md).

## Overview

The CambiOS scheduler is a **per-CPU, preemptive, priority-band scheduler** with SMP task migration and load balancing. Each CPU runs its own independent scheduler instance — no global lock on the hot path. Tasks are assigned to a "home CPU" and can be migrated between CPUs by the load balancer or by IRQ affinity. Scheduling is O(1) within each CPU via per-priority-band ready queues.

The scheduler is wired to two context-switch paths:
1. **ISR-driven preemption** — the timer ISR saves the current task's full register state and restores the next task's, every 10ms
2. **Voluntary yield** (`yield_save_and_switch`) — syscall handlers (`SYS_EXIT`, `SYS_YIELD`, `SYS_RECV_MSG`, `SYS_WAIT_IRQ`) build a synthetic exception frame on the kernel stack and call into the scheduler

Both paths use the same `SavedContext` layout. From the scheduler's point of view, ISR preemption and voluntary yield are interchangeable — both deliver an `(old_rsp, new_sp)` swap with the new task's `ContextSwitchHint` (kernel stack top, page table root, global task slot). The one hint builder, `switch_hint_for_current`, is also where the outgoing task's FP/SIMD state is saved, inside the scheduler's critical section (`arch::fp_switch_out`, [ADR-041](../../docs/adr/041-user-fp-simd-register-state.md) § 3); the architecture restores the incoming task's state where it applies the hint. The `SavedContext` frame itself stays general-purpose-register-only on every architecture.

## Architecture

The scheduler subsystem is four files:

| File | Responsibility |
|---|---|
| `task.rs` | `Task`, `TaskState`, `Priority`, `BlockReason`, `ScheduleError` |
| `timer.rs` | `Timer`, `TimerConfig`, `TimerState`, global `TICK_COUNT` atomic |
| `entry.rs` | The entry check's bookkeeping: `KernelStack`, `OnCpu`, `EntryState`, `SchedulerEntry`, `OffStack`. No lock, no hardware access, no `unsafe`; the proof crate `verification/scheduler-proofs` includes this file as the kernel compiles it (§ The Entry Check) |
| `mod.rs` | `Scheduler`, ready queues, `on_timer_isr()`, `on_resched_ipi()`, `on_voluntary_yield()`, blocking/wake, migration |

### Key types (`task.rs`)

- **`TaskId`** — a global slot index packed with a reuse generation (`slot` in the low 32 bits, `generation` in the high 32, mirroring `ProcessId`). Lookups are generation-validated, so a stale id whose slot was reclaimed resolves to `None` rather than the new occupant (ADR-034 Phase B). The slot is the array index into the per-CPU task array, but the slot *namespace* is global and arbitrated by the lock-free `TASK_SLOT_BITMAP` allocator in `lib.rs` (`claim_task_slot` / `release_task_slot`, ADR-034 Residual Risk closure) — a slot is claimed before any per-CPU insert, so two CPUs spawning concurrently can never get the same slot
- **`TaskState`** — five-state enum: `Created`, `Ready`, `Running`, `Blocked(BlockReason)`, `Terminated`. The field is private: `Task::state()` reads it, `Task::transition_to()` is the one checked write (invariant 7), and `Task::block_reason()` and `Task::is_blocked()` read the reason out of the state. A spawned task is constructed `Created` and is not runnable until its spawner admits it (§ Creation and admission)
- **`Priority(pub u8)`** — 0–255, with named constants `IDLE=0`, `LOW=64`, `NORMAL=128`, `HIGH=192`, `CRITICAL=255`
- **`BlockReason`** — why a task is `Blocked`: `MessageWait(EndpointId)`, `IoWait(irq)`, `TimerWait(ms)`, `ChildWait(child_slot)` (a parent in `SYS_WAIT_TASK`, carrying the awaited child's slot for selective wake — ADR-034 Phase B), etc.
- **`Task`** — full metadata: state, priority, time slice, kernel stack top, `page_table_root` (what the architecture loads into CR3, TTBR0_EL1 or satp), `home_cpu`, `affinity` (`CpuAffinity::Migratable` or `Pinned`), `parent_task` (for `WaitTask`), `exit_code`, `saved_sp` (pointer to `SavedContext` on this task's kernel stack). The task record holds no register state: a task's registers are the `SavedContext` its `saved_sp` points at, and a switch is a swap of that pointer. The separate `CpuContext` and the `context_switch` routines that used it had no caller and were removed (2026-12-10)

### Per-CPU schedulers

`Scheduler` is **not** a global. It is held per-CPU in:

```rust
pub static PER_CPU_SCHEDULER: [IrqSpinlock<Option<Box<Scheduler>>>; MAX_CPUS]
```

Helpers in `lib.rs` resolve the calling CPU's scheduler via the per-CPU data pointer (GS base on x86_64, TPIDR_EL1 on AArch64, `tp` on RISC-V):

- `local_scheduler()` — returns the calling CPU's `IrqSpinlock`
- `local_timer()` — returns the calling CPU's timer

The lock hierarchy puts `PER_CPU_SCHEDULER` at position 1 (innermost), so it must be acquired before any other system lock. See `.claude/rules/locks.md` for the full hierarchy.

### `Scheduler` struct (`mod.rs`)

```rust
pub struct Scheduler {
    tasks: Vec<Option<Task>>,                           // MAX_TASKS slots
    ready_queues: [VecDeque<TaskId>; NUM_PRIORITY_BANDS], // 4 bands
    task_count: usize,
    runnable_count: usize,                              // Ready + Running, excluding idle
    entry_state: EntryState,                            // which kernel stack this CPU is on (entry.rs)
    total_ticks: u64,
    state: SchedulerState,
}
```

`entry_state` records `on_cpu` (the task whose kernel stack the CPU is on: its current task, or a purged one still on its death path), `leaving` (the task the last switch decision left) and the counts of entries refused. `Scheduler::on_cpu()`, `current_task()`, `leaving()` and `off_stack_entries()` read it (§ The Entry Check). The scheduler has no separate current-task field: the current task is the one `OnCpu::Task` names, and `current_task()` is `None` before `init` and while a dying task holds the CPU.

The task array and ready queues are heap-allocated (`Vec<Option<Task>>` and `[VecDeque<TaskId>; 4]`). Only ~128 bytes of `Scheduler` metadata sits on the stack — safe for the 256 KB boot stack even at `MAX_TASKS = 256`.

## Constants

```rust
pub const MAX_TASKS: usize = 256;            // Per-CPU task pool size
const NUM_PRIORITY_BANDS: usize = 4;         // Ready queue bands
const MAX_CPUS: usize = 256;                 // Per-CPU scheduler array size
const DEFAULT_TIME_SLICE_TICKS: u32 = 10;    // Ticks per quantum (100 ms at 100 Hz)
const IDLE_TIME_SLICE_TICKS: u32 = 1;        // The idle task re-evaluates every tick
pub const MAX_CONSECUTIVE_OFF_STACK: u32 = 8; // Refused interrupt entries in a row before the CPU halts (entry.rs)
```

The 256-task limit is per-CPU, not global. With `MAX_CPUS = 256`, the system supports up to 65,536 tasks total across all CPUs in principle.

## Priority Bands

Priorities map to one of four bands via integer division:

```rust
fn priority_to_band(p: Priority) -> usize {
    (p.0 as usize / 64).min(NUM_PRIORITY_BANDS - 1)
}
```

| Band | Priority range | Task class |
|---|---|---|
| 0 | 0–63 | IDLE (idle task only, in practice) |
| 1 | 64–127 | LOW |
| 2 | 128–191 | NORMAL (default for new tasks) |
| 3 | 192–255 | HIGH + CRITICAL |

Each band has its own `VecDeque<TaskId>` ready queue. The scheduler picks the next task by checking bands from highest to lowest and popping the first non-empty queue. Within a band, scheduling is round-robin (FIFO).

Queue entries are cleaned lazily: a task that blocks, dies or is moved to another CPU keeps its entry until a pop reaches it, and the pop discards an entry whose task is no longer Ready. An entry stands for the exact task that was enqueued, slot and generation. One that outlives its task (the slot reaped and claimed again on the same CPU before the pop) is dropped without touching the slot's new occupant; matching by slot alone would return an id no lookup resolves and make it the current task.

## Time Slicing

The default time slice is **10 ticks (100ms at 100 Hz)** per task. Each timer tick decrements `time_remaining` on the running task. When it reaches zero, `time_slice_expired()` returns true and the next call to `schedule()` rotates to a new task. The idle task's slice is **1 tick**: idle is the absence of work, so a Ready task that reaches an idle CPU without a successful reschedule kick (the kick is declined while the idle loop holds a plain spinlock) is picked up at the next tick rather than after a full quantum.

The current time slice is reset to `time_slice` whenever a task is scheduled to run, including after a yield or wake.

## ISR-Driven Context Switch (Preemptive)

The portable hot path is `on_timer_isr()` in `mod.rs`:

```
Timer interrupt fires (vector 32 on x86_64, PPI 30 on AArch64)
    │
    ▼
arch-specific ASM stub: save all registers into SavedContext on the kernel stack
    │   (aarch64: every IRQ arrives here; timer_isr_inner acknowledges first and classifies
    │    the INTID: only PPI 30 continues below, a spurious ID returns at once, any other
    │    ID is disabled and completed)
    │
    ▼
on_timer_isr(current_sp, interrupted) → (new_sp, Option<ContextSwitchHint>)
    ├── local_timer().try_lock() → tick global TICK_COUNT
    ├── local_scheduler().try_lock()
    │       ├── timer_entry(current_sp, interrupted, tick) → Result<sp, InterruptEntryStop>
    │       │       ├── note_entry(current_sp) → SchedulerEntry, and `leaving` cleared; or
    │       │       │   OffStack: the frame is not on the stack of the task `on_cpu` names,
    │       │       │   and nothing below runs (The Entry Check, below)
    │       │       ├── wake_irq_waiters(0) → wake any IoWait(0) tasks (timer-blocked)
    │       │       └── isr_tick_and_schedule(entry, interrupted) → Result<sp, BrokenSwitch>
    │       │               (isr_tick_only for TickKind::AccountOnly: no decision)
    │       │               ├── decrement current task's time_remaining
    │       │               ├── if time_slice_expired: schedule(entry)
    │       │               └── return either current_sp (no switch) or next task's saved_sp,
    │       │                   or BrokenSwitch if that task cannot be resumed (below)
    │       └── switch_hint_for_current (lock still held):
    │               ├── arch::fp_switch_out(next slot): save the outgoing task's FP/SIMD
    │               │   state into its area, owner = next slot (ADR-041 § 3; aarch64 only today)
    │               └── build ContextSwitchHint from new task's kernel_stack_top + page_table_root + slot
    │
    ▼
arch-specific ASM stub:
    ├── fp_switch_in(hint.task_slot): restore the incoming task's FP/SIMD state (aarch64)
    ├── set_kernel_stack(top), on every switch: TSS.RSP0 on x86_64, the per-CPU kernel
    │   stack on riscv64, on aarch64 the per-CPU record the EL0-return frame check reads
    │   (for the idle task, the top of its CPU's idle stack)
    ├── if hint.page_table_root != 0 and != current: write CR3 / TTBR0_EL1 + TLB shootdown
    ├── EOI to APIC / GIC
    ├── restore registers from new SavedContext
    └── iretq / eret → resume new task (aarch64: a return to EL0 first checks that the FP owner is the resumed slot
        and that the frame sits at the top of the kernel stack the hint named)
```

**FP/SIMD state at the switch ([ADR-041](../../docs/adr/041-user-fp-simd-register-state.md)).** The kernel holds no FP/SIMD state (soft-float targets; on aarch64 `make check-aarch64-fpsimd` checks the binary), so a task's vector registers are untouched from the moment it leaves the CPU until the kernel switches to another task, and the state is saved at a task switch only, never on a trap that returns to the same task. The save runs *inside* the scheduler's critical section, from `switch_hint_for_current`, because the guard is a local that drops when the entry point returns: a save at hint application would run after the drop, and another CPU could by then have taken both locks, migrated the outgoing task (it is Ready) and restored from an area not yet written. The restore of the incoming task runs after the drop, where the architecture applies the hint: the scheduler marked it Running under the lock, no other CPU migrates a Running task, and its slot is not released while it is Running. Areas are indexed by global task slot (`arch::aarch64::fpsimd::USER_FP_STATE`, `[FpSlot; MAX_TASKS]`); `claim_task_slot` writes the reset image and `release_task_slot` zeroes the area (`arch::fp_state_reset`). On aarch64 every return to EL0 checks `PerCpu.fp_owner_slot` (written by `fp_switch_out`) against `PerCpu.current_task_id` (written by `fp_switch_in`) and halts with a report on a mismatch: a switch path that skipped either half. It then checks that the frame being resumed sits 288 bytes below `PerCpu.kernel_stack_top`, which `set_kernel_stack` records from the same hint on every switch (for idle, the top of its CPU's idle stack: idle's frames are never EL0, so the check never compares against it), and halts on a mismatch: a frame the switch did not name, which the owner check cannot see because both of its fields come from the hint. An EL0 frame is always at that spot: the loader builds the first one there, every `eret` to EL0 leaves `SP_EL1` at the top of the frame it restored, and the entry stubs build the next frame from that `SP_EL1`. x86_64 and riscv64 keep ring 3 / U-mode off the FP units and their `fp_switch_out` / `fp_state_reset` are no-ops until their areas land (ADR-041 § 4).

`try_lock()` (rather than `lock()`) on both the timer and scheduler is essential: the ISR may preempt code that already holds those locks, and a blocking `lock()` would deadlock the CPU. If a `try_lock` fails the ISR skips that tick — the next one is 10 ms away.

**A schedule decision always comes with its frame.** `isr_tick_and_schedule`, `isr_kick` and `voluntary_yield` turn the task `schedule()` made current into the frame to resume through one helper, `frame_of_scheduled`. When that task cannot be resumed (`schedule()` failed, it has no record, or it has no saved frame) they return `Err(BrokenSwitch)`, never the interrupted frame: by then `on_cpu` names the other task and the interrupted task is Ready and queued, so resuming its frame would run it under the other task's records, and with no hint built nothing in the architecture could notice. Each case is a broken invariant (idle is always Ready or Running; a scheduled task always has a record and a frame). The three entry points report it and halt the CPU once their scheduler guard has dropped (`broken_switch_halt`, the ADR-040 § 4 decision for a broken kernel invariant): a CPU halted holding its scheduler lock would leave every other CPU's wake path spinning on it with no report. A consequence the architectures rely on: when an entry point returns a frame other than the interrupted one, it also returns a hint.

**Preemption and plain spinlocks.** Before `isr_tick_and_schedule`, the ISR asks `crate::preemption_held()`: whether the interrupted context on this CPU holds a plain `Spinlock` (`PREEMPT_DEPTH[cpu]` non-zero; `Spinlock::lock`/`try_lock` raise it before acquiring, the guard lowers it after releasing). If so the ISR asks `timer_entry` for `TickKind::AccountOnly`, which runs `isr_tick_only` — count the tick, record the context pointer, charge the slice — and returns without a switch; `on_resched_ipi` likewise declines to kick. The holder keeps the CPU until it releases, and an expired slice is collected at the first tick after that. This is what makes the lock hierarchy's deadlock-freedom argument hold: a holder is always running. Without it (2026-10-27) a task preempted while holding `FRAME_ALLOCATOR` sat Ready on a CPU whose current task was spinning with interrupts masked on another CPU's scheduler lock, while that CPU's spawn path spun on the allocator — three parties, none able to move. `IrqSpinlock` holders need no count: their interrupts are off. `on_voluntary_yield` checks on every call, in every build, that the count is zero, and halts the CPU through `BrokenSwitch::YieldHoldingSpinlock` when it is not. That halt leaves the spinlock held, so every CPU that later waits for it spins; if the lock is a console's, that console's copy of the report is dropped.

**Boot hand-off.** The same check also asks `crate::boot_context_holds_cpu()`, a global flag that is true from power-on until the boot CPU's `kmain` calls `boot_handoff()` at the door of its idle loop (x86_64/aarch64 `microkernel_loop`, the riscv64 `wfi` loop). The boot context *is* the idle task — slot 0, band 0, one-tick slice — and on x86_64 interrupts come on inside `init_hardware_interrupts`, before AP bring-up, task distribution and the `kernel_rsp0` pre-set. Until hand-off every CPU's timer and reschedule ISR account the tick and switch nothing. Without it (boot-smoke CI 2026-10-31 → 11-02, a slow TCG runner) the first tick handed the CPU to init while kmain was still scanning PCI; the drivers probed an empty device table, scanout-virtio-gpu's no-device fallback yield-spun, so a task was always Ready and the idle task never ran again — no PCI table, no APs, wave never settled. The 1-tick idle slice made the window 10 ms instead of 100 ms, and the policy-service registration fix removed the accidental 1 s gap that had been letting kmain finish. Reproduced locally by duty-cycling QEMU with SIGSTOP/SIGCONT.

## The Entry Check

Every scheduler entry is handed the address of the frame the trap or the yield trampoline just pushed, which is where the CPU's stack pointer is. The scheduler records which task's kernel stack it takes the CPU to be on, and compares the two before it changes anything ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration). The record is `OnCpu`, in `entry.rs`:

| `OnCpu` | Meaning |
|---|---|
| `NoTask` | A scheduler before `init`. Every entry is refused. |
| `Task(id)` | The current task. For the idle task, on its CPU's idle stack. |
| `Dying(id)` | A task `purge_task` removed, still running its death path on its own kernel stack. It is not the current task: no tick is accounted to it and nothing re-queues it. The CPU is on its stack until its terminal switch. |

`note_entry(frame)` returns a `SchedulerEntry` when `frame` lies in that task's kernel stack, and only then clears `leaving`. Otherwise it returns `OffStack`, and nothing has changed but two refusal counts: no IRQ-waiter wake, no tick accounting, no saved-context write, no decision. Each entry point calls it first under the lock, through `timer_entry`, `kick_entry` or `yield_entry`. Those three methods are the entry points' work under the lock, kept as methods so host tests drive the same code the interrupt paths run.

**The token.** `SchedulerEntry` has private fields and is neither Clone nor Copy. It carries the frame it checked and its scheduler's CPU index. Every method that writes scheduler state on the strength of the check takes one and reads the frame from it: `isr_tick_only`, `isr_tick_and_schedule`, `isr_kick`, `voluntary_yield` and the private `schedule()`. Each opens with `entry_usable`, before any write: the token must be this scheduler's, and `leaving` must be `None`. A switch sets `leaving`, so a token spent after a switch in the same entry is refused (`BrokenSwitch::TokenRefused`) with nothing written, and so is a token from another CPU's scheduler. Within one entry, `leaving` is `Some` exactly when `on_cpu` has changed since the check.

**A refusal.** Refusals are counted per CPU (`off_stack_entries()`). The `[sched]` line prints them as `off-stack entries/cpu`, and `make run-regress` requires zero on every CPU. What follows depends on the entry:

- **The interrupt entries** (`on_timer_isr`, `on_resched_ipi`) resume the frame they were handed, with no hint; the architecture still sends the EOI and rearms the timer. The first refusal on each CPU is logged. `MAX_CONSECUTIVE_OFF_STACK` (8) refusals in a row halt the CPU with a report (`BrokenSwitch::OffStackRun`). Any accepted entry resets the run, a yield included, so a fault that refuses only some entries shows in the count and fails `run-regress` but does not reach the halt.
- **The yield entry** (`on_voluntary_yield`) halts at the first refusal (`BrokenSwitch::YieldOffStack`). A refused yield's frame cannot be resumed: the caller has already changed state (a task that marked itself Blocked would return from its blocking call; a dying task's terminal yield would return).

An entry that returns without the lock (a contended `try_lock`, the kick declining for a plain-spinlock holder or the boot context) is neither checked nor counted, and leaves `leaving` set, which only delays a migration.

**What the check rests on.** Every stack the scheduler records is one `KERNEL_STACK_SIZE` kernel-heap allocation (`KernelStack`, from `loader::allocate_kernel_stack`), each CPU's idle stack included. The boot context of each CPU moves onto its idle stack (`arch::run_on_stack`) immediately before that CPU first enables interrupts, then checks that its stack pointer lies in the stack its scheduler recorded (`Scheduler::idle_stack()`): a mismatch is `BootError::IdleStackMismatch` on the boot CPU, and an AP parks with a report. The allocations are disjoint, and the architecture passes the real frame address. No guard page backs a kernel stack; the check refuses a frame below a stack's base, which detects part of an overflow and is no substitute for the size margin ([ASSUMPTIONS.md](../../docs/ASSUMPTIONS.md), `KERNEL_STACK_SIZE`).

**What it does not cover.** The architecture's exit path, which runs after the entry point returns: the hint application, the register restore, the `iretq` / `eret` / `sret`. Interrupts stay masked from each entry call to its stack switch for that code. The trap's own masking provides it on the interrupt paths and the trampoline's explicit mask on the yield path; `on_voluntary_yield` checks the mask on every call, in every build, before it takes the lock, and halts through `BrokenSwitch::YieldUnmasked` when interrupts are live. No trap that ignores the mask (NMI, machine check, double fault, a kernel-mode synchronous exception) calls the scheduler: the exit path is one reason, and the other is that `on_voluntary_yield` takes the lock with `lock()`, so such a trap arriving while its CPU holds the lock would spin before it could be refused. `make check-sched-entries` (CI) pins the functions that call the three entry points to `tools/sched-entry-sites.txt`.

**Proof and tests.** `verification/scheduler-proofs` includes `entry.rs` as the kernel compiles it; its ten Kani harnesses prove the check's predicate, the clear rule and the token test ([verification/CLAIMS.md](../../verification/CLAIMS.md) C-24). That the scheduler's writing methods open with the token test is read and host-tested, not proved: `mod.rs` is in no proof crate.

## Voluntary Context Switch

`yield_save_and_switch()` is the kernel-side counterpart to ISR preemption. Syscall handlers that need to give up the CPU (`SYS_EXIT`, `SYS_YIELD`, `SYS_RECV_MSG`, `SYS_WAIT_IRQ`) call it. It builds a **synthetic** `SavedContext` on the kernel stack — identical layout to what the timer ISR would save — then calls into the scheduler:

```
Syscall handler decides to yield/block/exit
    │
    ▼
yield_save_and_switch() (assembly)
    ├── mask interrupts, first (cli / msr daifset, #2 / csrci sstatus, 2)
    ├── push all GPRs onto the kernel stack
    ├── push elr_el1 / saved RIP, spsr_el1 / saved RFLAGS, sp_el0 / user RSP
    ├── call yield_inner(current_sp) → on_voluntary_yield(current_sp)
    │       ├── halt if a plain spinlock is held, or if interrupts are live (before the lock)
    │       ├── yield_entry(current_sp)
    │       │       ├── note_entry(current_sp): a refused yield halts the CPU (The Entry Check)
    │       │       └── voluntary_yield(entry)
    │       │               (always saves current task's saved_sp; selects next task)
    │       └── switch_hint_for_current: fp_switch_out under the lock, then the hint
    ├── arch-specific post-switch: FP/SIMD restore (aarch64), kernel stack, page table, TLB
    ├── restore registers from next task's SavedContext
    └── eret / iretq → resume next task
```

x86_64, AArch64, and RISC-V have full implementations. They share the `SavedContext` layout, the `ContextSwitchHint` plumbing, and the `on_voluntary_yield()` portable scheduler entry. The arch-specific differences are limited to the synthetic frame format (iretq vs eret vs sret) and the post-switch register writes (the page-table root: CR3 / TTBR0_EL1 / satp, plus the per-CPU kernel-stack pointer).

The blocking pattern used by syscall handlers:

```rust
// Disable interrupts so the timer ISR can't see Blocked state
// before yield_save_and_switch saves the correct context.
unsafe { core::arch::asm!("cli"); }    // x86_64
// or: msr daifset, #2                  // AArch64
// or: csrci sstatus, 2                 // RISC-V (clear SIE)

// Take this CPU's scheduler lock to block. lock_local_to_block() reads the
// interrupt flag before it takes the lock and halts the CPU
// (BrokenSwitch::BlockUnmasked) if the mask above is missing.
//
// Mark the task Blocked, re-checking the condition while the hold is
// kept (handle_recv_msg also holds IPC_MANAGER, under which the sender
// enqueues): a message that arrived before the check is seen; one that
// arrives after finds the task Blocked and wakes it (ADR-001 § Wake and
// block primitives).
let blocked = {
    let mut hold = scheduler::lock_local_to_block();
    if queue_is_empty(endpoint) {
        hold.block_task(my_task_id, BlockReason::MessageWait(endpoint)).is_ok()
    } else {
        false
    }
};
if !blocked {
    // Re-enable interrupts and re-run the receive.
    continue;
}

// Yield — saves context, schedules next task
unsafe { yield_save_and_switch(); }

// When we wake, re-check the condition (recv_msg restart loop, etc.)
```

## Blocking and Wake Primitives

A block goes through `scheduler::lock_local_to_block()`, which returns a `BlockingHold`: the calling CPU's scheduler lock, taken after a check that interrupts are already masked (a halt through `BrokenSwitch::BlockUnmasked` otherwise, in every build). The check has to precede the lock, because under the lock interrupts are off for every holder. `Scheduler::block_task` is private, so the hold is the only route to it from outside the scheduler. Two paths inside the scheduler write `Blocked` without it: `arm_quiesce` parks a `Ready` task, and `try_park_current_for_quiesce` parks the current task inside a scheduler entry, where interrupts are already masked. `Task::transition_to` is reachable from outside the module; convention keeps blocking sites off it.

| Method | Purpose |
|---|---|
| `BlockingHold::block_task(task_id, BlockReason)` | Move a task from Ready/Running to Blocked on the calling CPU's scheduler. The idle task (slot 0) cannot be blocked. `Err(NoScheduler)` when the CPU has no scheduler installed. |

`Scheduler` exposes:

| Method | Purpose |
|---|---|
| `wake_task(task_id)` | Move a task from Blocked back to Ready, re-enqueuing it in its priority band. |
| `wake_irq_waiters(irq_number)` | Scan for tasks blocked with `BlockReason::IoWait(irq)` and wake them. Used by device ISRs. |
| `wake_message_waiters(endpoint)` | Scan for tasks blocked with `BlockReason::MessageWait(endpoint)` and wake them. Used by IPC send. |
| `wake_child_waiter(parent, child_slot)` | Wake `parent` **iff** it is Blocked on `ChildWait(child_slot)` (ADR-034 Phase B). Selective: a child's exit wakes only the parent waiting on *it*, never a parent waiting on a sibling. |
| `reap_slot(task_id)` | Free a Terminated task's slot (clears `tasks[slot]`, decrements `task_count`) iff it still holds that exact `(slot, generation)` Terminated task. Called by the per-CPU reaper (ADR-034 Phase B), off the dying task's own context, to reclaim the slot `purge_task` leaves occupied. Clears `leaving` when it names the reaped task, so `leaving` only ever names a task that still owns its stack. |

Cross-CPU wake is mediated through `lib.rs` helpers:

- `wake_task_on_cpu(task_id)` — looks up the task's home CPU in the lock-free `TASK_CPU_MAP`, acquires that CPU's scheduler, wakes the task, **drops the lock, then kicks that CPU** (`arch::kick_cpu`) if it was last seen idle
- `wake_message_waiters_all_cpus(endpoint)` / `wake_child_waiter(..)` — same shape: wake under that CPU's lock, release, kick if idle

**Spawn-time placement.** `SYS_SPAWN` creates the task directly on the scheduler of the online CPU with the fewest homed tasks (`tasks_per_cpu` over `TASK_CPU_MAP`). The load is three steps, each under the locks it needs and no others (the `loader` module comment): `verify_image` checks the hash and signature with no lock held; `build_process` builds the address space and the kernel stack under PROCESS_TABLE → FRAME_ALLOCATOR; then, with both released, `SYS_SPAWN` picks the CPU and `place_task` takes that one scheduler lock alone to claim a slot and insert the task. The pick is made with no lock held and as late as it can be, so its counts include every placement that finished before it. The task is `Created` there; once the process has its identity, `SYS_SPAWN` retakes that scheduler lock to admit it and kicks the target if idle (§ Creation and admission). No hierarchy lock is taken under a scheduler lock on this path, and no scheduler lock is held, interrupts masked, across the signature check or the frame mapping. (The first version created the task locally and migrated it under a second scheduler lock while PROCESS_TABLE and FRAME_ALLOCATOR were held; that is a level-1 lock taken under level-7/8 locks and it deadlocked against a concurrent exit the moment tasks lived on more than one core. The second, until 2026-12-09, took the home scheduler lock first and held it across the whole load: the right order, and that CPU's interrupts masked for a hash over the binary, a signature verification and every frame mapping.) Before this, every service init spawned lived on CPU 0 forever: the push balancer's load metric counts only Ready tasks, services are blocked most of the time, and the imbalance it looks for never appeared — QEMU showed `tasks/cpu [17, 0]`, the Dell 3630 one kick in twenty seconds on twelve threads. The balancer is unchanged; placement is what spreads the system.

**The reschedule kick.** A CPU with nothing to run sits in `hlt`. Before the kick existed it noticed a cross-CPU wake only at its own next timer tick, so every IPC hop between services on different CPUs cost up to 10 ms; on a 12-thread machine where each service has its own core that made a game frame (four or five hops) crawl and stretched the boot wave to ~16 s. `kick_cpu` sends a dedicated IPI (x86_64: `RESCHED_VECTOR` = 0xFD, handled by its trap stub → `x86_trap` → `resched_isr_inner` → `on_resched_ipi` → `Scheduler::kick_entry` → `isr_kick`). `isr_kick` switches only when the current task is the idle task or is no longer Running; a Running task keeps its slice — the kick wakes a halted core, it does not preempt. Same `try_lock` discipline as the timer ISR, which is why the waker must drop the scheduler lock before kicking. Kicks are gated on `CPU_IDLE[cpu]`, published by all three scheduling entry points after each decision: a kick to a busy CPU would be a no-op anyway, and under TCG every IPI is a vCPU exit. aarch64 / riscv64 `kick_cpu` are no-ops with Revisit-when triggers (GICv3 SGI / SBI IPI).

The IPC layer uses these helpers exclusively — there is no hardcoded `PER_CPU_SCHEDULER[0]` access for cross-CPU wake. See [ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § "Wake and block primitives."

### Global slot allocation

The task-slot namespace is shared across every CPU's scheduler (`TASK_CPU_MAP`, `TASK_GENERATION`, and the `(slot, generation)` `TaskId` all index by global slot), so slot *selection* is global, not per-CPU. `lib.rs` holds a lock-free bitmap `TASK_SLOT_BITMAP` and two helpers (ADR-034 Residual Risk closure):

- `claim_task_slot() -> Option<usize>` — CAS-claims the lowest free slot in `[1, MAX_TASKS)` (slot 0 reserved for the per-CPU idle task). The single production spawn path (`loader::place_task`) claims before calling `create_isr_task(slot, …)`, so a per-CPU `tasks[]` scan can never hand two concurrently-spawning CPUs the same slot.
- `release_task_slot(slot)` — clears the bit. Called by the per-CPU reaper **after** `reap_slot` frees the local entry and `bump_task_generation` runs, so a later claimer of the same slot observes the new generation (the release is the synchronizes-with edge). The reaper clears the slot's `TASK_CPU_MAP` entry just before the release, so `tasks_per_cpu`, which spawn-time placement reads, counts live tasks only; cleared after the release, it could erase the entry of a task that had already claimed the slot. A slot stays globally claimed from spawn until reaped + bumped + released, so there is no window to reuse it with a stale generation.

`create_isr_task` therefore takes an explicit, already-claimed `slot`; it no longer scans. Its defensive `Err` for an occupied slot is `ScheduleError::SlotOccupied` (distinct from exhaustion), so `loader::place_task` fails safe and keeps the bit set rather than releasing an in-use slot. Either way it hands the `BuiltProcess` back in its error, and the spawner frees it with `loader::discard_built_process` once the scheduler lock is dropped.

### Creation and admission

**Identity before first run ([ADR-018](../../docs/adr/018-init-process-and-boot-manifest.md) § 5).** `create_isr_task` stores the task `Created`: it occupies its slot and counts toward `task_count`, but it is in no ready queue, `runnable_count` does not include it, and no scheduling decision selects it. `wake_task` and `block_task` refuse it, `arm_quiesce` reports it already off-CPU, and `migration_refusal` refuses it, so it stays on the CPU it was placed on. It leaves the state in one of two ways:

| Method | Purpose |
|---|---|
| `admit(task_id, IdentityBound)` | `Created` → `Ready`: enqueue in the task's priority band and count it runnable. Refuses a task that is not `Created`, a stale id, and a witness whose process is not the task's (`InvalidTaskState`). |
| `discard_created(task_id)` | Take a `Created` task out of its slot and return it. Refuses any other state: a task that may have run is the death path's and the reaper's. |

`IdentityBound` (`src/ipc/capability.rs`) is the witness that the task's process has its Principal. Only a successful `CapabilityManager::bind_principal` produces one, it names the process it was produced for, and it is neither `Clone` nor `Copy`, so one bind admits one task. `manifest::install_manifest_row` binds last, after every grant, which makes the witness evidence of the grants as well. `handle_spawn` and init's creation at boot are the two callers of `admit`. A spawn that cannot obtain the witness, or whose admission is refused, calls `reap::discard_created_process`, which removes the task with `discard_created`, bumps the slot generation under the same lock hold, releases the global slot bit, and frees the process, its root and the kernel stack inline: a task that never ran has nothing to defer to the reaper ([ADR-034](../../docs/adr/034-deferred-task-resource-reclamation.md) § 3).

## Task Migration and Load Balancing

`mod.rs` exposes migration primitives (`remove_task`, `accept_task`, `migrate_task_between`, `migrate_task`) and a push-based load balancer in `lib.rs::try_load_balance()`:

- Triggered from the BSP idle loop, throttled to once per second (100 ticks at 100 Hz)
- Samples each CPU's `active_runnable_count()` via `try_lock()` (non-blocking)
- If the spread between most- and least-loaded CPU is ≥ 2 tasks, picks one Ready task on the overloaded CPU and migrates it
- Migration acquires both schedulers' locks in ascending CPU-index order (to prevent A-B / B-A deadlock)

The idle task (slot 0) is never migrated — every CPU must keep its own fallback.

**A task the timer preempted in kernel mode stays on its CPU until it has been back in user mode.** Kernel code reads per-CPU state and then uses it (`local_scheduler()`, `preempt_disable()`), and a tick between the two leaves the task Ready with a value that is wrong on another CPU. `on_timer_isr` takes the interrupted mode from the architecture (`Interrupted`); `isr_tick_and_schedule` sets `Task::kernel_hold = KernelHold::Held` on a task it takes the CPU from in kernel mode (moved to Ready, or parked by the quiesce hook), and `migration_refusal` refuses it (`PreemptedInKernel`). `timer_arrival` releases the hold on a user-mode tick, and `syscall_caller`, the one caller lookup every architecture's syscall entry makes with interrupts still masked, releases it at the next syscall. A voluntary switch sets no hold. Before 2026-12-15 the x86_64 syscall stub enabled interrupts ahead of the lookup, and a task migrated in that gap dispatched its syscall as another CPU's current task (issue #32); the preempt count had the same shape (issue #34).

**No task leaves a CPU that may still be on its kernel stack.** A switch decision is made under the scheduler lock, but the CPU moves its stack pointer to the next task's frame only after the lock drops, at the `eret` / `iretq` / `sret`. For that stretch the old task is Ready (or Blocked) and its CPU is still on its stack; a balancer on another CPU that took both locks then could resume it elsewhere on the same stack. So `schedule()` records the task it leaves in `leaving`, a dying task's terminal switch included, and the CPU's next scheduler entry clears it once `note_entry` has found that entry's frame on the stack of the task `on_cpu` names (§ The Entry Check): the CPU is then on the resumed task's stack and has left the other. An entry inside the window is refused and clears nothing. `reap_slot` clears `leaving` when it names the task being reaped. `migration_refusal`, behind both `remove_task` and `pick_migratable_task`, refuses the three tasks whose stack the CPU may be on: the idle task, the task `on_cpu` names (the current task, or a dying one) and `leaving` (`ScheduleError::StillOnCpu`). It refuses a Terminated task for its own reason: its slot is its own CPU's reaper's to free. It refuses a `Created` task, which its spawner admits or discards under the lock of the CPU it was placed on. It also refuses a pinned task: the pick and the migration are separate lock holds, and between them a picked task can run, pin itself in `handle_wait_irq` and block. For the same reason `remove_task`'s lookup is generation-checked: the picked task can exit and be reaped in between, and a stale id never removes the slot's new occupant. The cost is liveness, not correctness: two tasks that switch at every entry (two yield-polling services on one CPU) are always one current and one `leaving` whenever the lock is free, so that CPU cannot shed either while it holds only those two. `test_model_migration_never_takes_a_stack_in_use` checks the invariant against a model of which stack each CPU is physically on; the model also makes entries inside the window and from a stack that is no task's, and asserts that each is refused and changes no scheduler state.

For the full migration design rationale, see [ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § "Task Migration" and § "Load Balancing".

## Verification Invariants

The scheduler enforces the following invariants on every state transition. They are checked by `verify_invariants()` (called periodically from the idle loop) and by individual unit tests:

1. **Single Running task per CPU** — exactly one task in each per-CPU scheduler is in `Running` state at any time
2. **Current-task consistency** — the task `current_task()` returns (the one `OnCpu::Task` names) is the unique `Running` task in that scheduler
3. **`in_ready_queue` consistency** — `task.in_ready_queue == true` if and only if the task ID appears in one of the ready queue VecDeques (no duplicate enqueueing)
4. **Block reason consistency** — a task has a block reason exactly when it is Blocked. Held by the type: the reason is the payload of `TaskState::Blocked(BlockReason)`, and `Task` has no separate reason field to disagree with it
5. **Idle task immutability** — slot 0 (idle task) is always present, never blocked, never migrated, never removed
6. **No transitions from Terminated** — once a task reaches `Terminated`, it cannot return to any other state
7. **Valid state transitions** — a task's state field is private. `Task::state()` reads it and `Task::transition_to()` is the only write after construction: it asks `TaskState::can_transition_to()` and, on a transition the table does not list, changes nothing and returns `TransitionRefused { from, to }`. The table: Created → Ready; Ready → Running, Blocked, Terminated; Running → Ready, Blocked, Terminated; Blocked → Ready, Terminated. Nothing enters Created, nothing leaves Terminated, and no state transitions to itself (one block reason does not change into another). Each scheduler method checks the state it expects before it asks, so a refusal is not a normal outcome; where one would arise the method returns `InvalidTaskState` or leaves the task as it was. The death path uses the refusal itself: the call whose `→ Terminated` is permitted is the one that enqueues the task for the reaper, so a second exit of the same task enqueues nothing. A host test pins the table pair by pair, and the model test (§ Verification in ADR-001) asserts that its 120,000 random events ask for no refused transition. Until 2026-12-09 the table had no caller outside tests and did not list Ready → Blocked, which `block_task` and `arm_quiesce` both perform
8. **Bounded `MAX_TASKS`** — `task_count <= MAX_TASKS` always; `task.id.0 < MAX_TASKS` always
9. **No `Created` task runs** — a `Created` task is in no ready queue and is never the current task; the only transition out of `Created` is `admit`, which takes the `IdentityBound` witness for that task's process. Checked by the unit tests and by the model test, not by `verify_invariants()`

These are the verification targets the scheduler is designed for. Several are checked at runtime via `verify_invariants()`. Others are encoded in the type system (`TaskState` is an enum, not a flag bitset; transitions go through `can_transition_to`). All are exercised by the unit test suite.

## Tests

136 unit tests cover the scheduler (2026-12-23):

- 118 tests in `mod.rs`: scheduler creation, init, task lifecycle, schedule selection, time slice expiration, block/wake, IRQ wake, message wake, idle task immutability, remove/accept/migrate primitives, `active_runnable_count`, `pick_migratable_task`, invariants, IPC integration, the ADR-034 Phase B slot reclaim / selective child-wake / exit-ring (`reap_slot`, `wake_child_waiter`, `TaskExitRing`), the ADR-034 global-allocator defensive refusal (`create_isr_task` → `SlotOccupied` on an occupied slot), the `BrokenSwitch` arms, the ADR-027 quiesce hooks, a stale queue entry for a reused slot, the `Created` state (`admit`, `discard_created`, and the refusals of wake, block and migration), the kernel-mode hold (set by a kernel-mode tick, released by a user-mode tick or `syscall_caller`, kept across a block, never set by a yield), and the migration refusals of § Task Migration with the shadow model `test_model_migration_never_takes_a_stack_in_use`, which also creates, admits and discards tasks and asserts that no CPU is ever on an unadmitted one. Also: the kernel-stack bounds and the idle-stack read-back, the `BlockingHold`, and the entry check as the scheduler runs it (an entry inside the window or from no task's stack is refused by every entry method and changes nothing; the idle stack and a dying task's stack are accepted; two checks then two decisions; a re-pick then a switch; a token spent after a switch or on another scheduler; a refused yield halts at the first refusal; the interrupt entries continue on a refusal and halt at the bound)
- 12 tests in `entry.rs`: the check's predicate at both ends of a stack, an uninitialized scheduler, a task with no recorded stack, what a refusal and an accepted entry change, the run reaching the bound at the eighth refusal, re-pick and switch, two tokens and a switch, a token from another CPU, a dying task's stack through its terminal switch, purge and reap of another task
- 6 tests in `timer.rs`: configuration verification, timer creation, init, and the three `AdaptiveTickMode` selectors (`from_task_count`, `from_utilization`, `to_timer_config`)

The tests run on the host, with no QEMU dependency and no hardware features:

```bash
make test
```

`make test` builds for the host triple and sets `RUST_MIN_STACK=8388608`, which some scheduler tests need because they allocate large `Vec` structures during `Scheduler::new()`. A bare `cargo test` fails: the default cargo target is bare metal.

## Cross-References

- **[ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md)** — SMP scheduling decision rationale, lock hierarchy, migration design
- **[.claude/rules/locks.md](../../.claude/rules/locks.md)** — full lock hierarchy with the scheduler at position 1
- **[.claude/rules/scheduling.md](../../.claude/rules/scheduling.md)** — the rules a change to the timer, trap or yield paths keeps: the masking precondition, the Blocking pattern, the reschedule kick, cross-CPU wake
- **`src/arch/x86_64/mod.rs`** — x86_64 `SavedContext`, `timer_isr_inner`, `yield_save_and_switch`, `set_kernel_stack`
- **`src/arch/aarch64/mod.rs`** — AArch64 equivalents
