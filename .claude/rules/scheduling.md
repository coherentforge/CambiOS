---
paths:
  - "src/scheduler/**"
  - "src/arch/**"
  - "src/interrupts/**"
  - "src/ipc/**"
  - "src/syscalls/**"
  - "src/policy/**"
  - "src/microkernel/**"
  - "src/audit/**"
  - "src/io/**"
  - "src/loader/**"
  - "src/memory/**"
  - "src/fs/block_driver_client.rs"
  - "src/reap.rs"
  - "src/reaper.rs"
  - "src/lib.rs"
---

# Timer / Preemptive Scheduling

How the timer, the traps and the task switch work is in the code (`scheduler/mod.rs`, each backend's `mod.rs`) and in [SCHEDULER.md](../../src/scheduler/SCHEDULER.md). The rules below are the ones a change to any of those paths keeps, and that no single file shows.

- **Interrupt handlers take locks with `try_lock()`**, never `lock()`: the interrupted code may hold the lock.
- **A trap that ignores the interrupt mask never calls the scheduler:** NMI, machine check, double fault, a kernel-mode synchronous exception. Two reasons ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration): the architecture's exit path is not shown safe to interrupt, and `on_voluntary_yield` takes the scheduler lock with `lock()`, so such a trap on a CPU that holds that lock would spin before the entry check could refuse it. On x86_64 the first three run on their own IST stacks (ADR-040 § 7).
- **A scheduler entry is handed the real frame ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration).** `on_timer_isr`, `on_resched_ipi` and `on_voluntary_yield` take the address of the frame the trap or the yield trampoline just pushed, on the stack the CPU is running on. The scheduler changes nothing unless that frame lies in the kernel stack of the task it records the CPU as running (`Scheduler::note_entry`). A refusal is counted and shown on the `[sched]` line, where `make run-regress` requires zero; a run of `MAX_CONSECUTIVE_OFF_STACK` at the interrupt entries, or one refusal at the yield entry, halts the CPU. A path into the scheduler never passes a copy of the frame on another stack, and every method that writes scheduler state on the strength of the check takes the `SchedulerEntry` it returned.
- **The masking precondition, for the exit path ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration).** The entry check covers scheduler state, not the architecture code that runs after the entry point returns (the hint application, the restore, the `iretq` / `eret` / `sret`). So interrupts stay masked from each call to `on_timer_isr`, `on_resched_ipi` or `on_voluntary_yield` until the stack switch onto the frame it returns: by the trap's own masking on the interrupt paths, by the yield trampoline on the yield path. `on_voluntary_yield` checks the mask on every call, in every build, and halts through `BrokenSwitch::YieldUnmasked` when interrupts are live. `make check-sched-entries` (CI) pins the functions that call the three entry points to `tools/sched-entry-sites.txt`, so a new path into the scheduler fails until it is checked against the two reasons in that file's header and listed by hand. A change to any trap entry, trap exit or yield trampoline re-reads it.
- **Each CPU moves its boot context onto its idle stack before it first enables interrupts** (`arch::run_on_stack`; `bsp_enter_idle_stack` and `ap_enter_idle_stack` in `src/microkernel/main.rs`), then checks its stack pointer against the stack its scheduler recorded. Every stack the scheduler records is a `KERNEL_STACK_SIZE` kernel-heap allocation, so a scheduler entry on a bootloader's stack would be refused.
- **A task the timer preempts in kernel mode stays on its CPU ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration).** Kernel code may read per-CPU state with interrupts on because of this rule. Two things keep it: `Scheduler::syscall_caller` is the syscall's first per-CPU read and must be called with interrupts still masked from the entry, and a new path that preempts a task in the kernel by any means other than the timer has to set `Task::kernel_hold` too.
- **A task switch goes through `switch_hint_for_current`**, the one builder of `ContextSwitchHint`. It runs with the scheduler lock held and is where the outgoing task's FP/SIMD state is saved (ADR-041 § 3); a switch that does not go through it loses that state.
- **Blocking pattern**: disable interrupts (`cli` / `msr daifset, #2` / `csrci sstatus, 2`) → `scheduler::lock_local_to_block()` → `hold.block_task(..)` → drop the hold and every other lock → `yield_save_and_switch()` → re-check on wake. The interrupt disable has to come before the lock: it prevents the timer ISR from seeing Blocked state before yield saves correct context, and the lock's guard only restores the state it found. `lock_local_to_block` reads the interrupt flag before it takes the lock and halts through `BrokenSwitch::BlockUnmasked` when interrupts are live; `Scheduler::block_task` is private, so the `BlockingHold` it returns is the only route to a block from outside the scheduler. A yield with a plain `Spinlock` held halts through `BrokenSwitch::YieldHoldingSpinlock`. **When blocking on a condition another CPU signals (e.g. `MessageWait`), the condition re-check must be atomic with `block_task`** — hold the lock the signaler publishes under (IPC_MANAGER for message queues; SCHEDULER(1) → IPC(3) is downward) across the block decision, or a signal in the check-to-block gap is lost forever. And the signaler's wake must be **all-CPU** (`wake_message_waiters_all_cpus`, plain lock) — endpoint waiters can't be resolved via TASK_CPU_MAP, and a local-only or try_lock wake silently misses waiters on other CPUs (the ADR-018 boot-wave stall, 2026-09-14).
- **Reschedule kick**: `arch::kick_cpu(cpu)` after a cross-CPU wake is sent only from syscall or kernel-thread context, with the target's scheduler lock already dropped. Device ISRs do not kick (ICR reentrancy); their remote wakes ride the tick. It exists because a halted core otherwise saw a wake at its next timer tick, up to 10 ms per IPC hop (the Dell 3630's slow games and 16 s boot wave, 2026-10-26).
- **Cross-CPU task wake** goes through `wake_task_on_cpu(TaskId)`, which reads `TASK_CPU_MAP`; never a hardcoded `PER_CPU_SCHEDULER[0]`. A block needs no lookup: a task blocks only itself, through `lock_local_to_block` (the Blocking pattern above), and the site keeps the hold across its re-check.
