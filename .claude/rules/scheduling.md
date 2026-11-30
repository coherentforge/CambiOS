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

- **APIC timer** at 100Hz (periodic mode, PIT-calibrated), fires on vector 32
- **I/O APIC** routes device IRQs (keyboard, serial, IDE) on vectors 33-56
- **One trap entry (x86_64, ADR-040 § 3):** every IDT vector has a generated stub in `arch/x86_64/trap.rs` that jumps to one common entry, which builds a `SavedContext` and calls `interrupts::x86_trap(ctx, vector, error)`; one common exit (`x86_trap_restore`) resumes whatever context it returns. `yield_save_and_switch` builds the same 176-byte frame and leaves the same way. There are no `x86-interrupt` handlers. Every exception vector has a decision (ring 3: reap; ring 0: halt with a report; NMI: log and return); unassigned vectors log once and EOI
- Device ISRs: vectors 33-56 once the I/O APIC is up, `device_irqs::device_irq_handler(gsi)`, wake blocked tasks via `try_lock()` + EOI
- 8259 PIC disabled (remapped to 0xF0-0xFF, all lines masked)
- PIT used only for one-shot APIC timer calibration at boot
- Timer ISR: vector 32's trap stub → `x86_trap` → `timer_isr_inner` (x86_64); the aarch64 and riscv64 backends keep their own `timer_isr_stub`
- APIC EOI (`apic::write_eoi()`) replaces PIC EOI
- Emergency (IST) stacks: every CPU allocates three in its own init, for double fault (IST1, wired), NMI and machine check (IST2, IST3, wired with their handlers), 8 KiB each from the frame allocator (ADR-040 § 7). A trap entered on one never calls the scheduler
- Uses `try_lock()` to avoid deadlock when interrupted code holds a lock
- Portable `on_timer_isr()` + `ContextSwitchHint` pattern in `scheduler/mod.rs`. The hint carries the new task's kernel stack top, page-table root and global slot; its one builder, `switch_hint_for_current`, runs with the scheduler lock held and is where the outgoing task's FP/SIMD state is saved (`arch::fp_switch_out`, ADR-041 § 3). The architecture restores the incoming task's state (`fpsimd::fp_switch_in` on aarch64) where it applies the hint, before the general-purpose restore; x86_64 and riscv64 have no FP state to move yet and their `fp_switch_out` is a no-op
- **Voluntary context switch** via `yield_save_and_switch`: builds synthetic SavedContext (identical layout to timer ISR) on the kernel stack, calls `yield_inner` → `on_voluntary_yield` → `scheduler.voluntary_yield()`. No EOI (not a hardware interrupt). x86_64 (`arch/x86_64/mod.rs`): synthetic iretq frame, TSS/CR3 updates. AArch64 (`arch/aarch64/mod.rs`): synthetic eret frame, SP_EL0 via SPSel toggle, TTBR0_EL1/TLB updates, and `fpsimd::fp_switch_in` for the incoming task's FP/SIMD state. Used by handle_exit, handle_yield, handle_recv_msg (restart loop), handle_wait_irq. On aarch64 every `eret` to EL0 (the timer stub, `sync_el0_restore`, this trampoline) first checks `PerCpu.fp_owner_slot` against `PerCpu.current_task_id` and halts with a report on a mismatch (ADR-041 § 3): the two are written by the two halves of the switch, so a path that skipped either trips it. Then it checks that the frame sits 288 bytes below `PerCpu.kernel_stack_top` (recorded by `set_kernel_stack` from the same hint on every switch, 0 for idle) and halts on a mismatch: a frame the switch did not name, which the owner check cannot see.
- **The scheduler entry points' masking precondition ([ADR-001](../../docs/adr/001-smp-scheduling-and-lock-hierarchy.md) § Task Migration).** Interrupts are masked from each call to `on_timer_isr`, `on_resched_ipi` or `on_voluntary_yield` until the stack switch onto the frame it returns: by the trap's own masking on the interrupt paths, by the yield trampoline's `cli` / `msr daifset, #2` / `csrci sstatus, 2` on the yield path (`on_voluntary_yield` debug-asserts it; a release build relies on the trampoline). No trap that ignores the mask (NMI, machine check, double fault, a kernel-mode synchronous exception) calls the scheduler. `note_entry`'s clear of `Scheduler::leaving` is sound only because of this, and no check proves it (the model test assumes it). `make check-sched-entries` (CI) pins the functions that call the three entry points to `tools/sched-entry-sites.txt`, so a new path into the scheduler fails until its mask is checked and it is listed by hand. A change to any trap entry, trap exit or yield trampoline re-reads it.
- **Blocking pattern**: disable interrupts (`cli`/`msr daifset, #2`) → `block_task(Blocked)` → `yield_save_and_switch()` → re-check on wake. The interrupt disable before `block_task` prevents the timer ISR from seeing Blocked state before yield saves correct context. **When blocking on a condition another CPU signals (e.g. `MessageWait`), the condition re-check must be atomic with `block_task`** — hold the lock the signaler publishes under (IPC_MANAGER for message queues; SCHEDULER(1) → IPC(3) is downward) across the block decision, or a signal in the check-to-block gap is lost forever. And the signaler's wake must be **all-CPU** (`wake_message_waiters_all_cpus`, plain lock) — endpoint waiters can't be resolved via TASK_CPU_MAP, and a local-only or try_lock wake silently misses waiters on other CPUs (the ADR-018 boot-wave stall, 2026-09-14).
- **IPI primitives** in `apic.rs`: `send_ipi()`, `send_ipi_all_excluding_self()`, `send_ipi_self()` via ICR
- **Reschedule kick** (vector 0xFD, `RESCHED_VECTOR`): `arch::kick_cpu(cpu)` after a cross-CPU wake, sent only from syscall/kernel-thread context with the target's scheduler lock already dropped and only when `CPU_IDLE[cpu]` says the target is halted. its trap stub → `x86_trap` → `resched_isr_inner` → `on_resched_ipi` → `Scheduler::isr_kick`: switches off the idle task (or a no-longer-Running current), never preempts a Running task. Without it a halted core saw a wake at its next timer tick — up to 10 ms per IPC hop, the Dell 3630's slow games and 16 s wave (2026-10-26). Device ISRs do not kick (ICR reentrancy); their remote wakes still ride the tick.
- **TLB shootdown** via vector 0xFE (`tlb.rs`): `shootdown_page()`, `shootdown_range()`, `shootdown_all()` — broadcast IPI, target CPUs execute `invlpg` or CR3 reload, initiating CPU spins on atomic pending counter
- **Cross-CPU task wake**: `TASK_CPU_MAP` (`[AtomicU16; 256]` in `lib.rs`) tracks task→CPU assignment (lock-free). `wake_task_on_cpu(TaskId)` reads the map and acquires the correct CPU's scheduler to wake. `block_local_task(TaskId, BlockReason)` uses `local_scheduler()`. All IPC helpers, ISR dispatch, and diagnostics use these instead of hardcoded `PER_CPU_SCHEDULER[0]`. `migrate_task_between()` updates the map atomically.
- **IPC reply-endpoint registry**: `REPLY_ENDPOINT` (`[AtomicU32; 256]` in `lib.rs`) stores the first endpoint each process registered via `SYS_REGISTER_ENDPOINT`. `handle_write` uses this as the `from` field of outgoing messages, so receivers doing `sys::write(msg.from_endpoint(), reply)` route replies back to a queue the sender is actually listening on. Falls back to pid-slot when a process has never registered. Landed in Phase 4b — before this fix, `from` was the sender's pid slot, which was always a different number from the registered endpoint, and any reply sent via `msg.from_endpoint()` went into a queue nobody read.
