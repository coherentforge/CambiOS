// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Round-robin scheduler for the microkernel
//!
//! Implements preemptive multitasking with tick-based time slicing.
//! Designed for verification with clear scheduling invariants.

pub mod entry;
pub mod task;
pub mod timer;

pub use entry::{KernelStack, OffStack, OnCpu, OnRefusal, SchedulerEntry, TokenRefused, MAX_CONSECUTIVE_OFF_STACK};
pub use task::{Task, TaskId, TaskState, Priority, ScheduleError, BlockReason, CpuAffinity};
pub use task::{Interrupted, KernelHold};
pub use task::{TaskExitRing, TASK_EXIT_RING_SIZE};
pub use timer::{Timer, TimerConfig, AdaptiveTickMode};
use entry::EntryState;
use crate::ipc::capability::IdentityBound;
use core::fmt;
use alloc::vec::Vec;
use alloc::collections::VecDeque;
use alloc::boxed::Box;

/// Who is making the syscall a CPU has just entered
/// ([`Scheduler::syscall_caller`]): what a `SyscallContext` is built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallCaller {
    pub task_id: TaskId,
    pub process_id: crate::ipc::ProcessId,
    pub page_table_root: u64,
}

/// Platform-agnostic context switch info returned from `on_timer_isr`.
///
/// When a context switch occurs, the architecture-specific ISR uses this
/// to perform platform-specific post-switch work (e.g., update TSS/CR3
/// on x86, or TTBR0/SP_EL0 on ARM).
pub struct ContextSwitchHint {
    /// Kernel stack top for the new task (x86: TSS.RSP0, ARM: SP_EL1)
    pub kernel_stack_top: u64,
    /// Page table root for the new task (x86: CR3, ARM: TTBR0)
    /// 0 means use the kernel page table.
    pub page_table_root: u64,
    /// Global task slot of the new task (0 = the idle task). The
    /// architecture restores the task's FP/SIMD state from the area this
    /// slot indexes when it applies the hint (ADR-041 § 3).
    pub task_slot: u32,
}

/// Why the scheduler halts its CPU instead of continuing.
///
/// Each variant is a broken kernel invariant, not a state to continue
/// from; the scheduler reports and halts the CPU (ADR-040 § 4: a broken
/// kernel invariant is a decision).
///
/// `ScheduleFailed`, `NoTaskRecord` and `NoSavedFrame`: the task
/// `schedule()` just made current cannot be resumed. By the time one is
/// seen, `schedule()` has already changed which task is current (and moved
/// the interrupted task from Running to Ready), and no switch hint has been
/// built, so the architecture's own checks all still name the interrupted
/// task. Resuming the interrupted frame would leave the scheduler and the
/// CPU disagreeing about which task runs: the interrupted task executing
/// under the other one's records, Ready and queued while it runs.
///
/// `YieldUnmasked` and `YieldHoldingSpinlock`: a precondition of the yield
/// path failed before any scheduler state changed. `BlockUnmasked`: a
/// precondition of a block failed, before the scheduler lock was taken.
///
/// `YieldOffStack`, `OffStackRun` and `TokenRefused`: the entry check
/// ([`entry`]; ADR-001 § Task Migration). The first two are entries whose
/// frame is not on the kernel stack of the task this CPU is recorded as
/// running; such an entry changes nothing but the refusal counts. The third
/// is a [`SchedulerEntry`] spent where it no longer speaks for the CPU's
/// stack, refused before any write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokenSwitch {
    /// `schedule()` failed. The idle task is always Ready or Running, so
    /// it cannot fail on a scheduler that is intact.
    ScheduleFailed(ScheduleError),
    /// `schedule()` made current a task this scheduler has no record of.
    NoTaskRecord { slot: u32 },
    /// `schedule()` made current a task with no saved frame to resume
    /// (`saved_sp` = 0); loading it would switch to stack pointer 0.
    NoSavedFrame { slot: u32 },
    /// `on_voluntary_yield` was entered with interrupts enabled: the yield
    /// trampoline's mask is missing. Interrupts must stay masked from the
    /// switch decision to the stack switch, for the architecture's exit
    /// path (ADR-001 § Task Migration). Checked before the scheduler lock
    /// is taken, so nothing has changed.
    YieldUnmasked,
    /// `on_voluntary_yield` was entered while this CPU's `PREEMPT_DEPTH` is
    /// non-zero: the yielding task holds a plain `Spinlock`. Switching away
    /// would park the lock with a task that is not running, the state the
    /// holder-progress rule exists to rule out (ADR-001 § Lock Ordering).
    /// Checked before the scheduler lock is taken, so nothing has changed.
    ///
    /// The CPU halts with that spinlock still held, and nothing releases
    /// it: every CPU that later waits for it spins for good, so this halt
    /// can take the rest of the machine with it. If the lock is a console's
    /// (`SERIAL1`, `FBCON`), the report's `try_print` finds it held and
    /// that console's copy of the report is dropped.
    YieldHoldingSpinlock,
    /// [`lock_local_to_block`] was called with interrupts enabled: the
    /// blocking site did not mask before taking the scheduler lock. The
    /// lock's guard restores the state it found, so interrupts would come
    /// back on between the block and the yield, and a timer interrupt there
    /// finds the current task Blocked before the yield has saved its
    /// context (the Blocking pattern, .claude/rules/scheduling.md). Checked
    /// before the lock is taken, so nothing has changed.
    BlockUnmasked,
    /// `on_voluntary_yield` was handed a frame that is not on the kernel
    /// stack of the task this CPU is recorded as running. A refused yield
    /// is never transient: the only code that runs between a switch
    /// decision and its stack switch is the architecture's exit path, which
    /// never yields. And its frame cannot be resumed, because the caller
    /// has already changed state: a task that marked itself Blocked would
    /// return from its blocking call, and a dying task's terminal yield
    /// would return into code that must not continue. So it halts at once.
    /// Nothing has changed but the refusal counts.
    YieldOffStack(OffStack),
    /// [`MAX_CONSECUTIVE_OFF_STACK`] consecutive entries at the interrupt
    /// entries (`on_timer_isr`, `on_resched_ipi`) were refused on this CPU.
    /// One refusal can be an entry inside the window between a switch
    /// decision and its stack switch, which an accepted entry follows. A
    /// run of them is a persistent mismatch (a wrong kernel-stack pointer
    /// in the architecture's state, an idle stack recorded wrong, a lost
    /// switch): a CPU that would never schedule again while looking alive.
    OffStackRun(OffStack),
    /// A [`SchedulerEntry`] was spent after a switch decision in the same
    /// entry, or on another CPU's scheduler. Refused as the first statement
    /// of the method it was handed to, before any write.
    TokenRefused(TokenRefused),
}

/// Report a broken switch and halt this CPU.
///
/// Every caller calls this with no scheduler guard held: a CPU that
/// halted holding its scheduler lock would leave every other CPU's wake
/// path spinning on that lock, silently. Interrupts are masked first:
/// `YieldUnmasked` and `BlockUnmasked` are reported precisely when they
/// are live, and a timer tick during the report could switch this CPU away
/// before it halts. Then `try_print`, never a spin on a console the
/// interrupted code may hold.
///
/// What the halting context still holds stays held. For
/// `YieldHoldingSpinlock` that is by definition a plain spinlock: see the
/// variant for what that costs.
fn broken_switch_halt(broken: BrokenSwitch) -> ! {
    // Never restored: `halt` follows.
    let _ = crate::arch::irq_save_disable();
    let what = match broken {
        BrokenSwitch::ScheduleFailed(_)
        | BrokenSwitch::NoTaskRecord { .. }
        | BrokenSwitch::NoSavedFrame { .. } => "the scheduler made current a task it cannot resume",
        BrokenSwitch::YieldUnmasked => "a voluntary yield entered the scheduler with interrupts enabled",
        BrokenSwitch::YieldHoldingSpinlock => "a voluntary yield entered the scheduler with a plain spinlock held",
        BrokenSwitch::BlockUnmasked => "a task was about to block with interrupts enabled",
        BrokenSwitch::YieldOffStack(_) => {
            "a voluntary yield entered the scheduler off the kernel stack of the task its CPU runs"
        }
        BrokenSwitch::OffStackRun(_) => {
            "consecutive scheduler entries were off the kernel stack of the task their CPU runs"
        }
        BrokenSwitch::TokenRefused(_) => {
            "a scheduler entry was used after a switch, or on another CPU's scheduler"
        }
    };
    crate::io::try_print(format_args!(
        "\n!!! KERNEL FAULT !!!\n  Type: {} (ADR-040 § 4)\n  Detail: {:?}\n",
        what, broken
    ));
    crate::halt()
}

/// A hold of the calling CPU's scheduler lock that was taken with
/// interrupts already masked: the only route to `Scheduler::block_task`
/// from outside the scheduler.
///
/// Two paths inside the scheduler write `Blocked` without it, and neither
/// needs the check: `Scheduler::arm_quiesce` parks a `Ready` task, which is
/// not running, and `try_park_current_for_quiesce` parks the current task
/// inside a scheduler entry, where interrupts are already masked.
/// `Task::transition_to` is also reachable from outside the module; it is
/// convention, not the type system, that keeps blocking sites off it.
///
/// The Blocking pattern (.claude/rules/scheduling.md) is mask, lock, block,
/// unlock, yield. The mask has to precede the lock: the lock's guard
/// restores the interrupt state it found, so a site that masked first has
/// interrupts off from the block to the yield's own mask, and a site that
/// did not has them on there, where a timer interrupt finds the current
/// task Blocked before the yield has saved its context. Under the lock
/// that state is not visible (interrupts are off for every holder), so
/// [`lock_local_to_block`] reads it before it takes the lock, and
/// `Scheduler::block_task` is reachable only through the hold it returns.
///
/// The site keeps the hold across its re-check of the condition it waits
/// for and takes any further lock that check needs under it (SCHEDULER is
/// position 1, so every other lock is downward). Not in the type: that the
/// site still yields without unmasking once the hold drops.
pub struct BlockingHold<'a> {
    guard: crate::arch::spinlock::IrqSpinlockGuard<'a, Option<Box<Scheduler>>>,
}

/// Take the calling CPU's scheduler lock in order to block the calling
/// task. Halts the CPU through [`BrokenSwitch::BlockUnmasked`] when
/// interrupts are enabled: one flag read per block, in every build, before
/// the lock is taken. Host stub of the flag read returns false.
pub fn lock_local_to_block() -> BlockingHold<'static> {
    if crate::arch::interrupts_enabled() {
        broken_switch_halt(BrokenSwitch::BlockUnmasked);
    }
    BlockingHold { guard: crate::local_scheduler().lock() }
}

impl BlockingHold<'_> {
    /// Block `task_id` on this CPU's scheduler: Running or Ready to
    /// Blocked. The switch away is the caller's yield, after this hold
    /// drops. `Err(ScheduleError::NoScheduler)` when this CPU has no
    /// scheduler installed; otherwise as `Scheduler::block_task`.
    pub fn block_task(&mut self, task_id: TaskId, reason: BlockReason) -> Result<(), ScheduleError> {
        match self.guard.as_mut() {
            Some(sched) => sched.block_task(task_id, reason),
            None => Err(ScheduleError::NoScheduler),
        }
    }
}

/// Outcome of [`Scheduler::arm_quiesce`] (ADR-027 Phase 1).
///
/// Tells the syscall handler whether the peer task is already off-CPU
/// (the kernel may proceed with unmap immediately) or whether the
/// caller must wait for the next yield/preempt to park it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuiesceArmResult {
    /// Task was `Ready`: parked synchronously into
    /// `Blocked(ChannelQuiesceWait(channel_id))`. Caller may proceed.
    ParkedNow,
    /// Task was `Running`: pending hint set on the task; the scheduler
    /// hook (`isr_tick_and_schedule` / `voluntary_yield`) will park it
    /// at the next yield/preempt (≤ one timer tick away).
    PendingOnYield,
    /// Task was already non-runnable (`Blocked` / `Terminated`). No
    /// state change. Caller may proceed — the task is not running on
    /// any CPU.
    AlreadyOffCpu,
}

/// Portable timer ISR handler: tick timer + tick scheduler.
///
/// Called from architecture-specific timer ISR stubs. Returns the stack pointer to
/// restore, plus an optional `ContextSwitchHint` if a context switch occurred.
///
/// `current_sp` is the address of the frame the trap just pushed, on the
/// stack the CPU was running on: the entry check compares it with the
/// kernel stack of the task this CPU is recorded as running
/// (`Scheduler::note_entry`). A refused entry returns `current_sp` with no
/// hint and has changed no scheduler state; the caller's EOI and timer
/// rearm follow as for any tick (`interrupt_entry_stopped`).
///
/// `interrupted` is the privilege level the tick arrived in, which the
/// architecture reads from the frame at `current_sp`. It decides the
/// interrupted task's `KernelHold` (ADR-001 § Task Migration): a tick in
/// user mode releases it, and a tick in kernel mode that switches away
/// from the task sets it.
///
/// # Safety contract
/// Must be called from ISR context with interrupts disabled. The caller
/// is responsible for platform-specific post-switch work (TSS, page table,
/// EOI) based on the returned hint.
pub fn on_timer_isr(
    current_sp: u64,
    interrupted: Interrupted,
) -> (u64, Option<ContextSwitchHint>) {
    // Tick the timer (try_lock to avoid deadlock)
    if let Some(mut timer_guard) = crate::local_timer().try_lock() {
        if let Some(t) = timer_guard.as_mut() {
            t.on_tick();
        }
    }

    // Drain per-CPU audit staging buffers into the global ring (BSP only).
    // Must run after timer tick (uses Timer::get_ticks for timestamps)
    // and before scheduler tick (no locks held at this point).
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        // The reschedule-kick diagnostic below is printed on x86_64
        // only, so its tick and its printed flag live in this block.

        /// TUNING: tick at which the BSP prints the one-shot
        /// reschedule-kick diagnostic: 20 s at 100 Hz, past every boot
        /// wave measured so far (QEMU ~18 s, Dell 3630 ~16 s) so the
        /// counts cover the whole wave.
        const RESCHED_DIAG_TICK: u64 = 2000;

        /// TUNING: ticks past `RESCHED_DIAG_TICK` for which the diagnostic
        /// waits for a tick that finds every CPU's scheduler lock free, so
        /// that each CPU's off-stack entry count is read: 1 s at 100 Hz.
        /// A lock is held for a few hundred instructions at a time, so one
        /// tick in a hundred finding all of them free is the expected case
        /// by a wide margin. After that the line prints with `u64::MAX`
        /// for a CPU it could not read, which `make run-regress` rejects.
        const RESCHED_DIAG_WAIT_TICKS: u64 = 100;

        /// Set once the diagnostic line found a console sink; until then
        /// the BSP retries on every tick (a `try_print` under contention
        /// drops).
        static RESCHED_DIAG_PRINTED: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);

        // SAFETY: GS base initialized after boot; cpu_id is a pure read.
        let cpu_id = unsafe { crate::arch::x86_64::percpu::current_cpu_id() };
        if cpu_id == 0 {
            crate::audit::drain::drain_tick();
            crate::policy::expire_pending_queries();
            // Reschedule-kick diagnostic, once, ~20 s in (past the boot
            // wave): how many cross-CPU wakes kicked a core and how
            // many kicks switched tasks. From the ISR (try_print)
            // because the BSP's idle loop may never run on a busy
            // machine. Zero `sent` on a many-core box means the kick
            // path is not firing; `sent` without `switched` means it
            // fires but never finds a halted core.
            if Timer::get_ticks() >= RESCHED_DIAG_TICK
                && !RESCHED_DIAG_PRINTED.load(core::sync::atomic::Ordering::Relaxed)
            {
                let mut per_cpu = [0u16; 16];
                crate::tasks_per_cpu(&mut per_cpu);
                let online = crate::online_cpu_count().min(per_cpu.len());
                // What each CPU is doing right now: current task slot
                // (0 = idle) and its Ready count. try_lock: a CPU whose
                // scheduler is busy shows as (65535, 65535).
                let mut current = [65535u16; 16];
                let mut ready = [65535u16; 16];
                // Scheduler entries each CPU refused because their frame
                // was not on the stack of the task it runs
                // (`Scheduler::note_entry`). With interrupts masked from
                // every entry to its stack switch there are none, and
                // `make run-regress` requires zero on every CPU. The count
                // lives under its scheduler's lock, this CPU's included, so
                // a CPU whose lock is busy leaves `u64::MAX` and
                // `every_count_read` false.
                let mut off_stack = [u64::MAX; 16];
                let mut every_count_read = true;
                for cpu in 0..online {
                    let own = cpu == cpu_id as usize;
                    match crate::PER_CPU_SCHEDULER[cpu].try_lock() {
                        Some(g) => match g.as_ref() {
                            Some(sc) => {
                                off_stack[cpu] = sc.off_stack_entries();
                                if !own {
                                    current[cpu] = sc.current_task().map(|t| t.slot() as u16).unwrap_or(0);
                                    ready[cpu] = sc.active_runnable_count() as u16;
                                }
                            }
                            None => every_count_read = false,
                        },
                        None => every_count_read = false,
                    }
                    if own {
                        // This tick is this CPU's entry: what it runs is
                        // whatever the tick interrupted.
                        current[cpu] = 65534;
                        ready[cpu] = 65534;
                    }
                }
                // Each guard above dropped at the end of its iteration, so
                // this CPU's own lock is free again for the tick below.
                let print_now = every_count_read
                    || Timer::get_ticks() >= RESCHED_DIAG_TICK + RESCHED_DIAG_WAIT_TICKS;
                // ADR-034 reaper health per CPU: (reaper passes, tick of
                // the last pass, reclaim items pending, queue high-water).
                // The reaper runs when its CPU idles and on every death on
                // it, so pending or high-water above 1 means a vehicle
                // stopped running; an old last-pass tick alone means only
                // no idle and no death since. Lock-free reads.
                let mut reaper = [(0u64, 0u64, 0u64, 0u64); 16];
                for (slot, stats) in reaper
                    .iter_mut()
                    .zip(crate::PER_CPU_REAPER_STATS.iter())
                    .take(online)
                {
                    let s = stats.snapshot();
                    *slot = (s.passes, s.last_pass_tick, s.pending, s.high_water);
                }
                let accepted = print_now && crate::io::try_print_serial_first(format_args!(
                    "[sched] reschedule kicks: sent {}, handled {}, switched {}; tasks/cpu {:?}; current {:?}; runnable {:?}; tick {}; off-stack entries/cpu {:?}; reaper (passes, last pass tick, pending, high-water)/cpu {:?}; policy queries submitted {} answered {} expired {} retried {}; boot stamps fbcon +{} loop +{} aps +{} Mcycles\n",
                    crate::RESCHED_KICKS_SENT.load(core::sync::atomic::Ordering::Relaxed),
                    crate::RESCHED_KICKS_HANDLED.load(core::sync::atomic::Ordering::Relaxed),
                    crate::RESCHED_KICKS_SWITCHED.load(core::sync::atomic::Ordering::Relaxed),
                    &per_cpu[..online],
                    &current[..online],
                    &ready[..online],
                    Timer::get_ticks(),
                    &off_stack[..online],
                    &reaper[..online],
                    crate::policy::POLICY_QUERIES_SUBMITTED.load(core::sync::atomic::Ordering::Relaxed),
                    crate::policy::POLICY_QUERIES_ANSWERED.load(core::sync::atomic::Ordering::Relaxed),
                    crate::policy::POLICY_QUERIES_EXPIRED.load(core::sync::atomic::Ordering::Relaxed),
                    crate::policy::POLICY_QUERIES_RETRIED.load(core::sync::atomic::Ordering::Relaxed),
                    crate::BOOT_STAMP_MCYCLES[0].load(core::sync::atomic::Ordering::Relaxed),
                    crate::BOOT_STAMP_MCYCLES[1].load(core::sync::atomic::Ordering::Relaxed),
                    crate::BOOT_STAMP_MCYCLES[2].load(core::sync::atomic::Ordering::Relaxed),
                ));
                if accepted {
                    RESCHED_DIAG_PRINTED.store(true, core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        // SAFETY: TPIDR_EL1 initialized after boot; cpu_id is a pure read.
        let cpu_id = unsafe { crate::arch::aarch64::percpu::current_percpu().cpu_id() };
        if cpu_id == 0 {
            crate::audit::drain::drain_tick();
            crate::policy::expire_pending_queries();
        }
    }
    #[cfg(all(not(test), target_arch = "riscv64"))]
    {
        // SAFETY: `tp` initialized after boot; cpu_id is a pure read.
        let cpu_id = unsafe { crate::arch::riscv64::percpu::current_percpu().cpu_id() };
        if cpu_id == 0 {
            crate::audit::drain::drain_tick();
            crate::policy::expire_pending_queries();
        }
    }

    // Tick scheduler and potentially switch tasks. The decision is made
    // under the lock; a broken switch is reported once the guard has
    // dropped (`broken_switch_halt`).
    let decision = if let Some(mut sched_guard) = crate::local_scheduler().try_lock() {
        if let Some(sched) = sched_guard.as_mut() {
            // A plain-spinlock holder is never descheduled, and neither is
            // the boot context before `crate::boot_handoff` (the idle task
            // still finishing PCI scan / AP bring-up): account the tick but
            // keep the interrupted context on the CPU. Its slice, if
            // expired, is collected at the first tick after release.
            let tick = if crate::preemption_held() || crate::boot_context_holds_cpu() {
                TickKind::AccountOnly
            } else {
                TickKind::Schedule
            };
            sched.timer_entry(current_sp, interrupted, tick).map(|new_sp| match tick {
                TickKind::AccountOnly => (current_sp, None),
                TickKind::Schedule => {
                    crate::set_local_cpu_idle(sched.current_is_idle());
                    if new_sp != current_sp {
                        // Context switch occurred — collect platform hint
                        (new_sp, switch_hint_for_current(sched))
                    } else {
                        (current_sp, None)
                    }
                }
            })
        } else {
            Ok((current_sp, None))
        }
    } else {
        Ok((current_sp, None)) // Lock contention — skip this tick
    };
    // Reported once the guard has dropped (`broken_switch_halt`).
    match decision {
        Ok(resume) => resume,
        Err(stop) => {
            interrupt_entry_stopped(stop);
            (current_sp, None)
        }
    }
}

/// What the timer entry does with a tick it accepts
/// ([`Scheduler::timer_entry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickKind {
    /// Account the tick, then make a switch decision if the current
    /// task's slice has expired or it is no longer Running.
    Schedule,
    /// Account the tick and keep the interrupted context on the CPU: it
    /// holds a plain spinlock, or it is the boot context before hand-off.
    AccountOnly,
}

/// Why an interrupt entry (`on_timer_isr`, `on_resched_ipi`) made no
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptEntryStop {
    /// The entry check refused it: nothing changed but the refusal counts.
    OffStack(OffStack),
    /// The scheduler cannot continue.
    Broken(BrokenSwitch),
}

/// What an interrupt entry does once it has stopped, after its scheduler
/// guard has dropped. Returns only for a refusal short of the bound, and
/// the entry then resumes the frame it was handed, with no hint.
///
/// What a refusal leads to is [`OffStack::at_interrupt_entry`]'s answer: an
/// isolated one continues, the first on each CPU logged (`try_print`: under
/// contention the line is dropped, and the count on the `[sched]` line
/// still shows it); a run of [`MAX_CONSECUTIVE_OFF_STACK`] halts the CPU
/// with a report, as does any [`BrokenSwitch`].
fn interrupt_entry_stopped(stop: InterruptEntryStop) {
    match stop {
        InterruptEntryStop::Broken(broken) => broken_switch_halt(broken),
        InterruptEntryStop::OffStack(off) => match off.at_interrupt_entry() {
            OnRefusal::Halt => broken_switch_halt(BrokenSwitch::OffStackRun(off)),
            OnRefusal::Resume { first_on_cpu: true } => {
                crate::io::try_print(format_args!(
                    "[sched] scheduler entry refused: frame {:#x} is not on the kernel stack of {:?} (first on this CPU)\n",
                    off.frame, off.on_cpu
                ));
            }
            OnRefusal::Resume { first_on_cpu: false } => {}
        },
    }
}

/// The platform hint for the task the scheduler just made current:
/// its kernel stack top, the page-table root to load and its slot.
///
/// The one place every switch-away passes through with the scheduler
/// lock still held (`on_timer_isr`, `on_resched_ipi` and
/// `on_voluntary_yield` all build their hint here, inside their guard),
/// so it is where the outgoing task's FP/SIMD state is saved
/// (`arch::fp_switch_out`, ADR-041 § 3 step 1). The save must precede
/// the lock drop: once the lock is released another CPU may take both
/// scheduler locks, migrate the outgoing task (it is Ready) and restore
/// from its area, so the area has to be complete before any other CPU
/// can observe the task as not Running (ADR-041 § 2). The restore of the
/// incoming task happens after the drop, where the architecture applies
/// the hint. On x86_64 and riscv64 `fp_switch_out` is a no-op until
/// their areas land (ADR-041 § 4).
fn switch_hint_for_current(sched: &Scheduler) -> Option<ContextSwitchHint> {
    sched.current_task_ref().map(|task| {
        let page_table_root = if task.page_table_root != 0 {
            task.page_table_root
        } else {
            crate::kernel_page_table_root()
        };
        let task_slot = task.id.slot();
        crate::arch::fp_switch_out(task_slot);
        ContextSwitchHint {
            kernel_stack_top: task.kernel_stack_top,
            page_table_root,
            task_slot,
        }
    })
}

/// Reschedule-IPI handler, portable half. A CPU receives this interrupt
/// when another CPU woke a task that lives on this CPU's scheduler
/// (`crate::wake_task_on_cpu` and friends send it after dropping the
/// scheduler lock). Without it a core sitting in `hlt` noticed a wake
/// only at its next timer tick — up to 10 ms per IPC hop, which on a
/// 12-thread machine made every service-to-service exchange crawl.
///
/// Same lock discipline as `on_timer_isr`: `try_lock`, and a contended
/// lock means the wake is picked up at the next tick instead. No timer
/// tick, no time-slice accounting, no EOI here (the arch half does EOI).
///
/// `current_sp` is the address of the frame the interrupt just pushed, and
/// the entry check treats it as `on_timer_isr` does: a refused entry
/// returns it with no hint, having changed no scheduler state.
pub fn on_resched_ipi(current_sp: u64) -> (u64, Option<ContextSwitchHint>) {
    // Same rule as the timer: never switch away from a spinlock holder,
    // nor from the boot context before hand-off.
    if crate::preemption_held() || crate::boot_context_holds_cpu() {
        return (current_sp, None);
    }
    let decision = if let Some(mut sched_guard) = crate::local_scheduler().try_lock() {
        if let Some(sched) = sched_guard.as_mut() {
            sched.kick_entry(current_sp).map(|new_sp| {
                crate::set_local_cpu_idle(sched.current_is_idle());
                if new_sp != current_sp {
                    (new_sp, switch_hint_for_current(sched))
                } else {
                    (current_sp, None)
                }
            })
        } else {
            Ok((current_sp, None))
        }
    } else {
        Ok((current_sp, None))
    };
    // Reported once the guard has dropped (`broken_switch_halt`).
    match decision {
        Ok(resume) => resume,
        Err(stop) => {
            interrupt_entry_stopped(stop);
            (current_sp, None)
        }
    }
}

/// Voluntary yield handler: save context and schedule next task.
///
/// Unlike `on_timer_isr`, this:
/// - Uses regular lock (not try_lock) — caller must not hold the scheduler lock
/// - Always saves current_sp (even for Blocked/Terminated tasks)
/// - Does not tick the timer or wake IRQ waiters
/// - Does not send EOI (no hardware interrupt to acknowledge)
///
/// Called from `yield_save_and_switch` (assembly trampoline) with interrupts
/// disabled. The caller built a synthetic SavedContext on the kernel stack;
/// current_sp points to it.
///
/// That frame is what the entry check compares with the kernel stack of
/// the task this CPU is recorded as running. A yield it refuses halts the
/// CPU at once ([`BrokenSwitch::YieldOffStack`]): unlike an interrupt
/// entry's, its frame cannot be resumed.
pub fn on_voluntary_yield(current_sp: u64) -> (u64, Option<ContextSwitchHint>) {
    // Yielding while holding a plain spinlock would park the lock with a
    // task that is not running — the deadlock PREEMPT_DEPTH exists to
    // rule out. Every caller drops its locks first (the Blocking pattern,
    // .claude/rules/scheduling.md). Checked on every yield, in the release
    // builds every boot runs: one per-CPU counter read. Host stub returns
    // false.
    if crate::preemption_held() {
        broken_switch_halt(BrokenSwitch::YieldHoldingSpinlock);
    }
    // The trampoline masked interrupts before calling here, and that mask,
    // not the scheduler guard, is what keeps them off from the switch
    // decision to the stack switch: the guard restores the state it found
    // when it drops, which must already be masked. A timer interrupt in
    // that stretch would enter the scheduler on the stack this decision
    // leaves. The entry check refuses such an entry, so scheduler state is
    // safe from it; the architecture's exit path (the hint application,
    // the restore, the `iretq` / `eret` / `sret`) is not, and nothing yet
    // shows that code safe to interrupt (ADR-001 § Task Migration).
    // Checked on every yield, in the release builds every boot runs,
    // before any state changes: one flag read. Host stub returns false.
    if crate::arch::interrupts_enabled() {
        broken_switch_halt(BrokenSwitch::YieldUnmasked);
    }
    let decision = {
        let mut sched_guard = crate::local_scheduler().lock();
        if let Some(sched) = sched_guard.as_mut() {
            sched.yield_entry(current_sp).map(|new_sp| {
                crate::set_local_cpu_idle(sched.current_is_idle());
                if new_sp != current_sp {
                    // Context switch occurred — collect platform hint (and
                    // save the outgoing task's FP/SIMD state, under the lock
                    // we hold)
                    (new_sp, switch_hint_for_current(sched))
                } else {
                    (current_sp, None)
                }
            })
        } else {
            Ok((current_sp, None))
        }
    };
    // Reported once the guard has dropped (`broken_switch_halt`).
    match decision {
        Ok(resume) => resume,
        Err(broken) => broken_switch_halt(broken),
    }
}

/// SCAFFOLDING: maximum number of tasks per CPU.
/// Why: heap-allocated per-CPU; raised from 32 to support multi-core workloads.
///      Per-priority ready queues keep scheduling O(1) at this size.
/// Replace when: a single CPU is regularly seeing > 100 active tasks, or AI
///      inference services start spawning per-request worker tasks. Must stay
///      in sync with the `MAX_TASKS` re-export in lib.rs and `TASK_CPU_MAP`'s
///      array size. See docs/ASSUMPTIONS.md.
const MAX_TASKS: usize = 256;

/// ARCHITECTURAL: priority taxonomy is 4 bands — Idle / Low / Normal / High+Critical.
///
/// Band mapping: priority / 64 → band index (0..3).
///   Band 0: IDLE (priority 0-63)
///   Band 1: LOW  (priority 64-127)
///   Band 2: NORMAL (priority 128-191)
///   Band 3: HIGH + CRITICAL (priority 192-255)
const NUM_PRIORITY_BANDS: usize = 4;

/// Map a task priority to a ready-queue band index.
fn priority_to_band(p: Priority) -> usize {
    (p.0 as usize / 64).min(NUM_PRIORITY_BANDS - 1)
}

/// Scheduler state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerState {
    Uninitialized,
    Initialized,
    Running,
    Paused,
}

/// Priority-aware task scheduler with per-band ready queues.
///
/// Invariants:
/// - At most one task is Running: the current task, the one `on_cpu()`
///   names as `OnCpu::Task`. There is none while a purged task runs its
///   death path (`OnCpu::Dying`)
/// - Ready tasks are enqueued in their priority band's VecDeque
/// - Timer ticks decrement `time_remaining` on the running task
/// - `runnable_count` tracks non-idle Ready + Running tasks
/// - Every task whose kernel stack this CPU may be executing on is the
///   idle task (on this CPU's idle stack), the task `on_cpu()` names
///   (current or dying), or the one `leaving()` names, and `remove_task`
///   refuses all three (ADR-001 § Task Migration)
/// - Scheduler state is written on behalf of the CPU's current stack only
///   through a [`SchedulerEntry`], which `note_entry` gives only to an
///   entry whose frame lies on the stack of the task `on_cpu()` names, and
///   which stops being usable at the first switch decision
///
/// The task array is heap-allocated (Vec) so MAX_TASKS can scale without
/// risking stack overflow. Ready queues provide O(1) scheduling by popping
/// from the highest non-empty band.
pub struct Scheduler {
    /// All tasks indexed by TaskId (heap-allocated)
    tasks: Vec<Option<Task>>,
    /// Per-priority-band ready queues. Band 3 (highest) checked first.
    /// Uses lazy removal: stale entries (Blocked/Terminated) are skipped on pop.
    ready_queues: [VecDeque<TaskId>; NUM_PRIORITY_BANDS],
    /// Number of active tasks (present in the tasks array)
    task_count: usize,
    /// Number of non-idle runnable tasks (Ready + Running, excluding idle task 0)
    runnable_count: usize,
    /// Which kernel stack this CPU is on: the task it runs (`on_cpu`), the
    /// task its last switch decision left (`leaving`), and the counts of
    /// entries refused because their frame was not on `on_cpu`'s stack.
    /// Read through `on_cpu()`, `current_task()`, `leaving()` and
    /// `off_stack_entries()`; changed by `init`, `note_entry`, `schedule`,
    /// `purge_task` and `reap_slot` ([`entry::EntryState`]).
    entry_state: EntryState,
    /// Number of scheduler ticks
    total_ticks: u64,
    /// Scheduler state
    state: SchedulerState,
}

impl Scheduler {
    /// Create a new scheduler.
    ///
    /// The task Vec and ready-queue VecDeques are heap-allocated, so only
    /// ~128 bytes of Scheduler metadata lands on the stack. Safe for
    /// 256KB boot stacks even at MAX_TASKS=256+.
    pub fn new() -> Self {
        Scheduler {
            tasks: {
                let mut v = Vec::with_capacity(MAX_TASKS);
                v.resize_with(MAX_TASKS, || None);
                v
            },
            ready_queues: [
                VecDeque::with_capacity(MAX_TASKS),
                VecDeque::with_capacity(MAX_TASKS),
                VecDeque::with_capacity(MAX_TASKS),
                VecDeque::with_capacity(MAX_TASKS),
            ],
            task_count: 0,
            runnable_count: 0,
            entry_state: EntryState::new(),
            total_ticks: 0,
            state: SchedulerState::Uninitialized,
        }
    }
}

impl Default for Scheduler {
    fn default() -> Self { Self::new() }
}

impl Scheduler {
    /// Heap-allocate a Scheduler directly.
    ///
    /// Equivalent to `Box::new(Scheduler::new())` but makes the intent
    /// explicit: the Vec/VecDeque internals are on the heap, and the
    /// Scheduler metadata struct (~128 bytes) passes through the stack
    /// only briefly during the Box move.
    pub fn new_boxed() -> Box<Self> {
        Box::new(Self::new())
    }

    /// Initialize the scheduler of CPU `cpu` with its idle task, on
    /// `idle_stack`.
    ///
    /// `idle_stack` is this CPU's idle stack: the kernel-heap stack the CPU
    /// moves its boot context onto before its first interrupt enable
    /// (ADR-001 § Task Migration). The idle task is the context running
    /// now, so it starts Running and current.
    ///
    /// `cpu` is the index of the `PER_CPU_SCHEDULER` slot this scheduler is
    /// installed in. Every [`SchedulerEntry`] it gives out carries it, and
    /// it refuses one that carries another.
    pub fn init(&mut self, idle_stack: KernelStack, cpu: usize) -> Result<(), ScheduleError> {
        // Create idle task (always runnable, lowest priority)
        // Idle task MUST be always ready to service: blocking requires a ready task to exist.
        // The idle task is the flow already running (the boot context's
        // idle loop), so it has no entry point to record and no saved
        // context yet: `saved_sp` is 0 until the first switch away from it.
        let mut idle_task = Task::new_with_stack(
            TaskId::IDLE,
            0,
            idle_stack.top(),
            Priority::IDLE,
        );
        // `new_with_stack` constructs a task `Created`, awaiting its
        // process's identity (ADR-018 § 5). The idle task has no process
        // and nothing to wait for: `init` is its admission (Created →
        // Ready), and it is executing right now, on the boot context
        // (Ready → Running). Both steps are in the table.
        idle_task
            .transition_to(TaskState::Ready)
            .and_then(|()| idle_task.transition_to(TaskState::Running))
            .map_err(|_| ScheduleError::InvalidTaskState)?;

        self.tasks[0] = Some(idle_task);
        self.task_count = 1;
        self.entry_state.start(cpu, TaskId::IDLE);
        self.state = SchedulerState::Running;

        Ok(())
    }

    /// The idle stack this scheduler recorded for its idle task, read back
    /// from the task record. `None` before `init`, or if the record's top
    /// names no [`KernelStack`].
    ///
    /// Each CPU checks its stack pointer against this before its first
    /// interrupt enable: read back from the scheduler, not taken from the
    /// value the CPU switched to, so a scheduler initialized with the wrong
    /// stack is caught too.
    pub fn idle_stack(&self) -> Option<KernelStack> {
        self.tasks
            .first()
            .and_then(Option::as_ref)
            .filter(|task| task.id.is_idle())
            .and_then(|task| KernelStack::from_top(task.kernel_stack_top))
    }

    /// Create and add a new task. **Test-only fixture.**
    ///
    /// This picks a slot by a per-CPU-local `tasks[]` scan, which is NOT a
    /// globally-arbitrated slot (two CPUs would collide). The production spawn
    /// path goes through `crate::claim_task_slot` + [`create_isr_task`]; this
    /// helper exists only so unit tests can add a task without an ISR context.
    /// `#[cfg(test)]` enforces that no production caller bypasses the global
    /// allocator.
    #[cfg(test)]
    pub fn create_task(&mut self, priority: Priority) -> Result<TaskId, ScheduleError> {
        // Find first free slot (skip slot 0 = idle task)
        let slot = (1..MAX_TASKS)
            .find(|&i| self.tasks[i].is_none())
            .ok_or(ScheduleError::NoReadyTasks)?;

        let task_id = TaskId::new(slot as u32, crate::task_generation(slot as u32));
        let mut task = Task::new(task_id, priority);
        task.in_ready_queue = true;

        let band = priority_to_band(priority);
        self.tasks[slot] = Some(task);
        self.task_count += 1;
        self.runnable_count += 1;
        self.ready_queues[band].push_back(task_id);

        Ok(task_id)
    }

    /// Create a task with a pre-initialized kernel stack for ISR-driven context switching
    ///
    /// The caller must allocate a kernel stack, set up an initial SavedContext
    /// on it, and pass the resulting saved_sp. On first dispatch the task
    /// starts wherever that frame says: the entry point is the frame's, not
    /// an argument here.
    ///
    /// The task is placed in its slot in `TaskState::Created`: in no ready
    /// queue and not counted runnable, so no scheduling decision on this
    /// CPU can select it. It runs only after [`Scheduler::admit`], which
    /// takes the witness that its process has its Principal and grants
    /// (ADR-018 § 5). A caller that cannot admit it calls
    /// [`Scheduler::discard_created`].
    pub fn create_isr_task(
        &mut self,
        slot: usize,
        saved_sp: u64,
        stack_top: u64,
        priority: Priority,
    ) -> Result<TaskId, ScheduleError> {
        // The slot is arbitrated by the GLOBAL allocator (`crate::claim_task_slot`)
        // before this call, not by a per-CPU `tasks[]` scan. The slot namespace
        // is shared across all CPUs — `TASK_CPU_MAP`, `TASK_GENERATION`, and
        // ADR-034's `(slot, generation)` identity all index by global slot — so
        // only a global claim guarantees two CPUs spawning concurrently never
        // get the same slot. This method just places the task at the already
        // claimed slot.
        //
        // Defensive: slot 0 is the idle task and an out-of-range slot is a
        // caller bug (claim_task_slot only ever returns [1, MAX_TASKS)).
        if slot == 0 || slot >= MAX_TASKS {
            return Err(ScheduleError::NoReadyTasks);
        }
        // An occupied slot would mean the caller's global claim raced a
        // still-live task — unreachable, since the reaper releases the global
        // bit only AFTER clearing the local entry, so a claimed-free bit implies
        // an empty local slot. Return the SlotOccupied variant (not
        // NoReadyTasks) so the caller fails SAFE: the slot is in use, so its
        // global bit must stay SET and must NOT be released.
        if self.tasks[slot].is_some() {
            return Err(ScheduleError::SlotOccupied);
        }

        let task_id = TaskId::new(slot as u32, crate::task_generation(slot as u32));
        let task = Task::new_with_stack(task_id, saved_sp, stack_top, priority);

        // Created: the slot is occupied and counted, and that is all. No
        // ready-queue entry and no `runnable_count`: `admit` adds both.
        self.tasks[slot] = Some(task);
        self.task_count += 1;

        Ok(task_id)
    }

    /// Admit a `Created` task: make it `Ready` and enqueue it (ADR-018 § 5).
    ///
    /// `bound` is the witness that the task's process has its Principal
    /// bound, which `CapabilityManager::bind_principal` returns and which
    /// the spawn paths reach only after the process is registered and its
    /// grants are installed. The witness is consumed: one bind admits one
    /// task. It must name the task's own process, so a witness obtained
    /// for one process cannot admit another's task.
    ///
    /// Errors, each leaving the task exactly as it was:
    /// - `TaskNotFound`: no task with this id (generation-checked).
    /// - `InvalidTaskState`: the task is not `Created`, or the witness is
    ///   for a different process.
    ///
    /// This is the only transition out of `Created` that leaves a task in
    /// the scheduler, and the only place a spawned task enters a ready
    /// queue for the first time. The caller holds this scheduler's lock and
    /// kicks the CPU after dropping it, as for any wake.
    pub fn admit(&mut self, task_id: TaskId, bound: IdentityBound) -> Result<(), ScheduleError> {
        let band = {
            let task = self.get_task_mut(task_id).ok_or(ScheduleError::TaskNotFound)?;
            if task.state() != TaskState::Created {
                return Err(ScheduleError::InvalidTaskState);
            }
            if task.process_id != Some(bound.process_id()) {
                return Err(ScheduleError::InvalidTaskState);
            }
            task.transition_to(TaskState::Ready)
                .map_err(|_| ScheduleError::InvalidTaskState)?;
            task.in_ready_queue = true;
            priority_to_band(task.priority)
        };
        self.runnable_count += 1;
        self.ready_queues[band].push_back(task_id);
        Ok(())
    }

    /// Remove a `Created` task that will not be admitted, returning it so
    /// the caller can free its kernel stack and its process.
    ///
    /// A `Created` task was never selected by any scheduling decision, so
    /// no CPU is on its kernel stack, its page-table root or its slot, and
    /// it is in no ready queue: removal is the whole of its scheduler-side
    /// teardown, with nothing deferred to the reaper (ADR-034 § 3). The
    /// lookup is generation-checked and the task must be `Created`; any
    /// other task is refused and left untouched, so this can never take a
    /// task that has run.
    ///
    /// The caller bumps the slot's generation under this same lock hold and
    /// releases the global slot bit after dropping it, the order
    /// [`Scheduler::reap_slot`]'s caller follows.
    pub fn discard_created(&mut self, task_id: TaskId) -> Result<Task, ScheduleError> {
        let task = self.get_task(task_id).ok_or(ScheduleError::TaskNotFound)?;
        if task.state() != TaskState::Created {
            return Err(ScheduleError::InvalidTaskState);
        }
        let task = self
            .tasks
            .get_mut(task_id.slot() as usize)
            .and_then(Option::take)
            .ok_or(ScheduleError::TaskNotFound)?;
        self.task_count = self.task_count.saturating_sub(1);
        Ok(task)
    }

    /// Check if current task's time slice has expired
    fn time_slice_expired(&self) -> bool {
        if let Some(task_id) = self.current_task() {
            if let Some(task) = self.get_task(task_id) {
                // Force reschedule if current task is no longer Running
                // (e.g., terminated via SYS_EXIT or killed by page fault)
                if task.state() != TaskState::Running {
                    return true;
                }
                return task.time_slice_expired();
            }
        }
        false
    }

    /// Perform a context switch - select next ready task by priority
    ///
    /// Transitions scheduler to Running state on first invocation.
    ///
    /// Consumes the [`SchedulerEntry`] its entry point got from
    /// `note_entry`, and refuses one that is no longer usable
    /// (`BrokenSwitch::TokenRefused`) before it writes anything: a second
    /// decision in one entry would overwrite `leaving` while the CPU is
    /// still on the first one's stack. So `leaving` is clear here, and the
    /// decision records in it the task it leaves when it makes a different
    /// one current, a dying task's terminal switch included. A re-pick of
    /// the same task leaves it clear: that task stays protected as the
    /// task `on_cpu()` names.
    fn schedule(&mut self, entry: SchedulerEntry) -> Result<TaskId, BrokenSwitch> {
        self.entry_usable(&entry)?;

        // Save current task state — push to ready queue if it was Running.
        // A dying task is not the current task: nothing re-queues it.
        if let Some(task_id) = self.current_task() {
            // Extract priority before mutating, to avoid overlapping borrows
            let enqueue_band = {
                if let Some(task) = self.tasks.get_mut(task_id.slot() as usize).and_then(|t| t.as_mut()) {
                    // The guard is not redundant with the transition's own
                    // check: Blocked → Ready is in the table too (it is a
                    // wake), and a current task that blocked itself must
                    // stay Blocked here.
                    if task.state() == TaskState::Running
                        && task.transition_to(TaskState::Ready).is_ok()
                    {
                        task.reset_time_slice();
                        if !task.in_ready_queue {
                            task.in_ready_queue = true;
                            Some(priority_to_band(task.priority))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(band) = enqueue_band {
                self.ready_queues[band].push_back(task_id);
            }
        }

        // Find next ready task (O(1) via priority queues)
        let next_task = self
            .find_next_ready_task()
            .map_err(BrokenSwitch::ScheduleFailed)?;

        // Update task state. `find_next_ready_task` returned this task
        // because it is Ready, under this same borrow, so the transition
        // is in the table; if it ever is not, the decision is refused
        // here, before `on_cpu` names a task that is not Running.
        if let Some(task) = self.get_task_mut(next_task) {
            task.transition_to(TaskState::Running)
                .map_err(|_| BrokenSwitch::ScheduleFailed(ScheduleError::InvalidTaskState))?;
            task.schedule_count += 1;
        }

        // `next_task` is current, and `leaving` names the task this
        // decision left, if it left one.
        self.entry_state.switch_to(next_task);

        // Transition to Running state on first schedule
        if self.state == SchedulerState::Initialized {
            self.state = SchedulerState::Running;
        }

        Ok(next_task)
    }

    /// Find the next ready task using per-priority-band queues — O(1) amortized.
    ///
    /// Pops from the highest non-empty band. Stale entries (tasks that were
    /// blocked/terminated since being enqueued) are lazily skipped.
    /// Round-robin within each band is automatic: push_back on enqueue,
    /// pop_front on schedule.
    ///
    /// A queue entry stands for the exact task that was enqueued, slot and
    /// generation. Entries are cleaned lazily, so one can outlive its task:
    /// the task blocks or is moved to another CPU with its entry still
    /// queued, dies, is reaped, and the slot is claimed for a new task on
    /// this CPU before the entry is popped. Such an entry is dropped
    /// without touching the slot's new occupant, which has its own entry
    /// and its own `in_ready_queue` flag.
    fn find_next_ready_task(&mut self) -> Result<TaskId, ScheduleError> {
        // Check bands from highest (3) to lowest (0)
        for band in (0..NUM_PRIORITY_BANDS).rev() {
            while let Some(tid) = self.ready_queues[band].pop_front() {
                let idx = tid.slot() as usize;
                if let Some(Some(task)) = self.tasks.get_mut(idx) {
                    if task.id != tid {
                        // An earlier occupant's entry. Returning `tid`
                        // would hand `schedule()` an id no lookup
                        // resolves; clearing the flag would let the
                        // occupant be enqueued a second time.
                        continue;
                    }
                    if task.state() == TaskState::Ready {
                        task.in_ready_queue = false;
                        return Ok(tid);
                    }
                    // Stale entry — task was blocked/terminated since enqueuing
                    task.in_ready_queue = false;
                }
            }
        }

        // Fallback: idle task (always ready as last resort)
        if let Some(Some(task)) = self.tasks.first() {
            if task.state() == TaskState::Ready {
                return Ok(TaskId::IDLE);
            }
        }

        Err(ScheduleError::NoReadyTasks)
    }

    /// The current task: the one this CPU runs and accounts ticks to.
    /// `None` before `init`, and while a purged task runs its death path
    /// on this CPU (`OnCpu::Dying`): a dying task is on the CPU's stack but
    /// is no longer its current task.
    pub fn current_task(&self) -> Option<TaskId> {
        self.entry_state.on_cpu().current()
    }

    /// Get a reference to the current running task
    pub fn current_task_ref(&self) -> Option<&Task> {
        self.current_task().and_then(|id| self.get_task(id))
    }

    /// Which task's kernel stack this CPU is on, as this scheduler records
    /// it: its current task, or a dying one.
    pub fn on_cpu(&self) -> OnCpu {
        self.entry_state.on_cpu()
    }

    /// The task this CPU's last switch decision left, whose kernel stack
    /// the CPU may still be on: the decision is made under this
    /// scheduler's lock, and the CPU leaves the old stack only after the
    /// lock drops, at the `eret` / `iretq` / `sret` onto the next frame.
    /// Set by `schedule()`; cleared by the next entry `note_entry` accepts,
    /// and by `reap_slot` when it names the task being reaped. Migration
    /// refuses it meanwhile (ADR-001 § Task Migration).
    pub fn leaving(&self) -> Option<TaskId> {
        self.entry_state.leaving()
    }

    /// Scheduler entries refused on this CPU since boot because their
    /// frame was not on the stack of the task `on_cpu()` named. Zero with
    /// interrupts masked from every entry to its stack switch.
    pub fn off_stack_entries(&self) -> u64 {
        self.entry_state.off_stack_total()
    }

    /// The entry check (ADR-001 § Task Migration). `frame` is the address
    /// of the frame this entry was handed: the one the trap or the yield
    /// trampoline just pushed, on the stack the CPU was running on.
    ///
    /// `Ok` exactly when `frame` lies in the kernel stack of the task
    /// `on_cpu()` names: the current task (the idle task on this CPU's
    /// idle stack) or a dying one. The CPU is then on the stack of the
    /// task it resumed, so it has left the stack of the task its last
    /// decision left, and `leaving` is cleared. The [`SchedulerEntry`]
    /// returned is what every method that writes on the strength of this
    /// check takes.
    ///
    /// `Err(OffStack)` otherwise: the entry is inside the window between a
    /// switch decision and its stack switch (the frame is on the stack
    /// that decision left), or on a stack that is no task's. Nothing has
    /// changed but the refusal counts, and the caller makes no other call
    /// on this scheduler in this entry.
    ///
    /// Called first under the lock by each entry point (`on_timer_isr`,
    /// `on_resched_ipi`, `on_voluntary_yield`, through `timer_entry`,
    /// `kick_entry` and `yield_entry`), the timer's tick-only path
    /// included. A path that returns without taking the lock (a contended
    /// `try_lock`, the kick declining while a plain spinlock or the boot
    /// context holds the CPU) is not checked and leaves `leaving` set,
    /// which only delays a migration.
    ///
    /// The check does not rest on interrupts being masked between a
    /// decision and its stack switch; it is what catches an entry there.
    /// It rests on the stack bounds recorded for each task (every one a
    /// `KERNEL_STACK_SIZE` kernel-heap allocation, the idle stacks
    /// included), on those allocations being disjoint, and on the
    /// architecture passing the real frame address.
    pub fn note_entry(&mut self, frame: u64) -> Result<SchedulerEntry, OffStack> {
        let tasks = &self.tasks;
        self.entry_state.check(frame, |on_cpu| {
            let task = tasks.get(on_cpu.slot() as usize)?.as_ref()?;
            if task.id != on_cpu {
                return None;
            }
            KernelStack::from_top(task.kernel_stack_top)
        })
    }

    /// Whether `entry` may still be written on: every method that takes a
    /// [`SchedulerEntry`] opens with this, before any write
    /// ([`entry::EntryState::usable`]).
    fn entry_usable(&self, entry: &SchedulerEntry) -> Result<(), BrokenSwitch> {
        self.entry_state.usable(entry).map_err(BrokenSwitch::TokenRefused)
    }

    /// The timer entry, under this scheduler's lock: what `on_timer_isr`
    /// does with a tick once it holds the lock. `frame` is the frame the
    /// trap pushed.
    ///
    /// The entry check comes first, and nothing else runs for an entry it
    /// refuses: no IRQ-waiter wake, no tick accounting, no saved-context
    /// write, no decision (`Err(InterruptEntryStop::OffStack)`). An
    /// accepted tick wakes the tasks blocked on the timer IRQ, then
    /// accounts the tick and, for `TickKind::Schedule`, decides. Returns
    /// the frame to resume: `frame` itself when there was no switch.
    pub fn timer_entry(
        &mut self,
        frame: u64,
        interrupted: Interrupted,
        tick: TickKind,
    ) -> Result<u64, InterruptEntryStop> {
        let entry = self.note_entry(frame).map_err(InterruptEntryStop::OffStack)?;

        // Wake any tasks blocked on the timer IRQ (IoWait(0))
        self.wake_irq_waiters(0);

        match tick {
            TickKind::AccountOnly => self.isr_tick_only(entry, interrupted).map(|()| frame),
            TickKind::Schedule => self.isr_tick_and_schedule(entry, interrupted),
        }
        .map_err(InterruptEntryStop::Broken)
    }

    /// The reschedule-interrupt entry, under this scheduler's lock: the
    /// entry check, then [`Scheduler::isr_kick`]. A refused entry is
    /// `Err(InterruptEntryStop::OffStack)` and has changed nothing but the
    /// refusal counts.
    pub fn kick_entry(&mut self, frame: u64) -> Result<u64, InterruptEntryStop> {
        let entry = self.note_entry(frame).map_err(InterruptEntryStop::OffStack)?;
        self.isr_kick(entry).map_err(InterruptEntryStop::Broken)
    }

    /// The yield entry, under this scheduler's lock: the entry check, then
    /// [`Scheduler::voluntary_yield`]. A refused yield is not resumed: it
    /// is `Err(BrokenSwitch::YieldOffStack)`, which halts the CPU, at the
    /// first refusal and with nothing changed but the refusal counts.
    pub fn yield_entry(&mut self, frame: u64) -> Result<u64, BrokenSwitch> {
        let entry = self.note_entry(frame).map_err(BrokenSwitch::YieldOffStack)?;
        self.voluntary_yield(entry)
    }

    /// The accounting half of a timer tick: release the current task's
    /// kernel hold if the tick found it in user mode, count the tick,
    /// record the Running task's context pointer, and charge its time
    /// slice. No scheduling decision. `on_timer_isr` uses this alone while
    /// the interrupted context holds a plain spinlock (`PREEMPT_DEPTH`
    /// non-zero) or is the boot context: the holder keeps the CPU, and an
    /// expired slice is collected at the first tick after it releases.
    ///
    /// The context pointer it records is the frame `entry` was checked
    /// with. `Err(BrokenSwitch::TokenRefused)`, with nothing written, for
    /// an entry spent after a switch: the frame would be stored as the
    /// saved context of a task the CPU is not on.
    pub fn isr_tick_only(
        &mut self,
        entry: SchedulerEntry,
        interrupted: Interrupted,
    ) -> Result<(), BrokenSwitch> {
        self.entry_usable(&entry)?;
        self.tick_account(entry.frame(), interrupted);
        Ok(())
    }

    /// The writes of [`Scheduler::isr_tick_only`], for a caller that has
    /// already asked `entry_usable` in this entry. `frame` is that entry's.
    fn tick_account(&mut self, frame: u64, interrupted: Interrupted) {
        // A tick that lands in user mode is the kernel seeing the current
        // task arrive from there: its hold, if it had one, is over.
        self.timer_arrival(interrupted);

        self.total_ticks += 1;

        // Save current task's context stack pointer and tick its time slice.
        // Only save it for Running tasks — Blocked/Terminated tasks have a
        // synthetic SavedContext on their kernel stack that must be preserved
        // so they resume correctly when woken/re-scheduled.
        if let Some(task_id) = self.current_task() {
            if let Some(task) = self.get_task_mut(task_id) {
                if task.state() == TaskState::Running {
                    task.saved_sp = frame;
                }
                task.tick();
            }
        }
    }

    /// The saved frame of the task `schedule()` just made current, or why
    /// there is none ([`BrokenSwitch`]). The one place the three entry
    /// points (`isr_tick_and_schedule`, `isr_kick`, `voluntary_yield`)
    /// turn a schedule decision into a frame to resume, so none of them
    /// can return the interrupted frame after the current task has moved.
    fn frame_of_scheduled(
        &self,
        scheduled: Result<TaskId, BrokenSwitch>,
    ) -> Result<u64, BrokenSwitch> {
        let next = scheduled?;
        let task = self
            .get_task(next)
            .ok_or(BrokenSwitch::NoTaskRecord { slot: next.slot() })?;
        if task.saved_sp == 0 {
            return Err(BrokenSwitch::NoSavedFrame { slot: next.slot() });
        }
        Ok(task.saved_sp)
    }

    /// ISR-driven tick and schedule: called from the timer ISR inner handler.
    ///
    /// Saves the interrupted task's stack pointer (the frame `entry` was
    /// checked with), decrements its time slice, and if expired, performs a
    /// schedule and returns the new task's saved stack pointer. If no switch
    /// is needed, returns the entry's frame. `Err` when the task
    /// `schedule()` made current cannot be resumed, or when `entry` is no
    /// longer usable, in which case nothing has been written
    /// ([`BrokenSwitch`]).
    ///
    /// After `schedule()`, `next_task` is the post-switch current task, so
    /// `saved_sp` is read from the correct (incoming) task.
    ///
    /// This method combines tick + schedule into a single call for the ISR
    /// hot path, avoiding multiple lock acquisitions.
    ///
    /// # Safety contract
    /// Must only be called from ISR context with interrupts disabled (inside
    /// the timer ISR stub), since it mutates task state without additional
    /// locking beyond the Spinlock already held by the caller.
    pub fn isr_tick_and_schedule(
        &mut self,
        entry: SchedulerEntry,
        interrupted: Interrupted,
    ) -> Result<u64, BrokenSwitch> {
        // Before the tick accounting and the quiesce park below, which
        // write: `schedule()` asks again, but after them.
        self.entry_usable(&entry)?;
        let frame = entry.frame();
        self.tick_account(frame, interrupted);
        let preempted = self.current_task();

        // ADR-027 Phase 1 quiesce hook: if the current task has a pending
        // channel-quiesce hint, park it into Blocked(ChannelQuiesceWait)
        // before scheduling. Forces schedule() even when the time slice
        // hasn't expired — the parked task is no longer Running and must
        // not stay current.
        let quiesced = self.try_park_current_for_quiesce();

        // Check if time slice expired (or quiesce hook just parked the task)
        if !quiesced && !self.time_slice_expired() {
            return Ok(frame); // No switch needed
        }

        // Time slice expired — select next task
        let scheduled = self.schedule(entry);
        if interrupted == Interrupted::Kernel {
            self.hold_if_switched_away(preempted);
        }
        self.frame_of_scheduled(scheduled)
    }

    /// The timer interrupted `preempted` in kernel mode. If the decision
    /// just made took the CPU from it, hold it on this CPU
    /// (`KernelHold::Held`, ADR-001 § Task Migration): whether it was
    /// moved to Ready or parked by the quiesce hook, it stopped between
    /// two kernel instructions of the tick's choosing, and may have read
    /// per-CPU state it has not used yet. The idle task is not marked: it
    /// never migrates.
    fn hold_if_switched_away(&mut self, preempted: Option<TaskId>) {
        let Some(task_id) = preempted else { return };
        if task_id.is_idle() || self.current_task() == Some(task_id) {
            return;
        }
        if let Some(task) = self.get_task_mut(task_id) {
            task.kernel_hold = KernelHold::Held;
        }
    }

    /// A timer tick arrived in `interrupted` mode. In user mode, the
    /// current task has been back in user mode since any kernel-mode
    /// preemption, so its hold is released. In kernel mode nothing
    /// changes here: the hold is set only if this tick goes on to switch
    /// away from the task (`isr_tick_and_schedule`).
    ///
    /// Private, and called only from the tick accounting: which task "the
    /// current task" is at a tick is a fact the entry check established, so
    /// this write sits behind the same [`SchedulerEntry`] as the others.
    fn timer_arrival(&mut self, interrupted: Interrupted) {
        if interrupted == Interrupted::User {
            self.release_hold_of_current();
        }
    }

    /// The current task has arrived in the kernel from user mode.
    fn release_hold_of_current(&mut self) {
        if let Some(task_id) = self.current_task() {
            if let Some(task) = self.get_task_mut(task_id) {
                task.kernel_hold = KernelHold::Clear;
            }
        }
    }

    /// The caller of the syscall this CPU has just entered: the current
    /// task, its process and its page-table root. `None` when the CPU has
    /// no current task.
    ///
    /// A syscall entry is the current task arriving from user mode, so
    /// this is also where its `KernelHold` is released. That is exact only
    /// if no tick can land between the entry and this call, so every
    /// architecture's syscall entry calls it with interrupts still masked
    /// (ADR-001 § Task Migration). It is the first per-CPU read of the
    /// syscall for the same reason: the caller is found on the CPU the
    /// syscall was made on.
    pub fn syscall_caller(&mut self) -> Option<SyscallCaller> {
        let task_id = self.current_task()?;
        let task = self.get_task_mut(task_id)?;
        task.kernel_hold = KernelHold::Clear;
        Some(SyscallCaller {
            task_id,
            process_id: task
                .process_id
                .unwrap_or(crate::ipc::ProcessId::new(task_id.slot(), 0)),
            page_table_root: task.page_table_root,
        })
    }

    /// Whether the current task is the idle task (slot 0) or there is
    /// no current task — i.e. a reschedule kick would be acted on.
    pub fn current_is_idle(&self) -> bool {
        self.current_task().map(|t| t.slot() == 0).unwrap_or(true)
    }

    /// Reschedule-IPI entry: switch away from an idle or no-longer-Running
    /// current task to the best Ready task, now. A task that is Running
    /// keeps the CPU — the kick exists to wake a halted core, not to
    /// preempt work; preemption stays the timer's job. A CPU with no
    /// current task (a purged task on its death path) is switchable too.
    /// Mirrors the expiry branch of `isr_tick_and_schedule` without the
    /// tick, `Err` included: the frame it saves and returns is the one
    /// `entry` was checked with, and an entry that is no longer usable is
    /// refused before the save.
    pub fn isr_kick(&mut self, entry: SchedulerEntry) -> Result<u64, BrokenSwitch> {
        // Before the save below, which writes.
        self.entry_usable(&entry)?;
        let frame = entry.frame();
        let current = self.current_task();
        let current_keeps_cpu = match current {
            Some(t) if t.slot() != 0 => self
                .get_task(t)
                .map(|task| task.state() == TaskState::Running)
                .unwrap_or(false),
            _ => false,
        };
        if current_keeps_cpu {
            return Ok(frame);
        }
        if let Some(task_id) = current {
            if let Some(task) = self.get_task_mut(task_id) {
                if task.state() == TaskState::Running {
                    task.saved_sp = frame;
                }
            }
        }
        let scheduled = self.schedule(entry);
        self.frame_of_scheduled(scheduled)
    }

    /// Voluntary context switch — called from `on_voluntary_yield`.
    ///
    /// Always saves the entry's frame to `task.saved_sp`, regardless of task state.
    /// This is critical: the caller built a synthetic SavedContext on the kernel
    /// stack that must be preserved. Unlike `isr_tick_and_schedule`, which skips
    /// Blocked tasks (to preserve earlier synthetic contexts), this function
    /// always overwrites because the caller IS the one building the context.
    /// A dying task is not the current task, so nothing is saved for it:
    /// its terminal yield never resumes.
    ///
    /// Unconditionally calls `schedule()` to select the next task. `Err`
    /// when the task it made current cannot be resumed, or when `entry` is
    /// no longer usable, in which case nothing has been written
    /// ([`BrokenSwitch`]).
    pub fn voluntary_yield(&mut self, entry: SchedulerEntry) -> Result<u64, BrokenSwitch> {
        // Before the save and the quiesce park below, which write.
        self.entry_usable(&entry)?;
        let frame = entry.frame();

        // Always save the stack pointer — the caller built a SavedContext that must be
        // preserved for correct resumption regardless of task state.
        if let Some(task_id) = self.current_task() {
            if let Some(task) = self.get_task_mut(task_id) {
                task.saved_sp = frame;
            }
        }

        // ADR-027 Phase 1 quiesce hook: park the current task into
        // Blocked(ChannelQuiesceWait) if its pending hint is set and
        // it's still Running. No-op if a syscall handler already
        // transitioned the task to Blocked (e.g. handle_recv_msg —
        // the existing block reason wins).
        self.try_park_current_for_quiesce();

        // Select next task
        let scheduled = self.schedule(entry);
        self.frame_of_scheduled(scheduled)
    }

    /// Get task by ID — O(1) slot indexing, then generation-validated.
    ///
    /// A `TaskId` whose slot was reclaimed and reused (the reaper bumped the
    /// generation, ADR-034 Phase B) mismatches the live task's generation and
    /// resolves to `None` rather than the new occupant — this is what closes
    /// the `SYS_WAIT_TASK` use-after-free as a structural class, at every
    /// lookup, not just one call site. (Today all generations are 0, so this
    /// is a no-op until the reaper starts bumping.)
    fn get_task(&self, id: TaskId) -> Option<&Task> {
        let task = self.tasks.get(id.slot() as usize)?.as_ref()?;
        if task.id.generation() == id.generation() { Some(task) } else { None }
    }

    /// Get mutable task by ID — O(1) slot indexing, then generation-validated
    /// (see [`Scheduler::get_task`]).
    fn get_task_mut(&mut self, id: TaskId) -> Option<&mut Task> {
        let task = self.tasks.get_mut(id.slot() as usize)?.as_mut()?;
        if task.id.generation() == id.generation() { Some(task) } else { None }
    }

    /// Public mutable task accessor (for setting process_id and page_table_root after creation)
    pub fn get_task_mut_pub(&mut self, id: TaskId) -> Option<&mut Task> {
        self.get_task_mut(id)
    }

    /// Public read-only task accessor (for migration planning / diagnostics).
    pub fn get_task_pub(&self, id: TaskId) -> Option<&Task> {
        self.get_task(id)
    }

    /// Get scheduler statistics
    pub fn stats(&self) -> SchedulerStats {
        SchedulerStats {
            total_ticks: self.total_ticks,
            active_tasks: self.task_count,
            current_task: self.current_task(),
            state: self.state,
        }
    }

    /// Block a task with the given reason
    ///
    /// Moves task from Running or Ready to Blocked state.
    /// If blocking the current running task, immediately reschedules.
    ///
    /// CRITICAL: Idle task (TaskId::0) MUST remain ready at all times.
    /// Blocking the idle task is a fatal error—it cuts off the fallback
    /// task that schedule() relies on to avoid NoReadyTasks.
    ///
    /// Private: kernel code blocks through [`BlockingHold::block_task`],
    /// whose lock was taken with interrupts already masked
    /// ([`lock_local_to_block`]). Nothing here checks the mask: under the
    /// scheduler lock interrupts are off whatever the caller did before it.
    fn block_task(&mut self, task_id: TaskId, reason: BlockReason) -> Result<(), ScheduleError> {
        // Safety check: never block idle task
        if task_id.is_idle() {
            return Err(ScheduleError::InvalidTaskState);
        }

        if let Some(task) = self.get_task_mut(task_id) {
            // Can only block Running or Ready tasks
            if task.state() != TaskState::Running && task.state() != TaskState::Ready {
                return Err(ScheduleError::InvalidTaskState);
            }

            task.transition_to(TaskState::Blocked(reason))
                .map_err(|_| ScheduleError::InvalidTaskState)?;
            // in_ready_queue left as-is; stale entry cleaned lazily on pop
            self.runnable_count = self.runnable_count.saturating_sub(1);

            // The actual context switch is performed by the caller (e.g.,
            // suspend_to_kernel_stack in the syscall handler, or the timer
            // ISR detecting a non-Running current_task). Calling schedule()
            // here would change current_task without switching contexts,
            // desynchronizing the scheduler from the running CPU.
            Ok(())
        } else {
            Err(ScheduleError::TaskNotFound)
        }
    }

    /// Arm the per-channel quiesce protocol on a peer task (ADR-027 Phase 1).
    ///
    /// Called by the syscall handler that begins a channel teardown
    /// (`begin_teardown` returning `TeardownStart::Quiesce`) to make
    /// sure the peer task is not running on any CPU before the kernel
    /// unmaps its channel pages.
    ///
    /// Behavior depends on the task's current state:
    /// - `Running`: sets `pending_quiesce_channel = Some(channel_id_raw)`.
    ///   The scheduler hook (`try_park_current_for_quiesce`) parks the
    ///   task at next ISR tick or voluntary yield (≤ one tick = 10ms
    ///   at 100 Hz). Returns `PendingOnYield`.
    /// - `Ready`: parks synchronously into
    ///   `Blocked(ChannelQuiesceWait(channel_id_raw))`. Returns
    ///   `ParkedNow`. The hint field is left `None` because the task
    ///   never reaches the hook.
    /// - `Blocked` / `Terminated`: no state change.
    ///   Returns `AlreadyOffCpu`. The task's existing block reason is
    ///   preserved (a peer already blocked on `MessageWait` etc. is
    ///   already off-CPU; the kernel's unmap is safe).
    ///
    /// Errors:
    /// - `TaskNotFound`: no task at that slot.
    /// - `InvalidTaskState`: caller passed `TaskId(0)` (idle task —
    ///   never blockable per `block_task`'s contract).
    ///
    /// `channel_id_raw` is `ChannelId::as_raw()`. Untyped here so this
    /// module stays free of `crate::ipc::channel` imports.
    pub fn arm_quiesce(
        &mut self,
        task_id: TaskId,
        channel_id_raw: u64,
    ) -> Result<QuiesceArmResult, ScheduleError> {
        if task_id.is_idle() {
            return Err(ScheduleError::InvalidTaskState);
        }
        let task = self.get_task_mut(task_id).ok_or(ScheduleError::TaskNotFound)?;
        match task.state() {
            TaskState::Running => {
                task.pending_quiesce_channel = Some(channel_id_raw);
                Ok(QuiesceArmResult::PendingOnYield)
            }
            TaskState::Ready => {
                task.transition_to(TaskState::Blocked(BlockReason::ChannelQuiesceWait(
                    channel_id_raw,
                )))
                .map_err(|_| ScheduleError::InvalidTaskState)?;
                task.pending_quiesce_channel = None;
                // in_ready_queue left as-is; stale entry cleaned lazily on pop
                // (matches block_task's invariant).
                self.runnable_count = self.runnable_count.saturating_sub(1);
                Ok(QuiesceArmResult::ParkedNow)
            }
            // A Created task has never been on a CPU and stays off one
            // until `admit`; it cannot be a channel peer, having made no
            // syscall, so this arm is the total answer, not a reachable one.
            TaskState::Created | TaskState::Blocked(_) | TaskState::Terminated => {
                Ok(QuiesceArmResult::AlreadyOffCpu)
            }
        }
    }

    /// Find the `TaskId` of a task whose `process_id` matches the
    /// given `ProcessId`, if one is owned by this CPU's scheduler.
    ///
    /// Used by the cross-CPU `lib::arm_quiesce_for_process` helper to
    /// locate a peer task by its `ChannelRecord::peer_pid` without
    /// maintaining a global pid→task map. The kernel's task↔process
    /// linkage is 1:1 today, so the first match is the only match.
    /// O(MAX_TASKS) scan; called from the slow path (channel
    /// revoke-on-exit, cluster revoke).
    pub fn find_task_for_process(
        &self,
        process_id: crate::ipc::ProcessId,
    ) -> Option<TaskId> {
        self.tasks.iter().find_map(|slot| {
            let task = slot.as_ref()?;
            if task.process_id == Some(process_id) {
                Some(task.id)
            } else {
                None
            }
        })
    }

    /// Combined lookup-and-arm: find the task owned by `process_id`
    /// in this scheduler, then call [`Self::arm_quiesce`] on it. Returns
    /// `None` if no task in this scheduler matches.
    ///
    /// Both the lookup and the arm happen under the caller's already-
    /// held scheduler lock, so the task cannot be migrated or removed
    /// between the two steps.
    pub fn arm_quiesce_for_process(
        &mut self,
        process_id: crate::ipc::ProcessId,
        channel_id_raw: u64,
    ) -> Option<(TaskId, QuiesceArmResult)> {
        let task_id = self.find_task_for_process(process_id)?;
        let result = self.arm_quiesce(task_id, channel_id_raw).ok()?;
        Some((task_id, result))
    }

    /// Wake any task parked in `Blocked(ChannelQuiesceWait(channel_id_raw))`
    /// (ADR-027 Phase 1).
    ///
    /// Companion to [`Self::arm_quiesce`]: when a `complete_teardown` finishes
    /// and the channel slot is gone, any peer that voluntarily acked via
    /// `SYS_CHANNEL_QUIESCE_ACK` (or that the scheduler hook parked at
    /// next ISR) must be moved back to `Ready` so its syscall can return.
    /// Tasks blocked on different channels are left untouched.
    ///
    /// Mirror of [`Self::wake_message_waiters`] — same scan, different match
    /// arm. Index-based and uncapped (see `wake_irq_waiters`); the prior
    /// 8-slot staging array would have silently dropped a 9th waiter once
    /// process↔task became 1:N.
    ///
    /// Returns the number of tasks woken.
    pub fn wake_quiesce(&mut self, channel_id_raw: u64) -> usize {
        let mut woken = 0;

        for i in 0..self.tasks.len() {
            let mut to_enqueue: Option<(TaskId, usize)> = None;
            if let Some(task) = self.tasks[i].as_mut() {
                let matches = matches!(
                    task.state(),
                    TaskState::Blocked(BlockReason::ChannelQuiesceWait(c)) if c == channel_id_raw
                );
                if matches && task.transition_to(TaskState::Ready).is_ok() {
                    task.pending_quiesce_channel = None;
                    task.reset_time_slice();
                    if !task.in_ready_queue {
                        task.in_ready_queue = true;
                        to_enqueue = Some((task.id, priority_to_band(task.priority)));
                    }
                    woken += 1;
                }
            }
            if let Some((tid, band)) = to_enqueue {
                self.ready_queues[band].push_back(tid);
            }
        }

        self.runnable_count += woken;
        woken
    }

    /// Scheduler hook fired from `isr_tick_and_schedule` and
    /// `voluntary_yield` (ADR-027 Phase 1).
    ///
    /// If the current task has a pending channel-quiesce hint AND is
    /// still `Running` (i.e. has not already been transitioned to
    /// `Blocked` by the syscall handler that's calling us), park it
    /// into `Blocked(ChannelQuiesceWait(id))`. Returns `true` if the
    /// task was parked — the caller must force a `schedule()` because
    /// the early-return based on time-slice is no longer correct.
    fn try_park_current_for_quiesce(&mut self) -> bool {
        let task_id = match self.current_task() {
            Some(id) => id,
            None => return false,
        };
        // Idle task is never quiesced; defensive guard mirroring
        // block_task's TaskId(0) gate.
        if task_id.is_idle() {
            return false;
        }
        let task = match self.get_task_mut(task_id) {
            Some(t) => t,
            None => return false,
        };
        let channel = match task.pending_quiesce_channel.take() {
            Some(c) => c,
            None => return false,
        };
        if task.state() != TaskState::Running {
            // Already blocked or terminated by another path
            // (handle_recv_msg, handle_exit, …). Hint cleared above; the
            // task's existing block reason is preserved — a peer parked
            // on MessageWait is already off-CPU and the kernel's unmap
            // is safe; no need to overwrite the wake-path block reason
            // with ChannelQuiesceWait.
            return false;
        }
        if task
            .transition_to(TaskState::Blocked(BlockReason::ChannelQuiesceWait(channel)))
            .is_err()
        {
            // Running → Blocked is in the table and the state was just
            // read as Running; a refusal leaves the task as it was and
            // not parked.
            return false;
        }
        self.runnable_count = self.runnable_count.saturating_sub(1);
        true
    }

    /// Wake a blocked task
    ///
    /// Moves task from Blocked to Ready state.
    /// Returns the task ID of the task that was woken.
    pub fn wake_task(&mut self, task_id: TaskId) -> Result<TaskId, ScheduleError> {
        let band = {
            let task = self.get_task_mut(task_id).ok_or(ScheduleError::TaskNotFound)?;
            if !task.is_blocked() {
                return Err(ScheduleError::InvalidTaskState);
            }

            task.transition_to(TaskState::Ready)
                .map_err(|_| ScheduleError::InvalidTaskState)?;
            // ADR-027 Phase 1: clear any stale quiesce hint on every
            // Blocked → Ready transition. Defensive — if a Running task's
            // hint was set and the task transitioned to Blocked via a
            // different path (e.g., handle_recv_msg → MessageWait), the
            // hint outlives the parking attempt and would re-park the
            // task on the next Running run. Cleared here so post-wake
            // execution is hint-free regardless of the wake source.
            task.pending_quiesce_channel = None;
            task.reset_time_slice();
            let b = priority_to_band(task.priority);
            if !task.in_ready_queue {
                task.in_ready_queue = true;
                Some(b)
            } else {
                None
            }
        };

        if let Some(b) = band {
            self.ready_queues[b].push_back(task_id);
        }
        if !task_id.is_idle() {
            self.runnable_count += 1;
        }

        Ok(task_id)
    }

    /// Wake `parent_id` **iff** it is Blocked waiting on the child in
    /// `child_slot` (ADR-034 Phase B). Returns `true` if it was woken.
    ///
    /// Lets a child's exit wake only the parent actually waiting on *it*: a
    /// parent blocked on a different child (`ChildWait(other)`), or not
    /// blocked at all, is left untouched — that child's exit is latched in the
    /// `TASK_EXIT_RING` for the parent to collect later. `parent_id` is
    /// generation-validated by `get_task`, so a stale parent handle is a
    /// no-op.
    pub fn wake_child_waiter(&mut self, parent_id: TaskId, child_slot: u32) -> bool {
        let is_waiting = matches!(
            self.get_task(parent_id),
            Some(t) if matches!(t.state(), TaskState::Blocked(BlockReason::ChildWait(s)) if s == child_slot)
        );
        is_waiting && self.wake_task(parent_id).is_ok()
    }

    /// Is `task_id` Blocked on `PolicyWait(query_id)` right now?
    ///
    /// The policy query-expiry sweep wakes only a task that is actually
    /// parked on the expired query: one that submitted it but has not
    /// blocked yet is left for the next tick (it re-checks its decision
    /// slot atomically with its block), and one that already moved on is
    /// not disturbed. `task_id` is generation-validated by `get_task`.
    pub fn is_policy_waiter(&self, task_id: TaskId, query_id: u64) -> bool {
        matches!(
            self.get_task(task_id),
            Some(t) if matches!(t.state(), TaskState::Blocked(BlockReason::PolicyWait(q)) if q == query_id)
        )
    }

    /// Wake all tasks blocked on a specific hardware IRQ.
    ///
    /// Scans for tasks with `BlockReason::IoWait(irq)` and moves them from
    /// Blocked → Ready.  Called from ISR context when a hardware interrupt
    /// fires (e.g., timer ISR for IRQ 0, future I/O APIC handlers for
    /// device IRQs).
    ///
    /// Returns the number of tasks woken.
    pub fn wake_irq_waiters(&mut self, irq: u32) -> usize {
        // Index-based scan: mutate `self.tasks[i]` then push into
        // `self.ready_queues[band]` in disjoint, sequential field borrows.
        // This replaces a fixed 32-slot staging array whose overflow path
        // marked the 33rd+ matching task `Ready` + `in_ready_queue = true`
        // but never enqueued it — a permanent lost wakeup (and a broken
        // `in_ready_queue ⇔ present-in-a-ready-queue` invariant) once more
        // than 32 tasks blocked on one IRQ. There is no cap now.
        let mut woken = 0;

        for i in 0..self.tasks.len() {
            let mut to_enqueue: Option<(TaskId, usize)> = None;
            if let Some(task) = self.tasks[i].as_mut() {
                if let TaskState::Blocked(BlockReason::IoWait(waiting_irq)) = task.state() {
                    if waiting_irq == irq && task.transition_to(TaskState::Ready).is_ok() {
                        task.pending_quiesce_channel = None; // ADR-027 hint cleanup
                        task.reset_time_slice();
                        if !task.in_ready_queue {
                            task.in_ready_queue = true;
                            to_enqueue = Some((task.id, priority_to_band(task.priority)));
                        }
                        woken += 1;
                    }
                }
            }
            if let Some((tid, band)) = to_enqueue {
                self.ready_queues[band].push_back(tid);
            }
        }

        self.runnable_count += woken;
        woken
    }

    /// Wake all tasks blocked waiting for a message on a specific endpoint.
    ///
    /// Scans for tasks with `BlockReason::MessageWait(endpoint)` and moves
    /// them from Blocked → Ready. Called from the IPC send path after a
    /// message is enqueued, so the receiver can pick it up.
    ///
    /// Returns the number of tasks woken.
    pub fn wake_message_waiters(&mut self, endpoint: u32) -> usize {
        // Index-based, uncapped: see `wake_irq_waiters` for why the prior
        // fixed 32-slot staging array dropped the 33rd+ waiter. A popular
        // service endpoint can have well over 32 receivers blocked on it.
        let mut woken = 0;

        for i in 0..self.tasks.len() {
            let mut to_enqueue: Option<(TaskId, usize)> = None;
            if let Some(task) = self.tasks[i].as_mut() {
                if let TaskState::Blocked(BlockReason::MessageWait(ep)) = task.state() {
                    if ep == endpoint && task.transition_to(TaskState::Ready).is_ok() {
                        task.pending_quiesce_channel = None; // ADR-027 hint cleanup
                        task.reset_time_slice();
                        if !task.in_ready_queue {
                            task.in_ready_queue = true;
                            to_enqueue = Some((task.id, priority_to_band(task.priority)));
                        }
                        woken += 1;
                    }
                }
            }
            if let Some((tid, band)) = to_enqueue {
                self.ready_queues[band].push_back(tid);
            }
        }

        self.runnable_count += woken;
        woken
    }

    /// Verify scheduler invariants.
    ///
    /// Uses the current task directly instead of scanning all tasks — O(1).
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        // Verify the current task exists and is Running
        match self.current_task() {
            Some(task_id) => {
                match self.get_task(task_id) {
                    Some(task) if task.state() == TaskState::Running => Ok(()),
                    Some(_) => Err("Scheduler invariant: current task not in Running state"),
                    None => Err("Scheduler invariant: current task id not found"),
                }
            }
            None => Err("Scheduler invariant: no current task set"),
        }
    }

    /// Purge every scheduler-held reference to `task_id`.
    ///
    /// Called by the task-exit path (`handle_exit`) to establish the
    /// invariant that by the time the final `yield_save_and_switch` lets
    /// control return to `schedule()`, the scheduler contains zero
    /// references to the exiting task's TaskId.
    ///
    /// Before this helper existed, `handle_exit` relied on marking the
    /// task `Terminated` (but leaving it in the `tasks` array) and
    /// letting `find_next_ready_task`'s lazy-pop clean up ready-queue
    /// entries, while leaving the exiting TaskId the current task. Under
    /// concurrent teardown that left a window where the scheduler could
    /// dereference through the exiting task's slot in an inconsistent
    /// state.
    ///
    /// This helper closes that window by:
    /// - Recording the task as dying if it is the current task
    ///   (`OnCpu::Task` to `OnCpu::Dying`). The scheduler then has no
    ///   current task on this CPU until the next `schedule()` picks one
    ///   (which skips the re-enqueue path, there being no current task),
    ///   and `current_task()` is `None`. The CPU is still on the dying
    ///   task's kernel stack, running its death path, and `on_cpu()` goes
    ///   on naming it: the entry check accepts entries on that stack, and
    ///   the terminal switch records the task in `leaving`.
    /// - Walking every priority band's ready queue and evicting any
    ///   entry equal to `task_id`. No more stale pops to worry about.
    /// - Clearing `task.in_ready_queue` on the slot itself so any
    ///   future re-enqueue sees a consistent starting state.
    /// - Decrementing `runnable_count` if the task was in a Ready state,
    ///   matching the bookkeeping `remove_task` does for the same
    ///   reason.
    ///
    /// Does NOT remove the task from the `tasks` array — `handle_exit`'s
    /// downstream cleanup path uses the task's state (process_id,
    /// parent_task, exit_code, kernel_stack_top) after calling this
    /// helper, and slot reuse is handled elsewhere.
    pub fn purge_task(&mut self, task_id: TaskId) {
        self.entry_state.purge(task_id);
        for band in 0..NUM_PRIORITY_BANDS {
            self.ready_queues[band].retain(|&tid| tid != task_id);
        }
        let idx = task_id.slot() as usize;
        if let Some(Some(task)) = self.tasks.get_mut(idx) {
            if task.in_ready_queue {
                task.in_ready_queue = false;
            }
            if task.state() == TaskState::Ready {
                self.runnable_count = self.runnable_count.saturating_sub(1);
            }
        }
    }

    /// Reclaim a terminated task's slot (ADR-034 Phase B). Called by the
    /// reaper, off the dying task's own context, to clear the leaked slot
    /// `purge_task` deliberately leaves occupied.
    ///
    /// Frees the slot **only** if it still holds that exact dead task — same
    /// `(slot, generation)` and `Terminated` — so a double-drain, or a slot
    /// already reused by a new task, is a safe no-op rather than evicting a
    /// live occupant. Returns `true` if the slot was freed. The caller bumps
    /// the slot's generation (under this same lock) on a `true` return so the
    /// next occupant gets a distinct `TaskId`; freeing and bumping under one
    /// lock means no `create_*_task` on this CPU can grab the slot with the
    /// stale generation in between.
    ///
    /// Does **not** touch `runnable_count` — a Terminated task is not runnable
    /// (`purge_task` already reconciled the count when the task left Ready).
    ///
    /// On a `true` return `leaving` no longer names the task: its terminal
    /// switch recorded it there, and the reaper can run (in task context,
    /// on the idle stack or another death path's) before this CPU's next
    /// accepted entry clears it. A reaped task's stack is freed and can be
    /// allocated again, so `leaving` must only ever name a task that still
    /// owns its stack.
    pub fn reap_slot(&mut self, task_id: TaskId) -> bool {
        let idx = task_id.slot() as usize;
        let is_dead_match = matches!(
            self.tasks.get(idx).and_then(|s| s.as_ref()),
            Some(task) if task.id == task_id && task.state() == TaskState::Terminated
        );
        if is_dead_match {
            self.tasks[idx] = None;
            self.task_count = self.task_count.saturating_sub(1);
            self.entry_state.reap(task_id);
            true
        } else {
            false
        }
    }

    // ========================================================================
    // Task migration primitives
    // ========================================================================

    /// Why `task` cannot leave this scheduler now, or `None` if it can.
    ///
    /// The one predicate behind [`Scheduler::remove_task`] and
    /// [`Scheduler::pick_migratable_task`] (ADR-001 § Task Migration). It
    /// refuses every task whose kernel stack this CPU may be executing on:
    /// the idle task (this CPU's idle stack), the task `on_cpu()` names
    /// (the current task, or a purged one still on its death path), and
    /// the task `leaving` names (`StillOnCpu`, lifted at this CPU's next
    /// accepted entry). A Terminated task is refused for its own reason:
    /// its slot is released by its own CPU's reaper. A Running
    /// task is refused too: it is some CPU's current task. So is a task the
    /// timer preempted in kernel mode, until it has been back in user mode
    /// (`KernelHold::Held`, `PreemptedInKernel`): the kernel code it was
    /// running may hold a per-CPU value on its stack. So is a pinned
    /// task. `handle_wait_irq` pins a task while it is current and it then
    /// blocks, so a task can become pinned between the balancer's pick and
    /// its migration, and only this check, made again under both locks,
    /// sees that.
    fn migration_refusal(&self, task: &Task) -> Option<ScheduleError> {
        if task.id.is_idle() || self.entry_state.on_cpu().stack_owner() == Some(task.id) {
            return Some(ScheduleError::InvalidTaskState);
        }
        if self.entry_state.leaving() == Some(task.id) {
            return Some(ScheduleError::StillOnCpu);
        }
        match task.kernel_hold {
            KernelHold::Held => return Some(ScheduleError::PreemptedInKernel),
            KernelHold::Clear => {}
        }
        match task.affinity {
            CpuAffinity::Pinned => return Some(ScheduleError::InvalidTaskState),
            CpuAffinity::Migratable => {}
        }
        match task.state() {
            TaskState::Running | TaskState::Terminated => Some(ScheduleError::InvalidTaskState),
            // A Created task stays on the CPU spawn placed it on: the
            // spawner admits or discards it under that one scheduler
            // lock, found by the CPU index it chose, not through
            // `TASK_CPU_MAP`. The refusal lifts at admission.
            TaskState::Created => Some(ScheduleError::InvalidTaskState),
            TaskState::Ready | TaskState::Blocked(_) => None,
        }
    }

    /// Remove a task from this scheduler, returning it (the migration
    /// source half).
    ///
    /// Refuses what [`Scheduler::migration_refusal`] refuses. The lookup is
    /// generation-checked, so a stale id whose slot now holds another task
    /// is `TaskNotFound`, never that task: between the balancer's pick and
    /// this call the picked task can exit and be reaped, and its global
    /// slot be claimed for a new task on this CPU.
    pub fn remove_task(&mut self, task_id: TaskId) -> Result<Task, ScheduleError> {
        let task = self.get_task(task_id).ok_or(ScheduleError::TaskNotFound)?;
        if let Some(refusal) = self.migration_refusal(task) {
            return Err(refusal);
        }
        let task = self
            .tasks
            .get_mut(task_id.slot() as usize)
            .and_then(Option::take)
            .ok_or(ScheduleError::TaskNotFound)?;
        if task.state() == TaskState::Ready {
            self.runnable_count = self.runnable_count.saturating_sub(1);
            // Stale queue entry cleaned lazily on pop
        }
        self.task_count = self.task_count.saturating_sub(1);
        Ok(task)
    }

    /// Accept a task from another scheduler (migration target).
    ///
    /// Places the task at its existing slot index (`task.id.slot()`). The
    /// slot must be free on this scheduler. Migration preserves the full
    /// `TaskId` (slot + generation) — identity is stable across CPUs.
    pub fn accept_task(&mut self, task: Task) -> Result<TaskId, ScheduleError> {
        if task.state() == TaskState::Running {
            return Err(ScheduleError::InvalidTaskState);
        }

        let idx = task.id.slot() as usize;
        if idx >= self.tasks.len() {
            return Err(ScheduleError::TaskNotFound);
        }
        if self.tasks[idx].is_some() {
            return Err(ScheduleError::InvalidTaskState);
        }

        let task_id = task.id;
        let is_ready = task.state() == TaskState::Ready;
        let band = priority_to_band(task.priority);
        self.tasks[idx] = Some(task);
        self.task_count += 1;

        // Enqueue Ready tasks into the appropriate priority band
        if is_ready {
            if let Some(t) = self.tasks[idx].as_mut() {
                t.in_ready_queue = true;
            }
            self.ready_queues[band].push_back(task_id);
            self.runnable_count += 1;
        }
        Ok(task_id)
    }

    /// Get task count (number of active tasks in this scheduler).
    pub fn task_count(&self) -> usize {
        self.task_count
    }

    /// Count non-idle runnable tasks (Ready + Running, excluding idle task 0).
    ///
    /// O(1) — maintained incrementally by state-transition methods.
    pub fn active_runnable_count(&self) -> usize {
        self.runnable_count
    }

    /// Pick a Ready non-idle task suitable for migration.
    ///
    /// Peeks into ready queues (highest band first) for a Ready task that
    /// [`Scheduler::migration_refusal`] accepts (pinned tasks included in
    /// what it refuses). Does not dequeue — the load balancer will remove
    /// via `remove_task()`, which applies the same predicate again under
    /// both locks: the pick and the migration are separate lock holds, so
    /// this view can be stale by then. Skipping here only spares the
    /// balancer a round spent on a refusal.
    pub fn pick_migratable_task(&self) -> Option<TaskId> {
        for band in (0..NUM_PRIORITY_BANDS).rev() {
            for tid in self.ready_queues[band].iter() {
                if let Some(task) = self.get_task(*tid) {
                    if task.state() == TaskState::Ready && self.migration_refusal(task).is_none() {
                        return Some(*tid);
                    }
                }
            }
        }
        None
    }
}

/// Migrate a task between two schedulers (pure logic, no locking).
///
/// Removes the task from `src`, updates its `home_cpu`, and inserts it
/// into `dst`. Both schedulers must be mutable-borrowed by the caller.
pub fn migrate_task_between(
    src: &mut Scheduler,
    dst: &mut Scheduler,
    task_id: TaskId,
    dst_cpu: u16,
) -> Result<(), ScheduleError> {
    let mut task = src.remove_task(task_id)?;
    task.home_cpu = dst_cpu;
    dst.accept_task(task)?;
    // Update global task→CPU map (lock-free)
    #[cfg(not(test))]
    crate::set_task_cpu(task_id.slot(), dst_cpu);
    Ok(())
}

/// Migrate a task between per-CPU schedulers using global locking.
///
/// Acquires both CPU schedulers in ascending CPU-index order to prevent
/// deadlock, then moves the task from `from_cpu` to `to_cpu`.
///
/// The task must be in Ready or Blocked state.
#[cfg(not(test))]
pub fn migrate_task(
    task_id: TaskId,
    from_cpu: usize,
    to_cpu: usize,
) -> Result<(), ScheduleError> {
    if from_cpu == to_cpu {
        return Ok(());
    }
    if from_cpu >= crate::MAX_CPUS || to_cpu >= crate::MAX_CPUS {
        return Err(ScheduleError::TaskNotFound);
    }

    // Lock ordering: always acquire lower CPU index first
    let (first, second) = if from_cpu < to_cpu {
        (from_cpu, to_cpu)
    } else {
        (to_cpu, from_cpu)
    };

    let mut guard1 = crate::PER_CPU_SCHEDULER[first].lock();
    let mut guard2 = crate::PER_CPU_SCHEDULER[second].lock();

    let (src, dst) = if from_cpu < to_cpu {
        (guard1.as_mut(), guard2.as_mut())
    } else {
        (guard2.as_mut(), guard1.as_mut())
    };

    let src = src.ok_or(ScheduleError::TaskNotFound)?;
    let dst = dst.ok_or(ScheduleError::TaskNotFound)?;

    migrate_task_between(src, dst, task_id, to_cpu as u16)
}

impl fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Scheduler")
            .field("task_count", &self.task_count)
            .field("on_cpu", &self.entry_state.on_cpu())
            .field("leaving", &self.entry_state.leaving())
            .field("state", &self.state)
            .field("total_ticks", &self.total_ticks)
            .finish()
    }
}

/// Scheduler statistics
#[derive(Debug, Clone, Copy)]
pub struct SchedulerStats {
    pub total_ticks: u64,
    pub active_tasks: usize,
    pub current_task: Option<TaskId>,
    pub state: SchedulerState,
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::task::test_stack_top;

    /// CPU `cpu`'s idle stack in a host test: one per CPU, apart from each
    /// other and from every fixture task stack (`test_stack_top`). Nothing
    /// runs on it: the scheduler only records its bounds.
    fn test_idle_stack_of(cpu: usize) -> KernelStack {
        KernelStack::from_top(0x4000_0000 + cpu as u64 * 0x10_0000).unwrap()
    }

    /// A valid idle stack for a one-CPU host-test scheduler (CPU 0's).
    fn test_idle_stack() -> KernelStack {
        test_idle_stack_of(0)
    }

    /// The kernel stack of `task` on `sched`.
    fn stack_of(sched: &Scheduler, task: TaskId) -> KernelStack {
        let top = sched.get_task(task).expect("the task has a record").kernel_stack_top;
        KernelStack::from_top(top).expect("the task has a kernel stack")
    }

    /// The kernel stack of the task `sched` records its CPU as on: the
    /// current task's, or a dying one's.
    fn stack_on_cpu(sched: &Scheduler) -> KernelStack {
        stack_of(sched, sched.on_cpu().stack_owner().expect("an initialized scheduler"))
    }

    /// Where `enter` puts its frame, under the top of the stack.
    const TEST_FRAME_DEPTH: u64 = 0x100;

    /// The frame `enter` hands `sched` while `task` is on its CPU.
    fn frame_of(sched: &Scheduler, task: TaskId) -> u64 {
        stack_of(sched, task).top() - TEST_FRAME_DEPTH
    }

    /// A scheduler entry as a trap taken on the running task makes it: the
    /// frame is on the stack of the task `sched` records its CPU as on, so
    /// the check accepts it.
    fn enter(sched: &mut Scheduler) -> SchedulerEntry {
        let frame = stack_on_cpu(sched).top() - TEST_FRAME_DEPTH;
        sched
            .note_entry(frame)
            .expect("an entry on the stack of the task the CPU runs is accepted")
    }

    /// Everything a refused entry or a refused token must leave alone:
    /// which task is on the CPU, `leaving`, the tick count, the ready
    /// queues, and every task's state, saved context, slice and hold. The
    /// refusal counts are not in it: a refused entry does change those.
    fn snapshot(sched: &Scheduler) -> alloc::string::String {
        use core::fmt::Write;
        let mut out = alloc::string::String::new();
        write!(
            out,
            "{:?} leaving {:?} ticks {} runnable {}",
            sched.on_cpu(),
            sched.leaving(),
            sched.total_ticks,
            sched.runnable_count
        )
        .unwrap();
        for task in sched.tasks.iter().flatten() {
            write!(
                out,
                " | {:?} {:?} sp {:#x} slice {} hold {:?} queued {} quiesce {:?}",
                task.id,
                task.state(),
                task.saved_sp,
                task.time_remaining,
                task.kernel_hold,
                task.in_ready_queue,
                task.pending_quiesce_channel
            )
            .unwrap();
        }
        for queue in sched.ready_queues.iter() {
            write!(out, " | {:?}", queue).unwrap();
        }
        out
    }

    #[test]
    fn test_scheduler_creation() {
        let scheduler = Scheduler::new();
        assert_eq!(scheduler.state, SchedulerState::Uninitialized);
    }

    #[test]
    fn test_scheduler_init() {
        let mut scheduler = Scheduler::new();
        let result = scheduler.init(test_idle_stack(), 0);
        assert!(result.is_ok());
        assert_eq!(scheduler.state, SchedulerState::Running);
        assert_eq!(scheduler.task_count, 1);
    }

    /// `on_voluntary_yield` halts when `interrupts_enabled()` says
    /// interrupts are live, in every build. The host stub must report them
    /// masked, or every host test that yields would halt.
    #[test]
    fn test_host_interrupt_stub_reports_masked() {
        assert!(!crate::arch::interrupts_enabled());
    }

    /// `on_voluntary_yield` halts when `preemption_held()` says the caller
    /// holds a plain spinlock, in every build. The host stub must report
    /// none held, or every host test that yields would halt.
    #[test]
    fn test_host_preemption_stub_reports_not_held() {
        assert!(!crate::preemption_held());
    }

    /// A hold over a CPU with no scheduler installed blocks nothing and
    /// says so: `SYS_RECV_MSG` reads this answer as "do not yield".
    #[test]
    fn test_blocking_hold_without_a_scheduler_says_so() {
        let lock: crate::IrqSpinlock<Option<Box<Scheduler>>> = crate::IrqSpinlock::new(None);
        let mut hold = BlockingHold { guard: lock.lock() };
        assert_eq!(
            hold.block_task(TaskId::IDLE, BlockReason::IoWait(1)),
            Err(ScheduleError::NoScheduler)
        );
    }

    #[test]
    fn test_blocking_hold_blocks_on_the_scheduler_it_holds() {
        let mut sched = Scheduler::new_boxed();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_admitted(&mut sched, 1, 0x1000, 0x2000, Priority::NORMAL);
        let lock = crate::IrqSpinlock::new(Some(sched));
        let mut hold = BlockingHold { guard: lock.lock() };
        assert_eq!(hold.block_task(tid, BlockReason::IoWait(1)), Ok(()));
        // The idle task stays refused through the hold, as under it.
        assert_eq!(
            hold.block_task(TaskId::IDLE, BlockReason::IoWait(1)),
            Err(ScheduleError::InvalidTaskState)
        );
        drop(hold);
        let guard = lock.lock();
        let state = guard.as_ref().unwrap().get_task_pub(tid).unwrap().state();
        assert_eq!(state, TaskState::Blocked(BlockReason::IoWait(1)));
    }

    #[test]
    fn test_kernel_stack_bounds() {
        let size = crate::loader::KERNEL_STACK_SIZE as u64;
        let stack = KernelStack::from_top(0x4000_0000).unwrap();
        assert_eq!(stack.top(), 0x4000_0000);
        assert_eq!(stack.base(), 0x4000_0000 - size);
        assert!(stack.contains(stack.base()));
        assert!(stack.contains(stack.top() - 1));
        assert!(!stack.contains(stack.top()));
        assert!(!stack.contains(stack.base() - 1));
        // No 16-byte-aligned KERNEL_STACK_SIZE allocation ends at these.
        assert_eq!(KernelStack::from_top(0x4000_0008), None);
        assert_eq!(KernelStack::from_top(0), None);
        assert_eq!(KernelStack::from_top(size), None);
        assert_eq!(KernelStack::from_top(size - 16), None);
        assert!(KernelStack::from_top(size + 16).is_some());
    }

    #[test]
    fn test_idle_stack_reads_back_the_stack_init_recorded() {
        let mut scheduler = Scheduler::new();
        assert_eq!(scheduler.idle_stack(), None);
        let given = test_idle_stack();
        scheduler.init(given, 0).unwrap();
        assert_eq!(scheduler.idle_stack(), Some(given));
        let other = KernelStack::from_top(0x5000_0000).unwrap();
        assert_ne!(scheduler.idle_stack(), Some(other));
        let idle = scheduler.get_task_pub(TaskId::IDLE).unwrap();
        assert_eq!(idle.kernel_stack_top, given.top());
        assert_eq!(idle.state(), TaskState::Running);
    }

    #[test]
    fn test_create_task() {
        let mut scheduler = Scheduler::new();
        scheduler.init(test_idle_stack(), 0).unwrap();

        let task_id = scheduler.create_task(Priority::NORMAL);
        assert!(task_id.is_ok());
        assert_eq!(scheduler.task_count, 2);
    }

    // ========================================================================
    // ADR-018 § 5: identity before first run. A spawned task is `Created`
    // until `admit`, and nothing selects, wakes, blocks or moves it.
    // ========================================================================

    /// The process a test task at `slot` stands for: one per slot.
    fn test_process(slot: usize) -> crate::ipc::ProcessId {
        crate::ipc::ProcessId::new(slot as u32, 0)
    }

    /// Place a task at `slot` the way the loader does: `Created`, with its
    /// process recorded on it, on its slot's fixture stack.
    fn create_unadmitted(sched: &mut Scheduler, slot: usize, priority: Priority) -> TaskId {
        let tid = sched
            .create_isr_task(slot, 0x100 * slot as u64 + 0x10, test_stack_top(slot as u32), priority)
            .unwrap();
        sched.get_task_mut(tid).unwrap().process_id = Some(test_process(slot));
        tid
    }

    /// Spawn's two scheduler steps as one, for tests that want a runnable
    /// task from the production constructor: create it at `slot`, give it
    /// a process, admit it.
    fn create_admitted(
        sched: &mut Scheduler,
        slot: usize,
        saved_sp: u64,
        stack_top: u64,
        priority: Priority,
    ) -> TaskId {
        let tid = sched.create_isr_task(slot, saved_sp, stack_top, priority).unwrap();
        sched.get_task_mut(tid).unwrap().process_id = Some(test_process(slot));
        sched.admit(tid, IdentityBound::for_test(test_process(slot))).unwrap();
        tid
    }

    /// Whether any ready queue holds `tid`.
    fn queued(sched: &Scheduler, tid: TaskId) -> bool {
        sched.ready_queues.iter().any(|q| q.contains(&tid))
    }

    #[test]
    fn test_created_task_is_in_no_queue_and_not_runnable() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::CRITICAL);

        let task = sched.get_task(tid).unwrap();
        assert_eq!(task.state(), TaskState::Created);
        assert!(!task.in_ready_queue);
        assert!(!queued(&sched, tid));
        assert_eq!(sched.task_count, 2, "the slot is occupied");
        assert_eq!(sched.runnable_count, 0);
        assert_eq!(sched.active_runnable_count(), 0, "the balancer does not count it");
    }

    #[test]
    fn test_created_task_is_never_scheduled() {
        // The highest band there is, and the only task besides idle: if
        // any entry point could select a Created task, one of these would.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::CRITICAL);

        for round in 0..64u64 {
            let e = enter(&mut sched);
            match round % 4 {
                0 => assert_eq!(sched.schedule(e), Ok(TaskId::IDLE)),
                1 => assert!(sched.isr_tick_and_schedule(e, Interrupted::User).is_ok()),
                2 => assert!(sched.isr_kick(e).is_ok()),
                _ => assert!(sched.voluntary_yield(e).is_ok()),
            }
            assert_eq!(sched.current_task(), Some(TaskId::IDLE), "round {round}");
            assert_eq!(sched.get_task(tid).unwrap().state(), TaskState::Created);
        }
        assert_eq!(sched.get_task(tid).unwrap().schedule_count, 0);
    }

    #[test]
    fn test_created_task_cannot_be_woken_blocked_or_moved() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::NORMAL);

        assert_eq!(sched.wake_task(tid), Err(ScheduleError::InvalidTaskState));
        assert_eq!(
            sched.block_task(tid, BlockReason::MessageWait(1)),
            Err(ScheduleError::InvalidTaskState)
        );
        assert_eq!(sched.wake_irq_waiters(5), 0);
        assert_eq!(sched.pick_migratable_task(), None);
        assert_eq!(sched.remove_task(tid).err(), Some(ScheduleError::InvalidTaskState));
        assert_eq!(sched.arm_quiesce(tid, 7), Ok(QuiesceArmResult::AlreadyOffCpu));
        assert!(!sched.reap_slot(tid), "the reaper frees only Terminated tasks");

        let task = sched.get_task(tid).unwrap();
        assert_eq!(task.state(), TaskState::Created);
        assert_eq!(task.block_reason(), None);
        assert_eq!(task.pending_quiesce_channel, None);
        assert!(!queued(&sched, tid));
        assert_eq!(sched.runnable_count, 0);
    }

    #[test]
    fn test_admit_makes_a_created_task_ready_once() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::NORMAL);

        assert_eq!(sched.admit(tid, IdentityBound::for_test(test_process(1))), Ok(()));
        let task = sched.get_task(tid).unwrap();
        assert_eq!(task.state(), TaskState::Ready);
        assert!(task.in_ready_queue);
        assert!(queued(&sched, tid));
        assert_eq!(sched.runnable_count, 1);

        // A second witness does not enqueue it again.
        assert_eq!(
            sched.admit(tid, IdentityBound::for_test(test_process(1))),
            Err(ScheduleError::InvalidTaskState)
        );
        assert_eq!(sched.runnable_count, 1);
        assert_eq!(sched.ready_queues.iter().map(|q| q.len()).sum::<usize>(), 1);

        // And now the scheduler selects it.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(tid));
    }

    #[test]
    fn test_admit_refuses_a_witness_for_another_process() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::NORMAL);

        // Another process's bind.
        assert_eq!(
            sched.admit(tid, IdentityBound::for_test(test_process(2))),
            Err(ScheduleError::InvalidTaskState)
        );
        // The same slot's earlier occupant: the generation differs.
        assert_eq!(
            sched.admit(tid, IdentityBound::for_test(crate::ipc::ProcessId::new(1, 1))),
            Err(ScheduleError::InvalidTaskState)
        );
        // A task the loader never gave a process.
        let bare = sched.create_isr_task(2, 0x210, 0x1_0000, Priority::NORMAL).unwrap();
        assert_eq!(
            sched.admit(bare, IdentityBound::for_test(test_process(2))),
            Err(ScheduleError::InvalidTaskState)
        );

        for id in [tid, bare] {
            assert_eq!(sched.get_task(id).unwrap().state(), TaskState::Created);
            assert!(!queued(&sched, id));
        }
        assert_eq!(sched.runnable_count, 0);
    }

    #[test]
    fn test_admit_refuses_a_stale_task_id() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = create_unadmitted(&mut sched, 1, Priority::NORMAL);
        let stale = TaskId::new(tid.slot(), tid.generation().wrapping_add(1));
        assert_eq!(
            sched.admit(stale, IdentityBound::for_test(test_process(1))),
            Err(ScheduleError::TaskNotFound)
        );
        assert_eq!(sched.get_task(tid).unwrap().state(), TaskState::Created);
    }

    #[test]
    fn test_discard_created_removes_only_a_created_task() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let created = create_unadmitted(&mut sched, 1, Priority::NORMAL);
        let ready = create_admitted(&mut sched, 2, 0x210, 0x2_0000, Priority::NORMAL);

        // A task that has been admitted may have run: never discarded.
        assert_eq!(
            sched.discard_created(ready).err(),
            Some(ScheduleError::InvalidTaskState)
        );
        assert_eq!(sched.discard_created(TaskId::IDLE).err(), Some(ScheduleError::InvalidTaskState));
        let stale = TaskId::new(created.slot(), created.generation().wrapping_add(1));
        assert_eq!(sched.discard_created(stale).err(), Some(ScheduleError::TaskNotFound));
        assert_eq!(sched.task_count, 3);

        // The Created one goes, with what its teardown needs.
        let task = sched.discard_created(created).unwrap();
        assert_eq!(task.id, created);
        assert_eq!(task.kernel_stack_top, test_stack_top(1));
        assert_eq!(task.process_id, Some(test_process(1)));
        assert!(sched.tasks[1].is_none());
        assert_eq!(sched.task_count, 2);
        assert_eq!(sched.runnable_count, 1, "the Ready task's count is untouched");

        // Gone: a second discard, or an admit with its witness, finds nothing.
        assert_eq!(sched.discard_created(created).err(), Some(ScheduleError::TaskNotFound));
        assert_eq!(
            sched.admit(created, IdentityBound::for_test(test_process(1))),
            Err(ScheduleError::TaskNotFound)
        );
        // The slot can be placed again.
        assert!(sched.create_isr_task(1, 0x110, 0x1_0000, Priority::NORMAL).is_ok());
    }

    #[test]
    fn test_task_state_transitions_out_of_and_into_created() {
        use TaskState::*;
        let blocked = Blocked(BlockReason::IoWait(0));
        assert!(Created.can_transition_to(Ready));
        for next in [Created, Running, blocked, Terminated] {
            assert!(!Created.can_transition_to(next), "Created -> {next}");
        }
        for from in [Ready, Running, blocked, Terminated] {
            assert!(!from.can_transition_to(Created), "{from} -> Created");
        }
    }

    /// The whole table, every pair. A change to `can_transition_to` that
    /// adds or drops a transition fails here by name.
    #[test]
    fn test_task_state_transition_table_is_exactly_this() {
        use TaskState::*;
        let blocked = Blocked(BlockReason::IoWait(0));
        let other_block = Blocked(BlockReason::MessageWait(7));
        let states = [Created, Ready, Running, blocked, Terminated];
        let permitted = [
            (Created, Ready),
            (Ready, Running),
            (Ready, blocked),
            (Ready, Terminated),
            (Running, Ready),
            (Running, blocked),
            (Running, Terminated),
            (blocked, Ready),
            (blocked, Terminated),
        ];
        for from in states {
            for to in states {
                assert_eq!(
                    from.can_transition_to(to),
                    permitted.contains(&(from, to)),
                    "{from} -> {to}"
                );
            }
        }
        // One block reason does not change into another: a blocked task
        // is woken first.
        assert!(!blocked.can_transition_to(other_block));
    }

    #[test]
    fn test_transition_to_writes_a_permitted_state_and_refuses_the_rest() {
        use super::task::{TransitionRefused, REFUSED_TRANSITIONS};
        REFUSED_TRANSITIONS.with(|n| n.set(0));
        let mut task = Task::new(TaskId::new(3, 0), Priority::NORMAL);
        assert_eq!(task.state(), TaskState::Ready);

        assert_eq!(task.transition_to(TaskState::Running), Ok(()));
        assert_eq!(task.state(), TaskState::Running);

        // Refused: the state is unchanged and the error says what was asked.
        assert_eq!(
            task.transition_to(TaskState::Created),
            Err(TransitionRefused { from: TaskState::Running, to: TaskState::Created })
        );
        assert_eq!(task.state(), TaskState::Running);
        assert_eq!(REFUSED_TRANSITIONS.with(|n| n.get()), 1);

        let blocked = TaskState::Blocked(BlockReason::IoWait(4));
        assert_eq!(task.transition_to(blocked), Ok(()));
        assert_eq!(task.block_reason(), Some(BlockReason::IoWait(4)));
        // Blocked -> Running skips the ready queue.
        assert!(task.transition_to(TaskState::Running).is_err());
        assert_eq!(task.state(), blocked);

        assert_eq!(task.transition_to(TaskState::Terminated), Ok(()));
        // Nothing leaves Terminated, itself included: the second exit of
        // a task is refused, which is how the death path knows it lost.
        for next in [TaskState::Created, TaskState::Ready, TaskState::Running, blocked, TaskState::Terminated] {
            assert!(task.transition_to(next).is_err(), "Terminated -> {next}");
        }
        assert_eq!(task.state(), TaskState::Terminated);
    }

    #[test]
    fn test_block_task_blocks_a_ready_task_through_the_table() {
        use super::task::REFUSED_TRANSITIONS;
        REFUSED_TRANSITIONS.with(|n| n.set(0));
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        assert_eq!(sched.get_task_pub(tid).unwrap().state(), TaskState::Ready);

        // Ready -> Blocked: the transition the table did not list while
        // `block_task` and `arm_quiesce` performed it.
        sched.block_task(tid, BlockReason::IoWait(9)).unwrap();
        assert_eq!(
            sched.get_task_pub(tid).unwrap().state(),
            TaskState::Blocked(BlockReason::IoWait(9))
        );
        assert_eq!(REFUSED_TRANSITIONS.with(|n| n.get()), 0);
    }

    #[test]
    fn test_wake_irq_waiters_wakes_matching() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();

        // Block on IRQ 0
        sched.block_task(tid, BlockReason::IoWait(0)).unwrap();
        assert!(sched.get_task(tid).unwrap().is_blocked());

        // Wake IRQ 0 waiters
        let woken = sched.wake_irq_waiters(0);
        assert_eq!(woken, 1);
        assert_eq!(sched.get_task(tid).unwrap().state(), TaskState::Ready);
        assert!(sched.get_task(tid).unwrap().block_reason().is_none());
    }

    /// Regression for the lost-wakeup bug (F3): the wake path used a fixed
    /// 32-slot staging array, so the 33rd+ task blocked on one IRQ was
    /// marked `Ready` + `in_ready_queue = true` but never pushed onto a
    /// ready queue — a permanent lost wakeup, since `find_next_ready_task`
    /// only pops from the queues and `in_ready_queue = true` blocks any
    /// later re-enqueue. Reproduced with N > 32 tasks in the realistic
    /// "blocked while off the ready queue" state (the state a task reaches
    /// by running — hence being dequeued — then blocking).
    #[test]
    fn wake_irq_waiters_enqueues_every_waiter_past_old_staging_cap() {
        const N: usize = 40;
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        let mut tids = alloc::vec::Vec::new();
        for _ in 0..N {
            tids.push(
                sched
                    .create_task(Priority::NORMAL)
                    .unwrap(),
            );
        }

        // Model each task as Blocked-on-IRQ-5 and *off* every ready queue
        // (`in_ready_queue == false`), as if it had been scheduled (and so
        // dequeued) and then blocked.
        for q in sched.ready_queues.iter_mut() {
            q.clear();
        }
        for &tid in &tids {
            let t = sched.get_task_mut(tid).unwrap();
            t.transition_to(TaskState::Blocked(BlockReason::IoWait(5))).unwrap();
            t.in_ready_queue = false;
        }

        let woken = sched.wake_irq_waiters(5);
        assert_eq!(woken, N, "every blocked waiter reported woken");

        // Load-bearing assertion: every woken task is actually enqueued.
        // Pre-fix this is 32 (the staging cap); the remaining 8 stay
        // Ready-but-unschedulable, absent from all queues.
        let queued: usize = sched.ready_queues.iter().map(|q| q.len()).sum();
        assert_eq!(queued, N, "every woken task is on a ready queue (no lost wakeup)");

        // `in_ready_queue` ⇔ present-in-a-ready-queue holds for all N.
        for &tid in &tids {
            let t = sched.get_task(tid).unwrap();
            assert_eq!(t.state(), TaskState::Ready);
            assert!(t.in_ready_queue, "woken task marked present-in-queue");
        }
    }

    #[test]
    fn test_wake_irq_waiters_ignores_different_irq() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();

        // Block on IRQ 1 (keyboard)
        sched.block_task(tid, BlockReason::IoWait(1)).unwrap();

        // Wake IRQ 0 (timer) — should not wake this task
        let woken = sched.wake_irq_waiters(0);
        assert_eq!(woken, 0);
        assert!(sched.get_task(tid).unwrap().is_blocked());
    }

    #[test]
    fn test_wake_irq_waiters_ignores_non_iowait() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();

        // Block on message wait (not IoWait)
        sched.block_task(tid, BlockReason::MessageWait(5)).unwrap();

        // Wake IRQ 5 — should not wake message-waiters
        let woken = sched.wake_irq_waiters(5);
        assert_eq!(woken, 0);
        assert!(sched.get_task(tid).unwrap().is_blocked());
    }

    #[test]
    fn test_wake_irq_waiters_multiple_tasks() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        let t3 = sched.create_task(Priority::NORMAL).unwrap();

        // Block t1 and t3 on IRQ 4, t2 on IRQ 1
        sched.block_task(t1, BlockReason::IoWait(4)).unwrap();
        sched.block_task(t2, BlockReason::IoWait(1)).unwrap();
        sched.block_task(t3, BlockReason::IoWait(4)).unwrap();

        // Wake IRQ 4
        let woken = sched.wake_irq_waiters(4);
        assert_eq!(woken, 2);
        assert_eq!(sched.get_task(t1).unwrap().state(), TaskState::Ready);
        assert!(sched.get_task(t2).unwrap().is_blocked()); // still blocked
        assert_eq!(sched.get_task(t3).unwrap().state(), TaskState::Ready);
    }

    // ====================================================================
    // Task migration tests
    // ====================================================================

    #[test]
    fn test_remove_task_ready() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        assert_eq!(sched.task_count(), 2); // idle + 1

        let task = sched.remove_task(tid).unwrap();
        assert_eq!(task.id, tid);
        assert_eq!(task.state(), TaskState::Ready);
        assert_eq!(sched.task_count(), 1); // idle only
        assert!(sched.get_task_pub(tid).is_none());
    }

    #[test]
    fn test_remove_task_blocked() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(tid, BlockReason::IoWait(1)).unwrap();

        let task = sched.remove_task(tid).unwrap();
        assert!(task.is_blocked());
    }

    #[test]
    fn test_remove_idle_task_fails() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        assert!(sched.remove_task(TaskId::new(0, 0)).is_err());
    }

    #[test]
    fn test_remove_running_task_fails() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        // Idle task (0) is Running — current_task
        assert!(sched.remove_task(TaskId::new(0, 0)).is_err());
    }

    // ADR-034 Phase B: slot reclaim, selective child-wake, exit ring.

    #[test]
    fn test_reap_slot_frees_terminated() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.get_task_mut_pub(tid).unwrap().transition_to(TaskState::Terminated).unwrap();
        assert_eq!(sched.task_count(), 2); // idle + 1

        assert!(sched.reap_slot(tid));
        assert!(sched.get_task_pub(tid).is_none());
        assert_eq!(sched.task_count(), 1); // idle only
        // Idempotent: a second reap of the now-empty slot is a no-op.
        assert!(!sched.reap_slot(tid));
    }

    #[test]
    fn test_reap_slot_rejects_non_terminated() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // Ready (not Terminated) → must not be reaped.
        assert!(!sched.reap_slot(tid));
        assert!(sched.get_task_pub(tid).is_some());
    }

    #[test]
    fn test_reap_slot_rejects_stale_generation() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.get_task_mut_pub(tid).unwrap().transition_to(TaskState::Terminated).unwrap();
        // Same slot, wrong generation → reap must refuse (a reused-slot guard).
        let stale = TaskId::new(tid.slot(), tid.generation().wrapping_add(7));
        assert!(!sched.reap_slot(stale));
        assert!(sched.get_task_pub(tid).is_some());
    }

    #[test]
    fn test_wake_child_waiter_matching() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let parent = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(parent, BlockReason::ChildWait(42)).unwrap();

        assert!(sched.wake_child_waiter(parent, 42));
        assert_eq!(sched.get_task_pub(parent).unwrap().state(), TaskState::Ready);
    }

    #[test]
    fn test_wake_child_waiter_ignores_other_child() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let parent = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(parent, BlockReason::ChildWait(42)).unwrap();

        // A sibling (slot 7) exiting must not wake a parent waiting on slot 42.
        assert!(!sched.wake_child_waiter(parent, 7));
        assert!(sched.get_task_pub(parent).unwrap().is_blocked());
    }

    #[test]
    fn test_wake_child_waiter_ignores_unblocked() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let parent = sched.create_task(Priority::NORMAL).unwrap();
        // Ready, not waiting on any child.
        assert!(!sched.wake_child_waiter(parent, 42));
    }

    #[test]
    fn test_task_exit_ring_record_and_lookup() {
        let mut ring = TaskExitRing::new();
        let child = TaskId::new(5, 2);
        let parent = TaskId::new(1, 0);
        ring.record(child, 42, Some(parent));

        assert_eq!(ring.lookup(child), Some((42, Some(parent))));
        // Wrong generation (slot reused) → not found.
        assert_eq!(ring.lookup(TaskId::new(5, 3)), None);
        // Wrong slot → not found.
        assert_eq!(ring.lookup(TaskId::new(6, 2)), None);
    }

    #[test]
    fn test_task_exit_ring_ages_out() {
        let mut ring = TaskExitRing::new();
        let victim = TaskId::new(1, 0);
        ring.record(victim, 7, None);
        // Fill the ring past capacity; the oldest entry (victim) is overwritten.
        for slot in 2..(TASK_EXIT_RING_SIZE as u32 + 2) {
            ring.record(TaskId::new(slot, 0), slot as i32, None);
        }
        assert_eq!(ring.lookup(victim), None);
        // A recent entry is still present.
        let recent = TaskId::new(TASK_EXIT_RING_SIZE as u32 + 1, 0);
        assert_eq!(ring.lookup(recent), Some((TASK_EXIT_RING_SIZE as i32 + 1, None)));
    }

    #[test]
    fn test_remove_nonexistent_task_fails() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        assert!(sched.remove_task(TaskId::new(5, 0)).is_err());
    }

    // ====================================================================
    // purge_task — exit-path scheduler reference cleanup
    // ====================================================================

    #[test]
    fn test_purge_task_makes_the_current_task_dying() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // The only Ready task: the switch makes it the Running task on
        // this CPU.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(tid));
        assert_eq!(sched.on_cpu(), OnCpu::Task(tid));

        sched.purge_task(tid);
        // No longer the current task, and the CPU is still on its stack.
        assert!(sched.current_task().is_none());
        assert_eq!(sched.on_cpu(), OnCpu::Dying(tid));
    }

    #[test]
    fn test_purge_task_leaves_other_current_task_alone() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let keeper = sched.create_task(Priority::NORMAL).unwrap();
        let doomed = sched.create_task(Priority::NORMAL).unwrap();
        // First in its band, so the switch picks it.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(keeper));

        sched.purge_task(doomed);
        assert_eq!(sched.current_task(), Some(keeper));
        assert_eq!(sched.on_cpu(), OnCpu::Task(keeper));
    }

    #[test]
    fn test_purge_task_removes_from_ready_queue() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // create_task puts the task in Ready state and enqueues it.
        // Sanity-check: the task is in some ready queue.
        let total_before: usize = sched.ready_queues.iter().map(|q| q.len()).sum();
        assert!(total_before > 0);

        sched.purge_task(tid);

        // No ready_queues entry should still reference the purged TaskId.
        for band in 0..NUM_PRIORITY_BANDS {
            assert!(
                !sched.ready_queues[band].iter().any(|&t| t == tid),
                "band {} still contains purged tid {:?}",
                band,
                tid
            );
        }
    }

    #[test]
    fn test_purge_task_preserves_other_queue_entries() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let keeper = sched.create_task(Priority::NORMAL).unwrap();
        let doomed = sched.create_task(Priority::NORMAL).unwrap();

        sched.purge_task(doomed);

        // `keeper` must still be present somewhere in a ready queue.
        let keeper_still_queued = sched
            .ready_queues
            .iter()
            .any(|q| q.iter().any(|&t| t == keeper));
        assert!(keeper_still_queued, "keeper was accidentally purged");

        // And `doomed` is gone from every queue.
        for band in 0..NUM_PRIORITY_BANDS {
            assert!(!sched.ready_queues[band].iter().any(|&t| t == doomed));
        }
    }

    #[test]
    fn test_purge_task_decrements_runnable_count_for_ready_task() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let runnable_before = sched.runnable_count;
        assert!(runnable_before > 0);

        sched.purge_task(tid);
        assert_eq!(sched.runnable_count, runnable_before - 1);
    }

    #[test]
    fn test_purge_task_idempotent() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(tid));

        // Two back-to-back purges must not panic or double-decrement anything.
        sched.purge_task(tid);
        let runnable_after_first = sched.runnable_count;
        sched.purge_task(tid);
        assert_eq!(sched.runnable_count, runnable_after_first);
        assert!(sched.current_task().is_none());
        assert_eq!(sched.on_cpu(), OnCpu::Dying(tid));
    }

    #[test]
    fn test_accept_task() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        assert_eq!(sched.task_count(), 1);

        let task = Task::new(TaskId::new(3, 0), Priority::NORMAL);
        let tid = sched.accept_task(task).unwrap();
        assert_eq!(tid, TaskId::new(3, 0));
        assert_eq!(sched.task_count(), 2);
        assert!(sched.get_task_pub(TaskId::new(3, 0)).is_some());
    }

    #[test]
    fn test_accept_task_slot_occupied_fails() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();

        // Try to accept a task at the same slot
        let task = Task::new(tid, Priority::NORMAL);
        assert!(sched.accept_task(task).is_err());
    }

    #[test]
    fn test_accept_running_task_fails() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        let mut task = Task::new(TaskId::new(5, 0), Priority::NORMAL);
        task.transition_to(TaskState::Running).unwrap();
        assert!(sched.accept_task(task).is_err());
    }

    #[test]
    fn test_migrate_task_between_schedulers() {
        let mut src = Scheduler::new();
        src.init(test_idle_stack(), 0).unwrap();
        let tid = src.create_task(Priority::NORMAL).unwrap();
        assert_eq!(src.task_count(), 2);

        let mut dst = Scheduler::new();
        dst.init(test_idle_stack(), 0).unwrap();
        assert_eq!(dst.task_count(), 1);

        migrate_task_between(&mut src, &mut dst, tid, 1).unwrap();

        // Source lost the task
        assert_eq!(src.task_count(), 1);
        assert!(src.get_task_pub(tid).is_none());

        // Destination has it
        assert_eq!(dst.task_count(), 2);
        let migrated = dst.get_task_pub(tid).unwrap();
        assert_eq!(migrated.state(), TaskState::Ready);
        assert_eq!(migrated.home_cpu, 1);
    }

    #[test]
    fn test_migrate_blocked_task() {
        let mut src = Scheduler::new();
        src.init(test_idle_stack(), 0).unwrap();
        let tid = src.create_task(Priority::NORMAL).unwrap();
        src.block_task(tid, BlockReason::IoWait(4)).unwrap();

        let mut dst = Scheduler::new();
        dst.init(test_idle_stack(), 0).unwrap();

        migrate_task_between(&mut src, &mut dst, tid, 2).unwrap();

        let task = dst.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(task.block_reason(), Some(BlockReason::IoWait(4)));
        assert_eq!(task.home_cpu, 2);
    }

    #[test]
    fn test_migrate_preserves_task_properties() {
        let mut src = Scheduler::new();
        src.init(test_idle_stack(), 0).unwrap();
        let tid = create_admitted(&mut src, 1, 0xBEEF, 0xCAFE, Priority::HIGH);

        let mut dst = Scheduler::new();
        dst.init(test_idle_stack(), 0).unwrap();

        migrate_task_between(&mut src, &mut dst, tid, 3).unwrap();

        let task = dst.get_task_pub(tid).unwrap();
        assert_eq!(task.priority, Priority::HIGH);
        assert_eq!(task.saved_sp, 0xBEEF);
        assert_eq!(task.kernel_stack_top, 0xCAFE);
    }

    #[test]
    fn test_create_isr_task_rejects_occupied_slot() {
        // Defense-in-depth for the global slot allocator (ADR-034 Residual Risk):
        // a slot is arbitrated globally before this call, so the occupied case is
        // unreachable in production — but if it ever fires it must fail SAFE.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        let tid = sched
            .create_isr_task(5, 0x2000, 0x3000, Priority::NORMAL)
            .unwrap();
        assert_eq!(tid.slot(), 5);

        // A second create at the same occupied slot must return SlotOccupied
        // (NOT NoReadyTasks), so the loader keeps the global bit SET rather than
        // releasing an in-use slot to another CPU.
        let err = sched
            .create_isr_task(5, 0x5000, 0x6000, Priority::NORMAL)
            .unwrap_err();
        assert_eq!(err, ScheduleError::SlotOccupied);

        // Slot 0 (idle) and out-of-range are caller bugs, not occupancy → the
        // slot is left empty, so the loader is free to release: NoReadyTasks.
        assert_eq!(
            sched
                .create_isr_task(0, 0x2000, 0x3000, Priority::NORMAL)
                .unwrap_err(),
            ScheduleError::NoReadyTasks
        );
        assert_eq!(
            sched
                .create_isr_task(MAX_TASKS, 0x2000, 0x3000, Priority::NORMAL)
                .unwrap_err(),
            ScheduleError::NoReadyTasks
        );
    }

    #[test]
    fn test_create_task_reuses_freed_slot() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let _t2 = sched.create_task(Priority::NORMAL).unwrap();
        assert_eq!(sched.task_count(), 3);

        // Remove t1 (frees slot 1)
        sched.remove_task(t1).unwrap();
        assert_eq!(sched.task_count(), 2);

        // Next create should reuse slot 1
        let t3 = sched.create_task(Priority::NORMAL).unwrap();
        assert_eq!(t3, TaskId::new(1, 0)); // Reused slot 1
        assert_eq!(sched.task_count(), 3);
    }

    #[test]
    fn test_migrate_idle_task_fails() {
        let mut src = Scheduler::new();
        src.init(test_idle_stack(), 0).unwrap();
        let mut dst = Scheduler::new();
        dst.init(test_idle_stack(), 0).unwrap();

        assert!(migrate_task_between(&mut src, &mut dst, TaskId::new(0, 0), 1).is_err());
    }

    #[test]
    fn test_active_runnable_count_empty() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        // Only idle task (slot 0) is Running — excluded from count
        assert_eq!(sched.active_runnable_count(), 0);
    }

    #[test]
    fn test_active_runnable_count_with_ready_tasks() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let _t1 = sched.create_task(Priority::NORMAL).unwrap();
        let _t2 = sched.create_task(Priority::NORMAL).unwrap();
        // Idle=Running (excluded), t1=Ready, t2=Ready → 2
        assert_eq!(sched.active_runnable_count(), 2);
    }

    #[test]
    fn test_active_runnable_count_excludes_blocked() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let _t2 = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(t1, BlockReason::IoWait(0)).unwrap();
        // t1=Blocked (excluded), t2=Ready → 1
        assert_eq!(sched.active_runnable_count(), 1);
    }

    #[test]
    fn test_pick_migratable_task_returns_ready() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let _t2 = sched.create_task(Priority::NORMAL).unwrap();
        // Should pick the first Ready non-idle task
        let picked = sched.pick_migratable_task();
        assert!(picked == Some(t1));
    }

    #[test]
    fn test_pick_migratable_task_skips_blocked() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(t1, BlockReason::IoWait(0)).unwrap();
        // t1 blocked, should pick t2
        assert_eq!(sched.pick_migratable_task(), Some(t2));
    }

    #[test]
    fn test_pick_migratable_task_none_when_only_idle() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        // Only idle task — nothing migratable
        assert_eq!(sched.pick_migratable_task(), None);
    }

    #[test]
    fn test_pick_migratable_task_none_when_all_blocked() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(t1, BlockReason::IoWait(0)).unwrap();
        assert_eq!(sched.pick_migratable_task(), None);
    }

    #[test]
    fn test_pick_migratable_task_skips_pinned() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        // Pin t1 (IRQ affinity) — should be skipped
        if let Some(task) = sched.get_task_mut_pub(t1) {
            task.affinity = CpuAffinity::Pinned;
        }
        // Should skip pinned t1 and pick t2
        assert_eq!(sched.pick_migratable_task(), Some(t2));
    }

    #[test]
    fn test_pick_migratable_task_none_when_all_pinned() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        if let Some(task) = sched.get_task_mut_pub(t1) {
            task.affinity = CpuAffinity::Pinned;
        }
        // Only non-idle task is pinned — nothing migratable
        assert_eq!(sched.pick_migratable_task(), None);
    }

    // ========================================================================
    // ADR-001 § Task Migration: no task leaves a scheduler while its CPU
    // may still be on the task's kernel stack (`leaving`, and the
    // Terminated refusal)
    // ========================================================================

    /// Two Ready tasks; the CPU runs the first, then switches to the
    /// second. Returns them with the second current and `leaving` naming
    /// the first.
    fn sched_switched_from_first_to_second() -> (Scheduler, TaskId, TaskId) {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let first = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let second = create_admitted(&mut sched, 2, 0x2222, 0x2_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(first));
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(second));
        (sched, first, second)
    }

    #[test]
    fn test_schedule_records_the_task_it_leaves() {
        let (sched, first, second) = sched_switched_from_first_to_second();
        assert_eq!(sched.current_task(), Some(second));
        assert_eq!(sched.leaving(), Some(first));
    }

    #[test]
    fn test_schedule_repick_leaves_leaving_clear() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let only = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(only));
        // Re-picked over the idle task: it stays current, which protects it.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(only));
        assert_eq!(sched.leaving(), None);
    }

    #[test]
    fn test_remove_task_refuses_leaving_until_next_entry() {
        let (mut sched, first, _second) = sched_switched_from_first_to_second();
        // The CPU may still be on `first`'s kernel stack.
        assert_eq!(sched.remove_task(first).err(), Some(ScheduleError::StillOnCpu));
        assert!(sched.get_task_pub(first).is_some());
        // Its next scheduler entry runs on `second`'s stack.
        let _entry = enter(&mut sched);
        assert_eq!(sched.remove_task(first).map(|t| t.id), Ok(first));
    }

    /// Tick `sched` in `interrupted` mode until the timer takes the CPU
    /// from the current task, and return that task. Each tick is a full
    /// entry: the check, then the tick itself.
    fn tick_until_preempted(sched: &mut Scheduler, interrupted: Interrupted) -> TaskId {
        let before = sched.current_task().unwrap();
        for _ in 0..1000 {
            let e = enter(sched);
            assert!(sched.isr_tick_and_schedule(e, interrupted).is_ok());
            if sched.current_task() != Some(before) {
                return before;
            }
        }
        panic!("the timer never switched away from {before:?}");
    }

    /// Two admitted tasks with `first` current, past its first entry.
    fn sched_running_first_of_two() -> (Scheduler, TaskId, TaskId) {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let first = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let second = create_admitted(&mut sched, 2, 0x2222, 0x2_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(first));
        (sched, first, second)
    }

    #[test]
    fn test_task_preempted_in_kernel_mode_is_held() {
        // ADR-001 § Task Migration: the tick landed between two kernel
        // instructions, so the task may hold a per-CPU value on its stack.
        let (mut sched, first, _second) = sched_running_first_of_two();
        assert_eq!(tick_until_preempted(&mut sched, Interrupted::Kernel), first);
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Held);
        assert_eq!(sched.get_task(first).unwrap().state(), TaskState::Ready);
        // Past the `leaving` window, so the hold is the only refusal left.
        let _entry = enter(&mut sched);
        assert_eq!(sched.remove_task(first).err(), Some(ScheduleError::PreemptedInKernel));
        assert_ne!(sched.pick_migratable_task(), Some(first));
        assert!(sched.get_task_pub(first).is_some());
    }

    #[test]
    fn test_task_preempted_in_user_mode_is_not_held() {
        let (mut sched, first, _second) = sched_running_first_of_two();
        assert_eq!(tick_until_preempted(&mut sched, Interrupted::User), first);
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Clear);
        let _entry = enter(&mut sched);
        assert_eq!(sched.remove_task(first).map(|t| t.id), Ok(first));
    }

    #[test]
    fn test_task_that_yields_is_not_held() {
        // A voluntary switch is a point where kernel code re-derives its
        // per-CPU state: no hold, whatever mode the task is in.
        let (mut sched, first, second) = sched_running_first_of_two();
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(second));
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Clear);
    }

    #[test]
    fn test_kernel_hold_survives_a_block_until_the_next_syscall_entry() {
        let (mut sched, first, second) = sched_running_first_of_two();
        tick_until_preempted(&mut sched, Interrupted::Kernel);
        // `first` runs again, still inside the same syscall, and blocks.
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(first));
        sched.block_task(first, BlockReason::MessageWait(1)).unwrap();
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(second));
        // Blocked, and it has not been back in user mode: still held.
        let _entry = enter(&mut sched);
        assert_eq!(sched.remove_task(first).err(), Some(ScheduleError::PreemptedInKernel));
        // Woken, run to user mode, and its next syscall releases the hold.
        sched.wake_task(first).unwrap();
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(first));
        let caller = sched.syscall_caller().unwrap();
        assert_eq!(caller.task_id, first);
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Clear);
    }

    #[test]
    fn test_user_mode_tick_releases_a_kernel_hold() {
        let (mut sched, first, _second) = sched_running_first_of_two();
        tick_until_preempted(&mut sched, Interrupted::Kernel);
        // `first` gets the CPU back and returns to user mode; the next
        // tick finds it there.
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(first));
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Held);
        // The tick-only path releases too: the release is part of the
        // tick accounting, not of the switch decision.
        let e = enter(&mut sched);
        assert_eq!(sched.isr_tick_only(e, Interrupted::User), Ok(()));
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Clear);
    }

    #[test]
    fn test_kernel_mode_tick_keeps_a_kernel_hold() {
        let (mut sched, first, _second) = sched_running_first_of_two();
        tick_until_preempted(&mut sched, Interrupted::Kernel);
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());
        assert_eq!(sched.current_task(), Some(first));
        // Still in the kernel at the next tick: nothing releases the hold.
        let e = enter(&mut sched);
        assert_eq!(sched.isr_tick_only(e, Interrupted::Kernel), Ok(()));
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Held);
    }

    #[test]
    fn test_kernel_mode_tick_without_a_switch_sets_no_hold() {
        // The hold is for a task the timer took the CPU from. A tick that
        // leaves it running changes nothing.
        let (mut sched, first, _second) = sched_running_first_of_two();
        let e = enter(&mut sched);
        assert!(sched.isr_tick_and_schedule(e, Interrupted::Kernel).is_ok());
        assert_eq!(sched.current_task(), Some(first));
        assert_eq!(sched.get_task(first).unwrap().kernel_hold, KernelHold::Clear);
    }

    #[test]
    fn test_syscall_caller_names_the_current_task_and_its_process() {
        let (mut sched, first, _second) = sched_running_first_of_two();
        let caller = sched.syscall_caller().unwrap();
        let task = sched.get_task(first).unwrap();
        assert_eq!(caller.task_id, first);
        assert_eq!(Some(caller.process_id), task.process_id.or(Some(crate::ipc::ProcessId::new(first.slot(), 0))));
        assert_eq!(caller.page_table_root, task.page_table_root);
        // No current task, no caller: a scheduler that was never
        // initialized, and one whose current task is dying.
        let mut empty = Scheduler::new();
        assert_eq!(empty.syscall_caller(), None);
        sched.get_task_mut(first).unwrap().transition_to(TaskState::Terminated).unwrap();
        sched.purge_task(first);
        assert_eq!(sched.syscall_caller(), None);
    }

    #[test]
    fn test_remove_task_refuses_terminated() {
        // A dying task runs its death path on its own stack, recorded as
        // `OnCpu::Dying`; its terminal switch records it in `leaving`; and
        // after that the Terminated refusal still keeps it where its
        // reaper will look for it.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let dying = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(dying));
        sched.get_task_mut_pub(dying).unwrap().transition_to(TaskState::Terminated).unwrap();
        sched.purge_task(dying);
        assert_eq!(sched.current_task(), None);
        assert_eq!(sched.on_cpu(), OnCpu::Dying(dying));
        // During the death path: the CPU is on its stack.
        assert_eq!(sched.remove_task(dying).err(), Some(ScheduleError::InvalidTaskState));
        // An entry on the dying task's stack is accepted, and its terminal
        // switch records the task it leaves like any other.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(TaskId::IDLE));
        assert_eq!(sched.leaving(), Some(dying));
        assert_eq!(sched.remove_task(dying).err(), Some(ScheduleError::StillOnCpu));
        // The next entry, on the idle stack, clears `leaving`; the task
        // still does not move, because of its slot.
        let _entry = enter(&mut sched);
        assert_eq!(sched.leaving(), None);
        assert_eq!(sched.remove_task(dying).err(), Some(ScheduleError::InvalidTaskState));
        // Its slot stays with its own CPU's reaper.
        assert!(sched.reap_slot(dying));
    }

    #[test]
    fn test_reap_slot_clears_leaving_when_it_names_the_reaped_task() {
        // The reaper can run before this CPU's next accepted entry: on the
        // idle stack, right after the terminal switch. The dead task's
        // stack is freed, so `leaving` must stop naming it.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let dying = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let other = create_admitted(&mut sched, 2, 0x2222, 0x2_0000, Priority::LOW);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(dying));
        sched.get_task_mut_pub(dying).unwrap().transition_to(TaskState::Terminated).unwrap();
        sched.purge_task(dying);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(other));
        assert_eq!(sched.leaving(), Some(dying));
        // A reap of another task leaves it alone.
        assert!(!sched.reap_slot(other));
        assert_eq!(sched.leaving(), Some(dying));
        assert!(sched.reap_slot(dying));
        assert_eq!(sched.leaving(), None);
    }

    #[test]
    fn test_remove_task_stale_generation_is_not_found() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_isr_task(1, 0x1111, 0x1_0000, Priority::NORMAL).unwrap();
        let stale = TaskId::new(tid.slot(), tid.generation().wrapping_add(1));
        assert_eq!(sched.remove_task(stale).err(), Some(ScheduleError::TaskNotFound));
        assert!(sched.get_task_pub(tid).is_some());
    }

    #[test]
    fn test_stale_queue_entry_does_not_stand_for_the_slots_new_occupant() {
        // Queue entries are cleaned lazily, so an entry can outlive its
        // task: the slot is reaped and claimed again on this CPU before the
        // entry is popped. The entry carries the earlier generation.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let occupant = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let earlier = TaskId::new(occupant.slot(), occupant.generation().wrapping_add(1));
        let band = priority_to_band(Priority::NORMAL);
        sched.ready_queues[band].push_front(earlier);

        // The pick is the occupant under its own id, never the stale one:
        // `schedule()` would make an id no lookup resolves the current task.
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(occupant));
        assert_eq!(sched.get_task_pub(occupant).map(|t| t.state()), Some(TaskState::Running));

        // And the stale entry did not clear the occupant's queue flag while
        // its own entry was still queued: after one switch away it is in a
        // queue exactly once.
        let e = enter(&mut sched);
        let _ = sched.schedule(e);
        let queued_times = sched
            .ready_queues
            .iter()
            .flat_map(|q| q.iter())
            .filter(|&&id| id == occupant)
            .count();
        assert!(queued_times <= 1, "occupant queued {} times", queued_times);
    }

    #[test]
    fn test_remove_task_refuses_a_task_pinned_after_the_pick() {
        // The balancer's pick and its migration are separate lock holds.
        // Between them the picked task can run, pin itself in
        // `handle_wait_irq` and block: Blocked, not current, not `leaving`
        // once its CPU enters again, and pinned, which the pick did not see.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        assert_eq!(sched.pick_migratable_task(), Some(t));
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(t));
        sched.get_task_mut_pub(t).unwrap().affinity = CpuAffinity::Pinned;
        sched.block_task(t, BlockReason::IoWait(0)).unwrap();
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(TaskId::IDLE));
        let _entry = enter(&mut sched);
        assert_eq!(sched.leaving(), None);
        assert_eq!(sched.remove_task(t).err(), Some(ScheduleError::InvalidTaskState));
        assert!(sched.get_task_pub(t).is_some());
    }

    #[test]
    fn test_pick_migratable_task_skips_leaving() {
        // Two tasks alternating on one CPU: between its entries one is
        // current and the other `leaving`, so neither can be picked. The
        // liveness cost ADR-001 § Task Migration names.
        let (mut sched, first, _second) = sched_switched_from_first_to_second();
        assert_eq!(sched.pick_migratable_task(), None);
        let _entry = enter(&mut sched);
        assert_eq!(sched.pick_migratable_task(), Some(first));
    }

    // ========================================================================
    // ADR-001 § Task Migration: each scheduler entry checks the stack it
    // runs on. An entry whose frame is not on the kernel stack of the task
    // the scheduler records the CPU as running changes nothing; a token is
    // dead once a switch has been made.
    // ========================================================================

    /// A frame address in no idle stack and no fixture task stack.
    const NO_STACK_FRAME: u64 = 0x7000_0000;

    /// Hand `frame` to each of the four entries (tick-only, kick,
    /// tick-and-schedule, yield) and check that each refuses it, counts
    /// it, and leaves every other piece of scheduler state as it was.
    fn assert_every_entry_refuses(sched: &mut Scheduler, frame: u64) {
        let before = snapshot(sched);
        let on_cpu = sched.on_cpu();
        let total = sched.off_stack_entries();
        let refusals = [
            sched.timer_entry(frame, Interrupted::User, TickKind::AccountOnly).unwrap_err(),
            sched.kick_entry(frame).unwrap_err(),
            sched.timer_entry(frame, Interrupted::User, TickKind::Schedule).unwrap_err(),
            InterruptEntryStop::Broken(sched.yield_entry(frame).unwrap_err()),
        ];
        for (n, refusal) in refusals.into_iter().enumerate() {
            let off = match refusal {
                InterruptEntryStop::OffStack(off) if n < 3 => off,
                InterruptEntryStop::Broken(BrokenSwitch::YieldOffStack(off)) if n == 3 => off,
                other => panic!("entry {n} at {frame:#x}: {other:?}"),
            };
            assert_eq!(off.frame, frame);
            assert_eq!(off.on_cpu, on_cpu);
            assert_eq!(off.total, total + n as u64 + 1);
        }
        assert_eq!(snapshot(sched), before, "a refused entry at {frame:#x} changed scheduler state");
        assert_eq!(sched.off_stack_entries(), total + 4);
    }

    /// Hand `token` to one of the five methods that take one.
    fn spend(sched: &mut Scheduler, token: SchedulerEntry, method: usize) -> Result<(), BrokenSwitch> {
        match method {
            0 => sched.isr_tick_only(token, Interrupted::User),
            1 => sched.isr_kick(token).map(|_| ()),
            2 => sched.voluntary_yield(token).map(|_| ()),
            3 => sched.isr_tick_and_schedule(token, Interrupted::User).map(|_| ()),
            _ => sched.schedule(token).map(|_| ()),
        }
    }

    /// The methods `spend` chooses among.
    const TOKEN_METHODS: usize = 5;

    #[test]
    fn test_entry_inside_the_window_is_refused_and_changes_nothing() {
        let (mut sched, first, second) = sched_switched_from_first_to_second();
        // The decision is made and the CPU is still on `first`'s stack.
        let in_window = frame_of(&sched, first);
        // What an accepted tick would change: a task blocked on the timer
        // IRQ would wake, and a user-mode tick would release `second`'s
        // kernel hold and store the frame as its saved context.
        let waiter = create_admitted(&mut sched, 3, 0x3333, 0x3_0000, Priority::NORMAL);
        sched.block_task(waiter, BlockReason::IoWait(0)).unwrap();
        sched.get_task_mut(second).unwrap().kernel_hold = KernelHold::Held;
        let ticks = sched.total_ticks;

        assert_every_entry_refuses(&mut sched, in_window);

        assert_eq!(sched.leaving(), Some(first));
        assert_eq!(sched.remove_task(first).err(), Some(ScheduleError::StillOnCpu));
        assert_eq!(sched.get_task(second).unwrap().saved_sp, 0x2222, "the new task's saved context");
        assert_eq!(sched.get_task(second).unwrap().kernel_hold, KernelHold::Held);
        assert!(sched.get_task(waiter).unwrap().is_blocked());
        assert_eq!(sched.total_ticks, ticks);

        // The stack switch completes. The same tick, now on `second`'s
        // stack, is accepted and does all of it.
        let on_second = frame_of(&sched, second);
        assert_eq!(sched.timer_entry(on_second, Interrupted::User, TickKind::AccountOnly), Ok(on_second));
        assert_eq!(sched.leaving(), None);
        assert_eq!(sched.get_task(second).unwrap().saved_sp, on_second);
        assert_eq!(sched.get_task(second).unwrap().kernel_hold, KernelHold::Clear);
        assert_eq!(sched.get_task(waiter).unwrap().state(), TaskState::Ready);
        assert_eq!(sched.total_ticks, ticks + 1);
    }

    #[test]
    fn test_entry_from_no_tasks_stack_is_refused() {
        let (mut sched, first, second) = sched_running_first_of_two();
        let stack = stack_of(&sched, first);
        let elsewhere = [
            0,
            0x10,
            stack.base() - 8,
            stack.top(),
            stack.top() + 0x100,
            u64::MAX - 7,
            NO_STACK_FRAME,
            // Real stacks, of tasks the CPU is not on: the idle task's and
            // a Ready task's.
            frame_of(&sched, TaskId::IDLE),
            frame_of(&sched, second),
        ];
        for frame in elsewhere {
            assert_every_entry_refuses(&mut sched, frame);
        }
        // Both ends of the running task's own stack are on it.
        assert!(sched.note_entry(stack.base()).is_ok());
        assert!(sched.note_entry(stack.top() - 1).is_ok());
    }

    #[test]
    fn test_entry_on_the_idle_stack_and_on_a_dying_tasks_stack_is_accepted() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        sched.get_task_mut(TaskId::IDLE).unwrap().saved_sp = 0x1D1E;
        let on_idle = test_idle_stack().top() - 0x40;
        assert_eq!(sched.note_entry(on_idle).map(|e| e.frame()), Ok(on_idle));

        let dying = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(dying));
        let _entry = enter(&mut sched);
        sched.get_task_mut(dying).unwrap().transition_to(TaskState::Terminated).unwrap();
        sched.purge_task(dying);

        // On its death path the CPU is on the dying task's stack, and an
        // entry there is accepted. A tick accounts nothing to it (it is
        // not the current task) and makes no switch.
        let on_dying = frame_of(&sched, dying);
        assert_eq!(sched.timer_entry(on_dying, Interrupted::Kernel, TickKind::Schedule), Ok(on_dying));
        assert_eq!(sched.on_cpu(), OnCpu::Dying(dying));
        // The idle stack is no longer where this CPU is.
        assert!(sched.note_entry(on_idle).is_err());

        // Its terminal yield is accepted, saves nothing (it never
        // resumes), and records the task it leaves.
        assert_eq!(sched.yield_entry(on_dying), Ok(0x1D1E));
        assert_eq!(sched.on_cpu(), OnCpu::Task(TaskId::IDLE));
        assert_eq!(sched.leaving(), Some(dying));
        assert_eq!(sched.get_task(dying).unwrap().saved_sp, 0x1111);
    }

    #[test]
    fn test_second_check_after_a_decision_is_refused() {
        let (mut sched, first, second) = sched_running_first_of_two();
        let frame = frame_of(&sched, first);
        let e = sched.note_entry(frame).unwrap();
        assert_eq!(sched.schedule(e), Ok(second));
        // Same entry, same frame: the CPU has not moved and the record
        // has. The check itself refuses, and `leaving` stays.
        let off = sched.note_entry(frame).unwrap_err();
        assert_eq!(off.on_cpu, OnCpu::Task(second));
        assert_eq!(sched.leaving(), Some(first));
    }

    #[test]
    fn test_two_checks_then_two_decisions_refuses_the_second_decision() {
        let (mut sched, first, second) = sched_running_first_of_two();
        let third = create_admitted(&mut sched, 3, 0x3333, 0x3_0000, Priority::NORMAL);
        let frame = frame_of(&sched, first);
        // Two checks before any use: both pass, two tokens.
        let one = sched.note_entry(frame).unwrap();
        let two = sched.note_entry(frame).unwrap();
        assert_eq!(sched.schedule(one), Ok(second));
        let before = snapshot(&sched);
        // A second decision would make `third` current and overwrite
        // `leaving` with `second`, while the CPU is still on `first`'s
        // stack: `first` would be free to migrate.
        assert_eq!(
            sched.schedule(two),
            Err(BrokenSwitch::TokenRefused(TokenRefused::AfterSwitch { leaving: first }))
        );
        assert_eq!(snapshot(&sched), before);
        assert_eq!(sched.leaving(), Some(first));
        assert_eq!(sched.current_task(), Some(second));
        assert_eq!(sched.get_task(third).unwrap().state(), TaskState::Ready);
        assert_eq!(sched.remove_task(first).err(), Some(ScheduleError::StillOnCpu));
    }

    #[test]
    fn test_repick_then_switch_in_one_entry_both_go_through() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let only = create_admitted(&mut sched, 1, 0x1111, 0x1_0000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(only));

        let frame = frame_of(&sched, only);
        let one = sched.note_entry(frame).unwrap();
        let two = sched.note_entry(frame).unwrap();
        // A re-pick changes nothing about which stack the CPU is on, so
        // the second token is still good.
        assert_eq!(sched.schedule(one), Ok(only));
        assert_eq!(sched.leaving(), None);
        let other = create_admitted(&mut sched, 2, 0x2222, 0x2_0000, Priority::NORMAL);
        assert_eq!(sched.schedule(two), Ok(other));
        assert_eq!(sched.leaving(), Some(only));
    }

    #[test]
    fn test_token_spent_after_a_switch_is_refused_and_writes_nothing() {
        for method in 0..TOKEN_METHODS {
            let (mut sched, first, second) = sched_running_first_of_two();
            // A user-mode tick would release this hold.
            sched.get_task_mut(second).unwrap().kernel_hold = KernelHold::Held;
            let frame = frame_of(&sched, first);
            let decided = sched.note_entry(frame).unwrap();
            let spare = sched.note_entry(frame).unwrap();
            assert_eq!(sched.schedule(decided), Ok(second));
            let before = snapshot(&sched);

            assert_eq!(
                spend(&mut sched, spare, method),
                Err(BrokenSwitch::TokenRefused(TokenRefused::AfterSwitch { leaving: first })),
                "method {method}"
            );
            assert_eq!(snapshot(&sched), before, "method {method}");
            // The frame on `first`'s stack was not stored as the saved
            // context of `second`, the task now current.
            assert_eq!(sched.get_task(second).unwrap().saved_sp, 0x2222, "method {method}");
            assert_eq!(sched.get_task(second).unwrap().kernel_hold, KernelHold::Held, "method {method}");
        }
    }

    #[test]
    fn test_token_from_another_scheduler_is_refused_by_every_method() {
        for method in 0..TOKEN_METHODS {
            let (mut sched, _first, _second) = sched_running_first_of_two();
            let mut other = Scheduler::new();
            other.init(test_idle_stack_of(1), 1).unwrap();
            let foreign = enter(&mut other);
            let before = snapshot(&sched);

            assert_eq!(
                spend(&mut sched, foreign, method),
                Err(BrokenSwitch::TokenRefused(TokenRefused::Foreign { entry_cpu: 1, scheduler_cpu: 0 })),
                "method {method}"
            );
            assert_eq!(snapshot(&sched), before, "method {method}");
        }
    }

    /// `yield_entry`'s `Err` is a `BrokenSwitch`, and `on_voluntary_yield`
    /// has one thing to do with a `BrokenSwitch`: report it and halt the
    /// CPU. So a refused yield halts at its first refusal, where an
    /// interrupt entry would continue.
    #[test]
    fn test_refused_yield_halts_at_the_first_refusal() {
        // From a task that has marked itself Blocked: resuming its frame
        // would return from its blocking call.
        let (mut sched, first, _second) = sched_running_first_of_two();
        sched.block_task(first, BlockReason::MessageWait(1)).unwrap();
        let before = snapshot(&sched);
        let off = OffStack { frame: NO_STACK_FRAME, on_cpu: OnCpu::Task(first), run: 1, total: 1 };
        assert_eq!(off.at_interrupt_entry(), OnRefusal::Resume { first_on_cpu: true });
        assert_eq!(sched.yield_entry(NO_STACK_FRAME), Err(BrokenSwitch::YieldOffStack(off)));
        assert_eq!(snapshot(&sched), before);

        // From a dying task: its terminal yield must not return.
        let (mut sched, first, _second) = sched_running_first_of_two();
        sched.get_task_mut(first).unwrap().transition_to(TaskState::Terminated).unwrap();
        sched.purge_task(first);
        let before = snapshot(&sched);
        let off = OffStack { frame: NO_STACK_FRAME, on_cpu: OnCpu::Dying(first), run: 1, total: 1 };
        assert_eq!(sched.yield_entry(NO_STACK_FRAME), Err(BrokenSwitch::YieldOffStack(off)));
        assert_eq!(snapshot(&sched), before);
    }

    #[test]
    fn test_interrupt_entries_continue_on_a_refusal_and_halt_at_the_bound() {
        /// The refusal of an interrupt entry at a frame that is on no
        /// stack: the timer on odd calls, the kick on even ones.
        fn refuse(sched: &mut Scheduler, n: u32) -> OffStack {
            let stop = if n % 2 == 1 {
                sched.timer_entry(NO_STACK_FRAME, Interrupted::Kernel, TickKind::Schedule)
            } else {
                sched.kick_entry(NO_STACK_FRAME)
            };
            match stop {
                Err(InterruptEntryStop::OffStack(off)) => off,
                other => panic!("refusal {n}: {other:?}"),
            }
        }

        let (mut sched, first, _second) = sched_running_first_of_two();
        // One short of the bound: each continues, and the first is the
        // one that is logged.
        for n in 1..MAX_CONSECUTIVE_OFF_STACK {
            let off = refuse(&mut sched, n);
            assert_eq!(off.run, n);
            assert_eq!(off.at_interrupt_entry(), OnRefusal::Resume { first_on_cpu: n == 1 }, "refusal {n}");
        }
        // An accepted entry of any kind ends the run: here, a yield.
        let on_first = frame_of(&sched, first);
        assert!(sched.yield_entry(on_first).is_ok());
        for n in 1..MAX_CONSECUTIVE_OFF_STACK {
            let off = refuse(&mut sched, n);
            assert_eq!(off.run, n);
            assert_eq!(off.at_interrupt_entry(), OnRefusal::Resume { first_on_cpu: false }, "refusal {n}");
        }
        // The eighth in a row is a persistent mismatch: halt, and every
        // refusal after it.
        for n in MAX_CONSECUTIVE_OFF_STACK..MAX_CONSECUTIVE_OFF_STACK + 3 {
            let off = refuse(&mut sched, n);
            assert_eq!(off.run, n);
            assert_eq!(off.at_interrupt_entry(), OnRefusal::Halt, "refusal {n}");
        }
        assert_eq!(sched.off_stack_entries(), 2 * u64::from(MAX_CONSECUTIVE_OFF_STACK) + 1);
    }

    #[test]
    fn test_uninitialized_scheduler_refuses_every_entry() {
        let mut sched = Scheduler::new();
        assert_eq!(sched.on_cpu(), OnCpu::NoTask);
        assert_every_entry_refuses(&mut sched, test_idle_stack().top() - 0x40);
    }

    #[test]
    fn test_task_whose_record_names_no_kernel_stack_is_refused() {
        // The check fails closed on a record it cannot take bounds from:
        // 0x2000 is the top of no `KERNEL_STACK_SIZE` allocation.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let task = create_admitted(&mut sched, 1, 0x1000, 0x2000, Priority::NORMAL);
        let e = enter(&mut sched);
        assert_eq!(sched.schedule(e), Ok(task));
        for frame in [0x1000, 0x1ff8, 0x2000, 0] {
            assert_every_entry_refuses(&mut sched, frame);
        }
    }

    /// A deterministic xorshift64* stream for the model test below.
    struct ModelRng(u64);

    impl ModelRng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// One CPU of the model: its scheduler, and beside it what the CPU is
    /// physically doing, changed only by the events that change it.
    struct ModelCpu {
        /// This CPU's index: which idle stack is its own.
        index: usize,
        sched: Scheduler,
        /// The task whose kernel stack this CPU is executing on.
        on_stack: TaskId,
        /// Entries the scheduler must have refused on this CPU: since its
        /// last accepted entry, and in all.
        refused_run: u32,
        refused_total: u64,
        /// Second tokens handed to a method after a switch, each refused.
        spent_after_switch: u64,
        /// A switch decision whose stack switch has not happened yet: the
        /// stretch from the scheduler lock's drop to the `eret`.
        switching_to: Option<TaskId>,
        /// The running task blocked with interrupts masked: its yield is
        /// this CPU's next event.
        must_yield: bool,
        /// Dead tasks queued for this CPU's reaper.
        reclaim: Vec<TaskId>,
    }

    impl ModelCpu {
        /// Whether this CPU is on, or about to move onto, `task`'s stack.
        fn may_be_on(&self, task: TaskId) -> bool {
            self.on_stack == task || self.switching_to == Some(task)
        }

        /// The task this CPU runs, when it is its scheduler's Running
        /// current task (not idle, not mid-switch, not dying).
        fn running_current(&self) -> Option<TaskId> {
            if self.switching_to.is_some() || self.must_yield {
                return None;
            }
            let current = self.sched.current_task()?;
            let running = self.sched.get_task(current)?.state() == TaskState::Running;
            (current == self.on_stack && !current.is_idle() && running).then_some(current)
        }

        /// The kernel stack this CPU is physically on, from the model's
        /// own record and the fixture layout, not from the scheduler: its
        /// idle stack, or the stack of the task it is executing.
        fn stack(&self) -> KernelStack {
            if self.on_stack.is_idle() {
                test_idle_stack_of(self.index)
            } else {
                KernelStack::from_top(test_stack_top(self.on_stack.slot())).unwrap()
            }
        }
    }


    const MODEL_CPUS: usize = 2;
    const MODEL_TASKS: usize = 5;

    /// What the model knows about each task slot that the scheduler is
    /// not told directly: which mode the task is executing in, and
    /// whether it must stay on its CPU (ADR-001 § Task Migration: the
    /// timer preempted it in kernel mode and it has not been back in user
    /// mode since). `must_stay` is set and cleared at exactly the events
    /// the rule names; the scheduler's `KernelHold` is released later, at
    /// the next arrival from user mode, and the test checks that no
    /// migration ever succeeds in between.
    struct ModelModes {
        mode: [Interrupted; MODEL_TASKS + 1],
        must_stay: [bool; MODEL_TASKS + 1],
    }

    impl ModelModes {
        /// Every task starts in user mode: its first run resumes the frame
        /// the loader built for its entry point.
        fn new() -> Self {
            Self {
                mode: [Interrupted::User; MODEL_TASKS + 1],
                must_stay: [false; MODEL_TASKS + 1],
            }
        }

        /// The mode `task` is in. The idle task, and a CPU with no current
        /// task (a death path), are kernel code.
        fn of(&self, task: Option<TaskId>) -> Interrupted {
            match task {
                Some(t) if !t.is_idle() => self.mode[t.slot() as usize],
                _ => Interrupted::Kernel,
            }
        }

        /// `task` enters the kernel through a syscall if it is not in it
        /// already: what a yield or a block implies.
        fn enter_kernel(&mut self, sched: &mut Scheduler, task: TaskId) {
            if self.mode[task.slot() as usize] == Interrupted::User {
                assert_eq!(sched.syscall_caller().map(|c| c.task_id), Some(task));
                self.mode[task.slot() as usize] = Interrupted::Kernel;
            }
        }

        fn reset(&mut self, slot: usize) {
            self.mode[slot] = Interrupted::User;
            self.must_stay[slot] = false;
        }
    }

    fn model_two_mut(cpus: &mut [ModelCpu], a: usize, b: usize) -> (&mut ModelCpu, &mut ModelCpu) {
        assert_ne!(a, b);
        if a < b {
            let (low, high) = cpus.split_at_mut(b);
            (&mut low[a], &mut high[0])
        } else {
            let (low, high) = cpus.split_at_mut(a);
            (&mut high[0], &mut low[b])
        }
    }

    /// An entry the scheduler must refuse, of a kind chosen among the
    /// first `kinds` of: tick-only, kick, tick-and-schedule, yield. `frame`
    /// is not on the stack of the task the scheduler records the CPU as
    /// running. Checked: the refusal, its counts, what an interrupt entry
    /// would do about it, and that no scheduler state changed.
    ///
    /// A refused yield, and a refusal at the bound, halt the real CPU. The
    /// model goes on past both so the run keeps its length; every further
    /// refusal in the same run must then say halt too.
    fn model_refused_entry(cpu: &mut ModelCpu, rng: &mut ModelRng, frame: u64, kinds: usize, at: (u64, usize)) {
        let before = snapshot(&cpu.sched);
        // Between a block and its yield interrupts are masked: only the
        // yield itself can enter.
        let kind = if cpu.must_yield { 3 } else { rng.below(kinds) };
        let refused = match kind {
            0 => cpu.sched.timer_entry(frame, Interrupted::User, TickKind::AccountOnly),
            1 => cpu.sched.kick_entry(frame),
            2 => cpu.sched.timer_entry(frame, Interrupted::User, TickKind::Schedule),
            _ => cpu.sched.yield_entry(frame).map_err(InterruptEntryStop::Broken),
        };
        cpu.refused_run += 1;
        cpu.refused_total += 1;
        let off = match (kind, refused) {
            (0..=2, Err(InterruptEntryStop::OffStack(off))) => off,
            // At once: the yield entry has no "continue".
            (3, Err(InterruptEntryStop::Broken(BrokenSwitch::YieldOffStack(off)))) => off,
            (_, other) => panic!(
                "seed {} step {}: entry kind {kind} at {frame:#x} with {:?} on the CPU was not refused: {other:?}",
                at.0,
                at.1,
                cpu.sched.on_cpu(),
            ),
        };
        assert_eq!(
            off,
            OffStack {
                frame,
                on_cpu: cpu.sched.on_cpu(),
                run: cpu.refused_run,
                total: cpu.refused_total,
            },
            "seed {} step {}",
            at.0,
            at.1,
        );
        assert_eq!(cpu.sched.off_stack_entries(), cpu.refused_total);
        let expected = if cpu.refused_run >= MAX_CONSECUTIVE_OFF_STACK {
            OnRefusal::Halt
        } else {
            OnRefusal::Resume { first_on_cpu: cpu.refused_total == 1 }
        };
        assert_eq!(off.at_interrupt_entry(), expected, "seed {} step {}", at.0, at.1);
        assert_eq!(
            snapshot(&cpu.sched),
            before,
            "seed {} step {}: a refused entry (kind {kind}) changed scheduler state",
            at.0,
            at.1,
        );
    }

    /// The entry on `cpu` just switched tasks. `spare` is a second token
    /// from the same entry, taken before the switch: whichever method it is
    /// handed to must refuse it and write nothing, the new current task's
    /// saved context included.
    fn model_spend_after_switch(cpu: &mut ModelCpu, rng: &mut ModelRng, spare: SchedulerEntry, at: (u64, usize)) {
        let leaving = cpu.sched.leaving().expect("a switch records the task it leaves");
        let before = snapshot(&cpu.sched);
        cpu.spent_after_switch += 1;
        let kind = rng.below(5);
        let refused = match kind {
            0 => cpu.sched.schedule(spare).map(|_| ()),
            1 => cpu.sched.isr_tick_only(spare, Interrupted::User),
            2 => cpu.sched.isr_kick(spare).map(|_| ()),
            3 => cpu.sched.voluntary_yield(spare).map(|_| ()),
            _ => cpu.sched.isr_tick_and_schedule(spare, Interrupted::User).map(|_| ()),
        };
        assert_eq!(
            refused,
            Err(BrokenSwitch::TokenRefused(TokenRefused::AfterSwitch { leaving })),
            "seed {} step {}: use {kind} of a token after a switch",
            at.0,
            at.1,
        );
        assert_eq!(
            snapshot(&cpu.sched),
            before,
            "seed {} step {}: a refused token (use {kind}) changed scheduler state",
            at.0,
            at.1,
        );
    }

    /// A scheduler entry: the timer (with or without the plain-spinlock
    /// hold), the reschedule kick, or a yield. The frame it hands the
    /// scheduler is on the stack the CPU is physically on.
    ///
    /// With interrupts masked from a switch decision to its stack switch
    /// there is no entry in that window. The model makes one anyway, half
    /// the time, because refusing it is what the entry check is for: the
    /// frame is on the stack the decision left. It also makes entries from
    /// a stack that is no task's. Neither may change any scheduler state.
    fn model_entry(cpu: &mut ModelCpu, rng: &mut ModelRng, modes: &mut ModelModes, at: (u64, usize)) {
        let frame = cpu.stack().top() - TEST_FRAME_DEPTH;
        if cpu.switching_to.is_some() {
            if rng.below(2) == 0 {
                // An interrupt entry: the window is the architecture's
                // exit path, which never yields.
                model_refused_entry(cpu, rng, frame, 3, at);
            }
            return;
        }
        if rng.below(8) == 0 {
            model_refused_entry(cpu, rng, NO_STACK_FRAME, 4, at);
            return;
        }
        // A second token from this entry, taken before its own: both
        // checks pass, since nothing changed between them.
        let spare = match cpu.sched.note_entry(frame) {
            Ok(spare) => spare,
            Err(off) => panic!("seed {} step {}: an entry on the CPU's own stack was refused: {off:?}", at.0, at.1),
        };
        cpu.refused_run = 0;
        let kind = if cpu.must_yield { 2 } else { rng.below(4) };
        cpu.must_yield = false;
        let before = cpu.sched.current_task();
        let interrupted = modes.of(before);
        let resumed = match kind {
            0 => cpu.sched.timer_entry(frame, interrupted, TickKind::AccountOnly),
            1 => cpu.sched.kick_entry(frame),
            2 => {
                // A yield is made from inside a syscall.
                if let Some(task) = before.filter(|t| !t.is_idle()) {
                    modes.enter_kernel(&mut cpu.sched, task);
                }
                cpu.sched.yield_entry(frame).map_err(InterruptEntryStop::Broken)
            }
            _ => {
                // Half of these ticks are the one that ends the current
                // task's slice. A full slice is many ticks, and at one
                // random tick in eight events a preemption would otherwise
                // be too rare to test anything about.
                if rng.below(2) == 0 {
                    if let Some(task) = before.and_then(|id| cpu.sched.get_task_mut(id)) {
                        task.time_remaining = 1;
                    }
                }
                let resumed = cpu.sched.timer_entry(frame, interrupted, TickKind::Schedule);
                // The rule, stated independently of the scheduler: the
                // timer took the CPU from a task that was in kernel mode.
                if let Some(task) = before.filter(|t| !t.is_idle()) {
                    if interrupted == Interrupted::Kernel && cpu.sched.current_task() != Some(task) {
                        modes.must_stay[task.slot() as usize] = true;
                    }
                }
                resumed
            }
        };
        assert!(resumed.is_ok(), "seed {} step {}: entry kind {kind}: {resumed:?}", at.0, at.1);
        match cpu.sched.current_task() {
            Some(next) if next != cpu.on_stack => {
                cpu.switching_to = Some(next);
                model_spend_after_switch(cpu, rng, spare, at);
            }
            // No switch: the CPU stays on this stack, and the second token
            // is dropped unused.
            _ => {}
        }
    }

    /// The running task makes a syscall, or returns from one to user mode.
    /// The return is where the rule lets a held task go.
    fn model_cross_boundary(cpu: &mut ModelCpu, modes: &mut ModelModes) {
        let Some(task) = cpu.running_current() else { return };
        let slot = task.slot() as usize;
        match modes.mode[slot] {
            Interrupted::User => modes.enter_kernel(&mut cpu.sched, task),
            Interrupted::Kernel => {
                modes.mode[slot] = Interrupted::User;
                modes.must_stay[slot] = false;
            }
        }
    }

    fn model_complete_switch(cpu: &mut ModelCpu) {
        if let Some(next) = cpu.switching_to.take() {
            cpu.on_stack = next;
        }
    }

    /// The reaper on CPU `c` frees every queued dead task: each must be on
    /// no CPU's stack and still in this CPU's scheduler.
    fn model_drain(cpus: &mut [ModelCpu], c: usize, at: (u64, usize)) {
        let queued = core::mem::take(&mut cpus[c].reclaim);
        for dead in queued {
            assert!(
                !cpus.iter().any(|cpu| cpu.may_be_on(dead)),
                "seed {} step {}: reaped {dead:?} while a CPU is on its stack",
                at.0,
                at.1,
            );
            assert!(
                cpus[c].sched.reap_slot(dead),
                "seed {} step {}: {dead:?} was not on its own CPU to reap",
                at.0,
                at.1,
            );
        }
    }

    /// The running task blocks (its yield follows), or dies the way
    /// `reap::reap_process` does: Terminated and purged under the lock,
    /// the earlier deaths here drained, its own item queued, and the CPU
    /// still on its stack until some entry switches away.
    fn model_block_or_exit(
        cpus: &mut [ModelCpu],
        c: usize,
        rng: &mut ModelRng,
        modes: &mut ModelModes,
        at: (u64, usize),
    ) {
        let Some(task) = cpus[c].running_current() else { return };
        if rng.below(3) == 0 {
            cpus[c].sched.get_task_mut(task).unwrap().transition_to(TaskState::Terminated).unwrap();
            cpus[c].sched.purge_task(task);
            model_drain(cpus, c, at);
            cpus[c].reclaim.push(task);
        } else {
            // A block is made from inside a syscall.
            modes.enter_kernel(&mut cpus[c].sched, task);
            cpus[c].sched.block_task(task, BlockReason::MessageWait(1)).unwrap();
            cpus[c].must_yield = true;
        }
    }

    /// A wake from anywhere: the task's scheduler, under its lock.
    fn model_wake(cpus: &mut [ModelCpu], rng: &mut ModelRng) {
        let slot = 1 + rng.below(MODEL_TASKS);
        for cpu in cpus.iter_mut() {
            if let Some(id) = cpu.sched.tasks[slot].as_ref().map(|t| t.id) {
                let _ = cpu.sched.wake_task(id);
            }
        }
    }

    /// A migration off CPU `from`: the balancer's pick, or any task the
    /// source holds (any future caller of `migrate_task`).
    fn model_migrate(
        cpus: &mut [ModelCpu],
        from: usize,
        rng: &mut ModelRng,
        modes: &ModelModes,
        at: (u64, usize),
    ) {
        let to = (from + 1 + rng.below(MODEL_CPUS - 1)) % MODEL_CPUS;
        let picked = rng.below(2) == 0;
        let candidate = if picked {
            cpus[from].sched.pick_migratable_task()
        } else {
            let slot = 1 + rng.below(MODEL_TASKS);
            cpus[from].sched.tasks[slot].as_ref().map(|t| t.id)
        };
        let Some(task) = candidate else { return };
        let occupied = cpus.iter().any(|cpu| cpu.may_be_on(task));
        let (src, dst) = model_two_mut(cpus, from, to);
        let moved = migrate_task_between(&mut src.sched, &mut dst.sched, task, to as u16);
        if moved.is_ok() {
            assert!(
                !occupied,
                "seed {} step {}: migrated {task:?} off CPU {from} while a CPU may be on its stack",
                at.0,
                at.1,
            );
            assert!(
                !modes.must_stay[task.slot() as usize],
                "seed {} step {}: migrated {task:?} off CPU {from}: preempted in kernel mode, not back in user mode since",
                at.0,
                at.1,
            );
        } else {
            // In the model nothing runs between the pick and the migration.
            assert!(!picked, "seed {} step {}: picked {task:?}, then {moved:?}", at.0, at.1);
        }
    }

    /// Spawn, as `handle_spawn` does it in separate lock holds. A free slot
    /// (one the reaper or a discard emptied) gets a new task, `Created`,
    /// on CPU `c`. Otherwise one waiting task is admitted, as when its
    /// process got its identity, or discarded, as when it could not. A
    /// discard must find the task still `Created` and on no CPU's stack:
    /// that is what lets the spawner free its stack and root inline.
    fn model_spawn_step(
        cpus: &mut [ModelCpu],
        created: &mut Vec<(usize, TaskId)>,
        c: usize,
        rng: &mut ModelRng,
        modes: &mut ModelModes,
        at: (u64, usize),
    ) {
        let free = (1..=MODEL_TASKS).find(|&slot| cpus.iter().all(|cpu| cpu.sched.tasks[slot].is_none()));
        if let Some(slot) = free {
            let tid = create_unadmitted(&mut cpus[c].sched, slot, Priority::NORMAL);
            modes.reset(slot);
            // The kernel bumps a slot's generation when it frees the slot,
            // so the new task's id differs from its predecessor's and from
            // any entry a migration left behind in a ready queue
            // (`remove_task` cleans those lazily). The model keeps one
            // generation per slot (the counter is a global the other tests
            // share), so it drops those entries here, which is what a
            // distinct id amounts to.
            for cpu in cpus.iter_mut() {
                for queue in cpu.sched.ready_queues.iter_mut() {
                    queue.retain(|&queued_id| queued_id != tid);
                }
            }
            created.push((c, tid));
            return;
        }
        if created.is_empty() {
            return;
        }
        let (home, tid) = created.swap_remove(rng.below(created.len()));
        if rng.below(3) == 0 {
            assert!(
                !cpus.iter().any(|cpu| cpu.may_be_on(tid)),
                "seed {} step {}: discarding {tid:?} while a CPU is on its stack",
                at.0,
                at.1,
            );
            let discarded = cpus[home].sched.discard_created(tid);
            assert!(discarded.is_ok(), "seed {} step {}: discard {tid:?}: {:?}", at.0, at.1, discarded.err());
        } else {
            let witness = IdentityBound::for_test(test_process(tid.slot() as usize));
            let admitted = cpus[home].sched.admit(tid, witness);
            assert!(admitted.is_ok(), "seed {} step {}: admit {tid:?}: {admitted:?}", at.0, at.1);
        }
    }

    /// ADR-001 § Task Migration against a shadow model. Random
    /// interleavings of entries, stack switches, blocks, wakes, deaths,
    /// reaps and migrations on two CPUs; the model tracks which kernel
    /// stack each CPU is physically on, updated only at the events that
    /// move it. Checked: no migration succeeds on a task whose stack a CPU
    /// may be on, no two CPUs are ever on one task's stack, and every reap
    /// finds its task unoccupied and still on its own CPU.
    ///
    /// The model does not assume the masking precondition. It makes entries
    /// inside the window between a switch decision and its stack switch,
    /// and entries from a stack that is no task's, and checks that each is
    /// refused and changes no scheduler state, that the refusal counts and
    /// the halt-at-the-bound answer are exact, and that a refused yield is
    /// a halt at the first refusal. Every accepted entry takes a second
    /// token first; after a switch that token is handed to one of the five
    /// methods that take one, which must refuse it and write nothing. After
    /// every event each scheduler's record of its CPU's stack is compared
    /// with the model's. What the model leaves out is the architecture's
    /// exit path, which masking still guards.
    ///
    /// The run also carries each task's mode (user or kernel) and checks
    /// the kernel-preemption hold: a task the timer took the CPU from in
    /// kernel mode never migrates until it has been back in user mode,
    /// through blocks, wakes and yields in between.
    ///
    /// The same run checks ADR-018 § 5. Tasks are created `Created`, and
    /// spawn events create, admit and discard them among the other events
    /// (wakes and migrations pick slots at random, so they land on
    /// unadmitted tasks too). After every event, every task not yet
    /// admitted is still `Created` on the scheduler it was placed on, in
    /// no ready queue, and on no CPU.
    #[test]
    fn test_model_migration_never_takes_a_stack_in_use() {
        const SEEDS: u64 = 300;
        const STEPS: usize = 400;
        // Every state write in the scheduler goes through
        // `Task::transition_to`; the count of refusals on this thread is
        // read back at the end.
        super::task::REFUSED_TRANSITIONS.with(|n| n.set(0));
        // What the run exercised, summed over the seeds: entries refused,
        // and second tokens spent after a switch.
        let mut refused_entries = 0u64;
        let mut tokens_spent_after_a_switch = 0u64;
        for seed in 1..=SEEDS {
            let mut rng = ModelRng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut cpus: Vec<ModelCpu> = (0..MODEL_CPUS)
                .map(|index| {
                    let mut sched = Scheduler::new();
                    sched.init(test_idle_stack_of(index), index).unwrap();
                    sched.get_task_mut(TaskId::IDLE).unwrap().saved_sp = 0x10;
                    ModelCpu {
                        index,
                        sched,
                        on_stack: TaskId::IDLE,
                        refused_run: 0,
                        refused_total: 0,
                        spent_after_switch: 0,
                        switching_to: None,
                        must_yield: false,
                        reclaim: Vec::new(),
                    }
                })
                .collect();
            // Slots are global, as `claim_task_slot` makes them. Every task
            // is placed `Created`, as the loader places it; the odd slots
            // are admitted at once and the even ones wait for a spawn event.
            let mut created: Vec<(usize, TaskId)> = Vec::new();
            for slot in 1..=MODEL_TASKS {
                let home = slot % MODEL_CPUS;
                let tid = create_unadmitted(&mut cpus[home].sched, slot, Priority::NORMAL);
                if slot % 2 == 1 {
                    cpus[home]
                        .sched
                        .admit(tid, IdentityBound::for_test(test_process(slot)))
                        .unwrap();
                } else {
                    created.push((home, tid));
                }
            }
            let mut modes = ModelModes::new();
            for step in 0..STEPS {
                let at = (seed, step);
                let c = rng.below(MODEL_CPUS);
                match rng.below(8) {
                    0 => model_entry(&mut cpus[c], &mut rng, &mut modes, at),
                    1 => model_complete_switch(&mut cpus[c]),
                    2 => model_block_or_exit(&mut cpus, c, &mut rng, &mut modes, at),
                    3 => model_wake(&mut cpus, &mut rng),
                    4 => model_migrate(&mut cpus, c, &mut rng, &modes, at),
                    5 => model_spawn_step(&mut cpus, &mut created, c, &mut rng, &mut modes, at),
                    6 => model_cross_boundary(&mut cpus[c], &mut modes),
                    _ => {
                        // The idle loop's reaper pass.
                        let cpu = &cpus[c];
                        let idle_loop = cpu.switching_to.is_none()
                            && cpu.on_stack.is_idle()
                            && cpu.sched.current_task() == Some(TaskId::IDLE);
                        if idle_loop {
                            model_drain(&mut cpus, c, at);
                        }
                    }
                }
                // Each scheduler's record of its CPU's stack against the
                // model's. Outside a window the scheduler names the task
                // whose stack the CPU is on. Inside one it names the task
                // the CPU is switching to, and `leaving` names the stack
                // it is still on. `leaving` never names a task that has
                // been reaped, nor the one `on_cpu` names.
                for cpu in &cpus {
                    let owner = cpu.sched.on_cpu().stack_owner();
                    let leaving = cpu.sched.leaving();
                    match cpu.switching_to {
                        None => assert_eq!(
                            owner,
                            Some(cpu.on_stack),
                            "seed {seed} step {step}: CPU {} is on {:?}'s stack",
                            cpu.index,
                            cpu.on_stack,
                        ),
                        Some(next) => {
                            assert_eq!(owner, Some(next), "seed {seed} step {step}: CPU {} mid-switch", cpu.index);
                            assert_eq!(
                                leaving,
                                Some(cpu.on_stack),
                                "seed {seed} step {step}: CPU {} is still on the stack it is leaving",
                                cpu.index,
                            );
                        }
                    }
                    if let Some(left) = leaving {
                        assert_ne!(Some(left), owner, "seed {seed} step {step}: leaving names the task on the CPU");
                        assert!(
                            cpu.sched.get_task(left).is_some(),
                            "seed {seed} step {step}: leaving names {left:?}, which CPU {} no longer holds",
                            cpu.index,
                        );
                    }
                }
                // ADR-018 § 5: a task that has not been admitted is still
                // `Created` on the scheduler spawn placed it on, is in no
                // ready queue, and no CPU has run it or is about to.
                for &(home, tid) in &created {
                    let state = cpus[home].sched.get_task(tid).map(|t| t.state());
                    assert_eq!(
                        state,
                        Some(TaskState::Created),
                        "seed {seed} step {step}: unadmitted {tid:?} left Created on CPU {home}",
                    );
                    assert!(
                        !queued(&cpus[home].sched, tid),
                        "seed {seed} step {step}: unadmitted {tid:?} is in a ready queue",
                    );
                    assert!(
                        !cpus.iter().any(|cpu| cpu.may_be_on(tid) || cpu.sched.current_task() == Some(tid)),
                        "seed {seed} step {step}: a CPU runs unadmitted {tid:?}",
                    );
                }
                for a in 0..MODEL_CPUS {
                    for b in (a + 1)..MODEL_CPUS {
                        for task in [Some(cpus[a].on_stack), cpus[a].switching_to].into_iter().flatten() {
                            assert!(
                                task.is_idle() || !cpus[b].may_be_on(task),
                                "seed {seed} step {step}: CPUs {a} and {b} both on {task:?}'s stack",
                            );
                        }
                    }
                }
            }
            for cpu in &cpus {
                assert_eq!(cpu.sched.off_stack_entries(), cpu.refused_total, "seed {seed}: CPU {}", cpu.index);
                refused_entries += cpu.refused_total;
                tokens_spent_after_a_switch += cpu.spent_after_switch;
            }
        }
        // 300 seeds of 400 events: schedule, tick, yield, block, exit,
        // wake, migrate, create, admit, discard. None asked for a
        // transition the table refuses. (The model blocks only running
        // tasks; Ready -> Blocked has its own tests.)
        assert_eq!(
            super::task::REFUSED_TRANSITIONS.with(|n| n.get()),
            0,
            "the scheduler attempted a state transition the table does not permit",
        );
        // The refusals the run is there to check did happen, in number.
        assert!(refused_entries > 1000, "only {refused_entries} entries were refused");
        assert!(
            tokens_spent_after_a_switch > 1000,
            "only {tokens_spent_after_a_switch} tokens were spent after a switch"
        );
    }

    // ========================================================================
    // ADR-027 Phase 1: per-channel quiesce protocol
    //
    // arm_quiesce sets a per-task hint when the peer is Running, parks
    // synchronously when Ready, and is a no-op (AlreadyOffCpu) when
    // already non-runnable. The scheduler hook in
    // isr_tick_and_schedule / voluntary_yield consumes the hint and
    // parks the task into Blocked(ChannelQuiesceWait). Wake paths
    // clear stale hints so a Running re-run never re-parks.
    // ========================================================================

    /// Arbitrary channel id used in the quiesce tests.
    const QUIESCE_TEST_CHANNEL_ID: u64 = 0x0000_0007_0000_0042;

    #[test]
    fn test_arm_quiesce_idle_task_rejected() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        assert_eq!(
            sched.arm_quiesce(TaskId::new(0, 0), QUIESCE_TEST_CHANNEL_ID),
            Err(ScheduleError::InvalidTaskState)
        );
    }

    #[test]
    fn test_arm_quiesce_unknown_task_rejected() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();

        assert_eq!(
            sched.arm_quiesce(TaskId::new(99, 0), QUIESCE_TEST_CHANNEL_ID),
            Err(ScheduleError::TaskNotFound)
        );
    }

    #[test]
    fn test_arm_quiesce_ready_parks_synchronously() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // Task is Ready by construction; do not run schedule().
        assert_eq!(sched.get_task_pub(tid).unwrap().state(), TaskState::Ready);

        let result = sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        assert_eq!(result, QuiesceArmResult::ParkedNow);

        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(
            task.block_reason(),
            Some(BlockReason::ChannelQuiesceWait(QUIESCE_TEST_CHANNEL_ID))
        );
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_arm_quiesce_running_sets_hint_only() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // Drive task to Running.
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(tid));
        assert_eq!(sched.get_task_pub(tid).unwrap().state(), TaskState::Running);

        let result = sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        assert_eq!(result, QuiesceArmResult::PendingOnYield);

        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.state(), TaskState::Running);
        assert_eq!(task.block_reason(), None);
        assert_eq!(task.pending_quiesce_channel, Some(QUIESCE_TEST_CHANNEL_ID));
    }

    #[test]
    fn test_arm_quiesce_blocked_returns_already_off_cpu() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(tid, BlockReason::MessageWait(5)).unwrap();

        let result = sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        assert_eq!(result, QuiesceArmResult::AlreadyOffCpu);

        // Existing block reason preserved — peer was already off-CPU on
        // a different wait, kernel proceeds with unmap; no overwrite.
        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(task.block_reason(), Some(BlockReason::MessageWait(5)));
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_wake_quiesce_wakes_matching_channel() {
        // Park a task in ChannelQuiesceWait(matching id) → wake_quiesce
        // moves it to Ready and re-enqueues into its priority band.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        // Parked synchronously because Ready (not Running).
        assert!(sched.get_task_pub(tid).unwrap().is_blocked());

        let woken = sched.wake_quiesce(QUIESCE_TEST_CHANNEL_ID);
        assert_eq!(woken, 1);
        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.state(), TaskState::Ready);
        assert_eq!(task.block_reason(), None);
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_wake_quiesce_ignores_different_channel() {
        // Task parked on channel A; wake_quiesce(B) is a no-op.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();

        let other_channel: u64 = QUIESCE_TEST_CHANNEL_ID ^ 0xFFFF_FFFF_FFFF_FFFF;
        let woken = sched.wake_quiesce(other_channel);
        assert_eq!(woken, 0);
        assert!(sched.get_task_pub(tid).unwrap().is_blocked());
    }

    #[test]
    fn test_wake_quiesce_ignores_non_quiesce_blocked() {
        // Task blocked on MessageWait must not be touched.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        sched.block_task(tid, BlockReason::MessageWait(5)).unwrap();

        let woken = sched.wake_quiesce(QUIESCE_TEST_CHANNEL_ID);
        assert_eq!(woken, 0);
        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(task.block_reason(), Some(BlockReason::MessageWait(5)));
    }

    #[test]
    fn test_voluntary_yield_parks_running_task_with_hint() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(tid));

        // Arm quiesce on Running task → hint set, state still Running.
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        assert_eq!(sched.get_task_pub(tid).unwrap().state(), TaskState::Running);

        // The idle task has a frame to resume, as it does once a real
        // switch has taken the CPU away from it.
        sched.get_task_mut(TaskId::new(0, 0)).unwrap().saved_sp = 0x1D1E;

        // Voluntary yield → hook parks the task; idle is all that is left.
        let e = enter(&mut sched);
        assert_eq!(sched.voluntary_yield(e), Ok(0x1D1E));

        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(
            task.block_reason(),
            Some(BlockReason::ChannelQuiesceWait(QUIESCE_TEST_CHANNEL_ID))
        );
        // Hint consumed by hook.
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_isr_kick_switches_idle_cpu_to_ready_task() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        assert_eq!(sched.current_task(), Some(TaskId::new(0, 0)));
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        // Give the new task a context to resume, as the loader would.
        sched.get_task_mut(tid).unwrap().saved_sp = 0xCAFE;

        let interrupted_at = frame_of(&sched, TaskId::IDLE);
        let e = enter(&mut sched);
        let sp = sched.isr_kick(e);
        assert_eq!(sp, Ok(0xCAFE));
        assert_eq!(sched.current_task(), Some(tid));
        assert_eq!(sched.get_task_pub(tid).unwrap().state(), TaskState::Running);
        // The idle task's context was saved where it was interrupted: the
        // frame the entry was checked with.
        assert_eq!(sched.get_task_pub(TaskId::new(0, 0)).unwrap().saved_sp, interrupted_at);
    }

    #[test]
    fn test_isr_kick_leaves_running_task_alone() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        sched.get_task_mut(t1).unwrap().saved_sp = 0x1111;
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(t1));
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        sched.get_task_mut(t2).unwrap().saved_sp = 0x2222;

        // No switch: the kick resumes the frame it was handed.
        let interrupted_at = frame_of(&sched, t1);
        let e = enter(&mut sched);
        let sp = sched.isr_kick(e);
        assert_eq!(sp, Ok(interrupted_at));
        assert_eq!(sched.current_task(), Some(t1));
        assert_eq!(sched.get_task_pub(t1).unwrap().state(), TaskState::Running);
    }

    // The arms `BrokenSwitch` replaced returned the interrupted frame after
    // `schedule()` had already made another task current. Each test below
    // pins both halves: the outcome is `Err`, and `current_task` did move,
    // which is why resuming the interrupted frame was wrong.

    #[test]
    fn test_frame_of_scheduled_names_each_broken_case() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        assert_eq!(
            sched.frame_of_scheduled(Err(BrokenSwitch::ScheduleFailed(ScheduleError::NoReadyTasks))),
            Err(BrokenSwitch::ScheduleFailed(ScheduleError::NoReadyTasks))
        );
        // A slot no task occupies.
        assert_eq!(
            sched.frame_of_scheduled(Ok(TaskId::new(77, 0))),
            Err(BrokenSwitch::NoTaskRecord { slot: 77 })
        );
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        assert_eq!(
            sched.frame_of_scheduled(Ok(tid)),
            Err(BrokenSwitch::NoSavedFrame { slot: tid.slot() })
        );
        sched.get_task_mut(tid).unwrap().saved_sp = 0xCAFE;
        assert_eq!(sched.frame_of_scheduled(Ok(tid)), Ok(0xCAFE));
    }

    #[test]
    fn test_isr_kick_reports_a_scheduled_task_with_no_frame() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        // Idle is current; the new task has no frame to resume.
        let tid = sched.create_task(Priority::NORMAL).unwrap();

        let e = enter(&mut sched);
        assert_eq!(
            sched.isr_kick(e),
            Err(BrokenSwitch::NoSavedFrame { slot: tid.slot() })
        );
        assert_eq!(sched.current_task(), Some(tid));
    }

    #[test]
    fn test_isr_tick_reports_a_scheduled_task_with_no_frame() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(t1));
        let t2 = sched.create_task(Priority::NORMAL).unwrap();

        // t1 runs out its slice; schedule() then rotates to t2, which has
        // no frame. Bounded by one slice.
        let slice = sched.get_task_pub(t1).unwrap().time_remaining;
        let mut outcome = Ok(0);
        for _ in 0..=slice {
            let e = enter(&mut sched);
            outcome = sched.isr_tick_and_schedule(e, Interrupted::User);
            if outcome.is_err() {
                break;
            }
        }
        assert_eq!(outcome, Err(BrokenSwitch::NoSavedFrame { slot: t2.slot() }));
        assert_eq!(sched.current_task(), Some(t2));
    }

    #[test]
    fn test_voluntary_yield_reports_a_scheduled_task_with_no_frame() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(t1));
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        // t1 blocks (the Blocking pattern) and yields; schedule() picks
        // t2, which has no frame.
        sched.block_task(t1, BlockReason::MessageWait(5)).unwrap();

        let e = enter(&mut sched);
        assert_eq!(
            sched.voluntary_yield(e),
            Err(BrokenSwitch::NoSavedFrame { slot: t2.slot() })
        );
        assert_eq!(sched.current_task(), Some(t2));
    }

    #[test]
    fn test_isr_tick_parks_running_task_with_hint_before_slice_expiry() {
        // Quiesce hook must force a schedule() even when the time slice
        // hasn't expired — otherwise the parked task stays current.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(tid));

        // Fresh time slice — slice not expired.
        assert_eq!(sched.get_task_pub(tid).unwrap().time_remaining, 10);

        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        // Idle has a frame to resume, as after a real switch away from it.
        sched.get_task_mut(TaskId::new(0, 0)).unwrap().saved_sp = 0x1D1E;

        let e = enter(&mut sched);
        assert_eq!(sched.isr_tick_and_schedule(e, Interrupted::User), Ok(0x1D1E));

        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(
            task.block_reason(),
            Some(BlockReason::ChannelQuiesceWait(QUIESCE_TEST_CHANNEL_ID))
        );
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_yield_without_hint_does_not_park() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(tid));

        // No arm_quiesce — voluntary_yield must not park.
        sched.get_task_mut(TaskId::new(0, 0)).unwrap().saved_sp = 0x1D1E;
        let e = enter(&mut sched);
        assert!(sched.voluntary_yield(e).is_ok());

        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.block_reason(), None);
        // The yield itself doesn't transition state — voluntary_yield
        // saves sp + reschedules; the task stays Running (or becomes
        // Ready when displaced) but is never Blocked without an
        // explicit reason.
        assert!(!task.is_blocked());
    }

    #[test]
    fn test_hook_skips_blocked_task_clears_stale_hint() {
        // Race shape commit 3 must tolerate: Running task's hint is
        // set, then another path transitions it to Blocked
        // (handle_recv_msg → MessageWait) before the hook fires. The
        // hook must consume the now-stale hint without overwriting
        // the wake-path block reason.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        assert_eq!(sched.current_task(), Some(tid));

        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        assert_eq!(
            sched.get_task_pub(tid).unwrap().pending_quiesce_channel,
            Some(QUIESCE_TEST_CHANNEL_ID)
        );

        // Different path moves task to Blocked(MessageWait).
        sched.block_task(tid, BlockReason::MessageWait(7)).unwrap();

        // Hook fires (e.g. via the next ISR tick on this CPU): clears
        // the hint, leaves block_reason = MessageWait intact.
        sched.get_task_mut(TaskId::new(0, 0)).unwrap().saved_sp = 0x1D1E;
        let e = enter(&mut sched);
        assert!(sched.isr_tick_and_schedule(e, Interrupted::User).is_ok());

        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(task.block_reason(), Some(BlockReason::MessageWait(7)));
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_wake_task_clears_pending_hint() {
        // Defense against stale hints surviving a Blocked→Ready→Running
        // round trip. wake_task must clear the hint so the next ISR
        // tick after the wake doesn't re-park the task.
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        sched.block_task(tid, BlockReason::MessageWait(7)).unwrap();
        // Hint still set on the Blocked task.
        assert_eq!(
            sched.get_task_pub(tid).unwrap().pending_quiesce_channel,
            Some(QUIESCE_TEST_CHANNEL_ID)
        );

        sched.wake_task(tid).unwrap();

        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.state(), TaskState::Ready);
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_wake_message_waiters_clears_pending_hint() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        sched.block_task(tid, BlockReason::MessageWait(11)).unwrap();
        assert_eq!(
            sched.get_task_pub(tid).unwrap().pending_quiesce_channel,
            Some(QUIESCE_TEST_CHANNEL_ID)
        );

        let woken = sched.wake_message_waiters(11);
        assert_eq!(woken, 1);

        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.state(), TaskState::Ready);
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_wake_irq_waiters_clears_pending_hint() {
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let e = enter(&mut sched);
        sched.schedule(e).unwrap();
        sched.arm_quiesce(tid, QUIESCE_TEST_CHANNEL_ID).unwrap();
        sched.block_task(tid, BlockReason::IoWait(3)).unwrap();
        assert_eq!(
            sched.get_task_pub(tid).unwrap().pending_quiesce_channel,
            Some(QUIESCE_TEST_CHANNEL_ID)
        );

        let woken = sched.wake_irq_waiters(3);
        assert_eq!(woken, 1);

        let task = sched.get_task_pub(tid).unwrap();
        assert_eq!(task.state(), TaskState::Ready);
        assert_eq!(task.pending_quiesce_channel, None);
    }

    #[test]
    fn test_block_reason_channel_quiesce_wait_display() {
        // Display is consumed by audit / scheduler logging; pin the
        // format so the audit consumer can pattern-match if it grows
        // a quiesce-aware view.
        use core::fmt::Write;
        let mut buf = alloc::string::String::new();
        write!(&mut buf, "{}", BlockReason::ChannelQuiesceWait(0x42)).unwrap();
        assert_eq!(buf, "ChannelQuiesceWait(66)");
    }

    #[test]
    fn test_find_task_for_process_matches() {
        use crate::ipc::ProcessId;
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let t1 = sched.create_task(Priority::NORMAL).unwrap();
        let t2 = sched.create_task(Priority::NORMAL).unwrap();
        let pid_a = ProcessId::new(7, 0);
        let pid_b = ProcessId::new(8, 0);
        sched.get_task_mut_pub(t1).unwrap().process_id = Some(pid_a);
        sched.get_task_mut_pub(t2).unwrap().process_id = Some(pid_b);

        assert_eq!(sched.find_task_for_process(pid_a), Some(t1));
        assert_eq!(sched.find_task_for_process(pid_b), Some(t2));
    }

    #[test]
    fn test_find_task_for_process_returns_none_when_no_match() {
        use crate::ipc::ProcessId;
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let _t = sched.create_task(Priority::NORMAL).unwrap();
        // No task has process_id set — find_task_for_process scans for
        // the requested ProcessId and finds none.
        assert_eq!(
            sched.find_task_for_process(ProcessId::new(42, 0)),
            None
        );
    }

    #[test]
    fn test_arm_quiesce_for_process_runs_full_flow() {
        // arm_quiesce_for_process bridges ProcessId → TaskId → arm_quiesce
        // under one lock. Verify it picks the right task and returns
        // both the resolved id and the arm outcome.
        use crate::ipc::ProcessId;
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        let tid = sched.create_task(Priority::NORMAL).unwrap();
        let pid = ProcessId::new(11, 0);
        sched.get_task_mut_pub(tid).unwrap().process_id = Some(pid);
        // Task is Ready by construction → ParkedNow.

        let result = sched.arm_quiesce_for_process(pid, QUIESCE_TEST_CHANNEL_ID);
        assert_eq!(result, Some((tid, QuiesceArmResult::ParkedNow)));

        let task = sched.get_task_pub(tid).unwrap();
        assert!(task.is_blocked());
        assert_eq!(
            task.block_reason(),
            Some(BlockReason::ChannelQuiesceWait(QUIESCE_TEST_CHANNEL_ID))
        );
    }

    #[test]
    fn test_arm_quiesce_for_process_unknown_pid_returns_none() {
        use crate::ipc::ProcessId;
        let mut sched = Scheduler::new();
        sched.init(test_idle_stack(), 0).unwrap();
        // No task with this pid exists → None (semantically equivalent
        // to AlreadyOffCpu — the kernel proceeds with unmap).
        assert_eq!(
            sched.arm_quiesce_for_process(ProcessId::new(99, 0), QUIESCE_TEST_CHANNEL_ID),
            None
        );
    }
}
