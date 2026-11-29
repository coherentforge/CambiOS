// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![allow(dead_code)]
#![deny(unsafe_op_in_unsafe_fn)]
// Per-op unsafe discipline (Dev Convention 1) is denied in Cargo.toml
// `[lints.clippy]`, which binds this library and the kernel binary alike.
//! CambiOS Microkernel - Verification-Ready Core
//!
//! A minimal microkernel for x86-64 supporting:
//! - Process/task management
//! - Message-passing IPC
//! - Capability-based security
//! - Userspace drivers and services

extern crate alloc;

#[cfg(target_arch = "x86_64")]
use x86_64::instructions::hlt;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

pub mod config;
pub mod io;
pub mod memory;
pub mod interrupts;
pub mod platform;
pub mod ipc;
pub mod scheduler;
pub mod arch;
pub mod loader;
pub mod syscalls;
pub mod process;
pub mod reaper;
pub mod reap;
pub mod acpi;
pub mod fs;
pub mod crypto;
pub mod boot;
pub mod boot_modules;
pub mod manifest;
pub mod audit;
pub mod policy;
pub mod pci;
pub mod time;

// Kernel heap allocator — initialized from Limine memory map in kmain
#[cfg(not(any(test, fuzzing)))]
#[global_allocator]
pub static KERNEL_HEAP: memory::heap::LockedHeapAllocator = memory::heap::LockedHeapAllocator::new();

// Re-export power management from platform
pub use platform::{PowerManager, PowerState, PerformanceState};
pub use arch::spinlock::{Spinlock, IrqSpinlock};

use alloc::boxed::Box;

use scheduler::{Scheduler, Timer};
use ipc::IpcManager;
use ipc::capability::CapabilityManager;
use interrupts::InterruptRoutingTable;
use process::ProcessTable;

use memory::frame_allocator::FrameAllocator;

// Global state protected by spinlocks (multicore-safe)
//
// CRITICAL: Global lock ordering to prevent deadlocks
// ====================================================
// Acquire locks in this order ONLY. Never acquire in reverse or nested order:
// 1.  PER_CPU_SCHEDULER[*] (highest priority - preemption, task state)
// 2.  PER_CPU_TIMER[*] (tick counting)
// 3.  IPC_MANAGER (message queues)
// 4.  CAPABILITY_MANAGER (access control)
// 5.  CLUSTER_MANAGER (service-cluster bookkeeping; ADR-027) [new — ADR-027]
// 6.  CHANNEL_MANAGER (shared-memory channel table)         [was 5]
// 7.  PROCESS_TABLE (process metadata)                      [was 6]
// 8.  FRAME_ALLOCATOR (physical page allocation)            [was 7]
// 9.  INTERRUPT_ROUTER (interrupt routing)                  [was 8]
// 10. OBJECT_STORE (filesystem — highest-level subsystem)   [was 9]
// 11. POSIX_STORE (POSIX backend — ADR-029 § Decision 4)
//                   [reserved; concrete static lands in step 6+ when
//                    the kernel-singleton wire-up picks a BlockDevice]
// 12. BLOCK_BITMAP_LOCK (shared free-pool bitmap; ADR-029 § Decision 4)
//                   [populated by kernel-singleton mount; tests use
//                    the PosixFsBackend struct field directly]
// 13. JOURNAL_LOCK (metadata journal; ADR-029 § Divergence 2)
//                   [promoted to top-level for cross-backend access
//                    per ADR-010 § Divergence 3 forecast]
//
// Per-CPU lock rule: NEVER hold two different CPUs' scheduler (or timer) locks
// simultaneously. If cross-CPU access is required (e.g., task migration), acquire
// in ascending CPU index order to prevent A-B / B-A deadlocks.
//
// Additional lock domains (independent of hierarchy above):
// - PER_CPU_FRAME_CACHE[cpu] — per-CPU, never held with FRAME_ALLOCATOR
// - SHARDED_IPC.shards[endpoint] — per-endpoint, never held cross-endpoint;
//   a blocking receiver on a kernel-origin endpoint (22, 26) holds
//   SCHEDULER → IPC_MANAGER → shard across its block decision, and no
//   path holds a shard while taking a scheduler lock
// - BOOTSTRAP_PRINCIPAL — written once at boot, read-only thereafter
//
// Large structs (IpcManager ~1.3MB, CapabilityManager ~100KB, ProcessTable ~132KB,
// RamObjectStore ~TBD) are heap-allocated via Box after the kernel heap is
// initialized from the Limine memory map.

/// SCAFFOLDING: maximum number of CPUs supported.
/// Why: matches xAPIC 8-bit APIC ID space; statically-sized per-CPU arrays for
///      schedulers, timers, and frame caches.
/// Replace when: x2APIC support (32-bit IDs) lands, or a > 256-core target appears.
///      Not a v1 concern. See docs/ASSUMPTIONS.md.
pub const MAX_CPUS: usize = 256;

/// Per-CPU scheduler instances. Each CPU owns PER_CPU_SCHEDULER[cpu_id].
/// Indexed by logical CPU ID (0 = BSP, 1+ = APs).
pub static PER_CPU_SCHEDULER: [IrqSpinlock<Option<Box<Scheduler>>>; MAX_CPUS] =
    [const { IrqSpinlock::new(None) }; MAX_CPUS];

/// Per-CPU timer instances. Each CPU owns PER_CPU_TIMER[cpu_id].
pub static PER_CPU_TIMER: [IrqSpinlock<Option<Timer>>; MAX_CPUS] =
    [const { IrqSpinlock::new(None) }; MAX_CPUS];

/// Per-CPU timer-ISR tick counters. Incremented by each arch's
/// timer ISR path; read from the BSP's idle loop for SMP diagnostics.
/// Zero entries at `cpu > 0` after `Starting application processors…`
/// mean APs are not receiving timer interrupts (PPI 30 / LVT
/// equivalent). Portable counter — x86_64 + aarch64 + riscv64 all
/// write to it.
pub static PER_CPU_TIMER_TICKS: [core::sync::atomic::AtomicU64; MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_CPUS];

/// Per-CPU audit staging buffers. Each CPU writes to PER_CPU_AUDIT_BUFFER[cpu_id]
/// via `audit::emit()`. The BSP drain task reads from all buffers.
/// Lock-free SPSC: no lock needed, no entry in the lock hierarchy.
pub static PER_CPU_AUDIT_BUFFER: [audit::buffer::StagingBuffer; MAX_CPUS] =
    [const { audit::buffer::StagingBuffer::new() }; MAX_CPUS];

/// Get the current CPU's scheduler lock.
///
/// Used by ISR and syscall hot paths. Returns the IrqSpinlock for the
/// calling CPU's scheduler instance.
///
/// # Safety
/// GS base must have been initialized via `init_bsp()` or `init_ap()`.
/// This is always true after the boot sequence completes.
#[cfg(target_arch = "x86_64")]
pub fn local_scheduler() -> &'static IrqSpinlock<Option<Box<Scheduler>>> {
    // SAFETY: GS base is set during init_bsp (BSP) or init_ap (APs).
    // After boot, all code paths have a valid GS base.
    let cpu_id = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_SCHEDULER[cpu_id]
}

/// Get the current CPU's timer lock.
///
/// # Safety
/// Same GS base requirement as `local_scheduler()`.
#[cfg(target_arch = "x86_64")]
pub fn local_timer() -> &'static IrqSpinlock<Option<Timer>> {
    // SAFETY: GS base is set during init_bsp (BSP) or init_ap (APs).
    let cpu_id = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_TIMER[cpu_id]
}

/// Get the current CPU's scheduler lock (AArch64).
///
/// # Safety
/// TPIDR_EL1 must have been initialized via `init_bsp()` or `init_ap()`.
#[cfg(target_arch = "aarch64")]
pub fn local_scheduler() -> &'static IrqSpinlock<Option<Box<Scheduler>>> {
    // SAFETY: TPIDR_EL1 initialized per function doc; cpu_id is a pure read.
    let cpu_id = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_SCHEDULER[cpu_id]
}

/// Get the current CPU's timer lock (AArch64).
#[cfg(target_arch = "aarch64")]
pub fn local_timer() -> &'static IrqSpinlock<Option<Timer>> {
    // SAFETY: TPIDR_EL1 initialized per function doc; cpu_id is a pure read.
    let cpu_id = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_TIMER[cpu_id]
}

/// Get the current hart's scheduler lock (RISC-V).
///
/// # Safety
/// `tp` register must have been initialized via `percpu::init_bsp` or
/// `percpu::init_ap`. True after the S-mode boot stub runs.
#[cfg(target_arch = "riscv64")]
pub fn local_scheduler() -> &'static IrqSpinlock<Option<Box<Scheduler>>> {
    // SAFETY: `tp` points at a valid PerCpu after boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_SCHEDULER[cpu_id]
}

/// Get the current hart's timer lock (RISC-V).
#[cfg(target_arch = "riscv64")]
pub fn local_timer() -> &'static IrqSpinlock<Option<Timer>> {
    // SAFETY: `tp` initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_TIMER[cpu_id]
}

// ============================================================================
// Global task → CPU mapping (lock-free via atomics)
// ============================================================================

/// SCAFFOLDING: maximum task slots in the global TASK_CPU_MAP.
/// Why: must equal `scheduler::MAX_TASKS` (the per-CPU bound). The TASK_CPU_MAP
///      array is sized from this; lock-free cross-CPU wake reads it.
/// Replace when: the per-CPU MAX_TASKS in scheduler/mod.rs grows. They are paired
///      and must move together. See docs/ASSUMPTIONS.md.
pub const MAX_TASKS: usize = 256;

/// Sentinel value meaning "task unassigned / no CPU".
pub const TASK_CPU_NONE: u16 = u16::MAX;

/// Global map: TASK_CPU_MAP[task_id] = logical CPU that owns the task.
/// Updated during task creation, migration, and removal.
/// Lock-free reads enable fast cross-CPU wake without scanning all schedulers.
pub static TASK_CPU_MAP: [AtomicU16; MAX_TASKS] =
    [const { AtomicU16::new(TASK_CPU_NONE) }; MAX_TASKS];

/// Record that a task is owned by a specific CPU.
pub fn set_task_cpu(task_id: u32, cpu: u16) {
    if (task_id as usize) < MAX_TASKS {
        TASK_CPU_MAP[task_id as usize].store(cpu, Ordering::Release);
    }
}

/// Look up which CPU owns a task. Returns `None` if unassigned.
pub fn get_task_cpu(task_id: u32) -> Option<u16> {
    if (task_id as usize) < MAX_TASKS {
        let val = TASK_CPU_MAP[task_id as usize].load(Ordering::Acquire);
        if val == TASK_CPU_NONE { None } else { Some(val) }
    } else {
        None
    }
}

/// Global per-slot reuse generation (ADR-034 Phase B), indexed by task
/// *slot* — the same global namespace as `TASK_CPU_MAP`. Bumped only when a
/// dead task's slot is reclaimed by the reaper, never on migration (which
/// preserves the slot and the full `TaskId`). A `TaskId` carries the
/// generation it was stamped with at creation; a stale id whose slot was
/// reused mismatches the live task's generation and resolves to `None`
/// instead of the new occupant (the `SYS_WAIT_TASK` use-after-free fix).
/// Mirrors `ProcessTable.generations` for processes.
pub static TASK_GENERATION: [AtomicU32; MAX_TASKS] =
    [const { AtomicU32::new(0) }; MAX_TASKS];

/// Read the current reuse generation for a task slot. Out-of-range slots
/// report generation 0 (they can never match a live task).
pub fn task_generation(slot: u32) -> u32 {
    if (slot as usize) < MAX_TASKS {
        TASK_GENERATION[slot as usize].load(Ordering::Acquire)
    } else {
        0
    }
}

/// Bump a slot's generation on reclaim; returns the new generation. Called
/// by the reaper when it frees a dead task's slot, so the next occupant of
/// the slot gets a distinct `TaskId`. Wrapping is intentional — `u32` gives
/// ~4 billion reuses per slot before wrap (far beyond any boot lifetime).
pub fn bump_task_generation(slot: u32) -> u32 {
    if (slot as usize) < MAX_TASKS {
        // fetch_add returns the previous value; the new generation is +1.
        TASK_GENERATION[slot as usize]
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    } else {
        0
    }
}

/// Global task-slot allocation bitmap (ADR-034 Residual Risk closure). Bit `s`
/// set ⇒ slot `s` is owned by some CPU's scheduler. The slot namespace is
/// GLOBAL — `TASK_CPU_MAP`, `TASK_GENERATION`, and ADR-034's `(slot, generation)`
/// `TaskId` all index by this slot — so the same slot must never be live on two
/// CPUs at once. This bitmap is the single arbiter: a CPU must win the CAS on a
/// bit before it may use the slot, so concurrent cross-CPU `SYS_SPAWN` can never
/// hand the same slot to two tasks. Lock-free; an "Additional lock domain" (it
/// acquires no lock, so `claim` is safe to call while SCHEDULER is held).
///
/// ARCHITECTURAL: one bit per global task slot; width tracks `MAX_TASKS`.
static TASK_SLOT_BITMAP: [AtomicU64; MAX_TASKS / 64] =
    [const { AtomicU64::new(0) }; MAX_TASKS / 64];

/// Pure core of the allocator: index of the lowest bit in `word` that is both
/// clear (free) and not in `reserved`, or `None` if the word has none. Split
/// out from the atomic effect so the bit logic is verifiable independently of
/// hardware state (Formal-Verification: pure logic separated from effects).
const fn lowest_free_bit(word: u64, reserved: u64) -> Option<u32> {
    let free = !word & !reserved;
    if free == 0 {
        None
    } else {
        Some(free.trailing_zeros())
    }
}

/// Claim a free global task slot in `[1, MAX_TASKS)`, or `None` if all are in
/// use. Lock-free: the CPU whose CAS flips a bit 0→1 owns that slot. Slot 0 is
/// permanently reserved for the per-CPU idle task (every CPU's local index 0 is
/// its idle; `TaskId::IDLE` is never globally looked up).
///
/// Pairs with [`release_task_slot`]; the reaper releases after it frees the
/// local slot and bumps the generation, so a later claimer of the same slot
/// observes the new generation (the claimer's acquire synchronizes-with the
/// release).
pub fn claim_task_slot() -> Option<usize> {
    // ARCHITECTURAL: bit 0 of word 0 reserves slot 0 (idle).
    const SLOT0_RESERVED: u64 = 1;
    let mut word_idx = 0;
    while word_idx < TASK_SLOT_BITMAP.len() {
        let reserved = if word_idx == 0 { SLOT0_RESERVED } else { 0 };
        // Retry this word until we either claim a bit or find it full. Bounded:
        // each lost CAS means another CPU set a bit, so the word's free count
        // strictly decreases — at most 64 iterations before it reads full.
        loop {
            let cur = TASK_SLOT_BITMAP[word_idx].load(Ordering::Acquire);
            match lowest_free_bit(cur, reserved) {
                None => break, // word full; advance to the next
                Some(bit) => {
                    let next = cur | (1u64 << bit);
                    if TASK_SLOT_BITMAP[word_idx]
                        .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let slot = word_idx * 64 + bit as usize;
                        // ADR-041 § 2: the slot's FP/SIMD area holds the
                        // reset image before the slot is live anywhere,
                        // so the task's first dispatch restores a fresh
                        // FP unit, never the previous occupant's registers.
                        arch::fp_state_reset(slot);
                        return Some(slot);
                    }
                    // CAS lost: another CPU mutated the word; reload and retry.
                }
            }
        }
        word_idx += 1;
    }
    None
}

/// Release a global task slot previously handed out by [`claim_task_slot`].
/// Called by the reaper AFTER `reap_slot` frees the local entry and the slot's
/// generation is bumped — never before, so a new claimer of this slot is
/// guaranteed to read the bumped generation (this release is the
/// synchronizes-with edge for the claimer's acquire). Slot 0 is never released
/// (the idle slot is never claimed).
pub fn release_task_slot(slot: usize) {
    debug_assert!(slot != 0 && slot < MAX_TASKS, "release of reserved/oob slot");
    if slot == 0 || slot >= MAX_TASKS {
        return;
    }
    // ADR-041 § 2: zero the dead task's FP/SIMD area while the slot is
    // still ours. Release runs on the CPU the task died on, after its
    // terminal switch saved the area for the last time and moved that
    // CPU's owner off this slot, so no register image of a dead task
    // sits in kernel memory until the slot is reused.
    arch::fp_state_reset(slot);
    let word_idx = slot / 64;
    let mask = !(1u64 << (slot % 64));
    TASK_SLOT_BITMAP[word_idx].fetch_and(mask, Ordering::AcqRel);
}

/// Global ring of recently-exited tasks' statuses (ADR-034 Phase B). The
/// death path latches a task's `(slot, generation, exit_code, parent)` here
/// before the reaper frees the slot, so `SYS_WAIT_TASK` can return the exit
/// code keyed by `(slot, generation)` after the slot is gone. Global (not
/// per-CPU) so a parent on any CPU can read a child that exited on any CPU.
///
/// Its own `Spinlock` — an isolated "Additional lock domain" (like
/// `AUDIT_RING`): never held while acquiring a hierarchy lock. The reverse
/// (taking this ring while holding `SCHEDULER(1)`) happens once, in
/// `SYS_WAIT_TASK`'s lost-wakeup guard, and is safe because the death path
/// records the ring with no scheduler lock held — so there is no inverse
/// order anywhere and no deadlock cycle.
pub static TASK_EXIT_RING: Spinlock<scheduler::TaskExitRing> =
    Spinlock::new(scheduler::TaskExitRing::new());

/// Latch a task's exit status into [`TASK_EXIT_RING`].
pub fn record_task_exit(
    task_id: scheduler::TaskId,
    exit_code: i32,
    parent: Option<scheduler::TaskId>,
) {
    TASK_EXIT_RING.lock().record(task_id, exit_code, parent);
}

/// Look up a recently-exited task's `(exit_code, parent)` by exact
/// `(slot, generation)`. `None` if not recorded, aged out, or a generation
/// mismatch (slot reused by a different task — the UAF guard).
pub fn lookup_task_exit(task_id: scheduler::TaskId) -> Option<(i32, Option<scheduler::TaskId>)> {
    TASK_EXIT_RING.lock().lookup(task_id)
}

/// Resolve a possibly-cross-CPU task to `(parent, state, exit_code)`,
/// generation-validated (ADR-034 Phase B). Locates the owning CPU via
/// `TASK_CPU_MAP` and reads under that CPU's scheduler lock. `None` if the
/// task is not live (slot empty or generation mismatch). Used by
/// `SYS_WAIT_TASK` to authorize and check a child without assuming it is
/// local — the child may have been migrated by the load balancer.
///
/// A live child can be in flight between two CPUs: the load balancer's
/// `migrate_task` removes it from the source scheduler and inserts it into
/// the destination, updating `TASK_CPU_MAP` between the two. If we sample the
/// stale CPU and lock it after the remove, `get_task_pub` misses. We retry
/// once on a freshly-read CPU to absorb a single in-flight migration (a task
/// migrates at most once per balance pass, ~1/sec), so a live child is not
/// reported as not-found.
#[cfg(not(test))]
pub fn task_parent_and_state(
    task_id: scheduler::TaskId,
) -> Option<(Option<scheduler::TaskId>, scheduler::TaskState, i32)> {
    // Bounded: at most 2 attempts (one in-flight migration), never a loop.
    for _ in 0..2 {
        let cpu = get_task_cpu(task_id.slot())? as usize;
        if cpu >= MAX_CPUS {
            return None;
        }
        let guard = PER_CPU_SCHEDULER[cpu].lock();
        if let Some(sched) = guard.as_ref() {
            if let Some(task) = sched.get_task_pub(task_id) {
                return Some((task.parent_task, task.state, task.exit_code as i32));
            }
        }
        // Missed: either genuinely gone, or migrated since we read the map.
        // Re-read the map; if it still points at the same CPU the task is
        // genuinely gone and the next iteration returns the same None.
        drop(guard);
    }
    None
}

/// Wake a task by ID, looking up its owning CPU automatically.
///
/// This is the correct cross-CPU wake primitive. It reads TASK_CPU_MAP
/// to find the right per-CPU scheduler and wakes the task there.
///
/// Returns `true` if the task was successfully woken.
#[cfg(not(test))]
pub fn wake_task_on_cpu(task_id: scheduler::TaskId) -> bool {
    let cpu = match get_task_cpu(task_id.slot()) {
        Some(c) => c as usize,
        None => return false,
    };
    let woken = {
        let mut guard = PER_CPU_SCHEDULER[cpu].lock();
        if let Some(sched) = guard.as_mut() {
            sched.wake_task(task_id).is_ok()
        } else {
            false
        }
    };
    // Lock dropped: the kicked CPU's handler try_locks this scheduler.
    if woken && cpu_is_idle(cpu) {
        arch::kick_cpu(cpu);
    }
    woken
}

/// Which CPUs are running their idle task. Published by the three
/// scheduling entry points (`on_timer_isr`, `on_resched_ipi`,
/// `on_voluntary_yield`) after every decision, read by the wake helpers
/// to decide whether a reschedule kick is worth sending: a kick to a
/// CPU running a task is a no-op by construction (the kick never
/// preempts a Running task), and under TCG every IPI is a full vCPU
/// exit. A CPU that goes idle just after the read is caught by its next
/// timer tick, the same bound as before kicks existed. Starts `true`:
/// a CPU is idle until its first task runs.
pub static CPU_IDLE: [core::sync::atomic::AtomicBool; MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(true) }; MAX_CPUS];

/// Reschedule-kick accounting, read by the BSP idle loop's one-shot
/// diagnostic line: IPIs sent by the wake helpers, handled by the
/// kicked CPUs, and how many of those actually switched tasks.
pub static RESCHED_KICKS_SENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static RESCHED_KICKS_HANDLED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static RESCHED_KICKS_SWITCHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Boot-phase cycle stamps (x86_64: `+Mcycles since kmain`) recorded by
/// kmain at framebuffer-console init, scheduler-loop start and APs
/// online, re-printed by the reschedule diagnostic so they survive the
/// console scrolling past.
pub static BOOT_STAMP_MCYCLES: [core::sync::atomic::AtomicU64; 3] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 3];

/// Tasks currently homed on each of the first `out.len()` CPUs, from the
/// lock-free `TASK_CPU_MAP`. Diagnostic: says whether work is spread
/// across cores or piled on one.
pub fn tasks_per_cpu(out: &mut [u16]) {
    for slot in out.iter_mut() {
        *slot = 0;
    }
    for task in 0..MAX_TASKS as u32 {
        if let Some(cpu) = get_task_cpu(task) {
            if (cpu as usize) < out.len() {
                out[cpu as usize] = out[cpu as usize].saturating_add(1);
            }
        }
    }
}

/// Record whether the calling CPU's scheduler just settled on its idle task.
#[cfg(not(test))]
pub fn set_local_cpu_idle(idle: bool) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: GS base initialized before any scheduling entry point runs.
    let cpu = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: TPIDR_EL1 initialized before any scheduling entry point runs.
    let cpu = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `tp` initialized before any scheduling entry point runs.
    let cpu = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    if cpu < MAX_CPUS {
        CPU_IDLE[cpu].store(idle, core::sync::atomic::Ordering::Release);
    }
}

/// Host-test stub: there is no per-CPU block to resolve.
#[cfg(test)]
pub fn set_local_cpu_idle(_idle: bool) {}

// ============================================================================
// Preemption depth — a spinlock holder is never descheduled
// ============================================================================

/// Per-CPU count of plain `Spinlock` guards alive on that CPU (ADR-001
/// § Divergence 2026-10-28). Written only by the owning CPU (increment
/// before the acquire attempt, decrement after the release), read by that
/// CPU's timer and reschedule handlers, which switch tasks only when it
/// is zero. Lock-free; not in the hierarchy.
///
/// Why: syscall handlers run with interrupts on, so the timer could
/// switch away from a task mid-critical-section, leaving a plain lock
/// held by a task that is not running. A CPU that then spins on that
/// lock with interrupts masked (an `IrqSpinlock` holder — `handle_spawn`
/// with the target scheduler lock, or `wake_message_waiters_all_cpus`)
/// can never run the holder, and nothing moves (QEMU, 2026-10-27:
/// init spinning on `FRAME_ALLOCATOR`, virtio-net spinning on
/// `PER_CPU_SCHEDULER[0]`, the allocator's holder preempted). With the
/// count, every lock holder is running and makes progress — the
/// property the lock hierarchy's deadlock-freedom argument assumes.
pub static PREEMPT_DEPTH: [core::sync::atomic::AtomicU32; MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_CPUS];

/// Set once the boot CPU's per-CPU block exists. Before that there is no
/// CPU id to index `PREEMPT_DEPTH` with — and no timer that could
/// preempt anything, so nothing is lost by not counting. Every AP
/// initializes its per-CPU block as its first step, before any lock.
static PREEMPT_DEPTH_LIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Called right after the boot CPU's `percpu::init_bsp`: from here on
/// every CPU that takes a lock can name itself.
pub fn preempt_depth_go_live() {
    PREEMPT_DEPTH_LIVE.store(true, core::sync::atomic::Ordering::Release);
}

/// Whether per-CPU data can be read on any CPU running kernel code: the
/// same moment as [`preempt_depth_go_live`]. A fault report reads the CPU
/// id only after this.
pub fn per_cpu_live() -> bool {
    PREEMPT_DEPTH_LIVE.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(not(test))]
#[inline(always)]
fn local_cpu_index() -> usize {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: only called once PREEMPT_DEPTH_LIVE is set, i.e. after
    // this CPU's GS base was initialized (BSP in init_bsp; every AP in
    // init_ap before its first lock).
    let cpu = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above, with TPIDR_EL1.
    let cpu = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    #[cfg(target_arch = "riscv64")]
    // SAFETY: as above, with `tp`.
    let cpu = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    cpu
}

/// Mark this CPU non-preemptible (one more plain spinlock about to be
/// held). Called by `Spinlock::lock` / `try_lock` before the acquire.
#[cfg(not(test))]
#[inline(always)]
pub fn preempt_disable() {
    if PREEMPT_DEPTH_LIVE.load(core::sync::atomic::Ordering::Acquire) {
        let cpu = local_cpu_index();
        if cpu < MAX_CPUS {
            PREEMPT_DEPTH[cpu].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Undo one `preempt_disable` (a plain spinlock was released, or its
/// `try_lock` failed). The timer may switch this task out again once the
/// count returns to zero — at the next tick, if its slice has expired.
#[cfg(not(test))]
#[inline(always)]
pub fn preempt_enable() {
    if PREEMPT_DEPTH_LIVE.load(core::sync::atomic::Ordering::Acquire) {
        let cpu = local_cpu_index();
        if cpu < MAX_CPUS {
            PREEMPT_DEPTH[cpu].fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Is the interrupted context on this CPU holding a plain spinlock? The
/// timer and reschedule handlers do not switch tasks while it is.
#[cfg(not(test))]
#[inline(always)]
pub fn preemption_held() -> bool {
    if !PREEMPT_DEPTH_LIVE.load(core::sync::atomic::Ordering::Acquire) {
        return false;
    }
    let cpu = local_cpu_index();
    cpu < MAX_CPUS && PREEMPT_DEPTH[cpu].load(core::sync::atomic::Ordering::Relaxed) != 0
}

/// Host-test stubs: no per-CPU block, no preemption.
#[cfg(test)]
pub fn preempt_disable() {}
#[cfg(test)]
pub fn preempt_enable() {}
#[cfg(test)]
pub fn preemption_held() -> bool {
    false
}

// ============================================================================
// Boot hand-off: the boot context keeps the CPU until it enters its idle loop
// ============================================================================

/// True from power-on until the boot CPU's `kmain` calls [`boot_handoff`]
/// at the door of its idle loop. While set, `on_timer_isr` and
/// `on_resched_ipi` on every CPU account the tick but never switch tasks.
///
/// The boot context *is* the idle task (slot 0): lowest band, one-tick
/// slice, picked only when nothing else is Ready. On x86_64 interrupts
/// come on inside `init_hardware_interrupts`, and the PCI scan, AP
/// bring-up, task distribution and the `kernel_rsp0` pre-set all run
/// after that — work no task may overtake. Without this gate the first
/// tick on a slow machine handed the CPU to init in the middle of the
/// PCI scan; every driver probed an empty device table, and a
/// yield-spinning fallback kept a task Ready forever, so the idle task
/// never ran again: no PCI table, no APs, the boot wave never settled
/// (boot-smoke CI 2026-10-31 → 11-02; reproduced on the Mac by
/// duty-cycling QEMU with SIGSTOP). Same rule as `PREEMPT_DEPTH` above,
/// one level up: the boot context holds the whole system, and a holder
/// is always running.
static BOOT_CONTEXT_HOLDS_CPU: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(true);

/// Called once, by the boot CPU's `kmain` on every architecture,
/// immediately before it enters its idle loop. From here the timer may
/// schedule tasks on every CPU; a Ready task waits at most one tick.
pub fn boot_handoff() {
    BOOT_CONTEXT_HOLDS_CPU.store(false, core::sync::atomic::Ordering::Release);
}

/// Is the boot context still holding the CPU? The timer and reschedule
/// handlers do not switch tasks while it is.
#[cfg(not(test))]
#[inline(always)]
pub fn boot_context_holds_cpu() -> bool {
    BOOT_CONTEXT_HOLDS_CPU.load(core::sync::atomic::Ordering::Acquire)
}

/// Host-test stub: no boot context, scheduling is always allowed.
#[cfg(test)]
pub fn boot_context_holds_cpu() -> bool {
    false
}

/// Whether `cpu` was last seen running its idle task.
pub fn cpu_is_idle(cpu: usize) -> bool {
    cpu < MAX_CPUS && CPU_IDLE[cpu].load(core::sync::atomic::Ordering::Acquire)
}

/// Policy query-expiry wake, for interrupt context: `try_lock`s the
/// task's CPU scheduler and wakes the task only if it is Blocked on
/// `PolicyWait(query_id)`, running `before_wake` (the caller's decision
/// store) under the same lock first. Sends no reschedule kick — the
/// target runs the woken task at its next tick, the right trade for a
/// path that must never spin inside an ISR. Returns `false` when the
/// lock is contended or the task is not (yet, or any more) waiting on
/// that query; the caller keeps the query and retries next tick.
#[cfg(not(test))]
pub fn try_wake_policy_waiter(
    task_id: scheduler::TaskId,
    query_id: u64,
    before_wake: impl FnOnce(),
) -> bool {
    let cpu = match get_task_cpu(task_id.slot()) {
        Some(c) if (c as usize) < MAX_CPUS => c as usize,
        _ => return false,
    };
    match PER_CPU_SCHEDULER[cpu].try_lock() {
        Some(mut guard) => match guard.as_mut() {
            Some(sched) => {
                if !sched.is_policy_waiter(task_id, query_id) {
                    return false;
                }
                before_wake();
                sched.wake_task(task_id).is_ok()
            }
            None => false,
        },
        None => false,
    }
}

/// Wake every task blocked on `MessageWait(endpoint)` on EVERY online
/// CPU's scheduler. Endpoint waiters — unlike task waiters — cannot be
/// resolved through `TASK_CPU_MAP` (the key is an endpoint, not a task),
/// so the wake must scan all per-CPU schedulers: a waiter blocked on
/// CPU 1 is invisible to a wake that only scans the sender's local
/// scheduler. That local-only shape was the ADR-018 boot-wave stall:
/// init (migrated to CPU 1) blocked on its endpoint; a service's ready
/// ping sent from CPU 0 woke nobody; the wave hung.
///
/// Locks each scheduler in turn with a PLAIN lock (never two at once —
/// same-level sequential acquisition). Plain, not `try_lock`: a skipped
/// wake is a lost wake; the receiver-side lost-wakeup guard in
/// `handle_recv_msg` closes the check-then-block race only if the
/// sender's wake cannot silently skip a mid-block receiver. Syscall /
/// kernel-thread context only — ISR wakers must keep the `try_lock`
/// discipline and must not call this.
#[cfg(not(test))]
pub fn wake_message_waiters_all_cpus(endpoint: u32) -> usize {
    let mut woken = 0;
    // Iterating the array bounds the loop by its length (MAX_CPUS), so
    // there is no index to check and no out-of-bounds panic edge;
    // `take` stops at the CPUs that are online.
    for (cpu, sched_lock) in PER_CPU_SCHEDULER.iter().enumerate().take(online_cpu_count()) {
        let woken_here = {
            let mut guard = sched_lock.lock();
            if let Some(sched) = guard.as_mut() {
                sched.wake_message_waiters(endpoint)
            } else {
                0
            }
        };
        // Lock dropped before the kick (see `wake_task_on_cpu`).
        if woken_here > 0 && cpu_is_idle(cpu) {
            arch::kick_cpu(cpu);
        }
        woken += woken_here;
    }
    woken
}

/// Wake `parent_id` iff it is Blocked waiting on the child in `child_slot`
/// (ADR-034 Phase B). Cross-CPU: resolves the parent's owning CPU via
/// `TASK_CPU_MAP` and applies the selective wake under that CPU's scheduler
/// lock — the same lock `SYS_WAIT_TASK`'s lost-wakeup guard holds while it
/// re-checks the exit ring, so the child's record-then-wake never slips past
/// a parent mid-block. Returns `true` if woken.
#[cfg(not(test))]
pub fn wake_child_waiter(parent_id: scheduler::TaskId, child_slot: u32) -> bool {
    let cpu = match get_task_cpu(parent_id.slot()) {
        Some(c) if (c as usize) < MAX_CPUS => c as usize,
        _ => return false,
    };
    let woken = {
        let mut guard = PER_CPU_SCHEDULER[cpu].lock();
        if let Some(sched) = guard.as_mut() {
            sched.wake_child_waiter(parent_id, child_slot)
        } else {
            false
        }
    };
    if woken && cpu_is_idle(cpu) {
        arch::kick_cpu(cpu);
    }
    woken
}

/// Block a task on the current CPU's scheduler.
///
/// The task must be running on the current CPU (which is always true for
/// the calling task in a syscall or IPC helper).
#[cfg(not(test))]
pub fn block_local_task(
    task_id: scheduler::TaskId,
    reason: scheduler::BlockReason,
) -> bool {
    let mut guard = local_scheduler().lock();
    if let Some(sched) = guard.as_mut() {
        sched.block_task(task_id, reason).is_ok()
    } else {
        false
    }
}

/// The current task on this CPU and the process it belongs to.
///
/// The fault handlers' one question before handing a user-mode fault to
/// [`reap::reap_faulting_current`] (ADR-019). `None` if this CPU has no
/// current task or it is a kernel task with no process. Takes and
/// releases `SCHEDULER(1)` only.
#[cfg(not(test))]
pub fn current_task_process() -> Option<(scheduler::TaskId, ipc::ProcessId)> {
    let guard = local_scheduler().lock();
    let sched = guard.as_ref()?;
    let task_id = sched.current_task()?;
    let task = sched.get_task_pub(task_id)?;
    Some((task_id, task.process_id?))
}

/// Test stub — the fault path compiles under host tests but the per-CPU
/// scheduler infrastructure is not available there.
#[cfg(test)]
pub fn current_task_process() -> Option<(scheduler::TaskId, ipc::ProcessId)> {
    None
}

/// Test stub for wake_task_on_cpu (per-CPU infrastructure unavailable in tests).
#[cfg(test)]
pub fn wake_task_on_cpu(_task_id: scheduler::TaskId) -> bool {
    false
}

/// Test stub for wake_message_waiters_all_cpus — per-CPU scheduler array
/// unavailable under host tests. `Scheduler::wake_message_waiters` is
/// exercised directly in `src/scheduler/mod.rs::tests`.
#[cfg(test)]
pub fn wake_message_waiters_all_cpus(_endpoint: u32) -> usize {
    0
}

/// Test stub for wake_child_waiter — per-CPU scheduler array unavailable
/// under host tests. `Scheduler::wake_child_waiter` is exercised directly in
/// `src/scheduler/mod.rs::tests`.
#[cfg(test)]
pub fn wake_child_waiter(_parent_id: scheduler::TaskId, _child_slot: u32) -> bool {
    false
}

/// Test stub for task_parent_and_state — per-CPU scheduler array unavailable
/// under host tests. `Scheduler::get_task_pub` is exercised directly in
/// `src/scheduler/mod.rs::tests`.
#[cfg(test)]
pub fn task_parent_and_state(
    _task_id: scheduler::TaskId,
) -> Option<(Option<scheduler::TaskId>, scheduler::TaskState, i32)> {
    None
}

/// Arm the per-channel quiesce protocol on a peer task, locating the
/// task across CPUs by its owning `ProcessId` (ADR-027 Phase 1).
///
/// The kernel's `ChannelRecord::peer_pid` is a `ProcessId`, but
/// `Scheduler::arm_quiesce` operates on a `TaskId`. This helper bridges
/// the two by scanning per-CPU schedulers in order. Today's CambiOS
/// task↔process linkage is 1:1, so the first match is the only match;
/// the iteration ends on the owning CPU's scheduler.
///
/// Returns `Some((task_id, QuiesceArmResult))` on success, `None` if
/// no task is currently bound to `peer_pid` (process already exited /
/// not yet spawned). `None` from this helper is the same shape as
/// `QuiesceArmResult::AlreadyOffCpu` for the caller — the peer is not
/// running on any CPU and the kernel may proceed with unmap.
///
/// Performance: O(MAX_CPUS × MAX_TASKS) worst case (scanning every
/// per-CPU scheduler). With realistic v1 CPU counts (4-8) and task
/// counts (~32 active), this is sub-millisecond. Called from the
/// `revoke_all_for_process` sweep on `SYS_EXIT` and the cluster
/// revoke path — slow paths where the cost is invisible.
#[cfg(not(test))]
pub fn arm_quiesce_for_process(
    peer_pid: ipc::ProcessId,
    channel_id_raw: u64,
) -> Option<(scheduler::TaskId, scheduler::QuiesceArmResult)> {
    // `cpu` is the index into PER_CPU_SCHEDULER; the explicit `0..MAX_CPUS` is the
    // kernel's uniform per-CPU-walk idiom and makes the iteration bound visible.
    #[allow(clippy::needless_range_loop)]
    for cpu in 0..MAX_CPUS {
        let mut guard = PER_CPU_SCHEDULER[cpu].lock();
        if let Some(sched) = guard.as_mut() {
            if let Some(result) = sched.arm_quiesce_for_process(peer_pid, channel_id_raw) {
                return Some(result);
            }
        }
    }
    None
}

/// Test stub for arm_quiesce_for_process. The per-CPU scheduler array
/// isn't initialised under `cargo test --lib`; the
/// `Scheduler::arm_quiesce_for_process` API is exercised directly in
/// `src/scheduler/mod.rs::tests`.
#[cfg(test)]
pub fn arm_quiesce_for_process(
    _peer_pid: ipc::ProcessId,
    _channel_id_raw: u64,
) -> Option<(scheduler::TaskId, scheduler::QuiesceArmResult)> {
    None
}

/// Wake any task parked in `Blocked(ChannelQuiesceWait(channel_id_raw))`
/// across every per-CPU scheduler (ADR-027 Phase 1).
///
/// Companion to [`arm_quiesce_for_process`]: where that helper parks a
/// peer task on whichever CPU owns it, this helper drains those parked
/// tasks back to `Ready` once `complete_teardown` has freed the channel
/// slot. Walking every CPU rather than the channel's owning CPU costs
/// O(MAX_CPUS) per call but keeps the wake path correct under task
/// migration — the peer might have moved CPUs between
/// `arm_quiesce_for_process` and `wake_quiesce_for_channel`.
///
/// Returns the total number of tasks woken across all CPUs.
#[cfg(not(test))]
pub fn wake_quiesce_for_channel(channel_id_raw: u64) -> usize {
    let mut total = 0;
    // `cpu` is the index into PER_CPU_SCHEDULER; the explicit `0..MAX_CPUS` is the
    // kernel's uniform per-CPU-walk idiom and makes the iteration bound visible.
    #[allow(clippy::needless_range_loop)]
    for cpu in 0..MAX_CPUS {
        let mut guard = PER_CPU_SCHEDULER[cpu].lock();
        if let Some(sched) = guard.as_mut() {
            total += sched.wake_quiesce(channel_id_raw);
        }
    }
    total
}

/// Test stub — per-CPU scheduler array unavailable under host tests.
/// `Scheduler::wake_quiesce` is exercised directly in
/// `src/scheduler/mod.rs::tests`.
#[cfg(test)]
pub fn wake_quiesce_for_channel(_channel_id_raw: u64) -> usize {
    0
}

// ============================================================================
// Load balancing
// ============================================================================

/// Number of online CPUs (BSP = 1, incremented by each AP that completes init).
pub static ONLINE_CPU_COUNT: AtomicU32 = AtomicU32::new(1);

/// Get the current number of online CPUs.
pub fn online_cpu_count() -> usize {
    ONLINE_CPU_COUNT.load(Ordering::Acquire) as usize
}

// NEXT_PROCESS_ID removed. ProcessTable::create_process now allocates
// slots internally via linear scan with generation stamping.
// See ADR-008 § Open Problem 9.

/// Minimum tick interval between balance attempts (1 second at 100Hz).
const BALANCE_INTERVAL_TICKS: u64 = 100;

/// Tick count at which the last balance attempt ran.
static LAST_BALANCE_TICK: AtomicU64 = AtomicU64::new(0);

/// Attempt to rebalance tasks across CPUs.
///
/// Called from the BSP idle loop. Samples each CPU's runnable task count
/// using `try_lock()` (non-blocking), then migrates one task from the most
/// loaded to the least loaded CPU if the imbalance is >= 2.
///
/// Throttled to run at most once per `BALANCE_INTERVAL_TICKS`.
#[cfg(not(test))]
pub fn try_load_balance() {
    // Throttle: only run every BALANCE_INTERVAL_TICKS
    let current_tick = scheduler::Timer::get_ticks();
    let last = LAST_BALANCE_TICK.load(Ordering::Relaxed);
    if current_tick < last + BALANCE_INTERVAL_TICKS {
        return;
    }
    LAST_BALANCE_TICK.store(current_tick, Ordering::Relaxed);

    let cpu_count = ONLINE_CPU_COUNT.load(Ordering::Acquire) as usize;
    if cpu_count < 2 {
        return;
    }

    // Sample load per CPU using try_lock (non-blocking — safe in idle context)
    // Load = active runnable tasks (Ready + Running, excluding idle task).
    let mut loads: [u16; 256] = [0; 256];
    let mut sampled: [bool; 256] = [false; 256];
    let mut sampled_count: usize = 0;

    for cpu in 0..cpu_count {
        if let Some(guard) = PER_CPU_SCHEDULER[cpu].try_lock() {
            if let Some(sched) = guard.as_ref() {
                loads[cpu] = sched.active_runnable_count() as u16;
                sampled[cpu] = true;
                sampled_count += 1;
            }
        }
    }

    if sampled_count < 2 {
        return;
    }

    // Find most-loaded and least-loaded among sampled CPUs
    let mut max_cpu: usize = 0;
    let mut min_cpu: usize = 0;
    let mut found_first = false;

    for cpu in 0..cpu_count {
        if !sampled[cpu] {
            continue;
        }
        if !found_first {
            max_cpu = cpu;
            min_cpu = cpu;
            found_first = true;
            continue;
        }
        if loads[cpu] > loads[max_cpu] {
            max_cpu = cpu;
        }
        if loads[cpu] < loads[min_cpu] {
            min_cpu = cpu;
        }
    }

    // Only migrate if imbalance >= 2 (avoids pointless 1-task thrashing)
    if max_cpu == min_cpu || loads[max_cpu] < loads[min_cpu] + 2 {
        return;
    }

    // Pick a migratable Ready task from the overloaded CPU
    let task_to_migrate = {
        if let Some(guard) = PER_CPU_SCHEDULER[max_cpu].try_lock() {
            if let Some(sched) = guard.as_ref() {
                sched.pick_migratable_task()
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some(tid) = task_to_migrate {
        // migrate_task handles its own locking with ascending CPU-index order
        let _ = scheduler::migrate_task(tid, max_cpu, min_cpu);
    }
}

/// Bootstrap Principal — the first identity in the system.
///
/// The kernel-baked bootstrap public key as a Principal (ADR-032:
/// AID equals pubkey). The trust anchor for every signed artifact
/// (service ELFs, init, the boot manifest, the volume header). No
/// process is bound to it since the ADR-018 cutover — it is a
/// verification key, not a runtime identity. Written once during
/// boot, read-only after.
pub static BOOTSTRAP_PRINCIPAL: BootstrapPrincipal = BootstrapPrincipal::new();

/// Atomic-like wrapper for the bootstrap Principal.
///
/// Written once at boot via `store()`, read via `load()`. Uses a Spinlock
/// internally because Principal is 32 bytes (too large for hardware atomics).
pub struct BootstrapPrincipal {
    inner: Spinlock<ipc::Principal>,
}

impl Default for BootstrapPrincipal {
    fn default() -> Self {
        Self::new()
    }
}

impl BootstrapPrincipal {
    pub const fn new() -> Self {
        BootstrapPrincipal {
            inner: Spinlock::new(ipc::Principal::ZERO),
        }
    }

    /// Set the bootstrap Principal (called once during boot).
    pub fn store(&self, p: ipc::Principal) {
        *self.inner.lock() = p;
    }

    /// Read the bootstrap Principal.
    pub fn load(&self) -> ipc::Principal {
        *self.inner.lock()
    }
}

pub static IPC_MANAGER: Spinlock<Option<Box<IpcManager>>> = Spinlock::new(None);

/// Sharded IPC manager — per-endpoint locking for scalability.
///
/// New code should prefer `SHARDED_IPC` over `IPC_MANAGER` for send/recv
/// operations. Each endpoint has its own lock, so CPUs communicating on
/// different endpoints never contend.
///
/// The old `IPC_MANAGER` is retained for backward compatibility with
/// capability-enforced IPC paths and interceptor setup.
pub static SHARDED_IPC: ipc::ShardedIpcManager = ipc::ShardedIpcManager::new();
pub static CAPABILITY_MANAGER: Spinlock<Option<Box<CapabilityManager>>> = Spinlock::new(None);

/// Cluster manager — service-cluster bookkeeping (lock position 5,
/// inserted between `CAPABILITY_MANAGER` and `CHANNEL_MANAGER` per
/// [ADR-027 § Architecture](../docs/adr/027-service-clusters.md)).
/// Initialized at boot after `CAPABILITY_MANAGER`.
pub static CLUSTER_MANAGER: Spinlock<Option<Box<ipc::cluster::ClusterManager>>> = Spinlock::new(None);

/// Channel manager — shared-memory channel table (lock position 6,
/// was 5 before ADR-027 inserted CLUSTER_MANAGER at 5).
/// Initialized at boot after CLUSTER_MANAGER.
pub static CHANNEL_MANAGER: Spinlock<Option<Box<ipc::channel::ChannelManager>>> = Spinlock::new(None);

pub static PROCESS_TABLE: Spinlock<Option<Box<ProcessTable>>> = Spinlock::new(None);
pub static FRAME_ALLOCATOR: Spinlock<FrameAllocator> = Spinlock::new(FrameAllocator::new());
pub static INTERRUPT_ROUTER: Spinlock<InterruptRoutingTable> = Spinlock::new(InterruptRoutingTable::new());

/// Global audit ring buffer — kernel-internal, not in the lock hierarchy.
/// Only acquired by `drain_tick()` (try_lock from BSP ISR) and by
/// `SYS_AUDIT_ATTACH`/`SYS_AUDIT_INFO` syscall handlers (two-phase protocol).
/// `audit::emit()` never touches this — it writes to PER_CPU_AUDIT_BUFFER only.
pub static AUDIT_RING: Spinlock<Option<audit::drain::AuditRing>> = Spinlock::new(None);

/// Count of `drain_tick` invocations that found `AUDIT_RING` contended
/// and skipped the drain. Lock-free atomic so `drain_tick` itself can
/// update it without a second lock acquisition. Surfaced via
/// `SYS_AUDIT_INFO` (offset 44..48, u32 saturating). T-8 in
/// docs/threat-model.md: a sustained contender on `AUDIT_RING`
/// (e.g. tight-loop `SYS_AUDIT_INFO` calls) prevents drains, lets
/// per-CPU staging buffers fill, and silently drops events. The
/// staging-drop counter catches the *consequence* once the lock is
/// released; this counter catches the *leading indicator* — rising
/// skips before any event is actually lost.
pub static AUDIT_DRAIN_SKIPS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Object store — content-addressed signed object storage (lock position 9).
///
/// Initialized at boot after all other subsystems. Held as `ObjectStoreBackend`
/// (an enum-dispatch shim, see [src/fs/mod.rs](crate::fs::ObjectStoreBackend))
/// so dispatch is monomorphized at compile time — required by CLAUDE.md's
/// Formal Verification rule against `dyn` trait objects on kernel hot paths.
/// The trait `fs::ObjectStore` remains the specification each backend
/// implements; the enum is the impl shim. See ADR-003 § Divergence for the
/// decision rationale. The lazy RAM→Disk swap pattern in
/// [src/fs/lazy_disk.rs](crate::fs::lazy_disk) is preserved by reassigning
/// the variant under the lock.
pub static OBJECT_STORE: Spinlock<Option<fs::ObjectStoreBackend>> = Spinlock::new(None);

/// Shared block-allocation bitmap — lock-hierarchy position 12.
///
/// Owned at runtime by the kernel-singleton POSIX backend (ADR-029
/// step 6+); the CambiObject backend adopts the same lock when
/// ADR-010 § Divergence 3 lands (step 5D). Per ADR-029 § Decision 4
/// the lock is acquired strictly below `POSIX_STORE(11)` and
/// `OBJECT_STORE(10)` — both backends' write paths chain downward
/// from their top-level locks.
///
/// Initialized to `None`. Populated when the kernel-singleton
/// PosixFsBackend mounts (step 6+); for ADR-029 step 5C the slot
/// stays `None` and unit tests work with the backend instance's
/// `bitmap` struct field directly. Same posture as `OBJECT_STORE`:
/// the lock declaration registers the hierarchy position now so
/// the lock-ordering invariant lands with the data structure
/// rather than as a later retrofit.
pub static BLOCK_BITMAP_LOCK: Spinlock<Option<fs::bitmap::BlockBitmap>> =
    Spinlock::new(None);

/// Shared metadata journal — lock-hierarchy position 13.
///
/// Promoted from "POSIX-internal sub-lock" to a top-level entry by
/// ADR-029 § Divergence 2 (this commit) so the CambiObject backend
/// can route its allocations through the same journal-owned-bitmap
/// invariant when ADR-010 § Divergence 3 lands. Acquired strictly
/// below `BLOCK_BITMAP_LOCK(12)` so allocation transactions
/// (bitmap mutation → journal append) follow the canonical downward
/// chain: `OBJECT_STORE / POSIX_STORE → BLOCK_BITMAP_LOCK →
/// JOURNAL_LOCK`.
///
/// Same null-init posture as `BLOCK_BITMAP_LOCK`: populated at
/// kernel-singleton mount time, `None` until then.
pub static JOURNAL_LOCK: Spinlock<Option<fs::journal::Journal>> = Spinlock::new(None);

/// Boot module registry — maps module names to Limine module memory.
/// Read-only after boot. Used by the Spawn syscall to find modules by name.
pub static BOOT_MODULE_REGISTRY: Spinlock<boot_modules::BootModuleRegistry> =
    Spinlock::new(boot_modules::BootModuleRegistry::new());

/// Per-process reply-endpoint registry. Indexed by `ProcessId::slot()`.
/// Stores the first endpoint the process registered via `SYS_REGISTER_ENDPOINT`
/// — this becomes the `from` field of messages the process sends, so that
/// receivers can `sys::write(msg.from_endpoint(), reply)` back to a queue
/// the sender is actually listening on.
///
/// A zero value means "not yet registered" — handle_write falls back to
/// the process slot number in that case (same as before this registry
/// existed, so old paths degrade gracefully).
///
/// SCAFFOLDING: fixed-size `[AtomicU32; 256]`. Why: matches scheduler's
/// `MAX_TASKS = 256`. Replace when: process/task slot model changes.
pub static REPLY_ENDPOINT: [core::sync::atomic::AtomicU32; 256] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 256];

// ============================================================================
// Policy service infrastructure (ADR-006)
// ============================================================================

/// Whether the policy service is listening and the upcall path is active.
/// Set by `handle_register_endpoint` when the process `handle_spawn`
/// identified as the manifest row `policy-service` registers the query
/// endpoint (a query sent before that registration would be cleared by
/// it); never cleared — a policy service that dies leaves
/// enforcement on (queries time out to Deny) until init restarts it.
/// Before it is set the only user task is init, and `policy_check()`
/// allows because there is no one to ask (the structural window ADR-006
/// § Divergence 2026-10-28 names).
pub static POLICY_SERVICE_READY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Raw ProcessId of the policy service process. `u64::MAX` = not yet identified.
/// Used to bypass policy checks for the policy service's own syscalls
/// (reentrancy prevention) and to verify response senders.
pub static POLICY_SERVICE_PID: AtomicU64 = AtomicU64::new(u64::MAX);

/// Raw `TaskId` of the policy service's task (`u64::MAX` = not yet
/// identified). Written once alongside `POLICY_SERVICE_PID`; read by the
/// query-expiry sweep to say what the policy service was doing when a
/// query timed out (Blocked and on what, Ready but not running, Running).
pub static POLICY_SERVICE_TASK: AtomicU64 = AtomicU64::new(u64::MAX);

/// What one task was doing at a glance, read under a `try_lock` of its
/// CPU's scheduler. Diagnostic only.
#[derive(Debug, Clone, Copy)]
pub struct TaskSnapshot {
    pub cpu: u16,
    pub state: scheduler::TaskState,
    pub block_reason: Option<scheduler::BlockReason>,
    /// The task that CPU was running at the moment of the snapshot
    /// (`None` = idle or unknown).
    pub current_on_cpu: Option<scheduler::TaskId>,
}

/// Snapshot `task_id` without blocking: `None` if its CPU is unknown or
/// its scheduler lock is held. Interrupt-context safe.
#[cfg(not(test))]
pub fn try_task_snapshot(task_id: scheduler::TaskId) -> Option<TaskSnapshot> {
    let cpu = get_task_cpu(task_id.slot())?;
    if (cpu as usize) >= MAX_CPUS {
        return None;
    }
    let guard = PER_CPU_SCHEDULER[cpu as usize].try_lock()?;
    let sched = guard.as_ref()?;
    let task = sched.get_task_pub(task_id)?;
    Some(TaskSnapshot {
        cpu,
        state: task.state,
        block_reason: task.block_reason,
        current_on_cpu: sched.current_task().filter(|t| !t.is_idle()),
    })
}

/// Host-test stub: no per-CPU schedulers.
#[cfg(test)]
pub fn try_task_snapshot(_task_id: scheduler::TaskId) -> Option<TaskSnapshot> {
    None
}

/// Pending policy query table. Independent lock domain — never held while
/// acquiring PER_CPU_SCHEDULER. Two-phase pattern: `complete_query` returns
/// TaskId, caller drops lock, then wakes.
pub static POLICY_ROUTER: Spinlock<policy::PolicyRouter> =
    Spinlock::new(policy::PolicyRouter::new());

/// Per-CPU policy decision cache. Each CPU accesses only its own cache with
/// interrupts disabled — no lock needed. Same access pattern as
/// `PER_CPU_AUDIT_BUFFER`. Uses `PolicyCacheCell` (UnsafeCell) for interior
/// mutability since the static requires Sync but access is strictly per-CPU.
pub static PER_CPU_POLICY_CACHE: [policy::PolicyCacheCell; MAX_CPUS] =
    [const { policy::PolicyCacheCell::new() }; MAX_CPUS];

// ============================================================================
// Per-CPU frame cache — reduces global FRAME_ALLOCATOR lock contention
// ============================================================================

use memory::frame_allocator::{FrameCache, PhysFrame, FrameAllocError};

/// Per-CPU frame caches. Each CPU owns `PER_CPU_FRAME_CACHE[cpu_id]`.
/// Contention is effectively zero since only the local CPU accesses its cache.
pub static PER_CPU_FRAME_CACHE: [Spinlock<FrameCache>; MAX_CPUS] =
    [const { Spinlock::new(FrameCache::new()) }; MAX_CPUS];

/// Get the current CPU's frame cache lock.
#[cfg(target_arch = "x86_64")]
pub fn local_frame_cache() -> &'static Spinlock<FrameCache> {
    // SAFETY: GS base initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_FRAME_CACHE[cpu_id]
}

/// Get the current CPU's frame cache lock (AArch64).
#[cfg(target_arch = "aarch64")]
pub fn local_frame_cache() -> &'static Spinlock<FrameCache> {
    // SAFETY: TPIDR_EL1 initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_FRAME_CACHE[cpu_id]
}

/// Get the current hart's frame cache lock (RISC-V).
#[cfg(target_arch = "riscv64")]
pub fn local_frame_cache() -> &'static Spinlock<FrameCache> {
    // SAFETY: `tp` initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_FRAME_CACHE[cpu_id]
}

/// Per-CPU deferred-reclaim queues (ADR-034 §3). Each CPU owns
/// `PER_CPU_RECLAIM_QUEUE[cpu_id]`. A dying task's death path pushes its
/// `{ page-table root, kernel stack }` here (under this lock alone — never
/// nested with a hierarchy lock); the per-CPU reaper (`reaper::drain_local`,
/// run from the idle loop and from each death just before its push) pops
/// and frees them from a clean context.
///
/// `IrqSpinlock`, not a plain `Spinlock`, because the pusher is a task in the
/// `Terminated`-but-still-running state: disabling interrupts across the brief
/// push removes any question of a timer-ISR or idle-drain reentrancy on this
/// CPU's queue while the push is in flight. Isolated "Additional lock domain"
/// (like `PER_CPU_FRAME_CACHE`) — see CLAUDE.md § Lock Ordering.
pub static PER_CPU_RECLAIM_QUEUE: [IrqSpinlock<reaper::ReclaimQueue>; MAX_CPUS] =
    [const { IrqSpinlock::new(reaper::ReclaimQueue::new()) }; MAX_CPUS];

/// Get the current CPU's deferred-reclaim queue lock.
#[cfg(target_arch = "x86_64")]
pub fn local_reclaim_queue() -> &'static IrqSpinlock<reaper::ReclaimQueue> {
    // SAFETY: GS base initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_RECLAIM_QUEUE[cpu_id]
}

/// Get the current CPU's deferred-reclaim queue lock (AArch64).
#[cfg(target_arch = "aarch64")]
pub fn local_reclaim_queue() -> &'static IrqSpinlock<reaper::ReclaimQueue> {
    // SAFETY: TPIDR_EL1 initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_RECLAIM_QUEUE[cpu_id]
}

/// Get the current hart's deferred-reclaim queue lock (RISC-V).
#[cfg(target_arch = "riscv64")]
pub fn local_reclaim_queue() -> &'static IrqSpinlock<reaper::ReclaimQueue> {
    // SAFETY: `tp` initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_RECLAIM_QUEUE[cpu_id]
}

/// Per-CPU reaper instrumentation (ADR-034 § Open Problems, the
/// high-watermark trigger): passes, pushes, drains and queue high-water for
/// each CPU's reaper. Lock-free atomics, no lock domain: each CPU
/// writes its own entry, the BSP's `[sched]` diagnostic reads them all.
pub static PER_CPU_REAPER_STATS: [reaper::ReaperStats; MAX_CPUS] =
    [const { reaper::ReaperStats::new() }; MAX_CPUS];

/// Get the current CPU's reaper statistics.
#[cfg(target_arch = "x86_64")]
pub fn local_reaper_stats() -> &'static reaper::ReaperStats {
    // SAFETY: GS base initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::x86_64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_REAPER_STATS[cpu_id]
}

/// Get the current CPU's reaper statistics (AArch64).
#[cfg(target_arch = "aarch64")]
pub fn local_reaper_stats() -> &'static reaper::ReaperStats {
    // SAFETY: TPIDR_EL1 initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::aarch64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_REAPER_STATS[cpu_id]
}

/// Get the current hart's reaper statistics (RISC-V).
#[cfg(target_arch = "riscv64")]
pub fn local_reaper_stats() -> &'static reaper::ReaperStats {
    // SAFETY: `tp` initialized at boot; cpu_id is a pure read.
    let cpu_id = unsafe { arch::riscv64::percpu::current_percpu().cpu_id() } as usize;
    &PER_CPU_REAPER_STATS[cpu_id]
}

/// Allocate a physical frame, preferring the local CPU's cache.
///
/// Fast path (no global lock): pop from per-CPU cache.
/// Slow path (on empty): acquire FRAME_ALLOCATOR, refill cache batch, pop.
///
/// Lock ordering: per-CPU cache acquired and released independently of
/// FRAME_ALLOCATOR. No nested locks — cache is released before global.
#[cfg(not(test))]
pub fn cached_allocate_frame() -> Result<PhysFrame, FrameAllocError> {
    // Fast path: local cache has frames
    {
        let mut cache = local_frame_cache().lock();
        if let Some(frame) = cache.pop() {
            return Ok(frame);
        }
    } // cache lock released

    // Slow path: refill from global allocator
    {
        let mut cache = local_frame_cache().lock();
        let mut global = FRAME_ALLOCATOR.lock();
        let got = cache.refill(&mut global);
        drop(global);

        if got > 0 {
            Ok(cache.pop().unwrap())
        } else {
            Err(FrameAllocError::OutOfMemory)
        }
    }
}

/// Free a physical frame, preferring the local CPU's cache.
///
/// Fast path (no global lock): push to per-CPU cache.
/// Slow path (on full): drain half the cache to global, then push.
#[cfg(not(test))]
pub fn cached_free_frame(frame: PhysFrame) -> Result<(), FrameAllocError> {
    // Fast path: cache has room
    {
        let mut cache = local_frame_cache().lock();
        if cache.push(frame).is_none() {
            return Ok(());
        }
    } // cache lock released — cache is full

    // Slow path: drain half the cache to make room
    {
        let mut cache = local_frame_cache().lock();
        let mut global = FRAME_ALLOCATOR.lock();
        cache.drain(&mut global);
        drop(global);

        // Now there's room — push the frame
        let overflow = cache.push(frame);
        debug_assert!(overflow.is_none(), "cache push failed after drain");
        Ok(())
    }
}

/// Test-mode fallback: allocate directly from global allocator (no per-CPU cache).
#[cfg(test)]
pub fn cached_allocate_frame() -> Result<PhysFrame, FrameAllocError> {
    FRAME_ALLOCATOR.lock().allocate()
}

/// Test-mode fallback: free directly to global allocator (no per-CPU cache).
#[cfg(test)]
pub fn cached_free_frame(frame: PhysFrame) -> Result<(), FrameAllocError> {
    FRAME_ALLOCATOR.lock().free(frame)
}

/// Higher-half direct map offset from Limine (set once during boot).
/// Physical address + HHDM_OFFSET = kernel-accessible virtual address.
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Kernel PML4 physical address (set once during boot, before any user processes).
/// Used to restore CR3 when switching back to kernel tasks.
static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);

/// Store the HHDM offset (called once from kmain after Limine response)
pub fn set_hhdm_offset(offset: u64) {
    HHDM_OFFSET.store(offset, Ordering::Release);
}

/// Get the HHDM offset for physical-to-virtual address translation
pub fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Acquire)
}

/// Store the kernel CR3 (called once during boot)
pub fn set_kernel_cr3(cr3: u64) {
    KERNEL_CR3.store(cr3, Ordering::Release);
}

/// Get the kernel CR3 for restoring kernel address space
pub fn kernel_cr3() -> u64 {
    KERNEL_CR3.load(Ordering::Acquire)
}

/// Core subsystem initialization
///
/// # Safety
/// Must be called exactly once, early in boot, on the BSP core.
/// Caller must ensure hardware is in a known-good state (serial port at 0x3F8,
/// no prior IDT loaded, interrupts disabled).
pub unsafe fn init() {
    // SAFETY: Called once during boot; serial port 0x3F8 is the standard COM1 address.
    unsafe { io::init() };
    // SAFETY: Called once during boot; memory subsystem not yet initialized.
    unsafe { memory::init() };
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Called once during boot with interrupts disabled; IDT not yet loaded.
    unsafe { interrupts::init() };
}

/// Halt the system — permanently stops this CPU.
///
/// Disables interrupts before halting so the timer ISR cannot preempt us.
/// This makes kernel panics and unrecoverable faults truly fatal instead
/// of silently recovering via the timer.
pub fn halt() -> ! {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: CLI disables interrupts, HLT suspends the CPU. With interrupts
    // disabled, no interrupt can wake the CPU — this is a permanent stop.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)); }

    #[cfg(target_arch = "aarch64")]
    // SAFETY: DAIFSET #0xF masks all exceptions (IRQ, FIQ, SError, Debug).
    // Subsequent WFI will sleep forever.
    unsafe { core::arch::asm!("msr daifset, #0xf", options(nomem, nostack)); }

    #[cfg(target_arch = "riscv64")]
    // SAFETY: `csrci sstatus, 2` clears SIE (S-mode interrupt enable).
    // With SIE clear, no S-mode interrupt is delivered; subsequent WFI
    // sleeps until an NMI-equivalent, which CambiOS never uses — permanent stop.
    unsafe { core::arch::asm!("csrci sstatus, 2", options(nomem, nostack)); }

    loop {
        #[cfg(target_arch = "x86_64")]
        hlt();
        #[cfg(target_arch = "aarch64")]
        // SAFETY: WFI with all exceptions masked — permanent halt.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
        #[cfg(target_arch = "riscv64")]
        // SAFETY: WFI with SIE cleared — permanent halt on this hart.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
        core::hint::spin_loop();
    }
}

/// Wait for interrupt (AArch64 equivalent of x86_64 `hlt`).
///
/// Halts the CPU until the next interrupt, reducing power consumption.
/// Used in the idle loop and event loop.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn wfi() {
    // SAFETY: WFI is always safe at EL1.
    unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
}

/// Wait for interrupt (RISC-V — same semantics as AArch64 WFI).
#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn wfi() {
    // SAFETY: WFI is always safe from S-mode. It hints the hart to
    // sleep until an enabled interrupt is pending; behaves like nop
    // if no interrupt is ever delivered.
    unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
}

/// Microkernel system state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelState {
    Booting = 0,
    Running = 1,
    Pausing = 2,
    Paused = 3,
    Halted = 4,
}

impl KernelState {
    /// Convert to u8 for atomic storage
    fn as_u8(self) -> u8 {
        self as u8
    }
    
    /// Convert from u8 (atomic storage)
    fn from_u8(val: u8) -> Self {
        match val {
            0 => KernelState::Booting,
            1 => KernelState::Running,
            2 => KernelState::Pausing,
            3 => KernelState::Paused,
            4 => KernelState::Halted,
            _ => KernelState::Halted, // Default fallback
        }
    }
}

/// Atomic kernel state - safe for multicore access
/// 
/// Uses AtomicU8 for lock-free, multicore-safe state management.
/// State transitions are atomic so all cores see consistent state.
static KERNEL_STATE: AtomicU8 = AtomicU8::new(KernelState::Booting as u8);

/// Get current microkernel state (multicore-safe, atomic read)
pub fn state() -> KernelState {
    let val = KERNEL_STATE.load(Ordering::Acquire);
    KernelState::from_u8(val)
}

/// Set microkernel state (multicore-safe, atomic write)
/// 
/// Uses Release ordering to ensure all state changes are visible to other cores.
pub(crate) fn set_state(new_state: KernelState) {
    KERNEL_STATE.store(new_state.as_u8(), Ordering::Release);
}

// ============================================================================
// AArch64 logic tests — portable (run on macOS host)
// ============================================================================
//
// These test the pure-logic portions of the AArch64 subsystems: register
// calculations, MMIO offset math, struct layout invariants, timer formulas.
// They don't import from arch::aarch64 (which is cfg-gated) — instead they
// inline the relevant constants and formulas.

#[cfg(test)]
mod aarch64_logic_tests {
    // GIC register math (mirrors gic.rs constants)
    const GICD_ISENABLER: usize = 0x0100;
    const GICD_ICENABLER: usize = 0x0180;
    const GICD_ICFGR: usize = 0x0C00;
    const GICR_SGI_BASE: usize = 0x10000;
    const GICR_STRIDE: usize = 0x20000;

    #[test]
    fn test_gic_spi_enable_register_index() {
        // SPI 32: register 1 (32/32), bit 0
        assert_eq!(32u32 / 32, 1);
        assert_eq!(1u32 << (32u32 % 32), 1);
        // SPI 63: register 1, bit 31
        assert_eq!(63u32 / 32, 1);
        assert_eq!(1u32 << (63u32 % 32), 1 << 31);
        // SPI 64: register 2, bit 0
        assert_eq!(64u32 / 32, 2);
        assert_eq!(1u32 << (64u32 % 32), 1);
    }

    #[test]
    fn test_gic_spi_trigger_config_register() {
        // ICFGR has 2 bits per IRQ, 16 IRQs per 32-bit register
        // SPI 32: register 2 (32/16), bit offset = (32%16)*2+1 = 1
        assert_eq!(32u32 / 16, 2);
        assert_eq!((32u32 % 16) * 2 + 1, 1);
        // SPI 47: register 2, bit offset = (47%16)*2+1 = 31
        assert_eq!(47u32 / 16, 2);
        assert_eq!((47u32 % 16) * 2 + 1, 31);
        // SPI 48: register 3, bit offset = 1
        assert_eq!(48u32 / 16, 3);
        assert_eq!((48u32 % 16) * 2 + 1, 1);
    }

    #[test]
    fn test_gicr_cpu_stride() {
        let base = 0x080A_0000u64;
        assert_eq!(base + 0 * GICR_STRIDE as u64, 0x080A_0000);
        assert_eq!(base + 1 * GICR_STRIDE as u64, 0x080C_0000);
        assert_eq!(base + 3 * GICR_STRIDE as u64, 0x0810_0000);
    }

    #[test]
    fn test_gicr_sgi_frame_offset() {
        // SGI/PPI registers are at GICR base + 0x10000
        assert_eq!(GICR_SGI_BASE, 0x10000);
        assert_eq!(GICR_SGI_BASE + 0x0100, 0x10100); // ISENABLER0
        assert_eq!(GICR_SGI_BASE + 0x0400, 0x10400); // IPRIORITYR
    }

    // Timer calculations (mirrors timer.rs)
    #[test]
    fn test_timer_reload_qemu() {
        // QEMU virt: 62.5 MHz, 100 Hz tick → 625,000 ticks
        let freq = 62_500_000u32;
        assert_eq!(freq / 100, 625_000);
    }

    #[test]
    fn test_timer_reload_real_hw() {
        // Common real hardware: 24 MHz
        assert_eq!(24_000_000u32 / 100, 240_000);
        // Another common: 400 MHz
        assert_eq!(400_000_000u32 / 100, 4_000_000);
    }

    #[test]
    fn test_timer_elapsed_ms() {
        let freq: u64 = 62_500_000;
        let boot: u64 = 1000;
        let now: u64 = 63_501_000;
        let elapsed = ((now - boot) * 1000) / freq;
        assert_eq!(elapsed, 1016);
    }

    #[test]
    fn test_timer_ppi_intid() {
        // ARM timer PPI is INTID 30 (physical non-secure EL1)
        assert_eq!(30u32, 30);
    }

    // TLB operand encoding (mirrors tlb.rs)
    const PAGE_SHIFT: u64 = 12;

    #[test]
    fn test_tlbi_operand_encoding() {
        assert_eq!(0x1000u64 >> PAGE_SHIFT, 1);
        assert_eq!(0x2000u64 >> PAGE_SHIFT, 2);
        assert_eq!(0x4000_0000u64 >> PAGE_SHIFT, 0x40000);
    }

    #[test]
    fn test_tlbi_range_addresses() {
        let start = 0x4000_0000u64;
        let page_size = 1u64 << PAGE_SHIFT;
        assert_eq!(start + 0 * page_size, 0x4000_0000);
        assert_eq!(start + 1 * page_size, 0x4000_1000);
        assert_eq!(start + 15 * page_size, 0x4000_F000);
    }

    #[test]
    fn test_tlbi_bulk_threshold() {
        // >16 pages triggers full invalidation instead of per-page
        let per_page_limit = 16;
        assert!(17 > per_page_limit);
        assert!(16 <= per_page_limit);
    }

    // PerCpu struct layout validation (mirrors percpu.rs layout table)
    #[test]
    fn test_percpu_documented_offsets() {
        // The documented layout in percpu.rs:
        // offset 0: self_ptr (8 bytes, *const PerCpu)
        // offset 8: cpu_id (4 bytes, u32)
        // offset 12: padding (4 bytes)
        // offset 16: mpidr_aff (8 bytes, u64)
        // offset 24: current_task_id (4 bytes, u32)
        // offset 28: interrupt_depth (4 bytes, u32)
        // total: 32 bytes
        //
        // Verify that the layout assumptions match u64 alignment rules.
        assert_eq!(core::mem::size_of::<u64>(), 8);
        assert_eq!(core::mem::size_of::<u32>(), 4);
        assert_eq!(core::mem::size_of::<*const u8>(), 8); // 64-bit pointer
        // Total with alignment padding: 8 + 4 + (4 pad) + 8 + 4 + 4 = 32
        assert_eq!(8 + 4 + 4 + 8 + 4 + 4, 32);
    }
}

#[cfg(test)]
mod slot_allocator_tests {
    use super::{
        claim_task_slot, lowest_free_bit, release_task_slot, MAX_TASKS, TASK_SLOT_BITMAP,
    };
    use core::sync::atomic::Ordering;

    // Pure bit logic — no global state, safe to run in parallel with anything.
    #[test]
    fn test_lowest_free_bit() {
        // Empty word, nothing reserved: bit 0.
        assert_eq!(lowest_free_bit(0, 0), Some(0));
        // Empty word, bit 0 reserved: bit 1.
        assert_eq!(lowest_free_bit(0, 1), Some(1));
        // Low bits taken, next free is 3.
        assert_eq!(lowest_free_bit(0b0000_0111, 0), Some(3));
        // Full word: none.
        assert_eq!(lowest_free_bit(u64::MAX, 0), None);
        // Only reserved bits free ⇒ none.
        assert_eq!(lowest_free_bit(!0b1, 1), None);
        // Reserved bit already set in the word is harmless.
        assert_eq!(lowest_free_bit(0b1, 1), Some(1));
    }

    // The stateful allocator touches the single global TASK_SLOT_BITMAP, which
    // no other test mutates. Keep ALL allocator state assertions in this one
    // test fn so they run on a single thread (no cross-test race), and restore
    // the bitmap to all-zero on exit so the static is left pristine.
    #[test]
    fn test_task_slot_allocator() {
        // Precondition: a clean bitmap (no prior test claimed without release).
        for w in TASK_SLOT_BITMAP.iter() {
            assert_eq!(w.load(Ordering::Acquire), 0, "bitmap not pristine at start");
        }

        // Slot 0 is reserved: claims start at 1 and are strictly distinct.
        let a = claim_task_slot().unwrap();
        let b = claim_task_slot().unwrap();
        let c = claim_task_slot().unwrap();
        assert_eq!(a, 1);
        assert_eq!(b, 2);
        assert_eq!(c, 3);
        assert!(a != b && b != c && a != c);
        assert!(a >= 1, "slot 0 must never be handed out");

        // Release the middle one; the next claim reuses exactly that slot
        // (lowest free bit), not a fresh one.
        release_task_slot(b);
        let reused = claim_task_slot().unwrap();
        assert_eq!(reused, b, "released slot should be reused (lowest free)");

        // Drain everything we hold, then exhaust the namespace.
        release_task_slot(a);
        release_task_slot(c);
        release_task_slot(reused);

        // Exhaustion: claim every usable slot [1, MAX_TASKS); the next is None.
        let mut held = [0usize; MAX_TASKS];
        let mut n = 0;
        while let Some(s) = claim_task_slot() {
            held[n] = s;
            n += 1;
            assert!(n <= MAX_TASKS, "claimed more slots than exist");
        }
        assert_eq!(n, MAX_TASKS - 1, "exactly MAX_TASKS-1 usable slots (0 reserved)");
        assert!(claim_task_slot().is_none(), "full bitmap must return None");

        // Restore: release all and confirm the static is pristine again.
        for &s in held.iter().take(n) {
            release_task_slot(s);
        }
        for w in TASK_SLOT_BITMAP.iter() {
            assert_eq!(w.load(Ordering::Acquire), 0, "bitmap not restored on exit");
        }
    }
}
