// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Deferred reclamation of a terminating task's self-referential resources.
//!
//! A task dies in its own running context (a `SYS_EXIT` syscall, or a fault
//! taken while it is current), so its page-table root is still loaded in
//! CR3/satp/TTBR0 and its kernel stack is still in use. Those two resources —
//! plus the task slot, deferred to a later phase — cannot be freed inline
//! without the CPU pulling the floor out from under itself (the confirmed
//! triple-fault: freeing the active PML4 unmaps the address space, and the
//! next TLB miss faults on an unmapped fault handler). Everything else a dying
//! task owns (capabilities, channels, clusters, VMA frames, the heap) is still
//! reclaimed inline in the death path — only the irreducibly self-referential
//! set is deferred here.
//!
//! See [ADR-034](../docs/adr/034-deferred-task-resource-reclamation.md).
//!
//! ## Mechanism
//!
//! The death path captures `{ page-table root, kernel-stack top, task slot }`
//! by value, marks the task `Terminated`, and pushes the item onto
//! [`crate::PER_CPU_RECLAIM_QUEUE`] for its own CPU — under the queue lock
//! alone, with no hierarchy lock held (ADR-034 §3 lock discipline). It then
//! yields. Once the item is queued, any switch away from the dying task (the
//! terminal yield, or a reschedule kick, which `isr_kick` takes because a
//! purged task is not Running) moves the CPU off the dead root and stack *as
//! part of the switch* (CR3/satp reload + stack swap) before the reaper can
//! run, so the item is safe to free from then on.
//!
//! [`drain_local`] frees items in normal context (interrupts enabled, no
//! hierarchy lock held). It runs from two places on each CPU: the idle loop,
//! and the death path itself, just before the dying task pushes its own item,
//! so every death first reaps the earlier deaths on its CPU (ADR-034 §3). The
//! second caller is what keeps a CPU that never idles (a yield-spinning
//! poller is enough) from holding every later exit's root, stack and global
//! task slot: after each death at most one item, the newest, is pending.

extern crate alloc;

// Only `free_kernel_stack` (kernel-only, `cfg(not(test))`) uses Layout.
#[cfg(not(test))]
use core::alloc::Layout;

/// One deferred-reclamation work item: the self-referential resources of a
/// single terminated task that could not be freed from its own context.
///
/// `Copy` so the bounded queue can be a plain array initialized in a `const fn`
/// and `pop()` can return by value.
#[derive(Clone, Copy)]
pub struct ReclaimItem {
    /// Physical address of the task's page-table root (PML4 / satp L0 /
    /// TTBR0 L0). `0` means the task had no per-process table (a kernel
    /// task) and there is nothing to free.
    pub root_phys: u64,
    /// Top (highest address) of the task's heap-allocated kernel stack, as
    /// stored in `Task::kernel_stack_top`. `0` means there is nothing to
    /// free (`reap_process` lost the Running -> Terminated transition). No
    /// item names an idle task, so no CPU's idle stack is ever freed.
    pub kstack_top: u64,
    /// The terminated task whose scheduler slot is to be reclaimed (ADR-034
    /// Phase B). Carries the full `(slot, generation)` so the reaper frees the
    /// slot only if it still holds that exact dead task, then bumps the slot's
    /// generation so the next occupant gets a distinct `TaskId`.
    pub task_id: crate::scheduler::TaskId,
}

/// SCAFFOLDING: depth of each per-CPU deferred-reclaim queue. Tracks
/// `crate::MAX_TASKS` — not an independent guess.
/// Why: a CPU can hold at most `MAX_TASKS` Terminated-but-unreaped tasks
///      (a slot cannot be reused until reaped), so a queue this deep makes
///      overflow structurally impossible (ADR-034 §5). Cost: `MAX_TASKS` ×
///      16 B = 4 KiB/CPU, × `MAX_CPUS` = 1 MiB zero-init `.bss` fleet-wide.
/// Replace when: `MAX_TASKS` changes (keep equal), or a design ever lets a
///      CPU hold more than `MAX_TASKS` pending reclaims. See ASSUMPTIONS.md.
pub const RECLAIM_QUEUE_CAPACITY: usize = crate::MAX_TASKS;

/// Bounded per-CPU queue of pending [`ReclaimItem`]s.
///
/// LIFO is fine — reclamation order does not matter, every queued item is
/// freed. A fixed array + length avoids any heap allocation in the death path
/// (which must not allocate) and makes the structure `const`-constructible for
/// the per-CPU static array.
pub struct ReclaimQueue {
    items: [ReclaimItem; RECLAIM_QUEUE_CAPACITY],
    len: usize,
}

impl ReclaimQueue {
    /// Empty queue. `const` so [`crate::PER_CPU_RECLAIM_QUEUE`] can be a
    /// `static` initialized with `[const { IrqSpinlock::new(...) }; MAX_CPUS]`.
    pub const fn new() -> Self {
        Self {
            items: [ReclaimItem {
                root_phys: 0,
                kstack_top: 0,
                task_id: crate::scheduler::TaskId::IDLE,
            }; RECLAIM_QUEUE_CAPACITY],
            len: 0,
        }
    }

    /// Push an item. Returns `Err(item)` (never panics, never blocks) if the
    /// queue is full — structurally impossible when sized to `MAX_TASKS`, but
    /// the death path must have a non-panicking fallback (it degrades to a
    /// bounded leak, not a crash).
    pub fn push(&mut self, item: ReclaimItem) -> Result<(), ReclaimItem> {
        if self.len >= RECLAIM_QUEUE_CAPACITY {
            return Err(item);
        }
        self.items[self.len] = item;
        self.len += 1;
        Ok(())
    }

    /// Pop the most-recently-pushed item, or `None` when empty.
    pub fn pop(&mut self) -> Option<ReclaimItem> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.items[self.len])
    }

    /// Number of items currently queued (for the high-watermark trigger in
    /// ADR-034's Open Problems).
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for ReclaimQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-CPU reaper instrumentation: how often this CPU's reaper runs, and how
/// many reclaim items it has taken in and freed.
///
/// The reaper runs from the idle loop and from every death on its CPU
/// (ADR-034 §3), so after each death at most one item is pending. A
/// `pending` above 1, or a high-water above 1, means a vehicle stopped
/// running: the ADR-034 § Open Problems trigger. A last-pass tick far behind
/// the current one alone means only that the CPU neither idled nor saw a
/// death since. The BSP's one-shot `[sched]` diagnostic reports all of it.
///
/// Lock-free and outside the lock hierarchy: each CPU writes only its own
/// entry (pusher and drainer both run on that CPU with preemption off, so
/// neither can migrate mid-update), any CPU may read. Counters are `u64` so
/// no realistic uptime wraps them.
pub struct ReaperStats {
    passes: core::sync::atomic::AtomicU64,
    pushed: core::sync::atomic::AtomicU64,
    drained: core::sync::atomic::AtomicU64,
    high_water: core::sync::atomic::AtomicU64,
    last_pass_tick: core::sync::atomic::AtomicU64,
}

/// A point-in-time copy of one CPU's [`ReaperStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReaperSnapshot {
    /// `drain_local` calls on this CPU: one per idle-loop iteration and one
    /// per death.
    pub passes: u64,
    /// Items the death path pushed onto this CPU's queue.
    pub pushed: u64,
    /// Items this CPU's reaper popped and freed.
    pub drained: u64,
    /// Pushed but not yet drained (saturating: the two counters are read
    /// one after the other, not atomically together).
    pub pending: u64,
    /// The deepest the queue has been, measured right after a push.
    pub high_water: u64,
    /// `Timer::get_ticks()` at the most recent pass (0 = never ran). Read
    /// against the current tick, it says how long the reaper has been
    /// starved: a CPU that never idles stops advancing it.
    pub last_pass_tick: u64,
}

impl ReaperStats {
    /// All counters zero. `const` for the per-CPU static array.
    pub const fn new() -> Self {
        use core::sync::atomic::AtomicU64;
        Self {
            passes: AtomicU64::new(0),
            pushed: AtomicU64::new(0),
            drained: AtomicU64::new(0),
            high_water: AtomicU64::new(0),
            last_pass_tick: AtomicU64::new(0),
        }
    }

    /// One reaper pass (a `drain_local` call), whether or not it found
    /// work; `now_tick` is `Timer::get_ticks()` at the pass.
    pub fn note_pass(&self, now_tick: u64) {
        use core::sync::atomic::Ordering;
        self.passes.fetch_add(1, Ordering::Relaxed);
        self.last_pass_tick.store(now_tick, Ordering::Relaxed);
    }

    /// One item pushed; `queue_len` is the queue's length right after the push.
    pub fn note_push(&self, queue_len: usize) {
        use core::sync::atomic::Ordering;
        self.pushed.fetch_add(1, Ordering::Relaxed);
        self.high_water.fetch_max(queue_len as u64, Ordering::Relaxed);
    }

    /// One item popped and freed by the reaper.
    pub fn note_drained(&self) {
        self.drained.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }

    /// Read every counter. Relaxed loads: this is a diagnostic, and
    /// `pending` saturates rather than underflowing if a drain lands
    /// between the two reads.
    pub fn snapshot(&self) -> ReaperSnapshot {
        use core::sync::atomic::Ordering;
        let pushed = self.pushed.load(Ordering::Relaxed);
        let drained = self.drained.load(Ordering::Relaxed);
        ReaperSnapshot {
            passes: self.passes.load(Ordering::Relaxed),
            pushed,
            drained,
            pending: pushed.saturating_sub(drained),
            high_water: self.high_water.load(Ordering::Relaxed),
            last_pass_tick: self.last_pass_tick.load(Ordering::Relaxed),
        }
    }
}

impl Default for ReaperStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Drain this CPU's reclaim queue, freeing each item's page-table root +
/// intermediates, kernel stack and scheduler slot. Two callers, both in
/// normal context (interrupts enabled, no hierarchy lock held): the per-CPU
/// idle loop (`microkernel_loop` and the AP idle loops), and the death path
/// (`reap::reap_process`), just before the dying task pushes its own item
/// (ADR-034 §3).
///
/// Lock discipline (ADR-034 §3): pop under the queue lock **alone**, release
/// it, then take `FRAME_ALLOCATOR(8)` for the frame frees — never nested. The
/// kernel-stack free goes through the global allocator (a distinct lock),
/// taken only after `FRAME_ALLOCATOR` is released. The slot free takes the
/// local `SCHEDULER(1)` last, also un-nested with the others.
///
/// The slot lives in *this* CPU's scheduler: the dying task enqueued to its
/// own CPU's queue, and a Terminated+purged task cannot migrate, so the slot
/// is local to the reaper. No foreign-`SCHEDULER` acquisition (ADR-034 §3).
///
/// Each item runs with preemption disabled on this CPU ([`drain_one`]), so
/// the drain is correct whatever its caller: a caller that is an ordinary
/// task can be neither switched away nor migrated between popping an item
/// from this CPU's queue and freeing its slot in this CPU's scheduler. A
/// migration there would make `reap_slot` run against another CPU's
/// scheduler, miss, and leave the slot's `TASK_SLOT_BITMAP` bit set for good.
///
/// Bounded: at most `RECLAIM_QUEUE_CAPACITY` items per call, a counted loop.
/// The queue can grow during a call only between items, while preemption is
/// back on and another task on this CPU can run and die (the idle-loop
/// caller); the bound holds regardless, and that task's own death drains
/// what this call left.
#[cfg(not(test))]
pub fn drain_local() {
    crate::local_reaper_stats().note_pass(crate::scheduler::Timer::get_ticks());
    for _ in 0..RECLAIM_QUEUE_CAPACITY {
        crate::preempt_disable();
        let drained = drain_one();
        crate::preempt_enable();
        if !drained {
            break;
        }
    }
}

/// Host-test stub: there are no per-CPU queues or frame allocator on the
/// host, and the death path that calls this is exercised under QEMU.
#[cfg(test)]
pub fn drain_local() {}

/// Pop one item from this CPU's queue and free it; `false` if the queue was
/// empty. The caller ([`drain_local`]) holds preemption off across the call,
/// so every per-CPU lookup below resolves to the same CPU.
#[cfg(not(test))]
fn drain_one() -> bool {
    // Pop under the queue lock alone; the guard is dropped at the end of
    // this block, before FRAME_ALLOCATOR is acquired below.
    let item = {
        let mut queue = crate::local_reclaim_queue().lock();
        match queue.pop() {
            Some(item) => item,
            None => return false,
        }
    };
    crate::local_reaper_stats().note_drained();

    // Free the page-table root + intermediate frames. The owning task has
    // yielded off this root (it is no CPU's active CR3/satp/TTBR0), so the
    // active-root guard inside `reclaim_process_page_tables` is pure
    // defense-in-depth here.
    if item.root_phys != 0 {
        let mut frame_alloc = crate::FRAME_ALLOCATOR.lock();
        crate::memory::paging::reclaim_process_page_tables(item.root_phys, &mut frame_alloc);
    }

    // Free the kernel stack the task stood on (FRAME_ALLOCATOR released).
    if item.kstack_top != 0 {
        free_kernel_stack(item.kstack_top);
    }

    // Reclaim the scheduler slot (ADR-034 Phase B) and bump the slot's
    // generation so the next occupant gets a distinct TaskId. Both happen
    // under the local SCHEDULER lock so no create on this CPU can grab the
    // freed slot with the stale generation in between. `reap_slot`
    // validates the slot still holds that exact Terminated task, so a
    // double-drain or a racing reuse is a no-op rather than a corruption.
    if !item.task_id.is_idle() {
        let reaped = {
            let mut sched_guard = crate::local_scheduler().lock();
            if let Some(sched) = sched_guard.as_mut() {
                if sched.reap_slot(item.task_id) {
                    crate::bump_task_generation(item.task_id.slot());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        // Release the GLOBAL slot bit only after a successful reap+bump, and
        // only then — a false `reaped` means the slot already holds a
        // different live task (racing reuse / double-drain) and its bit must
        // NOT be cleared. Releasing after the bump is what lets the next
        // claimer of this slot observe the new generation (this release is
        // the synchronizes-with edge for the claimer's acquire load). Done
        // with the SCHEDULER lock dropped: the bitmap is an independent
        // lock-free domain (ADR-034 Residual Risk closure).
        //
        // The slot's `TASK_CPU_MAP` entry is cleared first. Left set, it
        // names this CPU for a slot no task holds: `tasks_per_cpu` counts
        // it, so spawn-time placement sees this CPU as fuller by one for
        // every task that ever died here, and a wake of a stale id takes
        // this scheduler's lock to find nothing. Before the release, not
        // after: once the bit is free a spawn on any CPU can claim the slot
        // and write its own entry, which a later clear would erase.
        if reaped {
            crate::set_task_cpu(item.task_id.slot(), crate::TASK_CPU_NONE);
            crate::release_task_slot(item.task_id.slot() as usize);
        }
    }
    true
}

/// Free a heap-allocated kernel stack given its top address.
///
/// The stack was allocated by `loader::allocate_kernel_stack` (from
/// `loader::build_process`) via the global allocator with
/// `Layout::from_size_align(KERNEL_STACK_SIZE, 16)`, and
/// `kernel_stack_top == base + KERNEL_STACK_SIZE`, so the base pointer handed
/// back to `dealloc` is exactly `kstack_top - KERNEL_STACK_SIZE`.
///
/// Three callers, each of which establishes that no CPU is on the stack
/// and that it is freed once: [`drain_one`] for a task that ran and died,
/// `reap::discard_created_process` for a task that never ran, and
/// `loader::discard_built_process` for a stack no task was ever given.
#[cfg(not(test))]
pub(crate) fn free_kernel_stack(kstack_top: u64) {
    let base = (kstack_top - crate::loader::KERNEL_STACK_SIZE as u64) as *mut u8;
    // `KERNEL_STACK_SIZE` is non-zero and `16` is a power of two, so this
    // never errors; match rather than `unwrap()` (banned in kernel code) and
    // skip the free on the impossible error (a bounded leak, not a panic).
    if let Ok(layout) = Layout::from_size_align(crate::loader::KERNEL_STACK_SIZE, 16) {
        // SAFETY: `base` is the exact pointer `alloc(layout)` returned in
        // `loader::allocate_kernel_stack` for this task, from
        // `loader::build_process` (kstack_top = base + KERNEL_STACK_SIZE,
        // same layout). No CPU's RSP/SP is within the region and no live
        // reference remains, by one of three routes. Built, never placed:
        // `discard_built_process` consumes the `BuiltProcess` by value,
        // and that value is the only holder of the address until
        // `place_task` hands it to a task, so no task was dispatched onto
        // the stack and the free cannot repeat. Reaper: the owning task
        // is `Terminated` and has executed its terminal
        // `yield_save_and_switch`, and is never rescheduled; freed exactly
        // once because the item is enqueued only by the winner of the
        // `Running -> Terminated` transition (ADR-034 §3 enqueue-once).
        // Discard: `Scheduler::discard_created` returned the task, which it
        // does only for a task still `Created`, a state no scheduling
        // decision selects, so the task was never dispatched onto this
        // stack; freed exactly once because the removal took the task out
        // of its slot under the scheduler lock, so a second discard finds
        // nothing.
        unsafe { alloc::alloc::dealloc(base, layout) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reaper_stats_start_at_zero() {
        assert_eq!(ReaperStats::new().snapshot(), ReaperSnapshot::default());
    }

    #[test]
    fn reaper_stats_pending_is_pushed_minus_drained() {
        let s = ReaperStats::new();
        s.note_push(1);
        s.note_push(2);
        s.note_push(3);
        s.note_drained();
        let snap = s.snapshot();
        assert_eq!((snap.pushed, snap.drained, snap.pending), (3, 1, 2));
    }

    #[test]
    fn reaper_stats_high_water_keeps_the_maximum() {
        let s = ReaperStats::new();
        s.note_push(1);
        s.note_push(4);
        s.note_drained();
        s.note_drained();
        s.note_push(3);
        assert_eq!(s.snapshot().high_water, 4);
    }

    #[test]
    fn reaper_stats_pending_saturates_instead_of_underflowing() {
        // A drain counted before its push is read (the two loads are not
        // one atomic read) must not wrap to u64::MAX.
        let s = ReaperStats::new();
        s.note_drained();
        assert_eq!(s.snapshot().pending, 0);
    }

    #[test]
    fn reaper_stats_passes_count_every_call_and_keep_the_last_tick() {
        let s = ReaperStats::new();
        for tick in [10, 20, 30, 40, 50] {
            s.note_pass(tick);
        }
        let snap = s.snapshot();
        assert_eq!((snap.passes, snap.last_pass_tick), (5, 50));
    }
}
