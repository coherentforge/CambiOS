// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Task and process definitions for the microkernel scheduler
//!
//! Defines task state, context, and lifecycle for verification-ready scheduling.

use core::fmt;
use crate::ipc::ProcessId;

/// Task identity: a global slot index packed with a reuse generation.
///
/// Layout mirrors [`crate::ipc::ProcessId`]: slot in the low 32 bits,
/// generation in the high 32 bits of a `u64`. The slot is a *global*
/// namespace (the same index on any CPU refers to the same logical task —
/// migration preserves it, see `Scheduler::accept_task`), tracked by the
/// global `TASK_CPU_MAP` / `TASK_GENERATION` arrays in `lib.rs`. The
/// generation is bumped only when a dead task's slot is reclaimed (ADR-034
/// Phase B), so a stale `TaskId` whose slot was reused is detectable by a
/// generation mismatch rather than silently resolving to the new occupant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(u64);

impl TaskId {
    /// The idle task — slot 0, generation 0. Slot 0 is never reclaimed
    /// (the idle task is immutable per the scheduler invariants), so its
    /// generation is always 0.
    pub const IDLE: TaskId = TaskId::new(0, 0);

    /// Construct from a slot index and reuse generation.
    #[inline]
    pub const fn new(slot: u32, generation: u32) -> Self {
        TaskId((slot as u64) | ((generation as u64) << 32))
    }

    /// Slot index — the array index into per-CPU `tasks[]`, `TASK_CPU_MAP`,
    /// and `TASK_GENERATION`.
    #[inline]
    pub const fn slot(&self) -> u32 {
        self.0 as u32
    }

    /// Reuse generation (incremented on slot reclaim).
    #[inline]
    pub const fn generation(&self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Raw packed `u64` — the wire form crossing the syscall boundary
    /// (spawn returns it, wait_task takes it).
    #[inline]
    pub const fn as_raw(&self) -> u64 {
        self.0
    }

    /// Reconstruct from the raw packed `u64` (syscall boundary).
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        TaskId(raw)
    }

    /// Whether this is the idle task (slot 0). Idle-task guards are
    /// slot-based: slot 0 is the idle task on every CPU.
    #[inline]
    pub const fn is_idle(&self) -> bool {
        self.slot() == 0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Task({}:{})", self.slot(), self.generation())
    }
}

/// SCAFFOLDING: retained recently-exited tasks for `SYS_WAIT_TASK` (ADR-034
/// Phase B). Mirrors `RECENT_EXITS_RING_SIZE = 64`.
/// Why: a parent reads a child's exit code by `(slot, generation)` *after* the
///      reaper freed the slot, so the code must outlive it. 64 covers a parent
///      waking within 64 subsequent exits (shell-waits-on-a-game resolves in
///      one); a slower waiter ages out to a typed not-found (ADR-034 Residual
///      Risks), never a wrong code (generation-keyed). Cost ≈ 1.5 KiB `.bss`.
/// Replace when: a workload routinely has >64 exits between a child's exit and
///      its parent's wait (a supervisor reaping a burst); size to its fan-out.
pub const TASK_EXIT_RING_SIZE: usize = 64;

/// One latched task exit: enough for `SYS_WAIT_TASK` to return the code and
/// authorize the caller after the task's slot is gone.
#[derive(Clone, Copy)]
struct TaskExit {
    slot: u32,
    generation: u32,
    exit_code: i32,
    /// Parent at exit time — only this task may collect the code.
    parent: Option<TaskId>,
}

/// Bounded ring of recently-exited tasks' statuses (ADR-034 Phase B).
///
/// Mirrors `RecentExitsRing` (which retains a dead *process*'s Principal):
/// `record` latches a task's `(slot, generation, exit_code, parent)` during
/// its exit — before the reaper frees the slot or bumps the generation — and
/// `lookup` returns the code keyed by the exact `(slot, generation)`. A stale
/// `TaskId` whose slot was reused mismatches the generation and gets `None`
/// (not the new occupant's code); a waiter slower than the ring's wrap also
/// gets `None` (typed not-found, the documented age-out contract).
pub struct TaskExitRing {
    entries: [Option<TaskExit>; TASK_EXIT_RING_SIZE],
    write_idx: usize,
}

impl Default for TaskExitRing {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskExitRing {
    /// Empty ring. `const` so the global static can be initialized directly.
    pub const fn new() -> Self {
        Self {
            entries: [None; TASK_EXIT_RING_SIZE],
            write_idx: 0,
        }
    }

    /// Latch a task's exit. Overwrites the oldest entry on wrap.
    pub fn record(&mut self, task_id: TaskId, exit_code: i32, parent: Option<TaskId>) {
        self.entries[self.write_idx] = Some(TaskExit {
            slot: task_id.slot(),
            generation: task_id.generation(),
            exit_code,
            parent,
        });
        self.write_idx = (self.write_idx + 1) % TASK_EXIT_RING_SIZE;
    }

    /// Look up an exit by exact `(slot, generation)`. Returns
    /// `(exit_code, parent)`, or `None` if not recorded / aged out / a
    /// generation mismatch (slot reused by a different task).
    pub fn lookup(&self, task_id: TaskId) -> Option<(i32, Option<TaskId>)> {
        for entry in self.entries.iter().flatten() {
            if entry.slot == task_id.slot() && entry.generation == task_id.generation() {
                return Some((entry.exit_code, entry.parent));
            }
        }
        None
    }
}

/// Task state machine
/// TUNING: ticks a task runs before the timer rotates it — 10 ticks is
/// 100 ms at the 100 Hz timer. Trades context-switch overhead against
/// latency for a Ready task behind a CPU-bound one.
pub const DEFAULT_TIME_SLICE_TICKS: u32 = 10;

/// ARCHITECTURAL: the idle task gets one tick. Idle is the absence of
/// work, not a competitor for the CPU: a Ready task that lands on an
/// idle CPU without a reschedule kick (the kick is declined while the
/// idle loop holds a plain spinlock) must be picked up at the very next
/// tick, not after a full quantum. With the default slice that wait was
/// up to 100 ms per lost kick (Dell 3630, 2026-10-29).
pub const IDLE_TIME_SLICE_TICKS: u32 = 1;

/// The quantum a freshly created task starts with, by priority.
const fn slice_for(priority: Priority) -> u32 {
    if priority.0 == Priority::IDLE.0 {
        IDLE_TIME_SLICE_TICKS
    } else {
        DEFAULT_TIME_SLICE_TICKS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Created by spawn and not yet admitted (ADR-018 § 5). The task
    /// holds its slot and its kernel stack but is in no ready queue, is
    /// not counted runnable, and no scheduler decision selects it; it
    /// can be neither woken, blocked nor migrated. It leaves this state
    /// in one of two ways: `Scheduler::admit` makes it `Ready` once its
    /// process has its Principal and grants, or
    /// `Scheduler::discard_created` removes it.
    Created,
    /// Task is ready to run
    Ready,
    /// Task is currently running on CPU
    Running,
    /// Task is blocked, and on what. The reason is part of the state, so
    /// a Blocked task without a reason, or a reason on a task that is not
    /// Blocked, cannot be written down.
    Blocked(BlockReason),
    /// Task has finished, waiting cleanup
    Terminated,
}

impl fmt::Display for TaskState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TaskState::Created => write!(f, "Created"),
            TaskState::Ready => write!(f, "Ready"),
            TaskState::Running => write!(f, "Running"),
            TaskState::Blocked(reason) => write!(f, "Blocked({})", reason),
            TaskState::Terminated => write!(f, "Terminated"),
        }
    }
}

impl TaskState {
    /// The task state machine: whether a task in `self` may move to
    /// `next`. This is the whole table. [`Task::transition_to`] is the
    /// only code that writes a task's state after construction, and it
    /// asks here first, so a transition this function refuses does not
    /// happen.
    pub fn can_transition_to(&self, next: TaskState) -> bool {
        match (self, next) {
            // Created → Ready (admitted, ADR-018 § 5). The only way out
            // of Created that leaves a task: a discarded one is removed,
            // not moved to another state. Nothing transitions into
            // Created; a task is constructed in it.
            (TaskState::Created, TaskState::Ready) => true,
            (TaskState::Created, _) => false,
            (_, TaskState::Created) => false,
            // Ready → Running (selected by scheduler)
            (TaskState::Ready, TaskState::Running) => true,
            // Running → Ready (preempted or yields)
            (TaskState::Running, TaskState::Ready) => true,
            // Running → Blocked (waits for event)
            (TaskState::Running, TaskState::Blocked(_)) => true,
            // Ready → Blocked. A task that is not on a CPU can be blocked
            // by someone else: `block_task` accepts a Ready task, and
            // `arm_quiesce` parks a Ready peer so it cannot be scheduled
            // while its channel is unmapped (ADR-007 § Divergence 8).
            (TaskState::Ready, TaskState::Blocked(_)) => true,
            // Blocked → Ready (event occurred)
            (TaskState::Blocked(_), TaskState::Ready) => true,
            // Running/Ready → Terminated (task exits)
            (TaskState::Running, TaskState::Terminated) => true,
            (TaskState::Ready, TaskState::Terminated) => true,
            (TaskState::Blocked(_), TaskState::Terminated) => true,
            // No transitions from Terminated
            (TaskState::Terminated, _) => false,
            // Invalid transitions: a state to itself (Ready → Ready,
            // Running → Running, one block reason to another) and
            // Blocked → Running, which skips the ready queue.
            _ => false,
        }
    }
}

/// A state change [`Task::transition_to`] refused: the table in
/// [`TaskState::can_transition_to`] has no `from` → `to`. The task's
/// state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionRefused {
    pub from: TaskState,
    pub to: TaskState,
}

impl fmt::Display for TransitionRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no task-state transition {} -> {}", self.from, self.to)
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many transitions `Task::transition_to` has refused on this
    /// thread. Test builds only. The scheduler model test reads it to
    /// assert that every transition the scheduler attempted over a long
    /// random run was one the table permits.
    pub(crate) static REFUSED_TRANSITIONS: core::cell::Cell<u64> =
        const { core::cell::Cell::new(0) };
}

/// Task priority level (higher = more important)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(pub u8);

impl Priority {
    pub const IDLE: Priority = Priority(0);
    pub const LOW: Priority = Priority(64);
    pub const NORMAL: Priority = Priority(128);
    pub const HIGH: Priority = Priority(192);
    pub const CRITICAL: Priority = Priority(255);
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.0 {
            0 => write!(f, "Idle"),
            64 => write!(f, "Low"),
            128 => write!(f, "Normal"),
            192 => write!(f, "High"),
            255 => write!(f, "Critical"),
            p => write!(f, "Priority({})", p),
        }
    }
}

/// Whether the load balancer may move a task to another CPU.
///
/// A task starts `Migratable`. `handle_wait_irq` makes it `Pinned` when it
/// registers the task as a device IRQ's handler and routes that IRQ to the
/// CPU the task is on: the interrupt's wake is then a same-CPU wake. Nothing
/// returns a task to `Migratable`; a driver holds its IRQ for its lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuAffinity {
    /// The balancer may move the task, subject to the other refusals in
    /// `Scheduler::migration_refusal`.
    Migratable,
    /// The task stays on its `home_cpu` (ADR-001 § Task Migration).
    Pinned,
}

/// Whether a task must stay on its CPU because the timer preempted it in
/// kernel mode (ADR-001 § Task Migration).
///
/// Kernel code reads per-CPU state (which scheduler is local, which
/// preempt counter is this CPU's) and then uses it. A task the timer
/// switched away from between such a read and its use has a value on its
/// stack that is wrong on any other CPU, so it does not migrate until it
/// has been back in user mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelHold {
    /// Not preempted in kernel mode since it was last in user mode.
    Clear,
    /// The timer switched away from the task while it ran kernel code.
    /// Released when the kernel next sees the task arrive from user mode:
    /// its next syscall entry, or a timer tick that interrupts it there.
    Held,
}

/// Which privilege level a timer interrupt arrived in, as the
/// architecture read it from the frame the interrupt saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupted {
    /// The interrupted code was a program (ring 3, EL0, U-mode).
    User,
    /// The interrupted code was the kernel.
    Kernel,
}

/// Reason why a task is blocked
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// Waiting for an IPC message on endpoint
    MessageWait(u32),
    /// Waiting for I/O event
    IoWait(u32),
    /// Waiting for timer expiration
    TimerWait(u64),
    /// Waiting for a specific child task to exit (ADR-034 Phase B). Carries
    /// the awaited child's slot so a child's exit wakes only the parent
    /// actually waiting on *it*, not a parent waiting on a different child
    /// (the spurious-sibling-wake the unpayloaded variant allowed).
    ChildWait(u32),
    /// Waiting for policy service to respond to a syscall query
    PolicyWait(u64),
    /// Parked by the per-channel quiesce protocol (ADR-027 Phase 1). The
    /// kernel armed quiesce on this task because it is the peer of a
    /// channel transitioning from Active to Revoking. The task is held
    /// here until the kernel completes teardown (unmap + TLB shootdown +
    /// frame free) and explicitly wakes it. Wake path: `wake_task` from
    /// the syscall handler that called `complete_teardown`. Carries the
    /// channel id (raw u64) for diagnostics + cooperative-ack matching
    /// from `SYS_CHANNEL_QUIESCE_ACK`.
    ChannelQuiesceWait(u64),
}

impl fmt::Display for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            BlockReason::MessageWait(ep) => write!(f, "MessageWait({})", ep),
            BlockReason::IoWait(fd) => write!(f, "IoWait({})", fd),
            BlockReason::TimerWait(ms) => write!(f, "TimerWait({}ms)", ms),
            BlockReason::ChildWait(slot) => write!(f, "ChildWait(slot {})", slot),
            BlockReason::PolicyWait(qid) => write!(f, "PolicyWait({})", qid),
            BlockReason::ChannelQuiesceWait(id) => write!(f, "ChannelQuiesceWait({})", id),
        }
    }
}

/// A kernel stack, by its bounds: one `KERNEL_STACK_SIZE` kernel-heap
/// allocation, `base .. top`.
///
/// Every stack the scheduler records is one of these, each CPU's idle
/// task's included (ADR-001 § Task Migration): there is one source, so the
/// bounds are always `top - KERNEL_STACK_SIZE .. top`, the layout
/// `loader::allocate_kernel_stack` allocates and `reaper::free_kernel_stack`
/// frees.
///
/// # Invariants (for formal verification)
///
/// - `base < top`, `top - base == KERNEL_STACK_SIZE`, `top % 16 == 0`,
///   `base != 0`. The fields are private and [`KernelStack::from_top`] is
///   the only constructor, so no value breaks them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelStack {
    base: u64,
    top: u64,
}

impl KernelStack {
    /// The stack whose allocation ends at `top`.
    ///
    /// `None` when no `KERNEL_STACK_SIZE` allocation aligned to 16 bytes
    /// could end there: `top` unaligned, or `top - KERNEL_STACK_SIZE`
    /// underflowing or reaching address 0.
    pub fn from_top(top: u64) -> Option<Self> {
        if !top.is_multiple_of(16) {
            return None;
        }
        let base = top.checked_sub(crate::loader::KERNEL_STACK_SIZE as u64)?;
        if base == 0 {
            return None;
        }
        Some(KernelStack { base, top })
    }

    /// Lowest address of the stack (the allocation's start).
    pub fn base(&self) -> u64 {
        self.base
    }

    /// One past the highest address of the stack (the allocation's end),
    /// where an empty stack's pointer sits.
    pub fn top(&self) -> u64 {
        self.top
    }

    /// Whether `addr` lies in the stack: `base <= addr < top`.
    pub fn contains(&self, addr: u64) -> bool {
        self.base <= addr && addr < self.top
    }
}

/// Task metadata and state.
///
/// # Invariants (for formal verification)
///
/// - If `state == Running`, this task is `current_task` on exactly one CPU.
/// - A task has a block reason exactly when it is Blocked: the reason is
///   the payload of `TaskState::Blocked`, not a separate field.
/// - `in_ready_queue == true` iff the task's ID is present in a scheduler VecDeque.
/// - `kernel_stack_top` is the top of a [`KernelStack`] for every task the
///   kernel runs, each CPU's idle task included (its idle stack). Only
///   host-test fixtures built with `Task::new` carry 0.
/// - `page_table_root == 0` means the task uses the kernel page table (no per-process table).
/// - `saved_sp == 0` means the task is currently executing (no saved context).
/// - `saved_sp != 0` points to a valid `SavedContext` on this task's kernel stack.
/// - `home_cpu` matches the CPU index whose scheduler owns this task.
/// - `id.0 < MAX_TASKS` always (enforced by scheduler slot allocation).
/// - Terminated tasks are never re-enqueued or rescheduled.
/// - `state` changes only through [`Task::transition_to`], which permits
///   exactly the transitions in [`TaskState::can_transition_to`].
#[derive(Clone)]
pub struct Task {
    pub id: TaskId,
    /// Private: read with [`Task::state`], written only by
    /// [`Task::transition_to`], so every change of state is checked
    /// against the transition table.
    state: TaskState,
    pub priority: Priority,
    /// Time slice in timer ticks (for round-robin)
    pub time_slice: u32,
    /// Remaining time in current slice
    pub time_remaining: u32,
    /// Number of times scheduled
    pub schedule_count: u64,
    /// Stack pointer at which this task's `SavedContext` sits on its kernel
    /// stack: where the next switch onto the task resumes. 0 = the task is
    /// currently running (no saved state yet).
    pub saved_sp: u64,
    /// Top of the task's kernel stack, a [`KernelStack`] (0 only in
    /// host-test fixtures built with `Task::new`).
    pub kernel_stack_top: u64,
    /// Owning process. None = kernel task.
    pub process_id: Option<ProcessId>,
    /// Physical address of the root page table of the owning process's
    /// address space (cached from its `ProcessDescriptor`): what the
    /// architecture loads into CR3, TTBR0_EL1 or satp on a switch onto
    /// this task. 0 = kernel page table.
    pub page_table_root: u64,
    /// Logical CPU index that currently owns this task (0 = BSP).
    pub home_cpu: u16,
    /// Whether the load balancer may move this task off `home_cpu`.
    pub affinity: CpuAffinity,
    /// Whether the timer preempted this task in kernel mode and it has not
    /// been back in user mode since. Refused by
    /// `Scheduler::migration_refusal` while `Held`.
    pub kernel_hold: KernelHold,
    /// If true, this task is currently in a ready queue. Prevents duplicate enqueuing.
    pub in_ready_queue: bool,
    /// Parent task that will be woken when this task exits (set by Spawn syscall).
    pub parent_task: Option<TaskId>,
    /// Exit code stored when the task terminates (for WaitTask to collect).
    pub exit_code: u32,
    /// Pending channel-quiesce hint set by `Scheduler::arm_quiesce`
    /// (ADR-027 Phase 1). `Some(channel_id_raw)` means the kernel has
    /// marked a channel `Revoking` and this task is the peer to be
    /// quiesced before unmap. The portable scheduler entry points
    /// (`isr_tick_and_schedule`, `voluntary_yield`) check this on the
    /// current task at every yield/preempt and, if set on a `Running`
    /// task, transition it to `Blocked(ChannelQuiesceWait(id))` before
    /// picking the next task. Cleared by the hook on park, or by
    /// `arm_quiesce` itself when the task is `Ready` (parked
    /// immediately) or already non-runnable. Defensively reset to
    /// `None` in every constructor.
    pub pending_quiesce_channel: Option<u64>,
}

impl Task {
    /// Create a task record with no saved context and no kernel stack
    /// (`kernel_stack_top == 0`). **Test-only fixture**: every task the
    /// kernel runs has a [`KernelStack`] and is built with
    /// [`Task::new_with_stack`], each CPU's idle task included.
    #[cfg(test)]
    pub fn new(id: TaskId, priority: Priority) -> Self {
        Task {
            id,
            state: TaskState::Ready,
            priority,
            time_slice: slice_for(priority),
            time_remaining: slice_for(priority),
            schedule_count: 0,
            saved_sp: 0,
            kernel_stack_top: 0,
            process_id: None,
            page_table_root: 0,
            home_cpu: 0,
            affinity: CpuAffinity::Migratable,
            kernel_hold: KernelHold::Clear,
            in_ready_queue: false,
            parent_task: None,
            exit_code: 0,
            pending_quiesce_channel: None,
        }
    }

    /// Create a task whose kernel stack already holds its first
    /// `SavedContext`. `saved_sp` is where that frame sits; the entry point
    /// and the user stack pointer are fields of the frame, which the caller
    /// built, and the task record does not repeat them.
    ///
    /// The task starts `Created`, not `Ready`: this is the constructor
    /// behind every spawned task, and a spawned task may not run until
    /// its process has its identity (ADR-018 § 5).
    pub fn new_with_stack(
        id: TaskId,
        saved_sp: u64,
        kernel_stack_top: u64,
        priority: Priority,
    ) -> Self {
        Task {
            id,
            state: TaskState::Created,
            priority,
            time_slice: slice_for(priority),
            time_remaining: slice_for(priority),
            schedule_count: 0,
            saved_sp,
            kernel_stack_top,
            process_id: None,
            page_table_root: 0,
            home_cpu: 0,
            affinity: CpuAffinity::Migratable,
            kernel_hold: KernelHold::Clear,
            in_ready_queue: false,
            parent_task: None,
            exit_code: 0,
            pending_quiesce_channel: None,
        }
    }

    /// The task's current state.
    pub fn state(&self) -> TaskState {
        self.state
    }

    /// Move the task to `next`, if the state machine permits it from the
    /// state the task is in ([`TaskState::can_transition_to`]). This is
    /// the one write of a task's state after construction. A refused
    /// transition changes nothing and says what was asked.
    ///
    /// It checks the state machine only. What goes with a state (the
    /// ready-queue entry, `runnable_count`, the time slice) is the
    /// scheduler's to keep in step, in the method that calls this.
    pub fn transition_to(&mut self, next: TaskState) -> Result<(), TransitionRefused> {
        if !self.state.can_transition_to(next) {
            #[cfg(test)]
            REFUSED_TRANSITIONS.with(|n| n.set(n.get() + 1));
            return Err(TransitionRefused { from: self.state, to: next });
        }
        self.state = next;
        Ok(())
    }

    /// What the task is blocked on, or `None` if it is not Blocked.
    pub fn block_reason(&self) -> Option<BlockReason> {
        match self.state {
            TaskState::Blocked(reason) => Some(reason),
            TaskState::Created
            | TaskState::Ready
            | TaskState::Running
            | TaskState::Terminated => None,
        }
    }

    /// Whether the task is Blocked, on any reason.
    pub fn is_blocked(&self) -> bool {
        self.block_reason().is_some()
    }

    /// Handle a timer tick for this task
    pub fn tick(&mut self) {
        if self.state == TaskState::Running && self.time_remaining > 0 {
            self.time_remaining -= 1;
        }
    }

    /// Check if time slice is exhausted
    pub fn time_slice_expired(&self) -> bool {
        self.state == TaskState::Running && self.time_remaining == 0
    }

    /// Reset time slice
    pub fn reset_time_slice(&mut self) {
        self.time_remaining = self.time_slice;
    }
}

/// Task scheduling error
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleError {
    NoReadyTasks,
    InvalidTaskState,
    TaskNotFound,
    InvalidTransition,
    /// A caller-claimed task slot was already occupied by a live task.
    ///
    /// A "should never happen" state under the global slot allocator: the
    /// reaper releases a slot's global bit only AFTER clearing the local
    /// `tasks[slot]` entry, so a claimed-free bit implies an empty local slot.
    /// Kept distinct from `NoReadyTasks` (exhaustion) so the spawn path can fail
    /// SAFE — the caller must NOT release the global bit, because the slot is in
    /// use and its bit must stay set to match the occupant. Releasing it would
    /// hand a live slot to another CPU (duplicate `(slot, generation)`).
    SlotOccupied,
    /// The task is the one its CPU switched away from at its last switch
    /// decision (`Scheduler::leaving`): that CPU may still be running on the
    /// task's kernel stack, and leaves it only after the scheduler lock
    /// drops. Migration refuses it until that CPU next enters the scheduler
    /// (ADR-001 § Task Migration). A caller may try again later.
    StillOnCpu,
    /// The timer preempted the task in kernel mode and it has not been
    /// back in user mode since (`Task::kernel_hold`). Kernel code it was
    /// running may hold a per-CPU value on its stack, so migration refuses
    /// it (ADR-001 § Task Migration). A caller may try again later.
    PreemptedInKernel,
    /// The calling CPU has no scheduler installed (boot, before its
    /// `Scheduler::init`), so there is no task to block. Returned by
    /// `BlockingHold::block_task`.
    NoScheduler,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ScheduleError::NoReadyTasks => write!(f, "No ready tasks available"),
            ScheduleError::InvalidTaskState => write!(f, "Task in invalid state"),
            ScheduleError::TaskNotFound => write!(f, "Task not found"),
            ScheduleError::InvalidTransition => write!(f, "Invalid state transition"),
            ScheduleError::SlotOccupied => write!(f, "Task slot already occupied"),
            ScheduleError::StillOnCpu => write!(f, "Task's kernel stack may still be in use by its CPU"),
            ScheduleError::PreemptedInKernel => write!(f, "Task was preempted in kernel mode and has not returned to user mode"),
            ScheduleError::NoScheduler => write!(f, "No scheduler installed on this CPU"),
        }
    }
}
