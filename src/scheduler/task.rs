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

/// CPU context for a task (register state)
///
/// Stores saved registers for context switching.
/// Architecture-specific: each target defines the register set, but all
/// targets provide `new(entry_point, stack_pointer)` and `verify_integrity()`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
#[cfg(target_arch = "x86_64")]
pub struct CpuContext {
    /// General purpose registers
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// Instruction pointer
    pub rip: u64,
    /// Stack pointer
    pub rsp: u64,
    /// Flags register
    pub rflags: u64,
}

/// CPU context for a task (AArch64 register state)
///
/// Stores callee-saved registers (x19-x30), SP, PC (ELR_EL1), and PSTATE
/// (SPSR_EL1). Caller-saved registers (x0-x18) are not preserved across
/// voluntary context switches (they are saved/restored by the ISR path in
/// SavedContext instead).
///
/// ## Register layout (offsets for assembly)
/// ```text
/// x19=0, x20=8, x21=16, x22=24, x23=32, x24=40, x25=48, x26=56,
/// x27=64, x28=72, x29(fp)=80, x30(lr)=88, sp=96, pc=104, pstate=112
/// ```
#[derive(Debug, Clone, Copy)]
#[repr(C)]
#[cfg(target_arch = "aarch64")]
pub struct CpuContext {
    /// Callee-saved general purpose registers
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    /// Frame pointer (x29)
    pub x29: u64,
    /// Link register (x30) — return address
    pub x30: u64,
    /// Stack pointer
    pub sp: u64,
    /// Program counter (ELR_EL1 on exception entry)
    pub pc: u64,
    /// Processor state (SPSR_EL1 on exception entry)
    pub pstate: u64,
}

#[cfg(target_arch = "x86_64")]
impl CpuContext {
    /// Create a new task context for given entry point and stack
    pub fn new(entry_point: u64, stack_pointer: u64) -> Self {
        CpuContext {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: entry_point,
            rsp: stack_pointer,
            rflags: 0x0202, // IF (interrupts enabled) and reserved bits
        }
    }

    /// Verify context is in valid state
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.rip == 0 {
            return Err("RIP cannot be zero");
        }
        if self.rsp == 0 {
            return Err("RSP cannot be zero");
        }
        if (self.rflags & 0x0202) == 0 {
            return Err("IF flag must be set");
        }
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl CpuContext {
    /// Create a new task context for given entry point and stack
    pub fn new(entry_point: u64, stack_pointer: u64) -> Self {
        CpuContext {
            x19: 0, x20: 0, x21: 0, x22: 0,
            x23: 0, x24: 0, x25: 0, x26: 0,
            x27: 0, x28: 0,
            x29: 0,  // frame pointer
            x30: entry_point,  // LR — context_restore will branch here
            sp: stack_pointer,
            pc: entry_point,
            // EL0t: PSTATE with EL0, SP_EL0, interrupts enabled (DAIF clear)
            pstate: 0x0,
        }
    }

    /// Verify context is in valid state
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.pc == 0 {
            return Err("PC cannot be zero");
        }
        if self.sp == 0 {
            return Err("SP cannot be zero");
        }
        Ok(())
    }
}

/// CPU context for a task (RISC-V rv64 register state)
///
/// Stores the AAPCS-callee-saved set plus return path (ra + sp + pc) and
/// an sstatus snapshot (for FP state bits once that's wired — today the
/// kernel doesn't touch FP). Caller-saved registers (a0–a7, t0–t6) are
/// not preserved across voluntary context switches; they live in
/// SavedContext when preemption is the switch mechanism.
///
/// ## Register layout (offsets for assembly)
/// ```text
/// s0=0,  s1=8,  s2=16, s3=24, s4=32, s5=40, s6=48, s7=56,
/// s8=64, s9=72, s10=80, s11=88,
/// ra=96, sp=104, pc=112, sstatus=120
/// ```
/// Total size: 128 bytes (16 × 8), 8-byte aligned.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
#[cfg(target_arch = "riscv64")]
pub struct CpuContext {
    /// s0 (x8) — also the frame pointer on AAPCS.
    pub s0: u64,
    /// s1 (x9).
    pub s1: u64,
    /// s2 (x18).
    pub s2: u64,
    /// s3 (x19).
    pub s3: u64,
    /// s4 (x20).
    pub s4: u64,
    /// s5 (x21).
    pub s5: u64,
    /// s6 (x22).
    pub s6: u64,
    /// s7 (x23).
    pub s7: u64,
    /// s8 (x24).
    pub s8: u64,
    /// s9 (x25).
    pub s9: u64,
    /// s10 (x26).
    pub s10: u64,
    /// s11 (x27).
    pub s11: u64,
    /// Return address (x1) — preserved as the caller's post-call PC.
    pub ra: u64,
    /// Stack pointer (x2).
    pub sp: u64,
    /// Saved program counter (sepc on trap entry, or the saved `ra`
    /// when `context_save` captured the frame). The target of the
    /// resume `jr` / `sret`.
    pub pc: u64,
    /// Saved supervisor status. Today only FP-dirty bits would make
    /// this non-trivial; kept for forward compatibility.
    pub sstatus: u64,
}

#[cfg(target_arch = "riscv64")]
impl CpuContext {
    /// Create a new task context for a given entry point and stack.
    ///
    /// Zeros the callee-saved set; sets `ra = entry_point` so the
    /// first `context_restore` branches to the entry via its `jr
    /// saved.pc` path. `sstatus = 0` starts the task with S-mode
    /// interrupts enabled only after the arch-side wrapper OR's in
    /// SIE at restore time — today the voluntary-yield path in
    /// `src/arch/riscv64/mod.rs` handles this via SPIE on sret.
    pub fn new(entry_point: u64, stack_pointer: u64) -> Self {
        CpuContext {
            s0: 0, s1: 0, s2: 0, s3: 0, s4: 0, s5: 0, s6: 0, s7: 0,
            s8: 0, s9: 0, s10: 0, s11: 0,
            ra: entry_point, // so `ret` after context_restore branches here
            sp: stack_pointer,
            pc: entry_point,
            sstatus: 0,
        }
    }

    /// Verify context is in valid state
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.pc == 0 {
            return Err("PC cannot be zero");
        }
        if self.sp == 0 {
            return Err("SP cannot be zero");
        }
        Ok(())
    }
}

/// CpuContext compiled out — provide a fallback for test/other targets.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
)))]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CpuContext {
    pub pc: u64,
    pub sp: u64,
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
)))]
impl CpuContext {
    pub fn new(entry_point: u64, stack_pointer: u64) -> Self {
        CpuContext { pc: entry_point, sp: stack_pointer }
    }
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        if self.pc == 0 { return Err("PC cannot be zero"); }
        if self.sp == 0 { return Err("SP cannot be zero"); }
        Ok(())
    }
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

/// Reason why a task is blocked
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// Waiting for async IPC message on endpoint
    MessageWait(u32),
    /// Sync IPC: sender blocked until receiver picks up message
    SyncSendWait(u32),
    /// Sync IPC: receiver blocked waiting for sender to deposit message
    SyncRecvWait(u32),
    /// Sync IPC: caller blocked waiting for reply after call()
    SyncReplyWait(u32),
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
            BlockReason::SyncSendWait(ep) => write!(f, "SyncSendWait({})", ep),
            BlockReason::SyncRecvWait(ep) => write!(f, "SyncRecvWait({})", ep),
            BlockReason::SyncReplyWait(ep) => write!(f, "SyncReplyWait({})", ep),
            BlockReason::IoWait(fd) => write!(f, "IoWait({})", fd),
            BlockReason::TimerWait(ms) => write!(f, "TimerWait({}ms)", ms),
            BlockReason::ChildWait(slot) => write!(f, "ChildWait(slot {})", slot),
            BlockReason::PolicyWait(qid) => write!(f, "PolicyWait({})", qid),
            BlockReason::ChannelQuiesceWait(id) => write!(f, "ChannelQuiesceWait({})", id),
        }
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
/// - `kernel_stack_top == 0` only for the idle task (uses boot stack).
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
    pub context: CpuContext,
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
    /// Top of allocated kernel stack (0 = boot stack / not heap-allocated)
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
    /// If true, task is pinned to home_cpu (IRQ affinity). Load balancer will not migrate.
    pub pinned: bool,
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
    /// Create a new task
    pub fn new(id: TaskId, entry_point: u64, stack_pointer: u64, priority: Priority) -> Self {
        Task {
            id,
            state: TaskState::Ready,
            context: CpuContext::new(entry_point, stack_pointer),
            priority,
            time_slice: slice_for(priority),
            time_remaining: slice_for(priority),
            schedule_count: 0,
            saved_sp: 0,
            kernel_stack_top: 0,
            process_id: None,
            page_table_root: 0,
            home_cpu: 0,
            pinned: false,
            in_ready_queue: false,
            parent_task: None,
            exit_code: 0,
            pending_quiesce_channel: None,
        }
    }

    /// Create a task with a pre-initialized kernel stack for ISR-driven context switching.
    ///
    /// The task starts `Created`, not `Ready`: this is the constructor
    /// behind every spawned task, and a spawned task may not run until
    /// its process has its identity (ADR-018 § 5).
    pub fn new_with_stack(
        id: TaskId,
        entry_point: u64,
        saved_sp: u64,
        kernel_stack_top: u64,
        priority: Priority,
    ) -> Self {
        Task {
            id,
            state: TaskState::Created,
            context: CpuContext::new(entry_point, kernel_stack_top),
            priority,
            time_slice: slice_for(priority),
            time_remaining: slice_for(priority),
            schedule_count: 0,
            saved_sp,
            kernel_stack_top,
            process_id: None,
            page_table_root: 0,
            home_cpu: 0,
            pinned: false,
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

    /// Verify task integrity for scheduler
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        self.context.verify_integrity()?;

        match self.state {
            TaskState::Created | TaskState::Ready | TaskState::Running | TaskState::Blocked(_) => {
                // Valid states
            }
            TaskState::Terminated => {
                // Cannot schedule terminated tasks
            }
        }

        Ok(())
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
        }
    }
}
