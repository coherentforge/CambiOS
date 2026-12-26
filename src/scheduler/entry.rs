// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! The scheduler entry check: which kernel stack a CPU is on, and the
//! token that says an entry was found on it (ADR-001 § Task Migration).
//!
//! Every scheduler entry (timer tick, reschedule interrupt, voluntary
//! yield) is handed the address of the frame the trap or the yield
//! trampoline just pushed, which is where the CPU is. [`EntryState`]
//! records which task's kernel stack the scheduler takes that to be
//! ([`OnCpu`]) and compares the two. An entry whose frame lies there gets a
//! [`SchedulerEntry`]; any other entry gets [`OffStack`] and changes no
//! scheduler state. Three things rest on the check: the clear of
//! `leaving`, the write of the frame as the current task's saved context,
//! and the switch decision.
//!
//! The check speaks for the moment it ran. A switch later in the same
//! entry changes which task the CPU is recorded as running while the frame
//! stays where it was, so every method that writes on the strength of a
//! token first asks [`EntryState::usable`], which refuses once a switch
//! has been made.
//!
//! This file is bookkeeping only: no lock, no hardware access, no
//! allocation, no `unsafe`. A `Scheduler` owns one [`EntryState`], changes
//! it under its own lock, and supplies the one fact this file cannot know:
//! the stack bounds of the task it names.

use super::task::TaskId;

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

/// Which task's kernel stack a CPU is on, as its scheduler records it.
///
/// The frame an entry is handed must lie in this task's stack
/// ([`EntryState::check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnCpu {
    /// The scheduler has not been initialized: it records no task, and
    /// every entry is refused. No scheduler is installed for a CPU in this
    /// state.
    NoTask,
    /// The CPU's current task, the idle task included (on its CPU's idle
    /// stack).
    Task(TaskId),
    /// A task that has been purged from the scheduler and is still running
    /// its death path on its own kernel stack. It is not the current task
    /// (nothing accounts ticks to it or re-queues it), and the CPU is on
    /// its stack until its terminal switch.
    Dying(TaskId),
}

impl OnCpu {
    /// The task whose kernel stack the CPU is on, current or dying.
    pub fn stack_owner(&self) -> Option<TaskId> {
        match *self {
            OnCpu::NoTask => None,
            OnCpu::Task(task) | OnCpu::Dying(task) => Some(task),
        }
    }

    /// The current task: `Some` only for [`OnCpu::Task`].
    pub fn current(&self) -> Option<TaskId> {
        match *self {
            OnCpu::Task(task) => Some(task),
            OnCpu::NoTask | OnCpu::Dying(_) => None,
        }
    }
}

/// Consecutive refused scheduler entries at the interrupt entries (timer,
/// reschedule) after which the CPU halts with a report.
///
/// With interrupts masked from each entry to its stack switch no entry is
/// refused, and `make run-regress` requires a count of zero. The bound
/// matters only once something is already broken. A transient refusal (an
/// entry inside the window between a switch decision and its stack switch)
/// is followed by an accepted entry, and a window sees at most one timer
/// and one reschedule interrupt, so the transient worst case is 2.
///
/// A mismatch that refuses every entry on a CPU reaches the bound within
/// 80 ms on the 100 Hz tick (sooner if the CPU's task yields: a refused
/// yield halts at once). One that refuses only some entries, with accepted
/// ones between them, does not reach it, because any accepted entry resets
/// the run: that CPU is still scheduling, and the count on the `[sched]`
/// line is what shows the fault. Refusals are counted only when the entry
/// obtained the scheduler lock, so a CPU whose entries keep losing that
/// `try_lock` does not advance the run.
///
/// TUNING: 8 sets how long a fault that refuses every entry takes to be
/// reported, not a budget for normal operation, where the count is zero.
/// See docs/ASSUMPTIONS.md.
pub const MAX_CONSECUTIVE_OFF_STACK: u32 = 8;

/// A scheduler entry was refused: the frame it was handed is not on the
/// kernel stack of the task its CPU is recorded as running.
///
/// The scheduler's state is as it was before the entry, except for the two
/// counts carried here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OffStack {
    /// The frame the entry was handed.
    pub frame: u64,
    /// What the scheduler records the CPU as running.
    pub on_cpu: OnCpu,
    /// Consecutive refusals on this CPU, this one included.
    pub run: u32,
    /// Refusals on this CPU since boot, this one included.
    pub total: u64,
}

/// The halt report prints this: the frame is an address, so in hex.
impl core::fmt::Debug for OffStack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OffStack")
            .field("frame", &format_args!("{:#x}", self.frame))
            .field("on_cpu", &self.on_cpu)
            .field("run", &self.run)
            .field("total", &self.total)
            .finish()
    }
}

/// What an interrupt entry (timer, reschedule) does about a refused entry
/// ([`OffStack::at_interrupt_entry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnRefusal {
    /// Resume the frame the entry was handed, with no switch. The cause
    /// may be transient: an entry inside the window between a switch
    /// decision and its stack switch is followed by an accepted one once
    /// the pending switch completes.
    Resume {
        /// Whether this is the CPU's first refusal since boot, the one
        /// that is logged.
        first_on_cpu: bool,
    },
    /// Halt the CPU with a report: the run of consecutive refusals has
    /// reached [`MAX_CONSECUTIVE_OFF_STACK`], so the mismatch is
    /// persistent, and the CPU would otherwise never schedule again while
    /// looking alive.
    Halt,
}

impl OffStack {
    /// What an interrupt entry does about this refusal.
    ///
    /// The yield entry does not ask: a refused yield always halts. It is
    /// never transient (the window is architecture exit code, which never
    /// yields), and its frame cannot be resumed, because the caller has
    /// already changed state.
    pub fn at_interrupt_entry(&self) -> OnRefusal {
        if self.run >= MAX_CONSECUTIVE_OFF_STACK {
            OnRefusal::Halt
        } else {
            OnRefusal::Resume { first_on_cpu: self.total == 1 }
        }
    }
}

/// The token that the entry check passed: the frame an entry was handed
/// lay on the kernel stack of the task its CPU was recorded as running.
///
/// Only [`EntryState::check`] makes one (private fields, neither Clone nor
/// Copy). It carries the frame it checked and its scheduler's CPU index,
/// so a method that writes on its strength reads the frame from it and
/// cannot be handed a different one, and a token from another CPU's
/// scheduler is refused ([`EntryState::usable`]).
///
/// Not in the type: a token outliving the entry that made it. Spent in a
/// later entry, after that entry's own accepted check, it would pass
/// `usable` and carry a stale frame. That takes storing a private,
/// non-Clone value across entries, and no code does.
#[derive(Debug)]
pub struct SchedulerEntry {
    frame: u64,
    cpu: usize,
}

impl SchedulerEntry {
    /// The frame the check accepted.
    pub fn frame(&self) -> u64 {
        self.frame
    }
}

/// Why a token may not be used ([`EntryState::usable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefused {
    /// A switch decision has been made since the token's check, so the
    /// CPU is recorded as running another task while the token's frame is
    /// still on the stack of the task that decision left.
    AfterSwitch { leaving: TaskId },
    /// The token was made by another CPU's scheduler.
    Foreign { entry_cpu: usize, scheduler_cpu: usize },
}

/// What one scheduler records about the stack its CPU is on.
///
/// # Invariants (for formal verification)
///
/// - Within one scheduler entry, `leaving` is `Some` exactly when `on_cpu`
///   has changed since the entry's check: an accepted check clears it, a
///   re-pick leaves it clear, a switch sets it.
/// - `leaving`, when `Some`, names a task that has not been reaped:
///   [`EntryState::reap`] clears it.
/// - `leaving` never names the task `on_cpu` names, given that no switch
///   decision makes current the dying task it leaves. This file does not
///   enforce that: [`EntryState::switch_to`] takes any task. The scheduler
///   picks from its ready queues, which a purged task is in none of, or
///   else the idle task, which does not exit. Were it broken, that task's
///   stack would stay covered, as the task `on_cpu` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryState {
    /// Index of the CPU this scheduler belongs to.
    cpu: usize,
    /// The task whose kernel stack the CPU is on.
    on_cpu: OnCpu,
    /// The task the last switch decision left, whose kernel stack the CPU
    /// may still be on: the decision is made under the scheduler's lock,
    /// and the CPU leaves the old stack only after the lock drops, at the
    /// `eret` / `iretq` / `sret` onto the next frame.
    leaving: Option<TaskId>,
    /// Entries refused on this CPU since boot.
    off_stack_total: u64,
    /// Entries refused on this CPU since the last accepted one.
    off_stack_run: u32,
}

impl EntryState {
    /// The state of a scheduler that has not been initialized.
    pub const fn new() -> Self {
        EntryState {
            cpu: 0,
            on_cpu: OnCpu::NoTask,
            leaving: None,
            off_stack_total: 0,
            off_stack_run: 0,
        }
    }

    /// Any state, for the proof crate (`verification/scheduler-proofs`),
    /// compiled only under Kani. The fields are private so that kernel
    /// code reaches a state only through the methods below. The harnesses
    /// start from every combination of field values instead, so what they
    /// show does not depend on which states those methods reach.
    #[cfg(kani)]
    pub fn for_proof(
        cpu: usize,
        on_cpu: OnCpu,
        leaving: Option<TaskId>,
        off_stack_total: u64,
        off_stack_run: u32,
    ) -> Self {
        EntryState { cpu, on_cpu, leaving, off_stack_total, off_stack_run }
    }

    /// The scheduler of CPU `cpu` starts with `idle` running: the idle
    /// task is the context that is executing when its scheduler is built.
    pub fn start(&mut self, cpu: usize, idle: TaskId) {
        self.cpu = cpu;
        self.on_cpu = OnCpu::Task(idle);
        self.leaving = None;
    }

    /// Index of the CPU this scheduler belongs to.
    pub fn cpu(&self) -> usize {
        self.cpu
    }

    /// The task whose kernel stack the CPU is on.
    pub fn on_cpu(&self) -> OnCpu {
        self.on_cpu
    }

    /// The task the last switch decision left, until the next accepted
    /// entry or its reap.
    pub fn leaving(&self) -> Option<TaskId> {
        self.leaving
    }

    /// Entries refused on this CPU since boot.
    pub fn off_stack_total(&self) -> u64 {
        self.off_stack_total
    }

    /// The entry check. `frame` is the address of the frame the entry was
    /// handed; `stack_of` gives the kernel stack of a task, or `None` when
    /// the scheduler has no record of it or its record names no stack.
    ///
    /// `Ok` exactly when `frame` lies in the stack of the task `on_cpu`
    /// names. Then, and only then, `leaving` is cleared: the CPU is on the
    /// stack of the task it resumed, so it has left the stack of the task
    /// its last decision left. The run of refusals is reset.
    ///
    /// `Err` otherwise, with nothing changed but the two refusal counts.
    pub fn check<F>(&mut self, frame: u64, stack_of: F) -> Result<SchedulerEntry, OffStack>
    where
        F: FnOnce(TaskId) -> Option<KernelStack>,
    {
        let on_stack = self
            .on_cpu
            .stack_owner()
            .and_then(stack_of)
            .is_some_and(|stack| stack.contains(frame));
        if on_stack {
            self.leaving = None;
            self.off_stack_run = 0;
            Ok(SchedulerEntry { frame, cpu: self.cpu })
        } else {
            self.off_stack_total = self.off_stack_total.saturating_add(1);
            self.off_stack_run = self.off_stack_run.saturating_add(1);
            Err(OffStack {
                frame,
                on_cpu: self.on_cpu,
                run: self.off_stack_run,
                total: self.off_stack_total,
            })
        }
    }

    /// Whether `entry` may still be written on: it is this scheduler's,
    /// and no switch has been made since its check.
    ///
    /// The first statement of every method that writes scheduler state on
    /// the strength of the check, before any write. Two checks before any
    /// use give two tokens, and the methods write before they decide, so a
    /// test at the decision alone would come after the damage.
    pub fn usable(&self, entry: &SchedulerEntry) -> Result<(), TokenRefused> {
        if entry.cpu != self.cpu {
            return Err(TokenRefused::Foreign {
                entry_cpu: entry.cpu,
                scheduler_cpu: self.cpu,
            });
        }
        match self.leaving {
            Some(leaving) => Err(TokenRefused::AfterSwitch { leaving }),
            None => Ok(()),
        }
    }

    /// A switch decision made `next` the current task. Records the task
    /// the decision leaves, a dying one included; a re-pick of the current
    /// task leaves nothing.
    ///
    /// The caller has asked [`EntryState::usable`] in this entry, so
    /// `leaving` is clear when this runs.
    pub fn switch_to(&mut self, next: TaskId) {
        match self.on_cpu {
            OnCpu::Task(previous) if previous == next => {}
            OnCpu::Task(previous) | OnCpu::Dying(previous) => self.leaving = Some(previous),
            OnCpu::NoTask => {}
        }
        self.on_cpu = OnCpu::Task(next);
    }

    /// `task` has been purged from the scheduler. If it is the current
    /// task it is now dying: the CPU stays on its stack, which the check
    /// goes on accepting, until its terminal switch.
    pub fn purge(&mut self, task: TaskId) {
        if self.on_cpu == OnCpu::Task(task) {
            self.on_cpu = OnCpu::Dying(task);
        }
    }

    /// `task`'s slot has been reaped. `leaving` stops naming it, so
    /// `leaving` only ever names a task whose stack is still its own: a
    /// reaped task's stack is freed and can be allocated again. The reap
    /// runs in task context after the CPU has switched off the dead task,
    /// possibly before this CPU's next scheduler entry.
    pub fn reap(&mut self, task: TaskId) {
        if self.leaving == Some(task) {
            self.leaving = None;
        }
    }
}

impl Default for EntryState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: u64 = crate::loader::KERNEL_STACK_SIZE as u64;

    fn stack(n: u64) -> KernelStack {
        KernelStack::from_top(0x1000_0000 + n * 4 * SIZE).unwrap()
    }

    /// Task `n` runs on `stack(n)`; no other task has a stack.
    fn stacks(known: &'static [u32]) -> impl Fn(TaskId) -> Option<KernelStack> {
        move |task| known.contains(&task.slot()).then(|| stack(task.slot() as u64))
    }

    fn task(n: u32) -> TaskId {
        TaskId::new(n, 0)
    }

    fn started(cpu: usize) -> EntryState {
        let mut state = EntryState::new();
        state.start(cpu, task(0));
        state
    }

    #[test]
    fn an_uninitialized_scheduler_refuses_every_entry() {
        let mut state = EntryState::new();
        let refused = state.check(stack(0).top() - 8, stacks(&[0])).unwrap_err();
        assert_eq!(refused.on_cpu, OnCpu::NoTask);
        assert_eq!((refused.run, refused.total), (1, 1));
    }

    #[test]
    fn a_frame_on_the_current_stack_is_accepted_at_both_ends() {
        let mut state = started(0);
        let s = stack(0);
        assert_eq!(state.check(s.base(), stacks(&[0])).unwrap().frame(), s.base());
        assert_eq!(state.check(s.top() - 1, stacks(&[0])).unwrap().frame(), s.top() - 1);
        assert!(state.check(s.top(), stacks(&[0])).is_err());
        assert!(state.check(s.base() - 1, stacks(&[0])).is_err());
    }

    #[test]
    fn a_task_with_no_recorded_stack_is_refused() {
        let mut state = started(0);
        assert!(state.check(stack(0).top() - 8, stacks(&[])).is_err());
    }

    #[test]
    fn the_report_prints_the_frame_in_hex() {
        let off = OffStack { frame: 0xffff_8000_0012_3450, on_cpu: OnCpu::NoTask, run: 1, total: 2 };
        assert_eq!(
            alloc::format!("{off:?}"),
            "OffStack { frame: 0xffff800000123450, on_cpu: NoTask, run: 1, total: 2 }"
        );
    }

    #[test]
    fn a_refusal_changes_only_the_counts() {
        let mut state = started(0);
        let e = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        state.usable(&e).unwrap();
        state.switch_to(task(1));
        let before = state;
        // The frame is still on task 0's stack: an entry inside the window.
        let refused = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap_err();
        assert_eq!(refused.on_cpu, OnCpu::Task(task(1)));
        assert_eq!(state.on_cpu(), before.on_cpu());
        assert_eq!(state.leaving(), Some(task(0)));
        assert_eq!(state.off_stack_total(), before.off_stack_total() + 1);
    }

    #[test]
    fn an_accepted_entry_clears_leaving_and_resets_the_run() {
        let mut state = started(0);
        let e = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        state.usable(&e).unwrap();
        state.switch_to(task(1));
        for expected in 1..=3 {
            let refused = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap_err();
            assert_eq!(refused.run, expected);
        }
        assert!(state.check(stack(1).top() - 8, stacks(&[0, 1])).is_ok());
        assert_eq!(state.leaving(), None);
        let refused = state.check(0x10, stacks(&[0, 1])).unwrap_err();
        assert_eq!((refused.run, refused.total), (1, 4));
    }

    #[test]
    fn the_run_reaches_the_bound_at_the_eighth_refusal() {
        let mut state = started(0);
        for n in 1..=MAX_CONSECUTIVE_OFF_STACK + 2 {
            let refused = state.check(0x10, stacks(&[0])).unwrap_err();
            let expected = if n >= MAX_CONSECUTIVE_OFF_STACK {
                OnRefusal::Halt
            } else {
                OnRefusal::Resume { first_on_cpu: n == 1 }
            };
            assert_eq!(refused.at_interrupt_entry(), expected, "refusal {n}");
        }
        // An accepted entry ends the run; the next refusal is neither the
        // CPU's first nor at the bound.
        state.check(stack(0).top() - 8, stacks(&[0])).unwrap();
        let refused = state.check(0x10, stacks(&[0])).unwrap_err();
        assert_eq!(refused.at_interrupt_entry(), OnRefusal::Resume { first_on_cpu: false });
    }

    #[test]
    fn a_repick_leaves_nothing_and_a_switch_leaves_the_old_task() {
        let mut state = started(0);
        let e = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        state.switch_to(task(0));
        assert_eq!(state.leaving(), None);
        assert!(state.usable(&e).is_ok());
        state.switch_to(task(1));
        assert_eq!(state.leaving(), Some(task(0)));
        assert_eq!(state.on_cpu(), OnCpu::Task(task(1)));
        assert_eq!(state.usable(&e), Err(TokenRefused::AfterSwitch { leaving: task(0) }));
    }

    #[test]
    fn two_tokens_taken_before_a_switch_are_both_dead_after_it() {
        let mut state = started(0);
        let first = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        let second = state.check(stack(0).top() - 16, stacks(&[0, 1])).unwrap();
        assert!(state.usable(&first).is_ok());
        assert!(state.usable(&second).is_ok());
        state.switch_to(task(1));
        assert!(state.usable(&first).is_err());
        assert!(state.usable(&second).is_err());
    }

    #[test]
    fn a_token_from_another_cpu_is_refused() {
        let mut ours = started(0);
        let mut theirs = started(1);
        let foreign = theirs.check(stack(0).top() - 8, stacks(&[0])).unwrap();
        assert_eq!(
            ours.usable(&foreign),
            Err(TokenRefused::Foreign { entry_cpu: 1, scheduler_cpu: 0 })
        );
        let own = ours.check(stack(0).top() - 8, stacks(&[0])).unwrap();
        assert!(ours.usable(&own).is_ok());
    }

    #[test]
    fn a_dying_task_keeps_its_stack_until_its_terminal_switch() {
        let mut state = started(0);
        let e = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        state.usable(&e).unwrap();
        state.switch_to(task(1));
        state.check(stack(1).top() - 8, stacks(&[0, 1])).unwrap();

        state.purge(task(1));
        assert_eq!(state.on_cpu(), OnCpu::Dying(task(1)));
        assert_eq!(state.on_cpu().current(), None);
        assert_eq!(state.on_cpu().stack_owner(), Some(task(1)));

        // An entry on the dying task's stack is accepted.
        let e = state.check(stack(1).top() - 8, stacks(&[0, 1])).unwrap();
        state.usable(&e).unwrap();
        // Its terminal switch records it, like any task a decision leaves.
        state.switch_to(task(0));
        assert_eq!(state.leaving(), Some(task(1)));
        // Reaped before the next entry: leaving stops naming it.
        state.reap(task(1));
        assert_eq!(state.leaving(), None);
    }

    #[test]
    fn purge_and_reap_of_another_task_change_nothing() {
        let mut state = started(0);
        let e = state.check(stack(0).top() - 8, stacks(&[0, 1])).unwrap();
        state.usable(&e).unwrap();
        state.switch_to(task(1));
        let before = state;
        state.purge(task(2));
        state.reap(task(2));
        assert_eq!(state, before);
    }
}
