// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! Kani proof harnesses for the scheduler's entry check
//! (`src/scheduler/entry.rs`, ADR-001 § Task Migration).
//!
//! The claim (verification/CLAIMS.md C-24): a scheduler entry clears
//! `leaving`, writes a saved context, or makes a switch decision only when
//! the frame it was handed lies on the kernel stack of the task its CPU is
//! recorded as running.
//!
//! `entry.rs` is bookkeeping with no lock, no hardware access and no
//! `unsafe`, so the harnesses run the kernel's own code. It is included
//! with `#[path]` (in `src/scheduler.rs`): no fork, no copy.
//!
//! What is modelled, since it lives outside that file:
//!
//! - **A write.** The scheduler's methods that write on the strength of a
//!   check (`isr_tick_only`, `isr_tick_and_schedule`, `isr_kick`,
//!   `voluntary_yield`, `schedule`) each open with `EntryState::usable`
//!   and write only when it answers `Ok`. Here a write is that test, then
//!   the assertion that the token's frame is on the recorded stack, then
//!   either nothing (a tick-only call, a save step) or `switch_to` (a
//!   decision). That every such method does open with the test is read
//!   from `src/scheduler/mod.rs` and host-tested there; it is not proven
//!   here.
//! - **The stacks.** The scheduler answers `check`'s question, "which
//!   stack is this task's", from its task records. Here the answer is any
//!   function from tasks to stacks or to none, under the fact ADR-001
//!   states: two tasks' stacks are separate `KERNEL_STACK_SIZE`
//!   allocations. `proof_separate_allocations_share_no_address` shows
//!   that the form the harnesses assume (tops at least one stack apart)
//!   is that fact and nothing stronger.
//! - **One entry.** A CPU does not change stacks between an entry's first
//!   statement and its last, so every frame handed to a check within one
//!   entry is on the same stack, or on none. Purge and reap run outside
//!   entries, and no token outlives the entry that made it; `entry.rs`
//!   says of both that they are not in the types.
//!
//! The harnesses start from every combination of field values
//! (`EntryState::for_proof`, compiled only under Kani), not only from
//! states the methods reach.
//!
//! Run with `cargo kani` from this directory, or `make verify-scheduler`.

#![no_std]

pub mod loader {
    //! Stand-in for `crate::loader`.

    /// Stand-in for the kernel's `KERNEL_STACK_SIZE`, at the kernel's
    /// value (32 KiB, `src/loader/mod.rs`). The harnesses read it only
    /// through this name. What they show is shown for this value.
    pub const KERNEL_STACK_SIZE: usize = 32 * 1024;
}

pub mod scheduler;

#[cfg(kani)]
mod proofs {
    use crate::loader::KERNEL_STACK_SIZE;
    use crate::scheduler::entry::*;
    use crate::scheduler::task::TaskId;

    const SIZE: u64 = KERNEL_STACK_SIZE as u64;

    /// `addr` lies in `stack`, spelled out from the bounds rather than
    /// through `KernelStack::contains`, which is code under proof.
    fn on(stack: KernelStack, addr: u64) -> bool {
        stack.base() <= addr && addr < stack.top()
    }

    fn on_any(stack: Option<KernelStack>, addr: u64) -> bool {
        match stack {
            Some(stack) => on(stack, addr),
            None => false,
        }
    }

    fn any_task() -> TaskId {
        TaskId::from_raw(kani::any())
    }

    /// Any stack the type admits, or none: a task with no record, or a
    /// record that names no stack.
    fn any_stack() -> Option<KernelStack> {
        KernelStack::from_top(kani::any())
    }

    fn any_on_cpu() -> OnCpu {
        match kani::any::<u8>() {
            0 => OnCpu::NoTask,
            1 => OnCpu::Task(any_task()),
            _ => OnCpu::Dying(any_task()),
        }
    }

    /// The fields of an `EntryState`, kept beside it: `off_stack_run` has
    /// no accessor, and the harnesses compare whole states.
    #[derive(Clone, Copy)]
    struct Fields {
        cpu: usize,
        on_cpu: OnCpu,
        leaving: Option<TaskId>,
        total: u64,
        run: u32,
    }

    impl Fields {
        fn any() -> Self {
            Fields {
                cpu: kani::any(),
                on_cpu: any_on_cpu(),
                leaving: if kani::any() { Some(any_task()) } else { None },
                total: kani::any(),
                run: kani::any(),
            }
        }

        fn state(&self) -> EntryState {
            EntryState::for_proof(self.cpu, self.on_cpu, self.leaving, self.total, self.run)
        }
    }

    /// A token made by the scheduler of CPU `cpu` for `frame`, or `None`
    /// when no stack holds `frame` (no check accepts such a frame, so no
    /// token carries it). Only `EntryState::check` makes tokens; this
    /// runs it on a state of that CPU whose task's stack holds `frame`.
    fn token(cpu: usize, frame: u64) -> Option<SchedulerEntry> {
        let stack = any_stack();
        kani::assume(on_any(stack, frame));
        let mut minter = EntryState::for_proof(cpu, OnCpu::Task(any_task()), None, 0, 0);
        minter.check(frame, |_| stack).ok()
    }

    // -----------------------------------------------------------------
    // The stack type
    // -----------------------------------------------------------------

    /// `KernelStack::from_top` gives a stack exactly for a 16-aligned top
    /// with a whole allocation below it that does not start at address 0;
    /// the stack is then `top - KERNEL_STACK_SIZE .. top`, and `contains`
    /// is membership in that range. For every `u64` top and address.
    #[kani::proof]
    fn proof_kernel_stack_is_one_allocation_below_its_top() {
        let top: u64 = kani::any();
        let addr: u64 = kani::any();
        match KernelStack::from_top(top) {
            Some(stack) => {
                assert!(top % 16 == 0 && top > SIZE);
                assert!(stack.top() == top);
                assert!(stack.base() == top - SIZE);
                assert!(stack.base() != 0 && stack.base() < stack.top());
                assert!(stack.contains(addr) == on(stack, addr));
            }
            None => assert!(top % 16 != 0 || top <= SIZE),
        }
    }

    /// Two stacks share no address exactly when their tops are at least
    /// one stack apart. Separate heap allocations of `KERNEL_STACK_SIZE`
    /// bytes are that far apart, so "tops at least `SIZE` apart" is how
    /// the harnesses below state the disjointness ADR-001 rests the check
    /// on. The second half shows the assumption is no stronger than
    /// disjointness: closer tops share the address just below the lower
    /// one.
    #[kani::proof]
    fn proof_separate_allocations_share_no_address() {
        let (Some(a), Some(b)) = (any_stack(), any_stack()) else {
            return;
        };
        if a.top().abs_diff(b.top()) >= SIZE {
            let addr: u64 = kani::any();
            assert!(!(on(a, addr) && on(b, addr)));
        } else {
            let shared = a.top().min(b.top()) - 1;
            assert!(on(a, shared) && on(b, shared));
        }
        kani::cover!(a.top().abs_diff(b.top()) == SIZE, "adjacent allocations");
    }

    // -----------------------------------------------------------------
    // The check
    // -----------------------------------------------------------------

    /// The predicate and the clear rule, for every state, frame and
    /// answer to "which stack is this task's".
    ///
    /// `check` accepts exactly when `on_cpu` names a task and the frame
    /// lies in the stack recorded for it. It asks for that task's stack
    /// and no other's. Accepted, it clears `leaving`, resets the run of
    /// refusals, changes nothing else, and the token carries the frame
    /// that was checked. Refused, it changes nothing but the two counts
    /// (each up by one, saturating): `leaving` is cleared by an accepted
    /// check only.
    #[kani::proof]
    fn proof_check_accepts_exactly_a_frame_on_the_recorded_stack() {
        let fields = Fields::any();
        let mut state = fields.state();
        let frame: u64 = kani::any();
        let recorded = any_stack();

        let owner = fields.on_cpu.stack_owner();
        let mut asked: Option<TaskId> = None;
        let result = state.check(frame, |task| {
            asked = Some(task);
            recorded
        });
        assert!(asked == owner);

        let on_recorded_stack = owner.is_some() && on_any(recorded, frame);
        match result {
            Ok(entry) => {
                assert!(on_recorded_stack);
                assert!(entry.frame() == frame);
                assert!(state == Fields { leaving: None, run: 0, ..fields }.state());
                assert!(state.usable(&entry).is_ok());
            }
            Err(refused) => {
                assert!(!on_recorded_stack);
                let total = fields.total.saturating_add(1);
                let run = fields.run.saturating_add(1);
                assert!(state == Fields { total, run, ..fields }.state());
                assert!(refused == OffStack { frame, on_cpu: fields.on_cpu, run, total });
            }
        }
        kani::cover!(on_recorded_stack && fields.leaving.is_some(), "an accepted check clears leaving");
        kani::cover!(!on_recorded_stack && fields.total == u64::MAX, "a refusal at the top of the count");
    }

    /// Why the clear is sound: an accepted entry is not on the stack of
    /// the task `leaving` named. The frame lies on the stack of the task
    /// `on_cpu` names; the two tasks differ; their stacks are separate
    /// allocations. So when `leaving` stops naming a task, the CPU is off
    /// that task's stack, which is what lets the task migrate.
    #[kani::proof]
    fn proof_accepted_entry_is_off_the_stack_it_stops_protecting() {
        let fields = Fields::any();
        let (Some(owner), Some(left)) = (fields.on_cpu.stack_owner(), fields.leaving) else {
            return;
        };
        kani::assume(owner != left);
        let owner_stack = any_stack();
        let left_stack = any_stack();
        if let (Some(a), Some(b)) = (owner_stack, left_stack) {
            kani::assume(a.top().abs_diff(b.top()) >= SIZE);
        }
        let frame: u64 = kani::any();

        let mut state = fields.state();
        if state.check(frame, |_| owner_stack).is_ok() {
            assert!(state.leaving().is_none());
            assert!(!on_any(left_stack, frame));
        } else {
            assert!(state.leaving() == Some(left));
        }
        kani::cover!(state.leaving().is_none(), "an accepted entry with a task left");
    }

    /// What an interrupt entry does about a refusal: halt exactly when
    /// the run has reached `MAX_CONSECUTIVE_OFF_STACK`, and otherwise
    /// resume, marking the CPU's first refusal. For every report.
    #[kani::proof]
    fn proof_refusal_decision_is_the_run_against_the_bound() {
        let refused = OffStack {
            frame: kani::any(),
            on_cpu: any_on_cpu(),
            run: kani::any(),
            total: kani::any(),
        };
        match refused.at_interrupt_entry() {
            OnRefusal::Halt => assert!(refused.run >= MAX_CONSECUTIVE_OFF_STACK),
            OnRefusal::Resume { first_on_cpu } => {
                assert!(refused.run < MAX_CONSECUTIVE_OFF_STACK);
                assert!(first_on_cpu == (refused.total == 1));
            }
        }
    }

    // -----------------------------------------------------------------
    // The token test and the other writers
    // -----------------------------------------------------------------

    /// `usable` answers `Ok` exactly for a token of this scheduler while
    /// `leaving` is clear. A token from another CPU's scheduler is
    /// `Foreign` whatever `leaving` holds, and this scheduler's own token
    /// after a switch is `AfterSwitch`. For every state and every token.
    #[kani::proof]
    fn proof_token_is_refused_after_a_switch_and_from_another_scheduler() {
        let minted_on: usize = kani::any();
        let Some(entry) = token(minted_on, kani::any()) else {
            return;
        };
        let fields = Fields::any();
        match fields.state().usable(&entry) {
            Ok(()) => assert!(fields.cpu == minted_on && fields.leaving.is_none()),
            Err(TokenRefused::Foreign { entry_cpu, scheduler_cpu }) => {
                assert!(fields.cpu != minted_on);
                assert!(entry_cpu == minted_on && scheduler_cpu == fields.cpu);
            }
            Err(TokenRefused::AfterSwitch { leaving }) => {
                assert!(fields.cpu == minted_on && fields.leaving == Some(leaving));
            }
        }
        kani::cover!(fields.cpu == minted_on && fields.leaving.is_none(), "a usable token");
    }

    /// `switch_to(next)` makes `next` current and records the task it
    /// leaves: nothing on a re-pick of the current task, otherwise the
    /// task `on_cpu` named, a dying one included. It changes no count.
    /// Afterwards `leaving` names the new current task only when that
    /// task was the dying one, the case `EntryState`'s third invariant
    /// excludes by a fact about the scheduler.
    #[kani::proof]
    fn proof_switch_records_the_task_it_leaves() {
        let fields = Fields::any();
        let mut state = fields.state();
        let next = any_task();
        state.switch_to(next);

        let leaving = match fields.on_cpu {
            OnCpu::NoTask => fields.leaving,
            OnCpu::Task(previous) if previous == next => fields.leaving,
            OnCpu::Task(previous) | OnCpu::Dying(previous) => Some(previous),
        };
        assert!(state == Fields { on_cpu: OnCpu::Task(next), leaving, ..fields }.state());
        if fields.leaving.is_none() && state.leaving() == Some(next) {
            assert!(fields.on_cpu == OnCpu::Dying(next));
        }
    }

    /// The two writers that act outside entries. `purge(task)` turns
    /// `Task(task)` into `Dying(task)` and changes nothing else, so the
    /// stack the check accepts is the same one. `reap(task)` stops
    /// `leaving` naming `task` and changes nothing else.
    #[kani::proof]
    fn proof_purge_keeps_the_stack_and_reap_clears_only_its_task() {
        let fields = Fields::any();
        let task = any_task();

        let mut purged = fields.state();
        purged.purge(task);
        let on_cpu = if fields.on_cpu == OnCpu::Task(task) {
            OnCpu::Dying(task)
        } else {
            fields.on_cpu
        };
        assert!(purged == Fields { on_cpu, ..fields }.state());
        assert!(purged.on_cpu().stack_owner() == fields.on_cpu.stack_owner());

        let mut reaped = fields.state();
        reaped.reap(task);
        let leaving = if fields.leaving == Some(task) { None } else { fields.leaving };
        assert!(reaped == Fields { leaving, ..fields }.state());
        assert!(reaped.leaving() != Some(task));
    }

    // -----------------------------------------------------------------
    // The claim
    // -----------------------------------------------------------------

    /// The claim, for entries of any length, by induction on the steps of
    /// one entry.
    ///
    /// The invariant: once a token has been made in this entry, and while
    /// `leaving` is clear, the entry's frames lie on the stack of the
    /// task `on_cpu` names. From any state that satisfies it:
    ///
    /// - a check, accepted or refused, leaves a state that satisfies it;
    /// - a write on a token of this entry finds the token's frame on the
    ///   recorded stack (the claim), and the decision that may follow
    ///   leaves a state that satisfies it.
    ///
    /// Before the entry's first accepted check no token exists and the
    /// invariant holds of any state, so it holds at every step. `first`
    /// stands for the stack the CPU is on: every frame the entry hands to
    /// a check is on the recorded stack exactly when `first` is.
    #[kani::proof]
    fn proof_usable_token_is_on_the_recorded_stack_at_every_step() {
        let fields = Fields::any();
        let mut state = fields.state();
        let owner_stack = any_stack();
        let first: u64 = kani::any();
        let frame: u64 = kani::any();
        kani::assume(on_any(owner_stack, frame) == on_any(owner_stack, first));

        let holds = |state: &EntryState, stack: Option<KernelStack>, token_made: bool| {
            !(token_made && state.leaving().is_none())
                || (state.on_cpu().stack_owner().is_some() && on_any(stack, first))
        };
        let token_made: bool = kani::any();
        kani::assume(holds(&state, owner_stack, token_made));

        if kani::any() {
            // A check of `frame`.
            let accepted = state.check(frame, |_| owner_stack).is_ok();
            assert!(holds(&state, owner_stack, token_made || accepted));
            kani::cover!(accepted, "an accepted check");
        } else {
            // A write on a token made in this entry, which carries `frame`.
            kani::assume(token_made);
            let Some(entry) = token(fields.cpu, frame) else {
                return;
            };
            if state.usable(&entry).is_ok() {
                assert!(state.on_cpu().stack_owner().is_some());
                assert!(on_any(owner_stack, entry.frame()));
                if kani::any() {
                    // A decision. A task other than the one `on_cpu`
                    // named has its own answer; whatever it is, a state
                    // that recorded a task left satisfies the invariant.
                    let next = any_task();
                    let next_stack = if fields.on_cpu.stack_owner() == Some(next) {
                        owner_stack
                    } else {
                        any_stack()
                    };
                    state.switch_to(next);
                    assert!(holds(&state, next_stack, true));
                    kani::cover!(state.leaving().is_some(), "a switch");
                    kani::cover!(state.leaving().is_none(), "a re-pick");
                }
            }
        }
    }

    /// Steps in one entry of the bounded harness below.
    const STEPS: usize = 5;

    /// Tasks whose stack one bounded entry can ask for: each step asks
    /// about at most two that were not asked about before (the task
    /// `on_cpu` names, and at an accepted check the task `leaving` named).
    const ASKED: usize = 2 * STEPS;

    /// "Which stack is this task's", as any function from tasks to stacks
    /// or to none whose stacks are separate allocations, built as it is
    /// asked: a task asked about again gets the answer it got, and a task
    /// asked about for the first time gets any stack at least `SIZE` from
    /// every stack already given out. Every answer is also held to the
    /// one-entry fact: all of the entry's frames are in it, or none are.
    struct Stacks {
        frames: [u64; STEPS],
        answered: [Option<(TaskId, Option<KernelStack>)>; ASKED],
    }

    impl Stacks {
        fn of(&mut self, task: TaskId) -> Option<KernelStack> {
            let fresh = any_stack();
            let mut slot = 0;
            while slot < ASKED {
                match self.answered[slot] {
                    Some((known, stack)) if known == task => return stack,
                    Some((_, Some(other))) => {
                        if let Some(fresh) = fresh {
                            kani::assume(fresh.top().abs_diff(other.top()) >= SIZE);
                        }
                    }
                    Some((_, None)) => {}
                    None => break,
                }
                slot += 1;
            }
            // The table holds every task an entry of STEPS steps asks
            // about; were it too small this fails, it does not prune.
            assert!(slot < ASKED);
            let mut frame = 1;
            while frame < STEPS {
                kani::assume(on_any(fresh, self.frames[frame]) == on_any(fresh, self.frames[0]));
                frame += 1;
            }
            self.answered[slot] = Some((task, fresh));
            fresh
        }
    }

    /// The claim, run: one entry of up to five steps from any state, each
    /// step a check or a write, with up to two tokens held at once.
    ///
    /// A check is handed any frame of the entry. A write picks either
    /// held token; when `usable` answers `Ok` it is a tick-only call or a
    /// save step (no further change) or a decision (`switch_to` any
    /// task). Asserted:
    ///
    /// - at every write, the token's frame lies on the stack of the task
    ///   `on_cpu` names at that moment;
    /// - at every accepted check, the frame lies on that stack and not on
    ///   the stack of the task `leaving` stops naming;
    /// - after every step, `leaving` is `Some` exactly when `on_cpu` has
    ///   changed since the last accepted check;
    /// - a check after a switch is refused, by the check itself, since
    ///   `on_cpu` changed and the frame did not. The one exception is a
    ///   decision that made current the dying task it left, which the
    ///   scheduler never makes (`EntryState`'s third invariant): the CPU
    ///   is then recorded on the stack it is on, and the check accepts.
    ///
    /// The sequences ADR-001 names are among those covered: two checks
    /// then two decisions (the second is refused); a check, a switch,
    /// then a tick-only call or a save step (refused); a re-pick then a
    /// switch (both go through).
    #[kani::proof]
    #[kani::unwind(11)]
    fn proof_no_write_off_the_recorded_stack_within_one_entry() {
        let mut state = Fields::any().state();
        let mut stacks = Stacks { frames: kani::any(), answered: [None; ASKED] };
        let mut tokens: [Option<SchedulerEntry>; 2] = [None, None];
        let mut at_last_check: Option<OnCpu> = None;
        // Since the last accepted check: a decision left a task, and that
        // decision made current the dying task it left.
        let mut switched = false;
        let mut dying_made_current = false;
        // Since the entry began: a decision re-picked the current task.
        let mut repicked = false;

        let mut step = 0;
        while step < STEPS {
            let held: usize = kani::any();
            kani::assume(held < 2);
            if kani::any() {
                // A check.
                let frame = stacks.frames[step];
                let on_cpu = state.on_cpu();
                let left = state.leaving();
                match state.check(frame, |task| stacks.of(task)) {
                    Ok(entry) => {
                        let owner = on_cpu.stack_owner();
                        let owner_stack = match owner {
                            Some(task) => stacks.of(task),
                            None => None,
                        };
                        assert!(on_any(owner_stack, frame));
                        if let Some(left) = left {
                            if owner != Some(left) {
                                assert!(!on_any(stacks.of(left), frame));
                            }
                        }
                        assert!(state.on_cpu() == on_cpu && state.leaving().is_none());
                        assert!(!switched || dying_made_current);
                        kani::cover!(tokens[1 - held].is_some(), "a second token");
                        at_last_check = Some(on_cpu);
                        switched = false;
                        dying_made_current = false;
                        tokens[held] = Some(entry);
                    }
                    Err(_) => {
                        assert!(state.on_cpu() == on_cpu && state.leaving() == left);
                        kani::cover!(switched, "a check refused after a switch");
                    }
                }
            } else if let Some(entry) = tokens[held].as_ref() {
                // A write.
                match state.usable(entry) {
                    Ok(()) => {
                        let on_cpu = state.on_cpu();
                        let owner_stack = match on_cpu.stack_owner() {
                            Some(task) => stacks.of(task),
                            None => None,
                        };
                        assert!(on_any(owner_stack, entry.frame()));
                        if kani::any() {
                            // A decision.
                            let next = any_task();
                            state.switch_to(next);
                            if state.leaving().is_some() {
                                kani::cover!(repicked, "a re-pick, then a switch");
                                switched = true;
                                dying_made_current = on_cpu == OnCpu::Dying(next);
                            } else {
                                repicked = true;
                            }
                        }
                    }
                    Err(_) => {
                        kani::cover!(switched, "a write refused after a switch");
                    }
                }
            }
            if let Some(at_last_check) = at_last_check {
                assert!(state.leaving().is_some() == (state.on_cpu() != at_last_check));
            }
            step += 1;
        }
        kani::cover!(tokens[0].is_some() && tokens[1].is_some(), "two tokens held");
    }
}
