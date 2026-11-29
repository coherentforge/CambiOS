// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! User FP/SIMD register state on aarch64 (ADR-041 § 2, § 3).
//!
//! The kernel is built soft-float and holds no FP/SIMD state (ADR-041
//! § 1; `make check-aarch64-fpsimd` checks the binary), so a task's
//! v0-v31, `FPCR` and `FPSR` are untouched from the moment it leaves the
//! CPU until the kernel switches to another task. The state is therefore
//! saved and restored at the task switch only, never on a trap that
//! returns to the same task:
//!
//! - [`fp_switch_out`] runs inside the scheduler's critical section, from
//!   the portable hint builder, before the lock is dropped: it saves the
//!   registers into the outgoing owner's area and records the incoming
//!   slot as this CPU's owner.
//! - [`fp_switch_in`] runs where the architecture applies the hint, with
//!   interrupts masked and before the general-purpose registers are
//!   restored: it restores the incoming task's area.
//! - Every return to EL0 checks that the owner names the task being
//!   resumed (`fp_owner_mismatch_halt`); a mismatch is a switch path that
//!   missed one of the two halves.
//!
//! One area per global task slot, indexed like `TASK_CPU_MAP`. Slot 0 is
//! every CPU's idle task, has no user state, and is never saved or
//! restored.
//!
//! `fpsimd_save` and `fpsimd_restore` are the only FP/SIMD instructions
//! the kernel binary may contain; `tools/check-aarch64-fpsimd.py` names
//! them in its allow-list.

use core::cell::UnsafeCell;

use super::percpu;
use crate::MAX_TASKS;

/// HARDWARE: the Armv8-A FP/SIMD register file visible to EL0 (Arm
/// Architecture Reference Manual, B1.2.1): v0-v31 at 128 bits each plus
/// the 32-bit `FPCR` and `FPSR`, each kept in a 64-bit word here. This is
/// the complete record of what EL0 can hold only while
/// `CPACR_EL1.ZEN` = `SMEN` = 0 (`enable_fpsimd`); SVE or SME would add
/// Z, P, FFR and ZA (ADR-041 § 4).
pub const USER_FP_STATE_BYTES: usize = 528;

/// One task's FP/SIMD state while it is not on a CPU.
///
/// The field offsets are the ones `fpsimd_save` / `fpsimd_restore` use
/// (`v[i]` at `16 * i`, `fpcr` at 512, `fpsr` at 520); the assertions
/// below pin them.
#[repr(C, align(16))]
pub struct UserFpState {
    /// v0-v31, each 128 bits, little-endian byte image.
    pub v: [[u8; 16]; 32],
    /// Floating-point Control Register (low 32 bits meaningful).
    pub fpcr: u64,
    /// Floating-point Status Register (low 32 bits meaningful).
    pub fpsr: u64,
}

const _: () = assert!(core::mem::size_of::<UserFpState>() == USER_FP_STATE_BYTES);
const _: () = assert!(core::mem::align_of::<UserFpState>() == 16);
const _: () = assert!(core::mem::offset_of!(UserFpState, v) == 0);
const _: () = assert!(core::mem::offset_of!(UserFpState, fpcr) == 512);
const _: () = assert!(core::mem::offset_of!(UserFpState, fpsr) == 520);

impl UserFpState {
    /// The reset image a new task starts from (ADR-041 § 2): every
    /// vector register zero, `FPCR` = 0 (round to nearest, no traps,
    /// default NaN and flush-to-zero off), `FPSR` = 0 (no flags).
    pub const RESET: UserFpState = UserFpState {
        v: [[0; 16]; 32],
        fpcr: 0,
        fpsr: 0,
    };
}

/// One slot of [`USER_FP_STATE`]: an `UnsafeCell` reached through a raw
/// pointer only, never a `static mut`.
#[repr(transparent)]
pub struct FpSlot(UnsafeCell<UserFpState>);

// SAFETY: the single-owner protocol of ADR-041 § 2. Slot `s` is written
// only by the CPU that switches task `s` out (`fp_switch_out`, inside
// that CPU's scheduler critical section, in the same section that moves
// `s` away from Running) and read only by the CPU that switches task `s`
// in (`fp_switch_in`, after a critical section of its own scheduler lock
// made `s` Running there); a task is Running on at most one CPU and a
// migration takes both schedulers' locks, so every save of `s`
// happens-before every later restore of `s` and no two accesses to the
// cell are concurrent. `fp_state_reset(s)` runs at claim, before the slot
// is live on any CPU, and at release, after the terminal switch on the
// CPU the task died on, when no owner field names `s`. The scheduler
// lock orders all of it; the cell needs no lock of its own.
unsafe impl Sync for FpSlot {}

/// ARCHITECTURAL: one FP/SIMD save area per global task slot; the width
/// tracks `MAX_TASKS` because the index is the task-slot namespace that
/// `TASK_CPU_MAP`, `TASK_GENERATION` and `TASK_SLOT_BITMAP` share
/// (ADR-034 § 4, ADR-041 § 2). 256 × 528 B = 132 KiB of zero-initialised
/// `.bss`. Moves with the task slots if they go under ADR-008 sizing.
static USER_FP_STATE: [FpSlot; MAX_TASKS] =
    [const { FpSlot(UnsafeCell::new(UserFpState::RESET)) }; MAX_TASKS];

/// The area of slot `slot`, or `None` for slot 0 (idle, no user state)
/// and for a slot outside the namespace. Pure index logic; the pointer
/// is used only under the single-owner protocol above.
#[inline]
fn area(slot: u32) -> Option<*mut UserFpState> {
    if slot == 0 {
        return None;
    }
    USER_FP_STATE.get(slot as usize).map(|cell| cell.0.get())
}

/// Write slot `slot`'s area with the reset image (ADR-041 § 2): called
/// by `claim_task_slot` before the slot is live anywhere, so the task's
/// first dispatch restores a fresh FP unit, and by `release_task_slot`
/// after the task's terminal switch, so a dead task's registers do not
/// sit in kernel memory until the slot is reused. Slot 0 and an
/// out-of-range slot are no-ops.
pub fn fp_state_reset(slot: usize) {
    let Ok(slot) = u32::try_from(slot) else { return };
    let Some(ptr) = area(slot) else { return };
    // SAFETY: `ptr` is a valid, 16-aligned pointer into `USER_FP_STATE`
    // (from `area`), and the caller holds the slot's sole access at this
    // moment (the claim has not yet published the slot; the release
    // follows the terminal switch and no CPU's owner field names it).
    // The reset image is all zeros, so a byte fill is the image.
    unsafe { ptr.write_bytes(0, 1) };
}

extern "C" {
    /// Save v0-v31, `FPCR` and `FPSR` into `*area`.
    ///
    /// # Safety
    /// `area` is valid, 16-byte aligned and sized for a whole
    /// `UserFpState`; the caller runs with interrupts masked and is the
    /// CPU that owns the slot's access at that moment (ADR-041 § 2).
    pub fn fpsimd_save(area: *mut UserFpState);

    /// Load v0-v31, `FPCR` and `FPSR` from `*area`.
    ///
    /// # Safety
    /// As [`fpsimd_save`].
    pub fn fpsimd_restore(area: *const UserFpState);
}

// ADR-041 § 3: the two routines below are the only FP/SIMD instructions
// the kernel binary may contain. The soft-float target forbids the
// compiler the vector unit; the assembler is told here, for these two
// symbols only, that the instructions exist. Sixteen pairs of Q
// registers at 32 bytes a pair fill v[0..512]; FPCR and FPSR follow at
// 512 and 520 (the `UserFpState` layout, asserted above).
#[cfg(not(any(fuzzing, test)))]
core::arch::global_asm!(
    ".arch_extension fp",
    ".arch_extension simd",
    ".global fpsimd_save",
    "fpsimd_save:",
    "stp q0,  q1,  [x0, #0]",
    "stp q2,  q3,  [x0, #32]",
    "stp q4,  q5,  [x0, #64]",
    "stp q6,  q7,  [x0, #96]",
    "stp q8,  q9,  [x0, #128]",
    "stp q10, q11, [x0, #160]",
    "stp q12, q13, [x0, #192]",
    "stp q14, q15, [x0, #224]",
    "stp q16, q17, [x0, #256]",
    "stp q18, q19, [x0, #288]",
    "stp q20, q21, [x0, #320]",
    "stp q22, q23, [x0, #352]",
    "stp q24, q25, [x0, #384]",
    "stp q26, q27, [x0, #416]",
    "stp q28, q29, [x0, #448]",
    "stp q30, q31, [x0, #480]",
    "mrs x1, fpcr",
    "mrs x2, fpsr",
    "str x1, [x0, #512]",
    "str x2, [x0, #520]",
    "ret",

    ".global fpsimd_restore",
    "fpsimd_restore:",
    "ldp q0,  q1,  [x0, #0]",
    "ldp q2,  q3,  [x0, #32]",
    "ldp q4,  q5,  [x0, #64]",
    "ldp q6,  q7,  [x0, #96]",
    "ldp q8,  q9,  [x0, #128]",
    "ldp q10, q11, [x0, #160]",
    "ldp q12, q13, [x0, #192]",
    "ldp q14, q15, [x0, #224]",
    "ldp q16, q17, [x0, #256]",
    "ldp q18, q19, [x0, #288]",
    "ldp q20, q21, [x0, #320]",
    "ldp q22, q23, [x0, #352]",
    "ldp q24, q25, [x0, #384]",
    "ldp q26, q27, [x0, #416]",
    "ldp q28, q29, [x0, #448]",
    "ldp q30, q31, [x0, #480]",
    "ldr x1, [x0, #512]",
    "ldr x2, [x0, #520]",
    "msr fpcr, x1",
    "msr fpsr, x2",
    "ret",
);

/// Linker stand-ins for the fuzz and host-test builds, where the
/// `global_asm!` above is gated out (same shape as `fuzz_asm_stubs` in
/// the parent module). Nothing on a host reaches them.
#[cfg(any(fuzzing, test))]
mod host_stubs {
    use super::UserFpState;

    #[unsafe(no_mangle)]
    pub extern "C" fn fpsimd_save(_area: *mut UserFpState) {}

    #[unsafe(no_mangle)]
    pub extern "C" fn fpsimd_restore(_area: *const UserFpState) {}
}

/// Switch-out half (ADR-041 § 3 step 1). Called by the portable hint
/// builder inside the scheduler's critical section, after it decided to
/// resume `next_slot` and before the lock drops: if this CPU owns a
/// task's FP state, save it into that task's area; then record
/// `next_slot` as the owner. The owner moves here, not at the restore,
/// so that from the moment the lock drops no CPU's owner field names a
/// slot whose task is not Running on that CPU.
#[cfg(target_os = "none")]
pub fn fp_switch_out(next_slot: u32) {
    // SAFETY: the caller holds this CPU's scheduler `IrqSpinlock`, so
    // interrupts are masked and nothing else on this CPU touches its
    // `PerCpu`; TPIDR_EL1 was initialised before the first scheduler
    // lock was taken.
    let pc = unsafe { percpu::current_percpu_mut() };
    if let Some(ptr) = area(pc.fp_owner_slot()) {
        // SAFETY: `ptr` is a valid, 16-aligned `UserFpState` (from
        // `area`); interrupts are masked (scheduler lock held); this CPU
        // is the owner of that slot's access, because the owner field is
        // written only here, under this lock, and the slot's task was
        // Running on this CPU until this critical section (ADR-041 § 2).
        unsafe { fpsimd_save(ptr) };
    }
    pc.set_fp_owner_slot(next_slot);
}

/// Switch-in half (ADR-041 § 3 step 2). Called where the architecture
/// applies a `ContextSwitchHint`, with interrupts masked and before the
/// incoming task's general-purpose registers are restored: record
/// `task_slot` as this CPU's current task and, unless it is the idle
/// slot, load its area into the registers. The current-task write is
/// here, in the same call as the restore, so the EL0-exit check compares
/// a value written at switch-out against one written at switch-in: a
/// path that skips either half trips it.
#[cfg(target_os = "none")]
pub fn fp_switch_in(task_slot: u32) {
    // SAFETY: the hint is applied in the timer ISR or under the
    // `daifset` of `yield_save_and_switch`, both with interrupts masked,
    // so this CPU's `PerCpu` has no other accessor; TPIDR_EL1 is set.
    let pc = unsafe { percpu::current_percpu_mut() };
    pc.set_current_task_id(task_slot);
    if let Some(ptr) = area(task_slot) {
        // SAFETY: `ptr` is a valid, 16-aligned `UserFpState` (from
        // `area`); interrupts are masked; the scheduler marked
        // `task_slot` Running on this CPU under its lock before the hint
        // was returned, no other CPU migrates a Running task, and the
        // slot is not released while Running, so this CPU holds the
        // slot's access and every earlier save of it happens-before this
        // load (ADR-041 § 2).
        unsafe { fpsimd_restore(ptr) };
    }
}

/// Host-test stubs: no TPIDR_EL1 and no vector unit under `cargo test`.
#[cfg(not(target_os = "none"))]
pub fn fp_switch_out(_next_slot: u32) {}

/// Host-test stub, see [`fp_switch_out`].
#[cfg(not(target_os = "none"))]
pub fn fp_switch_in(_task_slot: u32) {}

/// The EL0-return check failed (ADR-041 § 3): the exit path found this
/// CPU's FP/SIMD owner differing from the task it is about to resume.
/// Called from the three `eret` paths with interrupts masked; `frame` is
/// the `SavedContext` about to be restored. A kernel invariant broken is
/// a decision, not a continue (ADR-040 § 4 shape): report and halt.
#[unsafe(no_mangle)]
extern "C" fn fp_owner_mismatch_halt(frame: *const super::SavedContext, owner: u64, current: u64) -> ! {
    // SAFETY: `frame` is the exit path's own `SavedContext` on this CPU's
    // kernel stack, fully written before the exit sequence began.
    let elr = unsafe { (*frame).elr_el1 };
    // SAFETY: as above; the same frame, a second field.
    let spsr = unsafe { (*frame).spsr_el1 };
    // SAFETY: TPIDR_EL1 is set on every CPU that can reach an EL0 return.
    let cpu = unsafe { percpu::current_percpu().cpu_id() };
    crate::println!(
        "\n!!! KERNEL FAULT !!!\n  Type: FP/SIMD owner mismatch at EL0 return (ADR-041 § 3)\n  CPU: {}\n  Owner slot: {}\n  Resuming slot: {}\n  ELR: {:#x}\n  SPSR: {:#x}",
        cpu, owner, current, elr, spsr
    );
    crate::halt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_the_assembly() {
        assert_eq!(core::mem::size_of::<UserFpState>(), 528);
        assert_eq!(core::mem::offset_of!(UserFpState, fpcr), 512);
        assert_eq!(core::mem::offset_of!(UserFpState, fpsr), 520);
        assert_eq!(core::mem::size_of::<FpSlot>(), 528);
        assert_eq!(core::mem::align_of::<FpSlot>(), 16);
    }

    #[test]
    fn idle_and_out_of_range_slots_have_no_area() {
        assert!(area(0).is_none());
        assert!(area(MAX_TASKS as u32).is_none());
        assert!(area(u32::MAX).is_none());
        assert!(area(1).is_some());
        assert!(area((MAX_TASKS - 1) as u32).is_some());
    }

    #[test]
    fn areas_are_distinct_and_aligned() {
        let a = area(1).unwrap() as usize;
        let b = area(2).unwrap() as usize;
        assert_eq!(b - a, USER_FP_STATE_BYTES);
        assert_eq!(a % 16, 0);
    }

    #[test]
    fn reset_writes_the_zero_image() {
        let ptr = area(3).unwrap();
        // SAFETY: test-only single-threaded access to the static.
        unsafe {
            (*ptr).v[7] = [0xAB; 16];
            (*ptr).fpcr = 0x0400_0000;
            (*ptr).fpsr = 0x1F;
        }
        fp_state_reset(3);
        // SAFETY: as above.
        let (v7, fpcr, fpsr) = unsafe { ((*ptr).v[7], (*ptr).fpcr, (*ptr).fpsr) };
        assert_eq!(v7, [0; 16]);
        assert_eq!(fpcr, 0);
        assert_eq!(fpsr, 0);
        // Slot 0 and out-of-range slots are accepted and do nothing.
        fp_state_reset(0);
        fp_state_reset(MAX_TASKS);
        fp_state_reset(usize::MAX);
    }
}
