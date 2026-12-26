// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Architecture abstraction layer
//!
//! Re-exports the active architecture's primitives. Portable modules (spinlock)
//! live directly under `arch/`. Architecture-specific modules live under
//! `arch/<target>/` and are selected at compile time via `#[cfg(target_arch)]`.
//!
//! ## Adding a new architecture
//!
//! 1. Create `arch/<target>/mod.rs` with the same public API as `x86_64/mod.rs`
//! 2. Add a `#[cfg(target_arch = "<target>")]` block below
//! 3. Implement: SavedContext, a trap exit that restores the SavedContext
//!    its handler returned, yield_save_and_switch, privilege setup, syscall entry
//! 4. Hand each scheduler entry the real frame (ADR-001 § Task Migration):
//!    `on_timer_isr`, `on_resched_ipi` and `on_voluntary_yield` take the
//!    address of the frame the trap or the yield trampoline just pushed, on
//!    the stack the CPU is running on. The scheduler refuses an entry whose
//!    frame is not on the kernel stack of the task it records the CPU as
//!    running, and counts the refusal.
//! 5. Keep interrupts masked from each of those calls until the stack
//!    switch onto the frame it returns, and call the scheduler from no trap
//!    that ignores the mask (NMI, machine check, double fault, a kernel-mode
//!    synchronous exception). Two reasons: the entry check does not cover
//!    the exit path that runs after the call returns, and such a trap would
//!    spin on the scheduler lock if its CPU held it. `make
//!    check-sched-entries` fails on each new caller until it is checked
//!    against both and added by hand to `tools/sched-entry-sites.txt`.
//! 6. Provide `run_on_stack`, and move each CPU's boot context onto its
//!    idle stack with it before that CPU first enables interrupts: every
//!    stack the scheduler records is a `KERNEL_STACK_SIZE` kernel-heap
//!    allocation, never a bootloader's stack.

// Portable modules (no architecture-specific code)
pub mod mmio;
pub mod spinlock;

// Architecture-specific modules
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "riscv64")]
pub use riscv64::*;

/// The riscv64 trap vector's entry-branch check (ADR-040 § 9): pure
/// logic with no backend dependency, so the host test build compiles it
/// on every architecture and `make test` runs its tests, which no
/// riscv64 host does. The riscv64 backend reaches it through this path.
#[cfg(any(target_arch = "riscv64", test))]
#[path = "riscv64/entry_branch.rs"]
pub mod riscv64_entry_branch;

/// The aarch64 interrupt classifier `timer_isr_inner` acts on: pure logic
/// with no backend dependency, declared here for the same reason as
/// `riscv64_entry_branch` (CI's test host is x86_64). The aarch64 backend
/// reaches it through this path.
#[cfg(any(target_arch = "aarch64", test))]
#[path = "aarch64/irq_class.rs"]
pub mod aarch64_irq_class;

/// The APIC timer calibration window `apic::calibrate_against_pit` reads
/// off the PIT: pure logic with no backend dependency, declared here for
/// the same reason as `riscv64_entry_branch` (a test host that is not
/// x86_64 still runs its tests). The x86_64 backend reaches it through
/// this path.
#[cfg(any(target_arch = "x86_64", test))]
#[path = "x86_64/pit_window.rs"]
pub mod x86_64_pit_window;

// ============================================================================
// Portable TLB shootdown wrapper
// ============================================================================

/// Invalidate a range of pages across all CPUs.
///
/// Portable wrapper over the arch-specific TLB shootdown. Called by
/// channel close/revoke and process exit to ensure no CPU caches
/// stale mappings after unmap.
///
/// # Safety
///
/// The page table modifications (unmaps) must already be visible in
/// memory before calling this. Must be called at ring 0 / EL1.
#[cfg(target_arch = "x86_64")]
#[inline]
pub unsafe fn tlb_shootdown_range(virt_addr: u64, page_count: u32) {
    // SAFETY: caller guarantees page table mods are committed.
    unsafe { x86_64::tlb::shootdown_range(virt_addr, page_count) }
}

/// AArch64 variant: TLBI broadcast instructions (hardware-mediated, no IPI).
///
/// # Safety
///
/// The page table modifications (unmaps) must already be visible in memory
/// before calling this. Must be called at EL1.
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn tlb_shootdown_range(virt_addr: u64, page_count: u32) {
    // AArch64 shootdown_range is inherently safe (TLBI + DSB + ISB),
    // but we wrap it as unsafe to match the portable API contract.
    aarch64::tlb::shootdown_range(virt_addr, page_count as usize);
}

/// RISC-V variant: local `sfence.vma` plus cross-hart broadcast via
/// SBI IPI when other harts are online.
///
/// # Safety
///
/// The page table modifications (unmaps) must already be visible in memory
/// before calling this. Must be called in S-mode.
#[cfg(target_arch = "riscv64")]
#[inline]
pub unsafe fn tlb_shootdown_range(virt_addr: u64, page_count: u32) {
    // SAFETY: Local sfence.vma is safe from S-mode. Cross-hart
    // coherence is provided via SBI IPI per ADR-013 Decision 5.
    riscv64::tlb::shootdown_range(virt_addr, page_count as usize);
}
