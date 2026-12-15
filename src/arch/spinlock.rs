// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Spinlock implementations for synchronizing kernel state
//!
//! Two variants:
//! - `Spinlock<T>`: basic spinlock, suitable for locks never acquired from ISR context
//! - `IrqSpinlock<T>`: saves/disables interrupts before acquiring, prevents same-CPU
//!   deadlock when a timer ISR fires while the lock is held
//!
//! On SMP, `IrqSpinlock` is required for any lock that might be contended from
//! both thread context and ISR context (e.g., SCHEDULER, TIMER).
//!
//! **A holder is never descheduled.** Interrupts stay on while a plain
//! `Spinlock` is held (syscall handlers are preemptible), but the timer
//! and reschedule handlers switch tasks only while this CPU's
//! `PREEMPT_DEPTH` is zero. `Spinlock::lock` / `try_lock` raise the
//! count before the acquire attempt (a waiter is not preemptible either,
//! which closes the acquire-then-count window) and the guard lowers it
//! after the release. An `IrqSpinlock` holder has interrupts masked, so
//! it needs no count. See `crate::PREEMPT_DEPTH` for the deadlock this
//! closes (ADR-001 § Divergence 2026-10-28).

use core::sync::atomic::{AtomicBool, Ordering};
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};

/// A simple spinlock for mutual exclusion
pub struct Spinlock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

impl<T> Spinlock<T> {
    /// Create a new spinlock protecting the given data
    pub const fn new(data: T) -> Self {
        Spinlock {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }
    
    /// Acquire the lock (spins until available). The calling CPU is
    /// non-preemptible from here until the guard drops.
    pub fn lock(&self) -> SpinlockGuard<'_, T> {
        crate::preempt_disable();
        // Spin until we can acquire the lock
        loop {
            match self.locked.compare_exchange(
                false,
                true,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return SpinlockGuard { lock: self },
                Err(_) => {
                    // Lock is held, spin
                    core::hint::spin_loop();
                }
            }
        }
    }
    
    /// Try to acquire the lock without spinning
    pub fn try_lock(&self) -> Option<SpinlockGuard<'_, T>> {
        crate::preempt_disable();
        match self.locked.compare_exchange(
            false,
            true,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => Some(SpinlockGuard { lock: self }),
            Err(_) => {
                crate::preempt_enable();
                None
            }
        }
    }

    /// Try to acquire the lock without spinning and without the
    /// preemption count: for a CPU that is halting with a report
    /// (ADR-040 § 4, "no counted lock").
    ///
    /// `try_lock` raises `PREEMPT_DEPTH`, which is indexed by a CPU id
    /// read from per-CPU data. A CPU reporting a fault cannot assume that
    /// read works: the fault may be the per-CPU anchor itself, and then
    /// the report faults at the same place, once per attempt, down the
    /// stack.
    ///
    /// Contract: interrupts are masked on the calling CPU from this call
    /// until the guard drops, and the caller does not yield. That is what
    /// the count exists to guarantee (a holder is never descheduled), so
    /// a caller that already has it needs no count. Breaking the contract
    /// costs liveness, not memory safety: another CPU could spin on a
    /// lock whose holder is not running.
    pub fn try_lock_uncounted(&self) -> Option<UncountedSpinlockGuard<'_, T>> {
        match self.locked.compare_exchange(
            false,
            true,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => Some(UncountedSpinlockGuard { lock: self }),
            Err(_) => None,
        }
    }
}

/// RAII guard for a spinlock taken with [`Spinlock::try_lock_uncounted`]:
/// its drop releases the lock and touches no per-CPU data.
pub struct UncountedSpinlockGuard<'a, T> {
    lock: &'a Spinlock<T>,
}

impl<'a, T> Deref for UncountedSpinlockGuard<'a, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: The guard exists only while the lock is held (Acquire
        // ordering), so we have exclusive access to the UnsafeCell contents.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T> DerefMut for UncountedSpinlockGuard<'a, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The guard exists only while the lock is held (Acquire
        // ordering) and &mut self guarantees we are the sole accessor.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T> Drop for UncountedSpinlockGuard<'a, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

// SAFETY: Spinlock<T> can be sent between threads if T: Send, because
// the spinlock ensures only one thread accesses the inner T at a time.
unsafe impl<T: Send> Send for Spinlock<T> {}
// SAFETY: Spinlock<T> can be shared between threads (&Spinlock<T> is Send)
// because all access goes through lock() which enforces mutual exclusion
// via an atomic compare-exchange.
unsafe impl<T: Send> Sync for Spinlock<T> {}

/// RAII guard for a spinlock
pub struct SpinlockGuard<'a, T> {
    lock: &'a Spinlock<T>,
}

impl<'a, T> Deref for SpinlockGuard<'a, T> {
    type Target = T;
    
    fn deref(&self) -> &Self::Target {
        // SAFETY: The SpinlockGuard exists only while the lock is held (Acquire
        // ordering), so we have exclusive access to the UnsafeCell contents.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T> DerefMut for SpinlockGuard<'a, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The SpinlockGuard exists only while the lock is held (Acquire
        // ordering) and &mut self guarantees we are the sole accessor.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T> Drop for SpinlockGuard<'a, T> {
    fn drop(&mut self) {
        // Release the lock, then allow preemption again. This order
        // matters: lowering the count first would reopen a window in
        // which the timer could switch us out while the lock is still
        // held. A tick landing between the two sees a released lock and
        // a non-zero count and simply waits for the next tick.
        self.lock.locked.store(false, Ordering::Release);
        crate::preempt_enable();
    }
}

// ============================================================================
// Interrupt-save/restore helpers (arch-specific)
// ============================================================================

/// Save current interrupt state and disable interrupts.
/// Returns an opaque token to restore the previous state.
///
/// Delegates to the active backend's `arch::irq_save_disable()` so the
/// privileged mask instruction is `target_os = "none"`-gated per arch
/// (x86_64 `cli`, aarch64 `daifset`, riscv64 `csrci`); host-test builds
/// resolve to a no-op stub. This is why `IrqSpinlock` actually masks
/// interrupts on all three kernel arches, not just x86_64.
#[inline(always)]
fn save_and_disable_interrupts() -> usize {
    crate::arch::irq_save_disable()
}

/// Restore interrupt state from a previously saved token.
///
/// Delegates to `arch::irq_restore()`, which re-enables interrupts only if
/// the token shows they were enabled at save time (so nested holds never
/// prematurely unmask).
#[inline(always)]
fn restore_interrupts(saved: usize) {
    crate::arch::irq_restore(saved);
}

// ============================================================================
// IrqSpinlock — interrupt-disabling spinlock
// ============================================================================

/// A spinlock that disables interrupts while held.
///
/// Prevents same-CPU deadlock: if a timer ISR fires while this lock is held,
/// the ISR cannot attempt to acquire the same lock because interrupts are
/// disabled. On drop, the guard restores the previous interrupt state.
///
/// Use this for locks accessed from both thread context and ISR context
/// (SCHEDULER, TIMER). Use plain `Spinlock` for locks that are never
/// acquired from ISR context (IPC_MANAGER, CAPABILITY_MANAGER, etc.).
pub struct IrqSpinlock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

impl<T> IrqSpinlock<T> {
    /// Create a new interrupt-disabling spinlock.
    pub const fn new(data: T) -> Self {
        IrqSpinlock {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    /// Acquire the lock: save and disable interrupts, then spin until available.
    pub fn lock(&self) -> IrqSpinlockGuard<'_, T> {
        let saved = save_and_disable_interrupts();
        loop {
            match self.locked.compare_exchange(
                false,
                true,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return IrqSpinlockGuard { lock: self, saved_irq_state: saved },
                Err(_) => core::hint::spin_loop(),
            }
        }
    }

    /// Try to acquire without spinning. Disables interrupts only on success.
    pub fn try_lock(&self) -> Option<IrqSpinlockGuard<'_, T>> {
        let saved = save_and_disable_interrupts();
        match self.locked.compare_exchange(
            false,
            true,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => Some(IrqSpinlockGuard { lock: self, saved_irq_state: saved }),
            Err(_) => {
                // Failed — restore interrupts before returning
                restore_interrupts(saved);
                None
            }
        }
    }
}

/// SAFETY: Mutual exclusion via atomic CAS with interrupt disable.
/// IrqSpinlock additionally saves/restores interrupt state, preventing
/// same-CPU deadlock when a timer ISR fires while the lock is held.
unsafe impl<T: Send> Send for IrqSpinlock<T> {}
/// SAFETY: Same as Send — atomic CAS + interrupt disable guarantees exclusive access.
unsafe impl<T: Send> Sync for IrqSpinlock<T> {}

/// RAII guard for IrqSpinlock. Restores interrupt state on drop.
pub struct IrqSpinlockGuard<'a, T> {
    lock: &'a IrqSpinlock<T>,
    saved_irq_state: usize,
}

impl<'a, T> Deref for IrqSpinlockGuard<'a, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Lock is held (Acquire ordering), exclusive access guaranteed.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T> DerefMut for IrqSpinlockGuard<'a, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Lock is held, &mut self guarantees sole accessor.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T> Drop for IrqSpinlockGuard<'a, T> {
    fn drop(&mut self) {
        // Release lock, then restore interrupts
        self.lock.locked.store(false, Ordering::Release);
        restore_interrupts(self.saved_irq_state);
    }
}
