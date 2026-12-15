// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Kani proof harnesses for the kernel's typed user-buffer slices
//! (`UserReadSlice` / `UserWriteSlice`, ADR-020,
//! `src/syscalls/user_slice.rs`).
//!
//! Proves the cheap-validation contract at the syscall boundary:
//! every invocation of `UserReadSlice::validate` / `UserWriteSlice::validate`
//! either rejects with `SyscallError::InvalidArg` or returns a slice
//! whose `(addr, len)` lie inside the canonical user range and whose
//! arithmetic does not overflow. These are the structural invariants
//! that handler-side `read_into` / `write_from` rely on at copy time.
//!
//! The proven module (`src/syscalls/user_slice.rs`) is included via
//! `#[path]` — no fork, no copy. The kernel file contains:
//!
//! ```text
//! use super::SyscallError;
//! use super::dispatcher::SyscallContext;
//! ```
//!
//! Including the file at this crate's root makes `super::` resolve to
//! `crate::*`, so this crate provides crate-root stubs for
//! `SyscallError` and `dispatcher::SyscallContext`. Same pattern as
//! capability-proofs's `crate::ipc::*` stubs, adapted for the
//! `super::`-style imports.
//!
//! The page-walk helpers further down `user_slice.rs`
//! (`read_user_buffer` / `write_user_buffer` and the `user_page_phys`
//! check they share) reference `crate::hhdm_offset`,
//! `crate::memory::{UserAccess, paging::*}` and
//! `crate::boot::{MemoryRegion, MemoryRegionKind, try_info}`. Those are
//! stubbed with type-compatible no-op implementations: the proofs
//! only exercise `validate()` and never call the helpers, so the
//! stubs never run. `MemoryRegionKind` keeps the kernel's exact
//! variant list, because `user_slice.rs` matches on it exhaustively:
//! a variant added on one side only fails this crate's build.
//!
//! Run with `cargo kani` from this directory.

extern crate alloc;

// ============================================================================
// Crate-root stubs — these resolve `super::*` references inside the
// included `user_slice.rs`.
// ============================================================================

/// Mirror of `crate::syscalls::SyscallError`. user_slice.rs only constructs
/// the `InvalidArg` variant; that is the only variant the stub needs to
/// expose for the include to type-check.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SyscallError {
    InvalidArg = -1,
}

pub mod dispatcher {
    //! Stand-in for `crate::syscalls::dispatcher::SyscallContext`.
    //! `validate()` reads only `ctx.page_table_root`; the rest of the
    //! kernel's struct is omitted.

    pub struct SyscallContext {
        pub page_table_root: u64,
    }
}

// ============================================================================
// Stubs for kernel-side names that `user_slice.rs` references in function
// bodies. The proofs only exercise `validate()`; these are never called.
// ============================================================================

/// Stub for `crate::hhdm_offset()`. Real kernel returns the Limine HHDM
/// base; the proven path never calls this so any value is fine.
pub fn hhdm_offset() -> u64 {
    0
}

pub mod memory {
    /// Mirror of `crate::memory::UserAccess`: the direction a kernel copy
    /// asks `paging::translate_user` for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UserAccess {
        Read,
        Write,
    }

    /// Stub mirroring the kernel's `crate::memory::paging` module.
    /// The kernel ships two implementations (one per cfg-arch); both
    /// expose `page_table_from_root` and `translate_user`, but with
    /// different page-table types (`OffsetPageTable<'static>` on x86_64,
    /// `PageTableRef` on others). For the proof crate the type is
    /// irrelevant: `validate()` never calls these functions, and the
    /// only call site (`user_page_phys`) only does
    /// `let mut pt = ...; translate_user(&mut pt, vaddr, access)`. A
    /// unit-struct `OffsetPageTable<'a>` satisfies it on any arch.
    pub mod paging {
        /// Arch-agnostic stub. Named to match the x86_64 kernel-side
        /// type for symmetry; the only requirement is that
        /// `translate_user(&mut Self, _, _) -> Option<u64>` type-checks.
        pub struct OffsetPageTable<'a> {
            _phantom: core::marker::PhantomData<&'a ()>,
        }

        /// # Safety
        /// Stub — never called from proven paths. Real kernel walks PML4.
        pub unsafe fn page_table_from_root(_root_phys: u64) -> OffsetPageTable<'static> {
            OffsetPageTable {
                _phantom: core::marker::PhantomData,
            }
        }

        /// Stub. Always returns `None`; the proven path never calls this.
        pub fn translate_user(
            _pt: &mut OffsetPageTable,
            _virt_addr: u64,
            _access: super::UserAccess,
        ) -> Option<u64> {
            None
        }
    }
}

pub mod boot {
    //! Stand-ins for the `crate::boot` names `user_page_phys` uses to
    //! check that a frame is RAM. Never reached from a proof.

    /// Mirror of `crate::boot::MemoryRegion`.
    #[derive(Clone, Copy, Debug)]
    pub struct MemoryRegion {
        pub base: u64,
        pub length: u64,
        pub kind: MemoryRegionKind,
    }

    /// Mirror of `crate::boot::MemoryRegionKind`, every variant, in the
    /// kernel's order: `region_kind_is_ram` matches on all of them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MemoryRegionKind {
        Usable,
        Reserved,
        AcpiReclaimable,
        AcpiNvs,
        BadMemory,
        BootloaderReclaimable,
        ExecutableAndModules,
        Framebuffer,
        Unknown(u64),
    }

    /// Stand-in for `crate::boot::BootInfo`; only `memory_regions` is used.
    pub struct BootInfo;

    impl BootInfo {
        pub fn memory_regions(&self) -> &[MemoryRegion] {
            &[]
        }
    }

    /// Stub for `crate::boot::try_info`. Always `None`, as in the kernel
    /// before boot info is published.
    pub fn try_info() -> Option<&'static BootInfo> {
        None
    }
}

// ============================================================================
// Proven kernel source. `super::*` references inside this module resolve
// to the crate-root stubs above.
// ============================================================================

#[path = "../../../src/syscalls/user_slice.rs"]
pub mod user_slice;

// ============================================================================
// Kani proofs
// ============================================================================

#[cfg(kani)]
mod proofs {
    use super::dispatcher::SyscallContext;
    use super::user_slice::{MAX_USER_BUFFER, USER_SPACE_END, UserReadSlice, UserWriteSlice};
    use super::SyscallError;

    // MAX_USER_BUFFER and USER_SPACE_END are imported (above) directly
    // from the included kernel module rather than re-stated. They are
    // `pub(super)` in user_slice.rs, which once mounted at this crate's
    // root resolves to `pub(in crate)`, so the proof module can reach
    // them. Importing instead of hand-copying makes drift impossible: the
    // harnesses always constrain against the exact values `validate()`
    // enforces. A stale hand-copy (4096 vs the kernel's real 16384) is
    // what made the `*_len_over_max_buffer_rejects` harnesses unsound —
    // surfaced only by x86_64 CI, because aarch64 Kani false-greened them.
    // USER_SPACE_END remains arch-conditional in the kernel; importing it
    // picks up whichever value the active target compiled.

    fn any_ctx() -> SyscallContext {
        SyscallContext { page_table_root: kani::any() }
    }

    // ========================================================================
    // Tier R — `UserReadSlice::validate` invariants
    // ========================================================================

    /// U1.1 — Zero length validates unconditionally.
    ///
    /// For any page_table_root (kernel or user) and any address (canonical or not),
    /// `validate(ctx, addr, 0)` returns `Ok`. The kernel's contract is
    /// "zero-length reads are no-ops"; this is the base case.
    #[kani::proof]
    fn proof_read_zero_len_always_ok() {
        let ctx = any_ctx();
        let addr: u64 = kani::any();
        let result = UserReadSlice::validate(&ctx, addr, 0);
        assert!(result.is_ok());
    }

    /// U1.2 — Non-zero length with kernel-task `page_table_root == 0` is rejected.
    ///
    /// Captures the kernel-task carve-out: kernel tasks have no user
    /// address space, so any user-pointer copy is meaningless and must
    /// fail at the cheap-check stage.
    #[kani::proof]
    fn proof_read_kernel_root_with_nonzero_len_rejects() {
        let ctx = SyscallContext { page_table_root: 0 };
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0);

        let result = UserReadSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U1.3 — Length above `MAX_USER_BUFFER` (4 KiB) is rejected.
    ///
    /// The 4 KiB cap bounds the per-page-walk work in
    /// `copy_from_user_pages`. Any value above it is rejected before
    /// any page walk is attempted.
    #[kani::proof]
    fn proof_read_len_over_max_buffer_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0); // isolate the len check from the page_table_root check
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > MAX_USER_BUFFER);

        let result = UserReadSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U1.4 — Address arithmetic that overflows `u64::MAX` is rejected.
    ///
    /// `addr.checked_add(len)` returning `None` must produce
    /// `Err(InvalidArg)`. Without this, a downstream page walk would
    /// silently wrap and read past `u64::MAX` — undefined.
    #[kani::proof]
    fn proof_read_addr_plus_len_overflow_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        // Force overflow: addr + len > u64::MAX.
        kani::assume(addr > u64::MAX - len as u64);

        let result = UserReadSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U1.5 — Address at or beyond the canonical user-space end is
    /// rejected.
    ///
    /// `addr >= USER_SPACE_END` covers both kernel-half addresses
    /// (above 0x0000_8000_0000_0000) and the boundary itself. Either
    /// case must reject before any walk attempts to dereference.
    #[kani::proof]
    fn proof_read_addr_at_or_above_userspace_end_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        kani::assume(addr >= USER_SPACE_END);
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        // Avoid overflow path so this proof exercises *only* the
        // address bound.
        kani::assume(addr <= u64::MAX - len as u64);

        let result = UserReadSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U1.6 — Inputs satisfying every invariant succeed and round-trip
    /// the input length.
    ///
    /// The complement of U1.2..U1.5: page_table_root != 0, len in (0, MAX_USER_BUFFER],
    /// addr canonical, no overflow, end at or below USER_SPACE_END.
    /// `validate` must return `Ok(slice)` where `slice.len() == len`.
    #[kani::proof]
    fn proof_read_within_bounds_succeeds_preserves_len() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        kani::assume(addr < USER_SPACE_END);
        // No overflow.
        kani::assume(addr <= u64::MAX - len as u64);
        // Buffer fits inside user space.
        kani::assume(addr + (len as u64) <= USER_SPACE_END);

        let result = UserReadSlice::validate(&ctx, addr, len);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), len);
    }

    // ========================================================================
    // Tier W — `UserWriteSlice::validate` invariants
    //
    // Twin proofs of U1.x. UserWriteSlice::validate's body duplicates
    // UserReadSlice::validate's; these proofs witness that the
    // duplication is faithful, not just structurally similar.
    // ========================================================================

    /// U2.1 — Twin of U1.1.
    #[kani::proof]
    fn proof_write_zero_len_always_ok() {
        let ctx = any_ctx();
        let addr: u64 = kani::any();
        let result = UserWriteSlice::validate(&ctx, addr, 0);
        assert!(result.is_ok());
    }

    /// U2.2 — Twin of U1.2.
    #[kani::proof]
    fn proof_write_kernel_root_with_nonzero_len_rejects() {
        let ctx = SyscallContext { page_table_root: 0 };
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0);

        let result = UserWriteSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U2.3 — Twin of U1.3.
    #[kani::proof]
    fn proof_write_len_over_max_buffer_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > MAX_USER_BUFFER);

        let result = UserWriteSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U2.4 — Twin of U1.4.
    #[kani::proof]
    fn proof_write_addr_plus_len_overflow_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        kani::assume(addr > u64::MAX - len as u64);

        let result = UserWriteSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U2.5 — Twin of U1.5.
    #[kani::proof]
    fn proof_write_addr_at_or_above_userspace_end_rejects() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        kani::assume(addr >= USER_SPACE_END);
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        kani::assume(addr <= u64::MAX - len as u64);

        let result = UserWriteSlice::validate(&ctx, addr, len);
        assert_eq!(result.err(), Some(SyscallError::InvalidArg));
    }

    /// U2.6 — Twin of U1.6.
    #[kani::proof]
    fn proof_write_within_bounds_succeeds_preserves_len() {
        let ctx = SyscallContext { page_table_root: kani::any() };
        kani::assume(ctx.page_table_root != 0);
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len > 0 && len <= MAX_USER_BUFFER);
        kani::assume(addr < USER_SPACE_END);
        kani::assume(addr <= u64::MAX - len as u64);
        kani::assume(addr + (len as u64) <= USER_SPACE_END);

        let result = UserWriteSlice::validate(&ctx, addr, len);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), len);
    }
}
