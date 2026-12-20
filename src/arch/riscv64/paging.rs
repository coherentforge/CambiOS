// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! RISC-V Sv48 page-table bit encoding and MMIO bring-up.
//!
//! Sibling of `crate::arch::aarch64::paging`. The shared 4-level /
//! 4 KiB / 48-bit paging module in [`crate::memory::paging`] calls into
//! this file whenever it needs to inspect or construct a PTE. See
//! [ADR-013](../../../docs/adr/013-riscv64-architecture-support.md) for
//! the decisions this module encodes.
//!
//! ## Sv48 PTE layout
//!
//! ```text
//! 63    62..61   60..54    53..10        9..8   7   6   5   4   3   2   1   0
//! N     PBMT     Reserved  PPN[3:0]      RSW    D   A   G   U   X   W   R   V
//! ```
//!
//! - `V` valid; `R` read; `W` write; `X` execute; `U` user-accessible;
//!   `G` global (not ASID-tagged); `A` accessed; `D` dirty.
//! - Bits `53:10` carry the 44-bit PPN. Physical address of the target
//!   page is `(pte >> 10) << 12` or equivalently `(pte & ADDR_MASK) << 2`.
//! - Bits `60:54` are reserved; **setting them faults on a hart without
//!   the relevant extension**. CambiOS leaves them zero.
//! - Bits `62:61` are Svpbmt (Supervisor-mode Physical Memory Base mask
//!   Type). We intentionally leave them zero — see `early_map_mmio`.
//!
//! A PTE is a **pointer to the next-level table** when valid *and*
//! `R|W|X = 0`. A PTE is a **leaf** when valid *and* at least one of
//! `R|W|X` is set. We use this distinction in `pte_is_table`.

// ============================================================================
// Sv48 PTE bit constants
// ============================================================================

/// Valid.
pub const PTE_V: u64 = 1 << 0;
/// Read.
const PTE_R: u64 = 1 << 1;
/// Write.
const PTE_W: u64 = 1 << 2;
/// Execute.
const PTE_X: u64 = 1 << 3;
/// User-accessible (U-mode can access).
const PTE_U: u64 = 1 << 4;
/// Global — not tagged by ASID; survives ASID switches.
const PTE_G: u64 = 1 << 5;
/// Accessed — MMU sets on access unless software manages it.
const PTE_A: u64 = 1 << 6;
/// Dirty — MMU sets on write unless software manages it.
const PTE_D: u64 = 1 << 7;

/// Mask for the PPN field (44 bits at positions 53:10).
///
/// `(pte & ADDR_MASK) << 2` yields the physical address of the target
/// page or next-level table.
pub const ADDR_MASK: u64 = ((1u64 << 44) - 1) << 10;

/// Mask for the 44-bit satp PPN field (positions 43:0).
const SATP_PPN_MASK: u64 = (1u64 << 44) - 1;

// ============================================================================
// PTE predicates and accessors
// ============================================================================

/// True if the entry is valid (`bit[0]` set).
#[inline]
pub fn pte_is_valid(pte: u64) -> bool {
    pte & PTE_V != 0
}

/// True if a valid entry is a pointer to a next-level page table.
///
/// Sv48 encodes this implicitly: a valid entry with no R/W/X bits is a
/// table descriptor; any of R/W/X makes it a leaf.
#[inline]
pub fn pte_is_table(pte: u64) -> bool {
    pte & PTE_V != 0 && pte & (PTE_R | PTE_W | PTE_X) == 0
}

/// Extract the target physical address from a PTE.
#[inline]
pub fn pte_addr(pte: u64) -> u64 {
    (pte & ADDR_MASK) << 2
}

/// True if an L0-L2 entry is a pointer to a next-level table. Sv48
/// non-leaf PTEs carry no permission bits, so nothing at this level can
/// narrow `access`; the check is that the walk may descend. A superpage
/// leaf is refused: user mappings are 4 KiB pages, and the kernel half
/// every root carries maps gigapages. Pure; used by
/// `memory::paging::translate_user`.
#[inline]
pub fn pte_table_permits_user(pte: u64, _access: crate::memory::UserAccess) -> bool {
    pte_is_table(pte)
}

/// True if an L3 entry is a valid U-mode page that allows `access`:
/// V, U and R for a read; V, U, R and W for a write (W without R is a
/// reserved encoding). Pure; used by `memory::paging::translate_user`.
#[inline]
pub fn pte_leaf_permits_user(pte: u64, access: crate::memory::UserAccess) -> bool {
    let needed = match access {
        crate::memory::UserAccess::Read => PTE_V | PTE_U | PTE_R,
        crate::memory::UserAccess::Write => PTE_V | PTE_U | PTE_R | PTE_W,
    };
    pte & needed == needed
}

/// Build a table descriptor pointing at `child_phys` (an L1/L2/L3 table
/// frame). Valid only; no R/W/X, so the walker descends.
#[inline]
pub fn make_table_pte(child_phys: u64) -> u64 {
    ((child_phys >> 12) << 10) | PTE_V
}

/// Build a leaf PTE for a 4 KiB page.
///
/// Always sets `A` (Accessed) and `D` (Dirty) so the MMU does not fault
/// the first access/write — CambiOS does not use software-managed A/D.
/// All remaining permission bits come from `flags`.
#[inline]
pub fn make_leaf_pte(phys: u64, flags: flags::PageFlags) -> u64 {
    ((phys >> 12) << 10) | PTE_V | PTE_A | PTE_D | flags.raw()
}

/// Barrier sequence after installing a new leaf mapping.
///
/// `sfence.vma zero, zero` flushes all TLB entries for all ASIDs on the
/// current hart — broad, but correct, and the shared paging module
/// installs one mapping at a time so the cost is a wash. Remote-hart
/// invalidation goes via SBI IPI when other harts are online.
///
/// # Safety
/// Must be called from S-mode.
#[inline]
pub unsafe fn barrier_map() {
    // SAFETY: sfence.vma is always legal in S-mode; no memory effects
    // beyond TLB invalidation.
    unsafe {
        core::arch::asm!("sfence.vma zero, zero", options(nostack));
    }
}

// ============================================================================
// Root-read helpers
// ============================================================================

/// Read the active page-table root from `satp` and convert the 44-bit
/// PPN field into a byte address.
///
/// Unlike AArch64 (TTBR0/TTBR1 split), RISC-V has a single `satp` per
/// hart; both user and kernel mappings live in the same table. The
/// "kernel half" versus "user half" is a VA convention, not a hardware
/// split.
///
/// # Safety
/// HHDM offset must be set; `satp` must point to a valid L3 (Sv48 root)
/// or be zero (paging off — in which case the shared walk code is not
/// called).
#[inline]
pub unsafe fn active_root() -> u64 {
    let satp: u64;
    // SAFETY: csrr is a pure read of satp; nomem + preserves_flags hold.
    unsafe {
        core::arch::asm!(
            "csrr {0}, satp",
            out(reg) satp,
            options(nostack, nomem, preserves_flags),
        );
    }
    (satp & SATP_PPN_MASK) << 12
}

/// Read the kernel page-table root.
///
/// On RISC-V there is no TTBR split — the kernel and the current user
/// process share a single `satp`, with kernel VAs living in the top
/// half (`bit[47]` sign-extended). `early_map_mmio` therefore operates on
/// the same root `active_root` returns.
///
/// # Safety
/// Same as `active_root`.
#[inline]
pub unsafe fn kernel_root_phys() -> u64 {
    // SAFETY: delegated read.
    unsafe { active_root() }
}

// ============================================================================
// Early-boot MMIO mapping — no-op on RISC-V
// ============================================================================

/// Range already covered by the boot-trampoline HHDM gigapages.
///
/// `src/arch/riscv64/entry.rs` populates the identity + HHDM L1 level
/// with four 1 GiB gigapages (L1[0..4]), so physical addresses in
/// `[0, 4 GiB)` — every device MMIO range on QEMU virt — are reachable
/// via `HHDM + phys` without any runtime mapping work. Real CambiOS
/// hardware will be sized so MMIO falls within this window too (ADR-013
/// § Strategic Posture — generic-first; the gigapage count stays in
/// the boot trampoline, not here).
const HHDM_GIGAPAGE_COVERAGE: u64 = 4 * 1024 * 1024 * 1024;

/// Confirm a physical address is already reachable through the boot
/// HHDM. Returns `Ok(())` without touching the page table.
///
/// ## Why this is a no-op (unlike AArch64)
///
/// On AArch64, Limine's HHDM on QEMU virt covers only RAM; device MMIO
/// (PL011, GIC, GICR) has to be mapped into TTBR1 explicitly. The
/// shared `early_map_mmio_arch` driver handles that with a 3-frame
/// bootstrap pool.
///
/// On RISC-V the boot trampoline we own (`src/arch/riscv64/entry.rs`)
/// uses 1 GiB gigapages spanning `[0, 4 GiB)` in the HHDM region. That
/// covers every MMIO device QEMU virt exposes (PLIC `0x0c00_0000`,
/// NS16550 `0x1000_0000`, CLINT `0x0200_0000`, virtio-mmio
/// `0x1000_1000..`, ECAM `0x3000_0000`). Writing a 4 KiB leaf PTE at
/// those addresses would demote the gigapage and — worse — my earlier
/// shared driver misread the gigapage as "unmapped" and clobbered it,
/// causing a load-access fault on the next HHDM read.
///
/// Device-memory attribution is the hart's PMA table's job per ADR-013
/// § Decision 5 — gigapage PTE attributes carry no Svpbmt flag and do
/// not need to. If a future CambiOS hardware target extends phys space
/// past 4 GiB or uses MMIO above that boundary, the fix lives in the
/// boot trampoline (add gigapages) rather than here.
///
/// # Safety
/// - HHDM offset must already be set.
/// - `phys_addr` must be a valid MMIO physical address below
///   `HHDM_GIGAPAGE_COVERAGE`.
/// - Single-hart boot only.
pub unsafe fn early_map_mmio(phys_addr: u64) -> Result<(), &'static str> {
    if phys_addr >= HHDM_GIGAPAGE_COVERAGE {
        return Err(
            "early_map_mmio: phys_addr outside boot-HHDM gigapage coverage \
             (>4 GiB); extend src/arch/riscv64/entry.rs boot trampoline",
        );
    }
    Ok(())
}

// ============================================================================
// flags — descriptor permission bits, arch-opaque to callers
// ============================================================================

/// Page permission flags for RISC-V Sv48 PTEs.
///
/// Mirrors the AArch64 `flags` surface so the shared paging module and
/// the kernel at large can speak in one vocabulary (`kernel_rw()`,
/// `user_rw()`, etc.). `make_leaf_pte` OR's `flags.raw()` into the PTE
/// unchanged — no RISC-V analog to AArch64's `DEVICE_MEMORY_FLAG`
/// sentinel is needed because PMA carries the device attribute on this
/// arch (see `early_map_mmio` notes).
pub mod flags {
    use super::*;

    /// Wrapper for RISC-V Sv48 PTE permission bits.
    #[derive(Debug, Clone, Copy)]
    pub struct PageFlags(u64);

    impl PageFlags {
        /// Escape hatch for `make_leaf_pte`. Not a public contract.
        #[inline]
        pub(super) fn raw(self) -> u64 {
            self.0
        }
    }

    /// Kernel read-only: R, G, not U, not X.
    pub const KERNEL_RO: PageFlags = PageFlags(PTE_R | PTE_G);

    /// Kernel read-write: R + W, G, not U, not X.
    pub fn kernel_rw() -> PageFlags {
        PageFlags(PTE_R | PTE_W | PTE_G)
    }

    /// User code: readable and executable from U-mode, not writable:
    /// R + X + U. The only constructor that sets X; its one caller is the
    /// loader, for an ELF segment that carries PF_X.
    pub fn user_rx() -> PageFlags {
        PageFlags(PTE_R | PTE_X | PTE_U)
    }

    /// User read-only data, no execute: R + U. ELF segments without PF_W
    /// and PF_X, the read-only side of a channel, the tombstone page, the
    /// audit ring and the manifest blob.
    pub fn user_ro() -> PageFlags {
        PageFlags(PTE_R | PTE_U)
    }

    /// User read-write, no execute (W^X): R + W + U.
    pub fn user_rw() -> PageFlags {
        PageFlags(PTE_R | PTE_W | PTE_U)
    }

    /// User MMIO: R + W + U. Device memory attribution is delegated to
    /// the hart's PMA — we do not set Svpbmt PBMT bits. See
    /// `early_map_mmio` for the rationale.
    pub fn user_mmio() -> PageFlags {
        PageFlags(PTE_R | PTE_W | PTE_U)
    }

    /// User framebuffer. Same bits as `user_mmio`: base Sv39/Sv48 page
    /// tables carry no cacheability attribute (that is the optional
    /// Svpbmt extension), so there is no write-combining to select.
    /// Deferred: Svpbmt `NC` for framebuffer pages when the backend
    /// detects the extension.
    /// Why: no riscv64 target with a framebuffer exists yet.
    /// Revisit when: a riscv64 board with a framebuffer is a target
    /// (the JH7110 board).
    pub fn user_framebuffer() -> PageFlags {
        user_mmio()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::UserAccess::{Read, Write};

    const FRAME: u64 = 0x8000_1000;

    /// U-mode can execute from a leaf: V, U and X all set.
    fn user_can_execute(pte: u64) -> bool {
        let needed = PTE_V | PTE_U | PTE_X;
        pte & needed == needed
    }

    #[test]
    fn only_user_rx_is_user_executable() {
        assert!(user_can_execute(make_leaf_pte(FRAME, flags::user_rx())));
        for f in [
            flags::user_ro(),
            flags::user_rw(),
            flags::user_mmio(),
            flags::user_framebuffer(),
        ] {
            assert!(!user_can_execute(make_leaf_pte(FRAME, f)));
        }
    }

    #[test]
    fn leaf_user_rx_and_user_ro_permit_read_only() {
        for f in [flags::user_rx(), flags::user_ro()] {
            let pte = make_leaf_pte(FRAME, f);
            assert!(pte_leaf_permits_user(pte, Read));
            assert!(!pte_leaf_permits_user(pte, Write));
        }
    }

    #[test]
    fn kernel_leaves_are_not_executable_and_permit_no_user_access() {
        for f in [flags::KERNEL_RO, flags::kernel_rw()] {
            let pte = make_leaf_pte(FRAME, f);
            assert!(pte & PTE_X == 0);
            assert!(!pte_leaf_permits_user(pte, Read));
            assert!(!pte_leaf_permits_user(pte, Write));
        }
    }
}
