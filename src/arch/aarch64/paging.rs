// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! AArch64 page-table bit encoding and MMIO bring-up.
//!
//! The shared 4-level / 4 KiB / 48-bit paging module in
//! [`crate::memory::paging`](../../memory/index.html) delegates all
//! arch-specific concerns to this file:
//!
//! - PTE/descriptor bit constants (`DESC_*`, `ADDR_MASK`)
//! - Table vs. leaf distinction (on AArch64 `bit[1]` distinguishes them
//!   at L0/L1/L2; at L3 `bit[1]=1` means "page")
//! - Leaf and table descriptor constructors (`make_leaf_pte`,
//!   `make_table_pte`)
//! - Barrier sequence after installing a mapping (`barrier_map`)
//! - Kernel page-table root read (`kernel_root_phys` — TTBR1_EL1)
//! - Active user page-table root read (`active_root` — TTBR0_EL1)
//! - Early MMIO mapping into TTBR1 before the heap exists
//!   (`early_map_mmio`)
//! - The `flags` submodule — `PageFlags`, the user/kernel constructors,
//!   and the internal `DEVICE_MEMORY_FLAG` sentinel used by
//!   `make_leaf_pte` to pick AttrIndx
//!
//! Refactored out of `src/memory/mod.rs` (see
//! [ADR-013](../../../docs/adr/013-riscv64-architecture-support.md)
//! Divergence) so the RISC-V port can plug a Sv48 sibling into the same
//! shared module without duplicating the walk logic.

// ============================================================================
// Descriptor bit layout (AArch64, 4 KiB granule, 48-bit VA)
// ============================================================================
//
// [0]     Valid
// [1]     Table (L0-L2) or Page (L3) — must be 1 for valid entries
// [4:2]   AttrIndx (MAIR index: 0=Device, 1=Normal)
// [5]     NS (non-secure)
// [7:6]   AP — access permissions:
//           00: EL1 RW, EL0 no access
//           01: EL1 RW, EL0 RW
//           10: EL1 RO, EL0 no access
//           11: EL1 RO, EL0 RO
// [9:8]   SH — shareability: 11=Inner Shareable
// [10]    AF — Access Flag (must be 1 to avoid access fault)
// [47:12] Output address (physical page frame)
// [53]    PXN — Privileged eXecute Never
// [54]    UXN/XN — User eXecute Never

/// Valid bit — entry is active.
pub const DESC_VALID: u64 = 1 << 0;
/// Table descriptor (L0-L2) or Page descriptor (L3).
pub const DESC_TABLE: u64 = 1 << 1;
/// Access Flag — must be set to avoid access faults.
const DESC_AF: u64 = 1 << 10;
/// Inner Shareable (for SMP coherency).
const DESC_ISH: u64 = 0b11 << 8;
/// `AP[1]`: EL0 accessible.
const DESC_AP_EL0: u64 = 1 << 6;
/// `AP[2]`: Read-only.
const DESC_AP_RO: u64 = 1 << 7;
/// AttrIndx=1 (Normal memory in MAIR — see boot config).
const DESC_ATTR_NORMAL: u64 = 1 << 2;
/// AttrIndx=0 (Device-nGnRnE in MAIR).
const DESC_ATTR_DEVICE: u64 = 0 << 2;
/// PXN: Privileged eXecute Never.
const DESC_PXN: u64 = 1 << 53;
/// UXN: User eXecute Never.
const DESC_UXN: u64 = 1 << 54;
/// HARDWARE: `APTable[0]`, table descriptors only: no EL0 access below (VMSAv8-64 table descriptor).
const DESC_APTABLE_NO_EL0: u64 = 1 << 61;
/// HARDWARE: `APTable[1]`, table descriptors only: no write access below (VMSAv8-64 table descriptor).
const DESC_APTABLE_RO: u64 = 1 << 62;
/// HARDWARE: mask for output address bits `[47:12]` (VMSAv8-64 descriptor, 48-bit OA).
pub const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

// ============================================================================
// PTE predicates and accessors (called from shared paging module)
// ============================================================================

/// True if the entry is valid (`bit[0]` set).
#[inline]
pub fn pte_is_valid(pte: u64) -> bool {
    pte & DESC_VALID != 0
}

/// True if a valid entry points to a next-level page table.
///
/// At L0/L1/L2 the distinction is: `bit[1]=1` → table descriptor,
/// `bit[1]=0` → block descriptor. At L3 `bit[1]=1` means "page" (leaf), so
/// this predicate is only meaningful at L0-L2 — the shared walk code
/// only calls it while descending.
#[inline]
pub fn pte_is_table(pte: u64) -> bool {
    pte & DESC_VALID != 0 && pte & DESC_TABLE != 0
}

/// Extract the output physical address from a PTE.
#[inline]
pub fn pte_addr(pte: u64) -> u64 {
    pte & ADDR_MASK
}

/// True if an L0-L2 entry is a table descriptor that leaves EL0 able to
/// make `access` at the levels below it: APTable (bits 62:61) neither
/// removes EL0 access nor, for a write, makes them read-only. A block
/// descriptor is refused: user mappings are 4 KiB pages, so a block in
/// a user walk is not a user mapping. Pure; used by
/// `memory::paging::translate_user`.
#[inline]
pub fn pte_table_permits_user(pte: u64, access: crate::memory::UserAccess) -> bool {
    if !pte_is_table(pte) || pte & DESC_APTABLE_NO_EL0 != 0 {
        return false;
    }
    match access {
        crate::memory::UserAccess::Read => true,
        crate::memory::UserAccess::Write => pte & DESC_APTABLE_RO == 0,
    }
}

/// True if an L3 entry is a valid page descriptor that EL0 can `access`:
/// `AP[1]` (bit 6) grants EL0 access, and a write also needs `AP[2]`
/// (bit 7, read-only) clear. Pure; used by
/// `memory::paging::translate_user`.
#[inline]
pub fn pte_leaf_permits_user(pte: u64, access: crate::memory::UserAccess) -> bool {
    let page = DESC_VALID | DESC_TABLE;
    if pte & page != page || pte & DESC_AP_EL0 == 0 {
        return false;
    }
    match access {
        crate::memory::UserAccess::Read => true,
        crate::memory::UserAccess::Write => pte & DESC_AP_RO == 0,
    }
}

/// Build a table descriptor pointing at `child_phys` (an L1/L2/L3 table
/// frame). Valid + Table; attributes come from the deeper levels.
#[inline]
pub fn make_table_pte(child_phys: u64) -> u64 {
    child_phys | DESC_VALID | DESC_TABLE
}

/// Build an L3 leaf (page) descriptor.
///
/// Inspects `flags.internal_bits()` for the device-memory sentinel
/// (`DEVICE_MEMORY_FLAG`) and translates it into AttrIndx=0 (Device) vs.
/// AttrIndx=1 (Normal). All other bits in `flags` are AP/UXN/PXN, which
/// OR directly into the descriptor.
#[inline]
pub fn make_leaf_pte(phys: u64, flags: flags::PageFlags) -> u64 {
    let raw = flags.raw();
    let is_device = raw & flags::DEVICE_MEMORY_FLAG != 0;
    let attr = if is_device { DESC_ATTR_DEVICE } else { DESC_ATTR_NORMAL };
    // Strip the internal sentinel before OR'ing into hardware bits.
    let hw_flags = raw & !flags::DEVICE_MEMORY_FLAG;
    phys | DESC_VALID | DESC_TABLE | DESC_AF | DESC_ISH | attr | hw_flags
}

/// Barrier sequence after installing a new leaf mapping.
///
/// `dsb ishst` waits for store completion so the MMU table walker
/// observes the new PTE; `isb` flushes the pipeline so subsequent
/// instructions see the mapping. TLB invalidation for an *existing*
/// mapping is done separately via `arch::tlb::shootdown_page`.
///
/// # Safety
/// Must be called from EL1. No memory side effects.
#[inline]
pub unsafe fn barrier_map() {
    // SAFETY: dsb/isb have no side effects beyond the pipeline flush
    // and table-walker synchronization they are documented to perform.
    unsafe {
        core::arch::asm!("dsb ishst", "isb", options(nostack));
    }
}

// ============================================================================
// Root-read helpers
// ============================================================================

/// Read the active user page-table root from TTBR0_EL1.
///
/// # Safety
/// HHDM offset must already be set and TTBR0_EL1 must hold a valid L0.
#[inline]
pub unsafe fn active_root() -> u64 {
    let ttbr0: u64;
    // SAFETY: Reading TTBR0_EL1 from EL1 is always legal.
    unsafe {
        core::arch::asm!(
            "mrs {0}, ttbr0_el1",
            out(reg) ttbr0,
            options(nostack, nomem, preserves_flags),
        );
    }
    ttbr0 & ADDR_MASK
}

/// Read the kernel page-table root from TTBR1_EL1.
///
/// On AArch64 the kernel lives in a separate translation regime from
/// user space — `early_map_mmio` installs device mappings here so they
/// are visible to the kernel regardless of which process's TTBR0 is
/// loaded.
///
/// # Safety
/// Must be called from EL1.
#[inline]
pub unsafe fn kernel_root_phys() -> u64 {
    let ttbr1: u64;
    // SAFETY: Reading TTBR1_EL1 from EL1 is always legal.
    unsafe {
        core::arch::asm!(
            "mrs {0}, ttbr1_el1",
            out(reg) ttbr1,
            options(nostack, nomem, preserves_flags),
        );
    }
    ttbr1 & ADDR_MASK
}

// ============================================================================
// Early-boot MMIO mapping (no allocator required)
// ============================================================================

/// Map a single 4 KiB MMIO page into the kernel page table (TTBR1_EL1).
///
/// Runs before the heap and frame allocator are online. Uses the shared
/// bootstrap frame pool in `crate::memory::paging` for missing
/// intermediate L1/L2/L3 tables.
///
/// Writes Device-nGnRnE (AttrIndx=0), kernel RW, non-executable,
/// inner-shareable.
///
/// # Safety
/// - HHDM offset must already be set.
/// - `phys_addr` must be a valid MMIO physical address.
/// - Single-core boot only.
pub unsafe fn early_map_mmio(phys_addr: u64) -> Result<(), &'static str> {
    // Delegate to the shared early-mmio driver with arch-specific pieces
    // injected. The driver handles walk + bootstrap alloc + leaf write;
    // we supply the root, the leaf descriptor, and the VA-targeted TLB
    // invalidation.
    let pa = phys_addr & !0xFFF;

    // SAFETY: Caller guarantees HHDM is set; reads this CPU's root page-table
    // physical address.
    let root = unsafe { kernel_root_phys() };

    // Leaf descriptor: Kernel RW + Device-nGnRnE + UXN + PXN + AF + ISH +
    // valid + "page". Pure arithmetic — no unsafe.
    let make_leaf = |pa_frame: u64| {
        pa_frame
            | DESC_VALID
            | DESC_TABLE
            | DESC_AF
            | DESC_ISH
            | DESC_ATTR_DEVICE
            | DESC_PXN
            | DESC_UXN
    };

    // Per-VA TLB invalidate + barrier pair. Defined outside the early-map
    // `unsafe` block so its asm carries its own (necessary) unsafe rather than
    // leaning on the enclosing block.
    let flush = |va: u64| {
        // SAFETY: vale1is is broadcast-capable and safe from EL1; the VA
        // argument is shifted to the VPN form TLBI expects. Single-core boot, EL1.
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi vale1is, {va}",
                "dsb ish",
                "isb",
                va = in(reg) va >> 12,
                options(nostack),
            );
        }
    };

    // SAFETY: Caller guarantees HHDM is set and phys_addr is valid MMIO. The
    // shared helper reads/writes HHDM-mapped page tables under single-core boot.
    unsafe { crate::memory::paging::early_map_mmio_arch(pa, root, make_leaf, flush) }
}

// ============================================================================
// flags — descriptor permission bits, arch-opaque to callers
// ============================================================================

/// Page permission flags for AArch64 descriptors.
///
/// `PageFlags` is a thin newtype wrapping the subset of L3 descriptor
/// bits that vary per mapping (`AP[2:1]`, UXN, PXN, and the internal
/// `DEVICE_MEMORY_FLAG` sentinel). `make_leaf_pte` OR's these into the
/// final descriptor after translating `DEVICE_MEMORY_FLAG` into the
/// AttrIndx bits.
pub mod flags {
    use super::*;

    /// Wrapper for AArch64 L3 descriptor permission bits.
    #[derive(Debug, Clone, Copy)]
    pub struct PageFlags(u64);

    impl PageFlags {
        /// Escape hatch for `make_leaf_pte`. Not a public contract.
        #[inline]
        pub(super) fn raw(self) -> u64 {
            self.0
        }
    }

    /// Bit 62 is unused in AArch64 descriptors — we repurpose it as an
    /// internal flag to signal device memory (AttrIndx=0 instead of 1).
    /// Stripped by `make_leaf_pte` before OR'ing into hardware bits.
    pub(super) const DEVICE_MEMORY_FLAG: u64 = 1 << 62;

    /// Kernel read-only: EL1 RO, no EL0 access, UXN + PXN.
    pub const KERNEL_RO: PageFlags = PageFlags(DESC_AP_RO | DESC_UXN | DESC_PXN);

    /// Kernel read-write: EL1 RW, no EL0 access, UXN + PXN (no execute).
    pub fn kernel_rw() -> PageFlags {
        PageFlags(DESC_UXN | DESC_PXN)
    }

    /// Kernel MMIO: EL1 RW, no EL0 access, device memory
    /// (Device-nGnRnE, AttrIndx 0), UXN + PXN. The leaf `early_map_mmio`
    /// writes, for device pages mapped once the frame allocator is up.
    /// Same name and contract as the x86_64 `flags::kernel_mmio`.
    pub fn kernel_mmio() -> PageFlags {
        PageFlags(DESC_UXN | DESC_PXN | DEVICE_MEMORY_FLAG)
    }

    /// User code: EL0 read-only, executable from EL0 (UXN clear). PXN
    /// set: the kernel can't execute user pages. The only user
    /// constructor without UXN; its one caller is the loader, for an ELF
    /// segment that carries PF_X.
    pub fn user_rx() -> PageFlags {
        PageFlags(DESC_AP_EL0 | DESC_AP_RO | DESC_PXN)
    }

    /// User read-only data: EL0 read-only, UXN + PXN (no execute). ELF
    /// segments without PF_W and PF_X, the read-only side of a channel,
    /// the tombstone page, the audit ring and the manifest blob.
    pub fn user_ro() -> PageFlags {
        PageFlags(DESC_AP_EL0 | DESC_AP_RO | DESC_UXN | DESC_PXN)
    }

    /// User read-write, no execute (W^X) + PXN (no kernel execute of
    /// user pages).
    pub fn user_rw() -> PageFlags {
        PageFlags(DESC_AP_EL0 | DESC_UXN | DESC_PXN)
    }

    /// User MMIO: EL0 RW, device memory (uncacheable), no execute.
    /// Used for mapping device MMIO regions into user-space drivers.
    pub fn user_mmio() -> PageFlags {
        PageFlags(DESC_AP_EL0 | DESC_UXN | DESC_PXN | DEVICE_MEMORY_FLAG)
    }

    /// User framebuffer. On x86_64 this is write-combining; here it is
    /// the same device mapping as `user_mmio` because the boot MAIR
    /// carries only Device and Normal-WB entries, and a framebuffer
    /// wants Normal Non-cacheable.
    /// Deferred: a Normal-NC MAIR index (early boot config) selected here.
    /// Why: no aarch64 target with a framebuffer exists yet; MAIR is
    /// boot-config, not a flags-module change.
    /// Revisit when: an aarch64 board with a GOP/ramfb framebuffer is a
    /// target (the RK3588 board) — same trigger as the framebuffer-console
    /// mapping in `main.rs`.
    pub fn user_framebuffer() -> PageFlags {
        user_mmio()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::UserAccess::{Read, Write};

    const FRAME: u64 = 0x4000_1000;

    #[test]
    fn leaf_user_rw_permits_read_and_write() {
        let pte = make_leaf_pte(FRAME, flags::user_rw());
        assert!(pte_leaf_permits_user(pte, Read));
        assert!(pte_leaf_permits_user(pte, Write));
    }

    #[test]
    fn leaf_user_ro_permits_read_only() {
        let pte = make_leaf_pte(FRAME, flags::user_ro());
        assert!(pte_leaf_permits_user(pte, Read));
        assert!(!pte_leaf_permits_user(pte, Write));
    }

    #[test]
    fn leaf_user_rx_permits_read_only() {
        let pte = make_leaf_pte(FRAME, flags::user_rx());
        assert!(pte_leaf_permits_user(pte, Read));
        assert!(!pte_leaf_permits_user(pte, Write));
    }

    /// EL0 can execute from an L3 descriptor: a valid page, AP[1] set
    /// (EL0 access) and UXN clear.
    fn user_can_execute(pte: u64) -> bool {
        let page = DESC_VALID | DESC_TABLE | DESC_AP_EL0;
        pte & page == page && pte & DESC_UXN == 0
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
    fn no_user_leaf_is_kernel_executable() {
        // PXN on every user constructor: EL1 never executes a user page.
        for f in [
            flags::user_rx(),
            flags::user_ro(),
            flags::user_rw(),
            flags::user_mmio(),
            flags::user_framebuffer(),
        ] {
            assert!(make_leaf_pte(FRAME, f) & DESC_PXN != 0);
        }
    }

    #[test]
    fn writable_user_leaves_are_never_executable() {
        // W^X: every user constructor that grants write sets UXN.
        for f in [flags::user_rw(), flags::user_mmio(), flags::user_framebuffer()] {
            let pte = make_leaf_pte(FRAME, f);
            assert!(pte_leaf_permits_user(pte, Write));
            assert!(pte & DESC_UXN != 0);
        }
    }

    #[test]
    fn leaf_kernel_pages_permit_nothing() {
        for f in [flags::KERNEL_RO, flags::kernel_rw(), flags::kernel_mmio()] {
            let pte = make_leaf_pte(FRAME, f);
            assert!(!pte_leaf_permits_user(pte, Read));
            assert!(!pte_leaf_permits_user(pte, Write));
        }
    }

    #[test]
    fn leaf_invalid_or_reserved_encoding_permits_nothing() {
        let rw = make_leaf_pte(FRAME, flags::user_rw());
        // Valid bit clear.
        assert!(!pte_leaf_permits_user(rw & !DESC_VALID, Read));
        // Bit 1 clear at L3 is a reserved encoding, not a page.
        assert!(!pte_leaf_permits_user(rw & !DESC_TABLE, Read));
        assert!(!pte_leaf_permits_user(0, Read));
    }

    #[test]
    fn table_descriptor_permits_both() {
        let pte = make_table_pte(FRAME);
        assert!(pte_table_permits_user(pte, Read));
        assert!(pte_table_permits_user(pte, Write));
    }

    #[test]
    fn table_aptable_narrows_the_levels_below() {
        let pte = make_table_pte(FRAME);
        assert!(!pte_table_permits_user(pte | DESC_APTABLE_NO_EL0, Read));
        assert!(!pte_table_permits_user(pte | DESC_APTABLE_NO_EL0, Write));
        assert!(pte_table_permits_user(pte | DESC_APTABLE_RO, Read));
        assert!(!pte_table_permits_user(pte | DESC_APTABLE_RO, Write));
    }

    #[test]
    fn block_or_invalid_entry_is_not_a_user_table() {
        // A block descriptor: valid, bit 1 clear, with user RW permissions.
        let block = make_leaf_pte(FRAME, flags::user_rw()) & !DESC_TABLE;
        assert!(!pte_table_permits_user(block, Read));
        assert!(!pte_table_permits_user(0, Read));
    }
}
