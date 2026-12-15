// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Page table management
//!
//! Provides kernel page table operations on top of the Limine-provided identity
//! and HHDM mapping. Uses the x86_64 crate's `OffsetPageTable` for safe
//! traversal via the HHDM offset.
//!
//! ## Memory layout (set up by Limine, extended here)
//!
//! | Virtual range                      | Maps to            | Purpose            |
//! |------------------------------------|---------------------|--------------------|
//! | 0x0000_0000_0000 .. kernel_end     | Identity (phys=virt)| Limine default     |
//! | 0xFFFF_8000_0000_0000 + phys       | Physical memory     | HHDM               |
//! | Per-process user-space ranges       | Per-process frames  | Future user tasks  |

use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    OffsetPageTable, PageTable, PageTableFlags, Mapper, Page, Size4KiB,
    FrameAllocator as X86FrameAllocator, PhysFrame as X86PhysFrame,
};
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::{PhysAddr, VirtAddr};
use super::frame_allocator::{FrameAllocator, PhysFrame, PAGE_SIZE};
use core::fmt;

/// Errors from page table operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    /// Frame allocator out of memory
    FrameAllocationFailed,
    /// Attempted to map an already-mapped page
    AlreadyMapped,
    /// Page is not mapped (for unmap/query)
    NotMapped,
    /// Invalid virtual address (not canonical, etc.)
    InvalidAddress,
}

impl fmt::Display for PagingError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            PagingError::FrameAllocationFailed => write!(f, "frame allocation failed"),
            PagingError::AlreadyMapped => write!(f, "page already mapped"),
            PagingError::NotMapped => write!(f, "page not mapped"),
            PagingError::InvalidAddress => write!(f, "invalid virtual address"),
        }
    }
}

/// Adapter: wraps our FrameAllocator to implement the x86_64 crate trait.
///
/// The x86_64 crate's `OffsetPageTable::map_to()` needs a `FrameAllocator`
/// to allocate intermediate page table frames (PDP, PD, PT levels).
pub struct FrameAllocatorAdapter<'a> {
    inner: &'a mut FrameAllocator,
}

impl<'a> FrameAllocatorAdapter<'a> {
    pub fn new(allocator: &'a mut FrameAllocator) -> Self {
        Self { inner: allocator }
    }
}

// SAFETY: allocate_frame returns a correctly aligned 4 KiB physical frame
// obtained from our bitmap-based FrameAllocator, which guarantees each frame
// is allocated at most once. The frame's physical address is valid memory
// reported by Limine.
unsafe impl<'a> X86FrameAllocator<Size4KiB> for FrameAllocatorAdapter<'a> {
    fn allocate_frame(&mut self) -> Option<X86PhysFrame<Size4KiB>> {
        self.inner
            .allocate()
            .ok()
            .map(|f| X86PhysFrame::containing_address(PhysAddr::new(f.addr)))
    }
}

/// Get the active PML4 page table via HHDM.
///
/// # Safety
/// The HHDM offset must have been set (`crate::set_hhdm_offset`).
/// CR3 must point to a valid PML4. Only one mutable reference may
/// exist at a time.
pub unsafe fn active_page_table() -> OffsetPageTable<'static> {
    let (pml4_frame, _) = Cr3::read();
    let phys = pml4_frame.start_address().as_u64();
    let hhdm = crate::hhdm_offset();
    let virt = (phys + hhdm) as *mut PageTable;

    // SAFETY: CR3 points to a valid PML4 frame. HHDM maps phys to a valid VA.
    // Caller ensures only one mutable reference exists.
    let pml4_ref = unsafe { &mut *virt };
    // SAFETY: pml4_ref is a valid, mutable page table reference. hhdm is the HHDM base.
    unsafe { OffsetPageTable::new(pml4_ref, VirtAddr::new(hhdm)) }
}

/// Get an OffsetPageTable for a specific root (PML4) physical address via HHDM.
///
/// # Safety
/// `pml4_phys` must point to a valid PML4 page table frame.
/// Only one mutable reference may exist at a time.
pub unsafe fn page_table_from_root(pml4_phys: u64) -> OffsetPageTable<'static> {
    let hhdm = crate::hhdm_offset();
    let virt = (pml4_phys + hhdm) as *mut PageTable;
    // SAFETY: pml4_phys was obtained from create_process_page_table() or Cr3::read().
    // HHDM maps it to a valid VA. Caller ensures only one mutable reference exists.
    let pml4_ref = unsafe { &mut *virt };
    // SAFETY: pml4_ref is a valid, mutable page table reference. hhdm is the HHDM base.
    unsafe { OffsetPageTable::new(pml4_ref, VirtAddr::new(hhdm)) }
}

/// Map a single 4 KiB virtual page to a physical frame.
///
/// Allocates intermediate page table levels (PDP, PD, PT) as needed
/// from the frame allocator.
pub fn map_page(
    page_table: &mut OffsetPageTable,
    virt_addr: u64,
    phys_addr: u64,
    flags: PageTableFlags,
    frame_alloc: &mut FrameAllocator,
) -> Result<(), PagingError> {
    // `containing_address` silently truncates misaligned inputs; that hides
    // off-by-one / byte-offset-mistaken-for-frame bugs at callers. Assert
    // the contract at the API boundary in debug builds.
    debug_assert_eq!(virt_addr & 0xFFF, 0, "map_page virt_addr not page-aligned");
    debug_assert_eq!(phys_addr & 0xFFF, 0, "map_page phys_addr not page-aligned");
    // `try_new`, not `new`: `VirtAddr::new` panics on a non-canonical
    // address and `PhysAddr::new` on any of bits 52-63 set. Some callers
    // pass user-supplied addresses (SYS_MAP_MMIO took `1 << 52` straight
    // to a kernel panic, sandbox review 2026-11-21, R1); the kernel answers
    // a typed error instead.
    let virt = VirtAddr::try_new(virt_addr).map_err(|_| PagingError::InvalidAddress)?;
    let phys = PhysAddr::try_new(phys_addr).map_err(|_| PagingError::InvalidAddress)?;
    let page = Page::<Size4KiB>::containing_address(virt);
    let frame = X86PhysFrame::containing_address(phys);

    let mut adapter = FrameAllocatorAdapter::new(frame_alloc);

    // SAFETY: page and frame are derived from validated addresses. The adapter
    // provides valid physical frames for intermediate page table levels. map_to
    // writes entries into the page table hierarchy rooted at page_table.
    unsafe {
        page_table
            .map_to(page, frame, flags, &mut adapter)
            .map_err(|_| PagingError::AlreadyMapped)?
            .flush();
    }

    Ok(())
}

/// Unmap a single 4 KiB virtual page.
///
/// Returns the physical frame that was mapped (caller can free it).
///
/// ## SMP note
/// This performs a **local** TLB flush only. If the mapping is in a page table
/// active on multiple CPUs (e.g., the kernel page table), the caller must also
/// call `arch::x86_64::tlb::shootdown_page(virt_addr)` to invalidate remote
/// TLB entries. Per-process page tables that are only active on one CPU at a
/// time do not need a shootdown.
pub fn unmap_page(
    page_table: &mut OffsetPageTable,
    virt_addr: u64,
) -> Result<PhysFrame, PagingError> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt_addr));

    let (frame, flush) = page_table
        .unmap(page)
        .map_err(|_| PagingError::NotMapped)?;

    flush.flush();

    Ok(PhysFrame {
        addr: frame.start_address().as_u64(),
    })
}

/// How [`claim_mmio_page`] obtained the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioClaim {
    /// The page was unmapped; a fresh uncacheable mapping was created.
    Mapped,
    /// Something had mapped the page earlier with unknown attributes
    /// (the Reserved-region sweep, or firmware tables); it was unmapped
    /// and remapped uncacheable + writable.
    Remapped,
}

/// Claim a 4 KiB device-register page for the kernel at `virt_addr`:
/// guarantee it is mapped to `phys_addr` with [`flags::kernel_mmio`]
/// (present, writable, uncacheable, no-execute), whatever mapping may
/// already exist.
///
/// Device registers must never be reached through a cacheable
/// mapping — Intel leaves APIC access with any memory type but UC
/// undefined, and on the Dell Precision 3630 (2026-10-22) a cached read
/// of the Local APIC hung the core: the page had already been mapped
/// cacheable by the boot-time Reserved-region sweep, and the APIC driver
/// used that mapping because `map_page` reported `AlreadyMapped`. This
/// is the one primitive drivers use for their MMIO pages so that case
/// is handled in one place.
///
/// Returns `NotMapped` if the existing mapping cannot be torn down at
/// 4 KiB granularity (a huge page covers it) — the caller reports it as
/// its typed init error rather than touching the device.
///
/// SMP note: performs a local TLB flush only; call during single-
/// threaded boot (every current caller) or follow with a shootdown.
pub fn claim_mmio_page(
    page_table: &mut OffsetPageTable,
    virt_addr: u64,
    phys_addr: u64,
    frame_alloc: &mut FrameAllocator,
) -> Result<MmioClaim, PagingError> {
    let flags = flags::kernel_mmio();
    match map_page(page_table, virt_addr, phys_addr, flags, frame_alloc) {
        Ok(()) => Ok(MmioClaim::Mapped),
        Err(PagingError::AlreadyMapped) => {
            unmap_page(page_table, virt_addr)?;
            map_page(page_table, virt_addr, phys_addr, flags, frame_alloc)?;
            Ok(MmioClaim::Remapped)
        }
        Err(e) => Err(e),
    }
}

/// Map a contiguous range of virtual pages to contiguous physical frames.
///
/// Maps `count` 4 KiB pages starting at `virt_base` → `phys_base`.
pub fn map_range(
    page_table: &mut OffsetPageTable,
    virt_base: u64,
    phys_base: u64,
    count: usize,
    flags: PageTableFlags,
    frame_alloc: &mut FrameAllocator,
) -> Result<(), PagingError> {
    for i in 0..count {
        let offset = i as u64 * PAGE_SIZE;
        map_page(
            page_table,
            virt_base + offset,
            phys_base + offset,
            flags,
            frame_alloc,
        )?;
    }
    Ok(())
}

/// Query the physical address mapped by a virtual address.
///
/// Returns `None` if the page is not mapped.
pub fn translate(page_table: &OffsetPageTable, virt_addr: u64) -> Option<u64> {
    use x86_64::structures::paging::mapper::Translate;
    let virt = VirtAddr::new(virt_addr);
    page_table.translate_addr(virt).map(|pa| pa.as_u64())
}

/// True if a page-table entry at any level lets ring 3 make `access`
/// through it: PRESENT and USER_ACCESSIBLE, plus WRITABLE for a write.
/// The hardware ANDs U/S and R/W across all four levels, so
/// [`translate_user`] applies this to every entry on the walk. Pure.
fn entry_permits_user(flags: PageTableFlags, access: super::UserAccess) -> bool {
    let needed = match access {
        super::UserAccess::Read => PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
        super::UserAccess::Write => {
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE
        }
    };
    flags.contains(needed)
}

/// [`entry_permits_user`] for a PML4, PDPT or PD entry, which must also
/// point to a table: a 1 GiB or 2 MiB page (HUGE_PAGE) is refused, since
/// user mappings are 4 KiB pages. Pure.
fn table_entry_permits_user(flags: PageTableFlags, access: super::UserAccess) -> bool {
    entry_permits_user(flags, access) && !flags.contains(PageTableFlags::HUGE_PAGE)
}

/// The physical address behind `virt_addr`, only if ring 3 can make
/// `access` there itself. The address a kernel copy on the user's behalf
/// may touch (sandbox review run 003, R4). `None` for a non-canonical
/// address, a missing level, a huge page, or an entry that withholds
/// the access at any level.
///
/// Walks the four levels itself rather than calling `Translate::translate`,
/// which reports the leaf's flags only. Each entry is a volatile copy, as
/// in the AArch64/RISC-V walk: no reference to a table the MMU may be
/// updating (Accessed/Dirty) is ever formed. Takes `&mut` because x86_64
/// 0.14's `level_4_table` does; nothing is written.
pub fn translate_user(
    page_table: &mut OffsetPageTable,
    virt_addr: u64,
    access: super::UserAccess,
) -> Option<u64> {
    let virt = VirtAddr::try_new(virt_addr).ok()?;
    let hhdm = page_table.phys_offset().as_u64();
    let mut table = page_table.level_4_table() as *const PageTable as *const PageTableEntry;
    for idx in [virt.p4_index(), virt.p3_index(), virt.p2_index()] {
        // SAFETY: `table` is the HHDM address of a valid page table: the
        // root by the OffsetPageTable's contract, each deeper one because
        // the entry naming it passed table_entry_permits_user (present,
        // not huge) and page-table frames are RAM the HHDM maps. idx < 512
        // by PageTableIndex, so the offset stays inside the 4 KiB table.
        let entry = unsafe { core::ptr::read_volatile(table.wrapping_add(usize::from(idx))) };
        if !table_entry_permits_user(entry.flags(), access) {
            return None;
        }
        table = (entry.addr().as_u64() + hhdm) as *const PageTableEntry;
    }
    // SAFETY: `table` is the leaf table the loop reached through present,
    // non-huge table entries only; p1_index < 512.
    let leaf = unsafe { core::ptr::read_volatile(table.wrapping_add(usize::from(virt.p1_index()))) };
    if !entry_permits_user(leaf.flags(), access) {
        return None;
    }
    Some(leaf.addr().as_u64() + (virt_addr & 0xFFF))
}

/// Create a new PML4 for a user process.
///
/// Allocates a fresh 4 KiB frame, zeros it, then copies the kernel-half entries
/// (indices 256..512) from the current active PML4 so the kernel is mapped in
/// every address space. Returns the physical address of the new PML4 (suitable
/// for loading into CR3).
///
/// # Safety
/// Must be called with a valid HHDM offset already set.
pub fn create_process_page_table(
    frame_alloc: &mut FrameAllocator,
) -> Result<u64, PagingError> {
    // Allocate a frame for the new PML4
    let pml4_frame = frame_alloc
        .allocate()
        .map_err(|_| PagingError::FrameAllocationFailed)?;
    let pml4_phys = pml4_frame.addr;

    let hhdm = crate::hhdm_offset();

    // Zero the entire new PML4
    let new_pml4 = (pml4_phys + hhdm) as *mut PageTable;
    // SAFETY: pml4_phys is a freshly allocated frame. HHDM maps it to a valid VA.
    // We zero 4096 bytes (one page), which is exactly the frame size.
    unsafe {
        core::ptr::write_bytes(new_pml4 as *mut u8, 0, PAGE_SIZE as usize);
    }

    // Copy kernel-half entries (256..512) from the current PML4
    let (current_pml4_frame, _) = Cr3::read();
    let current_pml4_phys = current_pml4_frame.start_address().as_u64();
    let current_pml4 = (current_pml4_phys + hhdm) as *const PageTable;

    // SAFETY: current_pml4 is a valid HHDM-mapped page table. Computing offset into it.
    let src = unsafe { (current_pml4 as *const u8).add(256 * 8) };
    // SAFETY: new_pml4 is a valid HHDM-mapped page table. Computing offset into it.
    let dst = unsafe { (new_pml4 as *mut u8).add(256 * 8) };
    // SAFETY: We copy entries 256..512 (the kernel half): 256 × 8 = 2048 bytes.
    // Source and destination don't overlap (different physical frames).
    unsafe { core::ptr::copy_nonoverlapping(src, dst, 256 * 8) };

    Ok(pml4_phys)
}

/// Free a process page table PML4 frame.
///
/// Only frees the PML4 frame itself. Intermediate page table frames
/// (PDP/PD/PT) allocated for user-space mappings are NOT freed — the caller
/// must unmap user pages first. Kernel-half entries (256..512) are shared
/// pointers and must NOT be freed.
pub fn free_process_page_table(
    frame_alloc: &mut FrameAllocator,
    pml4_phys: u64,
) {
    let _ = frame_alloc.free(PhysFrame { addr: pml4_phys });
}

/// Walk the user-half of a PML4 (entries 0..256) and free all
/// intermediate page table frames (PDP, PD, PT levels). Then free
/// the PML4 frame itself.
///
/// **Precondition:** All user-space *leaf* pages must already be
/// unmapped by `ProcessDescriptor::reclaim_user_vmas()`. This
/// function frees the intermediate page table structures that
/// `map_page` allocated (PDP, PD, PT frames), plus the PML4 root.
///
/// Kernel-half entries (256..512) are shared pointers into the
/// kernel's own PDP/PD/PT hierarchy and **must not** be freed.
///
/// Closes the page-table-frame leak documented in STATUS.md
/// § Known Issues.
///
/// Returns the total number of frames freed (including the PML4).
///
/// # Safety
///
/// - `pml4_phys` must be a valid PML4 physical address created by
///   `create_process_page_table`.
/// - The page table must not be loaded in any CPU's CR3 (the
///   process must be terminated).
/// - HHDM offset must be set.
pub fn reclaim_process_page_tables(
    pml4_phys: u64,
    frame_alloc: &mut FrameAllocator,
) -> usize {
    if pml4_phys == 0 {
        return 0;
    }

    // ADR-034 §3 release-build active-root guard. Freeing the PML4 that is
    // still this CPU's active CR3 unmaps the running address space — the
    // next TLB miss faults on an unmapped #PF handler → #DF → triple fault
    // (the confirmed bug this whole mechanism exists to prevent). Post-Phase-A
    // the reaper only frees roots the owning task has yielded off, so a hit
    // here means a regression reintroduced the active-root self-free. Refuse
    // (free nothing) in BOTH build profiles; the read is invisible cost on a
    // path that only runs at teardown. `debug_assert!` adds dev fast-fail.
    #[cfg(not(test))]
    {
        let cr3: u64;
        // SAFETY: reading CR3 is a pure, ring-0-legal read; no memory touched.
        unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nostack, nomem)); }
        // CR3 bits[51:12] hold the PML4 base; mask off PCD/PWT/PCID low bits.
        if (cr3 & 0x000F_FFFF_FFFF_F000) == pml4_phys {
            crate::audit::emit(crate::audit::RawAuditEvent::reap_would_free_active_root(
                pml4_phys,
                crate::audit::now(),
                0,
            ));
            debug_assert!(
                false,
                "reclaim_process_page_tables called on the active CR3 root {:#x}",
                pml4_phys
            );
            return 0;
        }
    }

    let hhdm = crate::hhdm_offset();
    let mut freed = 0usize;

    let pml4_virt = (pml4_phys + hhdm) as *const PageTable;
    // SAFETY: pml4_phys is a valid PML4 physical address (precondition).
    // HHDM maps it to a kernel-accessible virtual address. The process
    // is terminated so no CPU has this PML4 loaded.
    let pml4 = unsafe { &*pml4_virt };

    // Walk only the user-half (entries 0..256). Each PRESENT entry
    // points to a PDP frame.
    for pml4_idx in 0..256 {
        let pml4_entry = &pml4[pml4_idx];
        if !pml4_entry.flags().contains(PageTableFlags::PRESENT) {
            continue;
        }
        let pdp_phys = pml4_entry.addr().as_u64();
        let pdp_virt = (pdp_phys + hhdm) as *const PageTable;
        // SAFETY: the PDP frame was allocated by our frame allocator
        // during map_page. HHDM maps it.
        let pdp = unsafe { &*pdp_virt };

        for pdp_idx in 0..512 {
            let pdp_entry = &pdp[pdp_idx];
            if !pdp_entry.flags().contains(PageTableFlags::PRESENT) {
                continue;
            }
            // Skip huge pages (1 GiB) — we don't use them, but
            // guard against future use.
            if pdp_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                continue;
            }
            let pd_phys = pdp_entry.addr().as_u64();
            let pd_virt = (pd_phys + hhdm) as *const PageTable;
            // SAFETY: same reasoning as pdp.
            let pd = unsafe { &*pd_virt };

            for pd_idx in 0..512 {
                let pd_entry = &pd[pd_idx];
                if !pd_entry.flags().contains(PageTableFlags::PRESENT) {
                    continue;
                }
                // Skip large pages (2 MiB).
                if pd_entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                    continue;
                }
                let pt_phys = pd_entry.addr().as_u64();
                // Free the PT frame (leaf page table).
                let _ = frame_alloc.free(PhysFrame { addr: pt_phys });
                freed += 1;
            }

            // Free the PD frame.
            let _ = frame_alloc.free(PhysFrame { addr: pd_phys });
            freed += 1;
        }

        // Free the PDP frame.
        let _ = frame_alloc.free(PhysFrame { addr: pdp_phys });
        freed += 1;
    }

    // Free the PML4 frame itself.
    let _ = frame_alloc.free(PhysFrame { addr: pml4_phys });
    freed += 1;

    freed
}

/// Standard flag combinations for common page types.
pub mod flags {
    use x86_64::structures::paging::PageTableFlags;

    /// Kernel code: present, readable (no writable, no user)
    pub const KERNEL_RO: PageTableFlags = PageTableFlags::PRESENT;

    /// Kernel data: present, writable, never executable. aarch64 sets
    /// PXN and riscv64 leaves X clear for the same constructor.
    pub fn kernel_rw() -> PageTableFlags {
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE
    }

    /// User code: present, user-accessible, readable and executable, not
    /// writable. The only user constructor without NO_EXECUTE; its one
    /// caller is the loader, for an ELF segment that carries PF_X.
    pub fn user_rx() -> PageTableFlags {
        PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
    }

    /// User read-only data: present, user-accessible, never executable.
    /// ELF segments without PF_W and PF_X, the read-only side of a
    /// channel, the tombstone page, the audit ring and the manifest blob.
    /// aarch64 sets UXN and riscv64 leaves X clear for the same
    /// constructor.
    pub fn user_ro() -> PageTableFlags {
        PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE
    }

    /// User data: present, writable, user-accessible, never executable
    /// (W^X). Every writable user page is data: ELF segments (the loader's
    /// verifier refuses a writable + executable segment), the stack,
    /// `SYS_ALLOCATE`, DMA grants and channel mappings. aarch64 sets UXN
    /// and riscv64 leaves X clear for the same constructor.
    pub fn user_rw() -> PageTableFlags {
        PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE
    }

    /// Kernel MMIO: present, writable, uncacheable (NO_CACHE +
    /// WRITE_THROUGH), never executable. The only attribute set device
    /// registers may be reached through — see [`super::claim_mmio_page`].
    pub fn kernel_mmio() -> PageTableFlags {
        PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_CACHE
            | PageTableFlags::WRITE_THROUGH
            | PageTableFlags::NO_EXECUTE
    }

    /// User MMIO: present, writable, user-accessible, uncacheable
    /// (NO_CACHE), never executable. For mapping device MMIO regions into
    /// user-space processes.
    pub fn user_mmio() -> PageTableFlags {
        PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_CACHE
            | PageTableFlags::NO_EXECUTE
    }

    /// User framebuffer: present, writable, user-accessible,
    /// **write-combining** — PWT=1 / PCD=0 selects PAT index 1, which
    /// `arch::x86_64::percpu::init_bsp` programs to WC on every CPU.
    /// A scanout driver writes whole frames here; under `user_mmio`
    /// (uncacheable) every 4-byte store was its own bus transaction and
    /// a 4 MB frame took on the order of a second on the Dell 3630
    /// (2026-10-24). Device *registers* must never use this: WC
    /// reorders and merges stores. Never executable.
    pub fn user_framebuffer() -> PageTableFlags {
        PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITE_THROUGH
            | PageTableFlags::NO_EXECUTE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::UserAccess::{Read, Write};

    #[test]
    fn user_rw_permits_read_and_write() {
        assert!(entry_permits_user(flags::user_rw(), Read));
        assert!(entry_permits_user(flags::user_rw(), Write));
    }

    #[test]
    fn user_ro_permits_read_only() {
        assert!(entry_permits_user(flags::user_ro(), Read));
        assert!(!entry_permits_user(flags::user_ro(), Write));
    }

    #[test]
    fn user_rx_permits_read_only() {
        assert!(entry_permits_user(flags::user_rx(), Read));
        assert!(!entry_permits_user(flags::user_rx(), Write));
    }

    /// Ring 3 can execute from a 4 KiB entry: present, user-accessible and
    /// NO_EXECUTE clear.
    fn user_can_execute(f: PageTableFlags) -> bool {
        f.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
            && !f.contains(PageTableFlags::NO_EXECUTE)
    }

    #[test]
    fn only_user_rx_is_user_executable() {
        assert!(user_can_execute(flags::user_rx()));
        for f in [
            flags::user_ro(),
            flags::user_rw(),
            flags::user_mmio(),
            flags::user_framebuffer(),
        ] {
            assert!(!user_can_execute(f));
        }
    }

    #[test]
    fn writable_user_entries_are_never_executable() {
        // W^X: every user constructor that grants write sets NO_EXECUTE.
        for f in [flags::user_rw(), flags::user_mmio(), flags::user_framebuffer()] {
            assert!(f.contains(PageTableFlags::WRITABLE));
            assert!(f.contains(PageTableFlags::NO_EXECUTE));
        }
    }

    #[test]
    fn kernel_entries_permit_nothing() {
        for f in [flags::KERNEL_RO, flags::kernel_rw(), flags::kernel_mmio()] {
            assert!(!entry_permits_user(f, Read));
            assert!(!entry_permits_user(f, Write));
        }
    }

    #[test]
    fn writable_kernel_entries_are_never_executable() {
        // W^X in ring 0: kernel data and device registers are not code.
        for f in [flags::kernel_rw(), flags::kernel_mmio()] {
            assert!(f.contains(PageTableFlags::WRITABLE));
            assert!(f.contains(PageTableFlags::NO_EXECUTE));
        }
    }

    #[test]
    fn not_present_permits_nothing() {
        let rw_not_present = flags::user_rw() - PageTableFlags::PRESENT;
        assert!(!entry_permits_user(rw_not_present, Read));
        assert!(!entry_permits_user(PageTableFlags::empty(), Read));
    }

    #[test]
    fn table_entry_refuses_huge_page() {
        let huge = flags::user_rw() | PageTableFlags::HUGE_PAGE;
        assert!(table_entry_permits_user(flags::user_rw(), Write));
        assert!(!table_entry_permits_user(huge, Read));
        assert!(!table_entry_permits_user(huge, Write));
    }

    #[test]
    fn read_only_table_entry_withholds_write_below_it() {
        assert!(table_entry_permits_user(flags::user_ro(), Read));
        assert!(!table_entry_permits_user(flags::user_ro(), Write));
    }
}
