// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Process management, heap allocation, and virtual memory area tracking
//!
//! Manages per-process state including memory allocators and VMA tracking.
//! Each process gets a BuddyAllocator (pure bookkeeping) plus a VmaTracker
//! that records user-space virtual memory allocations for proper free/unmap.

use crate::memory::buddy_allocator::BuddyAllocator;
use crate::memory::frame_allocator::{FrameAllocator, FrameAllocError, PAGE_SIZE};
use crate::memory::paging;
use crate::ipc::ProcessId;
use cambios_abi::{FileBacking, FileRights, InodeId};
extern crate alloc;
use alloc::boxed::Box;

// ============================================================================
// Virtual Memory Area (VMA) tracking
// ============================================================================

/// SCAFFOLDING: maximum number of tracked memory regions per process.
/// Why: bounded slot table for the bump-allocated VMA tracker, sized for the
///      v1 endgame target of a multi-monitor graphics compositor (ADR-011).
///      That process is estimated to hold ~50 VMA entries: 3 framebuffer
///      mappings + ~6 scanout channel mappings + ~30 window surface channels
///      + GPU MMIO mappings + GPU command/memory channels + heap + stack.
///      256 slots gives 4× headroom over that estimate per CLAUDE.md
///      Convention 8.
///      Memory cost: VmaTracker grows from 64 × ~24 B ≈ 1.5 KiB to 256 × ~24 B
///      ≈ 6 KiB per process. Trivial across boot modules.
/// Replace when: channels (ADR-005) attach shared-memory mappings as VMAs —
///      the first service that holds 50+ channels is on the edge. Or any
///      future mmap-style API. See docs/ASSUMPTIONS.md.
const MAX_VMAS: usize = 256;

/// Base virtual address for dynamic user-space allocations.
/// Placed above code (0x400000) and stack (0x800000) regions.
pub const VMA_ALLOC_BASE: u64 = 0x1000_0000;

/// What stands behind a tracked region: the kernel's record of which
/// physical memory it handed the process there, where that record is
/// load-bearing.
///
/// Only one kind is load-bearing today. `SYS_ALLOC_DMA` hands a process a
/// physically contiguous run whose address the process learns and may
/// later report back to the kernel (the block driver names its shared
/// page this way). The kernel accepts such a report only if the record
/// says the run is the process's: a physical address a process asserts is
/// a claim, and this is the evidence it is checked against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VmaBacking {
    /// Pages mapped one at a time or by a device mapping; reclaimed by
    /// walking the page table. The kernel keeps no physical record and
    /// accepts no physical-address claim about them.
    Mapped,
    /// A contiguous run of `phys_pages` frames from `phys_base`, granted
    /// by `SYS_ALLOC_DMA`. The region's virtual span may be wider than the
    /// run (guard pages on either side); the run is what the process may
    /// name to the kernel.
    DmaGrant { phys_base: u64, phys_pages: u32 },
}

/// A tracked virtual memory region in a process's address space.
#[derive(Clone, Copy)]
pub struct VmaEntry {
    /// User-space virtual address (page-aligned)
    pub base_vaddr: u64,
    /// Number of 4 KB pages in this region
    pub num_pages: u32,
    /// The kernel's physical record for the region, if it keeps one.
    pub backing: VmaBacking,
}

/// Per-process virtual memory area tracker.
///
/// Pure bookkeeping — does not touch page tables or physical memory.
/// Records which virtual address ranges have been allocated so they
/// can be looked up and freed properly.
///
/// Uses a simple bump allocator for virtual addresses. Freed address
/// ranges are not reused (the 47-bit user address space is large enough
/// that exhaustion is not a practical concern for a microkernel).
///
/// # Invariants (for formal verification)
///
/// - `count <= MAX_VMAS` (256).
/// - `next_vaddr >= VMA_ALLOC_BASE` and is always page-aligned.
/// - `next_vaddr < USER_SPACE_END` (0x0000_8000_0000_0000).
/// - All `Some` entries have `base_vaddr` page-aligned and within user space.
/// - No two `Some` entries overlap in their virtual address ranges.
/// - `count` equals the number of `Some` entries in `entries`.
pub struct VmaTracker {
    entries: [Option<VmaEntry>; MAX_VMAS],
    count: usize,
    /// Next virtual address to allocate from (bump, page-aligned)
    next_vaddr: u64,
}

impl Default for VmaTracker {
    fn default() -> Self { Self::new() }
}

impl VmaTracker {
    /// Create a new empty VMA tracker.
    ///
    /// By-value constructor for host tests and `const` contexts. The
    /// kernel initializes trackers inside their object-table slot with
    /// [`Self::init_empty_at`] / [`Self::reset`]; a 6 KiB return value
    /// is a kernel-stack transient (Convention 4).
    pub const fn new() -> Self {
        VmaTracker {
            entries: [None; MAX_VMAS],
            count: 0,
            next_vaddr: VMA_ALLOC_BASE,
        }
    }

    /// Initialize an empty tracker in place at `dst`, field by field.
    /// Equal to [`Self::new`] afterwards; `Option` entries are written
    /// element-wise (Convention 7: zeroed memory is not `None`).
    ///
    /// # Safety
    /// `dst` must be valid for writes of `size_of::<VmaTracker>()`
    /// bytes, properly aligned, and exclusively owned by the caller for
    /// the duration of the call. After it returns, `*dst` is fully
    /// initialized.
    pub unsafe fn init_empty_at(dst: *mut VmaTracker) {
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the array without forming a reference.
        let entries = unsafe { core::ptr::addr_of_mut!((*dst).entries) } as *mut Option<VmaEntry>;
        for i in 0..MAX_VMAS {
            // SAFETY: i < MAX_VMAS keeps the element in bounds.
            let el = unsafe { entries.add(i) };
            // SAFETY: el is a valid, aligned, exclusively owned element.
            unsafe { el.write(None) };
        }
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).count) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).next_vaddr) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(VMA_ALLOC_BASE) };
    }

    /// Return an initialized tracker to the empty state in place, entry
    /// by entry. Equal to [`Self::new`] afterwards. Used when a process
    /// slot goes `Live` and when it returns to `Empty`.
    pub fn reset(&mut self) {
        for e in self.entries.iter_mut() {
            *e = None;
        }
        self.count = 0;
        self.next_vaddr = VMA_ALLOC_BASE;
    }

    /// Register a pre-determined virtual address region in the tracker.
    ///
    /// Unlike [`Self::allocate_region`] (which bumps `next_vaddr`), this
    /// accepts a caller-chosen `base_vaddr` — used by the ELF loader
    /// to record user segments (mapped at the ELF's `p_vaddr`) and
    /// the user stack (mapped at `DEFAULT_STACK_TOP - stack_size`).
    /// Without this, loader-created mappings bypass the tracker, and
    /// `reclaim_user_vmas` on process exit never sees them — the
    /// leaf user frames leak and (on RISC-V) the organic TLB-
    /// shootdown path never fires.
    ///
    /// Returns `true` if the entry was recorded, `false` if the
    /// tracker is full (MAX_VMAS exceeded) or inputs are invalid.
    /// Does NOT map pages — the caller must do frame alloc + map_page.
    pub fn register_region(&mut self, base_vaddr: u64, num_pages: u32) -> bool {
        if num_pages == 0 {
            return false;
        }
        if base_vaddr & 0xFFF != 0 {
            return false; // must be page-aligned
        }
        let Some(size) = (num_pages as u64).checked_mul(4096) else {
            return false;
        };
        let Some(end) = base_vaddr.checked_add(size) else {
            return false;
        };
        if end > 0x0000_8000_0000_0000 {
            return false; // stays in lower-half user space
        }

        let Some(slot) = self.entries.iter().position(|e| e.is_none()) else {
            return false;
        };
        self.entries[slot] = Some(VmaEntry {
            base_vaddr,
            num_pages,
            backing: VmaBacking::Mapped,
        });
        self.count += 1;
        true
    }

    /// Allocate a virtual address region of `num_pages` pages with no
    /// physical record ([`VmaBacking::Mapped`]).
    ///
    /// Returns the base virtual address, or `None` if no slots remain.
    /// Does NOT map pages — the caller must do frame alloc + map_page.
    pub fn allocate_region(&mut self, num_pages: u32) -> Option<u64> {
        self.allocate_region_with(num_pages, VmaBacking::Mapped)
    }

    /// Allocate a virtual address region of `num_pages` pages and record
    /// `backing` for it. `SYS_ALLOC_DMA` is the caller that records a
    /// [`VmaBacking::DmaGrant`]; everything else goes through
    /// [`Self::allocate_region`].
    ///
    /// Returns the base virtual address, or `None` if no slots remain.
    /// Does NOT map pages — the caller must do frame alloc + map_page.
    pub fn allocate_region_with(&mut self, num_pages: u32, backing: VmaBacking) -> Option<u64> {
        if num_pages == 0 {
            return None;
        }

        // Find a free slot
        let slot = self.entries.iter().position(|e| e.is_none())?;

        let vaddr = self.next_vaddr;
        let size = num_pages as u64 * 4096;

        // Overflow check (stay in lower-half user space)
        if vaddr.checked_add(size)? >= 0x0000_8000_0000_0000 {
            return None;
        }

        self.entries[slot] = Some(VmaEntry {
            base_vaddr: vaddr,
            num_pages,
            backing,
        });
        self.count += 1;
        self.next_vaddr = vaddr + size;

        Some(vaddr)
    }

    /// Whether `[paddr, paddr + len)` lies inside one DMA grant recorded
    /// for this process. This is the check behind every physical address
    /// a process reports to the kernel: `false` for a range that touches
    /// no grant, straddles a grant's edge, is empty, or overflows.
    ///
    /// Bounded by `MAX_VMAS`; pure bookkeeping, no page-table access.
    pub fn owns_dma_range(&self, paddr: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = paddr.checked_add(len) else {
            return false;
        };
        self.entries.iter().flatten().any(|e| match e.backing {
            VmaBacking::DmaGrant { phys_base, phys_pages } => {
                let Some(grant_end) = (phys_pages as u64)
                    .checked_mul(4096)
                    .and_then(|size| phys_base.checked_add(size))
                else {
                    return false;
                };
                phys_base <= paddr && end <= grant_end
            }
            VmaBacking::Mapped => false,
        })
    }

    /// Look up a VMA by its base virtual address.
    pub fn find(&self, vaddr: u64) -> Option<&VmaEntry> {
        self.entries.iter().filter_map(|e| e.as_ref()).find(|e| e.base_vaddr == vaddr)
    }

    /// Remove a VMA by its base virtual address.
    ///
    /// Returns the entry so the caller can unmap pages and free frames.
    pub fn free_region(&mut self, vaddr: u64) -> Option<VmaEntry> {
        for slot in self.entries.iter_mut() {
            if let Some(entry) = slot {
                if entry.base_vaddr == vaddr {
                    let removed = *entry;
                    *slot = None;
                    self.count -= 1;
                    return Some(removed);
                }
            }
        }
        None
    }

    /// Number of active allocations.
    pub fn count(&self) -> usize {
        self.count
    }
}

// ============================================================================
// Per-process file descriptor table (ADR-029 step 6)
// ============================================================================

/// SCAFFOLDING: per-process FdTable slot count for POSIX
/// `FileDescriptor`s per ADR-029 § Decision 4.
/// Why: v1 endgame win-compat shim peaks ~20 open files (registry +
///      config + app data + stdio/IPC); 64 gives the 25%-utilization
///      4x headroom per Convention 8. Memory cost: ~3.5 KiB per
///      process out of the kernel object-table region (ADR-008).
/// Replace when: a single process is observed holding > 16 open
///      fds, or posix-fs-service moves opens userside (ADR-029
///      step 12). See docs/ASSUMPTIONS.md.
const MAX_FDS_PER_PROCESS: usize = 64;

/// One open file in a process's FdTable. Kernel-internal state behind
/// the userspace-visible `FileDescriptor` (cambios-abi). The `fd: u32`
/// in `FileDescriptor` is this slot's index; `generation` matches the
/// `FileDescriptor::generation` field so a stale fd can be detected
/// after close-and-reopen (slot reuse).
///
/// `offset` is unused in ADR-029 step 6 (no FILE_READ/WRITE/SEEK yet)
/// but is part of the open-file state from the start so step 7's data
/// path lands on a stable struct rather than retrofitting.
#[derive(Clone, Copy)]
pub struct OpenFile {
    /// Inode this fd points at. `FileBacking::Posix` only in step 6;
    /// `ObjectView` lands when the path resolver does (step 10).
    pub inode_id: InodeId,
    /// Byte offset into the file (current seek position). Zero at
    /// open; mutated by FILE_SEEK / READ / WRITE in step 7.
    pub offset: u64,
    /// Rights granted at open time. Cached so subsequent ops do not
    /// re-scan the inode's ACL on every byte read.
    pub rights: FileRights,
    /// `FileBacking` tag set at open time, immutable thereafter.
    pub backing: FileBacking,
    /// Generation counter; matches `FileDescriptor::generation`.
    /// Incremented on slot reuse so a stale fd returns EBADF.
    pub generation: u32,
}

/// Per-process file descriptor table.
///
/// Pure bookkeeping — the actual inode data lives in `POSIX_STORE`
/// (deferred to ADR-029 step 7). Allocation finds the first free
/// slot; close marks the slot `None` and bumps `next_generation` so
/// stale fds reusing the slot index see a generation mismatch.
///
/// # Invariants (for formal verification)
///
/// - `count <= MAX_FDS_PER_PROCESS` (64).
/// - `count` equals the number of `Some` entries in `entries`.
/// - For every `Some(OpenFile { generation: g, .. })`, `g <
///   next_generation` (the counter monotonically increases on close).
pub struct FdTable {
    entries: [Option<OpenFile>; MAX_FDS_PER_PROCESS],
    count: usize,
    /// Generation counter handed out on each new open. Monotonically
    /// increases; never reused. u32 width: 4 billion opens per
    /// process lifetime is comfortably beyond any workload.
    next_generation: u32,
}

impl Default for FdTable {
    fn default() -> Self { Self::new() }
}

impl FdTable {
    /// Create an empty FdTable.
    ///
    /// By-value constructor for host tests and `const` contexts; the
    /// kernel uses [`Self::init_empty_at`] / [`Self::reset`] inside the
    /// object-table slot (Convention 4, as for `VmaTracker::new`).
    pub const fn new() -> Self {
        FdTable {
            entries: [None; MAX_FDS_PER_PROCESS],
            count: 0,
            next_generation: 0,
        }
    }

    /// Initialize an empty table in place at `dst`, field by field.
    /// Equal to [`Self::new`] afterwards; `Option` entries are written
    /// element-wise (Convention 7: zeroed memory is not `None`).
    ///
    /// # Safety
    /// `dst` must be valid for writes of `size_of::<FdTable>()` bytes,
    /// properly aligned, and exclusively owned by the caller for the
    /// duration of the call. After it returns, `*dst` is fully
    /// initialized.
    pub unsafe fn init_empty_at(dst: *mut FdTable) {
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the array without forming a reference.
        let entries = unsafe { core::ptr::addr_of_mut!((*dst).entries) } as *mut Option<OpenFile>;
        for i in 0..MAX_FDS_PER_PROCESS {
            // SAFETY: i < MAX_FDS_PER_PROCESS keeps the element in bounds.
            let el = unsafe { entries.add(i) };
            // SAFETY: el is a valid, aligned, exclusively owned element.
            unsafe { el.write(None) };
        }
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).count) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).next_generation) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
    }

    /// Return an initialized table to the empty state in place, entry
    /// by entry. Equal to [`Self::new`] afterwards. The fd generation
    /// counter restarts: it distinguishes opens within one process
    /// lifetime, and the slot's `ProcessId` generation distinguishes
    /// lifetimes.
    pub fn reset(&mut self) {
        for e in self.entries.iter_mut() {
            *e = None;
        }
        self.count = 0;
        self.next_generation = 0;
    }

    /// Allocate a new fd, returning `(slot_index, generation)` on
    /// success. The returned slot index is the `fd: u32` field of
    /// the userspace `FileDescriptor`; the generation must be
    /// embedded in the same `FileDescriptor` for stale-fd detection.
    ///
    /// Returns `None` when the table is full.
    pub fn allocate(
        &mut self,
        inode_id: InodeId,
        rights: FileRights,
        backing: FileBacking,
    ) -> Option<(u32, u32)> {
        let slot = self.entries.iter().position(|e| e.is_none())?;
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.entries[slot] = Some(OpenFile {
            inode_id,
            offset: 0,
            rights,
            backing,
            generation,
        });
        self.count += 1;
        Some((slot as u32, generation))
    }

    /// Look up an open file by slot index and generation. Returns
    /// `None` if the slot is empty or the generation does not match
    /// (stale fd).
    pub fn get(&self, slot: u32, generation: u32) -> Option<&OpenFile> {
        let s = slot as usize;
        if s >= MAX_FDS_PER_PROCESS {
            return None;
        }
        let entry = self.entries[s].as_ref()?;
        if entry.generation != generation {
            return None;
        }
        Some(entry)
    }

    /// Mutable lookup; same generation-match semantics as `get`.
    pub fn get_mut(&mut self, slot: u32, generation: u32) -> Option<&mut OpenFile> {
        let s = slot as usize;
        if s >= MAX_FDS_PER_PROCESS {
            return None;
        }
        let entry = self.entries[s].as_mut()?;
        if entry.generation != generation {
            return None;
        }
        Some(entry)
    }

    /// Close an open file. Returns the removed `OpenFile` if the
    /// slot was occupied and the generation matched; `None` otherwise.
    /// The caller is responsible for any backend-side cleanup (e.g.,
    /// decrementing cow_refcount when ADR-029 step 7's frozen views
    /// land); step 6 has no such cleanup.
    pub fn close(&mut self, slot: u32, generation: u32) -> Option<OpenFile> {
        let s = slot as usize;
        if s >= MAX_FDS_PER_PROCESS {
            return None;
        }
        let entry = self.entries[s]?;
        if entry.generation != generation {
            return None;
        }
        self.entries[s] = None;
        self.count -= 1;
        Some(entry)
    }

    /// Number of currently-open fds.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Iterate all open files in the table. Used by process exit to
    /// reclaim any fds the process held; order is slot-index
    /// ascending. The iterator yields `(slot, &OpenFile)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &OpenFile)> + '_ {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.as_ref().map(|f| (i as u32, f)))
    }
}

// ============================================================================
// MAX_PROCESSES is no longer a compile-time constant.
//
// The number of process slots is now computed at boot from the active
// tier policy and the available-memory figure — see
// `crate::config::num_slots()`. Use that function (or `ProcessTable::
// capacity()`) instead of any old reference to `MAX_PROCESSES`.
//
// Per ADR-008, the tables that MAX_PROCESSES used to size now live in
// the kernel object table region, allocated once at boot in
// `crate::memory::object_table::init()`.
// ============================================================================

/// SCAFFOLDING: per-process heap size (4 MiB).
/// Why: default budget per process. Today every process gets a
///      contiguous physical heap of this size, allocated from the
///      frame allocator in `ProcessDescriptor::new` and freed in
///      `handle_exit` via `FrameAllocator::free_contiguous`. Bumped
///      from 1 MiB to 4 MiB because udp-stack was already documented
///      as feeling the 1 MiB ceiling, and the v1 endgame graphics
///      workload (ADR-011) will push harder: GUI clients need space
///      for widget trees, font atlases, and software-rendered
///      backing stores. 4 MiB is the modest bump that buys today's
///      services breathing room without overcommitting per-process
///      memory across all boot modules (7 × 4 MiB = 28 MiB baseline,
///      comfortable on 128 MiB+ QEMU targets).
/// Replace when: a process needs more than 4 MiB of heap — the right
///      fix at that point is per-process heap sizing (spawn
///      argument), not bumping the global constant again. See
///      docs/ASSUMPTIONS.md.
pub const HEAP_SIZE: u64 = 0x400000;

/// Number of 4 KiB frames in a process heap (4 MiB / 4 KiB = 1024).
pub const HEAP_PAGES: usize = (HEAP_SIZE / PAGE_SIZE) as usize;

/// Errors from [`ProcessDescriptor::init_live`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessCreateError {
    /// The frame allocator could not provide a contiguous heap region.
    /// Wraps the underlying frame allocator error for diagnostics.
    HeapAllocFailure(FrameAllocError),
    /// The slot was not `Empty`. `ProcessTable::create_process` only
    /// offers free slots, so this names a caller bug, typed rather than
    /// panicked.
    SlotOccupied,
}

/// Whether an object-table slot currently describes a process.
///
/// Every slot of the process table holds a `ProcessDescriptor` for the
/// kernel's lifetime; this field, not an `Option` wrapper, says which
/// slots are in use. An explicit discriminant is the state machine the
/// verification rules ask for, it is what `init_empty_at` writes (so an
/// all-zero slot is never mistaken for a value; Convention 7), and it is
/// what lets a descriptor be brought up and torn down *in its slot*
/// instead of travelling through the kernel stack (Convention 4; the
/// 2026-11-09 spawn-path overflow was a 12 KiB descriptor built by
/// value on a 32 KiB task stack).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotState {
    /// No process. Every other field holds the canonical empty value
    /// (`clear` / `init_empty_at`); the heap and page table it may once
    /// have named are already released.
    Empty,
    /// A process. The struct invariants below hold.
    Live,
    /// Never a process. `ProcessTable::from_object_slice` puts the slot
    /// of [`ProcessId::KERNEL_CONTEXT`] (slot 0) in this state and
    /// nothing takes it out: `find_free_slot` picks only `Empty` slots
    /// and every lookup requires `Live`. The fields hold the canonical
    /// empty value, as for `Empty`.
    Reserved,
}

/// Process descriptor with VMA tracking. The per-process buddy
/// allocator does not live inline — it is constructed in place at the
/// start of each process's heap by [`ProcessDescriptor::init_live`] and
/// accessed via [`ProcessDescriptor::allocator_mut`]. See the module
/// doc and ADR-008 for the rationale.
///
/// Descriptors are slot-resident: the object table holds `num_slots` of
/// them from boot, each written in place once by [`Self::init_empty_at`],
/// brought to `Live` through `&mut` by [`Self::init_live`], and returned
/// to `Empty` in place by [`Self::clear`]. There is no by-value
/// constructor on the kernel path.
///
/// # Invariants (for formal verification)
///
/// - `state == Empty` ⇒ every field equals [`Self::empty_literal`]'s.
/// - The remaining invariants hold for `state == Live`:
/// - `page_table_root == 0` means the process uses the kernel page table (kernel tasks).
/// - `page_table_root != 0` is a valid physical address of a PML4/L0 page table with
///   kernel-half entries (256..511 on x86_64) cloned from the kernel PML4.
/// - `phys_base` is page-aligned and within the physical address range
///   covered by the frame allocator.
/// - `virt_base == phys_base + hhdm_offset` (HHDM mapping for kernel access).
/// - `heap_size == HEAP_PAGES * PAGE_SIZE` for every currently-live descriptor.
/// - The physical range `[phys_base, phys_base + heap_size)` was allocated
///   via `FrameAllocator::allocate_contiguous(HEAP_PAGES)` and must be freed
///   via `FrameAllocator::free_contiguous(phys_base, HEAP_PAGES)` exactly
///   once when the process exits.
/// - **The first `size_of::<BuddyAllocator>()` bytes of the managed heap
///   contain a valid `BuddyAllocator` struct**, constructed in place by
///   `ProcessDescriptor::init_live` via `BuddyAllocator::init_at` with a
///   reserved prefix so user allocations never overlap it.
/// - All VMA entries in `vma` reference user-space addresses in the lower
///   canonical half (< `USER_SPACE_END`).
/// - BuddyAllocator offsets are relative to `virt_base`, not absolute.
pub struct ProcessDescriptor {
    /// Whether this slot describes a process. See [`SlotState`].
    pub state: SlotState,
    /// Physical base address of this process's heap (for page tables).
    /// The first `size_of::<BuddyAllocator>()` bytes at this address hold
    /// the process's buddy allocator state.
    pub phys_base: u64,
    /// HHDM-mapped virtual base (for kernel-side access).
    /// `virt_base as *mut BuddyAllocator` is a valid, initialized pointer
    /// for the lifetime of the descriptor.
    pub virt_base: u64,
    /// Heap size in bytes
    pub heap_size: u64,
    /// Physical address of the root page table (the CR3, TTBR0_EL1 or satp value). 0 = uses kernel page table.
    pub page_table_root: u64,
    /// Tracks user-space virtual memory allocations (for SYS_ALLOCATE / SYS_FREE)
    pub vma: VmaTracker,
    /// Per-process file descriptor table for POSIX `FileDescriptor`s
    /// per ADR-029 § Decision 4. Empty at create; populated by
    /// `SYS_FILE_OPEN` / `SYS_FILE_CREATE` once their handlers wire
    /// in (ADR-029 step 6+). Reclaimed on process exit alongside the
    /// VMA tracker.
    pub fds: FdTable,
}

impl ProcessDescriptor {
    /// Reference field initializer, kept as a compile-time-checked
    /// exhaustive struct literal so a new field cannot be forgotten by
    /// [`Self::init_empty_at`] or [`Self::clear`] without this (or
    /// `clear`'s destructuring) failing to compile. Never called on the
    /// kernel path: it is a ~12 KiB value.
    #[allow(dead_code)]
    const fn empty_literal() -> Self {
        Self {
            state: SlotState::Empty,
            phys_base: 0,
            virt_base: 0,
            heap_size: 0,
            page_table_root: 0,
            vma: VmaTracker::new(),
            fds: FdTable::new(),
        }
    }

    /// Host-test constructor. Builds through [`Self::init_empty_at`] so
    /// the in-place initializer is what tests exercise; the kernel must
    /// not use this (it is a ~12 KiB stack local).
    #[cfg(test)]
    pub fn empty() -> Self {
        let mut slot = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: slot is a valid, aligned, exclusively owned uninit Self.
        unsafe { Self::init_empty_at(slot.as_mut_ptr()) };
        // SAFETY: init_empty_at fully initialized every field.
        unsafe { slot.assume_init() }
    }

    /// Initialize an `Empty` descriptor in place at `dst`, field by
    /// field. The only way a descriptor comes into existence on the
    /// kernel path (`object_table::init` runs it once per slot at boot).
    /// Equal to [`Self::empty_literal`] afterwards.
    ///
    /// # Safety
    /// `dst` must be valid for writes of `size_of::<ProcessDescriptor>()`
    /// bytes, properly aligned, and exclusively owned by the caller for
    /// the duration of the call. After it returns, `*dst` is fully
    /// initialized.
    pub unsafe fn init_empty_at(dst: *mut ProcessDescriptor) {
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).state) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(SlotState::Empty) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).phys_base) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).virt_base) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).heap_size) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let f = unsafe { core::ptr::addr_of_mut!((*dst).page_table_root) };
        // SAFETY: f is a valid, aligned, exclusively owned field slot, written once.
        unsafe { f.write(0) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let vma = unsafe { core::ptr::addr_of_mut!((*dst).vma) };
        // SAFETY: vma is a valid, aligned, exclusively owned VmaTracker slot.
        unsafe { VmaTracker::init_empty_at(vma) };
        // SAFETY: `dst` is valid, aligned and exclusively owned (fn contract);
        // addr_of_mut! projects the field without forming a reference.
        let fds = unsafe { core::ptr::addr_of_mut!((*dst).fds) };
        // SAFETY: fds is a valid, aligned, exclusively owned FdTable slot.
        unsafe { FdTable::init_empty_at(fds) };
    }

    /// Return the descriptor to `Empty` in place: every field to its
    /// [`Self::empty_literal`] value, tables entry by entry. Releases
    /// nothing; the caller has already reclaimed the heap and handed
    /// the page-table root to the reaper. The destructuring is the
    /// exhaustiveness check: a new field fails to compile here.
    pub fn clear(&mut self) {
        let Self {
            state,
            phys_base,
            virt_base,
            heap_size,
            page_table_root,
            vma,
            fds,
        } = self;
        *state = SlotState::Empty;
        *phys_base = 0;
        *virt_base = 0;
        *heap_size = 0;
        *page_table_root = 0;
        vma.reset();
        fds.reset();
    }

    /// Bring an `Empty` slot to `Live`: allocate the process heap from
    /// the frame allocator, place a fresh `BuddyAllocator` at the start
    /// of that heap, and write every field in place. `page_table_root` is left at 0
    /// (kernel page table); `ProcessTable::create_process` sets a
    /// per-process root afterwards when asked to.
    ///
    /// The heap is not at a deterministic PID-derived physical address:
    /// each process gets a fresh contiguous region from the frame
    /// allocator, so process exit MUST free it via
    /// [`ProcessDescriptor::reclaim_heap`] to avoid a leak.
    ///
    /// The per-process `BuddyAllocator` lives in the heap itself at
    /// `virt_base..virt_base + size_of::<BuddyAllocator>()`, placed with
    /// a reserved prefix so user allocations skip the allocator's own
    /// state. This keeps `SLOT_OVERHEAD` (the per-process object-table
    /// cost) to the descriptor alone — see ADR-008 § "Current binding
    /// observation" for the effect on tier policies.
    ///
    /// `hhdm_offset`: the higher-half direct map offset from Limine,
    /// so the kernel can access process heap memory via
    /// `virt_base = phys_base + hhdm_offset`.
    ///
    /// Errors: `SlotOccupied` if `self.state != Empty` (nothing is
    /// touched); `HeapAllocFailure` if the frame allocator cannot
    /// provide `HEAP_PAGES` contiguous frames (the slot stays `Empty`).
    pub fn init_live(
        &mut self,
        hhdm_offset: u64,
        frame_alloc: &mut FrameAllocator,
    ) -> Result<(), ProcessCreateError> {
        if self.state != SlotState::Empty {
            return Err(ProcessCreateError::SlotOccupied);
        }
        let frame = frame_alloc
            .allocate_contiguous(HEAP_PAGES)
            .map_err(ProcessCreateError::HeapAllocFailure)?;
        let phys_base = frame.addr;
        let virt_base = phys_base + hhdm_offset;

        // Placement-new the buddy allocator at the start of the heap.
        // The reserved prefix equals the allocator's own struct size
        // so the allocator can never hand out a range that overlaps
        // its own bitmap storage.
        //
        // SAFETY:
        // - `virt_base` points at freshly-allocated HHDM-mapped frames
        //   (just returned from `allocate_contiguous`). We are the
        //   exclusive owner of these frames — nothing else holds a
        //   reference.
        // - The frames form a single contiguous region of
        //   `HEAP_SIZE = 4 MiB`, which is much larger than
        //   `size_of::<BuddyAllocator>()` (~20 KB). No risk of writing
        //   past the end.
        // - `virt_base` is page-aligned (frame allocator returns
        //   page-aligned bases) which satisfies any alignment
        //   requirement `BuddyAllocator` has (its max alignment is
        //   that of `u64`, which is 8 bytes, well below 4096).
        // - `BuddyAllocator` is `#[repr(C)]` with only plain-array
        //   fields, so the layout is deterministic and safe to
        //   construct via `core::ptr::write`.
        // In-place init avoids materializing a ~20 KB BuddyAllocator
        // temporary on the kernel stack. ptr::write with a by-value
        // argument would force the compiler to stage the struct on our
        // 32 KB kstack before the memcpy; in practice that dips RSP
        // into the adjacent task's kstack and silently zeros saved
        // SavedContext frames there. See BuddyAllocator::init_at.
        // SAFETY: virt_base is a freshly allocated, page-aligned,
        // HHDM-mapped region of HEAP_SIZE bytes (>> size_of::<BuddyAllocator>()).
        // We are the exclusive owner of those frames.
        unsafe {
            BuddyAllocator::init_at(
                virt_base as *mut BuddyAllocator,
                core::mem::size_of::<BuddyAllocator>(),
            );
        }

        // Every field written in place; the tables entry by entry (an
        // `Empty` slot already holds empty tables by the struct
        // invariant, and writing them again costs nothing that
        // depending on it would not). `state` goes last so a reader
        // that sees `Live` sees a complete descriptor. The field list
        // is pinned by `empty_literal` and `clear`.
        self.phys_base = phys_base;
        self.virt_base = virt_base;
        self.heap_size = HEAP_SIZE;
        self.page_table_root = 0; // 0 = uses kernel page table until create_process sets one
        self.vma.reset();
        self.fds.reset();
        self.state = SlotState::Live;
        Ok(())
    }

    /// Return a mutable reference to the in-place `BuddyAllocator` at
    /// the start of this process's heap.
    ///
    /// # Safety / invariant
    ///
    /// This helper only produces a valid reference for a `Live`
    /// descriptor: `init_live` is the only transition to `Live`, and it
    /// placement-news the allocator before setting the state. Every
    /// caller reaches a descriptor through `ProcessTable::resolve`,
    /// which admits only `Live` slots. The returned reference is tied to
    /// `self`'s borrow, so the borrow checker enforces unique access
    /// despite the raw pointer cast inside.
    #[inline]
    fn allocator_mut(&mut self) -> &mut BuddyAllocator {
        // SAFETY: `self.virt_base` holds a valid, initialized
        // `BuddyAllocator` by the struct invariant documented above.
        // The `&mut self` borrow guarantees no aliased access. The
        // lifetime of the returned reference is tied to `self`.
        unsafe { &mut *(self.virt_base as *mut BuddyAllocator) }
    }

    /// Return the heap region back to the frame allocator.
    ///
    /// Called by `handle_exit` / `ProcessTable::destroy_process` as
    /// part of process lifecycle cleanup (Roadmap item 17). After
    /// this call, the descriptor's `phys_base` and `virt_base` point
    /// at frames that no longer belong to this process — the caller
    /// must drop the descriptor immediately and never touch it again.
    ///
    /// The in-place `BuddyAllocator` is NOT explicitly dropped: it's
    /// a plain-array struct with no `Drop` impl, so releasing the
    /// frames is the complete cleanup. The bits of storage that used
    /// to hold its bitmap are simply returned to the pool.
    ///
    /// Returns the frame allocator error on failure, but in normal
    /// operation this should never fail: we allocated `HEAP_PAGES`
    /// contiguous frames in `new`, and the bitmap invariant
    /// guarantees `free_contiguous` succeeds on any base we allocated.
    pub fn reclaim_heap(
        &self,
        frame_alloc: &mut FrameAllocator,
    ) -> Result<(), FrameAllocError> {
        frame_alloc.free_contiguous(self.phys_base, HEAP_PAGES)
    }

    /// Reclaim all user-space VMA-tracked regions.
    ///
    /// Walks the VMA tracker, unmaps each region's pages from the
    /// process page table, and frees the underlying physical frames
    /// back to the frame allocator.
    ///
    /// Must be called **before** `reclaim_page_tables()` because
    /// unmapping requires a valid page table.
    ///
    /// Returns the number of VMA regions reclaimed (for diagnostics).
    ///
    /// Closes the VMA region leak that previously occurred on
    /// process exit.
    #[cfg(not(test))]
    pub fn reclaim_user_vmas(
        &mut self,
        frame_alloc: &mut FrameAllocator,
    ) -> usize {
        if self.page_table_root == 0 {
            // Kernel tasks have no per-process page table or user VMAs.
            return 0;
        }

        let mut reclaimed = 0usize;

        // Drain all VMA entries. We collect bases first to avoid
        // borrowing conflicts with the VMA tracker.
        let mut bases = [0u64; MAX_VMAS];
        let mut base_count = 0usize;
        for entry in self.vma.entries.iter().flatten() {
            if base_count < MAX_VMAS {
                bases[base_count] = entry.base_vaddr;
                base_count += 1;
            }
        }

        for &base in &bases[..base_count] {
            if let Some(entry) = self.vma.free_region(base) {
                // Unmap each page and free its physical frame.
                // SAFETY: self.page_table_root is a valid PML4 physical address
                // (set by create_process_page_table in ProcessTable::
                // create_process). We hold exclusive access to the
                // ProcessDescriptor (via &mut self), and the process
                // is terminated so its page table is not loaded in
                // any CPU's CR3.
                let mut pt = unsafe {
                    paging::page_table_from_root(self.page_table_root)
                };
                for page_idx in 0..entry.num_pages as usize {
                    let vaddr = entry.base_vaddr + (page_idx as u64) * PAGE_SIZE;
                    if let Ok(phys_frame) = paging::unmap_page(&mut pt, vaddr) {
                        let _ = frame_alloc.free(phys_frame);
                    }
                    // Ignore NotMapped — the page may have been
                    // allocated in the VMA tracker but never actually
                    // mapped (e.g., a failed allocation that reserved
                    // virtual space but couldn't get a frame).
                }
                reclaimed += 1;
            }
        }

        reclaimed
    }

    /// Test-only stub: drains the VMA tracker without touching page
    /// tables (which don't exist in host tests). Returns the number of
    /// VMA entries that were drained. Mirrors the kernel behavior of
    /// returning 0 for kernel tasks (page_table_root == 0).
    #[cfg(test)]
    pub fn reclaim_user_vmas(
        &mut self,
        _frame_alloc: &mut FrameAllocator,
    ) -> usize {
        if self.page_table_root == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        let mut bases = [0u64; MAX_VMAS];
        let mut base_count = 0usize;
        for entry in self.vma.entries.iter().flatten() {
            if base_count < MAX_VMAS {
                bases[base_count] = entry.base_vaddr;
                base_count += 1;
            }
        }
        for i in 0..base_count {
            if self.vma.free_region(bases[i]).is_some() {
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Allocate memory, returning the kernel-accessible virtual address.
    /// Returns 0 on failure.
    pub fn allocate(&mut self, size: usize) -> usize {
        let virt_base = self.virt_base as usize;
        match self.allocator_mut().allocate(size) {
            Some(alloc) => virt_base + alloc.offset,
            None => 0,
        }
    }

    /// Free memory by its kernel-accessible virtual address.
    pub fn free(&mut self, virt_addr: usize) -> bool {
        let virt_base = self.virt_base as usize;
        if virt_addr < virt_base {
            return false;
        }
        let offset = virt_addr - virt_base;
        self.allocator_mut().free(offset)
    }
}

/// Process table — slice-backed storage from the kernel object table
/// region.
///
/// Storage is a `&'static mut [ProcessDescriptor]` slice handed in
/// from `memory::object_table::init()`, every element `Empty`. The
/// slice length equals `config::num_slots()`, computed at boot from the
/// SCAFFOLDING: number of recent process exits to remember for
/// principal-after-exit lookup.
/// Why: an audit consumer reading buffered events may encounter a
/// `subject_pid` whose process has already exited and whose slot may
/// have been reused. Without a recent-exits ring, the consumer cannot
/// resolve the original Principal — a non-issue for short-lived
/// consumers but a correctness gap for batch readers and the
/// kernelvisor. At ~10 process exits/min in steady state and audit
/// consumers reading at ≥1/sec, 64 entries covers ~6 minutes of exit
/// history. 25%-utilization rule: typical workload uses ~16 entries.
/// Replace when: kernelvisor stress test shows >64 distinct exits
/// within any 10-second consumer-lag window, or a per-Principal
/// resolution table replaces the ring entirely.
pub const RECENT_EXITS_RING_SIZE: usize = 64;

/// One recorded exit: maps a (slot, generation) pair to the Principal
/// that was bound at exit time.
#[derive(Clone, Copy)]
struct RecentExit {
    slot: u32,
    generation: u32,
    principal: crate::ipc::Principal,
}

/// Bounded circular buffer of recently-exited processes.
///
/// Used by `SYS_GET_PROCESS_PRINCIPAL` to resolve a `subject_pid` whose
/// process slot has already been reused. The ring is FIFO-overwriting:
/// when full, the oldest entry is silently displaced. A consumer that
/// hasn't read in long enough to span the ring's span will see `Enoent`
/// for old `subject_pid`s — that's the cost of a fixed-size ring, and
/// the bound exists to be verifiable per CLAUDE.md's "bounded iteration"
/// rule.
pub struct RecentExitsRing {
    entries: [Option<RecentExit>; RECENT_EXITS_RING_SIZE],
    write_idx: usize,
}

impl Default for RecentExitsRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentExitsRing {
    pub const fn new() -> Self {
        Self {
            entries: [None; RECENT_EXITS_RING_SIZE],
            write_idx: 0,
        }
    }

    /// Record an exit. Overwrites the oldest entry on wraparound.
    pub fn push(&mut self, slot: u32, generation: u32, principal: crate::ipc::Principal) {
        self.entries[self.write_idx] = Some(RecentExit { slot, generation, principal });
        self.write_idx = (self.write_idx + 1) % RECENT_EXITS_RING_SIZE;
    }

    /// Look up an exit by (slot, generation). Returns the Principal that
    /// was bound at exit time, or `None` if the (slot, generation) pair
    /// is not in the ring (either never recorded or already overwritten).
    pub fn lookup(&self, slot: u32, generation: u32) -> Option<crate::ipc::Principal> {
        for rx in self.entries.iter().flatten() {
            if rx.slot == slot && rx.generation == generation {
                return Some(rx.principal);
            }
        }
        None
    }
}

/// active tier policy and available RAM. See ADR-008.
///
/// Per-slot generation counters prevent stale `ProcessId` references
/// from targeting a reused slot. The generation for a slot
/// is incremented in `destroy_process` and stamped into the
/// `ProcessId` returned by `create_process`. Lookups compare the
/// caller's `ProcessId.generation()` against the stored generation.
pub struct ProcessTable {
    /// One slot-resident descriptor per slot; `state` says which are in
    /// use. Descriptors never leave this slice (Convention 4).
    processes: &'static mut [ProcessDescriptor],
    /// Cached HHDM offset for creating new processes
    hhdm_offset: u64,
    /// Per-slot generation counter (ADR-008 § Open Problem 9).
    /// Heap-allocated at construction, one `u32` per slot. Incremented
    /// in `destroy_process` when a slot becomes free. The current
    /// generation is stamped into the `ProcessId` returned by
    /// `create_process`, so stale references (whose generation no
    /// longer matches) are rejected by every lookup.
    generations: Box<[u32]>,
    /// Recent-exits ring for `SYS_GET_PROCESS_PRINCIPAL` lookups when
    /// the target process has already exited. Populated by callers via
    /// `record_exit` before `destroy_process` increments the generation.
    recent_exits: RecentExitsRing,
}

impl ProcessTable {
    /// Construct a process table backed by an already-initialized
    /// slice from the kernel object table region.
    ///
    /// The slice must have every slot initialized `Empty` (which
    /// `object_table::init` guarantees via `init_empty_at`). The
    /// returned `Box<Self>` lives on the kernel heap; only its small
    /// header (slice pointer, length, hhdm_offset, generations) lands
    /// there — the actual slot storage lives in the object table region.
    ///
    /// Also allocates a heap-backed generation counter array, one
    /// `u32` per slot, all starting at 0.
    ///
    /// Slot 0 is marked [`SlotState::Reserved`]: it is the slot of
    /// [`ProcessId::KERNEL_CONTEXT`], the id audit records use for the
    /// kernel's own work, and no process may have it. A table of
    /// `num_slots` slots therefore holds at most `num_slots - 1`
    /// processes.
    pub fn from_object_slice(
        processes: &'static mut [ProcessDescriptor],
        hhdm_offset: u64,
    ) -> Option<Box<Self>> {
        if let Some(kernel_slot) = processes.get_mut(ProcessId::KERNEL_CONTEXT.slot() as usize) {
            kernel_slot.state = SlotState::Reserved;
        }
        let num_slots = processes.len();
        let generations = alloc::vec![0u32; num_slots].into_boxed_slice();
        let table = ProcessTable {
            processes,
            hhdm_offset,
            generations,
            recent_exits: RecentExitsRing::new(),
        };
        Some(Box::new(table))
    }

    /// Record an exit in the recent-exits ring before the slot is reused.
    /// Caller (`handle_exit`) reads the principal from the capability
    /// manager and passes it in here, then calls `destroy_process`.
    pub fn record_exit(&mut self, process_id: ProcessId, principal: crate::ipc::Principal) {
        self.recent_exits.push(process_id.slot(), process_id.generation(), principal);
    }

    /// Look up the principal that was bound to a process at exit time.
    /// Returns `None` if the (slot, generation) pair is not in the ring.
    pub fn lookup_recent_exit(&self, process_id: ProcessId) -> Option<crate::ipc::Principal> {
        self.recent_exits.lookup(process_id.slot(), process_id.generation())
    }

    /// Find a free slot by linear scan. Returns the slot index, or
    /// `None` if all slots are occupied. The `Reserved` slot is not
    /// `Empty`, so it is never returned.
    ///
    /// Replaces the external `NEXT_PROCESS_ID` atomic. Linear scan is
    /// O(n) in `num_slots` but bounded and verification-friendly (no
    /// free-list state to reason about).
    fn find_free_slot(&self) -> Option<usize> {
        self.processes.iter().position(|slot| slot.state == SlotState::Empty)
    }

    /// Number of slots in the table (equal to `config::num_slots()`).
    #[inline]
    pub fn capacity(&self) -> usize {
        self.processes.len()
    }

    /// Create a new process and allocate its heap region.
    ///
    /// The process table allocates the slot internally via linear scan
    /// and stamps the current generation counter into the returned
    /// `ProcessId`. The caller no longer passes a ProcessId — it
    /// receives one. This closes the ambient-authority gap where any
    /// caller could pick an arbitrary slot index.
    ///
    /// The descriptor is brought to `Live` *in its slot* through `&mut`
    /// (`init_live`); nothing descriptor-sized is on this frame. The
    /// by-value shape this replaced measured 32,856 B on a 32 KiB task
    /// stack (2026-11-09).
    ///
    /// Failure modes:
    /// - `"No free process slots"` — all slots occupied
    /// - `"Failed to allocate process heap"` — frame allocator
    ///   exhausted (heaps are allocated on demand)
    /// - `"Failed to allocate page table"` — per-process PML4
    ///   allocation failed (the slot is returned to `Empty`)
    /// - `"Process slot already live"` — `find_free_slot` and the slot
    ///   disagree; cannot happen under the table lock, typed anyway
    pub fn create_process(
        &mut self,
        frame_alloc: &mut FrameAllocator,
        create_page_table: bool,
    ) -> Result<ProcessId, &'static str> {
        let idx = self.find_free_slot().ok_or("No free process slots")?;
        let generation = self.generations[idx];
        let process_id = ProcessId::new(idx as u32, generation);
        let hhdm_offset = self.hhdm_offset;

        let desc = &mut self.processes[idx];
        match desc.init_live(hhdm_offset, frame_alloc) {
            Ok(()) => {}
            Err(ProcessCreateError::HeapAllocFailure(_)) => {
                return Err("Failed to allocate process heap");
            }
            Err(ProcessCreateError::SlotOccupied) => {
                return Err("Process slot already live");
            }
        }

        // Optionally create a per-process page table
        if create_page_table {
            match paging::create_process_page_table(frame_alloc) {
                Ok(page_table_root) => {
                    desc.page_table_root = page_table_root;
                    // Kernel access to the process heap is already available
                    // via the cloned HHDM mappings in the kernel half (entries 256..512).
                    // User-space mappings at low addresses are set up separately.
                }
                Err(_) => {
                    // Unwind the heap allocation so we don't leak frames,
                    // and return the slot to `Empty`. If free_contiguous
                    // itself fails we still bubble up the original error
                    // to the caller — at that point the frame allocator
                    // is inconsistent regardless.
                    let _ = desc.reclaim_heap(frame_alloc);
                    desc.clear();
                    return Err("Failed to allocate page table");
                }
            }
        }

        Ok(process_id)
    }

    /// Resolve a `ProcessId` to its slot index, but only when the slot is
    /// currently occupied **and** the stored generation matches the id's
    /// generation. Returns `None` for an out-of-range slot, an empty slot,
    /// or a *stale* id whose slot has since been freed and reused by a
    /// later generation.
    ///
    /// Every read/mutate path routes through this. Indexing by `slot()`
    /// alone is a confused-deputy / use-after-free hazard: a stale
    /// `ProcessId` (e.g. a `creator_pid`/`peer_pid` stored in a long-lived
    /// channel record — see `teardown_channel_mappings`) would otherwise
    /// resolve to the slot's *new* occupant, letting channel teardown free
    /// the wrong process's VMA region and unmap pages out of an unrelated
    /// process's page table. `destroy_process` bumps the generation for
    /// exactly this reason; that bump is only load-bearing if readers
    /// check it. Proven by the `process_table_*` generation tests below.
    #[inline]
    fn resolve(&self, process_id: ProcessId) -> Option<usize> {
        let idx = process_id.slot() as usize;
        if idx >= self.processes.len() {
            return None;
        }
        if self.generations[idx] != process_id.generation() {
            return None;
        }
        // Generation match implies the same incarnation; confirm occupancy
        // (a freed-but-not-yet-reused slot is `Empty`).
        if self.processes[idx].state != SlotState::Live {
            return None;
        }
        Some(idx)
    }

    /// Allocate memory for a process, returning kernel-accessible virtual address.
    /// Returns 0 on failure (including a stale / unknown `process_id`).
    pub fn allocate_for(&mut self, process_id: ProcessId, size: usize) -> usize {
        match self.resolve(process_id) {
            Some(idx) => self.processes[idx].allocate(size),
            None => 0,
        }
    }

    /// Free memory for a process by kernel-accessible virtual address.
    /// Returns `false` for a stale / unknown `process_id`.
    pub fn free_for(&mut self, process_id: ProcessId, virt_addr: usize) -> bool {
        match self.resolve(process_id) {
            Some(idx) => self.processes[idx].free(virt_addr),
            None => false,
        }
    }

    /// Get process physical heap base address from the stored descriptor.
    ///
    /// Heaps are not at a deterministic
    /// `PROCESS_HEAP_BASE + pid * HEAP_SIZE` address — the base is
    /// whatever the frame allocator handed us at creation time. This
    /// getter reads the stored `phys_base` field.
    pub fn get_heap_base(&self, process_id: ProcessId) -> u64 {
        match self.resolve(process_id) {
            Some(idx) => self.processes[idx].phys_base,
            None => 0,
        }
    }

    /// Get process heap size. Returns 0 for a stale / unknown `process_id`.
    pub fn get_heap_size(&self, process_id: ProcessId) -> u64 {
        match self.resolve(process_id) {
            Some(idx) => self.processes[idx].heap_size,
            None => 0,
        }
    }

    /// Destroy a process and reclaim all its kernel-managed resources.
    ///
    /// Full lifecycle cleanup. The reclamation order is important:
    ///
    /// 1. **VMA regions** — unmap every VMA-tracked user page and free
    ///    its physical frame. Must come first because unmapping
    ///    requires a valid page table.
    /// 2. **Page table frames** — walk the user-half of the PML4 and
    ///    free all intermediate page table structures (PDP/PD/PT).
    ///    Must come after VMA reclaim (leaf pages are gone).
    /// 3. **Heap** — free the contiguous heap region (existing path).
    /// 4. **Generation increment** — prevent stale ProcessId from
    ///    targeting the reused slot.
    ///
    /// Kernel stack deallocation is deferred to a separate cleanup
    /// pass (bounded leak, requires scheduler-level deferred-free
    /// mechanism). See STATUS.md.
    /// Reclaim a terminating process's inline-freeable resources and return
    /// the page-table root to be freed **later** by the per-CPU reaper.
    ///
    /// VMA-tracked frames and the heap are freed inline here. The page-table
    /// root (PML4 / satp L0 / TTBR0 L0) is **not** — it is the dying task's
    /// *active* root, and freeing it inline unmaps the running address space
    /// (the confirmed triple-fault, ADR-034 Context). Instead the root is
    /// returned so the caller can hand it to `reaper::drain_local`, which
    /// frees it from a clean context after the task has yielded off it.
    ///
    /// Returns `Some(root_phys)` for a process with a per-process page table,
    /// `None` for a kernel task (`page_table_root == 0`) or a stale / unknown / unoccupied
    /// `process_id` (nothing to defer).
    #[must_use = "the returned page-table root must be enqueued for the reaper, \
                  or it leaks"]
    pub fn destroy_process(
        &mut self,
        process_id: ProcessId,
        frame_alloc: &mut FrameAllocator,
    ) -> Option<u64> {
        let idx = process_id.slot() as usize;
        if idx >= self.processes.len() {
            return None;
        }
        // Reject a stale `process_id`: destroying by slot alone would let a
        // stale id reap the slot's *current* occupant (and bump its
        // generation), a confused-deputy that revokes a live process.
        if self.generations[idx] != process_id.generation() {
            return None;
        }
        // The descriptor is torn down in its slot through `&mut`; the
        // `take()` this replaced moved 12 KiB onto the task stack.
        let desc = &mut self.processes[idx];
        if desc.state != SlotState::Live {
            return None;
        }

        // Step 1: Reclaim VMA-tracked user-space regions.
        // Unmaps pages from the process page table and frees
        // physical frames. Must precede page table reclaim, and runs
        // while the page table is still intact (and still the dying
        // task's active root).
        let _vma_count = desc.reclaim_user_vmas(frame_alloc);

        // Step 2: Page-table frames (root + intermediates) are NOT freed
        // here — see the doc comment. Capture the root for the reaper.
        // `None` when page_table_root == 0 (kernel task, no per-process table).
        let deferred_root = if desc.page_table_root != 0 { Some(desc.page_table_root) } else { None };

        // Step 3: Reclaim the heap region.
        let _ = desc.reclaim_heap(frame_alloc);

        // Step 4: Return the slot to `Empty` in place.
        desc.clear();

        // Step 5: Increment generation so the next occupant of this
        // slot gets a distinct ProcessId. Wrapping is intentional —
        // u32 gives ~4 billion reuses per slot before wrap.
        self.generations[idx] = self.generations[idx].wrapping_add(1);

        deferred_root
    }

    /// Get a process's CR3 (PML4 physical address). Returns 0 if no
    /// per-process page table, or for a stale / unknown `process_id`.
    pub fn get_page_table_root(&self, process_id: ProcessId) -> u64 {
        match self.resolve(process_id) {
            Some(idx) => self.processes[idx].page_table_root,
            None => 0,
        }
    }

    /// Check whether the slot named by `process_id` is occupied by *that
    /// same incarnation* (occupied and generation-matching). A stale id
    /// whose slot has been reused reports `false`.
    pub fn slot_occupied(&self, process_id: ProcessId) -> bool {
        self.resolve(process_id).is_some()
    }

    /// Get mutable access to a process's VMA tracker. `None` for a stale /
    /// unknown `process_id`.
    pub fn vma_mut(&mut self, process_id: ProcessId) -> Option<&mut VmaTracker> {
        let idx = self.resolve(process_id)?;
        Some(&mut self.processes[idx].vma)
    }

    /// Get read-only access to a process's VMA tracker. `None` for a stale
    /// / unknown `process_id`.
    pub fn vma(&self, process_id: ProcessId) -> Option<&VmaTracker> {
        let idx = self.resolve(process_id)?;
        Some(&self.processes[idx].vma)
    }

    /// The full `ProcessId` (slot + current generation) of the process
    /// occupying `slot`, or `None` for an empty or out-of-range slot.
    ///
    /// This is how a bare slot number — the `from` of a kernel-consumed
    /// IPC reply, for one — becomes an id that every later lookup checks
    /// for staleness: if the occupant exits between this call and the
    /// next, the next `resolve` sees the bumped generation and fails.
    pub fn occupant(&self, slot: u32) -> Option<ProcessId> {
        let idx = slot as usize;
        if idx >= self.processes.len() {
            return None;
        }
        if self.processes[idx].state != SlotState::Live {
            return None;
        }
        Some(ProcessId::new(slot, self.generations[idx]))
    }

    /// Whether `[paddr, paddr + len)` lies inside a DMA grant the kernel
    /// recorded for `process_id` (`VmaTracker::owns_dma_range`). `false`
    /// for a stale / unknown `process_id`: a process that is gone owns
    /// nothing.
    pub fn owns_dma_range(&self, process_id: ProcessId, paddr: u64, len: u64) -> bool {
        self.vma(process_id)
            .map(|vma| vma.owns_dma_range(paddr, len))
            .unwrap_or(false)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vma_allocate_basic() {
        let mut vma = VmaTracker::new();
        let addr = vma.allocate_region(1).unwrap();
        assert_eq!(addr, VMA_ALLOC_BASE);
        assert_eq!(vma.count(), 1);
    }

    #[test]
    fn test_vma_allocate_sequential() {
        let mut vma = VmaTracker::new();
        let a1 = vma.allocate_region(1).unwrap(); // 1 page
        let a2 = vma.allocate_region(4).unwrap(); // 4 pages
        assert_eq!(a1, VMA_ALLOC_BASE);
        assert_eq!(a2, VMA_ALLOC_BASE + 4096);
        assert_eq!(vma.count(), 2);
    }

    #[test]
    fn test_vma_allocate_zero_pages() {
        let mut vma = VmaTracker::new();
        assert!(vma.allocate_region(0).is_none());
        assert_eq!(vma.count(), 0);
    }

    #[test]
    fn test_vma_find() {
        let mut vma = VmaTracker::new();
        let addr = vma.allocate_region(3).unwrap();
        let entry = vma.find(addr).unwrap();
        assert_eq!(entry.base_vaddr, addr);
        assert_eq!(entry.num_pages, 3);
    }

    #[test]
    fn test_vma_find_nonexistent() {
        let vma = VmaTracker::new();
        assert!(vma.find(0x42000).is_none());
    }

    #[test]
    fn test_vma_free_region() {
        let mut vma = VmaTracker::new();
        let addr = vma.allocate_region(2).unwrap();
        assert_eq!(vma.count(), 1);

        let removed = vma.free_region(addr).unwrap();
        assert_eq!(removed.base_vaddr, addr);
        assert_eq!(removed.num_pages, 2);
        assert_eq!(vma.count(), 0);
        assert!(vma.find(addr).is_none());
    }

    #[test]
    fn test_vma_free_nonexistent() {
        let mut vma = VmaTracker::new();
        assert!(vma.free_region(0xDEAD_0000).is_none());
    }

    #[test]
    fn test_vma_free_then_allocate_reuses_slot() {
        let mut vma = VmaTracker::new();
        let a1 = vma.allocate_region(1).unwrap();
        vma.free_region(a1);

        // New allocation gets the next bump address, not the freed one
        let a2 = vma.allocate_region(1).unwrap();
        assert_eq!(a2, VMA_ALLOC_BASE + 4096);
        // But the freed slot was reused in the array
        assert_eq!(vma.count(), 1);
    }

    #[test]
    fn test_vma_register_region_basic() {
        let mut vma = VmaTracker::new();
        assert!(vma.register_region(0x400000, 2));
        assert_eq!(vma.count(), 1);
        let entry = vma.find(0x400000).unwrap();
        assert_eq!(entry.base_vaddr, 0x400000);
        assert_eq!(entry.num_pages, 2);
    }

    #[test]
    fn test_vma_register_region_rejects_unaligned() {
        let mut vma = VmaTracker::new();
        assert!(!vma.register_region(0x400100, 1));
        assert_eq!(vma.count(), 0);
    }

    #[test]
    fn test_vma_register_region_rejects_zero_pages() {
        let mut vma = VmaTracker::new();
        assert!(!vma.register_region(0x400000, 0));
        assert_eq!(vma.count(), 0);
    }

    #[test]
    fn test_vma_register_region_rejects_kernel_space() {
        let mut vma = VmaTracker::new();
        // One page starting just past the canonical user-space end.
        assert!(!vma.register_region(0x0000_8000_0000_0000, 1));
        assert_eq!(vma.count(), 0);
    }

    #[test]
    fn test_vma_register_region_coexists_with_allocate() {
        // The loader uses register_region for fixed VAs; syscall Allocate
        // uses allocate_region (bump). Both must populate the same tracker.
        let mut vma = VmaTracker::new();
        assert!(vma.register_region(0x400000, 1)); // ELF segment
        let bump_addr = vma.allocate_region(2).unwrap(); // syscall Allocate
        assert_eq!(bump_addr, VMA_ALLOC_BASE);
        assert_eq!(vma.count(), 2);
        assert!(vma.find(0x400000).is_some());
        assert!(vma.find(bump_addr).is_some());
    }

    #[test]
    fn test_vma_register_region_fills_all_slots() {
        let mut vma = VmaTracker::new();
        for i in 0..MAX_VMAS {
            let base = 0x400000 + (i as u64) * 0x1000;
            assert!(vma.register_region(base, 1));
        }
        // Next register must fail with no slots.
        assert!(!vma.register_region(0x800000, 1));
        assert_eq!(vma.count(), MAX_VMAS);
    }

    #[test]
    fn test_vma_capacity_exhaustion() {
        let mut vma = VmaTracker::new();
        for _ in 0..MAX_VMAS {
            assert!(vma.allocate_region(1).is_some());
        }
        // Next allocation after MAX_VMAS fills the tracker → no free slots
        assert!(vma.allocate_region(1).is_none());
        assert_eq!(vma.count(), MAX_VMAS);
    }

    // ========================================================================
    // DMA grant record — the evidence a process's physical-address claim
    // is checked against.
    // ========================================================================

    #[test]
    fn test_vma_dma_grant_contains_its_run_and_nothing_else() {
        let mut vma = VmaTracker::new();
        // SYS_ALLOC_DMA shape: 2 DMA pages, virtual span 4 (guards).
        let grant_base = 0x4000_0000u64;
        assert!(vma
            .allocate_region_with(4, VmaBacking::DmaGrant { phys_base: grant_base, phys_pages: 2 })
            .is_some());

        // Whole run, first page, second page, an interior sub-range.
        assert!(vma.owns_dma_range(grant_base, 8192));
        assert!(vma.owns_dma_range(grant_base, 4096));
        assert!(vma.owns_dma_range(grant_base + 4096, 4096));
        assert!(vma.owns_dma_range(grant_base + 100, 16));

        // One byte past either edge, a range straddling the end, a range
        // ending exactly at the start, an empty range.
        assert!(!vma.owns_dma_range(grant_base - 1, 4096));
        assert!(!vma.owns_dma_range(grant_base + 4096, 4097));
        assert!(!vma.owns_dma_range(grant_base, 8193));
        assert!(!vma.owns_dma_range(grant_base - 4096, 4096));
        assert!(!vma.owns_dma_range(grant_base, 0));

        // The guard pages are virtual; they vouch for no physical memory.
        assert!(!vma.owns_dma_range(grant_base - 4096, 1));
        assert!(!vma.owns_dma_range(grant_base + 8192, 1));
    }

    #[test]
    fn test_vma_mapped_regions_vouch_for_no_physical_address() {
        let mut vma = VmaTracker::new();
        let base = vma.allocate_region(4).unwrap();
        assert!(vma.register_region(0x400000, 4));
        // Neither the virtual addresses nor any physical address match: a
        // Mapped region is not evidence of anything.
        assert!(!vma.owns_dma_range(base, 4096));
        assert!(!vma.owns_dma_range(0x400000, 4096));
        assert!(!vma.owns_dma_range(0, 4096));
        assert!(vma.count() == 2);
    }

    #[test]
    fn test_vma_dma_grant_arithmetic_cannot_overflow() {
        let mut vma = VmaTracker::new();
        assert!(vma
            .allocate_region_with(
                3,
                VmaBacking::DmaGrant { phys_base: u64::MAX - 4095, phys_pages: 1 }
            )
            .is_some());
        // The grant's own end overflows: it vouches for nothing.
        assert!(!vma.owns_dma_range(u64::MAX - 4095, 4096));
        // A claim whose end overflows is rejected before any comparison.
        let mut vma = VmaTracker::new();
        assert!(vma
            .allocate_region_with(3, VmaBacking::DmaGrant { phys_base: 0x1000, phys_pages: 1 })
            .is_some());
        assert!(!vma.owns_dma_range(u64::MAX, 2));
    }

    #[test]
    fn test_vma_dma_grant_freed_is_forgotten() {
        let mut vma = VmaTracker::new();
        let vbase = vma
            .allocate_region_with(3, VmaBacking::DmaGrant { phys_base: 0x8000_0000, phys_pages: 1 })
            .unwrap();
        assert!(vma.owns_dma_range(0x8000_0000, 4096));
        assert!(vma.free_region(vbase).is_some());
        assert!(!vma.owns_dma_range(0x8000_0000, 4096));
    }

    #[test]
    fn test_occupant_carries_the_live_generation() {
        let mut table = empty_table(2);
        assert_eq!(table.occupant(0), None);
        assert_eq!(table.occupant(1), None);
        assert_eq!(table.occupant(2), None);
        assert_eq!(table.occupant(u32::MAX), None);

        let occupant_gen = 7u32;
        table.generations[1] = occupant_gen;
        table.processes[1] = test_descriptor();
        let pid = table.occupant(1).unwrap();
        assert_eq!((pid.slot(), pid.generation()), (1, occupant_gen));
        // The id this returns resolves; a hand-built stale one does not.
        assert!(table.slot_occupied(pid));
        assert!(!table.slot_occupied(ProcessId::new(1, occupant_gen - 1)));
        // The reserved slot has no occupant.
        assert_eq!(table.occupant(0), None);
    }

    #[test]
    fn test_owns_dma_range_is_false_for_a_stale_or_absent_process() {
        let mut table = empty_table(3);
        let mut desc = test_descriptor();
        assert!(desc
            .vma
            .allocate_region_with(3, VmaBacking::DmaGrant { phys_base: 0x9000_0000, phys_pages: 1 })
            .is_some());
        table.generations[1] = 3;
        table.processes[1] = desc;
        let live = ProcessId::new(1, 3);
        assert!(table.owns_dma_range(live, 0x9000_0000, 4096));
        assert!(!table.owns_dma_range(live, 0x9000_1000, 4096));
        // Same slot, previous incarnation: owns nothing.
        assert!(!table.owns_dma_range(ProcessId::new(1, 2), 0x9000_0000, 4096));
        // Empty slot: owns nothing.
        assert!(!table.owns_dma_range(ProcessId::new(2, 0), 0x9000_0000, 4096));
        // The reserved slot: owns nothing.
        assert!(!table.owns_dma_range(ProcessId::KERNEL_CONTEXT, 0x9000_0000, 4096));
    }

    // ========================================================================
    // reclaim_user_vmas tests
    //
    // These use the #[cfg(test)] stub which drains the VMA tracker
    // without touching real page tables.
    // ========================================================================

    /// Helper: construct a ProcessDescriptor with a dummy heap
    /// (no real frame allocation in test mode).
    fn test_descriptor() -> ProcessDescriptor {
        ProcessDescriptor {
            state: SlotState::Live,
            phys_base: 0x1000_0000,
            virt_base: 0xFFFF_8001_0000_0000,
            heap_size: HEAP_SIZE,
            page_table_root: 0x2000_0000, // non-zero → has per-process PT
            vma: VmaTracker::new(),
            fds: FdTable::new(),
        }
    }

    #[test]
    fn test_reclaim_user_vmas_empty() {
        let mut desc = test_descriptor();
        let mut fa = FrameAllocator::new();
        assert_eq!(desc.reclaim_user_vmas(&mut fa), 0);
        assert_eq!(desc.vma.count(), 0);
    }

    #[test]
    fn test_reclaim_user_vmas_drains_tracker() {
        let mut desc = test_descriptor();
        let mut fa = FrameAllocator::new();

        // Allocate 3 VMA regions.
        desc.vma.allocate_region(1).unwrap();
        desc.vma.allocate_region(4).unwrap();
        desc.vma.allocate_region(2).unwrap();
        assert_eq!(desc.vma.count(), 3);

        let reclaimed = desc.reclaim_user_vmas(&mut fa);
        assert_eq!(reclaimed, 3);
        assert_eq!(desc.vma.count(), 0);
    }

    #[test]
    fn test_reclaim_user_vmas_kernel_task_is_noop() {
        let mut desc = test_descriptor();
        desc.page_table_root = 0; // kernel task — no per-process page table
        let mut fa = FrameAllocator::new();

        // Even with VMA entries, a kernel task's reclaim is a no-op
        // (in the real kernel; in test mode the stub always drains).
        // The test verifies the function returns without error.
        assert_eq!(desc.reclaim_user_vmas(&mut fa), 0);
    }

    // ========================================================================
    // RecentExitsRing tests — bounded-buffer principal lookup for exited
    // processes. Used by SYS_GET_PROCESS_PRINCIPAL.
    // ========================================================================

    #[test]
    fn recent_exits_ring_empty_lookup_returns_none() {
        let ring = RecentExitsRing::new();
        assert!(ring.lookup(0, 0).is_none());
        assert!(ring.lookup(5, 3).is_none());
    }

    #[test]
    fn recent_exits_ring_round_trips_one_entry() {
        let mut ring = RecentExitsRing::new();
        let p = crate::ipc::Principal::from_public_key([0xAA; 32]);
        ring.push(7, 2, p);
        assert_eq!(ring.lookup(7, 2), Some(p));
        // Wrong slot or wrong generation → None.
        assert!(ring.lookup(7, 3).is_none());
        assert!(ring.lookup(8, 2).is_none());
    }

    #[test]
    fn recent_exits_ring_keeps_distinct_entries() {
        let mut ring = RecentExitsRing::new();
        let p1 = crate::ipc::Principal::from_public_key([0x11; 32]);
        let p2 = crate::ipc::Principal::from_public_key([0x22; 32]);
        ring.push(1, 0, p1);
        ring.push(2, 0, p2);
        assert_eq!(ring.lookup(1, 0), Some(p1));
        assert_eq!(ring.lookup(2, 0), Some(p2));
    }

    #[test]
    fn recent_exits_ring_overwrites_oldest_on_wrap() {
        let mut ring = RecentExitsRing::new();
        // Fill the ring to capacity + 1 so the first entry is evicted.
        let first = crate::ipc::Principal::from_public_key([0x01; 32]);
        ring.push(0, 0, first);
        for i in 1..=RECENT_EXITS_RING_SIZE as u32 {
            ring.push(i, 0, crate::ipc::Principal::from_public_key([(i & 0xFF) as u8; 32]));
        }
        // First entry was at index 0; one extra push wrapped and overwrote it.
        assert!(ring.lookup(0, 0).is_none(), "first entry should have been evicted");
        // Last-pushed entries are still present.
        assert!(ring.lookup(RECENT_EXITS_RING_SIZE as u32, 0).is_some());
    }

    #[test]
    fn recent_exits_ring_distinguishes_generations_at_same_slot() {
        let mut ring = RecentExitsRing::new();
        let p_gen0 = crate::ipc::Principal::from_public_key([0xA0; 32]);
        let p_gen1 = crate::ipc::Principal::from_public_key([0xA1; 32]);
        ring.push(3, 0, p_gen0);
        ring.push(3, 1, p_gen1);
        assert_eq!(ring.lookup(3, 0), Some(p_gen0));
        assert_eq!(ring.lookup(3, 1), Some(p_gen1));
    }

    // ========================================================================
    // FdTable tests — per-process file descriptor table for ADR-029 § Decision 4.
    // ========================================================================

    fn dummy_open_args() -> (InodeId, FileRights, FileBacking) {
        (InodeId::new(42), FileRights::READ, FileBacking::Posix)
    }

    #[test]
    fn fd_table_starts_empty() {
        let t = FdTable::new();
        assert_eq!(t.count(), 0);
        assert!(t.get(0, 0).is_none());
    }

    #[test]
    fn fd_table_allocate_returns_slot_zero_first() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot, gen) = t.allocate(id, rights, backing).unwrap();
        assert_eq!(slot, 0);
        assert_eq!(gen, 0);
        assert_eq!(t.count(), 1);
    }

    #[test]
    fn fd_table_allocate_uses_sequential_slots() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (s0, _) = t.allocate(id, rights, backing).unwrap();
        let (s1, _) = t.allocate(id, rights, backing).unwrap();
        let (s2, _) = t.allocate(id, rights, backing).unwrap();
        assert_eq!((s0, s1, s2), (0, 1, 2));
        assert_eq!(t.count(), 3);
    }

    #[test]
    fn fd_table_get_returns_open_file_on_match() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot, gen) = t.allocate(id, rights, backing).unwrap();
        let of = t.get(slot, gen).unwrap();
        assert_eq!(of.inode_id, id);
        assert_eq!(of.rights, rights);
        assert_eq!(of.offset, 0);
    }

    #[test]
    fn fd_table_get_rejects_wrong_generation() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot, gen) = t.allocate(id, rights, backing).unwrap();
        assert!(t.get(slot, gen.wrapping_add(1)).is_none());
    }

    #[test]
    fn fd_table_get_rejects_out_of_range_slot() {
        let t = FdTable::new();
        assert!(t.get(MAX_FDS_PER_PROCESS as u32, 0).is_none());
        assert!(t.get(u32::MAX, 0).is_none());
    }

    #[test]
    fn fd_table_close_removes_entry_and_returns_it() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot, gen) = t.allocate(id, rights, backing).unwrap();
        let removed = t.close(slot, gen).unwrap();
        assert_eq!(removed.inode_id, id);
        assert_eq!(t.count(), 0);
        assert!(t.get(slot, gen).is_none());
    }

    #[test]
    fn fd_table_close_rejects_wrong_generation() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot, gen) = t.allocate(id, rights, backing).unwrap();
        assert!(t.close(slot, gen.wrapping_add(1)).is_none());
        assert_eq!(t.count(), 1, "failed close must not decrement count");
    }

    #[test]
    fn fd_table_reused_slot_has_new_generation() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (slot0, gen0) = t.allocate(id, rights, backing).unwrap();
        t.close(slot0, gen0).unwrap();
        let (slot1, gen1) = t.allocate(id, rights, backing).unwrap();
        assert_eq!(slot1, slot0, "slot index reused on close+reopen");
        assert_ne!(gen1, gen0, "generation must change on reuse");
        // Stale fd targeting the original generation must not resolve.
        assert!(t.get(slot0, gen0).is_none());
        assert!(t.get(slot1, gen1).is_some());
    }

    #[test]
    fn fd_table_fills_to_capacity_then_returns_none() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        for _ in 0..MAX_FDS_PER_PROCESS {
            assert!(t.allocate(id, rights, backing).is_some());
        }
        assert_eq!(t.count(), MAX_FDS_PER_PROCESS);
        assert!(t.allocate(id, rights, backing).is_none());
    }

    #[test]
    fn fd_table_iter_visits_open_entries_in_slot_order() {
        let mut t = FdTable::new();
        let (id, rights, backing) = dummy_open_args();
        let (s0, _) = t.allocate(id, rights, backing).unwrap();
        let (s1, _) = t.allocate(id, rights, backing).unwrap();
        let (s2, _) = t.allocate(id, rights, backing).unwrap();
        t.close(s1, t.get(s1, 1).unwrap().generation).unwrap();
        let slots: alloc::vec::Vec<u32> = t.iter().map(|(s, _)| s).collect();
        assert_eq!(slots, alloc::vec![s0, s2]);
    }

    #[test]
    fn process_descriptor_initializes_empty_fd_table() {
        let desc = test_descriptor();
        assert_eq!(desc.fds.count(), 0);
    }

    // ========================================================================
    // ProcessTable generation-validity tests (F2). A stale `ProcessId` whose
    // slot has been freed and reused by a later generation must NOT resolve
    // to the slot's new occupant — otherwise channel teardown driven by a
    // stale `creator_pid`/`peer_pid` (see `teardown_channel_mappings`) frees
    // the wrong VMA region and unmaps pages out of an unrelated process's
    // page table. These tests fail against slot-only indexing and pass once
    // every read path routes through `ProcessTable::resolve`.
    // ========================================================================

    /// Build a `ProcessTable` over a leaked, all-`Empty` slot array — no
    /// boot object-table region or frame allocation required. The slots
    /// come from `ProcessDescriptor::empty()`, i.e. `init_empty_at`, the
    /// same initializer `object_table::init` runs.
    fn empty_table_with_hhdm(num_slots: usize, hhdm_offset: u64) -> Box<ProcessTable> {
        let mut v: alloc::vec::Vec<ProcessDescriptor> = alloc::vec::Vec::new();
        for _ in 0..num_slots {
            v.push(ProcessDescriptor::empty());
        }
        let leaked: &'static mut [ProcessDescriptor] = Box::leak(v.into_boxed_slice());
        ProcessTable::from_object_slice(leaked, hhdm_offset).expect("table construction")
    }

    fn empty_table(num_slots: usize) -> Box<ProcessTable> {
        empty_table_with_hhdm(num_slots, 0)
    }

    #[test]
    fn process_table_rejects_stale_generation_on_reads() {
        let mut table = empty_table(2);

        // Slot 1 occupied at generation 0 with recognizable resources.
        let mut occupant = test_descriptor();
        occupant.page_table_root = 0xAAAA_0000;
        occupant.phys_base = 0xBBBB_0000;
        table.processes[1] = occupant;
        let current = ProcessId::new(1, 0);

        // The current id resolves to its own resources.
        assert!(table.slot_occupied(current));
        assert_eq!(table.get_page_table_root(current), 0xAAAA_0000);
        assert_eq!(table.get_heap_base(current), 0xBBBB_0000);
        assert!(table.vma(current).is_some());

        // Model destroy + slot reuse: a later generation now owns slot 1
        // with *different* resources. (`destroy_process` reclaim touches
        // fabricated frame state, so we install the post-reuse state
        // directly: generation bumped, new occupant.)
        let mut new_occupant = test_descriptor();
        new_occupant.page_table_root = 0xCCCC_0000;
        new_occupant.phys_base = 0xDDDD_0000;
        table.processes[1] = new_occupant;
        table.generations[1] = 1;

        let stale = ProcessId::new(1, 0); // old generation
        let reused = ProcessId::new(1, 1); // current occupant

        // The stale id must NOT leak the new occupant's resources.
        assert!(!table.slot_occupied(stale));
        assert_eq!(table.get_page_table_root(stale), 0, "stale id leaked new occupant page_table_root");
        assert_eq!(table.get_heap_base(stale), 0);
        assert_eq!(table.get_heap_size(stale), 0);
        assert!(table.vma(stale).is_none());
        assert!(table.vma_mut(stale).is_none());

        // The current occupant still resolves correctly.
        assert!(table.slot_occupied(reused));
        assert_eq!(table.get_page_table_root(reused), 0xCCCC_0000);
        assert!(table.vma_mut(reused).is_some());
    }

    #[test]
    fn process_table_stale_id_cannot_destroy_current_occupant() {
        let mut table = empty_table(2);
        table.processes[1] = test_descriptor();
        table.generations[1] = 5;
        let mut fa = FrameAllocator::new();

        // A stale id (generation 4) must not reap the live occupant (gen 5),
        // and must defer no page-table root.
        let stale = ProcessId::new(1, 4);
        assert_eq!(
            table.destroy_process(stale, &mut fa),
            None,
            "stale id must defer nothing"
        );
        assert_eq!(
            table.processes[1].state,
            SlotState::Live,
            "stale id reaped the live occupant"
        );
        assert_eq!(table.generations[1], 5, "stale destroy must not bump gen");

        // The current id destroys it, bumps the generation, and returns the
        // page-table root for the reaper to free (ADR-034 Phase A).
        let current = ProcessId::new(1, 5);
        assert_eq!(
            table.destroy_process(current, &mut fa),
            Some(0x2000_0000),
            "destroy must defer the descriptor's page-table root"
        );
        assert_eq!(table.processes[1].state, SlotState::Empty);
        assert_eq!(table.generations[1], 6);
    }

    // ========================================================================
    // The reserved slot. Raw process id 0 is the subject audit records use
    // for the kernel's own work (`ProcessId::KERNEL_CONTEXT`); no process
    // may ever have it, so slot 0 is `Reserved` from construction on.
    // ========================================================================

    #[test]
    fn kernel_context_is_raw_zero_and_the_audit_wire_value() {
        assert_eq!(ProcessId::KERNEL_CONTEXT.as_raw(), 0);
        assert_eq!(ProcessId::KERNEL_CONTEXT.slot(), 0);
        assert_eq!(
            ProcessId::KERNEL_CONTEXT.as_raw(),
            cambios_abi::audit::AUDIT_SUBJECT_KERNEL
        );
    }

    #[test]
    fn a_new_table_reserves_slot_zero_and_only_slot_zero() {
        let table = empty_table(4);
        assert_eq!(table.processes[0].state, SlotState::Reserved);
        for slot in &table.processes[1..] {
            assert_eq!(slot.state, SlotState::Empty);
        }
        // The first free slot is slot 1.
        assert_eq!(table.find_free_slot(), Some(1));
        // An empty slice builds an empty table instead of indexing out of it.
        assert_eq!(empty_table(0).capacity(), 0);
    }

    #[test]
    fn the_reserved_slot_is_no_process_to_any_lookup() {
        let mut table = empty_table(2);
        let kernel = ProcessId::KERNEL_CONTEXT;
        assert!(!table.slot_occupied(kernel));
        assert_eq!(table.occupant(0), None);
        assert_eq!(table.get_page_table_root(kernel), 0);
        assert_eq!(table.get_heap_base(kernel), 0);
        assert_eq!(table.get_heap_size(kernel), 0);
        assert!(table.vma(kernel).is_none());
        assert!(table.vma_mut(kernel).is_none());
        // Whatever generation is named, slot 0 resolves to nothing.
        assert!(!table.slot_occupied(ProcessId::new(0, 1)));
    }

    #[test]
    fn the_reserved_slot_cannot_be_destroyed_into_a_free_slot() {
        let mut table = empty_table(2);
        let mut fa = FrameAllocator::new();
        assert_eq!(table.destroy_process(ProcessId::KERNEL_CONTEXT, &mut fa), None);
        assert_eq!(table.processes[0].state, SlotState::Reserved);
        assert_eq!(table.generations[0], 0, "a refused destroy must not bump the generation");
        assert_eq!(table.find_free_slot(), Some(1));
    }

    #[test]
    fn a_table_with_only_the_reserved_slot_has_no_room() {
        let mut table = empty_table(1);
        let mut fa = FrameAllocator::new();
        assert_eq!(table.find_free_slot(), None);
        assert_eq!(table.create_process(&mut fa, false), Err("No free process slots"));
        assert_eq!(table.processes[0].state, SlotState::Reserved);
    }

    // ========================================================================
    // Slot-resident descriptor lifecycle. The descriptor never exists by
    // value on the kernel path: `init_empty_at` writes it into its slot at
    // boot, `init_live` fills it through `&mut`, `clear` empties it in
    // place. These pin the three transitions and the "Empty ⇒ canonical"
    // invariant.
    // ========================================================================

    /// Field-for-field comparison against the exhaustive literal.
    fn assert_is_empty_literal(d: &ProcessDescriptor) {
        let lit = ProcessDescriptor::empty_literal();
        assert_eq!(d.state, lit.state);
        assert_eq!(d.phys_base, lit.phys_base);
        assert_eq!(d.virt_base, lit.virt_base);
        assert_eq!(d.heap_size, lit.heap_size);
        assert_eq!(d.page_table_root, lit.page_table_root);
        assert_eq!(d.vma.count(), 0);
        assert!(d.vma.entries.iter().all(|e| e.is_none()));
        assert_eq!(d.vma.next_vaddr, VMA_ALLOC_BASE);
        assert_eq!(d.fds.count(), 0);
        assert!(d.fds.entries.iter().all(|e| e.is_none()));
        assert_eq!(d.fds.next_generation, 0);
    }

    #[test]
    fn process_descriptor_init_empty_at_matches_literal() {
        // `empty()` routes through `init_empty_at`.
        let d = ProcessDescriptor::empty();
        assert_is_empty_literal(&d);
    }

    #[test]
    fn process_descriptor_clear_returns_to_empty_literal() {
        let mut d = test_descriptor();
        d.vma.allocate_region(2).unwrap();
        d.vma.register_region(0x400000, 1);
        let (id, rights, backing) = dummy_open_args();
        d.fds.allocate(id, rights, backing).unwrap();
        assert_eq!(d.state, SlotState::Live);

        d.clear();
        assert_is_empty_literal(&d);
    }

    #[test]
    fn process_descriptor_init_live_rejects_live_slot() {
        let mut d = test_descriptor();
        let mut fa = FrameAllocator::new();
        assert_eq!(
            d.init_live(0, &mut fa),
            Err(ProcessCreateError::SlotOccupied),
            "a Live slot must not be re-initialized"
        );
        // Nothing was touched.
        assert_eq!(d.phys_base, 0x1000_0000);
        assert_eq!(d.state, SlotState::Live);
    }

    #[test]
    fn process_descriptor_init_live_heap_failure_leaves_slot_empty() {
        let mut d = ProcessDescriptor::empty();
        let mut fa = FrameAllocator::new(); // no regions: every allocation fails
        assert!(matches!(
            d.init_live(0, &mut fa),
            Err(ProcessCreateError::HeapAllocFailure(_))
        ));
        assert_is_empty_literal(&d);
    }

    /// `create_process` / `destroy_process` round trip against a real
    /// `FrameAllocator`, with the heap landing in a host buffer.
    ///
    /// Host trick (as in `object_table::tests::init_produces_valid_slices`):
    /// the allocator hands out fake physical frames from `0x100000`;
    /// `hhdm_offset` is chosen so `phys + hhdm_offset` lands inside a real
    /// buffer, which is what `init_live` writes the `BuddyAllocator` into.
    #[test]
    fn process_table_create_and_destroy_in_place() {
        let fake_phys_base = 0x100000u64;
        // Three heaps' worth of frames so three processes can coexist.
        let region_bytes = 3 * HEAP_SIZE as usize;
        let mut fa = FrameAllocator::new();
        fa.add_region(fake_phys_base, region_bytes as u64);
        fa.finalize();
        let free_at_start = fa.free_count();

        let page = PAGE_SIZE as usize;
        let mut buf: alloc::vec::Vec<u8> = alloc::vec![0u8; region_bytes + page];
        let raw = buf.as_mut_ptr() as usize;
        let aligned_virt = (raw + page - 1) & !(page - 1);
        let hhdm_offset = aligned_virt as u64 - fake_phys_base;

        // Three slots: the reserved slot 0 and two a process can have.
        let mut table = empty_table_with_hhdm(3, hhdm_offset);

        // Spawn A: the first process gets slot 1, never the reserved slot.
        let a = table.create_process(&mut fa, false).expect("create A");
        assert_eq!((a.slot(), a.generation()), (1, 0));
        assert_ne!(a.as_raw(), ProcessId::KERNEL_CONTEXT.as_raw());
        assert_eq!(table.processes[0].state, SlotState::Reserved);
        assert_eq!(table.processes[1].state, SlotState::Live);
        assert_eq!(table.get_heap_base(a), fake_phys_base);
        assert_eq!(table.get_heap_size(a), HEAP_SIZE);
        assert_eq!(table.get_page_table_root(a), 0);
        assert_eq!(fa.free_count(), free_at_start - HEAP_PAGES);

        // The in-heap allocator was placed: an allocation succeeds and
        // lands inside this process's heap.
        let p = table.allocate_for(a, 64);
        assert!(p >= aligned_virt && p < aligned_virt + HEAP_SIZE as usize);

        // Spawn B skips the Live slot.
        let b = table.create_process(&mut fa, false).expect("create B");
        assert_eq!(b.slot(), 2);
        assert_eq!(fa.free_count(), free_at_start - 2 * HEAP_PAGES);

        // Destroy A: slot returns to the canonical Empty value in place,
        // the heap frames come back, the generation moves on.
        assert_eq!(table.destroy_process(a, &mut fa), None, "page_table_root == 0 defers no root");
        assert_is_empty_literal(&table.processes[1]);
        assert_eq!(table.generations[1], 1);
        assert_eq!(fa.free_count(), free_at_start - HEAP_PAGES);
        assert!(!table.slot_occupied(a), "the old id is stale");

        // The free slot is reused with the next generation.
        let c = table.create_process(&mut fa, false).expect("create C");
        assert_eq!((c.slot(), c.generation()), (1, 1));
        assert!(table.slot_occupied(c));
        assert!(!table.slot_occupied(a));

        // Full table: the typed failure, nothing allocated. The reserved
        // slot is not a free slot, however full the table is.
        assert_eq!(
            table.create_process(&mut fa, false),
            Err("No free process slots")
        );
        assert_eq!(fa.free_count(), free_at_start - 2 * HEAP_PAGES);
        assert_eq!(table.processes[0].state, SlotState::Reserved);

        drop(table);
        drop(buf);
    }
}
