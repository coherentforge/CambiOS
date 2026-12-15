// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Typed user-buffer slices for syscall-boundary validation.
//!
//! Implements the types decided in [ADR-020](../../../docs/adr/020-typed-user-buffer-slices-at-syscall-boundary.md).
//! `UserReadSlice<'ctx>` and `UserWriteSlice<'ctx>` replace the raw
//! `(user_addr: u64, len: usize)` pair that flows through syscall
//! handlers. A slice is a unitary typed value carrying:
//!
//! - A borrow of the current [`SyscallContext`] (lifetime-bound, so
//!   the slice cannot escape the handler),
//! - An already-validated address,
//! - An already-validated length,
//! - Its direction (read-only or write-only at the type level).
//!
//! Validation shape per ADR-020:
//! - **At construction (`::validate`)**: cheap checks — non-zero
//!   `page_table_root` for non-empty buffers, length within `MAX_USER_BUFFER`,
//!   address within the canonical user-space range, no overflow.
//! - **At use (`read_into` / `write_from`)**: per-page check via the
//!   module-private `read_user_buffer` / `write_user_buffer` helpers
//!   below, that the caller could make the copy's access to the page
//!   itself (present and user-accessible at every level, and writable
//!   for a write) and that the frame behind it is RAM inside the
//!   kernel's direct map. A page that fails either check fails the
//!   copy with `InvalidArg`. Before the check existed, the kernel
//!   wrote into read-only user pages (sandbox review run 003, R4).
//!
//! # Module-private helpers
//!
//! The underlying `read_user_buffer` / `write_user_buffer` helpers
//! are module-private. Handler code in sibling modules (dispatcher.rs)
//! cannot call them directly — the typed slices are the only
//! reachable path for user-pointer validation. Constants
//! `MAX_USER_BUFFER` and `USER_SPACE_END` remain `pub(super)`
//! because a few handlers still use them as pre-validate guards
//! (redundant-but-cheap defense-in-depth alongside
//! `UserSlice::validate`).
//!
//! Compile-fail tests assert the lifetime and direction invariants.

use super::SyscallError;
use super::dispatcher::SyscallContext;
use crate::boot::{MemoryRegion, MemoryRegionKind};
use crate::memory::UserAccess;

// ============================================================================
// Bounds — shared with sibling modules via pub(super).
// ============================================================================

/// SCAFFOLDING: maximum user buffer size for a single syscall (16 KiB). Bumped
/// 4 KiB → 16 KiB at A-v.d.3 because `SYS_READ_VOLUME_HEADER` copies the full
/// LBA 0..=3 reserved extent (16 KiB) in one shot. Bounds `copy_from_user_pages`
/// / `copy_to_user_pages`; safety net against accidentally mapping huge ranges
/// through the page-table-walk helpers.
/// Replace when: a user-space service needs to read or write > 16 KiB in one
/// syscall and gets a confusing failure at exactly the boundary. Channels
/// (ADR-005) are the long-term answer for bulk data; until then this needs to
/// grow on demand. See docs/ASSUMPTIONS.md.
pub(super) const MAX_USER_BUFFER: usize = 16384;

/// HARDWARE: canonical user-space address ceiling.
/// x86_64: lower-half canonical addresses end at bit 47
/// (Intel SDM Vol 3 §3.3.7.1).
/// RISC-V Sv48: one root serves both halves and bits 63..48 must equal
/// bit 47, so the user half is 0..2^47; a VA with bit 47 set indexes the
/// kernel half of the same root (RISC-V Privileged Spec, Sv48).
#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
pub(super) const USER_SPACE_END: u64 = 0x0000_8000_0000_0000;
/// HARDWARE: AArch64 TTBR0 with T0SZ=16 is a separate root covering
/// 0..2^48 (Arm ARM, D8.2 VMSAv8-64 translation table regimes); the kernel
/// half is TTBR1.
#[cfg(target_arch = "aarch64")]
pub(super) const USER_SPACE_END: u64 = 0x0001_0000_0000_0000;

// ============================================================================
// Private page-walk helpers
// ============================================================================
//
// The page-traversal logic (bounds, page-boundary chunking, partial-failure
// handling) is in `copy_from_user_pages` / `copy_to_user_pages` — generic
// over a `translate` closure ((vaddr, access) → phys) and a `read_phys` /
// `write_phys` closure (phys, slice → copy). Each helper names its own
// direction to `translate` (`Read` / `Write`), so a caller cannot ask for
// the wrong one. This shape lets host tests exercise the traversal and
// the direction without touching `crate::memory::paging` or HHDM.
//
// `read_user_buffer` / `write_user_buffer` wire the closures to
// `user_page_phys` (the live walk plus the RAM check) and the HHDM deref.
// Both are module-private: the typed slices above are the only reachable
// path.

/// True for the memory-map kinds that are RAM the kernel's direct map
/// covers. Limine's HHDM maps exactly these, plus the framebuffer, on
/// x86_64 and AArch64; on riscv64 the boot trampoline direct-maps the
/// first 512 GiB of physical memory.
/// Device memory, firmware tables and the framebuffer are not RAM: a user
/// buffer there is refused, not copied through an address the direct map
/// lacks (a kernel fault) or one that reaches a device.
fn region_kind_is_ram(kind: MemoryRegionKind) -> bool {
    match kind {
        MemoryRegionKind::Usable
        | MemoryRegionKind::BootloaderReclaimable
        | MemoryRegionKind::ExecutableAndModules => true,
        MemoryRegionKind::Reserved
        | MemoryRegionKind::AcpiReclaimable
        | MemoryRegionKind::AcpiNvs
        | MemoryRegionKind::BadMemory
        | MemoryRegionKind::Framebuffer
        | MemoryRegionKind::Unknown(_) => false,
    }
}

/// True iff the 4 KiB frame holding `phys` lies wholly inside one RAM
/// region of `regions` ([`region_kind_is_ram`]). Pure; one pass over
/// `regions` (at most `boot::MAX_MEMORY_REGIONS`). Regions may overlap
/// (riscv64 reports RAM as one Usable region with reservations laid over
/// it); the only question here is whether the frame is RAM.
fn frame_is_ram(regions: &[MemoryRegion], phys: u64) -> bool {
    let frame = phys & !0xFFF;
    let Some(frame_end) = frame.checked_add(4096) else {
        return false;
    };
    regions.iter().any(|r| {
        region_kind_is_ram(r.kind)
            && r.base <= frame
            && r.base.checked_add(r.length).is_some_and(|end| frame_end <= end)
    })
}

/// The physical address a copy on the caller's behalf may touch at
/// `vaddr`, or `None`. This is the check the copy's `unsafe` relies on:
/// - the caller can make `access` there itself: present and
///   user-accessible at every level, and writable for a write
///   (`paging::translate_user`);
/// - the frame is RAM inside the direct map ([`frame_is_ram`]), so
///   `hhdm + phys` is a kernel address that maps it.
///
/// `page_table_root == 0` (a kernel task) and boot info not yet published both
/// answer `None`, so the copy fails.
fn user_page_phys(page_table_root: u64, vaddr: u64, access: UserAccess) -> Option<u64> {
    if page_table_root == 0 {
        return None;
    }
    // SAFETY: page_table_root is the calling process's root page table, from the
    // SyscallContext the slice borrows. page_table_from_root builds a
    // temporary handle through the HHDM; translate_user only reads it.
    let mut pt = unsafe { crate::memory::paging::page_table_from_root(page_table_root) };
    let phys = crate::memory::paging::translate_user(&mut pt, vaddr, access)?;
    let info = crate::boot::try_info()?;
    frame_is_ram(info.memory_regions(), phys).then_some(phys)
}

/// Generic copy from a user-space virtual range into a kernel buffer.
///
/// `translate(vaddr, UserAccess::Read) -> Option<phys>` returns the full
/// physical address (page-base + offset) for `vaddr`, or `None` if the
/// caller cannot read it. `read_phys(phys, dst)` copies `dst.len()`
/// bytes starting at `phys` into `dst`. The caller guarantees
/// `dst.len()` does not cross a page boundary.
fn copy_from_user_pages<T, R>(
    translate: T,
    read_phys: R,
    user_addr: u64,
    len: usize,
    dst: &mut [u8],
) -> Result<usize, SyscallError>
where
    T: Fn(u64, UserAccess) -> Option<u64>,
    R: Fn(u64, &mut [u8]),
{
    if len == 0 {
        return Ok(0);
    }
    if len > dst.len() || len > MAX_USER_BUFFER {
        return Err(SyscallError::InvalidArg);
    }
    if user_addr >= USER_SPACE_END || user_addr.checked_add(len as u64).is_none() {
        return Err(SyscallError::InvalidArg);
    }
    if user_addr + len as u64 > USER_SPACE_END {
        return Err(SyscallError::InvalidArg);
    }

    let mut copied = 0usize;
    while copied < len {
        let vaddr = user_addr + copied as u64;
        let page_offset = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(len - copied, 4096 - page_offset);

        match translate(vaddr, UserAccess::Read) {
            Some(phys) => {
                read_phys(phys, &mut dst[copied..copied + chunk]);
                copied += chunk;
            }
            None => return Err(SyscallError::InvalidArg),
        }
    }

    Ok(copied)
}

/// Generic copy from a kernel buffer into a user-space virtual range.
/// Mirror of `copy_from_user_pages`, asking `translate` for
/// `UserAccess::Write`; `write_phys(phys, src)` writes `src` at `phys`.
/// Caller guarantees no-cross-page-boundary on `src.len()`.
fn copy_to_user_pages<T, W>(
    translate: T,
    write_phys: W,
    user_addr: u64,
    src: &[u8],
) -> Result<usize, SyscallError>
where
    T: Fn(u64, UserAccess) -> Option<u64>,
    W: Fn(u64, &[u8]),
{
    let len = src.len();
    if len == 0 {
        return Ok(0);
    }
    if len > MAX_USER_BUFFER {
        return Err(SyscallError::InvalidArg);
    }
    if user_addr >= USER_SPACE_END || user_addr.checked_add(len as u64).is_none() {
        return Err(SyscallError::InvalidArg);
    }
    if user_addr + len as u64 > USER_SPACE_END {
        return Err(SyscallError::InvalidArg);
    }

    let mut written = 0usize;
    while written < len {
        let vaddr = user_addr + written as u64;
        let page_offset = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(len - written, 4096 - page_offset);

        match translate(vaddr, UserAccess::Write) {
            Some(phys) => {
                write_phys(phys, &src[written..written + chunk]);
                written += chunk;
            }
            None => return Err(SyscallError::InvalidArg),
        }
    }

    Ok(written)
}

/// Read bytes from a user-space virtual address into a kernel buffer.
///
/// Module-private production wrapper: [`user_page_phys`] checks each
/// page the buffer spans (the caller can read it, and it is RAM), then
/// the bytes are read via HHDM. Returns the number of bytes copied.
/// `page_table_root == 0` fails the first page, so the copy fails with `InvalidArg`.
///
/// # Safety contract
/// `page_table_root` must be a valid page-table root physical address for the calling
/// process (PML4 on x86_64, L0 on AArch64) or 0. Called only from
/// `UserReadSlice::read_into` which has already validated `(addr, len)`.
fn read_user_buffer(
    page_table_root: u64,
    user_addr: u64,
    len: usize,
    dst: &mut [u8],
) -> Result<usize, SyscallError> {
    let hhdm = crate::hhdm_offset();
    copy_from_user_pages(
        |vaddr, access| user_page_phys(page_table_root, vaddr, access),
        |phys, dst_chunk| {
            // SAFETY: phys came from user_page_phys: a page the caller can
            // read, backed by RAM the direct map covers, so hhdm + phys is a
            // mapped kernel address. dst_chunk.len() is bounded by the chunk
            // math in copy_from_user_pages and never crosses a page boundary.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (phys + hhdm) as *const u8,
                    dst_chunk.as_mut_ptr(),
                    dst_chunk.len(),
                );
            }
        },
        user_addr,
        len,
        dst,
    )
}

/// Write bytes from a kernel buffer into a user-space virtual address.
///
/// Module-private production wrapper. Mirror of `read_user_buffer`: a
/// page the caller cannot write itself (read-only, supervisor-only,
/// unmapped) or one not backed by RAM fails the copy with `InvalidArg`.
/// Pages before it in the range have already been written.
fn write_user_buffer(page_table_root: u64, user_addr: u64, src: &[u8]) -> Result<usize, SyscallError> {
    let hhdm = crate::hhdm_offset();
    copy_to_user_pages(
        |vaddr, access| user_page_phys(page_table_root, vaddr, access),
        |phys, src_chunk| {
            // SAFETY: phys came from user_page_phys with UserAccess::Write: a
            // page the caller can write itself, backed by RAM the direct map
            // covers, so hhdm + phys is a mapped kernel address and the write
            // lands only where the caller could have stored. src_chunk.len()
            // does not cross a page boundary.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src_chunk.as_ptr(),
                    (phys + hhdm) as *mut u8,
                    src_chunk.len(),
                );
            }
        },
        user_addr,
        src,
    )
}

// ============================================================================
// Typed slices
// ============================================================================

/// Validated user-provided buffer that the kernel will **read**.
///
/// Construct via [`UserReadSlice::validate`]. Consume via
/// [`UserReadSlice::read_into`]. The lifetime `'ctx` ties the slice
/// to its [`SyscallContext`] borrow, so a slice cannot outlive the
/// syscall handler it was produced in.
pub struct UserReadSlice<'ctx> {
    ctx: &'ctx SyscallContext,
    addr: u64,
    len: usize,
}

/// Validated user-provided buffer that the kernel will **write**.
///
/// Construct via [`UserWriteSlice::validate`]. Consume via
/// [`UserWriteSlice::write_from`]. The lifetime `'ctx` ties the
/// slice to its [`SyscallContext`] borrow; a slice cannot outlive
/// the syscall handler.
pub struct UserWriteSlice<'ctx> {
    ctx: &'ctx SyscallContext,
    addr: u64,
    len: usize,
}

impl<'ctx> UserReadSlice<'ctx> {
    /// Validate an `(addr, len)` pair against the caller's syscall context.
    ///
    /// Returns `Err(SyscallError::InvalidArg)` if any cheap check fails:
    /// - Non-zero length with a kernel-task `page_table_root` (no user address space).
    /// - Length greater than [`MAX_USER_BUFFER`].
    /// - Address at or beyond the canonical user-space end.
    /// - Address + length overflows, or crosses the user-space end.
    ///
    /// Does not page-walk. A read may still fail later if a page in
    /// the range is not one the caller can read, or not RAM, at copy
    /// time.
    ///
    /// Zero-length slices validate unconditionally and read as no-ops.
    pub fn validate(
        ctx: &'ctx SyscallContext,
        addr: u64,
        len: usize,
    ) -> Result<Self, SyscallError> {
        if len == 0 {
            return Ok(Self { ctx, addr, len });
        }
        if ctx.page_table_root == 0 {
            return Err(SyscallError::InvalidArg);
        }
        if len > MAX_USER_BUFFER {
            return Err(SyscallError::InvalidArg);
        }
        let end = addr
            .checked_add(len as u64)
            .ok_or(SyscallError::InvalidArg)?;
        if addr >= USER_SPACE_END || end > USER_SPACE_END {
            return Err(SyscallError::InvalidArg);
        }
        Ok(Self { ctx, addr, len })
    }

    /// Validated length of the user buffer, in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True iff the slice has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copy the user buffer into `dst`. `dst.len()` must equal
    /// [`Self::len`] exactly.
    ///
    /// Returns `Ok(())` on success. Returns `Err(SyscallError::InvalidArg)`
    /// on length mismatch, or if any page in the user range is not one
    /// the caller can read (unmapped, supervisor-only) or not backed by
    /// RAM at copy time.
    ///
    /// # Not a point-in-time snapshot across pages
    ///
    /// Reads spanning more than one page are **not atomic** with respect
    /// to the caller's other threads. `read_into` walks the caller's page
    /// table one page at a time; between iterations, another thread in
    /// the same process may `munmap` + remap a page that has not yet
    /// been copied. The resulting `dst` may mix bytes from two different
    /// timelines of the caller's memory.
    ///
    /// Consequence for handler authors: treat `dst` as "something the
    /// caller produced," not "a faithful snapshot of the caller's
    /// memory." In particular, **do not make a security decision based
    /// on a pointer or length field inside `dst` and then re-validate
    /// against that pointer** — that reintroduces the classic double-
    /// fetch hazard at page granularity. Copy everything you will act on
    /// into the kernel buffer in one `read_into`, then make all
    /// downstream decisions from the kernel buffer.
    ///
    /// See docs/threat-model.md F1 + T-6 for the full argument. The
    /// hazard is currently latent (no handler acts on derived pointers),
    /// but the invariant above is the one any new handler must preserve.
    pub fn read_into(&self, dst: &mut [u8]) -> Result<(), SyscallError> {
        if dst.len() != self.len {
            return Err(SyscallError::InvalidArg);
        }
        if self.len == 0 {
            return Ok(());
        }
        read_user_buffer(self.ctx.page_table_root, self.addr, self.len, dst).map(|_| ())
    }
}

impl<'ctx> UserWriteSlice<'ctx> {
    /// Validate an `(addr, len)` pair against the caller's syscall context.
    ///
    /// Same cheap checks as [`UserReadSlice::validate`]. Does not
    /// check that the target pages are mapped writable — that's a
    /// per-page concern verified at copy time.
    pub fn validate(
        ctx: &'ctx SyscallContext,
        addr: u64,
        len: usize,
    ) -> Result<Self, SyscallError> {
        if len == 0 {
            return Ok(Self { ctx, addr, len });
        }
        if ctx.page_table_root == 0 {
            return Err(SyscallError::InvalidArg);
        }
        if len > MAX_USER_BUFFER {
            return Err(SyscallError::InvalidArg);
        }
        let end = addr
            .checked_add(len as u64)
            .ok_or(SyscallError::InvalidArg)?;
        if addr >= USER_SPACE_END || end > USER_SPACE_END {
            return Err(SyscallError::InvalidArg);
        }
        Ok(Self { ctx, addr, len })
    }

    /// Validated length of the user buffer, in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True iff the slice has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copy `src` into the user buffer. `src.len()` must equal
    /// [`Self::len`] exactly.
    ///
    /// Returns `Err(SyscallError::InvalidArg)` on length mismatch, or if
    /// any page in the user range is not one the caller can write itself
    /// (unmapped, read-only, supervisor-only) or not backed by RAM at copy
    /// time. Pages before the failing one have been written.
    pub fn write_from(&self, src: &[u8]) -> Result<(), SyscallError> {
        if src.len() != self.len {
            return Err(SyscallError::InvalidArg);
        }
        if self.len == 0 {
            return Ok(());
        }
        write_user_buffer(self.ctx.page_table_root, self.addr, src).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Principal, ProcessId};
    use crate::scheduler::TaskId;

    /// Build a synthetic SyscallContext for tests. `page_table_root` controls
    /// whether the context represents a user-space task (`page_table_root != 0`)
    /// or a kernel task (`page_table_root == 0`).
    fn test_ctx(page_table_root: u64) -> SyscallContext {
        SyscallContext {
            process_id: ProcessId::new(1, 0),
            task_id: TaskId::new(1, 0),
            page_table_root,
            caller_principal: Some(Principal::from_public_key([0u8; 32])),
            syscall_number: 0,
        }
    }

    // ── UserReadSlice::validate ──

    #[test]
    fn read_validate_zero_length_ok_regardless_of_address() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, 0x400000, 0).is_ok());
        // Zero length short-circuits before address check.
        assert!(UserReadSlice::validate(&ctx, USER_SPACE_END, 0).is_ok());
        assert!(UserReadSlice::validate(&ctx, u64::MAX, 0).is_ok());
    }

    #[test]
    fn read_validate_zero_length_ok_even_with_kernel_root() {
        let ctx = test_ctx(0);
        assert!(UserReadSlice::validate(&ctx, 0x400000, 0).is_ok());
    }

    #[test]
    fn read_validate_nonzero_length_with_kernel_root_err() {
        let ctx = test_ctx(0);
        assert!(UserReadSlice::validate(&ctx, 0x400000, 1).is_err());
    }

    #[test]
    fn read_validate_len_at_max_ok() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, 0x400000, MAX_USER_BUFFER).is_ok());
    }

    #[test]
    fn read_validate_len_over_max_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, 0x400000, MAX_USER_BUFFER + 1).is_err());
    }

    #[test]
    fn read_validate_addr_at_userspace_end_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, USER_SPACE_END, 1).is_err());
    }

    #[test]
    fn read_validate_addr_beyond_userspace_end_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, USER_SPACE_END + 0x1000, 1).is_err());
    }

    #[test]
    fn read_validate_addr_plus_len_overflows_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserReadSlice::validate(&ctx, u64::MAX - 10, 20).is_err());
    }

    #[test]
    fn read_validate_addr_plus_len_crosses_userspace_end_err() {
        let ctx = test_ctx(0x1000);
        // addr + len straddles USER_SPACE_END.
        let addr = USER_SPACE_END - 10;
        assert!(UserReadSlice::validate(&ctx, addr, 20).is_err());
    }

    #[test]
    fn read_validate_preserves_addr_and_len() {
        let ctx = test_ctx(0x1000);
        let s = UserReadSlice::validate(&ctx, 0x400000, 42).unwrap();
        assert_eq!(s.len(), 42);
        assert!(!s.is_empty());
    }

    #[test]
    fn read_validate_zero_is_empty() {
        let ctx = test_ctx(0x1000);
        let s = UserReadSlice::validate(&ctx, 0x400000, 0).unwrap();
        assert!(s.is_empty());
    }

    // ── UserReadSlice::read_into (length checks) ──

    #[test]
    fn read_into_dst_len_mismatch_err() {
        let ctx = test_ctx(0x1000);
        let s = UserReadSlice::validate(&ctx, 0x400000, 16).unwrap();
        let mut dst = [0u8; 8];
        assert!(s.read_into(&mut dst).is_err());
    }

    #[test]
    fn read_into_dst_too_large_err() {
        let ctx = test_ctx(0x1000);
        let s = UserReadSlice::validate(&ctx, 0x400000, 16).unwrap();
        let mut dst = [0u8; 32];
        assert!(s.read_into(&mut dst).is_err());
    }

    #[test]
    fn read_into_zero_length_ok() {
        let ctx = test_ctx(0x1000);
        let s = UserReadSlice::validate(&ctx, 0x400000, 0).unwrap();
        let mut dst: [u8; 0] = [];
        assert!(s.read_into(&mut dst).is_ok());
    }

    // ── UserWriteSlice::validate ──

    #[test]
    fn write_validate_zero_length_ok_regardless_of_address() {
        let ctx = test_ctx(0x1000);
        assert!(UserWriteSlice::validate(&ctx, 0x400000, 0).is_ok());
        assert!(UserWriteSlice::validate(&ctx, u64::MAX, 0).is_ok());
    }

    #[test]
    fn write_validate_zero_length_ok_even_with_kernel_root() {
        let ctx = test_ctx(0);
        assert!(UserWriteSlice::validate(&ctx, 0x400000, 0).is_ok());
    }

    #[test]
    fn write_validate_nonzero_length_with_kernel_root_err() {
        let ctx = test_ctx(0);
        assert!(UserWriteSlice::validate(&ctx, 0x400000, 1).is_err());
    }

    #[test]
    fn write_validate_len_over_max_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserWriteSlice::validate(&ctx, 0x400000, MAX_USER_BUFFER + 1).is_err());
    }

    #[test]
    fn write_validate_addr_at_userspace_end_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserWriteSlice::validate(&ctx, USER_SPACE_END, 1).is_err());
    }

    #[test]
    fn write_validate_addr_plus_len_overflows_err() {
        let ctx = test_ctx(0x1000);
        assert!(UserWriteSlice::validate(&ctx, u64::MAX - 10, 20).is_err());
    }

    #[test]
    fn write_validate_preserves_len() {
        let ctx = test_ctx(0x1000);
        let s = UserWriteSlice::validate(&ctx, 0x400000, 100).unwrap();
        assert_eq!(s.len(), 100);
    }

    // ── UserWriteSlice::write_from length checks ──

    #[test]
    fn write_from_src_len_mismatch_err() {
        let ctx = test_ctx(0x1000);
        let s = UserWriteSlice::validate(&ctx, 0x400000, 16).unwrap();
        let src = [0u8; 8];
        assert!(s.write_from(&src).is_err());
    }

    #[test]
    fn write_from_src_too_large_err() {
        let ctx = test_ctx(0x1000);
        let s = UserWriteSlice::validate(&ctx, 0x400000, 16).unwrap();
        let src = [0u8; 32];
        assert!(s.write_from(&src).is_err());
    }

    #[test]
    fn write_from_zero_length_ok() {
        let ctx = test_ctx(0x1000);
        let s = UserWriteSlice::validate(&ctx, 0x400000, 0).unwrap();
        let src: [u8; 0] = [];
        assert!(s.write_from(&src).is_ok());
    }

    // ========================================================================
    // Early-exit guards for the underlying helpers. These cover paths that
    // fire before any page-table walk is attempted.
    // ========================================================================

    // ---- read_user_buffer early-exit guards --------------------------------

    #[test]
    fn read_user_buffer_len_zero_short_circuits() {
        // page_table_root=0 would normally fail; len=0 returns Ok(0) first.
        let mut dst = [0u8; 16];
        assert_eq!(read_user_buffer(0, 0x1000, 0, &mut dst), Ok(0));
    }

    #[test]
    fn read_user_buffer_len_exceeds_dst_capacity_invalid() {
        let mut dst = [0u8; 16];
        assert_eq!(
            read_user_buffer(0xDEAD_0000, 0x1000, 17, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn read_user_buffer_len_exceeds_max_buffer_invalid() {
        let mut dst = [0u8; MAX_USER_BUFFER + 16];
        assert_eq!(
            read_user_buffer(0xDEAD_0000, 0x1000, MAX_USER_BUFFER + 1, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn read_user_buffer_addr_at_userspace_end_invalid() {
        let mut dst = [0u8; 16];
        assert_eq!(
            read_user_buffer(0xDEAD_0000, USER_SPACE_END, 1, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn read_user_buffer_addr_overflow_invalid() {
        let mut dst = [0u8; 16];
        // user_addr + len wraps past u64::MAX.
        assert_eq!(
            read_user_buffer(0xDEAD_0000, u64::MAX, 16, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn read_user_buffer_addr_crosses_userspace_end_invalid() {
        let mut dst = [0u8; 16];
        // start sits below USER_SPACE_END but [start, start+len) crosses it.
        let start = USER_SPACE_END - 8;
        assert_eq!(
            read_user_buffer(0xDEAD_0000, start, 16, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn read_user_buffer_root_zero_with_nonzero_len_invalid() {
        let mut dst = [0u8; 16];
        // All upstream guards pass; page_table_root=0 is the failure.
        assert_eq!(
            read_user_buffer(0, 0x1000, 16, &mut dst),
            Err(SyscallError::InvalidArg),
        );
    }

    // ---- write_user_buffer early-exit guards -------------------------------

    #[test]
    fn write_user_buffer_len_zero_short_circuits() {
        let src: [u8; 0] = [];
        assert_eq!(write_user_buffer(0, 0x1000, &src), Ok(0));
    }

    #[test]
    fn write_user_buffer_len_exceeds_max_buffer_invalid() {
        let src = [0u8; MAX_USER_BUFFER + 1];
        assert_eq!(
            write_user_buffer(0xDEAD_0000, 0x1000, &src),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn write_user_buffer_addr_at_userspace_end_invalid() {
        let src = [0u8; 1];
        assert_eq!(
            write_user_buffer(0xDEAD_0000, USER_SPACE_END, &src),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn write_user_buffer_addr_overflow_invalid() {
        let src = [0u8; 16];
        assert_eq!(
            write_user_buffer(0xDEAD_0000, u64::MAX, &src),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn write_user_buffer_addr_crosses_userspace_end_invalid() {
        let src = [0u8; 16];
        let start = USER_SPACE_END - 8;
        assert_eq!(
            write_user_buffer(0xDEAD_0000, start, &src),
            Err(SyscallError::InvalidArg),
        );
    }

    #[test]
    fn write_user_buffer_root_zero_with_nonzero_len_invalid() {
        let src = [0u8; 16];
        assert_eq!(
            write_user_buffer(0, 0x1000, &src),
            Err(SyscallError::InvalidArg),
        );
    }

    // ========================================================================
    // Multi-page traversal — copy_from_user_pages / copy_to_user_pages
    //
    // Drives page-boundary chunking, partial-failure handling, and translate-
    // call accounting inside the generic workers. A `FakeSpace` backs both
    // the translator and the read/write_phys closures, using identity
    // translation (vaddr == phys) so test reasoning matches the assertions:
    // "writes at vaddr 0x1500" lands at "page 0x1000 offset 0x500".
    // ========================================================================

    use std::cell::RefCell;
    use std::collections::HashMap;

    /// What the fake page table lets the user do with a page: the
    /// outcome `paging::translate_user` computes from the real PTEs.
    #[derive(Clone, Copy)]
    enum FakePerm {
        UserRw,
        UserRo,
        Supervisor,
    }

    impl FakePerm {
        fn permits(self, access: UserAccess) -> bool {
            match (self, access) {
                (FakePerm::UserRw, _) => true,
                (FakePerm::UserRo, UserAccess::Read) => true,
                (FakePerm::UserRo, UserAccess::Write) => false,
                (FakePerm::Supervisor, _) => false,
            }
        }
    }

    /// Test fixture: a page table where mapped pages live in a HashMap and
    /// translate uses identity (returns the same vaddr as phys) when the
    /// page's permission allows the access asked for. RefCell is required
    /// because write_phys needs interior mutability while the closure is
    /// borrowed for the call.
    struct FakeSpace {
        pages: RefCell<HashMap<u64, ([u8; 4096], FakePerm)>>,
        translate_calls: RefCell<Vec<(u64, UserAccess)>>,
    }

    impl FakeSpace {
        fn new() -> Self {
            FakeSpace {
                pages: RefCell::new(HashMap::new()),
                translate_calls: RefCell::new(Vec::new()),
            }
        }

        /// Map a user read-write page.
        fn map(&self, page_base: u64, fill: impl Fn(usize) -> u8) {
            self.map_as(page_base, FakePerm::UserRw, fill);
        }

        fn map_as(&self, page_base: u64, perm: FakePerm, fill: impl Fn(usize) -> u8) {
            assert_eq!(page_base & 0xFFF, 0, "page_base must be 4 KiB aligned");
            let mut p = [0u8; 4096];
            for (i, slot) in p.iter_mut().enumerate() {
                *slot = fill(i);
            }
            self.pages.borrow_mut().insert(page_base, (p, perm));
        }

        fn page(&self, page_base: u64) -> [u8; 4096] {
            self.pages.borrow().get(&page_base).expect("page not mapped").0
        }

        fn translate_count(&self) -> usize {
            self.translate_calls.borrow().len()
        }

        fn accesses(&self) -> Vec<UserAccess> {
            self.translate_calls.borrow().iter().map(|&(_, a)| a).collect()
        }

        fn translator(&self) -> impl Fn(u64, UserAccess) -> Option<u64> + '_ {
            |v: u64, access: UserAccess| {
                self.translate_calls.borrow_mut().push((v, access));
                let base = v & !0xFFF;
                match self.pages.borrow().get(&base) {
                    Some(&(_, perm)) if perm.permits(access) => Some(v),
                    _ => None,
                }
            }
        }

        fn reader(&self) -> impl Fn(u64, &mut [u8]) + '_ {
            |phys: u64, dst: &mut [u8]| {
                let base = phys & !0xFFF;
                let off = (phys & 0xFFF) as usize;
                let pages = self.pages.borrow();
                let page = &pages.get(&base).expect("read_phys: page not mapped").0;
                dst.copy_from_slice(&page[off..off + dst.len()]);
            }
        }

        fn writer(&self) -> impl Fn(u64, &[u8]) + '_ {
            |phys: u64, src: &[u8]| {
                let base = phys & !0xFFF;
                let off = (phys & 0xFFF) as usize;
                let mut pages = self.pages.borrow_mut();
                let page = &mut pages.get_mut(&base).expect("write_phys: page not mapped").0;
                page[off..off + src.len()].copy_from_slice(src);
            }
        }
    }

    // ---- copy_from_user_pages: single-page reads ---------------------------

    #[test]
    fn copy_from_pages_single_page_full_read() {
        let space = FakeSpace::new();
        space.map(0x1000, |i| (i & 0xFF) as u8);

        let mut dst = [0u8; 4096];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1000, 4096, &mut dst,
        );
        assert_eq!(result, Ok(4096));
        for i in 0..4096 {
            assert_eq!(dst[i], (i & 0xFF) as u8, "byte {} mismatch", i);
        }
    }

    #[test]
    fn copy_from_pages_single_page_with_offset() {
        let space = FakeSpace::new();
        space.map(0x1000, |i| (i & 0xFF) as u8);

        let mut dst = [0u8; 256];
        // Read 256 bytes starting at vaddr 0x1500 → page offset 0x500..0x600.
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1500, 256, &mut dst,
        );
        assert_eq!(result, Ok(256));
        for i in 0..256 {
            assert_eq!(dst[i], ((0x500 + i) & 0xFF) as u8);
        }
    }

    // ---- copy_from_user_pages: multi-page boundary crossing ----------------

    #[test]
    fn copy_from_pages_two_pages_at_boundary() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0xAA);
        space.map(0x2000, |_| 0xBB);

        let mut dst = [0u8; 512];
        // Start 256 bytes from end of page 0x1000 → 256 bytes there + 256 in page 0x2000.
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1F00, 512, &mut dst,
        );
        assert_eq!(result, Ok(512));
        for i in 0..256 {
            assert_eq!(dst[i], 0xAA, "first half byte {}", i);
        }
        for i in 256..512 {
            assert_eq!(dst[i], 0xBB, "second half byte {}", i);
        }
    }

    #[test]
    fn copy_from_pages_max_buffer_straddles_two_pages() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0x11);
        space.map(0x2000, |_| 0x22);

        let mut dst = [0u8; 4096];
        // Start at 0x1080 → 0x1000 page contributes 0xF80 bytes (3968),
        // 0x2000 page contributes 0x80 bytes (128). Total 4096.
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1080, 4096, &mut dst,
        );
        assert_eq!(result, Ok(4096));
        for i in 0..3968 {
            assert_eq!(dst[i], 0x11);
        }
        for i in 3968..4096 {
            assert_eq!(dst[i], 0x22);
        }
    }

    #[test]
    fn copy_from_pages_one_byte_at_end_of_page() {
        let space = FakeSpace::new();
        space.map(0x1000, |i| if i == 0xFFF { 0x42 } else { 0 });

        let mut dst = [0u8; 1];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1FFF, 1, &mut dst,
        );
        assert_eq!(result, Ok(1));
        assert_eq!(dst[0], 0x42);
    }

    #[test]
    fn copy_from_pages_two_bytes_across_page_boundary() {
        let space = FakeSpace::new();
        space.map(0x1000, |i| if i == 0xFFF { 0xAA } else { 0 });
        space.map(0x2000, |i| if i == 0 { 0xBB } else { 0 });

        let mut dst = [0u8; 2];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1FFF, 2, &mut dst,
        );
        assert_eq!(result, Ok(2));
        assert_eq!(dst, [0xAA, 0xBB]);
    }

    // ---- copy_from_user_pages: unmapped pages ------------------------------

    #[test]
    fn copy_from_pages_first_page_unmapped_returns_invalid() {
        let space = FakeSpace::new();
        // No pages mapped.

        let mut dst = [0u8; 64];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1000, 64, &mut dst,
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        // dst is untouched (all zero).
        assert_eq!(dst, [0u8; 64]);
    }

    #[test]
    fn copy_from_pages_second_page_unmapped_returns_invalid_partial_read_visible() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0xAA);
        // Page 0x2000 intentionally unmapped.

        let mut dst = [0u8; 512];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1F00, 512, &mut dst,
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        // First 256 bytes (page 0x1000) WERE copied before the second-page
        // lookup failed. This documents the partial-read failure mode —
        // callers must not trust dst contents on error.
        for i in 0..256 {
            assert_eq!(dst[i], 0xAA, "first chunk should be present");
        }
        for i in 256..512 {
            assert_eq!(dst[i], 0, "second chunk untouched");
        }
    }

    // ---- copy_from_user_pages: translate call accounting -------------------

    #[test]
    fn copy_from_pages_translate_called_once_per_page() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map(0x2000, |_| 0);

        let mut dst = [0u8; 512];
        let _ = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1F00, 512, &mut dst,
        );
        // Expect exactly two translates — one per page touched.
        assert_eq!(space.translate_count(), 2);
    }

    // ---- copy_to_user_pages: writes ----------------------------------------

    #[test]
    fn copy_to_pages_single_page_full_write() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);

        let src: [u8; 4096] = core::array::from_fn(|i| (i & 0xFF) as u8);
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1000, &src,
        );
        assert_eq!(result, Ok(4096));
        let page = space.page(0x1000);
        for i in 0..4096 {
            assert_eq!(page[i], (i & 0xFF) as u8);
        }
    }

    #[test]
    fn copy_to_pages_two_pages_at_boundary() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map(0x2000, |_| 0);

        let src = [0xCC; 512];
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1F00, &src,
        );
        assert_eq!(result, Ok(512));
        let p1 = space.page(0x1000);
        let p2 = space.page(0x2000);
        // Page 0x1000 has the last 256 bytes set to 0xCC.
        for i in 0..0xF00 {
            assert_eq!(p1[i], 0, "page1 prefix untouched at {}", i);
        }
        for i in 0xF00..0x1000 {
            assert_eq!(p1[i], 0xCC);
        }
        // Page 0x2000 has the first 256 bytes set to 0xCC.
        for i in 0..256 {
            assert_eq!(p2[i], 0xCC);
        }
        for i in 256..4096 {
            assert_eq!(p2[i], 0);
        }
    }

    #[test]
    fn copy_to_pages_first_page_unmapped_no_write() {
        let space = FakeSpace::new();
        // No pages mapped — first translate fails immediately.

        let src = [0xFF; 64];
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1000, &src,
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        // No pages exist, so nothing to inspect — but writer was never called
        // (it would have panicked on missing page). Translate was called once.
        assert_eq!(space.translate_count(), 1);
    }

    #[test]
    fn copy_to_pages_second_page_unmapped_partial_write_visible() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        // Page 0x2000 intentionally unmapped.

        let src = [0xDD; 512];
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1F00, &src,
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        // Page 0x1000's last 256 bytes WERE written before second-page
        // translate failed. Documents the partial-write failure mode —
        // callers cannot assume atomicity.
        let p1 = space.page(0x1000);
        for i in 0xF00..0x1000 {
            assert_eq!(p1[i], 0xDD, "first chunk write should be present");
        }
    }

    #[test]
    fn copy_to_pages_one_byte_at_end_of_page() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);

        let src = [0x99; 1];
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1FFF, &src,
        );
        assert_eq!(result, Ok(1));
        let p = space.page(0x1000);
        assert_eq!(p[0xFFF], 0x99);
        for i in 0..0xFFF {
            assert_eq!(p[i], 0);
        }
    }

    #[test]
    fn copy_to_pages_two_bytes_across_page_boundary() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map(0x2000, |_| 0);

        let src = [0xAA, 0xBB];
        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1FFF, &src,
        );
        assert_eq!(result, Ok(2));
        assert_eq!(space.page(0x1000)[0xFFF], 0xAA);
        assert_eq!(space.page(0x2000)[0], 0xBB);
    }

    // ---- Direction: each helper asks for its own access (review R4) --------

    #[test]
    fn copy_from_pages_asks_for_read_on_every_page() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map(0x2000, |_| 0);

        let mut dst = [0u8; 512];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1F00, 512, &mut dst,
        );
        assert_eq!(result, Ok(512));
        assert_eq!(space.accesses(), vec![UserAccess::Read, UserAccess::Read]);
    }

    #[test]
    fn copy_to_pages_asks_for_write_on_every_page() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map(0x2000, |_| 0);

        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1F00, &[0x5A; 512],
        );
        assert_eq!(result, Ok(512));
        assert_eq!(space.accesses(), vec![UserAccess::Write, UserAccess::Write]);
    }

    // ---- Permissions: a page the caller cannot touch fails the copy --------

    #[test]
    fn copy_to_pages_read_only_page_refused_and_untouched() {
        let space = FakeSpace::new();
        space.map_as(0x1000, FakePerm::UserRo, |_| 0xAA);

        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1000, &[0x12; 32],
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        assert!(space.page(0x1000).iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn copy_from_pages_read_only_page_is_readable() {
        let space = FakeSpace::new();
        space.map_as(0x1000, FakePerm::UserRo, |_| 0xAA);

        let mut dst = [0u8; 32];
        let result = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1000, 32, &mut dst,
        );
        assert_eq!(result, Ok(32));
        assert_eq!(dst, [0xAA; 32]);
    }

    #[test]
    fn copy_to_pages_second_page_read_only_partial_write_visible() {
        let space = FakeSpace::new();
        space.map(0x1000, |_| 0);
        space.map_as(0x2000, FakePerm::UserRo, |_| 0xAA);

        let result = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1F00, &[0xDD; 512],
        );
        assert_eq!(result, Err(SyscallError::InvalidArg));
        // The writable first page took its 256 bytes before the second
        // page was refused; the read-only page is untouched.
        let p1 = space.page(0x1000);
        assert!(p1[0xF00..].iter().all(|&b| b == 0xDD));
        assert!(space.page(0x2000).iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn supervisor_page_refused_in_both_directions() {
        let space = FakeSpace::new();
        space.map_as(0x1000, FakePerm::Supervisor, |_| 0x77);

        let mut dst = [0u8; 16];
        let read = copy_from_user_pages(
            space.translator(), space.reader(),
            0x1000, 16, &mut dst,
        );
        assert_eq!(read, Err(SyscallError::InvalidArg));
        assert_eq!(dst, [0u8; 16]);

        let write = copy_to_user_pages(
            space.translator(), space.writer(),
            0x1000, &[0x11; 16],
        );
        assert_eq!(write, Err(SyscallError::InvalidArg));
        assert!(space.page(0x1000).iter().all(|&b| b == 0x77));
    }

    // ---- RAM backing: frame_is_ram / region_kind_is_ram ---------------------

    fn region(base: u64, length: u64, kind: MemoryRegionKind) -> MemoryRegion {
        MemoryRegion { base, length, kind }
    }

    #[test]
    fn region_kind_is_ram_only_for_direct_mapped_ram() {
        assert!(region_kind_is_ram(MemoryRegionKind::Usable));
        assert!(region_kind_is_ram(MemoryRegionKind::BootloaderReclaimable));
        assert!(region_kind_is_ram(MemoryRegionKind::ExecutableAndModules));
        for kind in [
            MemoryRegionKind::Reserved,
            MemoryRegionKind::AcpiReclaimable,
            MemoryRegionKind::AcpiNvs,
            MemoryRegionKind::BadMemory,
            MemoryRegionKind::Framebuffer,
            MemoryRegionKind::Unknown(0x1234),
        ] {
            assert!(!region_kind_is_ram(kind), "{:?} is not RAM", kind);
        }
    }

    #[test]
    fn frame_is_ram_inside_usable_region() {
        let map = [region(0x10_0000, 0x10_0000, MemoryRegionKind::Usable)];
        assert!(frame_is_ram(&map, 0x10_0000));
        assert!(frame_is_ram(&map, 0x10_0ABC)); // offset within the frame
        assert!(frame_is_ram(&map, 0x1F_F000)); // last frame of the region
    }

    #[test]
    fn frame_is_ram_refuses_frames_outside_ram() {
        let map = [
            region(0x10_0000, 0x10_0000, MemoryRegionKind::Usable),
            region(0xFD00_0000, 0x40_0000, MemoryRegionKind::Framebuffer),
            region(0xFEE0_0000, 0x1000, MemoryRegionKind::Reserved),
        ];
        assert!(!frame_is_ram(&map, 0x20_0000)); // one past the Usable end
        assert!(!frame_is_ram(&map, 0xFEBD_0000)); // a PCI BAR in the hole
        assert!(!frame_is_ram(&map, 0xFD00_0000)); // framebuffer
        assert!(!frame_is_ram(&map, 0xFEE0_0000)); // reserved (LAPIC page)
        assert!(!frame_is_ram(&[], 0x10_0000));
    }

    #[test]
    fn frame_is_ram_needs_the_whole_frame_inside_one_region() {
        // A region that ends mid-frame does not cover that frame.
        let map = [region(0x10_0000, 0x800, MemoryRegionKind::Usable)];
        assert!(!frame_is_ram(&map, 0x10_0000));
    }

    #[test]
    fn frame_is_ram_overlaid_reservation_is_still_ram() {
        // riscv64 shape: all of RAM as one Usable region, the DTB laid
        // over it as Reserved. The frame is RAM either way.
        let map = [
            region(0x8000_0000, 0x2000_0000, MemoryRegionKind::Usable),
            region(0x8F00_0000, 0x1_0000, MemoryRegionKind::Reserved),
        ];
        assert!(frame_is_ram(&map, 0x8F00_0000));
    }

    #[test]
    fn frame_is_ram_survives_overflowing_inputs() {
        // The frame's own end overflows.
        let top = [region(u64::MAX - 0xFFF, 0x1000, MemoryRegionKind::Usable)];
        assert!(!frame_is_ram(&top, u64::MAX));
        // The region's end overflows: treated as covering nothing.
        let wide = [region(0x1000, u64::MAX, MemoryRegionKind::Usable)];
        assert!(!frame_is_ram(&wide, 0x1000));
    }
}
