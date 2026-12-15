// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Per-CPU data for SMP support
//!
//! Each CPU core has its own `PerCpu` instance, accessed via the GS segment
//! base register (IA32_GS_BASE MSR). The `self_ptr` field at offset 0 enables
//! efficient `gs:[0]` reads in assembly to retrieve the struct pointer.
//!
//! ## Usage
//! - BSP calls `init_bsp()` during boot after APIC initialization
//! - APs call `init_ap()` during their startup sequence
//! - Any code can call `current_percpu()` to get the current CPU's data
//!
//! ## GS base and swapgs
//! ADR-040 § 2: PerCpu is in IA32_GS_BASE in ring 0 and parked in
//! IA32_KERNEL_GS_BASE while a program runs; `swapgs` at every ring-3
//! boundary and nowhere else (see [`IA32_KERNEL_GS_BASE`]).

/// Maximum number of CPUs supported.
///
/// 256 matches the xAPIC APIC ID space (8-bit). Memory cost is ~50 KB
/// across all per-CPU arrays (GDT, TSS, PerCpu, scheduler) — trivial.
pub const MAX_CPUS: usize = 256;

/// IA32_GS_BASE MSR — holds the base address for GS segment reads
const IA32_GS_BASE: u32 = 0xC000_0101;

/// HARDWARE: IA32_PAT MSR index (Intel SDM Vol. 3A § 12.12). Eight
/// 8-bit entries select the memory type a page-table entry's
/// PAT/PCD/PWT bits name.
const IA32_PAT: u32 = 0x277;

/// HARDWARE: PAT entry index whose memory type the kernel sets to
/// write-combining (Intel SDM Vol. 3A § 12.12.3, encoding 0x01). Index 1
/// is selected by a page-table entry with PWT=1, PCD=0 and PAT=0, so a
/// 4 KiB leaf can name it without the PAT bit — which the `x86_64`
/// crate reads as HUGE_PAGE on any entry and refuses to unmap. Limine
/// leaves index 1 at write-through and maps nothing through it, so the
/// change touches no live mapping; its own write-combining index (5)
/// stays as it is for the framebuffer mapping the kernel console uses.
const PAT_INDEX_WC: u32 = 1;
/// HARDWARE: IA32_PAT memory-type encoding for write-combining.
const PAT_TYPE_WC: u64 = 0x01;

/// The BSP's IA32_PAT, captured by `init_bsp` (after the index-1
/// write-combining entry is set) and replicated onto every AP by
/// `init_ap`. The SDM (Vol. 3A § 12.12.4) requires an identical
/// PAT on all processors; the bootloader programs the BSP's (Limine:
/// PAT5 = write-combining, which is how it maps the framebuffer) and
/// synchronises the APs' MTRRs but not their PAT. An AP left at the
/// reset default sees PAT5 as write-through, so every framebuffer
/// store it makes is a separate uncombined bus transaction — a console
/// scroll from an AP cost ~1 s on the Dell 3630 (2026-10-23).
static BSP_PAT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The PAT the BSP booted with (0 before `init_bsp`).
pub fn bsp_pat() -> u64 {
    BSP_PAT.load(core::sync::atomic::Ordering::Acquire)
}

// Assembly-visible field offsets (must match #[repr(C)] layout above).
// Used by `syscall_entry` to access kernel_rsp0 and user_rsp_scratch via GS.
/// GS-relative offset of `PerCpu.kernel_rsp0`
pub const PERCPU_KERNEL_RSP0: usize = 24;
/// GS-relative offset of `PerCpu.user_rsp_scratch`
pub const PERCPU_USER_RSP_SCRATCH: usize = 32;

/// ADR-040 § 2: in ring 0 `IA32_GS_BASE` holds this CPU's `PerCpu` and
/// this MSR the GS base ring 3 gets back on the next exit; in ring 3 the
/// two are exchanged. `swapgs` runs always at `syscall` entry and before
/// `sysretq`, at the common trap entry and exit when the frame's CS is
/// ring 3, and in the NMI / #DF / #MC entries by reading `IA32_GS_BASE`
/// itself (`arch::x86_64::trap`). Both init paths set this MSR to 0, the
/// base a program starts with; a program can set its own only to 0 (`mov
/// gs` with a flat descriptor; CR4.FSGSBASE is not set), so a value one
/// task leaves behind cannot leak to another. Nothing after boot may load
/// a GS selector in ring 0: that would reset the kernel's base.
///
/// HARDWARE: IA32_KERNEL_GS_BASE (Intel SDM Vol. 4, MSR 0xC000_0102), the
/// value `swapgs` exchanges with `IA32_GS_BASE`.
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

// ============================================================================
// PerCpu struct
// ============================================================================

/// Per-CPU data structure.
///
/// Each CPU core has its own instance, accessed via the GS base MSR.
/// `#[repr(C)]` guarantees field order matches declaration so assembly
/// can use fixed offsets.
///
/// ## Layout (offsets)
/// | Offset | Field            | Size |
/// |--------|------------------|------|
/// |   0    | self_ptr         |  8   |
/// |   8    | cpu_id           |  4   |
/// |  12    | apic_id          |  4   |
/// |  16    | current_task_id  |  4   |
/// |  20    | interrupt_depth  |  4   |
/// |  24    | kernel_rsp0      |  8   |
/// |  32    | user_rsp_scratch |  8   |
#[repr(C)]
pub struct PerCpu {
    /// Pointer to self — enables `mov rax, gs:[0]` to get the PerCpu pointer.
    /// Set once during init and never changed.
    self_ptr: *const PerCpu,
    /// Logical CPU index (0 = BSP, 1+ = APs)
    cpu_id: u32,
    /// Local APIC ID (hardware-assigned, used for IPIs)
    apic_id: u32,
    /// Task ID currently running on this CPU (0 = idle/none)
    current_task_id: u32,
    /// Interrupt nesting depth (0 = thread context, >0 = ISR context)
    interrupt_depth: u32,
    /// Kernel stack pointer for the current task. Read by `syscall_entry` to
    /// switch RSP from user to kernel stack on SYSCALL. Updated by
    /// `set_kernel_stack()` on every context switch.
    kernel_rsp0: u64,
    /// Scratch space for saving user RSP during SYSCALL entry. The stub writes
    /// `mov gs:[PERCPU_USER_RSP_SCRATCH], rsp` before switching to the kernel
    /// stack, then pushes the saved value onto the kernel stack.
    user_rsp_scratch: u64,
}

// SAFETY: PerCpu is only accessed by its owning CPU (via GS base), so there
// is no cross-thread sharing of a single instance. The static array requires
// Sync for compilation, but each element is only mutated by its owning CPU
// during single-threaded init (init_bsp/init_ap).

/// SAFETY: Each PerCpu instance is CPU-local — no cross-CPU sharing.
unsafe impl Send for PerCpu {}
/// SAFETY: Static array requires Sync; each element is mutated only by its
/// owning CPU during single-threaded init.
unsafe impl Sync for PerCpu {}

impl PerCpu {
    /// Create a zeroed PerCpu (all fields null/zero).
    const fn new() -> Self {
        PerCpu {
            self_ptr: core::ptr::null(),
            cpu_id: 0,
            apic_id: 0,
            current_task_id: 0,
            interrupt_depth: 0,
            kernel_rsp0: 0,
            user_rsp_scratch: 0,
        }
    }

    /// Logical CPU index (0 = BSP).
    #[inline]
    pub fn cpu_id(&self) -> u32 {
        self.cpu_id
    }

    /// Hardware APIC ID.
    #[inline]
    pub fn apic_id(&self) -> u32 {
        self.apic_id
    }

    /// Task ID currently running on this CPU.
    #[inline]
    pub fn current_task_id(&self) -> u32 {
        self.current_task_id
    }

    /// Set the current task ID for this CPU.
    #[inline]
    pub fn set_current_task_id(&mut self, task_id: u32) {
        self.current_task_id = task_id;
    }

    /// Current interrupt nesting depth.
    #[inline]
    pub fn interrupt_depth(&self) -> u32 {
        self.interrupt_depth
    }

    /// Increment interrupt depth (call on ISR entry).
    #[inline]
    pub fn enter_interrupt(&mut self) {
        self.interrupt_depth += 1;
    }

    /// Decrement interrupt depth (call on ISR exit).
    #[inline]
    pub fn exit_interrupt(&mut self) {
        debug_assert!(self.interrupt_depth > 0, "interrupt depth underflow");
        self.interrupt_depth -= 1;
    }

    /// Returns true if currently executing in interrupt context.
    #[inline]
    pub fn in_interrupt(&self) -> bool {
        self.interrupt_depth > 0
    }

    /// Set the kernel stack pointer for SYSCALL entry.
    ///
    /// Called by `set_kernel_stack()` on every context switch so that
    /// `syscall_entry` can read `gs:[PERCPU_KERNEL_RSP0]` to switch RSP.
    #[inline]
    pub fn set_kernel_rsp0(&mut self, rsp0: u64) {
        self.kernel_rsp0 = rsp0;
    }
}

// ============================================================================
// Static per-CPU data array
// ============================================================================

/// Per-CPU data for all possible CPUs.
/// BSP uses index 0, APs use indices 1..MAX_CPUS.
static mut PER_CPU_DATA: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];

/// Number of initialized CPUs (BSP = 1, incremented as APs come online).
static CPU_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Get the number of online CPUs.
pub fn cpu_count() -> u32 {
    CPU_COUNT.load(core::sync::atomic::Ordering::Acquire)
}

// ============================================================================
// Initialization
// ============================================================================

/// Initialize per-CPU data for the BSP (CPU 0).
///
/// Sets up the PerCpu struct and writes its address to IA32_GS_BASE so
/// that `current_percpu()` works from this point forward.
///
/// # Safety
/// Must be called once during single-threaded boot on the BSP, after
/// APIC initialization (so the APIC ID is available).
pub unsafe fn init_bsp(apic_id: u32) {
    // SAFETY: Single-threaded boot. PER_CPU_DATA is a mutable static but
    // only the BSP accesses index 0 during init with interrupts disabled.
    let percpu = unsafe { &raw mut PER_CPU_DATA[0] };
    // SAFETY: percpu points to a valid PerCpu in the static array; single-threaded boot.
    unsafe { (*percpu).self_ptr = percpu as *const PerCpu };
    // SAFETY: Same — writing cpu_id field.
    unsafe { (*percpu).cpu_id = 0 };
    // SAFETY: Same — writing apic_id field.
    unsafe { (*percpu).apic_id = apic_id };
    // SAFETY: Same — writing current_task_id field.
    unsafe { (*percpu).current_task_id = 0 };
    // SAFETY: Same — writing interrupt_depth field.
    unsafe { (*percpu).interrupt_depth = 0 };

    // SAFETY: IA32_GS_BASE is a valid MSR; percpu has 'static lifetime.
    unsafe { super::msr::write(IA32_GS_BASE, percpu as u64) };
    // SAFETY: IA32_KERNEL_GS_BASE is a valid MSR on every x86_64 CPU. 0 is
    // the GS base ring 3 starts with: the first exit to ring 3 swaps it in
    // and parks PerCpu here (ADR-040 § 2).
    unsafe { super::msr::write(IA32_KERNEL_GS_BASE, 0) };

    // SAFETY: IA32_PAT is a valid architectural MSR on every x86_64
    // CPU; reading it has no side effects. Single-threaded boot.
    let booted_pat = unsafe { super::msr::read(IA32_PAT) };
    let shift = PAT_INDEX_WC * 8;
    let pat = (booted_pat & !(0xFFu64 << shift)) | (PAT_TYPE_WC << shift);
    if pat != booted_pat {
        // SAFETY: same MSR; the only entry changed is one no mapping
        // uses yet (see `PAT_INDEX_WC`), so no cache line holds data
        // under the old type and the SDM's flush procedure is moot.
        // Single-threaded boot, before any user framebuffer mapping.
        unsafe { super::msr::write(IA32_PAT, pat) };
    }
    BSP_PAT.store(pat, core::sync::atomic::Ordering::Release);

    CPU_COUNT.store(1, core::sync::atomic::Ordering::Release);
}

/// Initialize per-CPU data for an Application Processor.
///
/// # Safety
/// Must be called exactly once per AP, on the AP itself, during its
/// startup sequence. `cpu_index` must be unique and in 1..MAX_CPUS.
pub unsafe fn init_ap(cpu_index: usize, apic_id: u32) {
    assert!(cpu_index > 0 && cpu_index < MAX_CPUS, "AP cpu_index out of range");

    // SAFETY: Each AP calls this exactly once with a unique cpu_index.
    // PER_CPU_DATA[cpu_index] is only accessed by this AP.
    let percpu = unsafe { &raw mut PER_CPU_DATA[cpu_index] };
    // SAFETY: percpu points to a valid PerCpu in the static array; AP-local access.
    unsafe { (*percpu).self_ptr = percpu as *const PerCpu };
    // SAFETY: Same — writing cpu_id field.
    unsafe { (*percpu).cpu_id = cpu_index as u32 };
    // SAFETY: Same — writing apic_id field.
    unsafe { (*percpu).apic_id = apic_id };
    // SAFETY: Same — writing current_task_id field.
    unsafe { (*percpu).current_task_id = 0 };
    // SAFETY: Same — writing interrupt_depth field.
    unsafe { (*percpu).interrupt_depth = 0 };

    // SAFETY: IA32_GS_BASE is a valid MSR; percpu has 'static lifetime.
    unsafe { super::msr::write(IA32_GS_BASE, percpu as u64) };
    // SAFETY: IA32_KERNEL_GS_BASE is a valid MSR on every x86_64 CPU. 0 is
    // the GS base ring 3 starts with: the first exit to ring 3 swaps it in
    // and parks PerCpu here (ADR-040 § 2).
    unsafe { super::msr::write(IA32_KERNEL_GS_BASE, 0) };

    // Replicate the BSP's PAT (see `BSP_PAT`). Runs before this AP
    // touches any WC-mapped memory and before its caches hold lines
    // from such pages, which is the SDM's precondition for changing
    // the PAT without a flush.
    let pat = BSP_PAT.load(core::sync::atomic::Ordering::Acquire);
    if pat != 0 {
        // SAFETY: IA32_PAT is a valid architectural MSR; the value is
        // the one the BSP is already running with, so every memory
        // type it names is one the platform supports. AP-local, once.
        unsafe { super::msr::write(IA32_PAT, pat) };
    }

    CPU_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
}

// ============================================================================
// Accessors
// ============================================================================

/// Get the current CPU's PerCpu data (read-only).
///
/// # Safety
/// GS base must have been initialized via `init_bsp()` or `init_ap()`.
#[inline(always)]
pub unsafe fn current_percpu() -> &'static PerCpu {
    let ptr: *const PerCpu;
    // SAFETY: GS base points to a valid PerCpu struct (initialized by
    // init_bsp/init_ap). Reading gs:[0] yields self_ptr.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags),
        );
    }
    // SAFETY: ptr is self_ptr, which has 'static lifetime.
    unsafe { &*ptr }
}

/// Get the current CPU's PerCpu data (mutable).
///
/// # Safety
/// GS base must have been initialized. Caller must ensure no concurrent
/// mutable access to this CPU's PerCpu (typically guaranteed by being in
/// a single execution context — thread or ISR — on this CPU).
#[inline(always)]
pub unsafe fn current_percpu_mut() -> &'static mut PerCpu {
    let ptr: *mut PerCpu;
    // SAFETY: GS base points to a valid PerCpu struct. Reading gs:[0] yields self_ptr.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0]",
            out(reg) ptr,
            options(nostack, readonly, preserves_flags),
        );
    }
    // SAFETY: ptr is self_ptr with 'static lifetime. Caller guarantees no
    // concurrent mutable access (CPU-local data).
    unsafe { &mut *ptr }
}

/// Hardware APIC ID of logical CPU `cpu`, for addressing an IPI to it.
/// `None` for an index outside the table. Callers kick only CPUs that
/// own a task (`TASK_CPU_MAP`), which means that CPU ran `init_ap` /
/// `init_bsp` before it went online, so the entry is populated.
pub fn apic_id_of(cpu: usize) -> Option<u32> {
    if cpu >= MAX_CPUS {
        return None;
    }
    // SAFETY: forming a raw pointer into the static creates no reference;
    // `cpu < MAX_CPUS` was checked above.
    let p = unsafe { core::ptr::addr_of!(PER_CPU_DATA[cpu].apic_id) };
    // SAFETY: PER_CPU_DATA[cpu].apic_id is written exactly once, by that
    // CPU during its own init before it is counted online, and never
    // written again; a volatile read of a plain u32 through `p`.
    let apic_id = unsafe { p.read_volatile() };
    Some(apic_id)
}

/// The index of the `stride`-sized slot of a `len`-slot table at `table`
/// that begins exactly at `addr`. `None` for an address outside the
/// table or inside a slot.
const fn slot_starting_at(addr: u64, table: u64, stride: u64, len: u64) -> Option<u64> {
    if stride == 0 || addr < table {
        return None;
    }
    let offset = addr - table;
    if !offset.is_multiple_of(stride) {
        return None;
    }
    let index = offset / stride;
    if index < len { Some(index) } else { None }
}

/// The value of `IA32_GS_BASE` on this CPU, read with `rdmsr`.
///
/// For a CPU that is reporting a fault and cannot assume a GS-relative
/// load works: the MSR read touches no memory. [`cpu_of_gs_base`] says
/// whether the value is one of this kernel's per-CPU blocks.
pub fn read_gs_base() -> u64 {
    // SAFETY: IA32_GS_BASE is an architectural MSR on every x86_64 CPU,
    // and kernel code runs in ring 0; reading it has no side effect.
    unsafe { super::msr::read(IA32_GS_BASE) }
}

/// The logical CPU whose `PerCpu` block begins at `gs_base`, by address
/// arithmetic over the static table: no load through GS and no read of
/// the table. `None` when `gs_base` is not the start of one of this
/// kernel's per-CPU blocks, which in ring 0 means the ADR-040 § 2
/// invariant does not hold on this CPU (or `init_bsp` has not run).
pub fn cpu_of_gs_base(gs_base: u64) -> Option<u32> {
    // A raw pointer to the static: no reference is formed and nothing
    // is read.
    let table = core::ptr::addr_of!(PER_CPU_DATA) as u64;
    let stride = core::mem::size_of::<PerCpu>() as u64;
    // `index < MAX_CPUS`, which fits in a u32.
    slot_starting_at(gs_base, table, stride, MAX_CPUS as u64).map(|index| index as u32)
}

/// Convenience: get the current CPU's logical ID.
///
/// # Safety
/// GS base must be initialized.
#[inline(always)]
pub unsafe fn current_cpu_id() -> u32 {
    // SAFETY: Caller guarantees GS base is initialized.
    unsafe { current_percpu() }.cpu_id
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn test_percpu_size_and_alignment() {
        // PerCpu must be repr(C) with known layout
        assert_eq!(mem::size_of::<PerCpu>(), 40); // 8 + 4 + 4 + 4 + 4 + 8 + 8
        assert!(mem::align_of::<PerCpu>() >= 8); // pointer alignment
    }

    #[test]
    fn test_percpu_field_offsets() {
        // Verify offsets match the documented layout table and assembly constants
        let p = PerCpu::new();
        let base = &p as *const _ as usize;
        assert_eq!(&p.self_ptr as *const _ as usize - base, 0);
        assert_eq!(&p.cpu_id as *const _ as usize - base, 8);
        assert_eq!(&p.apic_id as *const _ as usize - base, 12);
        assert_eq!(&p.current_task_id as *const _ as usize - base, 16);
        assert_eq!(&p.interrupt_depth as *const _ as usize - base, 20);
        assert_eq!(&p.kernel_rsp0 as *const _ as usize - base, PERCPU_KERNEL_RSP0);
        assert_eq!(&p.user_rsp_scratch as *const _ as usize - base, PERCPU_USER_RSP_SCRATCH);
    }

    #[test]
    fn test_percpu_new_is_zeroed() {
        let p = PerCpu::new();
        assert!(p.self_ptr.is_null());
        assert_eq!(p.cpu_id, 0);
        assert_eq!(p.apic_id, 0);
        assert_eq!(p.current_task_id, 0);
        assert_eq!(p.interrupt_depth, 0);
        assert_eq!(p.kernel_rsp0, 0);
        assert_eq!(p.user_rsp_scratch, 0);
    }

    #[test]
    fn test_percpu_task_id() {
        let mut p = PerCpu::new();
        assert_eq!(p.current_task_id(), 0);
        p.set_current_task_id(42);
        assert_eq!(p.current_task_id(), 42);
    }

    #[test]
    fn test_percpu_interrupt_depth() {
        let mut p = PerCpu::new();
        assert!(!p.in_interrupt());
        assert_eq!(p.interrupt_depth(), 0);

        p.enter_interrupt();
        assert!(p.in_interrupt());
        assert_eq!(p.interrupt_depth(), 1);

        p.enter_interrupt(); // nested
        assert_eq!(p.interrupt_depth(), 2);

        p.exit_interrupt();
        assert_eq!(p.interrupt_depth(), 1);
        assert!(p.in_interrupt());

        p.exit_interrupt();
        assert_eq!(p.interrupt_depth(), 0);
        assert!(!p.in_interrupt());
    }

    #[test]
    fn test_percpu_kernel_rsp0() {
        let mut p = PerCpu::new();
        assert_eq!(p.kernel_rsp0, 0);
        p.set_kernel_rsp0(0xFFFF_8000_0010_0000);
        assert_eq!(p.kernel_rsp0, 0xFFFF_8000_0010_0000);
    }

    #[test]
    fn test_max_cpus_reasonable() {
        // Ensure MAX_CPUS doesn't cause unreasonable memory usage
        // 256 CPUs * 40 bytes = 10240 bytes — well within BSS budget
        assert!(MAX_CPUS * mem::size_of::<PerCpu>() < 65536);
    }

    #[test]
    fn a_slot_is_named_only_by_its_first_byte() {
        const TABLE: u64 = 0xffff_ffff_8010_0000;
        assert_eq!(slot_starting_at(TABLE, TABLE, 40, 256), Some(0));
        assert_eq!(slot_starting_at(TABLE + 40, TABLE, 40, 256), Some(1));
        assert_eq!(slot_starting_at(TABLE + 255 * 40, TABLE, 40, 256), Some(255));
        // Inside a slot, one past the table, below it.
        assert_eq!(slot_starting_at(TABLE + 8, TABLE, 40, 256), None);
        assert_eq!(slot_starting_at(TABLE + 256 * 40, TABLE, 40, 256), None);
        assert_eq!(slot_starting_at(TABLE - 40, TABLE, 40, 256), None);
        // The values a broken anchor has held: 0 (the base ring 3 runs
        // with) and a user address.
        assert_eq!(slot_starting_at(0, TABLE, 40, 256), None);
        assert_eq!(slot_starting_at(0x40_0000, TABLE, 40, 256), None);
        assert_eq!(slot_starting_at(TABLE, TABLE, 0, 256), None);
    }

    #[test]
    fn a_gs_base_names_its_cpu_only_if_it_is_a_per_cpu_block() {
        let table = core::ptr::addr_of!(PER_CPU_DATA) as u64;
        let stride = mem::size_of::<PerCpu>() as u64;
        assert_eq!(cpu_of_gs_base(table), Some(0));
        assert_eq!(cpu_of_gs_base(table + stride), Some(1));
        assert_eq!(cpu_of_gs_base(table + (MAX_CPUS as u64 - 1) * stride), Some(MAX_CPUS as u32 - 1));
        assert_eq!(cpu_of_gs_base(table + MAX_CPUS as u64 * stride), None);
        assert_eq!(cpu_of_gs_base(table + 1), None);
        assert_eq!(cpu_of_gs_base(0), None);
    }

    #[test]
    fn test_cpu_count_initial() {
        // Before init, cpu_count should be 0
        // (Note: this test reads a global, so it must not race with other tests
        //  that call init_bsp. Since we don't call init_bsp in tests, this is safe.)
        // We just verify the function doesn't panic.
        let _ = cpu_count();
    }
}
