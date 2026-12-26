// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

//! CambiOS Microkernel Main
//!
//! Microkernel core with:
//! - Task/process scheduler (round-robin, preemptive)
//! - IPC message dispatcher
//! - Capability manager
//! - Driver and service coordination
//! - Hardware interrupt-driven preemption (APIC timer)
//!
//! Booted by Limine bootloader which provides:
//! - Higher-half direct mapping (HHDM)
//! - Physical memory map
//! - Framebuffer (optional)

extern crate cambios_core;
extern crate alloc;

// Lock hierarchy: canonical definition lives in `cambios_core::lib.rs`.
// CLAUDE.md § Lock Ordering documents the rule. Do not duplicate the
// hierarchy here — duplicates drift, and CLAUDE.md's Post-Change Review §3
// explicitly forbids it.

use limine::BaseRevision;
use limine::request::{
    FramebufferRequest, HhdmRequest, MemoryMapRequest, ModuleRequest, MpRequest, RsdpRequest,
    RequestsEndMarker, RequestsStartMarker, StackSizeRequest,
};
#[cfg(target_arch = "x86_64")]
use x86_64::instructions::hlt;
use cambios_core::println;
use cambios_core::BOOT_MODULE_REGISTRY;
use cambios_core::scheduler::{Scheduler, Timer, TimerConfig, Priority, TaskId, KernelStack};
use cambios_core::boot::error::BootError;
use cambios_core::ipc::IpcManager;

// Use the global statics from the library crate
use cambios_core::{PER_CPU_SCHEDULER, PER_CPU_TIMER, IPC_MANAGER, PROCESS_TABLE, BOOTSTRAP_PRINCIPAL, OBJECT_STORE};



// ============================================================================
// Limine boot protocol requests
// ============================================================================

/// Base revision — must be supported by our version of the limine crate.
#[used]
#[unsafe(link_section = ".requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

/// Request the higher-half direct map offset (physical memory accessible via HHDM).
#[used]
#[unsafe(link_section = ".requests")]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();

/// Request the physical memory map from the bootloader.
#[used]
#[unsafe(link_section = ".requests")]
static MEMORY_MAP_REQUEST: MemoryMapRequest = MemoryMapRequest::new();

/// Request a framebuffer for early graphical output (optional).
#[used]
#[unsafe(link_section = ".requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();

/// Request the RSDP address from the bootloader (for ACPI table parsing).
#[used]
#[unsafe(link_section = ".requests")]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();

/// Request SMP information — lists all CPUs, allows waking APs.
#[used]
#[unsafe(link_section = ".requests")]
static MP_REQUEST: MpRequest = MpRequest::new();

/// Request a 256KB kernel stack.
#[used]
#[unsafe(link_section = ".requests")]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new()
    .with_size(256 * 1024);

/// Request boot modules (ELF binaries loaded by Limine from boot media).
/// Modules are specified in limine.conf with `module_path` directives.
#[used]
#[unsafe(link_section = ".requests")]
static MODULE_REQUEST: ModuleRequest = ModuleRequest::new();

/// Limine requests section markers.
#[used]
#[unsafe(link_section = ".requests_start_marker")]
static _START_MARKER: RequestsStartMarker = RequestsStartMarker::new();
#[used]
#[unsafe(link_section = ".requests_end_marker")]
static _END_MARKER: RequestsEndMarker = RequestsEndMarker::new();

/// Cycle count at `kmain` entry (x86_64), so boot-phase lines can say
/// how long the kernel has been running before any timer exists.
#[cfg(target_arch = "x86_64")]
static KMAIN_TSC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Millions of cycles since `kmain` entry (x86_64).
#[cfg(target_arch = "x86_64")]
fn mcycles_since_kmain() -> u64 {
    let t0 = KMAIN_TSC.load(core::sync::atomic::Ordering::Relaxed);
    cambios_core::arch::x86_64::rdtsc().wrapping_sub(t0) / 1_000_000
}

/// Record a boot stamp (see `cambios_core::BOOT_STAMP_MCYCLES`) and
/// return it for the log line.
#[cfg(target_arch = "x86_64")]
fn boot_stamp(index: usize) -> u64 {
    let m = mcycles_since_kmain();
    if index < cambios_core::BOOT_STAMP_MCYCLES.len() {
        cambios_core::BOOT_STAMP_MCYCLES[index].store(m, core::sync::atomic::Ordering::Relaxed);
    }
    m
}

/// Microkernel entry point (called by Limine bootloader).
///
/// Limine invokes this as a raw function pointer: `extern "C" fn() -> !`.
/// The `unsafe` qualifier only affects Rust-side callers — it does not change
/// the ABI or the generated symbol.  `#[unsafe(no_mangle)]` ensures the linker
/// symbol matches what limine.conf expects.
#[unsafe(no_mangle)]
unsafe extern "C" fn kmain() -> ! {
    // Disable interrupts immediately — no exception vector table is loaded yet.
    #[cfg(target_arch = "x86_64")]
    x86_64::instructions::interrupts::disable();
    #[cfg(target_arch = "x86_64")]
    KMAIN_TSC.store(cambios_core::arch::x86_64::rdtsc(), core::sync::atomic::Ordering::Relaxed);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Masking DAIF at EL1 boot is always safe. Limine should have
    // already done this, but be defensive.
    unsafe { core::arch::asm!("msr daifset, #0xf", options(nostack, nomem)); }

    // Store HHDM offset FIRST — AArch64 needs it for ALL MMIO addresses
    // (PL011 UART, GIC). Limine on AArch64 does NOT identity-map device MMIO
    // in TTBR0 — only RAM is identity-mapped. All MMIO must go through HHDM.
    //
    // This is the **only** place in the kernel that reads a Limine static
    // directly outside of `boot/limine.rs`. It's a chicken-and-egg case: HHDM
    // is needed for the AArch64 MMIO mapping that itself precedes serial
    // output, and `boot::limine::populate` (which logs warnings on truncation)
    // requires serial. The full BootInfo is populated below, after serial is
    // up — and the HHDM offset there is read from the same Limine response
    // for consistency. See `src/boot/mod.rs` for the abstraction rationale.
    if let Some(hhdm_response) = HHDM_REQUEST.get_response() {
        cambios_core::set_hhdm_offset(hhdm_response.offset());
    }

    // AArch64: Diagnose and map MMIO devices before any I/O.
    // Limine's HHDM only covers RAM, not device MMIO. Each unsafe scope
    // below is sized to the single operation it covers, with its own
    // SAFETY comment naming the specific invariants at play.
    #[cfg(target_arch = "aarch64")]
    {
        // Read TCR_EL1 to determine actual VA width.
        // SAFETY: Reading TCR_EL1 is valid at EL1 with no preconditions
        // beyond running at EL1, which is established by Limine on entry.
        let tcr: u64 = unsafe {
            let v: u64;
            core::arch::asm!("mrs {}, tcr_el1", out(reg) v, options(nostack, nomem));
            v
        };
        let t1sz = (tcr >> 16) & 0x3F;
        // VA bits for TTBR1 = 64 - T1SZ
        // If T1SZ=25 → 39-bit VA → TTBR1 covers 0xFFFFFF8000000000+
        // If T1SZ=16 → 48-bit VA → TTBR1 covers 0xFFFF000000000000+

        if t1sz > 16 {
            // Widen TCR_EL1.T1SZ to 16 (48-bit VA space) so the full HHDM
            // range is addressable.
            // SAFETY: Single-threaded boot, EL1. Widening T1SZ *enlarges*
            // (never shrinks) the addressable VA range, so no existing
            // TTBR1 mapping becomes invalid. The trailing ISB orders the
            // TCR write before any subsequent TTBR1 walk uses the wider VA.
            unsafe {
                let new_tcr = (tcr & !(0x3F << 16)) | (16 << 16);
                core::arch::asm!(
                    "msr tcr_el1, {}",
                    "isb",
                    in(reg) new_tcr,
                    options(nostack),
                );
            }
        }

        use cambios_core::memory::paging::early_map_mmio;

        // PL011 UART0 at 0x0900_0000 (QEMU virt). Failure is fatal: serial
        // is the only console, and we have no way to report why we failed.
        // SAFETY: Single-threaded early boot, HHDM offset stored above.
        // early_map_mmio uses bootstrap frames from kernel .bss (frame
        // allocator is not initialized yet) and writes leaf descriptors
        // into TTBR1 page tables Limine handed us.
        if unsafe { early_map_mmio(0x0900_0000) }.is_err() {
            // SAFETY: wfe is unconditionally legal at EL1.
            loop { unsafe { core::arch::asm!("wfe", options(nostack, nomem)); } }
        }

        // GIC Distributor at 0x0800_0000 (QEMU virt) — 64 KiB region (16 pages).
        // Failure is fatal: scheduling requires GIC for timer interrupts.
        for page in 0..16u64 {
            // SAFETY: same invariants as PL011 mapping above.
            if unsafe { early_map_mmio(0x0800_0000 + page * 0x1000) }.is_err() {
                // SAFETY: wfe is unconditionally legal at EL1.
                loop { unsafe { core::arch::asm!("wfe", options(nostack, nomem)); } }
            }
        }

        // The GIC Redistributor frames are not mapped here: one per CPU
        // Limine reports, they are mapped through the frame allocator just
        // before the BSP's `init_redistributor` (`gic::map_redistributors`).
    }

    // Early diagnostic on AArch64: write to PL011 via HHDM to confirm entry.
    #[cfg(target_arch = "aarch64")]
    {
        let hhdm = cambios_core::hhdm_offset();
        let uart = (0x0900_0000u64 + hhdm) as *mut u8;
        // SAFETY: PL011 UART0 data register was mapped into HHDM by the
        // early_map_mmio call above, single-threaded boot, no concurrent
        // writers. write_volatile is the only operation that needs unsafe.
        unsafe { core::ptr::write_volatile(uart, b'K'); }
    }

    // Initialize serial output FIRST so panic messages are visible
    // SAFETY: Called once as the first init step. No other code accesses SERIAL1 yet.
    unsafe { cambios_core::io::init(); }

    // Verify Limine protocol is supported (panics with a message if not)
    if !BASE_REVISION.is_supported() {
        // Serial is up; print a named diagnostic before halting.
        println!("✗ Limine base revision not supported by this kernel — halting");
        cambios_core::halt();
    }

    println!("=== CambiOS Microkernel [v0.3.0] ===");
    println!("Booted via Limine\n");

    // Populate kernel-owned BootInfo from the Limine response statics.
    // After this call, the rest of the kernel reads `cambios_core::boot::info()`
    // and never touches `limine::*` types (modulo the AP-wakeup path in
    // `ap_entry`, which depends on Limine's MP active-wake mechanism and is
    // documented in src/boot/limine.rs as a deferred abstraction).
    // ADR-021: boot-adapter failures return BootError rather than
    // panicking. kmain returns `!` so we can't use `?`; dispatch to
    // boot_failed on error so the halt path is the single typed
    // boot-failure landing instead of a stack of .expect panics.
    cambios_core::boot::limine::populate(
        &HHDM_REQUEST,
        &MEMORY_MAP_REQUEST,
        &FRAMEBUFFER_REQUEST,
        &RSDP_REQUEST,
        &MODULE_REQUEST,
    )
    .unwrap_or_else(|err| cambios_core::boot::boot_failed(err));

    let hhdm_offset = cambios_core::hhdm_offset();
    println!("HHDM offset: {:#x}", hhdm_offset);

    // Report memory map (read from kernel-owned BootInfo, not Limine).
    let info = cambios_core::boot::info();
    let regions = info.memory_regions();
    println!("Memory map: {} entries", regions.len());
    for (i, region) in regions.iter().enumerate() {
        println!(
            "  [{:2}] {:#016x} - {:#016x} len={:#x} ({})",
            i,
            region.base,
            region.base + region.length,
            region.length,
            region.kind.as_str(),
        );
    }

    // Report framebuffers (multi-display-aware).
    let fb_count = info.framebuffers().count();
    if fb_count == 0 {
        println!("Framebuffers: none reported");
    } else {
        println!("Framebuffers: {} display(s)", fb_count);
        for (i, fb) in info.framebuffers().enumerate() {
            println!(
                "  [{}] {}x{} @ {:#x} pitch={} bpp={} format=R{}<<{} G{}<<{} B{}<<{}",
                i,
                fb.width,
                fb.height,
                fb.phys_addr,
                fb.pitch,
                fb.bpp,
                fb.red_mask_size, fb.red_mask_shift,
                fb.green_mask_size, fb.green_mask_shift,
                fb.blue_mask_size, fb.blue_mask_shift,
            );
        }
    }

    // Framebuffer text console: from here on every println (kernel and
    // SYS_PRINT) is mirrored onto the panel, so a monitor without a
    // serial cable shows the boot log and the shell. x86_64 only for
    // now — Limine maps the framebuffer into the HHDM there and the
    // kernel keeps those upper-half tables.
    // Deferred: aarch64 (Limine's aarch64 HHDM covers RAM only, so the
    // framebuffer needs an explicit early_map_mmio before any write).
    // Revisit when: an aarch64 board with a GOP/ramfb framebuffer is a
    // target (the RK3588 board).
    #[cfg(target_arch = "x86_64")]
    match cambios_core::io::fbcon::init() {
        Ok((cols, rows)) => println!(
            "[fbcon] console on framebuffer 0: {}x{} cells (+{} Mcycles since kmain)",
            cols, rows, boot_stamp(0)
        ),
        Err(e) => println!("[fbcon] inactive: {:?}", e),
    }
    #[cfg(target_arch = "x86_64")]
    if !cambios_core::io::serial_present() {
        println!("[io] no COM1 UART answered the probe; serial console disabled");
    } else if cambios_core::io::serial_tx_dead() {
        println!("[io] COM1 answered the probe but never accepted a byte; serial console disabled");
    }

    println!();

    // Initialize kernel heap allocator from Limine memory map
    init_kernel_heap();

    // Initialize physical frame allocator from Limine memory map
    init_frame_allocator();

    // ADR-008: compute num_slots from the active tier policy and
    // allocate the kernel object table region BEFORE the process table
    // and capability manager are constructed — they both borrow slice
    // storage from this region.
    init_kernel_object_tables();

    // ADR-007: allocate global audit ring buffer from frame allocator
    // BEFORE any process is created, so early boot events (process
    // creation, capability grants) are captured.
    audit_init();

    // ADR-007 Divergence entry 7: allocate the kernel-owned tombstone
    // zero page used by channel teardown to remap revoked RO peer
    // mappings instead of unmapping them. Must run before any process
    // can revoke a channel; idempotent and falls back gracefully on
    // allocation failure.
    cambios_core::syscalls::dispatcher::init_tombstone();

    // Load our GDT (replaces Limine's) — must be before IDT and syscall init
    // On AArch64: no-op (EL1/EL0 managed via exception levels).
    // SAFETY: Single-threaded boot, interrupts disabled.
    unsafe { cambios_core::arch::gdt::init(); }
    println!("✓ GDT loaded (kernel CS={:#x}, SS={:#x})",
        cambios_core::arch::gdt::KERNEL_CS,
        cambios_core::arch::gdt::KERNEL_SS,
    );

    // Save the kernel page table root for restoring address space after user tasks
    {
        #[cfg(target_arch = "x86_64")]
        {
            let cr3: u64;
            // SAFETY: Reading CR3 is safe at ring 0. Returns the PML4 physical address.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nostack, nomem)); }
            cambios_core::set_kernel_page_table_root(cr3);
        }
        #[cfg(target_arch = "aarch64")]
        {
            let ttbr1: u64;
            // SAFETY: Reading TTBR1_EL1 is safe at EL1. This is the kernel page table.
            unsafe { core::arch::asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nostack, nomem)); }
            cambios_core::set_kernel_page_table_root(ttbr1);
        }
    }

    // Initialize exception/interrupt vector table
    #[cfg(target_arch = "x86_64")]
    {
        // ADR-040 § 6: the kernel's CR0 and CR4, before the IDT whose
        // entry reads the SMAP flag, before any AP starts (they copy this
        // CPU's feature set) and before any program runs.
        // SAFETY: once, on the boot CPU, single-threaded boot, interrupts
        // disabled, no AP started, no program run yet.
        match unsafe { cambios_core::arch::x86_64::cr::init_bsp() } {
            Ok(f) => println!(
                "✓ CR0/CR4 owned (SMEP {}, SMAP {}, UMIP {}; x87/SSE off, rdtsc ring 0 only)",
                f.smep, f.smap, f.umip
            ),
            Err(e) => cambios_core::boot::boot_failed(e.into()),
        }
        // SAFETY: Single-threaded boot, GDT already loaded. Sets up exception handlers.
        unsafe { cambios_core::interrupts::init(); }
        println!("✓ IDT loaded");
    }

    // Initialize SYSCALL/SYSRET MSRs (x86_64) or VBAR_EL1 exception vectors (AArch64)
    // SAFETY: GDT loaded, single-threaded boot.
    unsafe { cambios_core::arch::syscall::init(); }
    #[cfg(target_arch = "x86_64")]
    println!("✓ SYSCALL/SYSRET configured");
    #[cfg(target_arch = "aarch64")]
    println!("✓ Exception vector table loaded (VBAR_EL1)");

    // Initialize microkernel subsystems. The process and capability
    // tables were built empty by `init_kernel_object_tables`; the first
    // process in either is init.
    ipc_init();
    bootstrap_identity_init();
    object_store_init();        // Must be after heap init (heap-allocated)
    scheduler_init();           // Must be after bootstrap_identity_init (boot modules need signing key)

    println!("✓ Task scheduler initialized");
    println!("✓ IPC subsystem ready");
    println!("✓ Capability manager ready");

    {
        let scheduler = PER_CPU_SCHEDULER[0].lock();
        if let Some(sched) = scheduler.as_ref() {
            let stats = sched.stats();
            println!(
                "\nScheduler: {} tasks, current: {:?}",
                stats.active_tasks, stats.current_task
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    println!("[boot] +{} Mcycles since kmain", boot_stamp(1));
    println!("\nStarting scheduler event loop...\n");

    // Initialize hardware interrupts — architecture-specific
    println!("Initializing hardware interrupts...");

    #[cfg(target_arch = "x86_64")]
    {
        // x86_64: APIC timer + I/O APIC + device IRQs
        // Disables PIC, enables Local APIC, parses ACPI for I/O APIC,
        // calibrates APIC timer at 100Hz, routes device IRQs.
        let rsdp_phys = cambios_core::boot::info().rsdp_phys.unwrap_or(0);

        // Map ACPI physical memory into the HHDM before parsing.
        map_acpi_regions(rsdp_phys);

        // PCI bus scan — discover devices for user-space drivers. Runs
        // before interrupts come on: mechanism-1 config access
        // (0xCF8/0xCFC) is a two-port sequence that `pci::config::read32`
        // requires interrupts-quiet for, and the device table must be
        // published before any task can ask for it (`DEVICE_COUNT` is
        // stored only when the scan completes; a scan overtaken by init
        // handed every driver an empty table — boot-smoke CI 2026-10-31).
        // SAFETY: Single-threaded boot, interrupts masked, no PCI drivers yet.
        unsafe { cambios_core::pci::scan() };
        let pci_count = cambios_core::pci::device_count();
        println!("✓ PCI: {} device(s) discovered", pci_count);
        for i in 0..pci_count {
            if let Some(dev) = cambios_core::pci::get_device(i) {
                println!("  PCI {:02x}:{:02x}.{} — {:04x}:{:04x} class {:02x}:{:02x}",
                    dev.bus, dev.device, dev.function,
                    dev.vendor_id, dev.device_id,
                    dev.class, dev.subclass);
                for b in 0..6 {
                    if dev.bars[b] != 0 {
                        println!("    BAR{}: {:#x} size={} {}",
                            b, dev.bars[b], dev.bar_sizes[b],
                            if dev.bar_is_io[b] { "I/O" } else { "MMIO" });
                    }
                }
            }
        }
        println!();

        // Interrupts first come on inside `init_hardware_interrupts`, so
        // the boot CPU moves onto its idle stack here and the rest of boot
        // (controller setup, AP bring-up, the hand-off, the idle loop) runs
        // on it (ADR-001 § Task Migration).
        bsp_enter_idle_stack(bsp_x86_64_on_idle_stack, rsdp_phys);
    }

    #[cfg(target_arch = "aarch64")]
    {
        // AArch64: GIC + ARM Generic Timer. Single-threaded boot on the
        // BSP: no AP has been started, and IRQs stay masked (DAIF.I)
        // until `microkernel_loop` unmasks them. Each step below runs
        // exactly once, in this order.

        // Read the BSP's MPIDR_EL1 for hardware affinity identification
        let bsp_mpidr: u64;
        // SAFETY: MPIDR_EL1 is a read-only identification register,
        // readable at EL1; the read touches no memory (nomem, nostack).
        unsafe {
            core::arch::asm!("mrs {}, mpidr_el1", out(reg) bsp_mpidr, options(nostack, nomem));
        }
        // Initialize per-CPU data (TPIDR_EL1) for BSP
        // SAFETY: `init_bsp` requires one call, on the BSP, during
        // single-threaded boot. This is its only call site, and no AP
        // runs before `start_application_processors`.
        unsafe {
            cambios_core::arch::aarch64::percpu::init_bsp(bsp_mpidr & 0xFF_FFFF);
        }
        // The boot CPU can name itself from here on: spinlocks start
        // counting their holders (PREEMPT_DEPTH).
        cambios_core::preempt_depth_go_live();
        println!("  ✓ Per-CPU data initialized (BSP, MPIDR={:#x})", bsp_mpidr & 0xFF_FFFF);

        // Enable FP/NEON for EL0 and EL1 on this CPU (CPACR_EL1.FPEN
        // = 0b11). CPACR_EL1 is per-CPU: every AP does the same in
        // `ap_entry`. Rust-compiled user code uses NEON in `memset`.
        cambios_core::arch::aarch64::enable_fpsimd();

        // Initialize GIC CPU interface (ICC system registers)
        // SAFETY: `gic::init` requires one call per CPU during boot with
        // interrupts masked: this is the BSP's call, and DAIF.I is set.
        unsafe {
            cambios_core::arch::aarch64::gic::init();
        }
        println!("  ✓ GIC CPU interface enabled");

        // Initialize GIC Distributor (SPI routing, priorities)
        // QEMU virt physical addresses, translated through HHDM
        /// HARDWARE: ARM GICv3 Distributor base on QEMU `virt`.
        /// Platform-fixed by QEMU's `virt` machine; real hardware
        /// discovers this from the device tree or ACPI MADT.
        const GICD_PHYS: u64 = 0x0800_0000;
        let hhdm = cambios_core::hhdm_offset();
        // SAFETY: `init_distributor` requires one call during
        // single-threaded boot with the GICD region mapped. `kmain`'s
        // early MMIO setup mapped all 16 pages from GICD_PHYS at
        // HHDM + phys before this point; this is the only call site.
        unsafe {
            cambios_core::arch::aarch64::gic::init_distributor(GICD_PHYS + hhdm);
        }
        println!("  ✓ GIC Distributor initialized");

        // Map one GIC Redistributor frame per CPU Limine reports (bounded
        // by the redistributor region; AP bring-up wakes only CPUs with a
        // mapped frame), then initialize the BSP's (PPI 30 = timer).
        // ADR-021: typed BootError propagation.
        let reported_cpus = MP_REQUEST.get_response().map_or(1, |r| r.cpus().len());
        // SAFETY: `map_redistributors` requires one call on the BSP during
        // single-threaded boot, after the frame allocator and HHDM offset
        // are initialized and before any AP is woken: both inits ran above,
        // and `start_application_processors` runs below.
        let mapped = unsafe { cambios_core::arch::aarch64::gic::map_redistributors(reported_cpus) };
        let mapped = mapped.unwrap_or_else(|err| cambios_core::boot::boot_failed(err));
        println!(
            "  ✓ GIC Redistributor frames mapped for {} of {} CPU(s)",
            mapped, reported_cpus,
        );
        // SAFETY: `init_redistributor` requires one call per CPU, on that
        // CPU, with interrupts masked and after `map_redistributors`: this
        // is the BSP's (CPU 0) call, DAIF.I is set, and the map ran above.
        let gicr = unsafe { cambios_core::arch::aarch64::gic::init_redistributor(0) };
        gicr.unwrap_or_else(|err| cambios_core::boot::boot_failed(err));
        println!("  ✓ GIC Redistributor initialized (CPU 0)");

        // Start ARM Generic Timer at 100 Hz
        // ADR-021: typed BootError propagation.
        // SAFETY: `timer::init` requires boot with DAIF.I set and PPI 30
        // enabled in the redistributor, which `init_redistributor` just did.
        let timer = unsafe { cambios_core::arch::aarch64::timer::init(100) };
        timer.unwrap_or_else(|err| cambios_core::boot::boot_failed(err));
        println!("  ✓ ARM Generic Timer started (100 Hz)");
        println!("✓ GIC + timer scheduling active\n");

        // PCIe ECAM bring-up + PCI bus scan.
        //
        // QEMU `virt` (aarch64) publishes the high PCIe ECAM window at
        // phys 0x40_1000_0000 (256 GiB + 256 MiB). We map the first
        // 1 MiB — bus 0, the only bus QEMU populates — into TTBR1 via
        // the kernel frame allocator, then run the same arch-agnostic
        // `pci::scan` used on x86_64 (which walks the window through
        // the `config::read32` ECAM backend).
        //
        // After this call `SYS_DEVICE_INFO` surfaces real device
        // records; virtio-gpu-pci / virtio-keyboard-pci drivers'
        // discovery paths now find their devices without falling into
        // passive idle (which was the reason the aarch64 GUI boot chain
        // stalled at the compositor handshake).
        //
        // SCAFFOLDING: ECAM base hard-coded for QEMU `virt`. Real
        // hardware discovers this from ACPI MCFG (aarch64) or the
        // `/soc/pci` DTB node. See `docs/ASSUMPTIONS.md`; replace when
        // a non-QEMU aarch64 target boots or an MCFG/DTB parser lands
        // (see ADR-021).
        /// SCAFFOLDING: QEMU `virt` aarch64 high PCIe ECAM base.
        /// Why: QEMU's `extended_memmap[VIRT_HIGH_PCIE_ECAM]` lands the
        ///      256 MiB ECAM window at 0x40_1000_0000 after the high
        ///      GIC redistributor. Matches the existing `GICD_PHYS` /
        ///      `GICR_PHYS` precedent — platform-fixed by QEMU.
        /// Replace when: an MCFG/DTB parser lands (see ADR-021) or a
        ///      non-QEMU aarch64 target boots. See docs/ASSUMPTIONS.md.
        const ECAM_PHYS_AARCH64: u64 = 0x40_1000_0000;
        /// SCAFFOLDING: QEMU publishes a 256 MiB ECAM window on aarch64.
        /// `pci::init_ecam` caps the actual mapping to bus 0 (1 MiB);
        /// passing the full advertised size keeps a future multi-bus
        /// change a single-line edit. Replace when: same trigger as
        /// `ECAM_PHYS_AARCH64`.
        const ECAM_SIZE_AARCH64: u64 = 256 * 1024 * 1024;
        // SAFETY: HHDM offset is set; FRAME_ALLOCATOR is live (init
        // ran above); kernel page table is active; single-threaded boot.
        unsafe {
            cambios_core::pci::init_ecam(ECAM_PHYS_AARCH64, ECAM_SIZE_AARCH64)
                .unwrap_or_else(|e| {
                    println!("✗ pci::init_ecam failed: {}", e);
                    cambios_core::halt();
                });
        }
        println!(
            "✓ PCIe ECAM mapped ({:#x}, bus 0 = 1 MiB)",
            ECAM_PHYS_AARCH64,
        );

        // SAFETY: single-threaded BSP boot, no PCI driver is running,
        // BAR sizing writes are safe before user space comes up.
        unsafe { cambios_core::pci::scan() };
        let pci_count = cambios_core::pci::device_count();
        println!("✓ PCI: {} device(s) discovered", pci_count);
        for i in 0..pci_count {
            if let Some(dev) = cambios_core::pci::get_device(i) {
                println!(
                    "  PCI {:02x}:{:02x}.{} — {:04x}:{:04x} class {:02x}:{:02x}",
                    dev.bus, dev.device, dev.function,
                    dev.vendor_id, dev.device_id,
                    dev.class, dev.subclass,
                );
                for b in 0..6 {
                    if dev.bars[b] != 0 {
                        println!(
                            "    BAR{}: {:#x} size={} {}",
                            b, dev.bars[b], dev.bar_sizes[b],
                            if dev.bar_is_io[b] { "I/O" } else { "MMIO" },
                        );
                    }
                }
            }
        }
        println!();
    }

    // x86_64 left above, onto its idle stack.
    #[cfg(not(target_arch = "x86_64"))]
    boot_tail();
}

/// The boot CPU's continuation on its idle stack (x86_64). It never
/// returns, so the typed errors raised on this side of the switch cannot
/// propagate to `kmain`'s caller: [`bsp_x86_64_after_switch`] returns them
/// and this shim hands them to `boot_failed` (ADR-021), then runs the rest
/// of boot.
#[cfg(target_arch = "x86_64")]
extern "C" fn bsp_x86_64_on_idle_stack(rsdp_phys: u64) -> ! {
    if let Err(err) = bsp_x86_64_after_switch(rsdp_phys) {
        cambios_core::boot::boot_failed(err);
    }
    boot_tail()
}

/// Check the stack against the one the scheduler recorded, then bring up
/// the interrupt controllers (interrupts first come on in there).
#[cfg(target_arch = "x86_64")]
fn bsp_x86_64_after_switch(rsdp_phys: u64) -> Result<(), BootError> {
    bsp_idle_stack_check()?;
    // SAFETY: All subsystems initialized. HHDM offset is set, and the ACPI
    // regions were mapped before the switch (`rsdp_phys` is the value
    // `map_acpi_regions` used). ADR-021: typed BootError propagation from
    // the interrupts subsystem (APIC init, IST stack alloc, APIC
    // calibration).
    unsafe { cambios_core::interrupts::init_hardware_interrupts(100, rsdp_phys) }?;
    println!("✓ APIC-driven scheduling active");
    Ok(())
}

/// The boot CPU's last boot work on x86_64 and aarch64, once its interrupt
/// controller is up: AP bring-up, task distribution, the hand-off, then the
/// idle loop. On x86_64 it runs on the boot CPU's idle stack; aarch64
/// switches in `microkernel_loop`, before its first interrupt enable.
fn boot_tail() -> ! {
    // ================================================================
    // Start Application Processors (SMP)
    // ================================================================
    #[cfg(target_arch = "x86_64")]
    println!(
        "PAT (BSP) = {:#018x}; APs inherit it",
        cambios_core::arch::x86_64::percpu::bsp_pat()
    );
    println!("Starting application processors...");
    // SAFETY: All BSP subsystems initialized (GDT, IDT, APIC, scheduler, heap).
    // APs will load the shared IDT, initialize their own GDT/TSS, APIC, and percpu.
    unsafe { start_application_processors(); }

    // Distribute tasks across CPUs now that APs are online with schedulers
    distribute_tasks_to_aps();

    // Pre-set PerCpu.kernel_rsp0 for the first user task that will be dispatched
    // on this CPU. SYSCALL entry (syscall_entry) reads gs:[24] to switch to the
    // kernel stack. Without this, kernel_rsp0 stays 0 until the first timer-driven
    // context switch calls set_kernel_stack — but the user task may issue a SYSCALL
    // before then (e.g., if the timer ISR dispatches it and it runs immediately).
    #[cfg(target_arch = "x86_64")]
    {
        let guard = PER_CPU_SCHEDULER[0].lock();
        if let Some(sched) = guard.as_ref() {
            // Find the first Ready task with a non-zero kernel_stack_top
            for slot in 1..cambios_core::MAX_TASKS as u32 {
                if let Some(task) = sched.get_task_pub(TaskId::new(slot, cambios_core::task_generation(slot))) {
                    if task.kernel_stack_top != 0 {
                        // SAFETY: BSP percpu is initialized, interrupts may be
                        // enabled but we're the only code path accessing kernel_rsp0
                        // before the first context switch.
                        unsafe {
                            cambios_core::arch::x86_64::gdt::set_kernel_stack(task.kernel_stack_top);
                        }
                        break;
                    }
                }
            }
        }
    }

    // Boot work is complete; from here the timer may switch tasks. Until
    // this call the ISRs only account ticks (the boot context is the idle
    // task and must not be overtaken mid PCI scan / AP bring-up).
    cambios_core::boot_handoff();

    // Enter idle loop — all scheduling is now interrupt-driven
    microkernel_loop();
}

// ============================================================================
// RISC-V kmain — separate entry from kmain() above (which expects Limine).
//
// `_start` (in src/arch/riscv64/entry.rs) calls this with the hart id
// and DTB physical address that OpenSBI passed in registers a0/a1.
// ============================================================================

/// RISC-V boot entry called from `_start` (arch/riscv64/entry.rs).
///
/// Receives `hart_id` (a0) and `dtb_phys` (a1) from OpenSBI.
///
/// By the time we get here, the boot trampoline has already enabled
/// Sv48 paging with:
///   - identity map 0..512 GiB (low half, `L3[0]`)
///   - HHDM at 0xffff_8000_0000_0000 (`L3[256]`, same L2 as identity)
///   - higher-half kernel at 0xffffffff80000000 (`L3[511]`, `L2[510]`)
///
/// So we are running at the higher-half VMA, UART MMIO is reachable
/// both via identity (low) and via HHDM, and taking `&` of any static
/// gives a higher-half virtual address. The kernel's portable code
/// assumes exactly this layout.
///
/// This is the single continuation point for the RISC-V boot path:
/// DTB parse → frame allocator → kernel heap → object tables →
/// per-hart data → trap vector → SBI timer → PLIC → virtio-mmio
/// discovery → scheduler → SMP wakeup → idle wfi. Everything lands
/// here first.
#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kmain_riscv64(hart_id: u64, dtb_phys: u64) -> ! {
    // HHDM offset set by the Sv48 boot trampoline in entry.rs. This
    // must match the `HHDM_OFFSET` constant there (and the L3[256]
    // index the boot table uses).
    cambios_core::set_hhdm_offset(cambios_core::arch::riscv64::entry::HHDM_OFFSET);

    // Bring up serial BEFORE boot::riscv::populate so any diagnostic
    // prints inside the DTB walker (warnings, overflow markers) land
    // on the console. SERIAL1 reaches NS16550 through HHDM now that
    // paging is on and HHDM_OFFSET is set.
    //
    // SAFETY: Called once as the first init step on this hart. No
    // other code accesses SERIAL1 yet.
    unsafe { cambios_core::io::init(); }

    // SAFETY: First-time install of BootInfo from the riscv boot
    // adapter. Walks the DTB OpenSBI handed us and populates memory
    // regions + reservations.
    unsafe { cambios_core::boot::riscv::populate(dtb_phys); }

    println!("=== CambiOS Microkernel [v0.3.0] (RISC-V) ===");
    println!(
        "Booted via OpenSBI on hart {}, DTB @ {:#x}",
        hart_id, dtb_phys
    );
    println!("Sv48 paging: kernel @ higher-half, HHDM @ {:#x}",
        cambios_core::arch::riscv64::entry::HHDM_OFFSET);

    // Quick sanity check that we're really at the higher-half VMA.
    // `kmain_riscv64 as u64` gives this function's virtual address; it
    // should start with 0xffffffff if paging + jump worked.
    let self_addr = kmain_riscv64 as *const () as u64;
    println!(
        "Self VA = {:#x} — higher-half: {}",
        self_addr,
        if (self_addr >> 32) == 0xffffffff { "OK" } else { "FAIL" }
    );

    println!();
    println!("Memory map from DTB:");
    for (i, region) in cambios_core::boot::info().memory_regions().iter().enumerate() {
        println!(
            "  [{}] {:#018x} - {:#018x} ({} KiB) {}",
            i,
            region.base,
            region.base + region.length,
            region.length / 1024,
            region.kind.as_str()
        );
    }
    println!();

    // Memory subsystem bring-up.
    init_kernel_heap();
    init_frame_allocator();

    // Capture the boot satp root as the canonical kernel page table, so
    // the (portable) scheduler substitutes it for kernel/idle tasks
    // (`Task::page_table_root == 0`) and the satp reload gate in arch::riscv64 fires
    // on a switch onto one. Without this, kernel_page_table_root() == 0, the gate's
    // `if page_table_root != 0` skips the reload, and a kernel/idle task
    // keeps the previous user satp loaded after that user process exits —
    // a use-after-free of a freed page-table root. Mirrors the x86_64
    // (CR3) / aarch64 (TTBR1) set_kernel_page_table_root wiring in kmain. BOOT_SATP
    // holds `(MODE << 60) | PPN`; set_kernel_page_table_root wants the root phys.
    let boot_satp = cambios_core::arch::riscv64::entry::BOOT_SATP
        .load(core::sync::atomic::Ordering::Acquire);
    cambios_core::set_kernel_page_table_root((boot_satp & ((1u64 << 44) - 1)) << 12);

    // Smoke-test: allocate a Box and verify the pointer + stored value.
    // Confirms the heap + allocator + paging are all wired correctly.
    {
        use alloc::boxed::Box;
        let boxed: Box<u64> = Box::new(0x00CA_B105_DEAD_BEEF_u64);
        let ptr = &*boxed as *const u64 as u64;
        println!("✓ Box::new: value {:#x} at vaddr {:#x}", *boxed, ptr);
        // Drop at end of scope returns memory to the allocator.
    }

    println!();
    println!("✓ Memory bring-up: Sv48 + higher-half + DTB + heap + Box::new OK.");

    // Kernel object tables + process table. Required by
    // `loader::build_process` (allocates a process slot for each
    // process it builds). The portable helpers already know how to bring
    // these up — kmain_riscv64 just needs to call them after the frame
    // allocator is live and before any user task spawns.
    init_kernel_object_tables();
    // ADR-007: the global audit ring. Missing from this sequence until
    // 2026-09-14 — audit-tail's attach failed typed (rc=-1) on every
    // riscv64 boot; parity with the x86_64 / aarch64 sequence.
    audit_init();

    // ADR-007 Divergence entry 7: tombstone for channel teardown.
    // Same posture as kmain — allocate before any user process can
    // revoke a channel.
    cambios_core::syscalls::dispatcher::init_tombstone();

    // Per-hart data via `tp`. The scheduler and any other portable
    // code that reaches through `tp` (audit drain, local_scheduler,
    // local_timer) depend on a valid PerCpu pointer; without this,
    // the first timer ISR's `scheduler::on_timer_isr` dereferences
    // stale OpenSBI-left garbage in `tp` and takes a load-access
    // fault.
    //
    // SAFETY: single-hart boot, paging is active, no prior per-hart
    // code has run.
    unsafe {
        cambios_core::arch::riscv64::percpu::init_bsp(hart_id);
        // The boot CPU can name itself from here on: spinlocks start
        // counting their holders (PREEMPT_DEPTH).
        cambios_core::preempt_depth_go_live();
    }

    // Trap vector + SBI timer.
    //
    // Install the S-mode trap vector so any trap lands on our
    // handler. Then read the platform timebase from BootInfo (DTB
    // /cpus/timebase-frequency) and arm the first 100 Hz timer tick.
    // Finally flip sstatus.SIE to let the timer actually preempt the
    // WFI loop below.
    //
    // SAFETY: boot::install has populated BootInfo; the kernel stack
    // is set up; we're single-hart during boot; interrupts are still
    // masked on entry (we explicitly enable them below).
    unsafe {
        cambios_core::arch::riscv64::trap::install();
    }

    if let Some(tb) = cambios_core::boot::info().timer_base_frequency_hz {
        println!(
            "✓ DTB /cpus/timebase-frequency = {} Hz (from DTB)",
            tb
        );
    } else {
        println!("⚠ DTB did not report timebase-frequency — timer init will fail");
    }

    // SAFETY: trap vector just installed.
    // ADR-021: typed BootError on missing timebase.
    let reload = unsafe { cambios_core::arch::riscv64::timer::init(100) }
        .unwrap_or_else(|err| cambios_core::boot::boot_failed(err));
    println!("✓ SBI timer armed at 100 Hz (reload = {} ticks)", reload);

    // PLIC driver: init from DTB-reported MMIO range, enable the
    // console UART source, and record its IRQ number so the trap
    // handler's inline RX diagnostic can match it.
    match cambios_core::boot::info().plic_mmio {
        Some((phys_base, size_bytes)) => {
            println!(
                "✓ DTB /soc/plic reg = {:#x}..{:#x} ({} KiB)",
                phys_base,
                phys_base + size_bytes,
                size_bytes / 1024,
            );
            // SAFETY: BootInfo was populated from the DTB; the PLIC
            // region is a real MMIO range and we're in single-hart
            // early boot with interrupts masked. `hart_id` is the id
            // the firmware entered this hart with.
            // ADR-021: typed BootError on implausible PLIC range.
            unsafe {
                cambios_core::arch::riscv64::plic::init(phys_base, size_bytes, hart_id)
                    .unwrap_or_else(|_| {
                        cambios_core::boot::boot_failed(
                            cambios_core::boot::BootError::PlicInitFailed,
                        )
                    });
            }
            println!(
                "✓ PLIC initialized (hart {} S-mode, threshold=0, SEIE set)",
                hart_id,
            );

            if let Some(irq) = cambios_core::boot::info().console_irq {
                // SAFETY: PLIC init has published MMIO base; enable is
                // idempotent; source range bounded by MAX_SOURCES.
                unsafe { cambios_core::arch::riscv64::plic::enable_irq(irq); }
                cambios_core::arch::riscv64::plic::set_console_irq(irq);
                // SAFETY: UART MMIO was mapped by io::init; IER write
                // is single-byte at a fixed offset.
                unsafe { cambios_core::io::enable_console_rx_irq(); }
                println!(
                    "✓ Console IRQ {} armed (DTB /soc/serial/interrupts); \
                     NS16550 IER.ERBFI set",
                    irq,
                );
            } else {
                println!("⚠ DTB did not report /soc/serial/interrupts — \
                    no console RX IRQ");
            }
        }
        None => {
            println!("⚠ DTB did not report /soc/plic — skipping PLIC init, \
                sie.SEIE stays clear");
        }
    }

    // Virtio-mmio discovery. DTB populated BootInfo with every
    // `/soc/virtio_mmio@*` region; we now probe each one for
    // magic/version/device-id and synthesize a PCI-shaped entry in
    // the global device table so the unchanged `SYS_DEVICE_INFO`
    // syscall surfaces them to user-space drivers. Empty QEMU slots
    // (DeviceID == 0) silently drop out — see `pci::register_virtio_mmio`.
    //
    // SAFETY: HHDM is live, BootInfo is installed, no user task is
    // running yet, no other writer touches the pci table.
    {
        let mut registered = 0usize;
        for region in cambios_core::boot::info().virtio_mmio_devices() {
            // SAFETY: per-region invocation of the same precondition
            // asserted for the loop above; each `region` was supplied
            // by the boot-info adapter from the DTB-published list.
            unsafe {
                if cambios_core::pci::register_virtio_mmio(region.phys_base, region.size) {
                    registered += 1;
                }
            }
        }
        println!(
            "✓ Virtio-MMIO: {} device(s) registered (DTB advertised {})",
            registered,
            cambios_core::boot::info().virtio_mmio_devices().count(),
        );
        for i in 0..cambios_core::pci::device_count() {
            if let Some(dev) = cambios_core::pci::get_device(i) {
                println!(
                    "  virtio-mmio {:04x}:{:04x} BAR0={:#x} size={}",
                    dev.vendor_id,
                    dev.device_id,
                    dev.bars[0],
                    dev.bar_sizes[0],
                );
            }
        }
    }

    // Kernel subsystems that the portable load_boot_modules path
    // depends on. Same order as the x86_64/aarch64 call sequence in
    // the Limine boot path — ipc → identity → object store.
    // Without these, SignedBinaryVerifier rejects every module
    // because BOOTSTRAP_PRINCIPAL is still zero.
    ipc_init();
    bootstrap_identity_init();
    object_store_init();

    // Scheduler + Timer object install. The Scheduler's idle task
    // (Task 0) is implicitly the kmain flow we're running —
    // `Scheduler::init` marks it Running and current. The first
    // timer IRQ will fill in its `saved_sp`. scheduler_init_riscv64
    // also runs load_boot_modules against the fresh scheduler before
    // publishing it into PER_CPU_SCHEDULER[0].
    scheduler_init_riscv64();

    // Mark BSP online in the TLB-shootdown mask and probe the SBI
    // IPI extension (warn-only if absent — single-hart boots never
    // fire a cross-hart shootdown).
    cambios_core::arch::riscv64::tlb::mark_self_online(hart_id);
    let _ = cambios_core::arch::riscv64::tlb::probe_ipi_extension();

    // Interrupts first come on in the continuation, so the boot hart moves
    // onto its idle stack here and the rest of boot (AP bring-up, the
    // hand-off, the idle loop) runs on it (ADR-001 § Task Migration).
    bsp_enter_idle_stack(bsp_riscv64_on_idle_stack, 0);
}

/// The boot hart's continuation on its idle stack (riscv64): check the
/// stack against the one its scheduler recorded, enable interrupts, wake
/// the APs, hand off, idle. It never returns, so a typed error from the
/// check goes to `boot_failed` here (ADR-021).
#[cfg(target_arch = "riscv64")]
extern "C" fn bsp_riscv64_on_idle_stack(_arg: u64) -> ! {
    if let Err(err) = bsp_idle_stack_check() {
        cambios_core::boot::boot_failed(err);
    }

    // SAFETY: trap handler is live, per-hart state is initialized,
    // the timer is armed, the scheduler holds the idle task, and (if
    // the DTB reported them) PLIC + console IRQ are wired. Safe to
    // take interrupts now.
    unsafe {
        cambios_core::arch::riscv64::trap::enable_interrupts();
    }

    // Wake secondary harts via SBI HSM. Each AP runs `_ap_start` →
    // `kmain_riscv64_ap`, installs its own trap vector + timer +
    // scheduler, and signals AP_READY_COUNT. BSP blocks here until
    // every dispatched AP is online, so post-SMP init runs with the
    // full hart set available.
    // SAFETY: BSP per-hart state is fully initialized; SBI is ready;
    // any wakeup error is reported and continues.
    unsafe { start_application_processors(); }

    println!();
    println!("✓ SMP live + signed boot modules registered from initrd.");
    println!("Each hart runs its own scheduler + timer; init (PID 1) spawns the");
    println!("manifest's service wave. Cross-hart TLB shootdowns fire");
    println!("organically from the loader path — every process exit unmaps its ELF");
    println!("segments + user stack, each unmap_page broadcasts the SBI IPI.");
    println!("Console RX still routed: press a key → '[R-3 RX] 0xNN'.");
    println!();

    // Boot work is complete; from here the timer may switch tasks (the
    // ISRs only account ticks until this call — see `boot_handoff`).
    cambios_core::boot_handoff();

    // Idle loop: wfi parks the hart until the next interrupt. This
    // is the body of Task 0 (idle). When the scheduler preempts to
    // another task, the trap vector's `mv sp, a0 ; sret` swaps out
    // this stack; we resume here when the scheduler picks idle again.
    loop {
        // ADR-034 §3: reclaim exited tasks' page-table roots + kernel stacks
        // from this hart's deferred-reclaim queue, in normal context.
        cambios_core::reaper::drain_local();
        // SAFETY: wfi is always legal in S-mode. On a hart with SIE
        // set, it blocks until the next interrupt (timer or external)
        // fires, at which point control re-enters the trap vector.
        unsafe { core::arch::asm!("wfi", options(nostack, nomem, preserves_flags)); }
    }
}

// ============================================================================
// RISC-V scheduler integration + kernel ping task
// ============================================================================

/// Create the Scheduler + Timer and install them in `PER_CPU[0]`.
///
/// Mirrors the x86_64 / AArch64 `scheduler_init`: builds the scheduler,
/// runs `load_boot_modules` against it (signed ELFs delivered via the
/// initrd path — see `src/boot/initrd.rs` + `src/boot/riscv.rs`
/// `/chosen` walker), then installs it into `PER_CPU_SCHEDULER[0]`.
#[cfg(target_arch = "riscv64")]
fn scheduler_init_riscv64() {
    // The idle task is this boot context; it moves onto its idle stack
    // before this hart's first interrupt enable (`bsp_enter_idle_stack`).
    let idle_stack = allocate_idle_stack(0)
        .unwrap_or_else(|e| cambios_core::boot::boot_failed(e));
    let mut scheduler = Scheduler::new_boxed();
    // CPU 0: the slot of `PER_CPU_SCHEDULER` it is installed in below.
    if let Err(e) = scheduler.init(idle_stack, 0) {
        println!("✗ Scheduler init failed: {:?}", e);
        cambios_core::halt();
    }
    // Register idle task (slot 0) in the global task→CPU map.
    cambios_core::set_task_cpu(0, 0);

    // Load signed boot modules from the initrd (BootInfo.modules).
    // `load_boot_modules` is arch-independent: same SignedBinaryVerifier,
    // same registry + manifest transcription + create-init wiring as
    // x86_64 / aarch64, including the fatal invalid-manifest path.
    if let Err(e) = load_boot_modules(&mut scheduler) {
        cambios_core::boot::error::boot_failed(e);
    }

    // Register every freshly-loaded task in the global task→CPU map
    // (everything on hart 0 for now; later passes migrate).
    for slot in 0..cambios_core::MAX_TASKS as u32 {
        if scheduler.get_task_pub(TaskId::new(slot, cambios_core::task_generation(slot))).is_some() {
            cambios_core::set_task_cpu(slot, 0);
        }
    }

    *PER_CPU_SCHEDULER[0].lock() = Some(scheduler);

    let mut timer = match Timer::new(TimerConfig::HZ_100) {
        Ok(t) => t,
        Err(e) => {
            println!("✗ Timer creation failed: {}", e);
            cambios_core::halt();
        }
    };
    if let Err(e) = timer.init() {
        println!("✗ Timer init failed: {}", e);
        cambios_core::halt();
    }
    *PER_CPU_TIMER[0].lock() = Some(timer);

    println!("✓ Scheduler + Timer installed on hart 0 (idle task = kmain idle loop)");
}

/// RISC-V AP entry (called from `_ap_start` after paging is enabled
/// and sp is in higher-half). Per-hart init mirrors the BSP flow:
/// percpu tp, trap vector, SBI timer, PER_CPU scheduler + Timer,
/// signal BSP, enable SIE, drop into idle wfi. No work is scheduled
/// on APs yet — the bring-up milestone is that the hart comes online
/// cleanly; user-space services will distribute load.
#[cfg(target_arch = "riscv64")]
#[unsafe(no_mangle)]
unsafe extern "C" fn kmain_riscv64_ap(cpu_index: u64, hart_id: u64) -> ! {
    let cpu_idx = cpu_index as usize;

    // Per-AP bring-up: each step below runs exactly once per hart, in
    // this order. The BSP has already initialized shared hardware (PLIC,
    // frame allocator, process table, heap); each unsafe call sets up
    // only this hart's private state (tp, stvec, sie.STIE). SBI HSM
    // starts the hart in S-mode with sstatus.SIE = 0, so interrupts are
    // masked throughout.

    // Step 1: per-hart data (writes tp + clears sscratch).
    // SAFETY: `init_ap` requires one call per AP, on that AP, with a
    // unique `cpu_index` in 1..MAX_CPUS. `start_application_processors`
    // hands each hart a distinct index counting up from 1 and stops
    // below MAX_AP_BOOT_STACKS (8); this is the hart's entry point.
    unsafe {
        cambios_core::arch::riscv64::percpu::init_ap(cpu_idx, hart_id);
    }

    // Step 2: trap vector (per-hart stvec).
    // SAFETY: `trap::install` requires SIE = 0 and coherent per-hart
    // state before interrupts are enabled: SIE is 0 (SBI HSM entry), tp
    // was set by step 1, and sp is this hart's boot stack from `_ap_start`.
    unsafe {
        cambios_core::arch::riscv64::trap::install();
    }

    // Step 3: SBI timer — reads BootInfo for timebase, enables
    // sie.STIE, arms first tick.
    // SAFETY: `timer::init` requires `boot::install` to have run (the BSP
    // ran it before starting any hart), SIE = 0, and one call per hart
    // after its trap vector is installed (step 2).
    let _reload = unsafe { cambios_core::arch::riscv64::timer::init(100) };

    // Step 4: per-hart Timer. `local_timer()` indexes PER_CPU_TIMER by
    // `current_percpu().cpu_id()`, which we just set in init_ap.
    match Timer::new(TimerConfig::HZ_100) {
        Ok(mut timer) => {
            let _ = timer.init();
            *PER_CPU_TIMER[cpu_idx].lock() = Some(timer);
        }
        Err(e) => println!(
            "⚠ AP cpu_idx={} hart={}: Timer::new failed: {}",
            cpu_idx, hart_id, e,
        ),
    }

    // Step 5: this hart's Scheduler (with idle task) on its idle stack, the
    // move onto that stack, the check, then the TLB-shootdown online mark,
    // the ready signal, the first interrupt enable and the idle loop
    // (`ap_on_idle_stack`). The scheduler sits with just its idle task
    // until task migration fills it.
    ap_enter_idle_stack(cpu_idx)
}

// ============================================================================
// Kernel heap initialization from Limine memory map
// ============================================================================

/// SCAFFOLDING: kernel heap size (4 MiB).
/// Why: sufficient for current kernel-level Box/Vec allocations; conscious upper
///      bound that makes memory accounting easy during early development.
/// Replace when: Phase 3 channels + audit ring buffers + larger capability tables
///      pressure this. First OOM in `Box::new()` is the signal. See docs/ASSUMPTIONS.md.
const KERNEL_HEAP_SIZE: u64 = 4 * 1024 * 1024;

/// Actual physical base chosen by init_kernel_heap(). Used by init_frame_allocator()
/// to reserve the correct region regardless of where RAM starts (x86: 0x200000,
/// AArch64 QEMU virt: somewhere above 0x4000_0000).
static KERNEL_HEAP_PHYS_BASE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Initialize the kernel heap allocator from the kernel-owned BootInfo
/// memory map (populated by `boot::limine::populate` at early boot).
///
/// Finds a large Usable physical region, converts it to a virtual address via
/// the HHDM offset, and hands it to the global allocator.
fn init_kernel_heap() {
    use cambios_core::boot::MemoryRegionKind;

    let info = cambios_core::boot::info();
    let hhdm_offset = info.hhdm_offset;

    // Find the largest Usable region that can hold our heap
    let mut best: Option<(u64, u64)> = None; // (base, length)
    for region in info.memory_regions() {
        if region.kind == MemoryRegionKind::Usable && region.length >= KERNEL_HEAP_SIZE {
            match best {
                Some((_, best_len)) if region.length <= best_len => {}
                _ => best = Some((region.base, region.length)),
            }
        }
    }

    let (phys_base, region_len) = match best {
        Some(pair) => pair,
        None => {
            println!("✗ No usable memory region large enough for kernel heap — halting");
            cambios_core::halt();
        }
    };
    // On boot protocols that deliver "full RAM as one Usable region +
    // overlay reservations" (the RISC-V DTB path), the chosen Usable
    // region can start inside OpenSBI / kernel-image / DTB territory.
    // Advance `phys_base` past any non-Usable region that *starts
    // within* our chosen span.
    //
    // Limine-populated BootInfo has non-overlapping Usable/non-Usable
    // regions, so this loop is a no-op in practice on x86/AArch64.
    let mut phys_base = phys_base;
    let mut region_len = region_len;
    loop {
        // Pick the *lowest-base* overlay inside our current span. Iterating
        // in array order would incorrectly skip past overlays near the end
        // of the span before handling the one at the start, collapsing the
        // big middle gap.
        let overlap = info
            .memory_regions()
            .iter()
            .filter(|r| {
                r.kind != MemoryRegionKind::Usable
                    && r.base >= phys_base
                    && r.base < phys_base + region_len
            })
            .min_by_key(|r| r.base);
        match overlap {
            Some(r) => {
                // Two cases:
                //  (a) overlay starts at phys_base → advance past its tail
                //  (b) overlay starts *after* phys_base → we have a usable
                //      gap before it. If that gap is big enough, clamp
                //      region_len to it and stop.
                if r.base > phys_base {
                    let gap = r.base - phys_base;
                    if gap >= KERNEL_HEAP_SIZE {
                        region_len = gap;
                        break;
                    }
                    // Gap too small — keep searching past the overlay.
                }
                let new_base = r.base + r.length;
                if new_base >= phys_base + region_len {
                    // Overlay runs off the end of our span — nothing left.
                    region_len = 0;
                    break;
                }
                region_len = (phys_base + region_len) - new_base;
                phys_base = new_base;
            }
            None => break,
        }
    }
    // 2 MiB alignment keeps things tidy for future large-page heap extension.
    let align: u64 = 0x20_0000;
    let aligned_base = (phys_base + align - 1) & !(align - 1);
    region_len = region_len.saturating_sub(aligned_base - phys_base);
    let phys_base = aligned_base;

    // Skip first 1MB of region to avoid any low-memory conflicts
    let safe_offset: u64 = 0x200000_u64.saturating_sub(phys_base);
    let phys_base = phys_base + safe_offset;
    let region_len = region_len - safe_offset;

    if region_len < KERNEL_HEAP_SIZE {
        println!(
            "✗ Largest usable region too small after skipping low memory \
             ({:#x} < {:#x}) — halting",
            region_len, KERNEL_HEAP_SIZE,
        );
        cambios_core::halt();
    }

    // Use only what we need from this region
    let heap_size = KERNEL_HEAP_SIZE as usize;
    let virt_base = phys_base as usize + hhdm_offset as usize;

    // Record the actual physical base so init_frame_allocator() can reserve it
    KERNEL_HEAP_PHYS_BASE.store(phys_base, core::sync::atomic::Ordering::Release);

    // SAFETY: virt_base is a valid writable address in the HHDM region, covering
    // heap_size bytes of usable physical memory reported by Limine. Called once.
    unsafe {
        cambios_core::KERNEL_HEAP.init(virt_base, heap_size);
    }

    let (used, free) = cambios_core::KERNEL_HEAP.stats();
    println!(
        "✓ Kernel heap: {} KB at virt {:#x} (phys {:#x}, region {} KB)",
        heap_size / 1024,
        virt_base,
        phys_base,
        region_len / 1024,
    );
    let _ = (used, free); // suppress unused warning in release
}

/// Initialize the physical frame allocator from the BootInfo memory map.
///
/// Marks all Usable regions as available, then reserves the kernel heap
/// and process heap regions so they can't be double-allocated.
fn init_frame_allocator() {
    use cambios_core::boot::MemoryRegionKind;
    use cambios_core::FRAME_ALLOCATOR;
    use cambios_core::memory::frame_allocator::PAGE_SIZE;

    let info = cambios_core::boot::info();

    let mut fa = FRAME_ALLOCATOR.lock();

    // Pass 1: Add all Usable regions
    for region in info.memory_regions() {
        if region.kind == MemoryRegionKind::Usable {
            fa.add_region(region.base, region.length);
        }
    }

    // Pass 2: Reserve regions we're already using
    // - First 1 MB: x86 real-mode/BIOS area (not applicable on AArch64)
    #[cfg(target_arch = "x86_64")]
    fa.reserve_region(0, 0x100000);
    // - Kernel heap (base was chosen dynamically by init_kernel_heap)
    let heap_phys = KERNEL_HEAP_PHYS_BASE.load(core::sync::atomic::Ordering::Acquire);
    fa.reserve_region(heap_phys, KERNEL_HEAP_SIZE);

    // RISC-V (and any future boot adapter using the "full RAM as one
    // Usable region + overlay reservations" model): iterate non-Usable
    // regions and reserve them explicitly. Limine-populated BootInfo
    // already has non-overlapping Usable/non-Usable regions, so this
    // pass is a no-op on x86/AArch64 in practice — but making it
    // portable keeps init_frame_allocator protocol-agnostic.
    //
    // ExecutableAndModules = kernel image / boot modules. Reserved =
    // DTB / hardware MMIO. BootloaderReclaimable = OpenSBI / Limine
    // itself. All must stay off-limits to the frame allocator.
    for region in info.memory_regions() {
        match region.kind {
            MemoryRegionKind::ExecutableAndModules
            | MemoryRegionKind::Reserved
            | MemoryRegionKind::BootloaderReclaimable
            | MemoryRegionKind::AcpiReclaimable
            | MemoryRegionKind::AcpiNvs
            | MemoryRegionKind::BadMemory
            | MemoryRegionKind::Framebuffer => {
                fa.reserve_region(region.base, region.length);
            }
            MemoryRegionKind::Usable | MemoryRegionKind::Unknown(_) => {}
        }
    }
    //
    // ADR-008: per-process heaps are no longer pre-reserved as a
    // fixed slab at PROCESS_HEAP_BASE. Instead, each process
    // allocates its heap on demand via `FrameAllocator::allocate_contiguous`
    // in `ProcessDescriptor::new`, and reclaims it via `free_contiguous`
    // in `ProcessTable::destroy_process` during `handle_exit`. No
    // pre-reservation call is needed here.

    fa.finalize();

    println!(
        "✓ Frame allocator: {} free frames ({} MB of {} MB tracked)",
        fa.free_count(),
        fa.free_count() * PAGE_SIZE as usize / (1024 * 1024),
        fa.total_count() * PAGE_SIZE as usize / (1024 * 1024),
    );
}

/// ADR-008: compute `num_slots` from the active tier policy and the
/// available memory figure, allocate the kernel object table region
/// from the frame allocator, and install the slice-backed
/// `ProcessTable` and `CapabilityManager` into their globals.
///
/// After this runs, `PROCESS_TABLE` and `CAPABILITY_MANAGER` are set
/// and hold no process. Slot 0 of the process table is reserved
/// (`ProcessId::KERNEL_CONTEXT`); the first process in either table is
/// init, in slot 1.
fn init_kernel_object_tables() {
    use cambios_core::config;
    use cambios_core::ipc::capability::CapabilityManager;
    use cambios_core::memory::frame_allocator::PAGE_SIZE;
    use cambios_core::memory::object_table;
    use cambios_core::process::ProcessTable;
    use cambios_core::{
        CAPABILITY_MANAGER, CHANNEL_MANAGER, CLUSTER_MANAGER, FRAME_ALLOCATOR, PROCESS_TABLE,
    };

    // Available memory figure: the *free* frame count at this point
    // in boot, times the page size. This is what's actually allocatable
    // (after USABLE regions added, reserved regions subtracted, kernel
    // heap carved out).
    //
    // We use free_count, NOT total_count, because the object table
    // region must be allocated from the pool that remains — and
    // allocate_contiguous needs a physically contiguous run that
    // fits within the free pool.
    let (available_memory_bytes, free_frames) = {
        let fa = FRAME_ALLOCATOR.lock();
        (fa.free_count() as u64 * PAGE_SIZE, fa.free_count())
    };

    // Compute num_slots and the binding constraint from the active
    // tier policy. Purely functional — no side effects.
    let mut num_slots = config::init_num_slots(available_memory_bytes);
    let binding = config::binding_constraint_for(
        &config::ACTIVE_POLICY,
        available_memory_bytes,
    );

    // Safety cap: the region must be allocatable as a contiguous
    // physical run from the frame allocator. If the policy-derived
    // num_slots would produce a region larger than half the free
    // frames (heuristic: we need room for process heaps + other
    // allocations too), reduce num_slots until it fits. This is
    // the "contiguous run" constraint that the tier policy's budget
    // ceiling doesn't know about.
    let max_region_frames = free_frames / 2; // leave at least half for process heaps
    loop {
        let needed_frames = (object_table::region_bytes_for(num_slots) / PAGE_SIZE) as usize;
        if needed_frames <= max_region_frames || num_slots <= config::ACTIVE_POLICY.min_slots as usize {
            break;
        }
        num_slots /= 2;
    }
    // Re-store the capped num_slots so downstream reads see the final value.
    config::init_num_slots_override(num_slots);

    // Allocate the contiguous region from the frame allocator and
    // carve out the two page-aligned subregions.
    let hhdm = cambios_core::hhdm_offset();
    let table = {
        let mut fa = FRAME_ALLOCATOR.lock();
        match object_table::init(&mut fa, num_slots, hhdm, binding) {
            Ok(t) => t,
            Err(e) => {
                println!("✗ Kernel object table allocation failed: {:?}", e);
                println!("  tier = {}, num_slots = {}, binding = {}",
                    config::ACTIVE_TIER_NAME,
                    num_slots,
                    binding.as_str(),
                );
                cambios_core::halt();
            }
        }
    };

    // Operator-visible boot log line — per ADR-008 § Migration Path
    // step 2a, this line documents the tier, slot count, region size,
    // and which constraint bound the computation. When `SLOT_OVERHEAD`
    // grows or workload pressure shifts, this line is the first place
    // to look.
    println!(
        "✓ Kernel object tables: {} slots × ({} + {}) bytes = {} KiB, \
         tier={}, binding={}, phys={:#x}",
        table.num_slots,
        core::mem::size_of::<cambios_core::process::ProcessDescriptor>(),
        core::mem::size_of::<Option<cambios_core::ipc::capability::ProcessCapabilities>>(),
        table.region_bytes / 1024,
        config::ACTIVE_TIER_NAME,
        table.binding.as_str(),
        table.region_base_phys,
    );

    // Move the two slices into their respective globals. Both are
    // `Box<T>` wrappers around `&'static mut [...]` slices — the slot
    // storage lives in the object table region, only the small
    // header lands on the kernel heap.
    let process_table = match ProcessTable::from_object_slice(table.process_slots, hhdm) {
        Some(pt) => pt,
        None => {
            println!("✗ Failed to wrap ProcessTable around object table slice — halting");
            cambios_core::halt();
        }
    };
    let capability_manager = match CapabilityManager::from_object_slice(table.capability_slots) {
        Some(cm) => cm,
        None => {
            println!("✗ Failed to wrap CapabilityManager around object table slice — halting");
            cambios_core::halt();
        }
    };

    *PROCESS_TABLE.lock() = Some(process_table);
    *CAPABILITY_MANAGER.lock() = Some(capability_manager);

    // Initialize the cluster manager (lock position 5, ADR-027 § Architecture)
    // and the channel manager (lock position 6). In-place constructors:
    // `Box::new(X::new())` would materialize the 58–75 KiB managers on
    // the boot stack first — the riscv64 boot-rot root cause (2026-09-14;
    // Convention 4).
    match cambios_core::ipc::cluster::ClusterManager::new_boxed() {
        Some(cm) => *CLUSTER_MANAGER.lock() = Some(cm),
        None => {
            println!("✗ ClusterManager allocation failed — halting");
            cambios_core::halt();
        }
    }
    match cambios_core::ipc::channel::ChannelManager::new_boxed() {
        Some(chm) => *CHANNEL_MANAGER.lock() = Some(chm),
        None => {
            println!("✗ ChannelManager allocation failed — halting");
            cambios_core::halt();
        }
    }
}

/// ADR-007: allocate global audit ring buffer from the frame
/// allocator and initialize the per-CPU staging buffers.
///
/// Must be called after `init_frame_allocator()` and before any process
/// is created so early boot events are captured.
fn audit_init() {
    use cambios_core::audit::drain::AuditRing;
    use cambios_core::FRAME_ALLOCATOR;

    let hhdm = cambios_core::hhdm_offset();
    let ring = {
        let mut fa = FRAME_ALLOCATOR.lock();
        match AuditRing::init(&mut fa, hhdm) {
            Ok(r) => r,
            Err(e) => {
                println!("✗ Audit ring allocation failed: {:?}", e);
                println!("  Audit infrastructure disabled — events will be dropped");
                return;
            }
        }
    };

    let capacity = ring.capacity();
    let pages = ring.page_count();
    let ring_phys = ring.physical_base();
    *cambios_core::AUDIT_RING.lock() = Some(ring);

    println!("✓ Audit: initialized ({} pages, {} event slots, ring phys={:#x})",
        pages, capacity, ring_phys);
}

/// Map ACPI-related physical memory into the HHDM (x86_64 only).
///
/// With Limine base revision 3, only Usable, Bootloader-reclaimable,
/// Executable/modules, and Framebuffer regions are in the HHDM.
/// ACPI_RECLAIMABLE, ACPI_NVS, and RESERVED regions (where RSDP and
/// ACPI tables reside) are NOT mapped. We must explicitly map them
/// so `parse_acpi()` can read them via the standard `phys + hhdm` path.
#[cfg(target_arch = "x86_64")]
fn map_acpi_regions(rsdp_phys: u64) {
    use cambios_core::boot::MemoryRegionKind;
    use cambios_core::FRAME_ALLOCATOR;
    use cambios_core::memory::paging;
    use x86_64::structures::paging::PageTableFlags;

    let hhdm = cambios_core::hhdm_offset();
    // ACPI table regions are RAM: cacheable, read-only. Reserved regions
    // are memory the firmware declined to describe — on real machines
    // that includes device register windows (the Local APIC page at
    // 0xFEE00000 on the Dell Precision 3630), which must never be
    // reached through a cacheable mapping — so they are mapped
    // uncacheable, read-only. Drivers that own a page inside such a
    // region claim it writable through `paging::claim_mmio_page`.
    let acpi_flags = PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE;
    let reserved_flags = PageTableFlags::PRESENT
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;

    let mut fa_guard = FRAME_ALLOCATOR.lock();

    // SAFETY: Single-threaded boot, interrupts disabled, page table valid.
    let mut pt = unsafe { paging::active_page_table() };

    // Map the page containing the RSDP (often in BIOS RESERVED area, not in HHDM)
    if rsdp_phys != 0 {
        let page_phys = rsdp_phys & !0xFFF;
        let _ = paging::map_page(&mut pt, page_phys + hhdm, page_phys, reserved_flags, &mut fa_guard);
    }

    // Map all ACPI-related and small Reserved regions.
    // With Limine base revision 3, only Usable/Bootloader/Executable/Framebuffer
    // regions are in the HHDM. ACPI tables may be in AcpiReclaimable, AcpiNvs,
    // or Reserved regions (SeaBIOS puts ACPI tables in Reserved memory).
    // Map small Reserved regions (< 1 MB) to safely cover BIOS data and ACPI tables
    // without accidentally mapping huge MMIO ranges.
    /// TUNING: ceiling on Reserved-region size that still qualifies
    /// for HHDM remapping. 1 MiB covers typical BIOS/ACPI regions
    /// while excluding accidental huge MMIO ranges in the same
    /// memory-map classification. Replace when a platform appears
    /// with legitimate Reserved-kind ACPI data above 1 MiB.
    const MAX_RESERVED_MAP_SIZE: u64 = 1024 * 1024; // 1 MB
    let mut mapped_pages = 0usize;
    for region in cambios_core::boot::info().memory_regions() {
        let flags = match region.kind {
            MemoryRegionKind::AcpiReclaimable | MemoryRegionKind::AcpiNvs => acpi_flags,
            MemoryRegionKind::Reserved if region.length <= MAX_RESERVED_MAP_SIZE => reserved_flags,
            _ => continue,
        };
        let base = region.base & !0xFFF;
        let end = (region.base + region.length + 0xFFF) & !0xFFF;
        let page_count = ((end - base) / 4096) as usize;
        for i in 0..page_count {
            let phys = base + (i as u64) * 4096;
            // Ignore AlreadyMapped — page may overlap with an existing mapping
            let _ = paging::map_page(&mut pt, phys + hhdm, phys, flags, &mut fa_guard);
        }
        println!(
            "  {:#x}..{:#x} {} ({} pages, {})",
            base, end, region.kind.as_str(), page_count,
            if flags.contains(PageTableFlags::NO_CACHE) { "uncacheable" } else { "cacheable" }
        );
        mapped_pages += page_count;
    }

    println!("✓ ACPI regions mapped into HHDM ({} pages)", mapped_pages);
}

/// Initialize the task scheduler with tick-based preemption
///
/// Allocates real kernel stacks for each task and sets up initial SavedContext
/// frames so the timer ISR can dispatch them via iretq.
fn scheduler_init() {
    // Create and initialize scheduler — allocate directly on heap to avoid
    // large stack temporaries (Scheduler contains [Option<Task>; 32])
    // The idle task (Task 0) is this boot context. It moves onto its idle
    // stack before this CPU's first interrupt enable (`bsp_enter_idle_stack`);
    // its saved_sp starts at 0 and is written at the first switch away.
    let idle_stack = allocate_idle_stack(0)
        .unwrap_or_else(|e| cambios_core::boot::boot_failed(e));
    let mut scheduler = Scheduler::new_boxed();
    // CPU 0: the slot of `PER_CPU_SCHEDULER` the BSP installs it in.
    if let Err(e) = scheduler.init(idle_stack, 0) {
        println!("✗ Scheduler init failed: {:?}", e);
        cambios_core::halt();
    }

    // Load ELF binaries from Limine boot modules (filesystem-free loading).
    // A present-but-invalid boot manifest is the only fatal outcome
    // (ADR-018); per-module ELF failures stay print-and-continue.
    if let Err(e) = load_boot_modules(&mut scheduler) {
        cambios_core::boot::error::boot_failed(e);
    }

    // Register all initial tasks in the global task→CPU map (all on CPU 0)
    for slot in 0..cambios_core::MAX_TASKS as u32 {
        if scheduler.get_task_pub(TaskId::new(slot, cambios_core::task_generation(slot))).is_some() {
            cambios_core::set_task_cpu(slot, 0);
        }
    }

    // Store in per-CPU scheduler array (BSP = CPU 0, already heap-allocated)
    *PER_CPU_SCHEDULER[0].lock() = Some(scheduler);

    // Initialize timer (100 Hz = 10ms ticks)
    let mut timer = match Timer::new(TimerConfig::HZ_100) {
        Ok(t) => t,
        Err(e) => {
            println!("✗ Timer creation failed: {}", e);
            cambios_core::halt();
        }
    };

    if let Err(e) = timer.init() {
        println!("✗ Timer init failed: {}", e);
        cambios_core::halt();
    }

    *PER_CPU_TIMER[0].lock() = Some(timer);
}

// ============================================================================
// Task entry points and stack setup
// ============================================================================

/// Register send+receive capabilities for a user process on all endpoints.
///
/// Register the boot modules and create init (ADR-018).
///
/// Since migration step 9 the kernel starts no service itself. Every
/// module the bootloader handed over (limine.conf `module_path` lines;
/// the riscv64 initrd) is verified-signed only when it is spawned, and
/// is registered here by name so `SYS_SPAWN` can find its bytes. Two
/// modules are special: `manifest.bin` (data — ARCSIG-verified and
/// transcribed into the enforcement tables) and `init.elf` (created as
/// PID 1 after the scan). Both are required; either missing is a typed
/// boot failure, never a fallback.
fn load_boot_modules(scheduler: &mut Scheduler) -> Result<(), cambios_core::boot::error::BootError> {
    use cambios_core::boot::error::BootError;
    use cambios_core::loader::SignedBinaryVerifier;

    let info = cambios_core::boot::info();
    println!("Registering {} boot module(s)...", info.module_count());

    // Bootstrap public key = trust anchor for every signed artifact:
    // the manifest blob here, init's ELF in create_init_process, every
    // service ELF at spawn.
    let bootstrap = BOOTSTRAP_PRINCIPAL.load();
    let verifier = SignedBinaryVerifier::with_key(*bootstrap.current_key_bytes());

    // The manifest arm below stashes the transcribed blob's module
    // bytes to `manifest::retain_blob` (init and the policy service
    // need them mapped at MANIFEST_USER_VADDR — a DIFFERENT buffer
    // from init's own ELF); the init arm stashes init's ELF bytes.
    // Conflating the two was the first-boot bug of step 7; retaining
    // the blob inside the manifest module keeps it unrepresentable here.
    let mut manifest_transcribed = false;
    let mut init_module: Option<(*const u8, usize)> = None;

    // Pass 1: the manifest + init modules, before any service module.
    // The manifest is data, not an ELF. Verify its ARCSIG trailer
    // against the bootstrap key and transcribe its security sections
    // into the write-once enforcement tables (endpoint reservations +
    // spawn grants + spawn authority). A present-but-invalid manifest
    // aborts boot via the typed error path — booting permissively on
    // corrupt security configuration would be the vulnerability.
    for module in info.modules() {
        let size = module.size;
        let addr = module.phys_addr as *const u8;
        let short_name = module.name_bytes();
        if size == 0 {
            continue;
        }
        if short_name == cambios_manifest::MANIFEST_MODULE_NAME.as_bytes() {
            // SAFETY: Limine loaded this module and provides a valid
            // address + size, accessible via the HHDM; read-only slice
            // for the duration of transcription.
            let binary = unsafe { core::slice::from_raw_parts(addr, size as usize) };
            let (spawn_rows, reservations) = cambios_core::manifest::transcribe_manifest_module(
                binary,
                bootstrap.current_key_bytes(),
            )?;
            println!(
                "  ✓ Boot manifest transcribed: {} spawn row(s), {} reserved endpoint(s)",
                spawn_rows, reservations
            );
            // Retain (and realign once if the boot adapter packed it
            // mid-page) so init and the policy service can be handed
            // the same signed bytes at MANIFEST_USER_VADDR.
            {
                let mut fa_guard = cambios_core::FRAME_ALLOCATOR.lock();
                cambios_core::manifest::retain_blob(binary, &mut fa_guard)?;
            }
            manifest_transcribed = true;
        } else if short_name == cambios_manifest::INIT_MODULE_NAME.as_bytes() {
            BOOT_MODULE_REGISTRY
                .lock()
                .register(short_name, addr, size as usize);
            init_module = Some((addr, size as usize));
            println!("  ✓ Registered init (created after the module loop)");
        }
    }

    // Pass 2: register every other ELF module spawn-only. Nothing is
    // loaded as a process here — init spawns the manifest's boot wave
    // in dependency order, and CreateProcess holders spawn on-demand
    // entries (apps) later; handle_spawn binds each row's derived AID
    // and installs exactly its grants. A module the manifest does not
    // declare is registered but unspawnable (typed reject at spawn).
    let mut registered = 0u32;
    for (i, module) in info.modules().enumerate() {
        let size = module.size;
        let addr = module.phys_addr as *const u8;
        let short_name = module.name_bytes();

        let name_str = core::str::from_utf8(short_name).unwrap_or("<invalid utf8>");
        println!("  Module {}: {} ({} bytes at {:#x})", i, name_str, size, addr as u64);

        if size == 0 {
            println!("    ✗ Skipped (empty module)");
            continue;
        }

        // Handled in pass 1.
        if short_name == cambios_manifest::MANIFEST_MODULE_NAME.as_bytes()
            || short_name == cambios_manifest::INIT_MODULE_NAME.as_bytes()
        {
            println!("    ✓ (pass 1)");
            continue;
        }

        // SAFETY: the bootloader loaded this module into memory and
        // provides a valid address and size, accessible via the HHDM;
        // read-only slice for the duration of the magic check.
        let binary = unsafe { core::slice::from_raw_parts(addr, size as usize) };

        // Check for ELF magic before registering
        if binary.len() < 4 || &binary[0..4] != b"\x7fELF" {
            println!("    ✗ Skipped (not an ELF binary)");
            continue;
        }

        BOOT_MODULE_REGISTRY
            .lock()
            .register(short_name, addr, size as usize);
        registered += 1;
        println!("    ✓ Registered (spawned per manifest)");
    }
    println!("✓ {} module(s) registered; nothing auto-started — init spawns per manifest", registered);

    // Create init as PID 1. Runs while the caller still exclusively
    // borrows the BSP scheduler, so init cannot be scheduled before its
    // blob mapping, grants, and identity are installed. Policy
    // identification + enforcement enablement happen in handle_spawn
    // when init spawns policy-service (the pre-enforcement window
    // covers the gap: until the policy service exists, init is the
    // only user task and there is no one to ask).
    match (manifest_transcribed, init_module) {
        (true, Some(init)) => {
            create_init_process(init, &verifier, scheduler)?;
        }
        (true, None) => {
            println!("✗ Boot manifest transcribed but no '{}' boot module",
                cambios_manifest::INIT_MODULE_NAME);
            return Err(BootError::InitModuleMissing);
        }
        (false, _) => {
            println!("✗ No '{}' boot module — nothing describes what to run",
                cambios_manifest::MANIFEST_MODULE_NAME);
            return Err(BootError::ManifestModuleMissing);
        }
    }

    // NEXT_PROCESS_ID removed — process table allocates slots
    // internally via linear scan with generation stamping.
    Ok(())
}

/// Create init as PID 1 (ADR-018 § 6 step 4): verify + load its
/// signed ELF, map the manifest blob read-only into its address space
/// at `MANIFEST_USER_VADDR`, install its narrow capability set
/// (receive on its manifest-declared endpoint + `CreateProcess` —
/// nothing else), bind its manifest-declared AID, and record its
/// identity for `handle_spawn`'s manifest branch.
///
/// Called from `load_boot_modules` while the BSP scheduler is still
/// exclusively borrowed — init becomes schedulable here but cannot
/// run until boot releases the scheduler, so every step below lands
/// before init's first instruction.
///
/// `init_elf` is init's own signed ELF (loaded as the process image).
/// The manifest blob mapped into init is the one `retain_blob`
/// recorded in the module loop — a different module buffer;
/// conflating the two was the first-boot bug, and keeping the blob
/// out of this signature is what prevents it recurring.
fn create_init_process(
    init_elf: (*const u8, usize),
    verifier: &cambios_core::loader::SignedBinaryVerifier,
    scheduler: &mut Scheduler,
) -> Result<(), cambios_core::boot::error::BootError> {
    let (init_addr, init_size) = init_elf;
    use cambios_core::boot::error::BootError;
    use cambios_core::ipc::capability::CapabilityKind;
    use cambios_core::ipc::{CapabilityRights, EndpointId, Principal};
    use cambios_core::{loader, FRAME_ALLOCATOR};

    // Transcription captured the header's AID + endpoint; absent here
    // means the caller's manifest_transcribed bookkeeping broke.
    let identity = match cambios_core::manifest::init_identity() {
        Some(id) => id,
        None => {
            println!("✗ init identity not captured at transcription");
            return Err(BootError::InitCreationFailed);
        }
    };

    // SAFETY: init_addr/init_size come from the boot-module loop,
    // which received them from the boot protocol; the module memory is
    // EXECUTABLE_AND_MODULES, valid for the kernel's lifetime via the
    // HHDM, and read-only for the duration of ELF loading.
    let binary = unsafe { core::slice::from_raw_parts(init_addr, init_size) };

    // Load init in the loader's three steps, the same three `handle_spawn`
    // takes: verify, build, place. Its task is placed `Created` and
    // admitted further down, once it has its identity.
    let verified = match loader::verify_image(binary, verifier) {
        Ok(v) => v,
        Err(e) => {
            println!("✗ init ELF verification failed: {}", e);
            return Err(BootError::InitCreationFailed);
        }
    };

    // Build: PROCESS_TABLE(7) → FRAME_ALLOCATOR(8), under the scheduler
    // the caller holds exclusively (boot is single-threaded; the nesting
    // is downward).
    let built = {
        let mut pt_guard = PROCESS_TABLE.lock();
        let mut fa_guard = FRAME_ALLOCATOR.lock();
        let pt = match pt_guard.as_mut() {
            Some(pt) => pt,
            None => {
                println!("✗ ProcessTable not initialized for init creation");
                return Err(BootError::InitCreationFailed);
            }
        };
        let built = match loader::build_process(&verified, pt, &mut fa_guard) {
            Ok(b) => b,
            Err(e) => {
                println!("✗ init ELF load failed: {}", e);
                return Err(BootError::InitCreationFailed);
            }
        };

        // Map the manifest blob read-only at the fixed contract address.
        // `retain_blob` (module loop) already realigned it if the boot
        // adapter packed it mid-page; the policy service receives the
        // same mapping at every spawn, from the same retained pages.
        //
        // SAFETY: the root is the one `build_process` just created for a
        // process that has no task yet, so nothing can run on it and no
        // other reference to it exists; `fa_guard` is the held
        // FRAME_ALLOCATOR.
        let mapped = unsafe {
            cambios_core::manifest::map_blob_into(built.page_table_root(), &mut fa_guard)
        };
        if let Err(e) = mapped {
            println!("✗ manifest blob mapping failed: {:?}", e);
            loader::discard_built_process(built, pt, &mut fa_guard);
            return Err(BootError::InitCreationFailed);
        }
        built
    };

    // Place: the task goes into the caller's scheduler, `Created`.
    let result = match loader::place_task(built, Priority::NORMAL, scheduler) {
        Ok(r) => r,
        Err(loader::PlaceError { error, built }) => {
            println!("✗ init task placement failed: {}", error);
            let mut pt_guard = PROCESS_TABLE.lock();
            let mut fa_guard = FRAME_ALLOCATOR.lock();
            if let Some(pt) = pt_guard.as_mut() {
                loader::discard_built_process(built, pt, &mut fa_guard);
            }
            return Err(BootError::InitCreationFailed);
        }
    };

    // Narrow capability set (ADR-018 § 4): receive on init's endpoint
    // + CreateProcess. No blanket endpoint loop, no channel/cluster
    // caps, no grant authority of any kind — grants flow from the
    // kernel's transcribed table at spawn time, so init cannot widen,
    // forge, or reassign them.
    let bound = {
        let mut cap_guard = cambios_core::CAPABILITY_MANAGER.lock();
        let cap_mgr = match cap_guard.as_mut() {
            Some(m) => m,
            None => {
                println!("✗ CapabilityManager not initialized for init creation");
                return Err(BootError::InitCreationFailed);
            }
        };
        let granted = cap_mgr.register_process(result.process_id).is_ok()
            && cap_mgr
                .grant_capability(
                    result.process_id,
                    EndpointId(identity.endpoint),
                    CapabilityRights { send: false, receive: true, delegate: false, revoke: false },
                )
                .is_ok()
            && cap_mgr
                .grant_system_capability(result.process_id, CapabilityKind::CreateProcess)
                .is_ok();
        if !granted {
            println!("✗ init capability setup failed");
            return Err(BootError::InitCreationFailed);
        }
        // The bind is last, after the grants: its witness is what admits
        // init's task below.
        match cap_mgr.bind_principal(result.process_id, Principal::from_aid(identity.aid)) {
            Ok(bound) => bound,
            Err(e) => {
                println!("✗ init Principal bind failed: {}", e);
                return Err(BootError::InitCreationFailed);
            }
        }
    };

    // Record init's identity — this is what arms handle_spawn's
    // manifest branch (dormant since step 5).
    if cambios_core::manifest::set_init_process(result.process_id).is_err() {
        println!("✗ init identity already set (double init creation)");
        return Err(BootError::InitCreationFailed);
    }

    // Created → Ready (ADR-018 § 5): the loader placed init's task
    // `Created`, and it becomes runnable here, with its Principal bound
    // and its grants installed. Boot is single-threaded and holds the CPU
    // until hand-off, so nothing could have run it sooner; the same two
    // steps as `handle_spawn` keep one rule for every task the loader
    // creates.
    if let Err(e) = scheduler.admit(result.task_id, bound) {
        println!("✗ init could not be admitted: {}", e);
        return Err(BootError::InitCreationFailed);
    }

    cambios_core::audit::emit(cambios_core::audit::RawAuditEvent::process_created(
        result.process_id,
        result.process_id, // self-parented: init is kernel-created
        cambios_core::audit::now(),
        0,
    ));

    println!(
        "✓ init created as PID 1: task {} process {} (endpoint {}, manifest at {:#x})",
        result.task_id.slot(),
        result.process_id.slot(),
        identity.endpoint,
        cambios_manifest::MANIFEST_USER_VADDR,
    );
    Ok(())
}

/// Initialize IPC subsystem
fn ipc_init() {
    let mut ipc = match IpcManager::new_boxed() {
        Some(ipc) => ipc,
        None => {
            println!("✗ Failed to allocate IpcManager — halting");
            cambios_core::halt();
        }
    };

    // Install zero-trust IPC interceptor on legacy IPC_MANAGER
    use cambios_core::ipc::interceptor::{DefaultInterceptor, IpcInterceptorBackend};
    // Enum-dispatch shim per ADR-002 § Divergence — no `dyn` trait object.
    ipc.set_interceptor(IpcInterceptorBackend::Default(DefaultInterceptor::new()));

    *IPC_MANAGER.lock() = Some(ipc);

    // Also install interceptor on the sharded IPC manager.
    cambios_core::SHARDED_IPC
        .set_interceptor(IpcInterceptorBackend::Default(DefaultInterceptor::new()));

    println!("✓ IPC manager ready [interceptor active, per-endpoint sharding enabled]");
}

/// Initialize bootstrap identity.
///
/// Loads the bootstrap Principal from a public key compiled in at build
/// time. It is the anchor for every signature the kernel checks: boot
/// modules, the boot manifest, the volume header
/// ([identity.md § The Bootstrap Principal](../../docs/identity.md)).
/// It is a verification key only: no process is bound to it, and the
/// kernel itself is not a process and holds no Principal. Every process
/// gets the AID its manifest row names (init in `create_init_process`,
/// the rest in `handle_spawn`).
///
/// No bootstrap secret key enters kernel memory or the repository: the
/// build signs with the matching secret, a key generated on the building
/// machine or a YubiKey (the Makefile's `SIGN_MODE`). Runtime object
/// signing is delegated to user-space services with their own keys.
///
/// File format: CKEY v1 ([`CkeyV1`]). The compiler parses the file with
/// [`parse_ckey_v1`] while it builds the kernel; a wrong length, magic,
/// version or algorithm fails the build rather than producing a confused
/// trust root.
fn bootstrap_identity_init() {
    use cambios_core::ipc::Principal;

    // `bootstrap_pubkey.bin` at the repository root: a 40-byte CKEY v1 file
    // that no commit carries (.gitignore; `make check-tracked-keys`).
    // `make bootstrap-key` writes it before every kernel build from the
    // signing source `SIGN_MODE` names, so the kernel trusts exactly the
    // key its build signed the modules with. build.rs stops a kernel build
    // that lacks it and names the make target.
    const BOOTSTRAP_PUBKEY_FILE: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/bootstrap_pubkey.bin"));
    const BOOTSTRAP_KEY: CkeyV1 = match parse_ckey_v1(BOOTSTRAP_PUBKEY_FILE) {
        Ok(parsed) => parsed,
        // BOOT_PANIC_OK: a const item, so the compiler evaluates this arm;
        // a malformed key file fails the build and never reaches a boot.
        Err(err) => panic!("{}", err.message()),
    };

    let bootstrap = Principal::from_aid(BOOTSTRAP_KEY.key);

    // Store globally as the signature-verification anchor (ELFs, manifest,
    // volume header). No secret key is stored.
    BOOTSTRAP_PRINCIPAL.store(bootstrap);

    println!("✓ Bootstrap verification key loaded (compiled-in public key)");
    println!(
        "  Principal: {} (AID prefix: {:02x}{:02x})",
        bootstrap, BOOTSTRAP_KEY.aid_prefix[0], BOOTSTRAP_KEY.aid_prefix[1]
    );
}

/// A CKEY v1 Ed25519 public-key file, parsed: what `bootstrap_pubkey.bin`
/// holds.
///
/// File layout (40 bytes, see [ADR-025](../../docs/adr/025-principal-as-aid.md)):
/// `[magic:4 = "CKEY"][version:1 = 0x01][algo:1 = 0x00 (Ed25519)]
///  [aid_prefix:2 = blake3(key)[..2]][key:32]`
struct CkeyV1 {
    /// The Ed25519 public key.
    key: [u8; 32],
    /// `blake3(key)[..2]` as the file records it. Informational only, for
    /// boot-log fingerprinting and future KERI key-id lookup: the kernel
    /// does not check it against the key. `gen-bootstrap-key` and `sign-elf`
    /// write it.
    aid_prefix: [u8; 2],
}

/// Why a key file is not a CKEY v1 Ed25519 file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CkeyV1Error {
    /// The file is not 40 bytes.
    Length,
    /// The first four bytes are not `CKEY`.
    Magic,
    /// The version byte is not 1.
    Version,
    /// The algorithm byte is not Ed25519's.
    Algorithm,
}

impl CkeyV1Error {
    /// The message a kernel build that compiled in a bad file fails with.
    const fn message(self) -> &'static str {
        match self {
            CkeyV1Error::Length => "bootstrap_pubkey.bin: expected 40 bytes (CKEY v1 \
                Ed25519). Run `make bootstrap-key` to write it again.",
            CkeyV1Error::Magic => "bootstrap_pubkey.bin: magic bytes are not 'CKEY'; \
                the file is not a v1 CKEY public key. See \
                docs/adr/025-principal-as-aid.md.",
            CkeyV1Error::Version => "bootstrap_pubkey.bin: version byte != 1; the \
                kernel only knows CKEY v1.",
            CkeyV1Error::Algorithm => "bootstrap_pubkey.bin: algo byte != 0; the kernel \
                only knows Ed25519. ML-DSA-65 (algo=1) is reserved for future \
                post-quantum support; not yet implemented.",
        }
    }
}

/// Parse a CKEY v1 Ed25519 key file. Pure: the kernel calls it only in the
/// initializer of a `const` item, which the compiler evaluates.
const fn parse_ckey_v1(raw: &[u8]) -> Result<CkeyV1, CkeyV1Error> {
    // ARCHITECTURAL: 40-byte file = 8-byte CKEY v1 header + 32-byte Ed25519 key.
    if raw.len() != 40 {
        return Err(CkeyV1Error::Length);
    }
    if !(raw[0] == b'C' && raw[1] == b'K' && raw[2] == b'E' && raw[3] == b'Y') {
        return Err(CkeyV1Error::Magic);
    }
    if raw[4] != 1 {
        return Err(CkeyV1Error::Version);
    }
    if raw[5] != cambios_core::crypto::SignatureAlgo::Ed25519 as u8 {
        return Err(CkeyV1Error::Algorithm);
    }
    let mut key = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = raw[8 + i];
        i += 1;
    }
    Ok(CkeyV1 { key, aid_prefix: [raw[6], raw[7]] })
}

// The parser's answers, checked by the compiler on every kernel build: a
// well-formed file yields its key and prefix, and each malformed field is
// refused with its own error.
const _: () = {
    let mut good = [0u8; 40];
    good[0] = b'C';
    good[1] = b'K';
    good[2] = b'E';
    good[3] = b'Y';
    good[4] = 1;
    good[6] = 0xa1;
    good[7] = 0xa2;
    good[8] = 0xb1;
    good[39] = 0xb2;
    assert!(matches!(
        parse_ckey_v1(&good),
        Ok(CkeyV1 { key, aid_prefix: [0xa1, 0xa2] }) if key[0] == 0xb1 && key[31] == 0xb2
    ));
    assert!(matches!(parse_ckey_v1(good.split_at(39).0), Err(CkeyV1Error::Length)));
    let mut bad = good;
    bad[3] = b'X';
    assert!(matches!(parse_ckey_v1(&bad), Err(CkeyV1Error::Magic)));
    bad = good;
    bad[4] = 2;
    assert!(matches!(parse_ckey_v1(&bad), Err(CkeyV1Error::Version)));
    bad = good;
    bad[5] = 1;
    assert!(matches!(parse_ckey_v1(&bad), Err(CkeyV1Error::Algorithm)));
};

/// Initialize the object store. Wires the disk-backed `LazyDiskStore`
/// so objects persist across reboots. The handshake with
/// the virtio-blk user-space driver happens on the first `SYS_OBJ_*` call
/// (driver isn't running yet at this boot stage). Until that handshake,
/// the store has no capacity and every `get` returns a deferred error;
/// first write will trigger the init.
///
/// Lock ordering position: 9 (OBJECT_STORE). No hierarchy violation when
/// calling into `BlockDriverClient::call` under this lock — the device uses
/// `SHARDED_IPC` (per-endpoint shard locks, outside the main hierarchy)
/// and `PER_CPU_SCHEDULER` (per-CPU, no cycle with OBJECT_STORE since
/// scheduler / ISR code never acquires OBJECT_STORE).
fn object_store_init() {
    use cambios_core::fs::ram::RamObjectStore;
    use cambios_core::fs::ObjectStoreBackend;

    // Boot with RamObjectStore — fast, no IPC, no driver dependency.
    // The first SYS_OBJ_* syscall calls ensure_disk_store() (outside any
    // lock) to handshake with virtio-blk and swap in a DiskObjectStore.
    // If the handshake fails (no driver, no device), RAM store persists
    // — arcobj works but objects don't survive reboot.
    //
    // Backend dispatch is monomorphized via `ObjectStoreBackend` enum (no
    // `dyn` trait object) per ADR-003 § Divergence.
    let store = match RamObjectStore::new_boxed() {
        Some(s) => s,
        None => {
            println!("✗ RamObjectStore allocation failed — halting");
            cambios_core::halt();
        }
    };
    *OBJECT_STORE.lock() = Some(ObjectStoreBackend::Ram(store));

    println!("✓ Object store initialized (RAM, disk upgrade deferred to first use)");
}

// ============================================================================
// SMP — Application Processor startup
// ============================================================================

/// Atomic counter of APs that have completed initialization.
/// BSP polls this to know when all APs are ready.
static AP_READY_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

// ============================================================================
// Idle stacks (ADR-001 § Task Migration)
// ============================================================================
//
// Each CPU's boot context is its idle task. Before the CPU first enables
// interrupts it moves onto a KERNEL_STACK_SIZE kernel-heap stack, its idle
// stack, so no scheduler entry ever runs on a bootloader's stack and every
// stack the scheduler records comes from one allocator. The order on every
// CPU: allocate (on the BSP), `Scheduler::init` with that stack, switch
// (`arch::run_on_stack`), check, then the first interrupt enable.

/// Each CPU's idle stack, by its top (0 = none yet), indexed by logical CPU
/// index. Only the BSP writes it: its own entry before `Scheduler::init`,
/// each AP's before waking that AP, so an allocation failure surfaces on
/// the BSP through ADR-021, never on an AP. Each CPU reads its own entry to
/// switch onto; the check before the first enable reads the scheduler's
/// record instead, so a scheduler given another stack is caught.
static IDLE_STACK_TOP: [core::sync::atomic::AtomicU64; cambios_core::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; cambios_core::MAX_CPUS];

/// Allocate CPU `cpu`'s idle stack on the kernel heap and publish it for
/// that CPU, unless one is already published (a riscv64 hart whose start
/// failed leaves its index to the next hart). BSP only.
fn allocate_idle_stack(cpu: usize) -> Result<KernelStack, BootError> {
    if let Some(stack) = published_idle_stack(cpu) {
        return Ok(stack);
    }
    let slot = IDLE_STACK_TOP.get(cpu).ok_or(BootError::IdleStackCpuOutOfRange)?;
    let stack = cambios_core::loader::allocate_kernel_stack()
        .ok_or(BootError::IdleStackAllocFailed)?;
    slot.store(stack.top(), core::sync::atomic::Ordering::Release);
    Ok(stack)
}

/// CPU `cpu`'s idle stack as the BSP published it; `None` when none was, or
/// the index is out of range.
fn published_idle_stack(cpu: usize) -> Option<KernelStack> {
    let top = IDLE_STACK_TOP.get(cpu)?.load(core::sync::atomic::Ordering::Acquire);
    KernelStack::from_top(top)
}

/// Whether this CPU runs on the idle stack `sched` recorded (read back from
/// the scheduler). `Err` carries the stack pointer and the recorded stack's
/// bounds (`None` if it recorded none), for the report.
fn check_on_recorded_idle_stack(sched: &Scheduler) -> Result<(), (u64, Option<core::ops::Range<u64>>)> {
    let sp = cambios_core::arch::current_stack_pointer();
    match sched.idle_stack() {
        Some(stack) if stack.contains(sp) => Ok(()),
        recorded => Err((sp, recorded.map(|k| k.base()..k.top()))),
    }
}

/// The boot CPU's idle-stack check, after its switch and before its first
/// interrupt enable. A mismatch is a typed boot failure (ADR-021), returned
/// to the continuation's shim (`bsp_*_on_idle_stack`), which hands it to
/// `boot_failed`.
fn bsp_idle_stack_check() -> Result<(), BootError> {
    let sp_now = cambios_core::arch::current_stack_pointer();
    let result = match PER_CPU_SCHEDULER[0].lock().as_ref() {
        Some(sched) => check_on_recorded_idle_stack(sched),
        None => Err((sp_now, None)),
    };
    match result {
        Ok(()) => {
            println!("  ✓ CPU 0 on its idle stack (sp {:#x})", sp_now);
            Ok(())
        }
        Err((sp, recorded)) => {
            println!("  ✗ CPU 0: sp {:#x} is not in its recorded idle stack {:x?}", sp, recorded);
            Err(BootError::IdleStackMismatch)
        }
    }
}

/// Move the boot CPU onto its idle stack and continue in `entry(arg)`.
fn bsp_enter_idle_stack(entry: extern "C" fn(u64) -> !, arg: u64) -> ! {
    let Some(stack) = published_idle_stack(0) else {
        println!("  ✗ CPU 0: no idle stack published");
        cambios_core::boot::boot_failed(BootError::IdleStackMismatch);
    };
    // SAFETY: `stack` is a KERNEL_STACK_SIZE kernel-heap allocation with a
    // 16-aligned top, never freed (it is the idle task's, and no reclaim
    // item names an idle task). What crosses the switch: `arg` is a value
    // (the RSDP physical address on x86_64, 0 elsewhere), and each `entry`
    // reads only statics (the scheduler, the per-CPU tables, boot info),
    // never the bootloader's stack, which nothing uses after this call.
    unsafe { cambios_core::arch::run_on_stack(stack.top(), entry, arg) }
}

/// Park this AP for good, with a report, before its ready signal: the
/// BSP's bounded wait reports it missing and boots without it, and with no
/// scheduler installed no task can be moved onto it.
fn ap_park(cpu: usize, why: core::fmt::Arguments) -> ! {
    println!("  ✗ CPU {}: {}; CPU left halted", cpu, why);
    cambios_core::halt()
}

/// Build this AP's scheduler on its idle stack and move onto that stack;
/// the AP continues in [`ap_on_idle_stack`]. Interrupts are masked.
fn ap_enter_idle_stack(cpu: usize) -> ! {
    let Some(stack) = published_idle_stack(cpu) else {
        ap_park(cpu, format_args!("no idle stack published"));
    };
    let mut scheduler = Scheduler::new_boxed();
    if let Err(e) = scheduler.init(stack, cpu) {
        ap_park(cpu, format_args!("scheduler init: {:?}", e));
    }
    let sched_ptr = alloc::boxed::Box::into_raw(scheduler) as u64;
    // SAFETY: `stack` is a KERNEL_STACK_SIZE kernel-heap allocation with a
    // 16-aligned top, never freed (the idle task's). What crosses the
    // switch: `sched_ptr` points into the kernel heap (this AP's scheduler,
    // unboxed above and reboxed once by `ap_on_idle_stack`), and the
    // continuation reads otherwise only statics and this CPU's per-CPU
    // block, never the stack Limine or OpenSBI gave this AP.
    unsafe { cambios_core::arch::run_on_stack(stack.top(), ap_on_idle_stack, sched_ptr) }
}

/// An AP's continuation on its idle stack: check the stack against the one
/// its scheduler recorded, then install the scheduler, signal ready, enable
/// interrupts and idle. A mismatch parks the AP before any of that.
extern "C" fn ap_on_idle_stack(sched_ptr: u64) -> ! {
    let cpu = cambios_core::local_cpu_index();
    if sched_ptr == 0 {
        ap_park(cpu, format_args!("no scheduler across the stack switch"));
    }
    // SAFETY: `sched_ptr` is the pointer `Box::into_raw` returned in this
    // AP's `ap_enter_idle_stack`, handed over once and reboxed only here.
    let scheduler = unsafe { alloc::boxed::Box::from_raw(sched_ptr as *mut Scheduler) };
    if let Err((sp, recorded)) = check_on_recorded_idle_stack(&scheduler) {
        ap_park(cpu, format_args!("sp {:#x} is not in its recorded idle stack {:x?}", sp, recorded));
    }
    #[cfg(target_arch = "riscv64")]
    cambios_core::set_task_cpu(0, cpu as u16);
    *cambios_core::local_scheduler().lock() = Some(scheduler);

    // Mark this hart in the TLB-shootdown online mask before interrupts
    // come on, so a shootdown IPI fired by the BSP lands on a ready handler.
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: this hart's per-CPU block was set up in `init_ap`, before
        // the switch; `apic_id` is its hart id.
        let hart_id = unsafe { cambios_core::arch::riscv64::percpu::current_percpu().apic_id() } as u64;
        cambios_core::arch::riscv64::tlb::mark_self_online(hart_id);
    }

    // Signal BSP that this AP is ready.
    AP_READY_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    cambios_core::ONLINE_CPU_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
    #[cfg(target_arch = "riscv64")]
    println!("  ✓ AP cpu_idx={} online", cpu);

    // First interrupt enable, then idle.
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::instructions::interrupts::enable();
        loop {
            // ADR-034 §3: drain this CPU's deferred-reclaim queue.
            cambios_core::reaper::drain_local();
            hlt();
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: all AP-local interrupt state is initialized (VBAR_EL1,
        // GIC, timer), and this CPU is on its idle stack on SP_EL1, so the
        // first IRQ lands on a valid vector with its frame below this code.
        unsafe { core::arch::asm!("msr daifclr, #2", options(nostack, nomem)); }
        loop {
            // Every resume of this loop must still be on SP_EL1.
            cambios_core::arch::aarch64::halt_unless_on_sp_el1();
            // ADR-034 §3: drain this CPU's deferred-reclaim queue.
            cambios_core::reaper::drain_local();
            cambios_core::wfi();
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: trap vector installed; per-CPU state, timer and
        // scheduler all live.
        unsafe { cambios_core::arch::riscv64::trap::enable_interrupts(); }
        loop {
            // ADR-034 §3: drain this hart's deferred-reclaim queue.
            cambios_core::reaper::drain_local();
            // SAFETY: wfi is always legal in S-mode with SIE set.
            unsafe { core::arch::asm!("wfi", options(nostack, nomem, preserves_flags)); }
        }
    }
}

/// AP entry point — x86_64 (called by Limine when an AP is woken via `goto_address`).
///
/// Each AP arrives in 64-bit long mode with its own 64KB stack (provided by Limine),
/// the kernel page tables active, and interrupts disabled.
///
/// The `cpu` parameter identifies this AP (APIC ID, and `extra` holds the
/// logical CPU index assigned by the BSP).
///
/// # Safety
/// Called by the Limine MP protocol machinery. Must never return.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn ap_entry(cpu: &limine::mp::Cpu) -> ! {
    let cpu_index = cpu.extra.load(core::sync::atomic::Ordering::Acquire) as usize;
    let apic_id = cpu.lapic_id;

    // Step 1: Load this AP's GDT + TSS (replaces Limine's)
    // SAFETY: Interrupts disabled, called once per AP.
    unsafe { cambios_core::arch::gdt::init_for_cpu(cpu_index) };

    // Step 2: Initialize per-CPU data (writes GS base MSR)
    // SAFETY: GDT loaded (GS base will be overwritten by percpu init). One-time per AP.
    unsafe { cambios_core::arch::x86_64::percpu::init_ap(cpu_index, apic_id) };

    // Step 2b: This CPU's emergency stacks (ADR-040 § 7), before it loads
    // the IDT whose double-fault gate names one. Without them this CPU
    // must not run: a double fault would push to address 0 and reset the
    // machine. It stays halted and never signals ready; the BSP's bounded
    // wait reports it missing and boots without it.
    // SAFETY: on CPU cpu_index itself, interrupts disabled, after
    // gdt::init_for_cpu and percpu::init_ap above.
    if let Err(e) = unsafe { cambios_core::arch::gdt::allocate_ist_stacks(cpu_index) } {
        println!("  ✗ CPU {}: emergency stacks: {:?}; CPU left halted", cpu_index, e);
        loop {
            hlt();
        }
    }

    // Step 2c: the boot CPU's CR0 and CR4 values (ADR-040 § 6), before
    // this CPU loads the IDT: its entry executes `clac` when the boot CPU
    // turned SMAP on, which is #UD on a CPU without it. A CPU that lacks a
    // feature the boot CPU uses stays halted, like one without stacks.
    // SAFETY: on this AP, interrupts disabled, after the BSP's
    // cr::init_bsp (it ran before AP bring-up) and before load_idt_ap.
    if let Err(e) = unsafe { cambios_core::arch::x86_64::cr::init_ap() } {
        println!("  ✗ CPU {}: control registers: {:?}; CPU left halted", cpu_index, e);
        loop {
            hlt();
        }
    }

    // Step 3: Load the shared IDT (configured by BSP)
    // SAFETY: BSP has fully configured and loaded the IDT.
    unsafe { cambios_core::interrupts::load_idt_ap() };

    // Step 4: Initialize SYSCALL/SYSRET MSRs (per-CPU)
    // SAFETY: GDT loaded, per-CPU init done.
    unsafe { cambios_core::arch::syscall::init() };

    // Step 5: Enable this AP's Local APIC
    // SAFETY: BSP already mapped the APIC MMIO page (shared page tables).
    unsafe { cambios_core::arch::x86_64::apic::init_ap() };

    // Step 6: Configure APIC timer using BSP's calibration values
    // SAFETY: BSP has completed configure_timer() and stored the initial count.
    unsafe { cambios_core::arch::x86_64::apic::configure_timer_ap() };

    // Step 7: this CPU's Timer, for tick accounting.
    if let Ok(mut timer) = Timer::new(TimerConfig::HZ_100) {
        let _ = timer.init();
        *PER_CPU_TIMER[cpu_index].lock() = Some(timer);
    }

    // Step 8: this CPU's Scheduler (with idle task) on its idle stack, the
    // move onto that stack, the check, then the ready signal, the first
    // interrupt enable and the idle loop (`ap_on_idle_stack`).
    ap_enter_idle_stack(cpu_index)
}

/// AP entry point — AArch64 (called by Limine when an AP is woken via `goto_address`).
///
/// Each AP arrives at EL1 with its own stack (provided by Limine),
/// kernel page tables active, and interrupts masked (DAIF.I set).
///
/// `cpu.lapic_id` on AArch64 is the MPIDR_EL1 value for the AP.
/// `cpu.extra` holds the logical CPU index assigned by the BSP.
///
/// # Safety
/// Called by the Limine MP protocol machinery. Must never return.
#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn ap_entry(cpu: &limine::mp::Cpu) -> ! {
    let cpu_index = cpu.extra.load(core::sync::atomic::Ordering::Acquire) as usize;
    let mpidr_aff = cpu.mpidr;

    // Every step below runs exactly once per AP, on that AP, in this
    // order. The BSP has already initialized shared hardware (GIC
    // distributor, timer frequency). Each unsafe call initialises per-CPU
    // state (TPIDR_EL1, VBAR_EL1, GIC CPU interface, GICR, timer). IRQs
    // stay masked (DAIF.I) until step 9.

    // Step 1: Per-CPU EL1 config (no-op on AArch64)
    // SAFETY: `init_for_cpu` requires one call per AP during early init;
    // this is the AP's entry point.
    unsafe {
        cambios_core::arch::gdt::init_for_cpu(cpu_index);
    }

    // Step 2: Initialize per-CPU data (writes TPIDR_EL1)
    // SAFETY: `init_ap` requires one call per AP, on that AP, with a
    // unique `cpu_index` in 1..MAX_CPUS. `start_application_processors`
    // stores a distinct index counting up from 1 in each `cpu.extra`.
    unsafe {
        cambios_core::arch::aarch64::percpu::init_ap(cpu_index, mpidr_aff);
    }

    // Step 2b: Enable FP/NEON for EL0 and EL1 on this CPU. CPACR_EL1
    // is per-CPU; the BSP's setting does not reach the APs. Without
    // it the first user task placed here that runs a NEON `memset`
    // traps with EC=0x07 and is reaped — the policy service, homed on
    // CPU 1 by spawn-time placement, from 2026-10-27 until 2026-11-04.
    cambios_core::arch::aarch64::enable_fpsimd();

    // Step 3: Install exception vector table (per-CPU VBAR_EL1)
    // SAFETY: `syscall::init` requires DAIF.I set and an aligned, valid
    // `exception_vector_table`; IRQs are masked until step 9, and the
    // table is the same `global_asm!` symbol the BSP installed.
    unsafe {
        cambios_core::arch::syscall::init();
    }

    // Step 4: Initialize GIC CPU interface for this AP
    // SAFETY: `gic::init` requires one call per CPU during boot with
    // interrupts masked: this is this AP's call, and DAIF.I is set.
    unsafe {
        cambios_core::arch::aarch64::gic::init();
    }

    // Step 5: Initialize GIC Redistributor for this AP
    // ADR-021: an AP whose frame is not mapped gets a typed failure, not
    // a data abort. `start_application_processors` wakes only CPUs whose
    // index is below `gic::mapped_redistributors()`, so it does not fire.
    // SAFETY: `init_redistributor` requires one call per CPU, on that CPU,
    // with interrupts masked and after the BSP's `map_redistributors`:
    // this is this AP's call, DAIF.I is set until step 9, and the BSP
    // mapped the frames before waking any AP. It checks `cpu_index`
    // against the mapped count itself.
    let gicr = unsafe {
        cambios_core::arch::aarch64::gic::init_redistributor(cpu_index as u32)
    };
    gicr.unwrap_or_else(|err| cambios_core::boot::boot_failed(err));

    // Step 6: Start ARM Generic Timer (reuses BSP's frequency/reload values)
    // ADR-021: AP discovers if BSP forgot to init the timer.
    // SAFETY: `timer::init_ap` requires one call per AP during startup
    // with interrupts masked; DAIF.I is set until step 9.
    let timer = unsafe { cambios_core::arch::aarch64::timer::init_ap() };
    timer.unwrap_or_else(|err| cambios_core::boot::boot_failed(err));

    // Step 7: this CPU's Timer, for tick accounting.
    if let Ok(mut timer) = Timer::new(TimerConfig::HZ_100) {
        let _ = timer.init();
        *PER_CPU_TIMER[cpu_index].lock() = Some(timer);
    }

    // Step 8: this CPU's Scheduler (with idle task) on its idle stack, the
    // move onto that stack (which leaves the CPU on SP_EL1, so each
    // interrupt frame lands below the running code), the check, then the
    // ready signal, the first IRQ unmask and the idle loop
    // (`ap_on_idle_stack`).
    ap_enter_idle_stack(cpu_index)
}

/// Distribute tasks from CPU 0 to APs for balanced scheduling.
///
/// Called after all APs are online with their own schedulers.
/// Migrates a subset of tasks from the BSP's run queue to available APs
/// in round-robin fashion. Only Ready/Blocked tasks are migrated.
fn distribute_tasks_to_aps() {
    use cambios_core::scheduler::{TaskId, migrate_task};

    // Count online APs by checking which per-CPU schedulers are initialized
    let ap_count = AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire) as usize;
    if ap_count == 0 {
        return; // Single-CPU — nothing to distribute
    }

    // Collect migratable task IDs from CPU 0's scheduler
    // Skip idle task (0) — each CPU has its own idle task
    let mut migratable: [Option<TaskId>; 256] = [None; 256];
    let mut count = 0;

    {
        let guard = PER_CPU_SCHEDULER[0].lock();
        if let Some(sched) = guard.as_ref() {
            // Tasks 1..N that are Ready (not Running or Blocked on hardware)
            for slot in 1..cambios_core::MAX_TASKS as u32 {
                let tid = TaskId::new(slot, cambios_core::task_generation(slot));
                if let Some(task) = sched.get_task_pub(tid) {
                    if task.state() == cambios_core::scheduler::TaskState::Ready {
                        migratable[count] = Some(tid);
                        count += 1;
                    }
                }
            }
        }
    }

    if count == 0 {
        return;
    }

    // Distribute ~half the tasks to APs (round-robin across available APs)
    let to_migrate = count / 2;
    if to_migrate == 0 {
        return;
    }

    let mut migrated = 0;
    let mut ap_target = 1usize; // Start with CPU 1

    for &slot in migratable.iter().take(count) {
        if migrated >= to_migrate {
            break;
        }
        if let Some(tid) = slot {
            match migrate_task(tid, 0, ap_target) {
                Ok(()) => {
                    println!("  ✓ Migrated {} → CPU {}", tid, ap_target);
                    migrated += 1;
                    ap_target = 1 + (ap_target % ap_count); // Round-robin
                }
                Err(e) => {
                    println!("  ✗ Failed to migrate {}: {:?}", tid, e);
                }
            }
        }
    }

    if migrated > 0 {
        println!("✓ Distributed {} task(s) across {} CPU(s)", migrated, ap_count + 1);
    }
}

/// Wake all Application Processors and wait for them to initialize.
///
/// Uses the Limine MP protocol: for each non-BSP CPU entry, writes the
/// logical CPU index to `extra` and the AP entry function to `goto_address`.
///
/// # Safety
/// Must be called after all BSP subsystems are initialized (GDT, IDT, APIC,
/// scheduler, etc.) and after `init_hardware_interrupts()`.
unsafe fn start_application_processors() {
    // RISC-V SMP. Iterate harts reported by the DTB
    // (`/cpus/cpu@N/reg`), skip the BSP (our own hart_id), and wake
    // each AP via SBI HSM's `sbi_hart_start`. The target PA is the
    // `_ap_start` assembly entry in `src/arch/riscv64/entry.rs`,
    // which loads the AP's boot stack, flips satp to the BSP's root
    // (published via `BOOT_SATP`), and jumps to `kmain_riscv64_ap`.
    // The `opaque` argument carries `cpu_index` — the index the AP
    // uses to reach its PER_CPU_SCHEDULER / PER_CPU_TIMER / percpu
    // slot.
    //
    // Long-term this is where a `BootProtocol` trait would factor:
    // x86_64 + AArch64 use Limine's MP response, RISC-V uses SBI
    // HSM, and the BSP is the same portable code. For now the
    // arch-gated branches live here.
    //
    // Each AP's idle stack is allocated here, on the BSP, before that AP
    // is woken, so a failure is a typed boot failure on the BSP (ADR-021)
    // and never on an AP. An AP that fails its own boot steps parks before
    // its ready signal; both waits below are bounded, so a parked AP is
    // reported missing and boot goes on without it.

    /// TUNING: spin-loop ceiling while waiting for all APs to reach
    /// their ready signal. 100M ≈ a few seconds on modern hardware,
    /// which is well above any realistic AP wake latency and short
    /// enough that a failed AP doesn't hang boot indefinitely.
    /// Replace when a platform with slow AP bring-up (rare) or many
    /// cores (> ~32) needs a larger budget.
    const MAX_SPINS: u64 = 100_000_000; // ~a few seconds on modern hardware

    #[cfg(target_arch = "riscv64")]
    {
        use cambios_core::arch::riscv64::entry::MAX_AP_BOOT_STACKS;
        use cambios_core::arch::riscv64::sbi;

        let info = cambios_core::boot::info();
        let hart_count = info.hart_count();
        if hart_count <= 1 {
            println!("  Single-hart (DTB reported {} hart(s))", hart_count);
            return;
        }

        // Own hart id (the BSP) — skip it when dispatching APs.
        // SAFETY: BSP per-CPU storage is initialized earlier in boot
        // (before AP dispatch), so `tp` holds a valid `&'static PerCpu`
        // and `current_percpu()` returns a live reference.
        let bsp_hart_id = unsafe {
            cambios_core::arch::riscv64::percpu::current_percpu().apic_id()
        } as u64;

        // `_ap_start` is linked at a higher-half VMA; SBI needs the
        // LMA (physical address). The linker script sets
        // VMA - LMA = 0xffffffff_00000000.
        extern "C" {
            fn _ap_start();
        }
        let ap_start_phys = (_ap_start as *const () as u64)
            .wrapping_sub(0xffff_ffff_0000_0000);

        println!(
            "  Waking {} AP(s) via SBI HSM (total harts: {}; _ap_start phys = {:#x})",
            hart_count - 1, hart_count, ap_start_phys,
        );

        // cpu_index 0 is the BSP. APs claim 1, 2, ... in the order
        // the DTB enumerates them. Bounded by MAX_AP_BOOT_STACKS.
        let mut next_cpu_idx: u64 = 1;
        let mut dispatched: u32 = 0;
        for hart_id in info.harts() {
            if hart_id == bsp_hart_id {
                continue;
            }
            if (next_cpu_idx as usize) >= MAX_AP_BOOT_STACKS {
                println!(
                    "  ⚠ Out of AP boot stacks (MAX_AP_BOOT_STACKS={}) — \
                     skipping hart {}",
                    MAX_AP_BOOT_STACKS, hart_id,
                );
                break;
            }
            // This hart's idle stack, before it is woken.
            if let Err(e) = allocate_idle_stack(next_cpu_idx as usize) {
                cambios_core::boot::boot_failed(e);
            }
            // SAFETY: `hart_id` came from the DTB hart enumeration and
            // is a valid hart. `ap_start_phys` is the LMA of `_ap_start`
            // (computed above by subtracting the VMA→LMA offset the
            // linker script fixes at build time). `next_cpu_idx` is
            // bounded by `MAX_AP_BOOT_STACKS` (checked immediately
            // above). SBI HSM accepts these as ecall args.
            let err = unsafe { sbi::sbi_hart_start(hart_id, ap_start_phys, next_cpu_idx) };
            if err == 0 {
                println!(
                    "  → sbi_hart_start(hart={}, cpu_idx={}) dispatched",
                    hart_id, next_cpu_idx,
                );
                next_cpu_idx += 1;
                dispatched += 1;
            } else {
                println!(
                    "  ✗ sbi_hart_start(hart={}) failed: SBI err={}",
                    hart_id, err,
                );
            }
        }

        // Spin-wait for APs to signal readiness. Matches the AArch64
        // pattern — AP counter lands here via AP_READY_COUNT.
        if dispatched > 0 {
            let mut spin_count: u64 = 0;
            while AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire) < dispatched {
                core::hint::spin_loop();
                spin_count += 1;
                if spin_count >= MAX_SPINS {
                    let ready = AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire);
                    println!(
                        "  WARNING: AP startup timeout — {}/{} APs ready",
                        ready, dispatched
                    );
                    break;
                }
            }
            let ready = AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire);
            println!("  ✓ {} AP(s) online (total harts: {})", ready, hart_count);
        }
    }

    #[cfg(not(target_arch = "riscv64"))]
    {
    let mp_response = match MP_REQUEST.get_response() {
        Some(r) => r,
        None => {
            println!("  No MP response — single-CPU system");
            return;
        }
    };

    #[cfg(target_arch = "x86_64")]
    let bsp_id: u64 = mp_response.bsp_lapic_id() as u64;
    #[cfg(target_arch = "aarch64")]
    let bsp_id: u64 = mp_response.bsp_mpidr();

    let cpus = mp_response.cpus();
    let total_cpus = cpus.len();

    // Count APs (non-BSP CPUs)
    #[cfg(target_arch = "x86_64")]
    let ap_count = cpus.iter().filter(|c| c.lapic_id as u64 != bsp_id).count();
    #[cfg(target_arch = "aarch64")]
    let ap_count = cpus.iter().filter(|c| c.mpidr != bsp_id).count();

    if ap_count == 0 {
        println!("  Single-CPU system (BSP only)");
        return;
    }

    println!("  Waking {} AP(s) (total CPUs: {})...", ap_count, total_cpus);

    // An AArch64 AP needs a mapped GIC Redistributor frame for its timer
    // interrupt. The BSP mapped one per reported CPU, bounded by the
    // redistributor region (`gic::map_redistributors`); a CPU past that
    // count is not woken rather than left to fault in `ap_entry`.
    #[cfg(target_arch = "aarch64")]
    let wakeable = cambios_core::arch::aarch64::gic::mapped_redistributors() as usize;

    // Assign logical CPU indices and wake each AP
    let mut cpu_index: usize = 1; // BSP = 0, APs start at 1
    let mut dispatched: u32 = 0;
    for cpu in cpus.iter() {
        #[cfg(target_arch = "x86_64")]
        let is_bsp = cpu.lapic_id as u64 == bsp_id;
        #[cfg(target_arch = "aarch64")]
        let is_bsp = cpu.mpidr == bsp_id;
        if is_bsp {
            continue; // Skip BSP
        }

        #[cfg(target_arch = "aarch64")]
        if cpu_index >= wakeable {
            println!(
                "  ⚠ {} AP(s) not woken: GIC Redistributor frames mapped for {} CPU(s)",
                ap_count - dispatched as usize, wakeable,
            );
            break;
        }

        // This AP's idle stack, before it is woken.
        if let Err(e) = allocate_idle_stack(cpu_index) {
            cambios_core::boot::boot_failed(e);
        }

        // Store the logical CPU index in the `extra` field for the AP to read
        cpu.extra.store(cpu_index as u64, core::sync::atomic::Ordering::Release);

        // Write the entry function — this wakes the AP
        cpu.goto_address.write(ap_entry);

        cpu_index += 1;
        dispatched += 1;
    }

    // Wait for every woken AP to signal ready (with timeout)
    let expected = dispatched;
    let mut spin_count: u64 = 0;
    while AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire) < expected {
        core::hint::spin_loop();
        spin_count += 1;
        if spin_count >= MAX_SPINS {
            let ready = AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire);
            println!(
                "  WARNING: AP startup timeout — {}/{} APs ready",
                ready, expected
            );
            break;
        }
    }

    let ready = AP_READY_COUNT.load(core::sync::atomic::Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    println!("[boot] APs online at +{} Mcycles since kmain", boot_stamp(2));
    println!(
        "  ✓ {}/{} AP(s) online (total CPUs: {})",
        ready, expected, ready as usize + 1
    );
    } // end #[cfg(not(target_arch = "riscv64"))]
}

/// The boot CPU's entry to its idle loop (x86_64 and aarch64; riscv64 has
/// its own in `kmain_riscv64`). On x86_64 the CPU is already on its idle
/// stack with interrupts on; aarch64 moves onto its idle stack here, before
/// its first interrupt enable.
fn microkernel_loop() -> ! {
    // Enable interrupts before entering the idle loop
    #[cfg(target_arch = "x86_64")]
    x86_64::instructions::interrupts::enable();
    #[cfg(target_arch = "aarch64")]
    {
        // Drain any pending GIC interrupts from boot that were never acknowledged.
        // Without this, the GIC won't deliver new interrupts.
        // Loop terminates when INTID >= 1020 (spurious).
        loop {
            // SAFETY: the GIC CPU interface is initialized and IRQs are
            // still masked (unmasked below), so no handler runs on this
            // CPU and this ack/EOI pair is the only one in flight; ICC
            // sysreg access is valid at EL1 outside a handler too.
            let intid = unsafe { cambios_core::arch::aarch64::gic::acknowledge_irq() };
            if intid >= 1020 { break; }
            // SAFETY: follows the `acknowledge_irq` above that returned a
            // real INTID, which is the pairing `write_eoi` requires.
            unsafe { cambios_core::arch::aarch64::gic::write_eoi(); }
        }
        // Rearm the timer so the first tick fires cleanly.
        // SAFETY: Timer is initialized; writing CNTP_TVAL_EL0 is valid at EL1.
        unsafe { cambios_core::arch::aarch64::timer::rearm(); }
        // Interrupts first come on in the continuation, so the boot CPU
        // moves onto its idle stack here (ADR-001 § Task Migration). The
        // switch leaves it on SP_EL1 with SP_EL1 at the stack's top, so an
        // exception taken at EL1 builds its frame below the running code
        // (on SP_EL0 with SP_EL1 parked elsewhere, every interrupt frame
        // overwrote the frame of the call in progress).
        bsp_enter_idle_stack(bsp_aarch64_on_idle_stack, 0);
    }
    #[cfg(not(target_arch = "aarch64"))]
    idle_loop()
}

/// The boot CPU's continuation on its idle stack (aarch64): check the stack
/// against the one its scheduler recorded, enable interrupts, idle. It
/// never returns, so a typed error from the check goes to `boot_failed`
/// here (ADR-021).
#[cfg(target_arch = "aarch64")]
extern "C" fn bsp_aarch64_on_idle_stack(_arg: u64) -> ! {
    if let Err(err) = bsp_idle_stack_check() {
        cambios_core::boot::boot_failed(err);
    }
    // SAFETY: All hardware initialized (GIC, timer, VBAR_EL1), and the boot
    // CPU is on its idle stack on SP_EL1, so each IRQ frame lands below
    // this code.
    unsafe { core::arch::asm!("msr daifclr, #2", options(nostack, nomem)); }
    idle_loop()
}

/// The boot CPU's idle loop: the body of its idle task.
///
/// Scheduling is interrupt-driven (timer ISR → scheduler tick + context switch).
/// This loop halts/waits until the next interrupt, reducing power consumption.
///
/// The timer ISR handles all tick counting, time slice accounting, and scheduling.
/// Periodic diagnostics run between halts, gated by tick count (not idle wakeups)
/// for deterministic frequency regardless of interrupt rate.
fn idle_loop() -> ! {
    // Tick-based gating: deterministic frequency regardless of interrupt rate.
    // Invariant check every 60s (6000 ticks @ 100Hz). The periodic status
    // tick ("[Tick N] Tasks: ...") was removed because it cluttered
    // serial output without providing runtime value. Invariant verification
    // stays: it halts on corruption, which is silent and load-bearing.
    let mut last_verify_tick: u64 = 0;
    // SMP timer-diagnostic snapshot: a single one-shot print 1 s after
    // APs come online, so any AP whose PPI 30 isn't being delivered
    // shows up as a zero tick count in the serial log. Keyed off the
    // global tick count rather than wall-clock for determinism.
    let mut smp_diag_printed: bool = false;

    loop {
        // Every resume of this loop must still be on SP_EL1, where the
        // switch onto the idle stack left it.
        #[cfg(target_arch = "aarch64")]
        cambios_core::arch::aarch64::halt_unless_on_sp_el1();

        let ticks = Timer::get_ticks();

        // Periodic invariant verification (every ~60 seconds)
        if ticks >= last_verify_tick + 6000 {
            last_verify_tick = ticks;
            if let Some(scheduler) = cambios_core::local_scheduler().try_lock() {
                if let Some(sched) = scheduler.as_ref() {
                    if let Err(e) = sched.verify_invariants() {
                        println!("✗ Scheduler invariant violated: {}", e);
                        cambios_core::halt();
                    }
                }
            }
        }

        // SMP timer diagnostic: dump per-CPU tick counters once, ~1 s
        // after boot, so a silent AP timer (GIC PPI 30 on aarch64,
        // LVT timer on x86_64) surfaces as a zero in the log.
        if !smp_diag_printed && ticks >= 100 {
            smp_diag_printed = true;
            let online = cambios_core::online_cpu_count();
            let mut buf_tail: [u64; 8] = [0; 8];
            let report_n = core::cmp::min(online, buf_tail.len());
            // Zip bounds the loop by the shorter array; no index, no
            // out-of-bounds panic edge.
            for (slot, ticks) in buf_tail
                .iter_mut()
                .zip(cambios_core::PER_CPU_TIMER_TICKS.iter())
                .take(report_n)
            {
                *slot = ticks.load(core::sync::atomic::Ordering::Relaxed);
            }
            println!(
                "[SMP] per-CPU timer ticks after ~1s ({} online): {:?}",
                online, &buf_tail[..report_n],
            );
        }

        // Load balancing: migrate tasks from overloaded to underloaded CPUs
        // (internally throttled to once per BALANCE_INTERVAL_TICKS)
        cambios_core::try_load_balance();

        // ADR-034 §3: drain this CPU's deferred-reclaim queue — free the
        // page-table roots + kernel stacks of tasks that exited on this CPU,
        // now that they have yielded off them. Normal context, no hierarchy
        // lock held: the safe place to take FRAME_ALLOCATOR + free.
        cambios_core::reaper::drain_local();

        // Halt/wait CPU until next interrupt (timer, keyboard, etc.)
        #[cfg(target_arch = "x86_64")]
        hlt();
        #[cfg(target_arch = "aarch64")]
        cambios_core::wfi();
    }
}


/// Panic handler for microkernel
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("\nMICROKERNEL PANIC: {:?}", info);
    cambios_core::halt();
}
