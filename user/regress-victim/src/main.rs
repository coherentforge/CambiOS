// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! regress-victim — the regression probe's hostile child (ADR-040
//! § Sequencing).
//!
//! The probe spawns this program, waits for it to say it is listening,
//! and sends it one byte naming a hostile instruction sequence: one a
//! program can execute in ring 3 and that once halted the whole kernel, or
//! once ran when it must not (x87 with no FP state saved, `rdtsc`, `sidt`).
//! On riscv64 one mode sets `tp`, which the trap vector once left in
//! `sscratch` for the kernel to trust, then faults; the other executes one
//! floating-point instruction, which `sstatus.FS` = Off must trap. On
//! aarch64 the modes serve ADR-041's FP/SIMD stages: `fp-fill` keeps
//! writing a pattern into v0-v31, FPCR and FPSR while it yields, so that a
//! kernel which does not save a task's FP state hands this program's
//! values to whoever runs next on the CPU; `fp-fresh` reports how many of
//! the registers this program was handed at its very first instruction
//! were non-zero (the entry `_start_fp_capture`, named by
//! `link-aarch64.ld`, stores them before the runtime's `_start` runs; a
//! kernel that gives a new task the reset image makes that 0). This
//! program executes the sequence; the modes are per architecture
//! (`execute`). For most modes a correct kernel reaps it for the fault;
//! for the nested-task, GS and FP modes a correct kernel lets it finish
//! and exit (0, or the count for `fp-fresh`). The probe checks which
//! happened and that the kernel kept running.
//!
//! One mode is the same on all three architectures: `exec-ro` branches to
//! [`exec_ro_stub`], a complete `exit(0)` sequence that the assembler
//! places in `.rodata`, the segment the link scripts keep apart from
//! `.text` and the ELF marks readable only. A kernel that maps read-only
//! data without execute permission reaps this program on the instruction
//! fetch; one that maps it executable runs the stub and the program exits
//! 0 (the memory core review's M9, 2026-11-24).
//!
//! The mode arrives over IPC because `SYS_SPAWN` carries only a name: one
//! program can then serve every hostile stage instead of one crate per
//! instruction.
//!
//! Handshake: this program writes `UNREGISTERED` to the probe's endpoint
//! before it has registered any endpoint of its own, so the probe can see
//! what `from` the kernel writes for a sender that has none (0; before
//! 2026-12-15 the sender's process slot, a number in the endpoint
//! namespace that usually named another service). Then it registers
//! [`VICTIM_ENDPOINT`], pings init, writes `READY`, and blocks on its
//! own endpoint for the mode byte. The manifest row carries the `regress`
//! profile only, so no shipping image contains this program. Anyone who can
//! send to its endpoint chooses which fault it takes, which is all it does.

#![no_std]
#![no_main]

use cambios_libsys as sys;

/// ARCHITECTURAL: this program's endpoint (manifest.toml reserves it to the
/// `regress-victim` row).
const VICTIM_ENDPOINT: u32 = 60;

/// ARCHITECTURAL: the regression probe's endpoint (its manifest row).
const PROBE_ENDPOINT: u32 = 59;

/// What this program sends the probe once it is listening.
const READY: &[u8] = b"victim-ready";

/// What this program sends the probe before it registers an endpoint
/// (shared with `user/regression-probe`; keep the two in step).
const UNREGISTERED: &[u8] = b"victim-unregistered";

/// ARCHITECTURAL: an endpoint no manifest row reserves, which the probe
/// registers before it sends the `register-held` mode (shared with
/// `user/regression-probe`; keep the two in step).
const HELD_ENDPOINT: u32 = 40;

/// Mode bytes, shared with `user/regression-probe` (keep the two in step).
/// 1-10 and 17 are x86_64 instruction sequences, 11 and 14 riscv64's, 12 and
/// 13 aarch64's; 15 and 16 are the same on all three.
#[cfg(target_arch = "x86_64")]
const MODE_UD: u8 = 1;
#[cfg(target_arch = "x86_64")]
const MODE_SS: u8 = 2;
#[cfg(target_arch = "x86_64")]
const MODE_ICEBP: u8 = 3;
#[cfg(target_arch = "x86_64")]
const MODE_TF: u8 = 4;
#[cfg(target_arch = "x86_64")]
const MODE_NT: u8 = 5;
#[cfg(target_arch = "x86_64")]
const MODE_GS_SYSCALL: u8 = 6;
#[cfg(target_arch = "x86_64")]
const MODE_GS_TICK: u8 = 7;
#[cfg(target_arch = "x86_64")]
const MODE_X87: u8 = 8;
#[cfg(target_arch = "x86_64")]
const MODE_RDTSC: u8 = 9;
#[cfg(target_arch = "x86_64")]
const MODE_SIDT: u8 = 10;
#[cfg(target_arch = "riscv64")]
const MODE_TP_REAP: u8 = 11;
#[cfg(target_arch = "aarch64")]
const MODE_FP_FILL: u8 = 12;
#[cfg(target_arch = "aarch64")]
const MODE_FP_FRESH: u8 = 13;
#[cfg(target_arch = "riscv64")]
const MODE_FP_OFF: u8 = 14;
const MODE_EXEC_RO: u8 = 15;
const MODE_REGISTER_HELD: u8 = 16;
#[cfg(target_arch = "x86_64")]
const MODE_SYSRET_SS: u8 = 17;

// `exec_ro_stub`: the instructions of `exit(0)` in libsys's syscall
// convention, then a branch to itself, assembled into `.rodata.exec_ro_stub`
// with the flags of read-only data ("a": allocated, neither writable nor
// executable). The link scripts fold `.rodata.*` into `.rodata`, which
// starts on its own page and which the linker puts in a PT_LOAD segment
// without PF_X (`readelf -lW`), so the loader is told these bytes are not
// code. Nothing calls the symbol; the `exec-ro` mode branches to its
// address. `.balign 4`: aarch64 and riscv64 fetch from aligned addresses.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".pushsection .rodata.exec_ro_stub, \"a\", @progbits",
    ".balign 4",
    ".global exec_ro_stub",
    "exec_ro_stub:",
    "mov eax, {exit}",
    "xor edi, edi",
    "syscall",
    "2:",
    "jmp 2b",
    ".popsection",
    exit = const sys::SyscallNumber::Exit as u64,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".pushsection .rodata.exec_ro_stub, \"a\", %progbits",
    ".balign 4",
    ".global exec_ro_stub",
    "exec_ro_stub:",
    "mov x8, #{exit}",
    "mov x0, #0",
    "svc #0",
    "2:",
    "b 2b",
    ".popsection",
    exit = const sys::SyscallNumber::Exit as u64,
);
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".pushsection .rodata.exec_ro_stub, \"a\", @progbits",
    ".balign 4",
    ".global exec_ro_stub",
    "exec_ro_stub:",
    "li a7, {exit}",
    "li a0, 0",
    "ecall",
    "2:",
    "j 2b",
    ".popsection",
    exit = const sys::SyscallNumber::Exit as u64,
);

extern "C" {
    /// First byte of the stub above. Declared as data: this program never
    /// calls it, it takes its address.
    static exec_ro_stub: u8;
}

/// TUNING: ticks (10 ms each) the aarch64 `fp-fill` mode keeps rewriting
/// the FP/SIMD registers while yielding. Longer than the probe's own
/// 30-tick hold (`FP_SWITCH_TICKS` there), so a filler on the probe's CPU
/// interleaves with the whole of it.
#[cfg(target_arch = "aarch64")]
const FP_FILL_TICKS: u64 = 40;

/// The byte every lane of every vector register takes in `fp-fill`.
/// Distinct from anything the probe's pattern contains, so a register the
/// probe reads back with this value names which task wrote it.
#[cfg(target_arch = "aarch64")]
const FP_FILL_BYTE: u8 = 0xF1;

/// HARDWARE: the aarch64 FP/SIMD register file as the kernel's
/// `UserFpState` lays it out (ADR-041 § 4): v0-v31 at 16 bytes each, then
/// FPCR and FPSR as 64-bit words. 528 bytes.
#[cfg(target_arch = "aarch64")]
const FP_IMAGE_BYTES: usize = 528;

/// ARCHITECTURAL: the items `fp-fresh` counts: 32 vector registers, FPCR,
/// FPSR. Its exit code is how many of them were non-zero at entry.
#[cfg(target_arch = "aarch64")]
const FP_IMAGE_ITEMS: usize = 34;

/// The register image at entry, written by `_start_fp_capture` below
/// before any Rust code runs and never written again.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
struct FpImage([u8; FP_IMAGE_BYTES]);

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
static mut ENTRY_FP_IMAGE: FpImage = FpImage([0; FP_IMAGE_BYTES]);

// The ELF entry on aarch64 (`ENTRY(_start_fp_capture)` in link-aarch64.ld):
// store v0-v31, FPCR and FPSR exactly as the kernel's first `eret` into
// this program left them, then continue at the runtime's `_start`. Nothing
// runs before the first `stp`, so the image is what a new task is handed
// (ADR-041 § 2: the reset image, all zeros, on a correct kernel).
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global _start_fp_capture",
    "_start_fp_capture:",
    "adrp x0, ENTRY_FP_IMAGE",
    "add x0, x0, :lo12:ENTRY_FP_IMAGE",
    "stp q0,  q1,  [x0, #0]",
    "stp q2,  q3,  [x0, #32]",
    "stp q4,  q5,  [x0, #64]",
    "stp q6,  q7,  [x0, #96]",
    "stp q8,  q9,  [x0, #128]",
    "stp q10, q11, [x0, #160]",
    "stp q12, q13, [x0, #192]",
    "stp q14, q15, [x0, #224]",
    "stp q16, q17, [x0, #256]",
    "stp q18, q19, [x0, #288]",
    "stp q20, q21, [x0, #320]",
    "stp q22, q23, [x0, #352]",
    "stp q24, q25, [x0, #384]",
    "stp q26, q27, [x0, #416]",
    "stp q28, q29, [x0, #448]",
    "stp q30, q31, [x0, #480]",
    "mrs x1, fpcr",
    "mrs x2, fpsr",
    "str x1, [x0, #512]",
    "str x2, [x0, #520]",
    "b _start",
);

/// ARCHITECTURAL: the kernel GDT's user data selector (index 3, RPL 3; see
/// `.claude/rules/x86_64.md`). Ring 3 may load it into GS, which in 64-bit
/// mode sets GS's base to the descriptor's base, 0.
#[cfg(target_arch = "x86_64")]
const USER_DATA_SELECTOR: u16 = 0x1B;

/// TUNING: countdown iterations per spin chunk in the GS tick mode. Long
/// enough that the first chunk usually spans a timer tick (tens of ms
/// under QEMU's TCG emulation, about 15 ms at 5 GHz), short enough that
/// the tick check between chunks ends the mode soon after the ticks land.
#[cfg(target_arch = "x86_64")]
const GS_TICK_SPIN: u64 = 1 << 26;

/// TUNING: ticks (10 ms each) that must pass while the GS tick mode spins
/// in ring 3. A periodic local timer that advanced the clock this far has
/// interrupted this CPU in ring 3 at least once.
#[cfg(target_arch = "x86_64")]
const GS_TICK_MIN_TICKS: u64 = 3;

/// SCAFFOLDING: bound on spin chunks in the GS tick mode, so the mode
/// ends even if the clock stops.
/// Why: Convention 8 bounded iteration; 64 chunks is seconds under TCG.
/// Replace when: a ring-3 tick counter makes the clock check unnecessary.
#[cfg(target_arch = "x86_64")]
const GS_TICK_MAX_CHUNKS: u32 = 64;

/// TUNING: pages (16 MiB) the riscv64 `tp` mode maps before it faults. The
/// reap unmaps them one by one, each with a TLB shootdown, with
/// interrupts on, so it spans timer ticks under QEMU; a kernel that kept
/// the program's `tp` in `sscratch` takes one of those ticks through the
/// user-entry branch (the sandbox review's reproduction, 2026-11-24).
#[cfg(target_arch = "riscv64")]
const TP_REAP_PAGES: u32 = 4096;

/// TUNING: ticks (10 ms each) the 16 MiB mapping must take for the `tp`
/// mode to count. The reap unmaps the same pages one by one, each with a
/// TLB shootdown, so a mapping that spanned a tick says the reap will
/// too; one that did not says the stage would pass on any kernel, the
/// tick that once took the program's `tp` as the per-CPU pointer never
/// having come, and the mode exits 8 instead of faulting.
#[cfg(target_arch = "riscv64")]
const TP_REAP_MIN_MAP_TICKS: u64 = 1;

// No `endpoint:` here: the macro would register it before `run`, and the
// first write below has to come from a process that has registered none.
cambios_libsys_rt::service_main! {
    name: "REGRESS-VICTIM",
    main: run,
}

fn run() -> ! {
    // The probe's from-field stage reads this message's `from`. Its
    // result is not checked: the probe decides what a failure means.
    let _ = sys::write(PROBE_ENDPOINT, UNREGISTERED);
    // What the macro does for a row with an endpoint.
    let _ = sys::register_endpoint(VICTIM_ENDPOINT);
    cambios_libsys_rt::ready();
    if sys::write(PROBE_ENDPOINT, READY) < 0 {
        sys::print(b"[REGRESS-VICTIM] could not reach the probe\r\n");
        sys::exit(3);
    }
    let mut buf = [0u8; 96];
    let mode = match sys::recv_verified(VICTIM_ENDPOINT, &mut buf) {
        Some(msg) => msg.payload().first().copied().unwrap_or(0),
        None => {
            sys::print(b"[REGRESS-VICTIM] no mode message\r\n");
            sys::exit(4);
        }
    };
    if mode == MODE_REGISTER_HELD {
        register_held();
    }
    execute(mode);
    sys::print(b"[REGRESS-VICTIM] BUG: the instruction did not fault\r\n");
    sys::exit(2)
}

/// Run the x86_64 sequence `mode` names. Returns only when a sequence that
/// must fault did not.
#[cfg(target_arch = "x86_64")]
fn execute(mode: u8) {
    match mode {
        MODE_UD => {
            sys::print(b"[REGRESS-VICTIM] ud2\r\n");
            // SAFETY: deliberately faults. `ud2` is an invalid opcode in
            // every mode; the kernel must reap this program for it.
            unsafe { core::arch::asm!("ud2", options(nomem, nostack)) };
        }
        MODE_SS => {
            sys::print(b"[REGRESS-VICTIM] push through a non-canonical stack pointer\r\n");
            // SAFETY: deliberately faults. A push through a non-canonical
            // RSP faults before any memory is written (#SS on Intel
            // hardware; QEMU's TCG raises #GP). The program
            // never returns from here, so the clobbered stack pointer is
            // never used again.
            unsafe {
                core::arch::asm!(
                    "mov rsp, {bad}",
                    "push rax",
                    bad = in(reg) 0x8000_0000_0000_0000u64,
                    options(noreturn),
                )
            };
        }
        MODE_ICEBP => {
            sys::print(b"[REGRESS-VICTIM] int1\r\n");
            // SAFETY: deliberately faults. `int1` (0xF1, ICEBP) raises a
            // debug exception (#DB) from ring 3 regardless of the gate's
            // privilege level.
            unsafe { core::arch::asm!(".byte 0xf1", options(nomem, nostack)) };
        }
        MODE_TF => {
            sys::print(b"[REGRESS-VICTIM] trap flag set across syscall\r\n");
            // SAFETY: deliberately faults. Setting TF from ring 3 is legal;
            // the CPU waits one instruction after POPF before it starts
            // single-stepping, so the first trap lands after `syscall`. A kernel that masks TF
            // on entry runs the syscall and returns with the caller's TF
            // restored, and the next user instruction raises #DB in ring 3.
            // The registers the CPU and the kernel stub clobber are declared.
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "or qword ptr [rsp], 0x100",
                    "popfq",
                    "syscall",
                    inout("rax") sys::SyscallNumber::GetTime as u64 => _,
                    out("rcx") _,
                    out("r11") _,
                    out("rdi") _,
                    out("rsi") _,
                    out("rdx") _,
                    out("r8") _,
                    out("r9") _,
                    out("r10") _,
                )
            };
        }
        MODE_NT => {
            sys::print(b"[REGRESS-VICTIM] nested-task flag set across a yielding syscall\r\n");
            // SAFETY: sets NT (bit 14), which ring 3 may change with POPF.
            // NT has no effect in ring 3 here; the test is whether the
            // kernel carries it into ring 0, where an `iretq` with NT set
            // faults. The stack is balanced (pushfq / popfq).
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "or qword ptr [rsp], 0x4000",
                    "popfq",
                )
            };
            sys::yield_now();
            sys::yield_now();
            sys::print(b"[REGRESS-VICTIM] yielded with NT set; exiting normally\r\n");
            sys::exit(0);
        }
        MODE_GS_SYSCALL => {
            sys::print(b"[REGRESS-VICTIM] mov gs, then a syscall\r\n");
            load_user_gs();
            let _ = sys::get_time();
            sys::print(b"[REGRESS-VICTIM] the syscall returned; exiting normally\r\n");
            sys::exit(0);
        }
        MODE_GS_TICK => {
            sys::print(b"[REGRESS-VICTIM] mov gs, then timer ticks in ring 3\r\n");
            let start = sys::get_time();
            load_user_gs();
            // No syscall until the first chunk ends: the ticks that land
            // during it interrupt ring 3 with the GS base this program set.
            for _ in 0..GS_TICK_MAX_CHUNKS {
                spin(GS_TICK_SPIN);
                if sys::get_time().wrapping_sub(start) >= GS_TICK_MIN_TICKS {
                    sys::print(b"[REGRESS-VICTIM] ticks taken in ring 3; exiting normally\r\n");
                    sys::exit(0);
                }
            }
            sys::print(b"[REGRESS-VICTIM] the clock did not advance while spinning\r\n");
            sys::exit(6);
        }
        MODE_X87 => {
            sys::print(b"[REGRESS-VICTIM] fld1 (x87)\r\n");
            // SAFETY: deliberately faults: with CR0.EM set an x87
            // instruction raises #NM. On a kernel that leaves EM clear,
            // `fld1` pushes 1.0 onto the x87 stack and `fstp st(0)` pops
            // it, so the x87 stack is as it was; no memory is touched.
            unsafe {
                core::arch::asm!("fld1", "fstp st(0)", out("st(0)") _, options(nomem, nostack))
            };
        }
        MODE_RDTSC => {
            sys::print(b"[REGRESS-VICTIM] rdtsc\r\n");
            // SAFETY: deliberately faults: with CR4.TSD set `rdtsc` is #GP
            // outside ring 0. Otherwise it writes EDX:EAX, both declared.
            unsafe {
                core::arch::asm!(
                    "rdtsc",
                    out("eax") _,
                    out("edx") _,
                    options(nomem, nostack, preserves_flags),
                )
            };
        }
        MODE_SIDT => {
            sys::print(b"[REGRESS-VICTIM] sidt\r\n");
            let mut idtr = [0u8; 10];
            // SAFETY: deliberately faults: with CR4.UMIP set `sidt` is #GP
            // outside ring 0. Otherwise it stores the 10-byte IDTR image
            // (limit, base) into `idtr`, a local buffer of exactly that size.
            unsafe {
                core::arch::asm!(
                    "sidt [{}]",
                    in(reg) idtr.as_mut_ptr(),
                    options(nostack, preserves_flags),
                )
            };
            core::hint::black_box(&idtr);
        }
        MODE_SYSRET_SS => {
            sys::print(b"[REGRESS-VICTIM] SS after a syscall returns\r\n");
            // The syscall returns through `sysretq`, which loads SS from
            // the kernel's STAR base: Intel forces RPL 3 into it, AMD does
            // not. If a tick lands between the return and the read, the
            // `iretq` back reloads the same selector (or, with RPL 0, the
            // kernel takes #GP there and the run fails on that).
            let _ = sys::get_time();
            let ss: u16;
            // SAFETY: reads the SS selector into a register; it touches no
            // memory and no flags.
            unsafe {
                core::arch::asm!(
                    "mov {ss:x}, ss",
                    ss = out(reg) ss,
                    options(nomem, nostack, preserves_flags),
                )
            };
            if ss == USER_DATA_SELECTOR {
                sys::print(b"[REGRESS-VICTIM] SS is the user data selector with RPL 3; exiting normally\r\n");
                sys::exit(0);
            }
            sys::print(b"[REGRESS-VICTIM] SS is not the user data selector with RPL 3\r\n");
            sys::exit(10);
        }
        MODE_EXEC_RO => exec_ro(),
        _ => unknown_mode(),
    }
}

/// Run the riscv64 sequence `mode` names. Returns only when a sequence that
/// must fault did not.
#[cfg(target_arch = "riscv64")]
fn execute(mode: u8) {
    match mode {
        MODE_TP_REAP => {
            sys::print(b"[REGRESS-VICTIM] map 16 MiB, set tp, then fault\r\n");
            let start = sys::get_time();
            if sys::allocate(TP_REAP_PAGES) <= 0 {
                sys::print(b"[REGRESS-VICTIM] allocate failed\r\n");
                sys::exit(7);
            }
            let map_ticks = sys::get_time().wrapping_sub(start);
            print_ticks(b"[REGRESS-VICTIM] mapping took ", map_ticks);
            if map_ticks < TP_REAP_MIN_MAP_TICKS {
                sys::print(b"[REGRESS-VICTIM] the mapping did not span a tick; the reap would not either\r\n");
                sys::exit(8);
            }
            // SAFETY: deliberately faults. `tp` is an ordinary user
            // register (the thread pointer; this program has no
            // thread-local storage) and nothing runs after this block, so
            // the value written to it is never used here. The store to
            // address 16 faults (page 0 is never mapped), and the kernel
            // must reap the program with `tp` still holding 0xdead0000.
            unsafe {
                core::arch::asm!("li tp, 0xdead0000", "sd zero, 16(zero)", options(noreturn, nostack))
            };
        }
        MODE_FP_OFF => {
            sys::print(b"[REGRESS-VICTIM] fmv.d.x (one floating-point instruction)\r\n");
            // SAFETY: deliberately faults: with `sstatus.FS` = Off every
            // floating-point instruction is an illegal-instruction trap
            // (ADR-041 § 4). On a kernel that left FS on, the instruction
            // moves zero into ft0, declared clobbered; no memory is touched.
            unsafe {
                core::arch::asm!("fmv.d.x ft0, zero", out("ft0") _, options(nomem, nostack, preserves_flags))
            };
        }
        MODE_EXEC_RO => exec_ro(),
        _ => unknown_mode(),
    }
}

/// Run the aarch64 sequence `mode` names. Every mode ends in `exit` or in
/// the fault it is reaped for; the function returns only for an unknown
/// mode's `unknown_mode`, which does not return either.
#[cfg(target_arch = "aarch64")]
fn execute(mode: u8) {
    match mode {
        MODE_FP_FILL => {
            sys::print(b"[REGRESS-VICTIM] filling v0-v31, FPCR and FPSR across yields\r\n");
            let deadline = sys::get_time().wrapping_add(FP_FILL_TICKS);
            // Bounded by the tick counter, which the timer advances; each
            // iteration rewrites the registers, so every time this program
            // is on a CPU it leaves its values there.
            while sys::get_time() < deadline {
                fill_fp_registers(FP_FILL_BYTE);
                sys::yield_now();
            }
            sys::print(b"[REGRESS-VICTIM] filled; exiting normally\r\n");
            sys::exit(0);
        }
        MODE_FP_FRESH => {
            let nonzero = entry_fp_nonzero_items();
            sys::print(b"[REGRESS-VICTIM] FP/SIMD items non-zero at entry: ");
            print_dec(nonzero as u64);
            sys::print(b"\r\n");
            sys::exit(nonzero);
        }
        MODE_EXEC_RO => exec_ro(),
        _ => unknown_mode(),
    }
}

/// Write `byte` into every lane of v0-v31 and zero FPCR and FPSR.
#[cfg(target_arch = "aarch64")]
fn fill_fp_registers(byte: u8) {
    // SAFETY: writes registers only, no memory, no stack. Every vector
    // register and both control registers are declared clobbered through
    // `clobber_abi("C")` (all of v0-v31 on aarch64); FPCR = 0 and FPSR = 0
    // are the architectural defaults this program runs under anyway.
    unsafe {
        core::arch::asm!(
            "dup v0.16b, {b:w}",  "dup v1.16b, {b:w}",  "dup v2.16b, {b:w}",  "dup v3.16b, {b:w}",
            "dup v4.16b, {b:w}",  "dup v5.16b, {b:w}",  "dup v6.16b, {b:w}",  "dup v7.16b, {b:w}",
            "dup v8.16b, {b:w}",  "dup v9.16b, {b:w}",  "dup v10.16b, {b:w}", "dup v11.16b, {b:w}",
            "dup v12.16b, {b:w}", "dup v13.16b, {b:w}", "dup v14.16b, {b:w}", "dup v15.16b, {b:w}",
            "dup v16.16b, {b:w}", "dup v17.16b, {b:w}", "dup v18.16b, {b:w}", "dup v19.16b, {b:w}",
            "dup v20.16b, {b:w}", "dup v21.16b, {b:w}", "dup v22.16b, {b:w}", "dup v23.16b, {b:w}",
            "dup v24.16b, {b:w}", "dup v25.16b, {b:w}", "dup v26.16b, {b:w}", "dup v27.16b, {b:w}",
            "dup v28.16b, {b:w}", "dup v29.16b, {b:w}", "dup v30.16b, {b:w}", "dup v31.16b, {b:w}",
            "msr fpcr, xzr",
            "msr fpsr, xzr",
            b = in(reg) byte as u32,
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        )
    };
}

/// How many of the 34 items of the entry image (v0-v31, FPCR, FPSR) hold
/// a non-zero value. Volatile reads: the static is written by assembly the
/// compiler never sees.
#[cfg(target_arch = "aarch64")]
fn entry_fp_nonzero_items() -> u32 {
    let base = core::ptr::addr_of!(ENTRY_FP_IMAGE) as *const u8;
    let mut nonzero = 0u32;
    for item in 0..FP_IMAGE_ITEMS {
        // v0-v31 are 16 bytes each at 16 * item; FPCR and FPSR are 8-byte
        // words at 512 and 520.
        let (off, len) = if item < 32 { (16 * item, 16) } else { (512 + 8 * (item - 32), 8) };
        let any = (0..len).any(|i| {
            // SAFETY: `off + i` < 528, inside `ENTRY_FP_IMAGE`, a mapped,
            // aligned static this program owns; nothing writes it after
            // `_start_fp_capture`, so a read cannot race a write.
            unsafe { core::ptr::read_volatile(base.add(off + i)) != 0 }
        });
        if any {
            nonzero += 1;
        }
    }
    nonzero
}

/// Print `n` in decimal (no formatting machinery in this program).
#[cfg(target_arch = "aarch64")]
fn print_dec(n: u64) {
    let mut digits = [b'0'; 20];
    let mut i = digits.len();
    let mut n = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    sys::print(&digits[i..]);
}

/// Print `prefix`, a tick count in decimal, and " tick(s)".
#[cfg(target_arch = "riscv64")]
fn print_ticks(prefix: &[u8], ticks: u64) {
    // 20 digits hold any u64; filled from the right.
    let mut digits = [b'0'; 20];
    let mut i = digits.len();
    let mut n = ticks;
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    sys::print(prefix);
    sys::print(&digits[i..]);
    sys::print(b" tick(s)\r\n");
}

/// The `exec-ro` mode: branch to [`exec_ro_stub`] in read-only data. On a
/// correct kernel the instruction fetch faults and the program is reaped;
/// on one that maps read-only data executable the stub runs and the
/// program exits 0.
fn exec_ro() -> ! {
    sys::print(b"[REGRESS-VICTIM] branch into read-only data\r\n");
    let stub = core::ptr::addr_of!(exec_ro_stub);
    // SAFETY: deliberately faults: the target page is mapped without
    // execute permission on a correct kernel. If it is executable, the
    // bytes there are a complete `exit(0)` in libsys's syscall convention
    // followed by a branch to itself, so control never comes back and no
    // register or stack state of this function is used again (`noreturn`).
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("jmp {stub}", stub = in(reg) stub, options(noreturn, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("br {stub}", stub = in(reg) stub, options(noreturn, nostack));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("jr {stub}", stub = in(reg) stub, options(noreturn, nostack));
    }
}

/// The `register-held` mode: register [`HELD_ENDPOINT`], which the probe
/// registered first and still holds. No manifest row reserves it, so it is
/// first-come (ADR-018 § 3): a correct kernel refuses and this program
/// exits 0. A kernel that grants the registration has handed this program
/// the right to read the probe's queue and has cleared that queue; this
/// program then exits 9.
fn register_held() -> ! {
    sys::print(b"[REGRESS-VICTIM] register an endpoint another process holds\r\n");
    if sys::register_endpoint(HELD_ENDPOINT) < 0 {
        sys::exit(0)
    }
    sys::print(b"[REGRESS-VICTIM] BUG: the registration was granted\r\n");
    sys::exit(9)
}

fn unknown_mode() -> ! {
    sys::print(b"[REGRESS-VICTIM] unknown mode\r\n");
    sys::exit(5)
}

/// Load [`USER_DATA_SELECTOR`] into GS from ring 3. A kernel that trusts
/// whatever GS base is live when it enters ring 0 then addresses its
/// per-CPU block at 0.
#[cfg(target_arch = "x86_64")]
fn load_user_gs() {
    // SAFETY: loads a selector ring 3 may load (a DPL-3 data descriptor);
    // it sets GS's base to 0, and this program never addresses through GS.
    unsafe {
        core::arch::asm!(
            "mov gs, {sel:x}",
            sel = in(reg) USER_DATA_SELECTOR,
            options(nomem, nostack, preserves_flags),
        )
    };
}

/// Count `n` down to zero in a register: ring-3 time with no syscall.
#[cfg(target_arch = "x86_64")]
fn spin(n: u64) {
    // SAFETY: a register-only loop; it touches no memory and no stack.
    unsafe {
        core::arch::asm!(
            "2:",
            "dec {n}",
            "jnz 2b",
            n = inout(reg) n => _,
            options(nomem, nostack),
        )
    };
}
