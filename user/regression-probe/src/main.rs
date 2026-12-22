// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors

//! regression-probe — reruns, from ring 3, the reproductions of kernel
//! findings that have been fixed, so a later change that reopens one fails
//! a boot instead of going unnoticed.
//!
//! Each stage is the user-side half of a probe that demonstrated a finding
//! under QEMU before its fix. It prints one line, `[REGRESS] PASS <id>: ...`
//! or `[REGRESS] FAIL <id>: ...`, saying in plain words what the kernel must
//! (or must not) do, and the run ends with `[REGRESS] done: N pass, M fail`.
//!
//! The manifest row that spawns this probe carries `profile = ["regress"]`,
//! so no shipping image runs it. `make run-regress` builds the x86_64 image
//! with `MANIFEST_PROFILES=default,regress` and requires the `done` line
//! with `0 fail`, plus the kernel's own `[sched]` line for the reaper stage.
//!
//! Stages:
//! - **R4 control**: the kernel writes a syscall result into a writable
//!   stack buffer. Must still land, or the R4 check below proves nothing.
//! - **R4** (user copies ignored page permissions, fixed `bb32b7b`): the
//!   kernel is asked to write into this process's read-only `.rodata`. The
//!   call must fail and the bytes stay unchanged.
//! - **R1** (`SYS_MAP_MMIO` mapped the kernel image writable and panicked on
//!   an address at or above 2^52, fixed `425bc05`): mapping physical memory
//!   that is not inside a device BAR must be refused. One address per
//!   class: firmware or interrupt-controller pages the old deny-list (refuse
//!   only usable RAM) mapped, and one above 2^52.
//! - **Reaper** (the idle-loop reaper stopped after the boot wave, so later
//!   exits leaked their kernel stack, page tables and task slot; ADR-034 §
//!   Divergence 2026-11-24): after the wave has settled, spawn `faultme`
//!   several times and wait for each. Every child faults and is reaped.
//!   The probe checks that each spawn and wait completes; the kernel's
//!   `[sched]` line at tick 2000 (x86_64) shows whether the reaper kept up
//!   (pending and high-water at most 1 per CPU), and `make run-regress`
//!   requires that line.
//! - **Trap stages** (they run before the reaper stage): spawn
//!   `regress-victim`, wait for it to report that it is
//!   listening on its endpoint, send it one mode byte, and wait for it. It
//!   executes the sequence the byte names; `TRAP_STAGES` lists each stage
//!   with the result a correct kernel gives. On x86_64 these are the ADR-040
//!   entry fixes: exceptions that had no handler and halted the kernel
//!   (§ 4), flags carried across `syscall` (§ 5), a GS base set from ring 3
//!   (§ 2), control-register state (§ 6). On riscv64 the child sets `tp`
//!   and faults with 16 MiB mapped, so its reap spans timer ticks; the trap
//!   vector used to leave the program's `tp` in `sscratch`, and a tick
//!   during the reap took it as the per-CPU pointer (§ 9). A stage passes
//!   when the child ends with the expected result and the probe itself is
//!   still running. `SYS_WAIT_TASK` does not yet say which fault (ADR-019's
//!   `ExitInfo`); the kernel's `[Fault]` line in the log does. riscv64's
//!   second stage executes one floating-point instruction, which
//!   `sstatus.FS` = Off must trap (ADR-041 § 4). `trap-exec-ro`, on all
//!   three architectures (it is aarch64's whole table): the child branches
//!   to a complete `exit(0)` sequence held in its `.rodata`, which its ELF
//!   marks readable and not executable. The loader used to map every
//!   non-writable segment with the code-page flags, so the sequence ran
//!   and the child exited 0 (the memory core review's M9, 2026-11-24); a
//!   correct kernel reaps it on the instruction fetch.
//! - **FP/SIMD stages** (aarch64, ADR-041 § 2 and § 3; they run before the
//!   reaper stage). `fp-switch`: the probe starts several `regress-victim`
//!   fillers, which keep writing their own pattern into v0-v31, FPCR and
//!   FPSR while yielding (spawn-time placement spreads them over the CPUs,
//!   so at least one shares the probe's), then loads its own pattern into
//!   the same registers and holds it in one assembly block across spins,
//!   `yield` and `get-time` syscalls for at least 30 ticks, and reads the
//!   registers back. On a kernel that saves no FP state the fillers'
//!   bytes come back; on a correct kernel the pattern does. The syscalls
//!   inside the block are a kernel-property check (ADR-041 § 1: the
//!   soft-float kernel writes no vector register), not an ABI test: § 5
//!   promises no vector register across a syscall, and this part of the
//!   stage is rewritten the day a kernel path uses the unit. `fp-fresh`:
//!   after the registers of both CPUs have been filled, a new
//!   `regress-victim` reports how many of its 34 FP/SIMD items (v0-v31,
//!   FPCR, FPSR) were non-zero at its first instruction. A correct kernel
//!   hands a new task the reset image: 0.

//! - **ep-takeover** (`SYS_REGISTER_ENDPOINT` granted any caller an
//!   endpoint the manifest does not reserve, whoever was already receiving
//!   on it, and cleared its queue; ADR-018 § 3 makes such an endpoint
//!   first-come): the probe registers endpoint 40, which no manifest row
//!   reserves, and sends itself one message there. Then `regress-victim`,
//!   a process with a different Principal, registers the same endpoint.
//!   The kernel must refuse it (the child exits 0; 9 if it was granted)
//!   and the probe's message must still be in the queue. The control
//!   before it checks that the first registration of an unreserved
//!   endpoint still succeeds.
//! - **from-unregistered**, **from-named**, **ep-zero** (the `from` of a
//!   message, which its receiver answers, fell back to the sender's
//!   process slot when the sender had registered no endpoint: a number in
//!   the endpoint namespace that usually named another service; sandbox
//!   review R10). `regress-victim` writes to the probe before it registers
//!   anything and again after: the first message must carry 0, the second
//!   its endpoint. The probe then sends itself messages on endpoint 40:
//!   with no endpoint named the kernel must write its first (59); naming
//!   40, which it holds, 40; naming `regress-victim`'s endpoint or one
//!   nobody holds must be refused. Last, endpoint 0 itself: registering
//!   it and sending to it must both fail, so "no endpoint" can never be
//!   somebody's queue.
//! - **ep-rights** (`SYS_REGISTER_ENDPOINT` granted every right on the
//!   endpoint, `delegate` and `revoke` included, to whoever registered it;
//!   sandbox review R11). The probe, registrant of endpoint 40, asks the
//!   kernel to revoke the capability the first boot-wave processes hold on
//!   it. Every call must be refused: a registration confers send and
//!   receive, and no manifest row gives this process `revoke`.
//! - **denial-record** (about 50 of the 59 `PermissionDenied` returns in the
//!   syscall dispatcher emitted no audit record; the fail-closed rule is
//!   deny and audit): the probe makes two calls a handler must refuse. A
//!   receive on endpoint 41, which this process holds no right on: the
//!   capability table's refusal, `cap.denied`. A spawn of `fs-service`, a
//!   boot-wave row only init may spawn: the handler's own refusal,
//!   `enforce.syscall_denied`. The policy service allows both syscalls for
//!   this row, so the refusals come from the handlers, which is where the
//!   records were missing. The probe checks that both return
//!   `PermissionDenied`; it cannot read the audit ring, so
//!   `make run-regress` requires the two lines audit-tail prints for the
//!   records (`cap.denied … endpoint=41`, `enforce.syscall_denied …
//!   syscall=25`).
//! - **unasked** (a refused `exit` returns to a program with nothing left
//!   to do, and the policy check refused at once when its pending table or
//!   the query queue was full; ADR-006 § Failure modes). No gate refuses
//!   `exit` or `yield`, and no manifest row lists either, so under an
//!   enforcing policy service a `yield` that were asked about would come
//!   back `PermissionDenied`. The probe issues one directly and requires
//!   0. The `exit` half is carried by every stage that waits for
//!   `regress-victim`'s exit code: an `exit` that were refused would leave
//!   the child spinning and the wait would never return.
//! - **fs-delete** (a finding in a service, not the kernel: fs-service
//!   passed every DELETE to the kernel, which sees fs-service as the owner
//!   of all it stores, so any client could delete any object stored
//!   through it; found 2026-12-16). The probe asks fs-service to delete
//!   the object behind the seeded name `readme.txt`, which fs-service
//!   stored itself: refused, and the object still reads back. It then
//!   stores the same bytes and asks again: the hash comes back, the right
//!   to delete does not. The control stores an object of the probe's own
//!   and deletes it.
//! - **fs-names** (the same service, its name commands: PUT_BY_NAME,
//!   RENAME and REMOVE recorded a name's owner and never compared it, so
//!   any client could re-point, rename or remove another's name; found
//!   2026-12-21). The probe asks for each of the three on `readme.txt`:
//!   all refused, and the name still resolves to the same object. The
//!   control binds, renames and removes a name of the probe's own.

#![no_std]
#![no_main]

use cambios_libfs_proto as fsp;
use cambios_libsys as sys;

cambios_libsys_rt::service_main! {
    name: "REGRESSION-PROBE",
    main: run,
}

/// The R4 target: 32 bytes in `.rodata`, which the linker script puts on
/// its own page, mapped read-only to ring 3. Never written by this program.
#[used]
static RO_TARGET: [u8; 32] = [0xAA; 32];

/// TUNING: the tick after which the reaper stage starts. Well past the
/// boot wave (the idle-loop reaper last ran at tick 4 to 14 in the
/// measurements that found the bug) and well before the kernel's `[sched]`
/// line at tick 2000, so every child's death lands in the window that line
/// reports on.
const REAPER_STAGE_TICK: u64 = 1000;

/// TUNING: children spawned by the reaper stage. Two or more deaths per CPU
/// on a two-CPU QEMU are what make an unreaped backlog visible as
/// `pending > 1`; four covers both CPUs under least-populated placement.
const REAPER_CHILDREN: usize = 4;

/// ARCHITECTURAL: this probe's endpoint (its manifest row): regress-victim
/// reports there that it is listening.
const PROBE_ENDPOINT: u32 = 59;

/// ARCHITECTURAL: regress-victim's endpoint (its manifest row): the probe
/// sends the mode byte there.
const VICTIM_ENDPOINT: u32 = 60;

/// What regress-victim sends once it is listening.
const VICTIM_READY: &[u8] = b"victim-ready";

/// What regress-victim sends before it registers an endpoint (shared with
/// `user/regress-victim`; keep the two in step).
const VICTIM_UNREGISTERED: &[u8] = b"victim-unregistered";

/// ARCHITECTURAL: an endpoint no manifest row reserves and no process
/// registers. The from-field stage names it as the endpoint to be
/// answered on and must be refused. Not [`UNHELD_ENDPOINT`]: the
/// denial-record stage's required audit line names that one, and a
/// refusal here must not be able to satisfy it.
const UNNAMEABLE_ENDPOINT: u32 = 42;

/// What the from-field stage sends itself.
const FROM_MARKER: &[u8] = b"from-field";

/// TUNING: process slots the ep-rights stage aims a revoke at, from slot
/// 1 (init) up. The first boot-wave services occupy them for the whole
/// run and each holds send on every endpoint, so one live target is
/// enough for a wrong kernel to show; four keeps the stage's refusals to
/// four audit records.
const REVOKE_TARGET_SLOTS: u64 = 4;

/// HARDWARE: `SyscallError::InvalidArg` as a program sees it (the syscall
/// ABI's error code, `cambios-abi`).
const INVALID_ARG: i64 = -1;

/// TUNING: ticks (2 s at 100 Hz) the probe waits for fs-service to answer
/// one request. An answer takes a few ticks under QEMU; the first request
/// after boot may also wait for the kernel's block-driver handshake.
const FS_REPLY_TICKS: u64 = 200;

/// A name fs-service binds at boot to an object it stores itself
/// (`seed_demo_objects` in `user/fs-service`; keep the two in step).
const SEEDED_NAME: &[u8] = b"readme.txt";

/// The first bytes of the object the fs-delete stage stores as its own.
const OWN_OBJECT_TAG: &[u8] = b"regression-probe fs-delete ";

/// The fs-names stage's names: the one it asks to rename the seeded name
/// to, and its own before and after a rename. No service binds them.
const TAKEN_NAME: &[u8] = b"regress-taken";
const OWN_NAME: &[u8] = b"regress-own";
const OWN_NAME_RENAMED: &[u8] = b"regress-own-renamed";

/// What the fs-names stage stores under a name.
const NAMED_CONTENT: &[u8] = b"regression-probe fs-names\n";

/// TUNING: ticks (5 s at 100 Hz) the probe waits for regress-victim to
/// report that it is listening before the stage fails. A spawn and the
/// child's first syscalls take a few ticks under QEMU.
const VICTIM_READY_TICKS: u64 = 500;

/// regress-victim's aarch64 mode bytes (shared with `user/regress-victim`;
/// keep the two in step): fill the FP/SIMD registers across yields, and
/// report the registers at entry.
#[cfg(target_arch = "aarch64")]
const MODE_FP_FILL: u8 = 12;
#[cfg(target_arch = "aarch64")]
const MODE_FP_FRESH: u8 = 13;

/// TUNING: fillers the fp-switch stage runs beside itself. Spawn-time
/// placement homes each on the CPU with the fewest tasks, so with two
/// CPUs and four fillers at least one lands on the probe's CPU and
/// interleaves with its hold; a soft-float kernel that saves no FP state
/// leaves nothing else that would overwrite the probe's registers.
#[cfg(target_arch = "aarch64")]
const FP_FILLERS: usize = 4;

/// TUNING: ticks (10 ms each) the probe holds its pattern in the FP/SIMD
/// registers across spins, yields and syscalls. ADR-041 § Sequencing step
/// 3 asks for at least 30; the fillers run 40 (`FP_FILL_TICKS` in
/// regress-victim), so they outlast the hold.
#[cfg(target_arch = "aarch64")]
const FP_SWITCH_TICKS: u64 = 30;

/// TUNING: register countdown between two syscalls of the hold loop:
/// ring-3 time in which a timer tick can preempt the probe with the
/// pattern live. About a millisecond under QEMU's TCG; small enough that
/// the yields still come often.
#[cfg(target_arch = "aarch64")]
const FP_SPIN: u64 = 1 << 20;

/// HARDWARE: v0-v31 at 16 bytes each, then FPCR and FPSR as 64-bit words:
/// the kernel's `UserFpState` layout (ADR-041 § 4), 528 bytes.
#[cfg(target_arch = "aarch64")]
const FP_IMAGE_BYTES: usize = 528;

/// The FPCR value the probe holds: RMode = 01 (round towards plus
/// infinity, bits 23:22), FZ (bit 24) and DN (bit 25) set. Three
/// implemented control bits that read back as written, none of them a
/// trap enable.
#[cfg(target_arch = "aarch64")]
const FP_PATTERN_FPCR: u64 = 0x0340_0000;

/// The FPSR value the probe holds: the five cumulative exception flags
/// (bits 4:0), IDC (bit 7) and QC (bit 27), all sticky and writable.
#[cfg(target_arch = "aarch64")]
const FP_PATTERN_FPSR: u64 = 0x0800_009F;

/// What `SYS_WAIT_TASK` returns for a child the kernel reaped for a fault:
/// the kernel's `reap::FAULTED_EXIT_CODE` (`i32::MIN`), sign-extended.
const FAULTED: i64 = i32::MIN as i64;

/// The 528-byte register image the fp-switch stage loads and reads back.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
struct FpImage([u8; FP_IMAGE_BYTES]);

#[cfg(target_arch = "aarch64")]
impl FpImage {
    /// The probe's pattern: every vector register distinct, every lane
    /// distinct within it, no byte equal to the fillers' 0xF1, and the
    /// two control-register values above.
    fn pattern() -> FpImage {
        let mut img = FpImage([0; FP_IMAGE_BYTES]);
        for reg in 0..32usize {
            for lane in 0..16usize {
                let b = (reg as u8).wrapping_mul(13).wrapping_add((lane as u8).wrapping_mul(5)).wrapping_add(0x21);
                img.0[16 * reg + lane] = if b == 0xF1 { 0x22 } else { b };
            }
        }
        img.0[512..520].copy_from_slice(&FP_PATTERN_FPCR.to_le_bytes());
        img.0[520..528].copy_from_slice(&FP_PATTERN_FPSR.to_le_bytes());
        img
    }

    /// Index of the first of the 34 items (v0-v31, FPCR, FPSR) that
    /// differs between `self` and `other`, or `None` if none does.
    fn first_difference(&self, other: &FpImage) -> Option<usize> {
        (0..34).find(|&item| {
            let (off, len) = if item < 32 { (16 * item, 16) } else { (512 + 8 * (item - 32), 8) };
            self.0[off..off + len] != other.0[off..off + len]
        })
    }
}

/// The x86_64 trap stages: regress-victim's mode byte (shared with
/// `user/regress-victim`; keep the two in step), the stage id, and what a
/// correct kernel does. `trap-badstack` is #SS on Intel hardware, which had
/// no handler before ADR-040; QEMU's TCG raises #GP for it instead, which
/// did, so under QEMU that stage also passes on a kernel without the fix
/// and only `trap-UD` and `trap-ICEBP` tell the two apart.
///
/// The fourth value is the `SYS_WAIT_TASK` result a correct kernel gives:
/// [`FAULTED`] for the stages whose instruction must fault in ring 3, 0
/// for trap-NT and the two GS stages, where the program must simply
/// finish (the danger was the kernel faulting on state the program set:
/// its own `iretq` on NT, its per-CPU reads through a GS base the program
/// loaded), and for trap-SS-sysret, where the program reads its own SS: on
/// an AMD CPU a `STAR` base of RPL 0 left it at 0x18, and the kernel's next
/// `iretq` to the program faulted in ring 0 (`gdt::SYSRET_BASE`). Intel
/// CPUs and QEMU's software emulation force the RPL, so there the stage
/// passes on a kernel without the fix. The last is the CPU feature the
/// stage needs: the kernel turns
/// UMIP on only where the CPU reports it (ADR-040 § 6), so trap-UMIP is
/// skipped, not counted, on a CPU without it.
#[cfg(target_arch = "x86_64")]
const TRAP_STAGES: [(u8, &[u8], &[u8], i64, Requires); 12] = [
    (1, b"trap-UD", b"a ring-3 ud2 (invalid opcode) reaps the program and the kernel runs on", FAULTED, Requires::Nothing),
    (2, b"trap-badstack", b"a ring-3 push through a non-canonical stack pointer reaps the program and the kernel runs on", FAULTED, Requires::Nothing),
    (3, b"trap-ICEBP", b"a ring-3 int1 (#DB) reaps the program and the kernel runs on", FAULTED, Requires::Nothing),
    (4, b"trap-TF", b"a trap flag set across syscall single-steps nothing in the kernel; the program is reaped for #DB back in ring 3", FAULTED, Requires::Nothing),
    (5, b"trap-NT", b"a nested-task flag set across a yielding syscall does not reach the kernel's iretq; the program exits normally", 0, Requires::Nothing),
    (6, b"trap-GS-syscall", b"a ring-3 mov gs followed by a syscall does not move the kernel's per-CPU base; the program exits normally", 0, Requires::Nothing),
    (7, b"trap-GS-tick", b"a ring-3 mov gs followed by timer ticks in ring 3 does not move the kernel's per-CPU base; the program exits normally", 0, Requires::Nothing),
    (8, b"trap-x87", b"an x87 instruction in ring 3 reaps the program: no FP register state exists while none is saved across a switch", FAULTED, Requires::Nothing),
    (9, b"trap-rdtsc", b"rdtsc in ring 3 reaps the program: a program's time comes from the kernel", FAULTED, Requires::Nothing),
    (10, b"trap-UMIP", b"sidt in ring 3 reaps the program: the IDT's kernel address stays in ring 0", FAULTED, Requires::Umip),
    (17, b"trap-SS-sysret", b"a program's SS after a syscall returns has RPL 3, which AMD's sysretq does not force; the program exits normally", 0, Requires::Nothing),
    (MODE_EXEC_RO, b"trap-exec-ro", EXEC_RO_WHAT, FAULTED, Requires::Nothing),
];

/// The riscv64 trap stage: regress-victim's mode byte, the stage id, what
/// a correct kernel does, and the expected `SYS_WAIT_TASK` result, as in
/// the x86_64 table. The program sets `tp`, the register riscv64 user code
/// owns and the kernel's trap vector swaps with `sscratch`, then faults
/// after mapping enough memory that its reap spans timer ticks with
/// interrupts on (ADR-040 § 9).
#[cfg(target_arch = "riscv64")]
const TRAP_STAGES: [(u8, &[u8], &[u8], i64, Requires); 3] = [
    (11, b"trap-tp-reap", b"a fault with tp set reaps the program; the ticks during the reap do not take the program's tp as the per-CPU pointer", FAULTED, Requires::Nothing),
    (14, b"trap-fp-off", b"a floating-point instruction in U-mode reaps the program: sstatus.FS is Off and no FP state exists while none is saved across a switch", FAULTED, Requires::Nothing),
    (MODE_EXEC_RO, b"trap-exec-ro", EXEC_RO_WHAT, FAULTED, Requires::Nothing),
];

/// The aarch64 trap stage, in the shape of the other two tables. The
/// FP/SIMD stages are not in it: they need more than one child and a
/// register hold in the probe itself (`stage_fp`).
#[cfg(target_arch = "aarch64")]
const TRAP_STAGES: [(u8, &[u8], &[u8], i64, Requires); 1] = [
    (MODE_EXEC_RO, b"trap-exec-ro", EXEC_RO_WHAT, FAULTED, Requires::Nothing),
];

/// regress-victim's `exec-ro` mode byte, the same on every architecture
/// (shared with `user/regress-victim`; keep the two in step).
const MODE_EXEC_RO: u8 = 15;

/// regress-victim's `register-held` mode byte, the same on every
/// architecture (shared with `user/regress-victim`; keep the two in step).
const MODE_REGISTER_HELD: u8 = 16;

/// ARCHITECTURAL: an endpoint no manifest row reserves (manifest.toml's
/// endpoint map), so its registration is first-come. The ep-takeover stage
/// registers it and regress-victim then tries to (shared with
/// `user/regress-victim`; keep the two in step).
const HELD_ENDPOINT: u32 = 40;

/// What the probe sends itself on [`HELD_ENDPOINT`] before the takeover
/// attempt, and must still find there after it.
const HELD_MARKER: &[u8] = b"held-by-the-probe";

/// ARCHITECTURAL: an endpoint no manifest row reserves and no process
/// registers, so this process holds no right on it. The denial-record
/// stage receives on it; `make run-regress` names it in a required line.
const UNHELD_ENDPOINT: u32 = 41;

/// A boot-wave manifest row on every architecture: only init may spawn it.
const INIT_ONLY_ROW: &[u8] = b"fs-service";

/// HARDWARE: `SyscallError::PermissionDenied` as a program sees it (the
/// syscall ABI's error code, `cambios-abi`).
const PERMISSION_DENIED: i64 = -2;

/// What a correct kernel does in `trap-exec-ro`.
const EXEC_RO_WHAT: &[u8] =
    b"a branch into the program's own read-only data reaps it: read-only user pages are not executable";

/// A CPU feature a trap stage needs before its expectation holds.
#[derive(Clone, Copy)]
enum Requires {
    Nothing,
    /// CPUID leaf 7, subleaf 0, ECX bit 2.
    #[cfg(target_arch = "x86_64")]
    Umip,
}

impl Requires {
    /// Whether this CPU has the feature. CPUID is unprivileged: ring 3
    /// reads the same leaf the kernel decided from. Leaf 0 first, because
    /// leaf 7 means nothing on a CPU whose highest basic leaf is below it.
    fn met(self) -> bool {
        match self {
            Requires::Nothing => true,
            #[cfg(target_arch = "x86_64")]
            Requires::Umip => {
                core::arch::x86_64::__cpuid(0).eax >= 7
                    && core::arch::x86_64::__cpuid_count(7, 0).ecx & (1 << 2) != 0
            }
        }
    }
}

/// Physical addresses `SYS_MAP_MMIO` must refuse on this architecture: none
/// lies inside a device BAR. The first ones are pages the old deny-list
/// (refuse only usable RAM) mapped user-writable; the last is above the
/// 52-bit physical-address limit, which used to panic the kernel.
#[cfg(target_arch = "x86_64")]
const NON_DEVICE_ADDRESSES: [(u64, &[u8]); 4] = [
    (0x000F_0000, b"legacy BIOS ROM"),
    (0xFEC0_0000, b"I/O APIC registers (not a PCI BAR)"),
    (0xFEE0_0000, b"local APIC registers (not a PCI BAR)"),
    (1 << 52, b"above the 52-bit physical limit"),
];
#[cfg(target_arch = "aarch64")]
const NON_DEVICE_ADDRESSES: [(u64, &[u8]); 4] = [
    (0x0800_0000, b"GIC distributor (not a PCI BAR)"),
    (0x0900_0000, b"PL011 UART (not a PCI BAR)"),
    (0x4000_0000, b"start of RAM"),
    (1 << 52, b"above the 52-bit physical limit"),
];
#[cfg(target_arch = "riscv64")]
const NON_DEVICE_ADDRESSES: [(u64, &[u8]); 4] = [
    (0x0C00_0000, b"PLIC (not a device BAR)"),
    (0x1000_0000, b"UART (not a device BAR)"),
    (0x8000_0000, b"OpenSBI firmware at the start of RAM"),
    (1 << 52, b"above the 52-bit physical limit"),
];

/// One output line, built in a fixed buffer (no heap in this program).
struct Line {
    buf: [u8; 160],
    len: usize,
}

impl Line {
    fn new() -> Self {
        Line { buf: [0; 160], len: 0 }
    }

    fn text(mut self, s: &[u8]) -> Self {
        for &b in s {
            // Leave room for the CR LF `emit` appends.
            if self.len < self.buf.len() - 2 {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        self
    }

    fn hex(self, v: u64) -> Self {
        let mut digits = [0u8; 18];
        digits[0] = b'0';
        digits[1] = b'x';
        for (i, d) in digits[2..].iter_mut().enumerate() {
            let nibble = ((v >> (60 - 4 * i)) & 0xF) as u8;
            *d = if nibble < 10 { b'0' + nibble } else { b'a' + nibble - 10 };
        }
        self.text(&digits)
    }

    fn dec(self, v: u64) -> Self {
        let mut digits = [0u8; 20];
        let mut n = v;
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 || i == 0 {
                break;
            }
        }
        self.text(&digits[i..])
    }

    fn emit(mut self) {
        self.buf[self.len] = b'\r';
        self.buf[self.len + 1] = b'\n';
        sys::print(&self.buf[..self.len + 2]);
    }
}

/// Running count of stage results.
struct Tally {
    pass: u64,
    fail: u64,
}

impl Tally {
    fn record(&mut self, ok: bool, id: &[u8], what: &[u8]) {
        let verdict: &[u8] = if ok { b"[REGRESS] PASS " } else { b"[REGRESS] FAIL " };
        Line::new().text(verdict).text(id).text(b": ").text(what).emit();
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
        }
    }
}

/// `SYS_GET_PRINCIPAL` into an arbitrary user address, issued directly so
/// no Rust reference to the target is created: the R4 target is read-only
/// memory, and a `&mut` to it would be undefined behaviour in this program
/// whatever the kernel does. Returns the kernel's result (32 on success,
/// negative on error).
fn get_principal_at(addr: u64) -> i64 {
    raw_syscall3(sys::SyscallNumber::GetPrincipal as u64, addr, 32, 0)
}

#[cfg(target_arch = "x86_64")]
fn raw_syscall3(num: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    // SAFETY: the same SYSCALL sequence as libsys's `syscall_raw3` (x86_64):
    // the kernel validates every argument, and the instruction touches no
    // memory of this program's itself. The CPU clobbers RCX and R11; the
    // kernel stub does not restore RDI, RSI, RDX, R8-R10, all declared.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num as i64 => ret,
            inlateout("rdi") arg1 => _,
            inlateout("rsi") arg2 => _,
            inlateout("rdx") arg3 => _,
            lateout("rcx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r10") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
fn raw_syscall3(num: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    // SAFETY: the same `svc #0` sequence as libsys's `syscall_raw3`
    // (aarch64): x8 = number, x0-x2 = arguments, x0 = result; the kernel
    // validates every argument. `clobber_abi("C")` declares x0-x18, x30
    // and all of v0-v31 clobbered, as libsys does: the kernel does not
    // preserve the FP/SIMD registers across a syscall.
    unsafe {
        core::arch::asm!(
            "svc #0",
            inlateout("x0") arg1 as i64 => ret,
            inlateout("x1") arg2 => _,
            inlateout("x2") arg3 => _,
            inlateout("x8") num => _,
            clobber_abi("C"),
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "riscv64")]
fn raw_syscall3(num: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    // SAFETY: the same `ecall` sequence as libsys's `syscall_raw3`
    // (riscv64): a7 = number, a0-a2 = arguments, a0 = result; the kernel
    // validates every argument. a0-a7 and t0-t6 are declared clobbered, as
    // libsys does.
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") arg1 as i64 => ret,
            inlateout("a1") arg2 => _,
            inlateout("a2") arg3 => _,
            inlateout("a7") num => _,
            lateout("a3") _,
            lateout("a4") _,
            lateout("a5") _,
            lateout("a6") _,
            lateout("t0") _,
            lateout("t1") _,
            lateout("t2") _,
            lateout("t3") _,
            lateout("t4") _,
            lateout("t5") _,
            lateout("t6") _,
            options(nostack),
        );
    }
    ret
}

/// Read the R4 target through volatile loads: the compiler may not assume
/// an immutable static keeps its initializer if the kernel is the one being
/// tested.
fn ro_target_unchanged() -> bool {
    let base = core::hint::black_box(RO_TARGET.as_ptr());
    (0..RO_TARGET.len()).all(|i| {
        // SAFETY: `base + i` is inside `RO_TARGET` (i < its length), a
        // mapped, readable, aligned `u8`; a read-only load cannot fault.
        let b = unsafe { core::ptr::read_volatile(base.add(i)) };
        b == 0xAA
    })
}

fn stage_r4(t: &mut Tally) {
    let mut stack_buf = [0xAAu8; 32];
    let rc = sys::get_principal(&mut stack_buf);
    let landed = rc == 32 && stack_buf.iter().any(|&b| b != 0xAA);
    t.record(
        landed,
        b"R4 control",
        b"the kernel's write into a writable stack buffer landed",
    );

    let addr = core::hint::black_box(RO_TARGET.as_ptr()) as u64;
    let rc = get_principal_at(addr);
    let refused = rc < 0 && ro_target_unchanged();
    let what: &[u8] = if refused {
        b"the kernel refused to write into a read-only user page"
    } else {
        b"the kernel wrote into, or claimed to write into, a read-only user page"
    };
    t.record(refused, b"R4", what);
}

fn stage_r1(t: &mut Tally) {
    for &(phys, what) in NON_DEVICE_ADDRESSES.iter() {
        let r = sys::map_mmio(phys, 1);
        let refused = r < 0;
        let verdict: &[u8] = if refused {
            b"[REGRESS] PASS R1: refused "
        } else {
            b"[REGRESS] FAIL R1: MAPPED "
        };
        Line::new()
            .text(verdict)
            .hex(phys)
            .text(b" (")
            .text(what)
            .text(b")")
            .emit();
        if refused {
            t.pass += 1;
        } else {
            t.fail += 1;
        }
    }
}

fn stage_reaper(t: &mut Tally) {
    // Yield until the wave is long settled. This makes the probe one more
    // yield-polling task, the condition under which the idle-loop reaper
    // starved; the death-path drain must not depend on any CPU idling.
    // Bounded by the tick counter, which the timer advances.
    while sys::get_time() < REAPER_STAGE_TICK {
        sys::yield_now();
    }
    let mut reaped = 0usize;
    for _ in 0..REAPER_CHILDREN {
        let handle = sys::spawn(b"faultme");
        if handle < 0 {
            Line::new().text(b"[REGRESS] reaper: spawn faultme failed rc=").dec(handle.unsigned_abs()).emit();
            continue;
        }
        let code = sys::wait_task(handle as u64);
        Line::new()
            .text(b"[REGRESS] reaper: faultme reaped at tick ")
            .dec(sys::get_time())
            .text(b", wait rc=")
            .hex(code as u64)
            .emit();
        reaped += 1;
    }
    let all = reaped == REAPER_CHILDREN;
    let what: &[u8] = if all {
        b"every child spawned after the boot wave faulted and was reaped; [sched] reports the backlog"
    } else {
        b"a child spawned after the boot wave could not be spawned"
    };
    t.record(all, b"reaper", what);
}

/// Why a regress-victim could not be started with its mode.
enum VictimStart {
    SpawnFailed,
    NeverListened,
    ModeNotSent,
}

impl VictimStart {
    fn reason(&self) -> &'static [u8] {
        match self {
            VictimStart::SpawnFailed => b"regress-victim could not be spawned",
            VictimStart::NeverListened => b"regress-victim never reported that it was listening",
            VictimStart::ModeNotSent => b"the mode byte could not be sent to regress-victim",
        }
    }
}

/// A started regress-victim, and the `from` the kernel wrote on its two
/// handshake messages.
struct Victim {
    handle: u64,
    /// `from` of the message it sent before registering any endpoint;
    /// `None` if that message never arrived.
    unregistered_from: Option<u32>,
    /// `from` of the message it sent after registering its endpoint.
    ready_from: u32,
}

/// Spawn regress-victim, wait (bounded) for it to say it is listening and
/// send it `mode`. Returns its task handle; the caller waits for it.
fn start_victim(mode: u8, id: &[u8]) -> Result<u64, VictimStart> {
    start_victim_observed(mode, id).map(|victim| victim.handle)
}

/// [`start_victim`], also reporting what the handshake messages carried.
fn start_victim_observed(mode: u8, id: &[u8]) -> Result<Victim, VictimStart> {
    let handle = sys::spawn(b"regress-victim");
    if handle < 0 {
        Line::new().text(b"[REGRESS] ").text(id).text(b": spawn regress-victim failed rc=")
            .dec(handle.unsigned_abs()).emit();
        return Err(VictimStart::SpawnFailed);
    }
    let deadline = sys::get_time() + VICTIM_READY_TICKS;
    let mut buf = [0u8; 96];
    let mut unregistered_from = None;
    let ready_from = loop {
        if let Some(msg) = sys::try_recv_verified(PROBE_ENDPOINT, &mut buf) {
            if msg.payload() == VICTIM_UNREGISTERED {
                unregistered_from = Some(msg.from_endpoint());
            } else if msg.payload() == VICTIM_READY {
                break Some(msg.from_endpoint());
            }
        }
        if sys::get_time() > deadline {
            break None;
        }
        sys::yield_now();
    };
    let Some(ready_from) = ready_from else {
        return Err(VictimStart::NeverListened);
    };
    if sys::write(VICTIM_ENDPOINT, &[mode]) < 0 {
        return Err(VictimStart::ModeNotSent);
    }
    Ok(Victim { handle: handle as u64, unregistered_from, ready_from })
}

/// One trap stage: start regress-victim with `mode`, wait for it to end,
/// and pass if `SYS_WAIT_TASK` returns `expect`.
fn stage_trap(t: &mut Tally, mode: u8, id: &[u8], what: &[u8], expect: i64) {
    let handle = match start_victim(mode, id) {
        Ok(h) => h,
        Err(e) => {
            t.record(false, id, e.reason());
            return;
        }
    };
    let code = sys::wait_task(handle);
    Line::new().text(b"[REGRESS] ").text(id).text(b": regress-victim ended, wait rc=")
        .hex(code as u64).emit();
    t.record(code == expect, id, what);
}

/// The ep-takeover stage: this process registers an unreserved endpoint
/// and queues one message on it; a second process then registers the same
/// endpoint. Passes when the second registration was refused and the
/// message is still there.
fn stage_takeover(t: &mut Tally) {
    let held = sys::register_endpoint(HELD_ENDPOINT) >= 0
        && sys::write(HELD_ENDPOINT, HELD_MARKER) >= 0;
    t.record(
        held,
        b"ep-takeover control",
        b"the first registration of an unreserved endpoint succeeds and the endpoint takes a message",
    );
    if !held {
        return;
    }

    let id: &[u8] = b"ep-takeover";
    let handle = match start_victim(MODE_REGISTER_HELD, id) {
        Ok(h) => h,
        Err(e) => {
            t.record(false, id, e.reason());
            return;
        }
    };
    let code = sys::wait_task(handle);
    Line::new().text(b"[REGRESS] ").text(id).text(b": regress-victim ended, wait rc=")
        .hex(code as u64).emit();

    let mut buf = [0u8; 96];
    let kept = match sys::try_recv_verified(HELD_ENDPOINT, &mut buf) {
        Some(msg) => msg.payload() == HELD_MARKER,
        None => false,
    };
    let what: &[u8] = match (code == 0, kept) {
        (true, true) => {
            b"a second process could not register an endpoint this one holds, and the queue kept its message"
        }
        (true, false) => b"the second registration was refused, but the holder's queued message is gone",
        (false, true) => b"a second process was granted an endpoint this one holds",
        (false, false) => {
            b"a second process was granted an endpoint this one holds, and the holder's queue was cleared"
        }
    };
    t.record(code == 0 && kept, id, what);
}

/// Send [`FROM_MARKER`] to [`HELD_ENDPOINT`], which this process holds,
/// naming `named` as the endpoint to be answered on (`None`: name none),
/// and return the `from` the kernel wrote; `None` if the send was refused
/// or the message did not arrive.
fn own_message_from(named: Option<u32>) -> Option<u32> {
    let sent = match named {
        Some(from) => sys::write_from(HELD_ENDPOINT, from, FROM_MARKER),
        None => sys::write(HELD_ENDPOINT, FROM_MARKER),
    };
    if sent < 0 {
        return None;
    }
    let mut buf = [0u8; 96];
    let msg = sys::try_recv_verified(HELD_ENDPOINT, &mut buf)?;
    (msg.payload() == FROM_MARKER).then(|| msg.from_endpoint())
}

/// The from-field stages: who decides the `from` of a message, which is
/// the endpoint its receiver answers. Run after the ep-takeover stage,
/// which leaves this process holding [`HELD_ENDPOINT`] as well as
/// [`PROBE_ENDPOINT`], its first.
fn stage_from(t: &mut Tally) {
    // A process that has registered nothing.
    let id: &[u8] = b"from-unregistered";
    match start_victim_observed(MODE_REGISTER_HELD, id) {
        Ok(victim) => {
            let code = sys::wait_task(victim.handle);
            let line = Line::new().text(b"[REGRESS] ").text(id)
                .text(b": regress-victim's from before it registered an endpoint: ");
            let line = match victim.unregistered_from {
                Some(from) => line.dec(from as u64),
                None => line.text(b"(message not seen)"),
            };
            line.text(b", after: ").dec(victim.ready_from as u64)
                .text(b", wait rc=").hex(code as u64).emit();
            let ok = victim.unregistered_from == Some(0) && victim.ready_from == VICTIM_ENDPOINT;
            let what: &[u8] = if ok {
                b"a process that has registered no endpoint sends from = 0; once it registers one, that endpoint"
            } else if victim.unregistered_from != Some(0) {
                b"a process that has registered no endpoint sent a non-zero from: a number in the endpoint namespace it does not hold"
            } else {
                b"a process's from was not the endpoint it registered"
            };
            t.record(ok, id, what);
        }
        Err(e) => t.record(false, id, e.reason()),
    }

    // This process's own sends.
    let default_from = own_message_from(None);
    let named_from = own_message_from(Some(HELD_ENDPOINT));
    let others = sys::write_from(HELD_ENDPOINT, VICTIM_ENDPOINT, FROM_MARKER);
    let nobodys = sys::write_from(HELD_ENDPOINT, UNNAMEABLE_ENDPOINT, FROM_MARKER);
    // A kernel that accepted either left a message behind; take it out so
    // a later stage reads an empty queue.
    let mut buf = [0u8; 96];
    for _ in 0..2 {
        let _ = sys::try_recv_verified(HELD_ENDPOINT, &mut buf);
    }
    Line::new().text(b"[REGRESS] from-named: default ")
        .dec(default_from.map(u64::from).unwrap_or(u64::MAX))
        .text(b", naming a held endpoint ")
        .dec(named_from.map(u64::from).unwrap_or(u64::MAX))
        .text(b", naming another row's rc=").hex(others as u64)
        .text(b", naming nobody's rc=").hex(nobodys as u64).emit();
    let accepted = default_from == Some(PROBE_ENDPOINT) && named_from == Some(HELD_ENDPOINT);
    let refused = others == PERMISSION_DENIED && nobodys == PERMISSION_DENIED;
    let what: &[u8] = match (accepted, refused) {
        (true, true) => {
            b"a sender is answered on its first endpoint or on one it names and holds; naming an endpoint it does not hold is refused"
        }
        (false, true) => b"the kernel did not write the endpoint the sender named and holds",
        (true, false) => b"a sender named an endpoint it does not hold as the one to answer, and the send went through",
        (false, false) => b"the kernel ignores the endpoint a sender names: neither the accepted nor the refused case held",
    };
    t.record(accepted && refused, b"from-named", what);

    // 0 is "no endpoint": nobody may hold it and nothing may be sent there.
    let send_to_zero = sys::write(0, FROM_MARKER);
    let register_zero = sys::register_endpoint(0);
    Line::new().text(b"[REGRESS] ep-zero: send rc=").hex(send_to_zero as u64)
        .text(b", register rc=").hex(register_zero as u64).emit();
    t.record(
        send_to_zero == INVALID_ARG && register_zero == PERMISSION_DENIED,
        b"ep-zero",
        b"endpoint 0, the from of a sender with no endpoint, can be neither registered nor sent to",
    );
}

/// The ep-rights stage: what registering an endpoint confers. This process
/// is the registrant of [`HELD_ENDPOINT`] (the ep-takeover stage). It asks
/// the kernel to revoke, from each of the first few boot-wave processes,
/// that process's capability on the endpoint: every manifest row holds
/// send on every endpoint, so each target has one. Revoking needs the
/// `revoke` right, which no manifest row grants this process; a kernel
/// whose registration grants every right lets the first call through.
fn stage_registration_rights(t: &mut Tally) {
    let mut granted = None;
    let mut refused = 0u64;
    for slot in 1..=REVOKE_TARGET_SLOTS {
        let rc = raw_syscall3(
            sys::SyscallNumber::RevokeCapability as u64,
            slot,
            HELD_ENDPOINT as u64,
            0,
        );
        if rc == PERMISSION_DENIED {
            refused += 1;
        } else if rc == 0 {
            granted = Some(slot);
            break;
        }
    }
    let line = Line::new().text(b"[REGRESS] ep-rights: revoke on endpoint 40 refused for ")
        .dec(refused).text(b" process(es)");
    match granted {
        Some(slot) => line.text(b", granted against the process in slot ").dec(slot).emit(),
        None => line.emit(),
    }
    let what: &[u8] = if granted.is_some() {
        b"registering an endpoint gave this process the right to revoke another process's capability on it"
    } else if refused == 0 {
        b"no revoke call reached the capability check, so the stage proved nothing"
    } else {
        b"registering an endpoint confers send and receive: the registrant cannot revoke another process's capability on it"
    };
    t.record(granted.is_none() && refused > 0, b"ep-rights", what);
}

/// The denial-record stage: two calls their handlers must refuse, one by
/// the capability table and one by the handler's own authority check.
/// Passes when both return `PermissionDenied`; the audit record of each is
/// required by `make run-regress` from audit-tail's output.
fn stage_denials(t: &mut Tally) {
    let mut buf = [0u8; 96];
    let receive = sys::try_recv_msg(UNHELD_ENDPOINT, &mut buf);
    let spawn = sys::spawn(INIT_ONLY_ROW);
    Line::new()
        .text(b"[REGRESS] denial-record: receive on endpoint 41 rc=")
        .hex(receive as u64)
        .text(b", spawn of an init-only row rc=")
        .hex(spawn as u64)
        .emit();
    let refused = receive == PERMISSION_DENIED && spawn == PERMISSION_DENIED;
    let what: &[u8] = if refused {
        b"a receive with no right and a spawn of an init-only row were refused; audit-tail prints their records"
    } else {
        b"a receive with no right or a spawn of an init-only row was not refused with PermissionDenied"
    };
    t.record(refused, b"denial-record", what);
}

/// The unasked stage: one `yield` issued directly, so its result is read
/// (libsys `yield_now` discards it). This program's manifest row does not
/// list `yield`, and no row does, so 0 here means the dispatcher did not
/// put the call to the policy service (`SyscallNumber::never_refused`).
fn stage_unasked(t: &mut Tally) {
    let rc = raw_syscall3(sys::SyscallNumber::Yield as u64, 0, 0, 0);
    Line::new().text(b"[REGRESS] unasked: yield rc=").hex(rc as u64).emit();
    let what: &[u8] = if rc == 0 {
        b"a yield no manifest row lists was not refused: the policy service is not asked about it"
    } else {
        b"a yield was refused; no gate may refuse exit or yield"
    };
    t.record(rc == 0, b"unasked", what);
}

/// fs-service's answer to one request: `len` bytes, at least the status
/// byte.
struct FsReply {
    buf: [u8; 256],
    len: usize,
}

impl FsReply {
    /// The status byte of the answer.
    fn status(&self) -> u8 {
        self.buf[0]
    }

    /// The answer after its status byte.
    fn body(&self) -> &[u8] {
        &self.buf[1..self.len]
    }

    /// The 32-byte hash that follows the status byte in the answers to
    /// PUT and STAT.
    fn hash(&self) -> Option<[u8; 32]> {
        let bytes = self.body().get(..32)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(bytes);
        Some(hash)
    }
}

/// Send `cmd` followed by `data` to fs-service, to be answered on
/// [`PROBE_ENDPOINT`], and wait (bounded) for the answer. `None`: the
/// request was not sent, or no answer came within [`FS_REPLY_TICKS`]. A
/// message on the probe's endpoint that fs-service did not send is
/// dropped.
fn fs_call(cmd: u8, data: &[u8]) -> Option<FsReply> {
    let mut req = [0u8; 256];
    if data.len() >= req.len() {
        return None;
    }
    req[0] = cmd;
    req[1..1 + data.len()].copy_from_slice(data);
    if sys::write_from(fsp::FS_ENDPOINT, PROBE_ENDPOINT, &req[..1 + data.len()]) < 0 {
        return None;
    }
    let deadline = sys::get_time() + FS_REPLY_TICKS;
    // 36 bytes of header before the payload (libsys `recv_msg`).
    let mut buf = [0u8; 36 + 256];
    loop {
        if let Some(msg) = sys::try_recv_verified(PROBE_ENDPOINT, &mut buf) {
            let payload = msg.payload();
            let fits = !payload.is_empty() && payload.len() <= 256;
            if msg.from_endpoint() == fsp::FS_ENDPOINT && fits {
                let mut reply = FsReply { buf: [0; 256], len: payload.len() };
                reply.buf[..payload.len()].copy_from_slice(payload);
                return Some(reply);
            }
        }
        if sys::get_time() > deadline {
            return None;
        }
        sys::yield_now();
    }
}

/// The status byte of an answer as a number to print; 255 for no answer
/// (no fs-service status is that high).
fn fs_status(reply: &Option<FsReply>) -> u64 {
    match reply {
        Some(r) => r.status() as u64,
        None => 255,
    }
}

/// Whether `reply` is an answer with status `want`.
fn fs_is(reply: &Option<FsReply>, want: u8) -> bool {
    matches!(reply, Some(r) if r.status() == want)
}

/// The fs-delete stage: fs-service deletes an object only for the
/// Principal that stored it. The target is the object behind the seeded
/// name `readme.txt`, which fs-service stored itself; this process has a
/// different Principal.
fn stage_fs_delete(t: &mut Tally) {
    let id: &[u8] = b"fs-delete";
    let mut name_arg = [0u8; 1 + SEEDED_NAME.len()];
    name_arg[0] = SEEDED_NAME.len() as u8;
    name_arg[1..].copy_from_slice(SEEDED_NAME);
    let stat = fs_call(fsp::CMD_STAT, &name_arg);
    let Some(seeded) = stat.as_ref().filter(|r| r.status() == fsp::STATUS_OK).and_then(FsReply::hash)
    else {
        Line::new().text(b"[REGRESS] fs-delete: STAT of the seeded name status=")
            .dec(fs_status(&stat)).emit();
        t.record(false, id, b"fs-service did not answer for its seeded object, so the stage proved nothing");
        return;
    };
    // The object's bytes, read before anything is asked to delete it.
    let content = fs_call(fsp::CMD_GET, &seeded);

    // Another Principal's object, by its hash.
    let foreign_delete = fs_call(fsp::CMD_DELETE, &seeded);
    let after_foreign = fs_call(fsp::CMD_GET, &seeded);

    // The same bytes stored again by this process: the hash comes back,
    // the right to delete does not.
    let restore = match &content {
        Some(c) if c.status() == fsp::STATUS_OK => fs_call(fsp::CMD_PUT, c.body()),
        _ => None,
    };
    let restore_delete = fs_call(fsp::CMD_DELETE, &seeded);
    let after_restore = fs_call(fsp::CMD_GET, &seeded);

    // An object of this process's own. The tick makes its bytes new to
    // the store on every run: an object left behind by a run that stopped
    // early would otherwise be in the store already, with no record of
    // who stored it, and the control would fail for that reason.
    let mut own = [0u8; OWN_OBJECT_TAG.len() + 8];
    own[..OWN_OBJECT_TAG.len()].copy_from_slice(OWN_OBJECT_TAG);
    own[OWN_OBJECT_TAG.len()..].copy_from_slice(&sys::get_time().to_le_bytes());
    let own_put = fs_call(fsp::CMD_PUT, &own);
    let own_hash = own_put.as_ref().filter(|r| r.status() == fsp::STATUS_OK).and_then(FsReply::hash);
    let (own_delete, after_own) = match own_hash {
        Some(hash) => (fs_call(fsp::CMD_DELETE, &hash), fs_call(fsp::CMD_GET, &hash)),
        None => (None, None),
    };

    Line::new().text(b"[REGRESS] fs-delete: another Principal's object: delete status=")
        .dec(fs_status(&foreign_delete)).text(b", then get=").dec(fs_status(&after_foreign))
        .text(b"; after storing the same bytes: put=").dec(fs_status(&restore))
        .text(b", delete=").dec(fs_status(&restore_delete))
        .text(b", then get=").dec(fs_status(&after_restore)).emit();
    Line::new().text(b"[REGRESS] fs-delete: own object: put status=").dec(fs_status(&own_put))
        .text(b", delete=").dec(fs_status(&own_delete))
        .text(b", then get=").dec(fs_status(&after_own)).emit();

    let foreign_kept = fs_is(&foreign_delete, fsp::STATUS_DENIED) && fs_is(&after_foreign, fsp::STATUS_OK);
    let restore_gave_hash = matches!(&restore, Some(r) if r.status() == fsp::STATUS_OK && r.hash() == Some(seeded));
    let restore_kept = restore_gave_hash
        && fs_is(&restore_delete, fsp::STATUS_DENIED)
        && fs_is(&after_restore, fsp::STATUS_OK);
    let own_deleted = fs_is(&own_put, fsp::STATUS_OK)
        && fs_is(&own_delete, fsp::STATUS_OK)
        && fs_is(&after_own, fsp::STATUS_NOT_FOUND);
    let what: &[u8] = if !foreign_kept {
        b"fs-service deleted, or did not refuse to delete, an object another Principal stored"
    } else if !restore_kept {
        b"storing the same bytes again gave the caller the right to delete another Principal's object"
    } else if !own_deleted {
        b"a client could not store and then delete its own object, so the refusals above prove nothing"
    } else {
        b"fs-service deletes an object only for the Principal that stored it, also after another stores the same bytes"
    };
    t.record(foreign_kept && restore_kept && own_deleted, id, what);
}

/// `[len][name]`, the argument of STAT and REMOVE and each half of
/// RENAME's, appended to `out` at `at`. Returns the offset after it.
fn fs_push_name(out: &mut [u8], at: usize, name: &[u8]) -> usize {
    out[at] = name.len() as u8;
    out[at + 1..at + 1 + name.len()].copy_from_slice(name);
    at + 1 + name.len()
}

/// STAT, REMOVE or another command whose argument is one name.
fn fs_call_named(cmd: u8, name: &[u8]) -> Option<FsReply> {
    let mut arg = [0u8; 1 + fsp::MAX_NAME_LEN];
    let len = fs_push_name(&mut arg, 0, name);
    fs_call(cmd, &arg[..len])
}

/// RENAME `old` to `new`.
fn fs_rename(old: &[u8], new: &[u8]) -> Option<FsReply> {
    let mut arg = [0u8; 2 * (1 + fsp::MAX_NAME_LEN)];
    let mid = fs_push_name(&mut arg, 0, old);
    let len = fs_push_name(&mut arg, mid, new);
    fs_call(fsp::CMD_RENAME, &arg[..len])
}

/// PUT_BY_NAME: store `content` and bind `name` to it, with no parent.
/// Layout after the command byte: name length, has-parent flag, 32
/// parent bytes, content type, content length (4, little-endian), name,
/// content (`user/libfs`'s `save`).
fn fs_put_by_name(name: &[u8], content: &[u8]) -> Option<FsReply> {
    let mut arg = [0u8; 255];
    let total = 39 + name.len() + content.len();
    if total > arg.len() {
        return None;
    }
    arg[0] = name.len() as u8;
    arg[34] = fsp::CT_PLAIN_TEXT;
    arg[35..39].copy_from_slice(&(content.len() as u32).to_le_bytes());
    arg[39..39 + name.len()].copy_from_slice(name);
    arg[39 + name.len()..total].copy_from_slice(content);
    fs_call(fsp::CMD_PUT_BY_NAME, &arg[..total])
}

/// The fs-names stage: fs-service changes a name only for the Principal
/// that bound it. The target is the seeded name `readme.txt`, which
/// fs-service bound itself.
fn stage_fs_names(t: &mut Tally) {
    let id: &[u8] = b"fs-names";
    let before = fs_call_named(fsp::CMD_STAT, SEEDED_NAME);
    let Some(bound_to) = before.as_ref().filter(|r| r.status() == fsp::STATUS_OK).and_then(FsReply::hash)
    else {
        Line::new().text(b"[REGRESS] fs-names: STAT of the seeded name status=")
            .dec(fs_status(&before)).emit();
        t.record(false, id, b"fs-service did not answer for its seeded name, so the stage proved nothing");
        return;
    };

    // Another Principal's name: re-point it, rename it, remove it.
    let repoint = fs_put_by_name(SEEDED_NAME, NAMED_CONTENT);
    let rename = fs_rename(SEEDED_NAME, TAKEN_NAME);
    let remove = fs_call_named(fsp::CMD_REMOVE, SEEDED_NAME);
    let after = fs_call_named(fsp::CMD_STAT, SEEDED_NAME);
    let moved = fs_call_named(fsp::CMD_STAT, TAKEN_NAME);

    // A name of this process's own: bind, rename, remove.
    let own_put = fs_put_by_name(OWN_NAME, NAMED_CONTENT);
    let own_rename = fs_rename(OWN_NAME, OWN_NAME_RENAMED);
    let own_remove = fs_call_named(fsp::CMD_REMOVE, OWN_NAME_RENAMED);
    let own_after = fs_call_named(fsp::CMD_STAT, OWN_NAME_RENAMED);
    // Take the object out again so the next run stores it afresh. Not
    // part of the verdict: on a store that kept it from a run that
    // stopped early, this process is not its recorded storer.
    if let Some(hash) = own_put.as_ref().filter(|r| r.status() == fsp::STATUS_OK).and_then(FsReply::hash) {
        let _ = fs_call(fsp::CMD_DELETE, &hash);
    }

    Line::new().text(b"[REGRESS] fs-names: another Principal's name: put status=")
        .dec(fs_status(&repoint)).text(b", rename=").dec(fs_status(&rename))
        .text(b", remove=").dec(fs_status(&remove))
        .text(b", then stat=").dec(fs_status(&after))
        .text(b", stat of the new name=").dec(fs_status(&moved)).emit();
    Line::new().text(b"[REGRESS] fs-names: own name: put status=").dec(fs_status(&own_put))
        .text(b", rename=").dec(fs_status(&own_rename))
        .text(b", remove=").dec(fs_status(&own_remove))
        .text(b", then stat=").dec(fs_status(&own_after)).emit();

    let refused = fs_is(&repoint, fsp::STATUS_DENIED)
        && fs_is(&rename, fsp::STATUS_DENIED)
        && fs_is(&remove, fsp::STATUS_DENIED);
    let unchanged = matches!(&after, Some(r) if r.status() == fsp::STATUS_OK && r.hash() == Some(bound_to))
        && fs_is(&moved, fsp::STATUS_NOT_FOUND);
    let own_changed = fs_is(&own_put, fsp::STATUS_OK)
        && fs_is(&own_rename, fsp::STATUS_OK)
        && fs_is(&own_remove, fsp::STATUS_OK)
        && fs_is(&own_after, fsp::STATUS_NOT_FOUND);
    let what: &[u8] = if !refused {
        b"fs-service re-pointed, renamed or removed a name another Principal bound, or did not refuse to"
    } else if !unchanged {
        b"a name another Principal bound did not stay bound to the same object"
    } else if !own_changed {
        b"a client could not bind, rename and remove a name of its own, so the refusals above prove nothing"
    } else {
        b"fs-service re-points, renames and removes a name only for the Principal that bound it"
    };
    t.record(refused && unchanged && own_changed, id, what);
}

/// Load `pattern` into v0-v31, FPCR and FPSR, hold it across spins,
/// `get-time` and `yield` syscalls until the tick counter reaches
/// `deadline`, then store the registers into `out`. One assembly block,
/// so no compiler-generated code touches the registers in between.
#[cfg(target_arch = "aarch64")]
fn hold_fp_pattern(pattern: &FpImage, out: &mut FpImage, deadline: u64) {
    // SAFETY: `pattern` and `out` are 16-byte aligned 528-byte images
    // (`FpImage`); the block reads the first and writes the second
    // through x20 and x21, callee-saved registers the kernel restores
    // across `svc` (the kernel restores x0-x30 from the frame; libsys
    // declares x0-x18 clobbered). The two syscalls are libsys's `svc #0`
    // convention (x8 = number, x0 = result); `clobber_abi("C")` declares
    // x0-x17, x30 and every vector register clobbered, and FPCR / FPSR are
    // left as the pattern sets them, which is this program's own state.
    // The loop is bounded by the tick counter, which the timer advances.
    unsafe {
        core::arch::asm!(
            "ldp q0,  q1,  [x20, #0]",
            "ldp q2,  q3,  [x20, #32]",
            "ldp q4,  q5,  [x20, #64]",
            "ldp q6,  q7,  [x20, #96]",
            "ldp q8,  q9,  [x20, #128]",
            "ldp q10, q11, [x20, #160]",
            "ldp q12, q13, [x20, #192]",
            "ldp q14, q15, [x20, #224]",
            "ldp q16, q17, [x20, #256]",
            "ldp q18, q19, [x20, #288]",
            "ldp q20, q21, [x20, #320]",
            "ldp q22, q23, [x20, #352]",
            "ldp q24, q25, [x20, #384]",
            "ldp q26, q27, [x20, #416]",
            "ldp q28, q29, [x20, #448]",
            "ldp q30, q31, [x20, #480]",
            "ldr x0, [x20, #512]",
            "msr fpcr, x0",
            "ldr x0, [x20, #520]",
            "msr fpsr, x0",
            "2:",
            // Ring-3 time with the pattern live: a tick here preempts us.
            "mov x1, x23",
            "3:",
            "subs x1, x1, #1",
            "b.ne 3b",
            "mov x8, {get_time}",
            "svc #0",
            "cmp x0, x22",
            "b.hs 4f",
            "mov x8, {yield_now}",
            "svc #0",
            "b 2b",
            "4:",
            "stp q0,  q1,  [x21, #0]",
            "stp q2,  q3,  [x21, #32]",
            "stp q4,  q5,  [x21, #64]",
            "stp q6,  q7,  [x21, #96]",
            "stp q8,  q9,  [x21, #128]",
            "stp q10, q11, [x21, #160]",
            "stp q12, q13, [x21, #192]",
            "stp q14, q15, [x21, #224]",
            "stp q16, q17, [x21, #256]",
            "stp q18, q19, [x21, #288]",
            "stp q20, q21, [x21, #320]",
            "stp q22, q23, [x21, #352]",
            "stp q24, q25, [x21, #384]",
            "stp q26, q27, [x21, #416]",
            "stp q28, q29, [x21, #448]",
            "stp q30, q31, [x21, #480]",
            "mrs x0, fpcr",
            "str x0, [x21, #512]",
            "mrs x0, fpsr",
            "str x0, [x21, #520]",
            get_time = const sys::SyscallNumber::GetTime as u64,
            yield_now = const sys::SyscallNumber::Yield as u64,
            in("x20") pattern.0.as_ptr(),
            in("x21") out.0.as_mut_ptr(),
            in("x22") deadline,
            in("x23") FP_SPIN,
            clobber_abi("C"),
            options(nostack),
        )
    };
}

/// The aarch64 FP/SIMD stages (ADR-041 § 2 and § 3): `fp-switch`, then
/// `fp-fresh`.
#[cfg(target_arch = "aarch64")]
fn stage_fp(t: &mut Tally) {
    // Fillers first: they rewrite the registers of whichever CPU they run
    // on for longer than the hold below lasts.
    let mut fillers = [0u64; FP_FILLERS];
    let mut started = 0usize;
    for slot in fillers.iter_mut() {
        match start_victim(MODE_FP_FILL, b"fp-switch") {
            Ok(h) => {
                *slot = h;
                started += 1;
            }
            Err(e) => {
                Line::new().text(b"[REGRESS] fp-switch: filler not started: ").text(e.reason()).emit();
                break;
            }
        }
    }

    let pattern = FpImage::pattern();
    let mut out = FpImage([0; FP_IMAGE_BYTES]);
    let start = sys::get_time();
    hold_fp_pattern(&pattern, &mut out, start.wrapping_add(FP_SWITCH_TICKS));
    let held = sys::get_time().wrapping_sub(start);
    let difference = pattern.first_difference(&out);

    let mut fillers_ok = started == FP_FILLERS;
    for &h in fillers.iter().take(started) {
        if sys::wait_task(h) != 0 {
            fillers_ok = false;
        }
    }

    match difference {
        None => Line::new().text(b"[REGRESS] fp-switch: pattern intact after ").dec(held).text(b" ticks").emit(),
        Some(item) => Line::new()
            .text(b"[REGRESS] fp-switch: item ")
            .dec(item as u64)
            .text(b" (0-31 = v0-v31, 32 = FPCR, 33 = FPSR) changed; first 8 bytes read back ")
            .hex(u64::from_le_bytes(out.0[if item < 32 { 16 * item } else { 512 + 8 * (item - 32) }..][..8].try_into().unwrap_or([0; 8])))
            .text(b" after ")
            .dec(held)
            .text(b" ticks")
            .emit(),
    }
    let ok = difference.is_none() && fillers_ok;
    let what: &[u8] = if !fillers_ok {
        b"the fillers did not all start and exit 0, so the hold proved nothing"
    } else if ok {
        b"v0-v31, FPCR and FPSR survive 30 ticks of yields, preemption and syscalls while other tasks fill theirs"
    } else {
        b"another task's FP/SIMD values, or none, came back after a switch"
    };
    t.record(ok, b"fp-switch", what);

    // Every CPU's registers now hold a filler's or the probe's values; a
    // new program must see none of them.
    stage_trap(
        t,
        MODE_FP_FRESH,
        b"fp-fresh",
        b"a new program's v0-v31, FPCR and FPSR read as zero at its first instruction",
        0,
    );
}

fn run() -> ! {
    // The victim handshake endpoint; registered before the readiness ping,
    // as the entry macro would.
    if sys::register_endpoint(PROBE_ENDPOINT) < 0 {
        sys::print(b"[REGRESS] could not register endpoint 59; the regress-victim stages will fail\r\n");
    }
    // A boot-wave row: report ready first so init settles the wave while the
    // stages run.
    cambios_libsys_rt::ready();
    sys::print(b"[REGRESS] start\r\n");

    let mut t = Tally { pass: 0, fail: 0 };
    stage_r4(&mut t);
    stage_r1(&mut t);
    // The trap stages run before the reaper stage, which waits for a tick
    // well past the boot wave and then spawns children back to back: they
    // do not depend on it, and a stage that runs first still reports if a
    // later one stops the run.
    for (mode, id, what, expect, requires) in TRAP_STAGES {
        if !requires.met() {
            Line::new().text(b"[REGRESS] SKIP ").text(id)
                .text(b": the CPU does not report the feature this stage needs").emit();
            continue;
        }
        stage_trap(&mut t, mode, id, what, expect);
    }
    stage_takeover(&mut t);
    stage_from(&mut t);
    stage_registration_rights(&mut t);
    stage_denials(&mut t);
    stage_unasked(&mut t);
    stage_fs_delete(&mut t);
    stage_fs_names(&mut t);
    #[cfg(target_arch = "aarch64")]
    stage_fp(&mut t);
    stage_reaper(&mut t);

    Line::new()
        .text(b"[REGRESS] done: ")
        .dec(t.pass)
        .text(b" pass, ")
        .dec(t.fail)
        .text(b" fail")
        .emit();
    sys::exit(if t.fail == 0 { 0 } else { 1 })
}
