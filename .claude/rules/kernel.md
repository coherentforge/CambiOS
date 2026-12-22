---
paths:
  - "src/**/*"
  - "linker*.ld"
---

# Kernel reference

Sections below hold Development Convention 3 and the kernel detail of Conventions 4 and 8, which carry the same force as the rest of the numbered list in the root. The lock hierarchy is in [locks.md](locks.md), Convention 6 in [x86_64.md](x86_64.md). Operational rules in the root [CLAUDE.md](../../CLAUDE.md) outrank them when they conflict. Toolchain versions live in [Cargo.toml](../../Cargo.toml) and [rust-toolchain.toml](../../rust-toolchain.toml); the Limine version is `LIMINE_COMMIT` in the [Makefile](../../Makefile).

## Development Conventions 3, 4 and 8

Convention 3 applies to the kernel tree only. Conventions 4 and 8 are stated in the root CLAUDE.md; the kernel pattern for 4, its reference failure, and the templates for 8 are here. The rest of the numbered list is in the root.

3. **Architecture portability:** All x86-specific code must be behind `#[cfg(target_arch = "x86_64")]`. The `src/arch/mod.rs` shim re-exports the active backend. Portable scheduler logic lives in `scheduler/mod.rs`.

4. **Large structs** (Scheduler, IpcManager, ChannelManager, ClusterManager, BuddyAllocator, BootInfo, ProcessDescriptor) must be constructed **in place**, never as a stack local that is then moved. `Box::new(T::new())` is NOT the pattern — it builds all of `T` on the caller's stack first and then copies it into the box. The pattern is `alloc` + field-wise `addr_of_mut!(...).write(...)` + `Box::from_raw` (`IpcManager::new_boxed`) or an in-place initializer into a static or a slot (`BootInfo::init_empty_at`, `ProcessDescriptor::init_empty_at`). Adjacent memory below a boot or kernel stack is *other data* — an overflow corrupts silently. The 2026-09-14 riscv64 boot rot was exactly this: a 16 KiB boot stack, 17–75 KiB stack transients from `Box::new(X::new())` and `BootInfo::empty()`, and `.data` statics linked just below it reading back as garbage.

8. **Numeric bound templates.** The doc comment names the category; the full catalog is [ASSUMPTIONS.md](../../docs/ASSUMPTIONS.md).

```rust
/// SCAFFOLDING: <one-line statement of the constraint>
/// Why: <verification or early-development rationale>
/// Replace when: <observable trigger that should make a future maintainer revisit>
const MAX_FOO: usize = 32;

/// ARCHITECTURAL: <statement of the invariant the constant encodes>
const NUM_PRIORITY_BANDS: usize = 4;

/// HARDWARE: <ABI/spec reference that fixes this number>
const MAX_GSI_PINS: usize = 24;

/// TUNING: <what workload property this number trades off>
const CACHE_CAPACITY: usize = 32;
```

## Multi-Platform Strategy (x86_64, AArch64, RISC-V)

x86_64, AArch64 and riscv64gc build at every commit ([ADR-013](../../docs/adr/013-riscv64-architecture-support.md) § Tri-Architecture Regression Discipline). Per-module parity status lives in [STATUS.md](../../STATUS.md).

### Portability Boundary (portable modules — no arch code)
`src/scheduler/`, `src/ipc/`, `src/syscalls/mod.rs`, `src/process.rs`, `src/loader/elf.rs` (its machine-type selection, `ELF_MACHINE_EXPECTED`, is the one cfg it carries), `src/memory/buddy_allocator.rs` + `frame_allocator.rs`, `src/arch/spinlock.rs`. This is the list the root Stop-and-Ask bullet "Portable module drift" and [review-protocol.md](../../docs/review-protocol.md) § 4 are checked against. All arch code lives under `src/arch/<target>/`; `src/arch/mod.rs` is the cfg-gated shim.

### Rules for New Code
- **Arch-specific code goes under `src/arch/<target>/`**, never in portable modules.
- **New arch backends match the public API** in `src/arch/x86_64/mod.rs`. A backend has one way to switch tasks: its trap exit restores whichever `SavedContext` the handler returned, and `yield_save_and_switch` builds the same frame for a voluntary switch. The closest structural reference for a new backend is `src/arch/aarch64/mod.rs`; a new boot adapter satisfies the `BootInfo` contract in `src/boot/mod.rs`.
- **The aarch64 kernel is soft-float** (`aarch64-unknown-none-softfloat`) and holds no FP/SIMD state ([ADR-041](../../docs/adr/041-user-fp-simd-register-state.md) § 1; `make check-aarch64-fpsimd` checks the binary). User crates build for `aarch64-unknown-none`.
- **The riscv64 code model must be `medium`**: `medlow` can't reach the higher half.
- **RISC-V is generic-first.** Discover MMIO via DTB; no vendor-specific paths in the core backend. It boots from OpenSBI and a custom S-mode stub; Limine does not support it.
- **Three-arch cfg discipline.** Prefer `#[cfg(not(target_arch = "x86_64"))]` when AArch64 + RISC-V share behavior; use positive 3-way cfgs only when behavior diverges; factor an `arch::` helper instead of inline 3-way cfg blocks.

## Memory Layout

Sizes and regions (heaps, the object-table region, the frame allocator's coverage, stack sizes) are constants in `src/memory/`, `src/process.rs` and `src/loader/mod.rs`, and are read there. What is fixed outside the kernel's own source:

- **x86_64 HHDM:** `0xFFFF800000000000`, provided by Limine.
- **AArch64 HHDM:** `0xFFFF000000000000` (QEMU virt RAM starts at 1 GiB). What Limine's direct map leaves out on each architecture is in [platform-gotchas.md](platform-gotchas.md).
- **User code is linked at `0x400000`:** every user crate's linker script carries that address.
