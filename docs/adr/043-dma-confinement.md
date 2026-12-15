# ADR-043: DMA Confinement: a device reaches only the memory its driver was granted

- **Status:** Proposed
- **Date:** 2026-12-14
- **Depends on:** [ADR-042](042-frame-ownership.md) (the `DmaGrant` record, and the held-frame rule whose "device is quiet" condition § 3 defines), [ADR-018](018-init-process-and-boot-manifest.md) (the manifest row, which § 1 extends), [ADR-036](036-typed-mmio-register-blocks.md) (typed register blocks, for the translation hardware's registers), [ADR-013](013-riscv64-architecture-support.md) (generic-first on riscv64)
- **Related:** [ADR-039](039-network-stack-architecture.md) (network drivers: the first devices whose input is hostile), [ADR-009](009-purpose-tiers-scope.md) (tier policy, for § 5), [ADR-021](021-typed-boot-error-propagation.md) (typed boot errors), [ADR-024](024-syscall-abi-crate.md) (the syscall ABI, which § 3 changes), [threat-model.md](../threat-model.md)
- **Supersedes:** N/A

## Scope Boundary (read this first)

A driver runs in user space, but its device does not. A device that can do DMA (direct memory access) reads and writes physical memory on its own, at addresses its driver gives it. This ADR decides how the kernel limits those addresses, and how it stops a device whose driver has died.

| Concern | Owner |
|---|---|
| Which process drives which device | **This ADR § 1** |
| What a device may reach | **This ADR § 2** |
| How a grant reaches a device, and when a device is quiet | **This ADR § 3** |
| The addresses a driver hands its device | **This ADR § 4** |
| A machine, or a device, with no translation hardware | **This ADR § 5** |
| The three architectures' translation hardware | **This ADR § 6** |
| Firmware-reserved regions and interrupt remapping | **This ADR § 7** |
| Who owns a frame, and what holds a dead driver's frames | [ADR-042](042-frame-ownership.md) |
| Devices attached after boot (hot-plug, external ports) | Out of scope |
| Coprocessors below the operating system (management engines, firmware) | Out of scope: the hardware problem the README names |

## Context

Every driver row may call `SYS_ALLOC_DMA`, which returns a contiguous run of frames and their physical address. The driver writes that address into its device's descriptors, and the device reads and writes the run.

Nothing checks what address the driver writes. A driver that is compromised, or simply wrong, can point its device at any physical address: another process's pages, the kernel's text, the capability table. The device will do the transfer. STATUS.md records this as a Known issue ("Drivers are trusted with all of memory"), and it is why the claim map marks the README's sentence about a compromised network driver as contradicted (row M-38).

The hardware that closes this is an IOMMU (input-output memory management unit): a second set of page tables, between devices and memory, that the kernel programs. All three target architectures define one: Intel VT-d (Virtualization Technology for Directed I/O) on x86_64, the Arm SMMU (System Memory Management Unit) version 3 on aarch64, and the RISC-V IOMMU. QEMU emulates each.

## Problem

1. **The kernel does not know which process drives which device.** `SYS_MAP_MMIO` accepts a range inside any discovered device's registers, from any driver row. An IOMMU's tables are per device, so there is nothing to key them on. It also means the kernel cannot stop a dead driver's device: it does not know which device that is.
2. **A grant does not say which device it is for.** `SYS_ALLOC_DMA` takes a size. A driver with two devices would have no way to keep one from reaching the other's buffers.
3. **No translation hardware is programmed.** Firmware leaves it off or in pass-through, and the kernel never touches it.

## Decision

### 1. A manifest row names the devices it drives, and the kernel binds them at spawn

A driver's manifest row gains a list of device matches (for a PCI device: vendor and device identifiers, optionally the class; for a virtio-mmio device on riscv64: the virtio device type). At spawn the kernel claims, for the new process, every discovered device that matches. The owner is recorded with the generation-carrying process identifier, so a stale owner resolves to nothing.

- **A device has at most one owner.** Two rows of one profile whose matches could overlap are refused by the manifest build tool, which can decide it without a machine. At run time a claim on a device that already has a live owner is refused, typed and audited.
- **A claim waits for the previous owner's device to be quiet.** When init restarts a dead driver, the new process claims the same device. The claim is refused until the device has been stopped and its domain is empty (§ 3), so a restarted driver cannot meet a device still executing its predecessor's transfers.
- **The device syscalls are confined to the caller's own devices.** `SYS_MAP_MMIO` and `SYS_PORT_IO` accept only ranges of a device the caller owns; `SYS_DEVICE_INFO` describes only those devices. A device no row claims has no owner: no process can map its registers.
- **Interrupts.** `SYS_WAIT_IRQ` accepts only the interrupt of a device the caller owns. A legacy interrupt line can be shared by several devices; on a shared line every owner on it is woken and each checks its own device. A driver that needs to know the interrupt was its own uses message-signalled interrupts.

This is useful before any translation hardware is programmed: it closes the first half of the STATUS.md Known issue, and it gives § 3 a device to stop.

The manifest format change is an amendment to [ADR-018](018-init-process-and-boot-manifest.md). Narrowed send (claim map, statement 3) changes the same row. The two are made as one format revision, and the ADR-018 body edit is shown for approval before either is implemented.

### 2. One translation domain per owned device, and no domain means no access

Each owned device gets its own translation domain: a set of mappings from device-visible addresses to frames. A device with no owner has a domain that holds nothing but what firmware has declared it must reach (§ 7), and every other transfer it attempts is refused by the hardware.

Domains are not shared between devices, even two devices of one driver. The record "which frames may this device touch" then has one answer.

**Refusal does not depend on reporting.** The hardware refuses a transfer whether or not the fault is logged. A device whose domain has just been emptied, with a live receive ring, faults on every descriptor and overflows the hardware's fault log in milliseconds. The kernel reads faults for diagnosis and audit, rate-limits the audit event per device, and relies on none of it for confinement.

### 3. A grant is for one device, and a device is quiet when it is stopped and flushed

**Grant.** `SYS_ALLOC_DMA` names the device: `SYS_ALLOC_DMA(device, pages)`. The device must be one the caller owns; a row with no device is refused, since there is nothing to map into. The run is mapped into that device's domain, and that domain only, before the address is returned. If the mapping fails, the grant fails and the frames are freed. The region record ([ADR-042](042-frame-ownership.md) § 1) carries the device.

Every driver in the tree has one device today, so the change to the syscall costs each driver one argument now, and the alternative (a grant mapped into all of a driver's devices) would rebuild the shared domain § 2 rejects.

**Nothing else changes a domain.** There is no syscall that maps an arbitrary frame for a device. A domain's contents are a pure function of the region tables: the set of `DmaGrant` runs that name the device. That function is host-testable, and it is the specification the hardware tables are checked against.

**Quiet.** When a device's owner exits, the kernel makes the device quiet, in this order:

1. **Stop it.** For a PCI device: clear bus-master enable and the message-signalled-interrupt enables in its configuration space, then reset the function where it supports a function-level reset, and wait the interval the PCI Express specification requires. For a virtio-mmio device: write zero to its status register, which the virtio specification defines as a reset.
2. **Empty its domain**, where translation hardware covers it, and issue the flush.
3. **Observe the flush complete.** Each architecture has a command for this (an invalidation wait on VT-d, a sync command on the SMMU, a fence command on the RISC-V IOMMU). The device is quiet when the completion has been observed, not when the command was posted.

Then, and only then, [ADR-042](042-frame-ownership.md) § 5 releases the frames held for that device, and § 1 allows the next claim.

Step 1 needs no translation hardware. On a machine without any, a device that completes its reset is quiet, and its frames are released: quarantine becomes the case where the reset cannot be performed or does not complete, not the rule.

**Device-side translation caches stay off.** A PCI Express device may keep its own cache of translations (Address Translation Services), which a flush of the unit does not reach. The kernel never enables it, and clears it at claim if firmware left it on.

### 4. Device-visible addresses equal physical addresses

Inside a domain, a frame is mapped at its own physical address. Drivers keep writing the address `SYS_ALLOC_DMA` returned, and no wire format changes. The hardware enforces *which* addresses work, not a renaming of them.

> **Deferred decision.** Giving each device its own address space. **Why deferred:** it changes what `SYS_ALLOC_DMA` returns and every driver. **Revisit when:** the first of: a device that can only address 32 bits is driven on a machine with memory above 4 GiB (identity mapping cannot place its buffers); a second reason to keep physical addresses from user space appears; [ADR-038](038-sandboxed-guest-processes.md) guests are given devices.

### 5. Confinement is a fact about each device, reported, and the tier decides what runs without it

Translation hardware covers some devices and not others: a machine's firmware tables say which unit, if any, each device sits behind. So the state is per device: `Confined` or `Unconfined`. A machine with no unit at all is the case where every device is `Unconfined`.

The kernel prints each device's state at claim, emits it as an audit event, and nothing may report isolation of a driver whose device is `Unconfined`.

- **`Confined`, and programming the domain fails:** the device stays blocked and the claim fails. The kernel never falls back to pass-through for a device.
- **`Unconfined`:** the tier policy decides. Under a tier that requires confinement the device cannot be assigned: its row does not start, and that is reported. Under a tier that does not, the driver runs and the state is reported.

**The tier rule (decided 2026-12-14):** the development tier runs `Unconfined` devices and says so; any tier meant for a machine holding a person's data requires confinement. So that the development tier exercises the enforced path and not the exception, the x86_64 `make run` targets attach an emulated IOMMU by default (§ 6).

### 6. Three backends behind one interface, x86_64 first

The portable part (ownership, domains as sets of runs, the grant and quiet lifecycle) lives outside `src/arch/`. Each architecture supplies a backend with the same small surface: discover the units and which devices each covers, attach a device to a domain, map a run, unmap a run, flush and wait, read faults. The backend is selected at compile time by `cfg`, like the rest of the architecture shim; there is no trait object.

| Architecture | Hardware | Found through | Under QEMU |
|---|---|---|---|
| x86_64 | Intel VT-d | the ACPI DMAR table | `-device intel-iommu`, which the `q35` machine type accepts and the default machine type refuses (checked with QEMU 11.0) |
| aarch64 | Arm SMMU version 3 | the ACPI IORT table or the device tree | `-machine virt,iommu=smmuv3` |
| riscv64 | RISC-V IOMMU | the device tree, or as a PCI device | `-device riscv-iommu-pci` |

x86_64 goes first because the hardware target is an x86_64 machine. Register layouts, table formats and the exact stop-and-flush sequences are taken from the specifications at implementation time, through typed register blocks ([ADR-036](036-typed-mmio-register-blocks.md)); this ADR fixes the interface and the order, not the bit fields. Details stated here from memory of those specifications (the command names in § 3, the ordering of QEMU's device arguments) are checked against them at the step that uses them.

### 7. Firmware-reserved regions are honoured narrowly, and interrupt remapping is a measured gap

Firmware may declare memory a device must keep reaching (on x86_64, the reserved-memory entries of the DMAR table; integrated graphics and a USB controller under legacy emulation are the usual cases). The kernel maps each declared region into the named device's domain and nothing wider. That is the one thing an unowned device's domain may hold.

A declared region that overlaps kernel-owned memory is not mapped, and the device is left unassignable: no row can claim it, and that is reported. It is not a boot error. Reserved-memory entries are the first thing met on real hardware, and a machine that will not boot because of one cannot be diagnosed.

**Interrupts are a second way out.** A device that can do DMA can raise interrupts by writing to the interrupt controller's address range. On x86_64 those writes are not subject to the memory translation tables at all until interrupt remapping is enabled: a device whose memory access is fully confined can still deliver any vector to any CPU, the kernel's own timer and inter-processor vectors included. On aarch64 the interrupt controller's doorbell is an ordinary address that the SMMU does translate. riscv64 is expected to be shaped like x86_64 and is checked when its backend is written.

> **Deferred decision.** Interrupt remapping is not part of the first implementation. **Why deferred:** it is a separate table format per architecture and touches the interrupt-routing path. **Revisit when:** the x86_64 backend passes its regression stage. Until then a probe stage (Verification Target 4) demonstrates the gap on every regression run, so it is measured and not remembered, and no unqualified claim that a driver is confined is made.

## Architecture

```
  manifest row: devices = [...]            ── § 1 ──►  device table: owner (process id + generation), state (§ 5)
  SYS_ALLOC_DMA(device, pages)
        └─► VmaBacking::DmaGrant { .., device } ── § 3 ──►  domain(device) = { runs that name it }
                                                                   │
                                                   arch backend (§ 6): attach, map, unmap, flush + wait, faults
                                                                   │
  owner exits ──► stop device ──► empty domain ──► flush observed ──► quiet
                                                                   │
                                          ADR-042 § 5 releases held frames;  § 1 allows the next claim
```

Translation tables are kernel-owned frames from the frame allocator. The device table already exists (`src/pci/`); it gains the owner and the state.

**Lock placement, stated now and decided with the implementing step.** A domain is written from `SYS_ALLOC_DMA`, which holds the caller's region table (under `PROCESS_TABLE`), and from the death path; mapping a run may allocate table frames. So the domain lock is taken after `PROCESS_TABLE` and before `FRAME_ALLOCATOR`. That is a new entry in the lock hierarchy, and it is shown for approval before it is added.

## Threat Model Impact

| Before | After, for a `Confined` device |
|---|---|
| A driver points its device at any physical address | The transfer is refused by hardware; only that device's grants are reachable |
| Any driver row maps any device's registers | A row maps only the devices it was assigned (also true for `Unconfined`) |
| A dead driver's device keeps writing | It is stopped at exit, and its domain emptied (stopping also holds for `Unconfined`) |
| A device raises arbitrary interrupts by writing to the controller's range | **Unchanged on x86_64** until interrupt remapping (§ 7); confined on aarch64 |
| Firmware, or a coprocessor below the kernel, does DMA | **Unchanged.** Out of scope |

## Verification Target

1. **Pure, provable:** the domain-contents function (§ 3) returns exactly the runs that name the device; a run is mapped at its own address (§ 4); the claim function (§ 1) gives a device at most one owner and refuses a device that is not quiet.
2. **Host-tested:** the lifecycle (a grant maps before it returns; exit stops, empties and observes the flush before release), against a model backend.
3. **Regression probe, confinement:** a test driver hands its device an address outside its grants; the stage passes when the transfer does not happen and a canary frame is unchanged. Run on each architecture under QEMU with its IOMMU attached.
4. **Regression probe, the interrupt gap:** the same driver has its device write to the interrupt controller's range. On x86_64 the stage records that the interrupt *is* delivered, and it is rewritten to expect refusal when interrupt remapping lands.
5. **Trusted, not checked:** that the hardware does what its specification says, that a reset device has stopped, and that the tables a backend writes match the pure function. The last is a candidate for a later proof once the backends are stable. That a quiet device no longer writes is this ADR's claim, with its own row in the claims ledger; [ADR-042](042-frame-ownership.md)'s property takes it as given.

## Alternatives Considered

### A grant mapped into all of the caller's devices

No change to `SYS_ALLOC_DMA`. It is the shared domain under another name: one device of a driver could write another's buffers.

### A paravirtual IOMMU (virtio-iommu) first

One driver would cover all three architectures under QEMU. No hardware target has one, so the real backends would still have to be written, and the first one written would be the one never used outside an emulator.

### Bounce buffers with no IOMMU

The kernel copies every transfer between a driver's buffer and a kernel-owned one. It confines the *data*, but not the *device*: the device still takes whatever address the driver programs. It also puts a copy on every packet and block.

### Trust drivers because their binaries are signed

A signature says who built the driver, not that it is correct, and a network or storage driver parses input from outside the machine. The project's isolation claim is about a driver that has been compromised.

### Fail the boot on a reserved region that overlaps kernel memory

Simple and loud. It turns a firmware quirk on one device into a machine that does not start.

## Open Problems (deferred)

> **Deferred decision.** How aarch64 finds its SMMU under the current boot path (ACPI or device tree) is not settled; the kernel's aarch64 PCI discovery does not parse either for it today. **Revisit when:** the x86_64 backend lands and the aarch64 backend is started.

> **Deferred decision.** Devices attached after boot. **Revisit when:** the USB host stack exposes a device that does DMA, or an external DMA-capable port is supported.

## Sequencing

Each step builds and passes the tri-arch gate on its own. Steps 1 and 2 need no translation hardware.

1. **Device assignment** (§ 1) and **stopping a dead driver's device** (§ 3, quiet step 1): the manifest field, the owner record, the device syscalls confined, `SYS_ALLOC_DMA(device, pages)`, the claim that waits. With this step, [ADR-042](042-frame-ownership.md) § 5 releases held frames after a completed reset instead of quarantining all of them. Amends ADR-018, in one format revision with narrowed send.
2. **The portable part** (§ 2 to § 5): domains as sets, the grant and quiet lifecycle, the per-device state, a model backend for host tests.
3. **x86_64 backend under QEMU.** The x86_64 run targets move to the `q35` machine type with the emulated IOMMU attached; that changes the emulated chipset under every x86_64 boot and is verified as a boot-path change before anything else lands on it.
4. **The two regression stages** (Verification Target 3 and 4) on x86_64.
5. **x86_64 on hardware.** Expect the reserved-memory entries for integrated graphics and USB first; the machine's display runs on integrated graphics.
6. **aarch64, then riscv64 backends**, each with the same stages.
7. **Interrupt remapping** (§ 7).

It starts after [ADR-042](042-frame-ownership.md) steps 1 to 3, which supply the grant record and the held-frame rule.

**What gates on it.** Nothing in the public claims does: the published sentences about drivers already say that a live driver's device is not confined. What gates is a tier: a tier that requires confinement cannot ship before step 5. Network bring-up on the hardware target does not wait for step 5 (decided 2026-12-14): it proceeds under the development tier, with the network card `Unconfined` and reported as such. Requiring step 5 first would have put the first hardware network driver behind VT-d working on that machine.

## Divergence

None yet. The body above is the design as proposed.
