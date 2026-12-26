// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2024-2026 Jason Ricca

//! CambiOS syscall ABI surface.
//!
//! This is the contract layer between the kernel and userspace:
//! `SyscallNumber` (the wire-stable enumeration of every syscall),
//! `SyscallError` (the negative-return error codes), `SyscallArgs`
//! (the abstract 6-arg shape that arch-specific entry stubs decode
//! into), and `SyscallResult` (the kernel-side handler return type).
//!
//! Both the kernel (`cambios`) and userspace libsys (`cambios-libsys`)
//! depend on this crate so there is exactly one source of truth for
//! syscall numbering. Drift between userspace and kernel ABI tables
//! is the failure mode this crate exists to remove.
//!
//! # Stability
//!
//! Syscall numbers are *permanent*. Once a slot is assigned (or
//! reserved per ADR), it is never reused. New syscalls take the next
//! free slot above the current high-water mark. This file is the
//! enforcement point — adding a variant here requires the matching
//! `from_u64` arm and (per the test suite below) round-trip
//! coverage.
//!
//! `no_std`, no dependencies. Permissively licensed (MPL-2.0) so
//! non-Rust / non-AGPL clients can consume the contract without
//! licensing friction.
//!
//! # `[u8; 32]` for Principal values
//!
//! Several ABI types in this crate carry Principal-shaped fields as raw
//! `[u8; 32]` rather than a typed `Principal` newtype. The kernel's
//! `Principal` lives in `src/ipc/mod.rs` and has not yet been promoted
//! to this crate: ADR-024 § Open Questions row 2 lists it among the
//! types still in the kernel. Until that promotion lands, content
//! hashes and Principal AIDs share the same raw shape; the field name
//! (`hash` vs `principal` vs `owner`) is the distinguisher. Replace
//! when ADR-024 Open Questions row 2 closes.

#![cfg_attr(not(test), no_std)]

pub mod audit;

/// Syscall numbers — must match userspace convention.
///
/// `repr(u64)` is the wire ABI: the value the architecture-specific
/// entry stub places in the syscall-number register (RAX on x86-64,
/// X8 on AArch64, A7 on RISC-V) maps directly to a variant via
/// [`SyscallNumber::from_u64`].
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallNumber {
    /// exit(code: i32) -> !
    /// Terminate the calling process
    Exit = 0,

    /// write(endpoint: u32, buffer: *const u8, len: usize, from: u32) -> isize
    /// Send data through an endpoint. `from` names which of the caller's
    /// own registered endpoints the receiver should answer; 0 selects the
    /// first one it registered. The kernel writes the message's `from`
    /// field and refuses an endpoint the caller is not the registrant of.
    Write = 1,

    /// read(endpoint: u32, buffer: *mut u8, len: usize) -> isize
    /// Receive data from an endpoint
    Read = 2,

    /// allocate(size: usize, flags: u32) -> *mut u8
    /// Allocate memory for this process
    Allocate = 3,

    /// free(ptr: *mut u8, size: usize) -> i32
    /// Free previously allocated memory
    Free = 4,

    /// wait_irq(irq_number: u32) -> i32
    /// Wait for a specific interrupt to fire
    WaitIrq = 5,

    /// register_endpoint(endpoint_id: u32, flags: u32) -> i32
    /// Register a message endpoint
    RegisterEndpoint = 6,

    /// yield_cpu() -> i32
    /// Voluntarily yield to scheduler
    Yield = 7,

    /// get_pid() -> u32
    /// Get current process ID
    GetPid = 8,

    /// get_time() -> u64
    /// Get current system time (ticks)
    GetTime = 9,

    /// print(buffer: *const u8, len: usize) -> isize
    /// Print a string to the kernel serial console (for debugging)
    Print = 10,

    // Slot 11 deliberately vacated: was `BindPrincipal`, the "identity
    // service binds a Principal to a process" call, gated on the caller
    // being the bootstrap Principal. Retired 2026-09-15: since the
    // ADR-018 cutover every process is bound at spawn from its manifest
    // row (kernel-internal `CapabilityManager::bind_principal`), no
    // process is bootstrap-bound, and the gate was unsatisfiable. Do NOT
    // reuse this slot — the slot-18 discipline. New syscalls take new
    // numbers.

    /// get_principal(out_buf: *mut u8, buf_len: u32) -> i32
    /// Read the calling process's bound Principal (32-byte public key).
    /// Returns 32 on success, or error if no Principal is bound.
    GetPrincipal = 12,

    /// recv_msg(endpoint: u32, buf: *mut u8, buf_len: usize) -> isize
    /// Receive an IPC message with sender identity.
    /// Writes to buf: [sender_principal:32][from_endpoint:4][payload:N]
    /// Returns total bytes written (>= 36), 0 if no message, or negative error.
    RecvMsg = 13,

    /// obj_put(content_ptr: *const u8, content_len: usize, out_hash: *mut u8) -> isize
    /// Store a CambiObject. Author/owner = caller's Principal.
    /// Writes 32-byte content hash to out_hash. Returns 0 or negative error.
    ObjPut = 14,

    /// obj_get(hash_ptr: *const u8, out_buf: *mut u8, out_buf_len: usize) -> isize
    /// Retrieve object content by hash. Returns bytes written or negative error.
    ObjGet = 15,

    /// obj_delete(hash_ptr: *const u8) -> isize
    /// Delete an object. Only the owner can delete. Returns 0 or negative error.
    ObjDelete = 16,

    /// obj_list(out_buf: *mut u8, out_buf_len: usize) -> isize
    /// List object hashes. Writes packed 32-byte hashes. Returns count of objects.
    ObjList = 17,

    // Slot 18 deliberately vacated: was `ClaimBootstrapKey`, removed when the
    // Frame-A "kernel holds the bootstrap secret key" vestige was cleaned up
    // (see docs/identity.md — kernel never had a secret key in practice;
    // BOOTSTRAP_SECRET_KEY.store() was never called). Do NOT reuse this slot
    // — old binaries / audit logs / verification harnesses reference 18 as
    // ClaimBootstrapKey, and reassignment would silently shift their
    // semantics. New syscalls take new numbers.

    /// obj_put_signed(content_ptr: *const u8, content_len: usize, sig_ptr: *const u8, out_hash: *mut u8) -> isize
    /// Store a pre-signed CambiObject. Kernel verifies the Ed25519 signature
    /// against the caller's Principal before storing. Returns 0 or negative error.
    ObjPutSigned = 19,

    /// map_mmio(phys_addr: u64, num_pages: u32) -> u64
    /// Map device MMIO into the calling process's address space with uncacheable
    /// attributes. Returns user-space virtual address, or negative error.
    /// The kernel accepts the range only if it lies wholly inside a memory
    /// BAR of a discovered device (riscv64: a DTB virtio-mmio region) and
    /// overlaps no usable RAM; anything else is `PermissionDenied`.
    MapMmio = 20,

    /// alloc_dma(num_pages: u32, flags: u32) -> (vaddr: u64, paddr: u64)
    /// Allocate physically contiguous DMA-capable pages with guard pages on
    /// both sides. Returns user vaddr in the return value, writes paddr to
    /// the u64 pointed to by arg3. Flags reserved for future IOMMU hints.
    AllocDma = 21,

    /// device_info(index: u32, out_buf: *mut u8, buf_len: u32) -> i32
    /// Query PCI device info by index. Writes a fixed-format device descriptor
    /// to out_buf. Returns 0 on success, negative error if index out of range.
    DeviceInfo = 22,

    /// port_io(port: u16, value: u32, flags: u32) -> u32
    /// Read or write an x86 I/O port. The kernel validates the port is within
    /// a PCI device's I/O BAR range.
    /// flags bit 0: direction (0=read, 1=write)
    /// flags bits 2:1: width (0=byte, 1=word, 2=dword)
    /// Returns: read value (for reads), 0 (for writes), or negative error.
    PortIo = 23,

    /// console_read(buf: *mut u8, max_len: usize) -> isize
    /// Read bytes from the serial console into buf. Returns the number of
    /// bytes read (0 if no data available). Non-blocking (polling mode).
    ConsoleRead = 24,

    /// spawn(name_ptr: *const u8, name_len: usize) -> isize
    /// Spawn a boot module by name. Returns the new task ID on success,
    /// or negative error. The spawned task's parent is the caller.
    Spawn = 25,

    /// wait_task(child_task_id: u32) -> isize
    /// Block until the specified child task exits. Returns the child's
    /// exit code. Only the parent (spawner) can wait on a child.
    WaitTask = 26,

    /// revoke_capability(target_process_id: u32, endpoint_id: u32) -> i32
    /// Revoke a capability held by another process on a given endpoint.
    /// Authority (ADR-007 §"Who can revoke"): the caller must itself hold
    /// a capability on `endpoint_id` carrying the `revoke` right — the
    /// manifest's `Rights::revoke` bit is how a service is granted that
    /// authority. The original bootstrap-Principal-only gate was retired
    /// 2026-09-15 (no process is bootstrap-bound after the ADR-018
    /// cutover); the grantor and policy-service paths remain future work.
    ///
    /// Args are `(target_process_id, endpoint_id)`; a single
    /// `CapabilityHandle` refactor is deferred to the post-v1 handle table.
    ///
    /// Returns 0 on success, negative error code on failure.
    RevokeCapability = 27,

    /// channel_create(size_pages: u32, peer_principal_ptr: *const u8, role: u32,
    ///                out_vaddr_ptr: *mut u64) -> i64
    /// Create a shared-memory channel with `size_pages` pages. The peer's
    /// 32-byte Principal is read from `peer_principal_ptr`. `role` selects
    /// Producer(0)/Consumer(1)/Bidirectional(2). The creator's mapping
    /// virtual address is written to `out_vaddr_ptr`. Returns the ChannelId
    /// (>= 0) on success, or a negative error code.
    /// Requires `CreateChannel` system capability.
    ChannelCreate = 28,

    /// channel_attach(channel_id: u64) -> i64
    /// Attach to an existing channel as the named peer. Kernel verifies
    /// the caller's Principal matches the peer_principal specified at
    /// create time. Returns the user-space virtual address of the shared
    /// region on success, or a negative error code.
    ChannelAttach = 29,

    /// channel_close(channel_id: u64) -> i32
    /// Close a channel. Unmaps the shared region from both processes,
    /// issues TLB shootdown, and frees the physical pages. Only the
    /// creator or peer may call this. Returns 0 on success.
    ChannelClose = 30,

    // Slot 31 deliberately vacated: was `ChannelRevoke`, a third-party
    // force-close gated on the bootstrap Principal. Retired 2026-09-15:
    // zero userspace callers ever existed, the kernel's own revoke-on-exit
    // sweep never routed through it, and after the ADR-018 cutover the
    // gate was unsatisfiable. Do NOT reuse this slot — the slot-18
    // discipline. A future policy-mediated force-close takes a new number.

    /// channel_info(channel_id: u64, out_buf: *mut u8, buf_len: u32) -> i32
    /// Read channel metadata (size, state, principals, byte counters)
    /// into a user buffer. Returns 0 on success.
    ChannelInfo = 32,

    /// audit_attach() -> i64
    /// Attach as the audit ring consumer. Maps the kernel's audit ring
    /// pages read-only into the caller's address space. Returns the
    /// user-space virtual address on success.
    /// Capability-gated on `CapabilityKind::AuditConsumer` (ADR-023).
    AuditAttach = 33,

    /// audit_info(out_buf: *mut u8, buf_len: u32) -> i32
    /// Read audit ring statistics (total produced, total dropped,
    /// capacity, consumer attached, per-CPU staging occupancy) into
    /// a user buffer. Any process may call.
    AuditInfo = 34,

    /// map_framebuffer(index: u32, out_desc: *mut u8, desc_len: u32) -> i32
    /// Map a Limine-reported framebuffer (selected by zero-based
    /// `index`) into the calling process and write a 32-byte
    /// `FramebufferDescriptor` to `out_desc`:
    ///   { vaddr: u64, width: u32, height: u32, pitch: u32, bpp: u16,
    ///     red_size: u8, red_shift: u8,
    ///     green_size: u8, green_shift: u8,
    ///     blue_size: u8, blue_shift: u8, _reserved: u8 }
    /// Returns 0 on success.
    /// Capability-gated: requires `CapabilityKind::MapFramebuffer`.
    /// Phase GUI-0 ([ADR-011](docs/adr/011-graphics-architecture-and-scaling.md)).
    MapFramebuffer = 35,
    // Slot 36 deliberately vacated: was `ModuleReady`, the sequential
    // boot-release chain's advance call, retired at ADR-018 migration
    // step 9 when init's readiness ping (an ordinary IPC write to
    // endpoint 1) replaced the kernel-sequenced chain. Do NOT reuse this
    // slot — the slot-18 discipline: old binaries, audit logs, and
    // verification harnesses reference 36 as ModuleReady, and
    // reassignment would silently shift their semantics. New syscalls
    // take new numbers.
    /// SYS_TRY_RECV_MSG (37): non-blocking variant of RecvMsg. Returns 0
    /// immediately if no message is queued, instead of parking the task
    /// on `MessageWait(endpoint)`. Required for services that must poll
    /// multiple endpoints (e.g., virtio-blk: ep24 user, ep26 kernel) —
    /// blocking recv on one endpoint would miss wakes on the other.
    /// Arg layout matches RecvMsg: arg1=endpoint, arg2=user_buf, arg3=buf_len.
    /// Returns: bytes received (>=36 for header + payload) or 0 if empty.
    TryRecvMsg = 37,

    /// SYS_VIRTIO_MODERN_CAPS (38): return the kernel-parsed virtio-modern
    /// PCI capabilities for a given device index (virtio spec §4.1.4).
    /// Needed by modern virtio-pci drivers (virtio-gpu, future virtio
    /// devices) to discover the (BAR, offset) locations of the common,
    /// notify, ISR, and device-specific config regions without touching
    /// PCI configuration space themselves.
    ///
    /// Args: arg1 = device_index (u32), arg2 = out_buf (user ptr),
    ///       arg3 = buf_len (usize; must equal
    ///              `size_of::<pci::VirtioModernCaps>()` = 64).
    ///
    /// Writes a 64-byte `VirtioModernCaps` structure to `out_buf`.
    /// `caps.present == 0` means the device is not a virtio-modern
    /// device (caller must check before using the cap fields).
    /// Returns 0 on success, negative error on invalid index / buffer.
    ///
    /// Identity-required but not capability-gated: same privacy class
    /// as `DeviceInfo` (information-disclosure only; no MMIO mapping,
    /// no config-space writes). Built on ADR-020 `UserWriteSlice` from
    /// day one.
    VirtioModernCaps = 38,

    /// SYS_SET_WALLCLOCK (39): publish a Unix-seconds baseline + a
    /// trust-source tag describing where the time came from. Only
    /// `udp-stack` holds the gating capability today; future signed-time
    /// services or peer-attestation collectors would also receive it
    /// (ADR-022 § 4 reservation table).
    ///
    /// Args: arg1 = unix_secs (u64), arg2 = source_tag (low byte; see
    ///       ADR-022 § 4 for the canonical tag → trust-source map).
    ///
    /// Capability-gated on `CapabilityKind::SetWallclock`. Anonymous
    /// senders rejected (Frame B identity gate).
    ///
    /// Returns 0 on success, `PermissionDenied` without the capability.
    SetWallclock = 39,

    /// SYS_GET_WALLCLOCK (40): read the current Unix-seconds baseline
    /// projected to "now" via the kernel tick counter. Returns 0
    /// before any successful `SetWallclock` (boot state — display
    /// surfaces fall back to the timeless prompt). Lock-free,
    /// wait-free, callable from any context.
    ///
    /// Joins the unidentified-allowed exempt set alongside
    /// `GetTime` / `GetPid` / `Print`: rendering the clock from a
    /// not-yet-bound boot module is fine, and there is no integrity
    /// surface to protect on a *read* of a value the kernel
    /// already chose to publish.
    ///
    /// No args.
    ///
    /// Returns Unix seconds (u64; 0 = unset sentinel).
    GetWallclock = 40,

    /// SYS_AUDIT_EMIT_INPUT_FOCUS (41): compositor reports a window-focus
    /// transition into the kernel audit ring (T-7 Phase A,
    /// docs/threat-model.md). Lets the audit consumer observe focus
    /// changes — including initial focus and focus loss — so a
    /// focus-hijack attack ("malicious app spawned before key-store
    /// passphrase prompt") leaves a trail.
    ///
    /// Args: arg1 = new_window_id (u32), arg2 = old_window_id (u32; 0
    ///       if no prior focus), arg3 = user vaddr of 32-byte new owner
    ///       Principal (zero bytes when focus was lost).
    ///
    /// Capability-gated on `CapabilityKind::EmitInputAudit`. Granted to
    /// all spawned boot modules today (parallel CreateProcess /
    /// CreateChannel pattern); narrows to compositor-only when an
    /// identity-aware grant flow lands.
    ///
    /// Returns 0 on success, `PermissionDenied` without the capability,
    /// `InvalidArg` on a bad user pointer.
    AuditEmitInputFocus = 41,

    /// SYS_GET_PROCESS_PRINCIPAL (42): resolve a `ProcessId` to its bound
    /// 32-byte Principal. Lets an audit consumer render `subject_pid`
    /// fields from `RawAuditEvent` as `did:key:z6Mk…` without widening
    /// the 64-byte event format.
    ///
    /// Args: arg1 = target ProcessId raw (u64; encodes slot + generation
    ///       per ADR-008), arg2 = out_buf (user ptr to 32-byte buffer),
    ///       arg3 = buf_len (must equal 32).
    ///
    /// Capability-gated on `CapabilityKind::AuditConsumer`. Same gating
    /// posture as `SYS_AUDIT_ATTACH`: if you can read events you can
    /// resolve the principals they reference. Future `ProcessIntrospect`
    /// cap may decouple if a non-audit consumer (GUI window-owner
    /// labeling, win-compat) needs principal lookup without ring access.
    ///
    /// Lookup chain: live process table first (`CapabilityManager::
    /// get_principal`), falls back to a recent-exits ring on the process
    /// table for principals of processes that have already exited but
    /// whose `subject_pid` may still be referenced by buffered events.
    ///
    /// Returns 32 on success (bytes written), `PermissionDenied` without
    /// the capability, or `InvalidArg` on bad user pointer / buf_len /
    /// unknown target (no principal bound to the live process and no
    /// matching entry in the recent-exits ring).
    GetProcessPrincipal = 42,

    /// SYS_CHANNEL_QUIESCE_ACK (43): cooperative ack of a pending
    /// channel revoke (ADR-027 Phase 1 quiesce protocol; ADR-027
    /// Decision 5 — same syscall serves cluster-shaped revoke at
    /// post-HN). Signals to the kernel that the caller has stopped
    /// reading from the channel and the kernel may proceed with the
    /// unmap + TLB shootdown immediately rather than waiting for the
    /// scheduler-side quiesce hook to fire at the next preempt.
    ///
    /// Args: arg1 = channel_id (u64; `ChannelId::as_raw()`).
    ///
    /// Identity-required: yes. Caller must hold a Principal that
    /// matches `record.peer_principal` of the channel being revoked
    /// (the channel must be in `Revoking` state). The kernel then
    /// blocks the caller in `BlockReason::ChannelQuiesceWait` until
    /// `complete_teardown` finishes, at which point the syscall
    /// returns 0.
    ///
    /// Returns 0 on the wake after teardown completes,
    /// `PermissionDenied` without identity / wrong peer Principal,
    /// `InvalidArg` for stale channel id / wrong state.
    ///
    /// In v1 the kernel-side scheduler hook
    /// (`Scheduler::try_park_current_for_quiesce` →
    /// `BlockReason::ChannelQuiesceWait`) catches the peer at next
    /// timer ISR within ≤10ms; userspace cooperation is therefore
    /// optional for correctness. The slot is reserved + handled now
    /// so cluster cooperation (post-HN, ADR-027 Decisions 1-3) plugs
    /// in without needing a new syscall.
    ChannelQuiesceAck = 43,

    /// SYS_CLUSTER_CREATE (44): create a `Forming` cluster from a
    /// `ClusterPolicy` manifest naming expected member Principals and
    /// roles. Caller becomes the cluster's creator and receives a
    /// `ClusterId` for subsequent ops. See [ADR-027](../docs/adr/027-service-clusters.md)
    /// Decision 1 + § Syscalls.
    ///
    /// Caller must hold `CapabilityKind::CreateCluster` (granted to
    /// `init` at boot per ADR-027 § Migration Path step 6 and the
    /// surrounding boot manifest, [ADR-018](../docs/adr/018-init-process-and-boot-manifest.md)).
    ///
    /// Args: TBD with handler implementation. Conceptual shape per
    /// ADR-027 § Architecture: policy + manifest of (Principal, role)
    /// pairs. Wire format (inline vs userspace-pointer-to-params)
    /// lands with the dispatcher commit.
    ///
    /// Returns: ClusterId (`u64` raw form) on success;
    /// `PermissionDenied` without the cap or identity;
    /// `InvalidArg` for an unknown policy or a manifest entry whose
    /// role does not belong to the policy.
    ///
    /// Identity-required: yes. Slot reserved here per ADR-027 § Syscalls
    /// (renumbered from the original 41 reservation per the Divergence
    /// appendix landing in the same chain — slots 41/42/43 already
    /// shipped as `AuditEmitInputFocus` / `GetProcessPrincipal` /
    /// `ChannelQuiesceAck`). Handler lands in the dispatcher migration
    /// commit alongside the cluster-policy + cap-promotion wiring.
    /// Until then the dispatcher returns `Enosys` so userspace cannot
    /// accidentally consume the slot before the protocol is hooked up.
    ClusterCreate = 44,

    /// SYS_CLUSTER_JOIN (45): join a `Forming` or `Active` cluster as
    /// a named role. Kernel verifies the caller's bound Principal
    /// matches the manifest's expected Principal for that role,
    /// transitions the member from `Expected` → `Joined`, and promotes
    /// the role's pre-computed cap set into `ProcessCapabilities`.
    /// Auto-promotes the cluster `Forming` → `Active` when the last
    /// expected member joins.
    ///
    /// Cap promotion is closed-world per ADR-027 Decision 2: each
    /// `(ClusterPolicy, ClusterRole)` pair maps to a fixed cap set
    /// hardcoded in the kernel cluster-policy module. No
    /// caller-supplied cap list — that's the verification-friendly
    /// shape.
    ///
    /// Args: TBD with handler. Conceptual shape: `cluster_id` (u64
    /// raw form) + `role` (u32). Wire format lands with the dispatcher
    /// commit.
    ///
    /// Returns: 0 on success; `PermissionDenied` for Principal
    /// mismatch or absent identity; `InvalidArg` for stale
    /// `cluster_id`, `Revoking`/`Revoked` cluster, an already-joined
    /// role, or a role that has no expected-member slot in the
    /// manifest.
    ///
    /// Identity-required: yes. Slot reserved here per ADR-027 §
    /// Syscalls (renumber per the Divergence appendix). Handler stub
    /// returns `Enosys` until the dispatcher migration commit.
    ClusterJoin = 45,

    /// SYS_CLUSTER_REVOKE (46): tear down an `Active` (or `Forming`)
    /// cluster. Caller must be the cluster's creator or hold
    /// `CapabilityKind::ClusterRevoke` (granted at join to the
    /// coordinator role per ADR-027 Decision 2 — typically the
    /// compositor in the rendering limb).
    ///
    /// Per the v1 stance documented in the ADR-027 Divergence
    /// appendix landing in this chain (path A — advisory quiesce),
    /// cluster revoke composes per-channel revoke and inherits
    /// tombstone-on-revoke semantics from
    /// [ADR-007](../docs/adr/007-capability-revocation-and-telemetry.md)
    /// Divergence 7. The wider quiesce-then-atomic-revoke protocol
    /// from ADR-027 § Decision 3 step 2 becomes load-bearing under
    /// SMP RW peer mappings (post-v1) and is reservable via the
    /// existing `ChannelQuiesceAck = 43`.
    ///
    /// Args: TBD with handler. Conceptual shape: `cluster_id` (u64
    /// raw form).
    ///
    /// Returns: 0 on success; `PermissionDenied` without authority;
    /// `InvalidArg` for stale or already-`Revoked` cluster.
    ///
    /// Identity-required: yes. Slot reserved here per ADR-027 §
    /// Syscalls (renumber per the Divergence appendix). Handler stub
    /// returns `Enosys` until the dispatcher migration commit.
    ClusterRevoke = 46,

    /// SYS_CLUSTER_INFO (47): read cluster metadata (state,
    /// member list, channel ids, policy) into a caller-supplied
    /// buffer. Read-only; does not transition state.
    ///
    /// Args: TBD with handler. Conceptual shape: `cluster_id` (u64),
    /// `user_buf` (u64), `buf_len` (u64). Wire format mirrors
    /// `SYS_CHANNEL_INFO`.
    ///
    /// Returns: bytes written on success; `InvalidArg` for stale
    /// cluster_id or undersize buffer; `PermissionDenied` without
    /// identity.
    ///
    /// Identity-required: yes. Slot reserved here per ADR-027 §
    /// Syscalls (renumber per the Divergence appendix). Handler stub
    /// returns `Enosys` until the dispatcher migration commit.
    ClusterInfo = 47,

    /// SYS_CHANNEL_BEGIN_TEARDOWN (48): start the two-phase teardown
    /// of a channel (ADR-027 Phase 1). Must be paired with a
    /// matching `SYS_CHANNEL_COMPLETE_TEARDOWN` carrying the same
    /// `kind`. The intervening window is when the caller arranges
    /// peer cooperation — for resize, sends a fresh
    /// `WindowResized` to the client; for cluster revoke, walks the
    /// member set; for forced revoke, gives the kernel time to
    /// quiesce the peer task before unmap.
    ///
    /// Args: arg1 = channel_id (u64; `ChannelId::as_raw()`),
    ///       arg2 = kind (u8 in low byte: 0 = Close, 1 = Revoke).
    ///
    /// On `Active` channels the kernel transitions to `Revoking`,
    /// arms quiesce on the peer (parks Running peer at next ISR /
    /// yield, parks Ready peer synchronously, no-op for already-
    /// off-CPU peer), and returns 1 to signal "quiesce in flight".
    /// On `AwaitingAttach` channels (no peer to quiesce) the kernel
    /// short-circuits the slot to the terminal state, runs unmap
    /// inline, and returns 0 — a subsequent `complete_teardown`
    /// is rejected with `InvalidArg` (slot already gone).
    ///
    /// Authority: caller must be the channel's creator or peer
    /// (same shape as `ChannelClose`). There is no third-party forced
    /// teardown syscall (slot 31 retired); the kernel's own
    /// revoke-on-exit sweep is the only non-endpoint teardown path.
    /// This two-phase API is for cooperative teardown initiated by an
    /// endpoint.
    ///
    /// Returns: 0 (Immediate, slot already torn down), 1 (Quiesce,
    /// peer arming in flight, must call complete_teardown next),
    /// `PermissionDenied` if not an endpoint, `InvalidArg` for
    /// stale id / wrong state.
    ChannelBeginTeardown = 48,

    /// SYS_CHANNEL_COMPLETE_TEARDOWN (49): finish the two-phase
    /// teardown started by `SYS_CHANNEL_BEGIN_TEARDOWN`. Channel
    /// must be in `Revoking` and the same `kind` must be passed.
    /// The kernel completes the slot transition (terminal state
    /// per `kind`), unmaps both sides via `teardown_channel_mappings`,
    /// frees physical pages, and wakes any task parked in
    /// `Blocked(ChannelQuiesceWait(channel_id))` so it returns from
    /// its `SYS_CHANNEL_QUIESCE_ACK`.
    ///
    /// Args: arg1 = channel_id (u64), arg2 = kind (u8 low byte).
    ///
    /// Authority: same as `ChannelBeginTeardown` — endpoint of the
    /// channel. The `Revoking` state guarantees no other endpoint
    /// can call `attach`/`close`/`revoke` between the two phases.
    ///
    /// Returns: 0 on success, `InvalidArg` for stale id / wrong
    /// state / kind-mismatch.
    ChannelCompleteTeardown = 49,

    /// SYS_CAMBIO (50): seal a POSIX file as a content-addressed
    /// CambiObject (ADR-028 § Decision 3 — the file → object seam).
    ///
    /// Slot reserved here; handler not yet wired. The dispatcher
    /// returns `Enosys` until the seam-syscall migration step lands
    /// per ADR-028 § Migration Path step 6. Same pre-implementation
    /// posture as ADR-022's wallclock pair (commit f045e44).
    ///
    /// Args (per ADR-028 § Decision 3 table): arg1 = `FileDescriptor`
    /// of the source POSIX file, arg2 = optional delegated signing
    /// Principal (0 = caller, current-Principal default per ADR-028
    /// § Open Questions row 3), arg3 = optional parent-hash for
    /// lineage (zero bytes = no lineage), arg4 = flags (bit 0 =
    /// `AndDelete` — non-destructive default per ADR-028 § Open
    /// Questions).
    ///
    /// Returns: 32-byte content hash on success, negative error
    /// otherwise. Snapshot-consistent view of the source per ADR-029's
    /// per-inode CoW (Decision 2); concurrent writes during the seal
    /// go to new blocks via CoW.
    ///
    /// Identity-required: yes. Original ADR draft placed this at slot
    /// 48; renumbered to 50 because ADR-027 two-phase channel teardown
    /// (commit f21d667) landed slots 48/49 between ADR-028's drafting
    /// and ratification.
    Cambio = 50,

    /// SYS_REGALO (51): publish a CambiObject at a user-chosen POSIX
    /// path as a read-only alias (ADR-028 § Decision 3 — the object →
    /// file-view seam).
    ///
    /// Slot reserved here; handler not yet wired (returns `Enosys`).
    /// Sequenced after ADR-029 (the path resolver lives in the POSIX
    /// path-namespace surface per ADR-028 § Migration Path step 7).
    ///
    /// Args (per ADR-028 § Decision 3 table): arg1 = 32-byte object
    /// hash ptr, arg2 = user-chosen path ptr, arg3 = path length.
    ///
    /// Returns: `RegaloId` (revocable, per-process namespace) on
    /// success, negative error otherwise.
    ///
    /// Identity-required: yes. Original ADR draft placed this at slot
    /// 49; renumbered to 51 per the same f21d667 reservation pressure
    /// noted on `Cambio`.
    Regalo = 51,

    /// SYS_STREAM (52): open a Stream cap on a {CambiObject,
    /// FileDescriptor} source per ADR-028 § Decision 3 and ADR-030's
    /// full cap-shape structure.
    ///
    /// Slot reserved here; handler not yet wired (returns `Enosys`).
    /// Sequenced after ADR-030 cap-shape definitions (ADR-028 §
    /// Migration Path step 8).
    ///
    /// Args (per ADR-028 § Decision 3 + ADR-030 § Decision 2):
    /// arg1 = `StreamSource` discriminant + payload (object hash or
    /// FileDescriptor), arg2 = peer Principal ptr, arg3 = pointer to
    /// caller-built `StreamCapShape`.
    ///
    /// Returns: `StreamEndpoint` (Producer side, per ADR-030 §
    /// Decision 3 — Stream is one-way; Bidirectional is structurally
    /// absent) on success, negative error otherwise.
    ///
    /// Identity-required: yes. Original ADR draft placed this at slot
    /// 50; renumbered to 52 per the same f21d667 reservation pressure
    /// noted on `Cambio`.
    Stream = 52,

    // ========================================================================
    // ADR-029 POSIX file storage syscall reservations (slots 53-72)
    // ========================================================================
    //
    // 20 syscalls per ADR-029 § Decision 4: file/directory operations
    // (53-67), metadata (68-69), ACL (70-72). All identity-required.
    // Original ADR draft placed these at 51-70; renumbered to 53-72
    // per ADR-029 § Context — slots 48/49 had shipped as the two-phase
    // channel teardown pair, and slots 50/51/52 went to ADR-028's
    // storage seam syscalls (Cambio / Regalo / Stream), so the
    // POSIX range shifts by 2.
    //
    // Slot reservations only; the dispatcher routes them to
    // Enosys-returning stubs until the POSIX backend lands per ADR-029
    // § Migration Path steps 4-9.
    //
    // The full per-syscall behavior (flags, return values, capability
    // chain) lives in ADR-029 § Decision 4's table; rustdoc here
    // points back rather than duplicating that table.

    /// SYS_FILE_OPEN (53): open a POSIX path for read or write.
    /// Returns a `FileDescriptor` whose `FileBacking` is set by the
    /// path resolver (per ADR-028 § Decision 2). Flags include
    /// `O_RDONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`,
    /// `O_CONSISTENT_SNAPSHOT` (frozen view per ADR-029 § Decision 2).
    /// Identity-required: yes.
    FileOpen = 53,

    /// SYS_FILE_CREATE (54): equivalent to `O_CREAT | O_EXCL`.
    /// Returns a `FileDescriptor`. Identity-required: yes.
    FileCreate = 54,

    /// SYS_FILE_CLOSE (55): drop the descriptor; decrement
    /// `cow_refcount` if it pointed at a frozen view.
    /// Identity-required: yes.
    FileClose = 55,

    /// SYS_FILE_READ (56): read up to `MAX_FILE_IO_BYTES_PER_CALL = 1
    /// MiB` (SCAFFOLDING per ADR-029 § Decision 4) bytes from the
    /// descriptor's current offset. Identity-required: yes.
    FileRead = 56,

    /// SYS_FILE_WRITE (57): write up to `MAX_FILE_IO_BYTES_PER_CALL`
    /// bytes; triggers per-inode CoW per ADR-029 § Decision 2 when
    /// modifying an existing block. Identity-required: yes.
    FileWrite = 57,

    /// SYS_FILE_SEEK (58): update the descriptor's offset.
    /// Identity-required: yes.
    FileSeek = 58,

    /// SYS_FILE_TRUNCATE (59): update `size_bytes`; free extents
    /// beyond the new size (refcount-checked). Identity-required: yes.
    FileTruncate = 59,

    /// SYS_FILE_RENAME (60): atomic per ADR-029 § Decision 5 (single
    /// journal record). Cross-backend rename returns `EXDEV`.
    /// Identity-required: yes.
    FileRename = 60,

    /// SYS_FILE_UNLINK (61): decrement `link_count`; free the inode
    /// iff `link_count == 0 && open_descriptor_count == 0`.
    /// Identity-required: yes.
    FileUnlink = 61,

    /// SYS_FILE_LINK (62): create a new directory entry pointing at
    /// an existing inode; increment `link_count`.
    /// Identity-required: yes.
    FileLink = 62,

    /// SYS_FILE_SYMLINK (63): create a Symlink inode whose first
    /// extent holds the target string. Identity-required: yes.
    FileSymlink = 63,

    /// SYS_MKDIR (64): allocate a Directory inode; initialize empty
    /// directory contents. Identity-required: yes.
    Mkdir = 64,

    /// SYS_RMDIR (65): free a Directory inode iff it has no entries.
    /// Identity-required: yes.
    Rmdir = 65,

    /// SYS_OPENDIR (66): open a directory; returns a `FileDescriptor`
    /// flavor (per ADR-029 § Decision 4 — Directory backing).
    /// Identity-required: yes.
    Opendir = 66,

    /// SYS_READDIR (67): iterate entries in a directory descriptor.
    /// Identity-required: yes.
    Readdir = 67,

    /// SYS_STAT (68): return a `FileMetadata` struct (kind, size,
    /// owner, mtime, ctime, link_count). Identity-required: yes.
    Stat = 68,

    /// SYS_FSYNC (69): force journal flush + data CoW commits to
    /// durable storage. Identity-required: yes.
    Fsync = 69,

    /// SYS_ACL_GRANT (70): add a `(Principal, Rights, expiry)` row to
    /// an inode's ACL; owner-only. Returns `ENOSPC` if the inline ACL
    /// (capped at `MAX_INODE_ACL_ENTRIES = 16`) is full — multi-
    /// Principal workloads route through ADR-027 cluster delegation
    /// per ADR-029 § Decision 3. Identity-required: yes.
    AclGrant = 70,

    /// SYS_ACL_REVOKE (71): remove a row by Principal; owner-only.
    /// Identity-required: yes.
    AclRevoke = 71,

    /// SYS_ACL_LIST (72): return the ACL contents for inspection.
    /// Identity-required: yes.
    AclList = 72,

    /// SYS_VERIFY_VOLUME_HEADER (73): verify a user-supplied volume
    /// header byte buffer against the kernel-baked bootstrap pubkey
    /// per ADR-032 § 4. Pure verification — no mount, no decryption,
    /// no state change. Used by stream A substage A-iv as the first
    /// userspace consumer of `SwPivBackend`-produced signatures and
    /// as a diagnostic / recovery-shell primitive that survives once
    /// the kernel-as-IPC-client mount path lands at A-v.
    ///
    /// Args: arg1 = user ptr to header bytes,
    ///       arg2 = byte length (must equal header's `header_length`
    ///              field at offset 8; in [`HEADER_MIN_LEN`,
    ///              `HEADER_MAX_LEN`]).
    ///
    /// Returns: 0 on successful parse + signature verify + AID match;
    /// `InvalidArg` for malformed bytes (bad magic / out-of-range
    /// length / slot count exceeding 16); `PermissionDenied` for
    /// signature mismatch or `volume_uuid != bootstrap_pubkey`.
    ///
    /// Identity-required: yes (any caller with a bound Principal).
    /// Does not gate on which Principal — the verification target is
    /// the kernel-baked bootstrap pubkey, not the caller's identity.
    VerifyVolumeHeader = 73,

    /// SYS_READ_VOLUME_HEADER (74): copy the on-disk FDE volume
    /// header (LBA 0..3, 16 KiB) into a user buffer via the kernel's
    /// existing virtio-blk kernel-cmd path per ADR-032 § Architecture
    /// boot sequence. Used by stream A substage A-v.a's `fde-mount`
    /// boot module as the first step of the unlock flow.
    ///
    /// Args: arg1 = user ptr to output buffer,
    ///       arg2 = output buffer byte length (must be >=
    ///              HEADER_MIN_LEN = 176; the handler reads up to
    ///              `min(buf_len, HEADER_MAX_LEN = 4272)` bytes).
    ///
    /// Returns: number of bytes written on success (always 4096-byte
    /// aligned since virtio-blk reads in 4 KiB units); `InvalidArg`
    /// for buf_len out of range; `PermissionDenied` if the caller is
    /// not the bootstrap Principal; `Enosys` if virtio-blk's
    /// kernel-cmd path isn't initialized yet; `IoError` if the driver
    /// fails the read of one of the header's blocks.
    ///
    /// Identity-required: yes. Authority: the `UnlockVolume` system
    /// capability (manifest `unlock-volume`, held by fde-mount) — the
    /// syscall reads raw disk bytes before any volume layer has
    /// authenticated them, so it must be tightly scoped.
    ReadVolumeHeader = 74,

    /// SYS_INSTALL_MASTER_KEY (75): hand the kernel the unwrapped
    /// XTS-AES-256 FDE master key. The kernel uses it to construct
    /// an `EncryptedBlockDevice<VirtioBlkDevice>`, builds a
    /// `DiskObjectStore` on top of the encrypted wrapper, and
    /// installs the result as the kernel's data-storage backend.
    /// From this point forward, every substrate I/O on the disk
    /// flows through XTS-AES-256. Stream A substage A-v.d per
    /// [ADR-032 § Architecture](../../docs/adr/032-full-disk-encryption-below-substrate.md).
    ///
    /// Args: arg1 = user ptr to the 64-byte master key
    ///              (`K1 || K2` per NIST SP 800-38E; the
    ///              concatenated 32-byte AES-256 data key and
    ///              32-byte AES-256 tweak key).
    ///       arg2 = byte length (must equal
    ///              `FDE_MASTER_KEY_LEN` = 64).
    ///
    /// Returns: 0 on success;
    ///          `InvalidArg` if `arg2 != 64` or the user pointer
    ///          is unreadable; `PermissionDenied` if the caller is
    ///          not the bootstrap Principal or if the storage
    ///          backend has already been installed (one-shot);
    ///          `Enosys` if the virtio-blk kernel-cmd path can't
    ///          handshake (no device, driver not running);
    ///          `IoError` if the driver fails the read of the
    ///          substrate's first block;
    ///          `OutOfMemory` if `DiskObjectStore::open_or_format`
    ///          fails to allocate kernel-side state.
    ///
    /// Identity-required: yes. Authority: the `UnlockVolume` system
    /// capability (same gate as `ReadVolumeHeader`) — the master key
    /// is the load-bearing secret guarding every block of persistent
    /// state; it must be tightly scoped to fde-mount.
    ///
    /// Idempotency: one-shot. After the first successful call, all
    /// subsequent calls fail `PermissionDenied`. The kernel does not
    /// expose a "rotate master key" path here — credential rotation
    /// per [ADR-032 § 7](../../docs/adr/032-full-disk-encryption-below-substrate.md#7-rotation-operations)
    /// rotates the *wrapped* envelope under the *same* master key
    /// without re-installing.
    InstallMasterKey = 75,
}

impl SyscallNumber {
    /// Canonical kebab-case names, one per variant, in declaration order.
    /// The manifest's `syscalls = [...]` lists use these; `from_name`
    /// resolves them. Append-only, like the numbers they name.
    pub const NAMES: &'static [(&'static str, SyscallNumber)] = &[
        ("exit", Self::Exit),
        ("write", Self::Write),
        ("read", Self::Read),
        ("allocate", Self::Allocate),
        ("free", Self::Free),
        ("wait-irq", Self::WaitIrq),
        ("register-endpoint", Self::RegisterEndpoint),
        ("yield", Self::Yield),
        ("get-pid", Self::GetPid),
        ("get-time", Self::GetTime),
        ("print", Self::Print),
        ("get-principal", Self::GetPrincipal),
        ("recv-msg", Self::RecvMsg),
        ("obj-put", Self::ObjPut),
        ("obj-get", Self::ObjGet),
        ("obj-delete", Self::ObjDelete),
        ("obj-list", Self::ObjList),
        ("obj-put-signed", Self::ObjPutSigned),
        ("map-mmio", Self::MapMmio),
        ("alloc-dma", Self::AllocDma),
        ("device-info", Self::DeviceInfo),
        ("port-io", Self::PortIo),
        ("console-read", Self::ConsoleRead),
        ("spawn", Self::Spawn),
        ("wait-task", Self::WaitTask),
        ("revoke-capability", Self::RevokeCapability),
        ("channel-create", Self::ChannelCreate),
        ("channel-attach", Self::ChannelAttach),
        ("channel-close", Self::ChannelClose),
        ("channel-info", Self::ChannelInfo),
        ("audit-attach", Self::AuditAttach),
        ("audit-info", Self::AuditInfo),
        ("map-framebuffer", Self::MapFramebuffer),
        ("try-recv-msg", Self::TryRecvMsg),
        ("virtio-modern-caps", Self::VirtioModernCaps),
        ("set-wallclock", Self::SetWallclock),
        ("get-wallclock", Self::GetWallclock),
        ("audit-emit-input-focus", Self::AuditEmitInputFocus),
        ("get-process-principal", Self::GetProcessPrincipal),
        ("channel-quiesce-ack", Self::ChannelQuiesceAck),
        ("cluster-create", Self::ClusterCreate),
        ("cluster-join", Self::ClusterJoin),
        ("cluster-revoke", Self::ClusterRevoke),
        ("cluster-info", Self::ClusterInfo),
        ("channel-begin-teardown", Self::ChannelBeginTeardown),
        ("channel-complete-teardown", Self::ChannelCompleteTeardown),
        ("cambio", Self::Cambio),
        ("regalo", Self::Regalo),
        ("stream", Self::Stream),
        ("file-open", Self::FileOpen),
        ("file-create", Self::FileCreate),
        ("file-close", Self::FileClose),
        ("file-read", Self::FileRead),
        ("file-write", Self::FileWrite),
        ("file-seek", Self::FileSeek),
        ("file-truncate", Self::FileTruncate),
        ("file-rename", Self::FileRename),
        ("file-unlink", Self::FileUnlink),
        ("file-link", Self::FileLink),
        ("file-symlink", Self::FileSymlink),
        ("mkdir", Self::Mkdir),
        ("rmdir", Self::Rmdir),
        ("opendir", Self::Opendir),
        ("readdir", Self::Readdir),
        ("stat", Self::Stat),
        ("fsync", Self::Fsync),
        ("acl-grant", Self::AclGrant),
        ("acl-revoke", Self::AclRevoke),
        ("acl-list", Self::AclList),
        ("verify-volume-header", Self::VerifyVolumeHeader),
        ("read-volume-header", Self::ReadVolumeHeader),
        ("install-master-key", Self::InstallMasterKey),
    ];

    /// The canonical kebab-case name of this syscall.
    pub fn name(&self) -> &'static str {
        for (n, v) in Self::NAMES {
            if *v == *self {
                return n;
            }
        }
        "unknown"
    }

    /// Resolve a canonical name (see `NAMES`). `None` for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        for (n, v) in Self::NAMES {
            if *n == name {
                return Some(*v);
            }
        }
        None
    }

    /// Returns `true` for syscalls that require the caller to have a bound,
    /// non-zero Principal. Unidentified processes may only use the exempt
    /// set: Exit, Yield, GetPid, GetTime, GetWallclock, Print, GetPrincipal.
    ///
    /// This is the kernel-side half of the "identity is load-bearing" invariant.
    /// The userspace half is `recv_verified()` in libsys, which rejects
    /// anonymous IPC senders. Together they ensure a stripped-security kernel
    /// fork cannot run the standard userspace ecosystem.
    pub const fn requires_identity(&self) -> bool {
        matches!(self,
            Self::Write | Self::Read | Self::RecvMsg | Self::TryRecvMsg |
            Self::Allocate | Self::Free |
            Self::RegisterEndpoint |
            Self::WaitIrq | Self::MapMmio | Self::AllocDma |
            Self::DeviceInfo | Self::PortIo |
            Self::ObjPut | Self::ObjGet | Self::ObjDelete |
            Self::ObjList | Self::ObjPutSigned |
            Self::Spawn | Self::WaitTask |
            Self::ConsoleRead |
            Self::RevokeCapability |
            Self::ChannelCreate | Self::ChannelAttach |
            Self::ChannelClose | Self::ChannelInfo |
            Self::AuditAttach | Self::AuditInfo |
            Self::MapFramebuffer |
            Self::VirtioModernCaps |
            Self::AuditEmitInputFocus |
            Self::GetProcessPrincipal |
            Self::SetWallclock |
            Self::ChannelQuiesceAck |
            Self::ChannelBeginTeardown | Self::ChannelCompleteTeardown |
            Self::ClusterCreate | Self::ClusterJoin |
            Self::ClusterRevoke | Self::ClusterInfo |
            Self::Cambio | Self::Regalo | Self::Stream |
            Self::FileOpen | Self::FileCreate | Self::FileClose |
            Self::FileRead | Self::FileWrite | Self::FileSeek |
            Self::FileTruncate | Self::FileRename | Self::FileUnlink |
            Self::FileLink | Self::FileSymlink |
            Self::Mkdir | Self::Rmdir |
            Self::Opendir | Self::Readdir |
            Self::Stat | Self::Fsync |
            Self::AclGrant | Self::AclRevoke | Self::AclList |
            Self::VerifyVolumeHeader |
            Self::ReadVolumeHeader |
            Self::InstallMasterKey
        )
    }

    /// Returns `true` for the two syscalls no gate refuses: `Exit` and
    /// `Yield`. Neither confers authority. One gives up everything the
    /// process holds and the other gives up the CPU, so a refusal protects
    /// nothing, and a refused `Exit` leaves a process that cannot stop.
    ///
    /// The identity gate exempts both (`requires_identity`), and the
    /// dispatcher asks the policy service about neither (ADR-006 § Failure
    /// modes). A handler can still fail; no gate ahead of it can.
    pub const fn never_refused(&self) -> bool {
        matches!(self, Self::Exit | Self::Yield)
    }

    /// Convert a u64 to a syscall number. `None` for a number this enum does
    /// not hold: never assigned, retired, or reserved by an ADR ahead of its code.
    pub fn from_u64(val: u64) -> Option<Self> {
        match val {
            0 => Some(Self::Exit),
            1 => Some(Self::Write),
            2 => Some(Self::Read),
            3 => Some(Self::Allocate),
            4 => Some(Self::Free),
            5 => Some(Self::WaitIrq),
            6 => Some(Self::RegisterEndpoint),
            7 => Some(Self::Yield),
            8 => Some(Self::GetPid),
            9 => Some(Self::GetTime),
            10 => Some(Self::Print),
            // 11 = removed (was BindPrincipal; see slot comment above).
            12 => Some(Self::GetPrincipal),
            13 => Some(Self::RecvMsg),
            14 => Some(Self::ObjPut),
            15 => Some(Self::ObjGet),
            16 => Some(Self::ObjDelete),
            17 => Some(Self::ObjList),
            // 18 = removed (was ClaimBootstrapKey; see slot comment above).
            19 => Some(Self::ObjPutSigned),
            20 => Some(Self::MapMmio),
            21 => Some(Self::AllocDma),
            22 => Some(Self::DeviceInfo),
            23 => Some(Self::PortIo),
            24 => Some(Self::ConsoleRead),
            25 => Some(Self::Spawn),
            26 => Some(Self::WaitTask),
            27 => Some(Self::RevokeCapability),
            28 => Some(Self::ChannelCreate),
            29 => Some(Self::ChannelAttach),
            30 => Some(Self::ChannelClose),
            // 31 = removed (was ChannelRevoke; see slot comment above).
            32 => Some(Self::ChannelInfo),
            33 => Some(Self::AuditAttach),
            34 => Some(Self::AuditInfo),
            35 => Some(Self::MapFramebuffer),
            // 36 = removed (was ModuleReady; see slot comment above).
            37 => Some(Self::TryRecvMsg),
            38 => Some(Self::VirtioModernCaps),
            39 => Some(Self::SetWallclock),
            40 => Some(Self::GetWallclock),
            41 => Some(Self::AuditEmitInputFocus),
            42 => Some(Self::GetProcessPrincipal),
            43 => Some(Self::ChannelQuiesceAck),
            44 => Some(Self::ClusterCreate),
            45 => Some(Self::ClusterJoin),
            46 => Some(Self::ClusterRevoke),
            47 => Some(Self::ClusterInfo),
            48 => Some(Self::ChannelBeginTeardown),
            49 => Some(Self::ChannelCompleteTeardown),
            50 => Some(Self::Cambio),
            51 => Some(Self::Regalo),
            52 => Some(Self::Stream),
            53 => Some(Self::FileOpen),
            54 => Some(Self::FileCreate),
            55 => Some(Self::FileClose),
            56 => Some(Self::FileRead),
            57 => Some(Self::FileWrite),
            58 => Some(Self::FileSeek),
            59 => Some(Self::FileTruncate),
            60 => Some(Self::FileRename),
            61 => Some(Self::FileUnlink),
            62 => Some(Self::FileLink),
            63 => Some(Self::FileSymlink),
            64 => Some(Self::Mkdir),
            65 => Some(Self::Rmdir),
            66 => Some(Self::Opendir),
            67 => Some(Self::Readdir),
            68 => Some(Self::Stat),
            69 => Some(Self::Fsync),
            70 => Some(Self::AclGrant),
            71 => Some(Self::AclRevoke),
            72 => Some(Self::AclList),
            73 => Some(Self::VerifyVolumeHeader),
            74 => Some(Self::ReadVolumeHeader),
            75 => Some(Self::InstallMasterKey),
            _ => None,
        }
    }
}

/// Arguments passed via registers on x86-64.
///
/// Field naming is arch-neutral (`arg1..arg6`); each architecture's
/// syscall entry stub is responsible for loading these from its own
/// register convention. The comments below give the x86-64 mapping
/// (System V ABI, modulo R10 for arg4 because SYSCALL clobbers RCX
/// with RIP). AArch64 uses X0..X5; RISC-V uses A0..A5.
#[derive(Debug, Clone, Copy)]
pub struct SyscallArgs {
    pub arg1: u64,  // x86-64: rdi
    pub arg2: u64,  // x86-64: rsi
    pub arg3: u64,  // x86-64: rdx
    pub arg4: u64,  // x86-64: r10 (not rcx — see reference_x86_64_syscall_r10)
    pub arg5: u64,  // x86-64: r8
    pub arg6: u64,  // x86-64: r9
}

impl SyscallArgs {
    /// Create syscall arguments from register values
    pub fn new(arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64, arg6: u64) -> Self {
        SyscallArgs {
            arg1, arg2, arg3, arg4, arg5, arg6,
        }
    }

    /// Get first argument as u32
    pub fn arg1_u32(&self) -> u32 {
        self.arg1 as u32
    }

    /// Get second argument as u32
    pub fn arg2_u32(&self) -> u32 {
        self.arg2 as u32
    }

    /// Get argument as usize (common for sizes)
    pub fn arg_usize(&self, n: usize) -> usize {
        match n {
            1 => self.arg1 as usize,
            2 => self.arg2 as usize,
            3 => self.arg3 as usize,
            4 => self.arg4 as usize,
            5 => self.arg5 as usize,
            6 => self.arg6 as usize,
            _ => 0,
        }
    }
}

/// Syscall error codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SyscallError {
    /// Operation succeeded (0)
    Success = 0,

    /// Invalid argument
    InvalidArg = -1,

    /// Permission denied
    PermissionDenied = -2,

    /// Out of memory
    OutOfMemory = -3,

    /// Endpoint not found
    EndpointNotFound = -4,

    /// Operation would block
    WouldBlock = -5,

    /// Interrupted by signal (future)
    Interrupted = -6,

    /// A device read or write the call needed failed: the device or its
    /// driver reported an error for a request that reached it. A driver
    /// that cannot be reached at all is not this value.
    IoError = -7,

    /// Unknown syscall
    Enosys = -38,
}

impl SyscallError {
    /// Convert to signed integer for return value
    pub fn as_i64(&self) -> i64 {
        *self as i32 as i64
    }
}

/// Result type for syscall implementations
pub type SyscallResult = Result<u64, SyscallError>;

// ============================================================================
// Message sender field (identity.md § Kernel transcribes; never interprets)
// ============================================================================
//
// A received message starts `[sender:32][from_endpoint:4]`, written by the
// kernel on every receive; user code never supplies the sender bytes. These
// definitions are the one place the kernel and libsys agree on what those 32
// bytes mean.

/// ARCHITECTURAL: the sender field of a message the kernel itself sent (a
/// policy query, a block-driver command). The kernel is not a Principal, so
/// its messages carry this origin value instead of an AID; the kernel refuses
/// to bind any process to it, so no process's messages can carry it. Non-zero
/// because zero already means "not stamped"; all 0xFF so it reads as reserved
/// in a hex dump.
pub const KERNEL_ORIGIN_SENDER: [u8; 32] = [0xFF; 32];

/// The 32-byte sender field of a received message, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireSender {
    /// All zero: the kernel did not stamp a sender. A stamping kernel never
    /// writes it. Verified receive and kernel-origin receive both refuse it,
    /// so a service running on a kernel that does not stamp stays inert.
    Unstamped,
    /// The kernel itself sent the message.
    Kernel,
    /// A process sent it; the bytes are that process's bound Principal AID.
    Principal([u8; 32]),
}

impl WireSender {
    /// Decode a sender field. Total: every 32-byte value is exactly one case.
    pub fn decode(field: &[u8; 32]) -> Self {
        if *field == [0u8; 32] {
            Self::Unstamped
        } else if *field == KERNEL_ORIGIN_SENDER {
            Self::Kernel
        } else {
            Self::Principal(*field)
        }
    }

    /// Whether `aid` may be bound to a process: neither of the two values
    /// the sender field reserves. A process bound to either would have its
    /// messages decode as something other than its own Principal.
    pub fn is_bindable_aid(aid: &[u8; 32]) -> bool {
        matches!(Self::decode(aid), Self::Principal(_))
    }
}

// ============================================================================
// Storage-stack handle types (ADR-028 § Decision 1)
// ============================================================================
//
// Three distinct handle types — no polymorphic `Storage` trait, no
// `From` impls between handle types. The kernel returns one of these
// three from any syscall whose return shape is "a storage handle";
// userspace cannot reconstruct one type from another's bits. See
// ADR-028 § Decision 1 and § Verification Stance.

/// CambiObject handle. Returned by `SYS_OBJ_PUT` / `SYS_OBJ_GET` /
/// `SYS_OBJ_LIST` (per ADR-003) and by `SYS_CAMBIO` (per ADR-028
/// § Decision 3).
///
/// Opaque newtype around the kernel-issued identifiers — userspace
/// cannot construct one without going through the syscall ABI.
/// Generation counter rejects stale or fabricated handles at use per
/// ADR-028 § Threat Model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectHandle {
    hash: [u8; 32],
    rights: ObjectRights,
    generation: u32,
}

impl ObjectHandle {
    /// The constructor the kernel uses when it issues a handle. It is
    /// public, as everything in this crate is to both sides of the
    /// boundary, so nothing in the type stops other code from building
    /// an `ObjectHandle`. A handle built outside the kernel is a claim,
    /// which ADR-028 has the kernel reject at use by its generation
    /// (§ Threat Model, "Forged handle"). What the type gives statically
    /// is that one kind of handle cannot be passed where another is
    /// wanted (ADR-028 § Verification Stance).
    pub const fn new(hash: [u8; 32], rights: ObjectRights, generation: u32) -> Self {
        Self { hash, rights, generation }
    }

    pub const fn hash(&self) -> [u8; 32] { self.hash }
    pub const fn rights(&self) -> ObjectRights { self.rights }
    pub const fn generation(&self) -> u32 { self.generation }
}

/// POSIX file descriptor. Returned by `SYS_FILE_OPEN` / `SYS_FILE_CREATE`
/// (per ADR-029) and by the path resolver when a path resolves to the
/// canonical `/co/<hex-hash>` mount or a REGALO alias (per ADR-028
/// § Decision 2).
///
/// Opaque newtype, kernel-only constructor. Carries a `FileBacking` tag
/// set at open time and immutable for the handle's lifetime, indicating
/// whether the descriptor points at a mutable POSIX file (ADR-029) or
/// an immutable CambiObject view. Writes against an `ObjectView`
/// backing terminate uniformly in `EROFS` before any backend operation
/// runs; the path-shaped contract is uniform across backings. See
/// ADR-028 § Decision 1 for why two backings on one descriptor type is
/// *not* the cross-model polymorphism the synthesis excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileDescriptor {
    fd: u32,
    rights: FileRights,
    backing: FileBacking,
    generation: u32,
}

impl FileDescriptor {
    /// The kernel's constructor, public for the reason
    /// `ObjectHandle::new` gives.
    pub const fn new(fd: u32, rights: FileRights, backing: FileBacking, generation: u32) -> Self {
        Self { fd, rights, backing, generation }
    }

    pub const fn fd(&self) -> u32 { self.fd }
    pub const fn rights(&self) -> FileRights { self.rights }
    pub const fn backing(&self) -> FileBacking { self.backing }
    pub const fn generation(&self) -> u32 { self.generation }
}

/// Stream cap endpoint. Returned by `SYS_STREAM` per ADR-028 + ADR-030.
///
/// Per ADR-028 § Decision 5 (the asymmetry): no `From` impl to or from
/// `ObjectHandle` / `FileDescriptor`, and no inverse seam syscall reads
/// a `StreamEndpoint` back into addressable storage. The structural
/// one-way property of Stream is encoded in the type discipline as
/// well as in the runtime dispatch table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEndpoint {
    stream_id: u32,
    role: StreamRole,
    generation: u32,
}

impl StreamEndpoint {
    /// The kernel's constructor, public for the reason
    /// `ObjectHandle::new` gives.
    pub const fn new(stream_id: u32, role: StreamRole, generation: u32) -> Self {
        Self { stream_id, role, generation }
    }

    pub const fn stream_id(&self) -> u32 { self.stream_id }
    pub const fn role(&self) -> StreamRole { self.role }
    pub const fn generation(&self) -> u32 { self.generation }
}

/// Rights bitfield on `ObjectHandle`. Bit 0 = Read, bit 1 = Write,
/// bit 2 = Execute.
///
/// Hand-rolled `repr(transparent)` newtype to keep `cambios-abi`
/// zero-dep. Same pattern is reused for `FileRights` (ADR-028
/// § Decision 1) and `Rights` (ADR-029 § Decision 3 inode ACL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct ObjectRights(u8);

impl ObjectRights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXECUTE: Self = Self(1 << 2);
    pub const NONE: Self = Self(0);

    pub const fn from_bits(bits: u8) -> Self { Self(bits) }
    pub const fn bits(&self) -> u8 { self.0 }
    pub const fn contains(&self, other: Self) -> bool { (self.0 & other.0) == other.0 }
    pub const fn union(&self, other: Self) -> Self { Self(self.0 | other.0) }
}

/// Rights bitfield on `FileDescriptor`. Same bit layout as
/// `ObjectRights`. Hand-rolled per the pattern set on `ObjectRights`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct FileRights(u8);

impl FileRights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXECUTE: Self = Self(1 << 2);
    pub const NONE: Self = Self(0);

    pub const fn from_bits(bits: u8) -> Self { Self(bits) }
    pub const fn bits(&self) -> u8 { self.0 }
    pub const fn contains(&self, other: Self) -> bool { (self.0 & other.0) == other.0 }
    pub const fn union(&self, other: Self) -> Self { Self(self.0 | other.0) }
}

/// Stream cap role per ADR-030 § Decision 3. Stream is one-way by
/// construction — ADR-005's `Bidirectional` channel role is
/// structurally absent on Streams. `SYS_STREAM` rejects an attempt to
/// base a Stream on a Bidirectional channel with `InvalidArg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamRole {
    Producer = 0,
    Consumer = 1,
}

/// `FileDescriptor` backing per ADR-028 § Decision 1. Resolved at
/// `SYS_FILE_OPEN` / path-resolve time and immutable for the
/// descriptor's lifetime; subsequent operations branch on this tag
/// without re-resolving.
///
/// Writes against `ObjectView` backings terminate uniformly in `EROFS`
/// before any backend operation runs (ADR-028 § Threat Model).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileBacking {
    /// Mutable POSIX file in the POSIX file backend (ADR-029).
    Posix,
    /// Immutable CambiObject view; bytes resolved via the ObjectStore
    /// on each read. The `hash` field is a content hash, not a
    /// Principal AID (see top-of-file note on `[u8; 32]` shape).
    ObjectView { hash: [u8; 32], source: ViewSource },
}

/// How a CambiObject view was reached. Discriminates the two
/// path-resolution outcomes that produce a `FileBacking::ObjectView`
/// per ADR-028 § Decision 2 path-namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewSource {
    /// Reached via the `/co/<hex-hash>` canonical mount. Path is
    /// content-derived; the resolver hex-decodes the hash and looks
    /// up the object directly.
    Canonical,
    /// Reached via a REGALO alias. Path is user-chosen and lives in
    /// the calling process's REGALO alias table.
    Regalo(RegaloId),
}

/// REGALO alias identifier. Per-process namespace, kernel-issued,
/// revocable per ADR-028 § Decision 2. Opaque newtype matching the
/// `ChannelId` / `ClusterId` pattern already in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct RegaloId(u32);

impl RegaloId {
    pub const fn new(raw: u32) -> Self { Self(raw) }
    pub const fn raw(&self) -> u32 { self.0 }
}

// ============================================================================
// POSIX file storage types (ADR-029 § Architecture)
// ============================================================================
//
// On-disk inode shape (per ADR-029 § Decision 1) plus the kernel-side
// frozen-view handle (per ADR-029 § Decision 2 — CoW snapshot for
// CAMBIO). The on-disk byte layout in ADR-029 § Decision 1's tables is
// packed; the Rust types here use natural alignment and the kernel
// translates between them with explicit byte reads (per ADR-029
// § Architecture's "on-disk vs in-memory layout" note).

/// SCAFFOLDING: maximum number of contiguous extents per POSIX inode.
/// Why: per ADR-029 § Decision 1 the inode header reserves 192 bytes
///      for `extents` (16 entries × 12 bytes on-disk). The bound is
///      the on-disk inode-format slot count, mirroring the
///      MAX_OBJECT_CAPS / MAX_CONTENT_BYTES_ON_DISK precedent in
///      docs/ASSUMPTIONS.md.
/// Replace when: growing this requires a new inode-format version
///      bump (the on-disk layout reserves exactly 16 slots). The
///      observable trigger for that bump is the first widespread
///      EFRAGMENTED failure on an aged disk per ADR-029 § Open
///      Questions ("Defragmenter / compaction tool"). Until then,
///      16 extents per inode is the v1 endgame bound — large files
///      land in fewer-larger extents via the contiguous allocator,
///      not by raising the count.
pub const MAX_EXTENTS_PER_INODE: usize = 16;

/// SCAFFOLDING: maximum number of inline ACL entries per POSIX inode.
/// Why: per ADR-029 § Decision 1 the inode header reserves 704 bytes
///      for `acl` (16 entries × 44 bytes packed). The bound is the
///      inline-ACL slot count; multi-Principal workloads route
///      through ADR-027 cluster delegation rather than wider inline
///      ACL per ADR-029 § Decision 3. Same SCAFFOLDING shape as
///      MAX_OBJECT_CAPS = 8 in docs/ASSUMPTIONS.md (peer on-disk
///      ACL slot count for CambiObjects).
/// Replace when: growing this requires a new inode-format version
///      bump (the on-disk layout reserves exactly 16 slots). Trigger:
///      a workload appears where cluster delegation is structurally
///      wrong for the access pattern per ADR-029 § Open Questions
///      ("ACL extension blocks").
pub const MAX_INODE_ACL_ENTRIES: usize = 16;

/// POSIX inode kind per ADR-029 § Decision 1. Regular file, directory,
/// or symbolic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InodeKind {
    Regular = 0,
    Directory = 1,
    Symlink = 2,
}

/// One contiguous run of blocks on disk. ADR-029 § Decision 1 caps
/// each inode at `MAX_EXTENTS_PER_INODE` of these.
///
/// On-disk layout is packed at 12 bytes; the Rust struct here is
/// naturally aligned (16 bytes). The kernel uses explicit byte reads
/// when serializing per ADR-029 § Architecture's "on-disk vs
/// in-memory layout" note — `mem::transmute` is not safe across the
/// alignment gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start_lba: u64,
    pub block_count: u32,
}

/// Rights bitfield on a POSIX inode ACL entry. Bit 0 = Read, bit 1 =
/// Write, bit 2 = Execute, per ADR-029 § Decision 3.
///
/// Hand-rolled per the pattern set by `ObjectRights` and `FileRights`
/// in commit 1. cambios-abi stays zero-dep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Rights(u8);

impl Rights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXECUTE: Self = Self(1 << 2);
    pub const NONE: Self = Self(0);

    pub const fn from_bits(bits: u8) -> Self { Self(bits) }
    pub const fn bits(&self) -> u8 { self.0 }
    pub const fn contains(&self, other: Self) -> bool { (self.0 & other.0) == other.0 }
    pub const fn union(&self, other: Self) -> Self { Self(self.0 | other.0) }
}

/// One row in a POSIX inode's inline ACL per ADR-029 § Decision 3.
///
/// The `principal` field is a 32-byte AID per the top-of-file note
/// (Principal newtype promotion deferred). `expiry` is monotonic
/// ticks; `None` means no expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    pub principal: [u8; 32],
    pub rights: Rights,
    pub expiry: Option<u64>,
}

/// POSIX inode (on-disk record) per ADR-029 § Decision 1.
///
/// Identity-keyed by `InodeId` in the kernel; this struct is the
/// header-block contents (4 KiB on disk, header fields + extents +
/// inline ACL). The reserved tail block (LBA `2 + 2*i + 1`) is
/// zero-filled in v1 per ADR-029 § Decision 1.
///
/// `owner` is a 32-byte AID per the top-of-file note. `extents` and
/// `acl` use `Option<T>` slots so empty positions are explicit; the
/// active count is given by `extent_count` / `acl_count` (the kernel
/// maintains the invariant that `Some(...)` entries are contiguous
/// from index 0).
///
/// `PartialEq` / `Eq` are derived to support test equality and the
/// canonical-form claim "same logical inode → same bytes → same
/// hash" (see ADR-029 § Divergence 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixInode {
    pub magic: [u8; 8],
    pub kind: InodeKind,
    pub size_bytes: u64,
    pub created_at: u64,
    pub modified_at: u64,
    pub owner: [u8; 32],
    pub link_count: u32,
    pub cow_refcount: u32,
    pub extents: [Option<Extent>; MAX_EXTENTS_PER_INODE],
    pub acl: [Option<AclEntry>; MAX_INODE_ACL_ENTRIES],
}

/// Kernel-issued inode identifier. Opaque newtype matching the
/// `ChannelId` / `ClusterId` / `RegaloId` pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct InodeId(u64);

impl InodeId {
    pub const fn new(raw: u64) -> Self { Self(raw) }
    pub const fn raw(&self) -> u64 { self.0 }
}

/// Frozen view of a POSIX inode's extent list. Per ADR-029 § Decision
/// 2: held by CAMBIO syscall handlers and by `FileDescriptor`s opened
/// with `O_CONSISTENT_SNAPSHOT`. Reading through the frozen extents
/// gives snapshot-consistent bytes even while concurrent writers
/// allocate new blocks via CoW.
///
/// `view_id` is unique within an inode's frozen-view set; the kernel
/// maintains a per-inode `cow_refcount` (in `PosixInode`) tracking
/// how many frozen views currently reference this inode.
#[derive(Debug, Clone, Copy)]
pub struct FrozenInodeView {
    pub inode_id: InodeId,
    pub frozen_extents: [Option<Extent>; MAX_EXTENTS_PER_INODE],
    pub view_id: u32,
    pub created_at: u64,
}

/// `SYS_STAT` (68) result struct per ADR-029 § Decision 4. The
/// metadata a POSIX `stat()`-shape consumer needs without exposing
/// the on-disk extent list.
///
/// `owner` is a 32-byte AID per the top-of-file note on Principal
/// shape. `modified_at` / `created_at` are monotonic ticks (per
/// `PosixInode`); the libposix shim is responsible for translating
/// them into POSIX `time_t` if a legacy consumer needs that shape.
///
/// `inode_id` is included for round-trip purposes: a caller that
/// stats a `FileDescriptor` can re-open the same inode without
/// retaining the original open. The on-disk inode itself is
/// addressed by `InodeId`; paths arrive at ADR-029 step 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetadata {
    pub inode_id: InodeId,
    pub kind: InodeKind,
    pub size_bytes: u64,
    pub owner: [u8; 32],
    pub created_at: u64,
    pub modified_at: u64,
    pub link_count: u32,
}

// ============================================================================
// Stream cap-shape types (ADR-030)
// ============================================================================
//
// A Stream is what an ADR-005 channel is when its cap shape declares
// it ephemeral. The substrate carries bytes through the existing
// memory-mapped page ring; this cap-shape annotation parameterizes
// the substrate at open time (fan-out cap, buffer-max watermark,
// rewind window, lifetime bounds) and constrains the runtime path at
// boundary events (open / attach / send-permission / close). There is
// no per-byte kernel check on the data path; the kernel touches bytes
// only at boundary events.
//
// `StreamCapShape` is the cap-shape annotation; `StreamState` is the
// kernel-side bookkeeping; `StreamLifecycleState` + `CloseReason`
// drive the close path. All five types are ABI-visible because the
// channel record (kernel state) and userspace cap-shape builders both
// reference them.

/// Stream cap shape per ADR-030 § Decision 1. Carries the ephemerality
/// bounds the kernel enforces at boundary events. Validity constraints
/// (§ Decision 1) are checked at `SYS_STREAM` open; userspace builders
/// (`libstream` per ADR-028) run the same checks at compile/link time.
///
/// Once attached to a channel record, the cap shape is immutable for
/// the stream's lifetime per ADR-030 § Why Not Other Options option B
/// (mutable cap shapes break the cap-shape-invariant property).
///
/// Fields are public — userspace builds these from caller-side
/// arguments. The kernel inspects them at open time but does not
/// modify them after attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCapShape {
    /// Required for any Stream cap. A `StreamCapShape` with
    /// `consume = false` is not a Stream cap and is rejected with
    /// `InvalidArg` per ADR-030 § Decision 1.
    pub consume: bool,

    /// Maximum backward-seek window in bytes from the receiver's
    /// current read position. 0 = pure forward-only; >0 = receiver
    /// may re-read up to N bytes back. Bounded by
    /// `MAX_STREAM_RECEIVER_BUFFER` SCAFFOLDING at open time (bound
    /// lands kernel-side with the handler in a later session).
    pub rewind_window: u64,

    /// Maximum receiver-side buffering, in bytes. Parameterizes the
    /// channel substrate's flow-control watermark (per ADR-005).
    /// 0 = zero-buffer flow control (sender blocks until previous
    /// write fully drained); >0 = bounded in-flight headroom. When
    /// `buffer_max == 0`, `rewind_window` must also be 0 per
    /// § Decision 1 (zero-buffer flow control retains no history).
    pub buffer_max: u64,

    /// Maximum simultaneous receivers per ADR-030 § Decision 1.
    /// 1 = one-shot stream; >1 = fan-out. Slot reclaimed on detach.
    /// Bounded by `MAX_STREAM_FAN_OUT` SCAFFOLDING at open time.
    pub fan_out_count: u32,

    /// Total bytes the sender may transmit before kernel force-close.
    /// 0 = unbounded (use `lifetime_duration` or sender-driven close).
    /// Bounded by `MAX_STREAM_LIFETIME_BYTES` SCAFFOLDING.
    pub lifetime_bytes: u64,

    /// Maximum stream duration in monotonic ticks before force-close.
    /// 0 = unbounded. Bounded by `MAX_STREAM_LIFETIME_DURATION_TICKS`
    /// SCAFFOLDING.
    pub lifetime_duration: u64,

    /// Lifecycle-event granularity per ADR-030 § Decision 1. Tri-state
    /// (`Off` / `Lifecycle` / `Detailed`) rather than boolean so
    /// forensics workloads can opt into richer signal without a future
    /// ABI change. `STREAM_OPENED` is always emitted regardless of
    /// this knob (compliance baseline).
    pub audit_lifecycle: AuditLifecyclePolicy,

    /// If true, the kernel verifies `sender_principal` equals the cap
    /// creator's Principal on every `SYS_CHANNEL_WRITE`. Used for
    /// signed-carrier flows where the sender's identity is per-byte
    /// load-bearing. Off by default — leaves the per-write 32-byte
    /// equality check out of the data path for non-signed-carrier
    /// workloads (ADR-030 § Decision 2 row 3 + § Threat Model).
    pub sender_principal_required: bool,
}

/// Audit policy for Stream lifecycle events per ADR-030 § Decision 1.
/// Per-byte audit is structurally absent (auditing every write would
/// defeat the ephemerality property); this knob controls the
/// granularity of lifecycle-event emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditLifecyclePolicy {
    /// Only `STREAM_OPENED` fires. Minimum-compliance footprint —
    /// the open event is the load-bearing audit signal for any
    /// cap-shape granted.
    Off = 0,
    /// Standard lifecycle events: `STREAM_OPENED`, `STREAM_ATTACHED`,
    /// `STREAM_DETACHED`, `STREAM_CLOSED`. Default for v1 workloads.
    Lifecycle = 1,
    /// Lifecycle events plus richer per-event payload (cap-shape diff
    /// at attach, cluster membership at the time, drain statistics at
    /// close). For forensics or compliance-heavy workloads.
    Detailed = 2,
}

/// Per-stream runtime bookkeeping attached to the channel record per
/// ADR-030 § Architecture. Updated on every `SYS_CHANNEL_WRITE`
/// (bytes_sent), every attach/detach (active_receiver_count), and
/// when the lifecycle transitions (state).
#[derive(Debug, Clone, Copy)]
pub struct StreamState {
    pub opened_at_tick: u64,
    pub bytes_sent: u64,
    pub active_receiver_count: u32,
    pub state: StreamLifecycleState,
}

/// Stream lifecycle state machine per ADR-030 § Decision 4.
/// Strictly forward: `Active → Closing → Closed`. No backward
/// transitions; the `Closing` arm carries the close reason and the
/// drain-deadline tick for the passive drain wait.
#[derive(Debug, Clone, Copy)]
pub enum StreamLifecycleState {
    Active,
    Closing { reason: CloseReason, drain_deadline_tick: u64 },
    Closed,
}

/// Reason a Stream transitioned to `Closing`. Carried in the
/// `STREAM_CLOSED` audit event payload per ADR-030 § Decision 5.
/// One event covers all close paths; no separate
/// `STREAM_LIFETIME_EXHAUSTED` / `STREAM_FORCE_CLOSED` events.
///
/// `audit_ref` in `KernelForce` is `u64` rather than a typed
/// `AuditEventId` per ADR-007 — the audit-ID type has not yet been
/// promoted to `cambios-abi`. Replace when: a second ABI consumer of
/// AuditEventId appears, or ADR-007 promotes the type.
#[derive(Debug, Clone, Copy)]
pub enum CloseReason {
    SenderClosed,
    LifetimeBytesExhausted,
    LifetimeDurationExhausted,
    AllReceiversDetached,
    KernelForce { audit_ref: u64 },
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::SyscallNumber;

    /// The exempt set: syscalls that do NOT require identity.
    /// These are the only operations an unidentified process can perform.
    const EXEMPT: &[SyscallNumber] = &[
        SyscallNumber::Exit,
        SyscallNumber::Yield,
        SyscallNumber::GetPid,
        SyscallNumber::GetTime,
        SyscallNumber::Print,
        SyscallNumber::GetPrincipal,
        // `GetWallclock` is a *read* of a value the kernel already chose
        // to publish — there is no integrity surface to protect, and
        // pre-bind boot modules legitimately need to render the clock.
        SyscallNumber::GetWallclock,
    ];

    #[test]
    fn exempt_syscalls_do_not_require_identity() {
        for &num in EXEMPT {
            assert!(
                !num.requires_identity(),
                "{:?} should be exempt from identity requirement",
                num,
            );
        }
    }

    #[test]
    fn identity_required_syscalls_are_gated() {
        // Every syscall NOT in the exempt set must require identity.
        let all = [
            SyscallNumber::Exit, SyscallNumber::Write, SyscallNumber::Read,
            SyscallNumber::Allocate, SyscallNumber::Free, SyscallNumber::WaitIrq,
            SyscallNumber::RegisterEndpoint, SyscallNumber::Yield,
            SyscallNumber::GetPid, SyscallNumber::GetTime, SyscallNumber::Print,
            SyscallNumber::GetPrincipal,
            SyscallNumber::RecvMsg, SyscallNumber::ObjPut, SyscallNumber::ObjGet,
            SyscallNumber::ObjDelete, SyscallNumber::ObjList,
            SyscallNumber::ObjPutSigned,
            SyscallNumber::MapMmio, SyscallNumber::AllocDma,
            SyscallNumber::DeviceInfo, SyscallNumber::PortIo,
            SyscallNumber::ConsoleRead, SyscallNumber::Spawn,
            SyscallNumber::WaitTask, SyscallNumber::RevokeCapability,
            SyscallNumber::ChannelCreate, SyscallNumber::ChannelAttach,
            SyscallNumber::ChannelClose,
            SyscallNumber::ChannelInfo, SyscallNumber::AuditAttach,
            SyscallNumber::AuditInfo,
            SyscallNumber::MapFramebuffer,
            SyscallNumber::TryRecvMsg, SyscallNumber::VirtioModernCaps,
            SyscallNumber::SetWallclock, SyscallNumber::GetWallclock,
            SyscallNumber::AuditEmitInputFocus,
            SyscallNumber::GetProcessPrincipal,
            SyscallNumber::ChannelQuiesceAck,
            SyscallNumber::ClusterCreate, SyscallNumber::ClusterJoin,
            SyscallNumber::ClusterRevoke, SyscallNumber::ClusterInfo,
            SyscallNumber::ChannelBeginTeardown,
            SyscallNumber::ChannelCompleteTeardown,
            SyscallNumber::Cambio,
            SyscallNumber::Regalo,
            SyscallNumber::Stream,
            SyscallNumber::FileOpen, SyscallNumber::FileCreate,
            SyscallNumber::FileClose, SyscallNumber::FileRead,
            SyscallNumber::FileWrite, SyscallNumber::FileSeek,
            SyscallNumber::FileTruncate, SyscallNumber::FileRename,
            SyscallNumber::FileUnlink, SyscallNumber::FileLink,
            SyscallNumber::FileSymlink,
            SyscallNumber::Mkdir, SyscallNumber::Rmdir,
            SyscallNumber::Opendir, SyscallNumber::Readdir,
            SyscallNumber::Stat, SyscallNumber::Fsync,
            SyscallNumber::AclGrant, SyscallNumber::AclRevoke,
            SyscallNumber::AclList,
            SyscallNumber::VerifyVolumeHeader,
            SyscallNumber::ReadVolumeHeader,
            SyscallNumber::InstallMasterKey,
        ];

        for &num in &all {
            let is_exempt = EXEMPT.contains(&num);
            assert_eq!(
                num.requires_identity(),
                !is_exempt,
                "{:?}: requires_identity()={} but exempt={}",
                num,
                num.requires_identity(),
                is_exempt,
            );
        }
    }

    #[test]
    fn exempt_set_is_minimal() {
        // The exempt set must be exactly 7 syscalls (Exit, Yield, GetPid,
        // GetTime, Print, GetPrincipal, GetWallclock). If this test
        // fails, someone added a new exempt syscall — that requires
        // justification. (ModuleReady left the set with slot 36's
        // retirement at ADR-018 step 9.)
        assert_eq!(EXEMPT.len(), 7, "exempt set size changed — review required");
    }

    /// Every assigned syscall number, with the name it was assigned under.
    /// Numbers are permanent (the crate doc's § Stability), so a row here
    /// is never edited and never removed; a new syscall adds one.
    ///
    /// The table is a second copy on purpose. The enum, `from_u64` and
    /// `NAMES` can be changed together and still agree with each other.
    /// They cannot be changed together and still agree with this.
    const PINNED: &[(u64, &str)] = &[
        (0, "exit"), (1, "write"), (2, "read"), (3, "allocate"), (4, "free"),
        (5, "wait-irq"), (6, "register-endpoint"), (7, "yield"),
        (8, "get-pid"), (9, "get-time"), (10, "print"), (12, "get-principal"),
        (13, "recv-msg"), (14, "obj-put"), (15, "obj-get"),
        (16, "obj-delete"), (17, "obj-list"), (19, "obj-put-signed"),
        (20, "map-mmio"), (21, "alloc-dma"), (22, "device-info"),
        (23, "port-io"), (24, "console-read"), (25, "spawn"),
        (26, "wait-task"), (27, "revoke-capability"), (28, "channel-create"),
        (29, "channel-attach"), (30, "channel-close"), (32, "channel-info"),
        (33, "audit-attach"), (34, "audit-info"), (35, "map-framebuffer"),
        (37, "try-recv-msg"), (38, "virtio-modern-caps"),
        (39, "set-wallclock"), (40, "get-wallclock"),
        (41, "audit-emit-input-focus"), (42, "get-process-principal"),
        (43, "channel-quiesce-ack"), (44, "cluster-create"),
        (45, "cluster-join"), (46, "cluster-revoke"), (47, "cluster-info"),
        (48, "channel-begin-teardown"), (49, "channel-complete-teardown"),
        (50, "cambio"), (51, "regalo"), (52, "stream"), (53, "file-open"),
        (54, "file-create"), (55, "file-close"), (56, "file-read"),
        (57, "file-write"), (58, "file-seek"), (59, "file-truncate"),
        (60, "file-rename"), (61, "file-unlink"), (62, "file-link"),
        (63, "file-symlink"), (64, "mkdir"), (65, "rmdir"), (66, "opendir"),
        (67, "readdir"), (68, "stat"), (69, "fsync"), (70, "acl-grant"),
        (71, "acl-revoke"), (72, "acl-list"), (73, "verify-volume-header"),
        (74, "read-volume-header"), (75, "install-master-key"),
    ];

    /// Numbers that were assigned once and are vacated for good: 11 was
    /// `BindPrincipal` and 31 `ChannelRevoke` (bootstrap-only gates,
    /// unsatisfiable after the ADR-018 cutover; retired 2026-09-15), 18
    /// was `ClaimBootstrapKey` until the Frame-A vestige cleanup, 36 was
    /// `ModuleReady` until ADR-018 step 9 deleted the boot-release chain.
    /// The comments beside the variant definitions say the same.
    const RETIRED: &[u64] = &[11, 18, 31, 36];

    #[test]
    fn all_syscall_numbers_covered() {
        // Each pinned number decodes to a variant that has that number
        // and that name. The comparison back to the number is what makes
        // this a round trip: with it, two `from_u64` arms that have
        // traded places fail here.
        for &(number, name) in PINNED {
            let decoded = SyscallNumber::from_u64(number);
            assert!(decoded.is_some(), "{number} ({name}) no longer decodes");
            let syscall = decoded.unwrap();
            assert_eq!(syscall as u64, number,
                "from_u64({number}) gave {syscall:?}, whose number is {}", syscall as u64);
            assert_eq!(syscall.name(), name,
                "{number} was assigned as `{name}` and is now `{}`", syscall.name());
            assert_eq!(SyscallNumber::from_name(name), Some(syscall),
                "`{name}` no longer resolves to {number}");
            let _ = syscall.requires_identity();
        }

        // Nothing else decodes: not a retired number, not a number above
        // the highest, and not a variant added without its row above. The
        // sweep's bound is far past any number an ADR has reserved.
        for number in 0..=u64::from(u16::MAX) {
            if PINNED.iter().any(|&(pinned, _)| pinned == number) {
                continue;
            }
            assert!(SyscallNumber::from_u64(number).is_none(),
                "{number} decodes and has no row in PINNED");
        }
        for &number in RETIRED {
            assert!(!PINNED.iter().any(|&(pinned, _)| pinned == number),
                "{number} is retired; reuse is prohibited");
        }

        // Every name in `NAMES` belongs to a pinned number, and the other
        // way round: the loop above resolved each pinned name.
        assert_eq!(SyscallNumber::NAMES.len(), PINNED.len(),
            "NAMES and PINNED disagree on how many syscalls there are");
    }

    #[test]
    fn only_exit_and_yield_are_never_refused() {
        for &(number, name) in PINNED {
            let syscall = SyscallNumber::from_u64(number)
                .unwrap_or_else(|| panic!("{number} is pinned as `{name}` and does not decode"));
            assert_eq!(
                syscall.never_refused(),
                matches!(name, "exit" | "yield"),
                "`{name}`: only exit and yield may skip the policy check",
            );
            // A call no gate refuses cannot be one the identity gate holds.
            if syscall.never_refused() {
                assert!(!syscall.requires_identity(),
                    "`{name}` is never refused and requires identity");
            }
        }
    }

    /// A syscall returns its error as a negative number in the result
    /// register, so each value is wire contract (ADR-024 § Stability): a
    /// value that changed would give a built binary another error.
    #[test]
    fn every_error_value_is_held_to_its_number() {
        use super::SyscallError;
        let pinned: [(SyscallError, i64); 9] = [
            (SyscallError::Success, 0),
            (SyscallError::InvalidArg, -1),
            (SyscallError::PermissionDenied, -2),
            (SyscallError::OutOfMemory, -3),
            (SyscallError::EndpointNotFound, -4),
            (SyscallError::WouldBlock, -5),
            (SyscallError::Interrupted, -6),
            (SyscallError::IoError, -7),
            (SyscallError::Enosys, -38),
        ];
        for (i, &(error, value)) in pinned.iter().enumerate() {
            assert_eq!(error.as_i64(), value, "{error:?}");
            // No two errors share a value.
            for &(other, _) in &pinned[i + 1..] {
                assert_ne!(error.as_i64(), other.as_i64(), "{error:?} and {other:?}");
            }
            // The table names every variant: adding one without a row
            // here fails to compile.
            match error {
                SyscallError::Success
                | SyscallError::InvalidArg
                | SyscallError::PermissionDenied
                | SyscallError::OutOfMemory
                | SyscallError::EndpointNotFound
                | SyscallError::WouldBlock
                | SyscallError::Interrupted
                | SyscallError::IoError
                | SyscallError::Enosys => {}
            }
        }
    }

    #[test]
    fn wire_sender_decodes_each_reserved_value_and_nothing_else() {
        use super::{WireSender, KERNEL_ORIGIN_SENDER};
        assert_eq!(WireSender::decode(&[0u8; 32]), WireSender::Unstamped);
        assert_eq!(WireSender::decode(&KERNEL_ORIGIN_SENDER), WireSender::Kernel);
        assert_ne!(KERNEL_ORIGIN_SENDER, [0u8; 32]);
        // Values one byte away from each reserved value are Principals.
        let mut near_zero = [0u8; 32];
        near_zero[31] = 1;
        let mut near_kernel = KERNEL_ORIGIN_SENDER;
        near_kernel[0] = 0xFE;
        for aid in [near_zero, near_kernel, [0x42u8; 32]] {
            assert_eq!(WireSender::decode(&aid), WireSender::Principal(aid));
        }
    }

    #[test]
    fn reserved_sender_values_are_not_bindable() {
        use super::{WireSender, KERNEL_ORIGIN_SENDER};
        assert!(!WireSender::is_bindable_aid(&[0u8; 32]));
        assert!(!WireSender::is_bindable_aid(&KERNEL_ORIGIN_SENDER));
        assert!(WireSender::is_bindable_aid(&[0x42u8; 32]));
    }
}
